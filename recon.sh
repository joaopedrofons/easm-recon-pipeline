#!/usr/bin/env bash
# easm-recon-pipeline: coleta passiva -> escopo -> sem-bounty -> DNS -> HTTP -> inventário.
#
# Uso: ./recon.sh alvo.conf [etapa]
#      etapas: passivo escopo separa dns httpx pos   (padrão: todas, em ordem)
#
# Retomável: cada etapa pula se a saída já existe (apague o arquivo para refazer).
# Uma VM que reinicia no meio do caminho não obriga a recomeçar do zero.
#
# Tráfego para o alvo: SÓ a etapa httpx. passivo consulta fontes de terceiros
# (subfinder, crt.sh, amass); dns consulta resolvedores públicos.
set -euo pipefail
AQUI="$(cd "$(dirname "$0")" && pwd)"
CONF="${1:?uso: ./recon.sh alvo.conf [etapa]}"; ETAPA="${2:-todas}"
# shellcheck source=alvo.example.conf
source "$CONF"
: "${RAIZES:?}" "${EXCLUSOES:?}" "${SAIDA:?}" "${UA:?}" "${RPS:?}"
mkdir -p "$SAIDA/subs"
log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
quer() { [[ "$ETAPA" == todas || "$ETAPA" == "$1" ]]; }
feito() { [[ -s "$1" ]] && { log "pulando: $1 já existe"; return 0; }; return 1; }

# ---------- 1. passivo ----------
crtsh() {  # crt.sh cai e dá timeout com frequência: tentativas com espera crescente
  local d="$1" t
  for t in 1 2 3 4; do
    if curl -sS --max-time 90 -A "$UA" "https://crt.sh/?q=%25.${d}&output=json" -o "$SAIDA/subs/crt_$d.json" \
       && jq -e 'type=="array"' "$SAIDA/subs/crt_$d.json" >/dev/null 2>&1; then
      jq -r '.[].name_value' "$SAIDA/subs/crt_$d.json" | tr 'A-Z' 'a-z' | sed 's/^\*\.//' | sort -u > "$SAIDA/subs/crt_$d.txt"
      return 0
    fi
    log "crt.sh falhou para $d (tentativa $t); esperando $((t * 30)) s"; sleep $((t * 30))
  done
  log "AVISO: crt.sh sem resposta para $d; seguindo sem ele"; : > "$SAIDA/subs/crt_$d.txt"
}

if quer passivo && ! feito "$SAIDA/subs_brutos.txt"; then
  while read -r d; do
    [[ -z "$d" || "$d" == \#* ]] && continue
    log "passivo: $d"
    subfinder -d "$d" -all -silent -o "$SAIDA/subs/subfinder_$d.txt" >/dev/null 2>&1 || true
    crtsh "$d"
    # amass 5: "enum" grava no banco local; "subs -names" extrai os nomes
    timeout $(( ${AMASS_MIN:-10} * 60 + 60 )) amass enum -d "$d" -timeout "${AMASS_MIN:-10}" >/dev/null 2>&1 || true
    amass subs -names -d "$d" 2>/dev/null > "$SAIDA/subs/amass_$d.txt" || true
  done < "$RAIZES"
  cat "$SAIDA"/subs/*.txt | tr 'A-Z' 'a-z' | sed 's/^\*\.//; s/\.$//' \
    | grep -E '^[a-z0-9._-]+\.[a-z]{2,}$' | sort -u > "$SAIDA/subs_brutos.txt"
  log "passivo: $(wc -l < "$SAIDA/subs_brutos.txt") nomes"
fi

# ---------- 2. escopo ----------
if quer escopo && ! feito "$SAIDA/subs_escopo.txt"; then
  python3 "$AQUI/pipeline/filtro_escopo.py" "$RAIZES" "$EXCLUSOES" "$SAIDA/subs_brutos.txt" "$SAIDA"
fi

# ---------- 3. sem bounty (dev/staging etc.) ----------
if quer separa && ! feito "$SAIDA/subs_principal.txt"; then
  # shellcheck disable=SC2086
  python3 "$AQUI/pipeline/separa_padroes.py" "$SAIDA/subs_escopo.txt" \
    "$SAIDA/subs_principal.txt" "$SAIDA/subs_sem_bounty.txt" ${PADROES_SEM_BOUNTY:-dev staging}
fi

# ---------- 4. DNS ----------
if quer dns && ! feito "$SAIDA/httpx_alvos.txt"; then
  if ! [[ -s "$SAIDA/dnsx.jsonl" ]]; then
    log "dns: resolvendo $(wc -l < "$SAIDA/subs_principal.txt") nomes (resolvedores públicos, -rl ${DNS_RL:-50})"
    dnsx -l "$SAIDA/subs_principal.txt" -a -aaaa -cname -resp -rcode noerror,nxdomain -json -silent \
      -rl "${DNS_RL:-50}" -o "$SAIDA/dnsx.jsonl" >/dev/null
  fi
  # sonda de curinga: um rótulo aleatório por raiz
  while read -r d; do [[ -n "$d" && "$d" != \#* ]] && echo "$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')-naoexiste.$d"; done < "$RAIZES" \
    | dnsx -a -cname -resp -json -silent -o "$SAIDA/curinga_sondas.jsonl" >/dev/null || true
  touch "$SAIDA/curinga_sondas.jsonl"
  python3 "$AQUI/pipeline/classifica_dns.py" "$SAIDA/dnsx.jsonl" "$RAIZES" "$SAIDA/curinga_sondas.jsonl" "$SAIDA" ${PROPRIOS:+"$PROPRIOS"}
fi

# ---------- 5. HTTP (único passo que toca o alvo) ----------
if quer httpx && ! feito "$SAIDA/httpx.jsonl"; then
  HX=(-l "$SAIDA/httpx_alvos.txt" -json -silent -rl "$RPS" -t 1 -timeout 15
      -status-code -title -tech-detect -web-server -location -cname -ip
      -H "User-Agent: $UA")
  if [[ -n "${CABECALHOS:-}" ]]; then while IFS= read -r h; do [[ -n "$h" && "$h" != \#* ]] && HX+=(-H "$h"); done < "$CABECALHOS"; fi
  # com PROXY (ratelimit-lab/limitador.py), o teto vale de verdade; o -rl sozinho deixa sair rajadas
  [[ -n "${PROXY:-}" ]] && HX+=(-http-proxy "$PROXY")
  log "httpx: $(wc -l < "$SAIDA/httpx_alvos.txt") hosts a $RPS req/s${PROXY:+ via $PROXY}"
  httpx "${HX[@]}" -o "$SAIDA/httpx.jsonl" >/dev/null
fi

# ---------- 6. pós-processamento (sem tráfego) ----------
if quer pos; then
  python3 "$AQUI/pipeline/pos_httpx.py" "$SAIDA/httpx.jsonl" "$SAIDA" --min-grupo "${MIN_GRUPO_CURINGA:-20}"
fi
log "fim ($ETAPA)"
