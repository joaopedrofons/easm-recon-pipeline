#!/usr/bin/env bash
# Matriz de testes de limite de taxa do nuclei contra 127.0.0.1 (nenhum tráfego externo).
# Uso: ./roda_lab.sh [N_HOSTS] [TESTES...]   ex.: ./roda_lab.sh 30         (todos)
#                                                 ./roda_lab.sh 5 T2 T5    (fumaça)
set -euo pipefail
cd "$(dirname "$0")"

N="${1:-30}"; shift || true
SO=("$@")
P0=18001; P1=$((P0 + N - 1))
TAGS=(-tags takeover -s high,critical -pt http)   # mesma seleção da etapa A, sem templates DNS
BASE=(-duc -nc -ni -silent -stats -sj -si 1 -retries 1 -H "User-Agent: lab-ratelimit")
OUT="resultados/$(date +%Y%m%d-%H%M%S)"; mkdir -p "$OUT"
LIMITE=3

seq "$P0" "$P1" | sed 's#^#https://127.0.0.1:#' > "$OUT/alvos_urls.txt"
seq "$P0" "$P1" | sed 's#^#127.0.0.1:#'         > "$OUT/alvos_hosts.txt"
echo "X-Lab-Injetado: sim" > "$OUT/cabecalhos.txt"

python3 servidor_contador.py --portas "$P0-$P1" --log "$OUT/servidor.jsonl" 2>"$OUT/servidor.err" &
SRV=$!
PRX=""
trap 'kill $SRV ${PRX:-} 2>/dev/null || true' EXIT
sleep 1

proxy_on() {  # $1 = rps
  mitmdump -q --listen-host 127.0.0.1 -p 8899 -s limitador.py \
    --set rps="$1" --set log_taxa="$OUT/limitador_$2.jsonl" \
    --set cabecalhos="$OUT/cabecalhos.txt" --set connection_strategy=lazy \
    --set ssl_insecure=true >"$OUT/mitm_$2.log" 2>&1 &   # ssl_insecure só no lab (cert autoassinado)
  PRX=$!; sleep 2
  ss -ltn | grep -q "127.0.0.1:8899 " || { echo "[!] proxy não subiu; veja $OUT/mitm_$2.log" >&2; exit 1; }
}
proxy_off() { kill "$PRX" 2>/dev/null || true; wait "$PRX" 2>/dev/null || true; PRX=""; }

rodar() {  # rotulo, entrada, args...
  local r="$1" entrada="$2"; shift 2
  if [[ ${#SO[@]} -gt 0 && ! " ${SO[*]} " =~ " ${r%%_*} " ]]; then return; fi
  echo "[*] $r: nuclei $*" >&2
  local t0 t1; t0=$(date +%s.%N)
  nuclei "${TAGS[@]}" "${BASE[@]}" -l "$OUT/$entrada" -tlog "$OUT/trace_$r.log" "$@" \
    </dev/null >"$OUT/stdout_$r.log" 2>"$OUT/stderr_$r.log" || true
  t1=$(date +%s.%N); sleep 2
  python3 analisa.py "$OUT/servidor.jsonl" --desde "$t0" --ate "$t1" --limite "$LIMITE" \
    --stats "$OUT/stderr_$r.log" --trace "$OUT/trace_$r.log" --rotulo "$r" | tee -a "$OUT/resumo.jsonl"
  sleep 3
}

rodar T1_rl4            alvos_urls.txt  -nh -rl 4 -c 1 -bs 1
rodar T2_rl2            alvos_urls.txt  -nh -rl 2 -c 1 -bs 1
rodar T3_rl4_pc1        alvos_urls.txt  -nh -rl 4 -c 1 -bs 1 -pc 1
rodar T4_rl2_pc1        alvos_urls.txt  -nh -rl 2 -c 1 -bs 1 -pc 1
if [[ ${#SO[@]} -eq 0 || " ${SO[*]} " =~ " T5 " ]]; then
  proxy_on 3 T5; rodar T5_proxy3       alvos_urls.txt -nh -rl 3 -c 1 -bs 1 -pc 1 -timeout 30 -proxy http://127.0.0.1:8899; proxy_off
fi
if [[ ${#SO[@]} -eq 0 || " ${SO[*]} " =~ " T6 " ]]; then
  proxy_on 3 T6; rodar T6_proxy3_solto alvos_urls.txt -nh -rl 50 -c 10 -bs 10 -timeout 60 -proxy http://127.0.0.1:8899; proxy_off
fi
rodar T7_sondagem       alvos_hosts.txt -rl 2 -c 1 -bs 1 -pc 1     # sem -nh: mede a sondagem httpx interna

echo "[i] resultados em $OUT/resumo.jsonl" >&2
