#!/usr/bin/env bash
# Lista todo segundo de calendário com mais de MAX_RPS requisições num log de conformidade.
# Formato aceito por linha:  2026-01-01T10:00:00.123Z METHOD URL   (saída do tlog_ts.py)
#
# Uso: check_ratelimit.sh <log> [desde]      ex.: MAX_RPS=5 ./check_ratelimit.sh rate.log 2026-01-01T19:11
#
# Limitações (medidas no ratelimit-lab): o -trace-log do nuclei não registra
# redirecionamentos seguidos nem a sondagem httpx interna, então este check
# é um LIMITE INFERIOR. O log do limitador.py (proxy) é a fonte confiável.
set -euo pipefail
log="${1:?uso: check_ratelimit.sh <log> [desde]}"; desde="${2:-}"
max="${MAX_RPS:-5}"

[[ -s "$log" ]] || { echo "[i] $log vazio ou inexistente."; exit 0; }
linhas() { if [[ -n "$desde" ]]; then awk -v d="$desde" '$1 >= d' "$log"; else cat "$log"; fi; }

total=$(linhas | wc -l)
viol=$(linhas | cut -c1-19 | sort | uniq -c | awk -v m="$max" '$1 > m {print "  " $2 "Z  " $1 " req"}')
periodo="$(linhas | head -1 | cut -d' ' -f1) -> $(linhas | tail -1 | cut -d' ' -f1)"

if [[ -z "$viol" ]]; then
  echo "[OK] $total requisições; nenhum segundo acima de $max req/s. Período: $periodo"
else
  echo "[VIOLAÇÃO] $(echo "$viol" | wc -l) segundos acima de $max req/s (período $periodo):"
  echo "$viol"
  exit 2
fi
