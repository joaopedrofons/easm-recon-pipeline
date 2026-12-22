#!/usr/bin/env python3
"""Carimba a hora em cada linha do -trace-log do nuclei, que vem sem timestamp.

Uso: tlog_ts.py <fifo> <trace_saida.log> <rate_limit.log>
- trace_saida.log: a linha JSON original com o campo "ts" acrescentado
- rate_limit.log:  "AAAA-MM-DDTHH:MM:SS.mmmZ GET <url>" (formato do check_ratelimit.sh)
"""
import json
import sys
from datetime import datetime, timezone

fifo, trace_out, rate_out = sys.argv[1:4]
with open(fifo) as src, open(trace_out, "a") as tr, open(rate_out, "a") as rl:
    for linha in src:
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        try:
            d = json.loads(linha)
        except ValueError:
            continue
        d["ts"] = ts
        tr.write(json.dumps(d) + "\n"); tr.flush()
        if d.get("type") == "http":
            rl.write(f"{ts} GET {d.get('input', '')}\n"); rl.flush()
