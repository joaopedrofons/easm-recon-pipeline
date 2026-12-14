#!/usr/bin/env python3
"""Mede a taxa real a partir do log do servidor_contador e compara com o que a ferramenta disse.

Uso: analisa.py servidor.jsonl [--desde EPOCH] [--ate EPOCH] [--stats stderr.log] [--trace trace.log] [--limite 5]

Saída (uma linha JSON + resumo legível):
  total_servidor        requisições que chegaram ao servidor
  pico_seg_calendario   máximo num segundo HH:MM:SS (igual ao check_ratelimit.sh)
  pico_janela_1s        máximo em QUALQUER janela de 1 s (mais rigoroso)
  segs_acima_limite     segundos de calendário acima de --limite
  pico_host_seg         máximo de um mesmo host (porta) num segundo
  intervalo_min_ms      menor intervalo entre duas requisições
  pares_lt_100ms        quantos intervalos < 100 ms (rajadas)
  total_stats           "requests" da última linha do -stats JSON da ferramenta
  total_trace_http      linhas type=http do -trace-log
"""
import argparse
import json
import re
from collections import Counter


def ultima_stats(caminho):
    ult = None
    for linha in open(caminho, errors="replace"):
        m = re.search(r'\{.*"requests":"(\d+)".*\}', linha)
        if m:
            ult = int(m.group(1))
    return ult


def conta_trace(caminho):
    import os
    if not os.path.exists(caminho):
        return None
    n = 0
    for linha in open(caminho, errors="replace"):
        try:
            if json.loads(linha).get("type") == "http":
                n += 1
        except ValueError:
            pass
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--desde", type=float, default=0)
    ap.add_argument("--ate", type=float, default=float("inf"))
    ap.add_argument("--stats")
    ap.add_argument("--trace")
    ap.add_argument("--limite", type=int, default=5)
    ap.add_argument("--rotulo", default="")
    a = ap.parse_args()

    regs = []
    for linha in open(a.log):
        d = json.loads(linha)
        if a.desde <= d["ts"] <= a.ate:
            regs.append(d)
    regs.sort(key=lambda d: d["ts"])
    ts = [d["ts"] for d in regs]

    por_seg = Counter(int(t) for t in ts)
    por_host_seg = Counter((d["porta"], int(d["ts"])) for d in regs)

    pico_janela, j = 0, 0
    for i, t in enumerate(ts):
        while ts[j] <= t - 1.0:
            j += 1
        pico_janela = max(pico_janela, i - j + 1)

    difs = [b - c for b, c in zip(ts[1:], ts[:-1])]
    r = {
        "rotulo": a.rotulo,
        "total_servidor": len(ts),
        "duracao_s": round(ts[-1] - ts[0], 1) if ts else 0,
        "media_rps": round(len(ts) / (ts[-1] - ts[0]), 2) if len(ts) > 1 else 0,
        "pico_seg_calendario": max(por_seg.values(), default=0),
        "pico_janela_1s": pico_janela,
        "segs_acima_limite": sum(1 for v in por_seg.values() if v > a.limite),
        "pico_host_seg": max(por_host_seg.values(), default=0),
        "intervalo_min_ms": round(min(difs) * 1000, 1) if difs else None,
        "pares_lt_100ms": sum(1 for x in difs if x < 0.1),
        "total_stats": ultima_stats(a.stats) if a.stats else None,
        "total_trace_http": conta_trace(a.trace) if a.trace else None,
    }
    print(json.dumps(r, ensure_ascii=False))


if __name__ == "__main__":
    main()
