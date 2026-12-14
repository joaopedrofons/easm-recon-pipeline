#!/usr/bin/env python3
"""Pós-processa a saída JSON do httpx: curinga HTTP, inventário, mapa de tecnologias e listas para o scanner.

Uso: pos_httpx.py <httpx.jsonl> <saida_dir> [--min-grupo 20]

Arquivos gerados em <saida_dir>:
  inventario.csv          host, ip, porta, esquema, status, servidor, tecnologias, título, cname,
                          tamanho, data, grupo
  tecnologias.csv         tecnologia, hosts, hosts fora de curinga HTTP
  curinga_http.tsv        domínio pai<TAB>status<TAB>location<TAB>tamanho<TAB>qtde
  scanner_alvos.txt       URLs para o scanner: fora de curinga HTTP + 1 representante de cada grupo
  scanner_alvos_200.txt   subconjunto com status 200

Curinga HTTP: muitos subdomínios do mesmo pai que devolvem a mesma resposta
(mesmo status, Location, tamanho e servidor). Cada nome resolve e aparece em
fontes passivas, mas o conteúdo é um só: escanear todos só gasta o limite de taxa.
"""
import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path


def pai(host):
    p = host.split(".", 1)
    return p[1] if len(p) > 1 else host


def assinatura(d):
    return (pai(d["host"]), d.get("status_code"), d.get("location", ""),
            d.get("content_length"), d.get("webserver", ""))


def grupos_curinga(regs, minimo):
    g = defaultdict(list)
    for d in regs:
        g[assinatura(d)].append(d)
    return {k: v for k, v in g.items() if len(v) >= minimo}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("httpx")
    ap.add_argument("saida")
    ap.add_argument("--min-grupo", type=int, default=20)
    a = ap.parse_args()

    regs = []
    for l in Path(a.httpx).read_text().splitlines():
        if l.strip():
            d = json.loads(l)
            h = (d.get("input") or d.get("host") or "").lower()
            d["host"] = h.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
            regs.append(d)

    grupos = grupos_curinga(regs, a.min_grupo)
    em_grupo = {id(d) for v in grupos.values() for d in v}
    representantes = {id(sorted(v, key=lambda d: d["host"])[0]) for v in grupos.values()}
    s = Path(a.saida)

    with open(s / "inventario.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["host", "ip", "porta", "esquema", "status", "servidor", "tecnologias", "titulo",
                    "cname", "tamanho", "data", "grupo"])
        for d in sorted(regs, key=lambda d: d["host"]):
            w.writerow([d["host"], (d.get("a") or [d.get("host_ip", "")])[0], d.get("port", ""),
                        d.get("scheme", ""), d.get("status_code", ""), d.get("webserver", ""),
                        "; ".join(d.get("tech") or []), d.get("title", ""),
                        "; ".join(d.get("cname") or []), d.get("content_length", ""),
                        (d.get("timestamp") or "")[:10],
                        "curinga_http" if id(d) in em_grupo else ""])

    tec, tec_fora = Counter(), Counter()
    for d in regs:
        for t in set(d.get("tech") or []):
            tec[t] += 1
            if id(d) not in em_grupo:
                tec_fora[t] += 1
    with open(s / "tecnologias.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["tecnologia", "hosts", "hosts_fora_de_curinga_http"])
        for t, n in tec.most_common():
            w.writerow([t, n, tec_fora[t]])

    with open(s / "curinga_http.tsv", "w") as f:
        for (p, st, loc, tam, srv), v in sorted(grupos.items(), key=lambda kv: -len(kv[1])):
            f.write(f"{p}\t{st}\t{loc}\t{tam}\t{len(v)}\n")

    alvos = sorted(d for d in ((d["url"], d.get("status_code")) for d in regs
                               if id(d) not in em_grupo or id(d) in representantes))
    (s / "scanner_alvos.txt").write_text("".join(u + "\n" for u, _ in alvos))
    (s / "scanner_alvos_200.txt").write_text("".join(u + "\n" for u, st in alvos if st == 200))

    print(f"respostas={len(regs)} grupos_curinga_http={len(grupos)} hosts_em_curinga={len(em_grupo)} "
          f"scanner_alvos={len(alvos)} status_200={sum(1 for _, st in alvos if st == 200)}")


if __name__ == "__main__":
    main()
