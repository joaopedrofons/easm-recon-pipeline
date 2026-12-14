#!/usr/bin/env python3
"""Filtra uma lista de subdominios pelo escopo do programa.

Uso: filtro_escopo.py <raizes.txt> <fora_de_escopo.txt> <entrada.txt> <saida_dir>

Gera em <saida_dir>:
  subs_escopo.txt     hosts dentro de uma raiz e sem exclusao
  subs_removidos.txt  host<TAB>motivo
  subs_restritos.txt  host<TAB>restricao (linhas anotadas com "(...)" no arquivo de exclusao)
"""
import fnmatch
import re
import sys
from pathlib import Path

HOST_RE = re.compile(r"^[a-z0-9*][a-z0-9*._-]*\.[a-z*]+$")


def carregar_exclusoes(caminho):
    exatos, padroes, restritos = set(), [], {}
    for linha in Path(caminho).read_text().splitlines():
        linha = linha.strip()
        if not linha or linha.startswith("#"):
            continue
        m = re.match(r"^(\S+)\s*\((.+)\)\s*$", linha)
        if m:  # host com anotacao: restricao, nao exclusao total
            restritos[m.group(1).lower()] = m.group(2)
            continue
        alvo = linha.lower()
        if not HOST_RE.match(alvo):
            continue  # nome de app, ID, "*dev* / *staging*" etc.
        (padroes.append(alvo) if "*" in alvo else exatos.add(alvo))
    return exatos, padroes, restritos


def main():
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    raizes = [r.strip().lower() for r in Path(sys.argv[1]).read_text().splitlines() if r.strip()]
    exatos, padroes, restritos = carregar_exclusoes(sys.argv[2])
    hosts = [h.strip().lower() for h in Path(sys.argv[3]).read_text().splitlines() if h.strip()]
    out = Path(sys.argv[4])

    escopo, removidos, restr = [], [], []
    for h in hosts:
        if not any(h == r or h.endswith("." + r) for r in raizes):
            removidos.append(f"{h}\tfora das raizes")
            continue
        if h in exatos:
            removidos.append(f"{h}\texcluido: {h}")
            continue
        p = next((p for p in padroes if fnmatch.fnmatch(h, p)), None)
        if p:
            removidos.append(f"{h}\texcluido: {p}")
            continue
        r = next((r for r in restritos if h == r or h.endswith("." + r)), None)
        if r:
            restr.append(f"{h}\t{restritos[r]}")
        escopo.append(h)

    (out / "subs_escopo.txt").write_text("\n".join(escopo) + "\n")
    (out / "subs_removidos.txt").write_text("\n".join(removidos) + "\n")
    (out / "subs_restritos.txt").write_text("\n".join(restr) + "\n")
    print(f"entrada={len(hosts)} escopo={len(escopo)} removidos={len(removidos)} restritos={len(restr)}")


if __name__ == "__main__":
    main()
