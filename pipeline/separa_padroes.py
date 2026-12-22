#!/usr/bin/env python3
"""Separa hosts que casam com padrões "sem bounty" (ex.: dev, staging) da lista principal.

Uso: separa_padroes.py <entrada.txt> <principal.txt> <separados.txt> PADRAO [PADRAO...]

Um padrão casa quando aparece como parte de um rótulo do host, por exemplo
"dev" casa com "api-dev.exemplo.com", "dev.exemplo.com" e "devportal.exemplo.com".
Por isso o resultado é uma lista para revisão humana, e não uma exclusão cega.
"""
import sys
from pathlib import Path


def casa(host, padroes):
    rotulos = host.lower().split(".")[:-2]  # nunca olha o domínio registrável (ex.: exemplo.com)
    return any(p in r for r in rotulos for p in padroes)


def separar(hosts, padroes):
    principal, separados = [], []
    for h in hosts:
        (separados if casa(h, padroes) else principal).append(h)
    return principal, separados


def main():
    if len(sys.argv) < 5:
        sys.exit(__doc__)
    entrada, saida_p, saida_s, *padroes = sys.argv[1:]
    hosts = [l.strip() for l in Path(entrada).read_text().splitlines() if l.strip()]
    p, s = separar(hosts, [x.lower() for x in padroes])
    Path(saida_p).write_text("\n".join(p) + ("\n" if p else ""))
    Path(saida_s).write_text("\n".join(s) + ("\n" if s else ""))
    print(f"entrada={len(hosts)} principal={len(p)} separados={len(s)}")


if __name__ == "__main__":
    main()
