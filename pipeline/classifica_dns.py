#!/usr/bin/env python3
"""Classifica a saída JSON do dnsx e decide o que vai para o httpx.

Uso: classifica_dns.py <dnsx.jsonl> <raizes.txt> <curinga_sondas.jsonl> <saida_dir> [proprios.txt]

  proprios.txt: domínios de infraestrutura do próprio alvo que não são raízes de escopo
  (ex.: o domínio que os CNAMEs internos usam); CNAME para eles não é "terceiro".

  curinga_sondas.jsonl: saída do dnsx para um rótulo aleatório em cada raiz
  (ex.: "x7k2q9-naoexiste.<raiz>"). Se o aleatório resolve, a raiz tem DNS curinga.

Arquivos gerados em <saida_dir>:
  httpx_alvos.txt        hosts que valem uma sondagem HTTP
  dns_curinga.txt        host<TAB>raiz: caem no curinga (fora do httpx)
  dns_ips_internos.tsv   host<TAB>ips: só IPs privados (fora do httpx)
  dns_nxdomain_com_a.txt NXDOMAIN que ainda trouxe A (resolvedor "ajudando"; fora)
  cname_terceiros.tsv    host<TAB>cname final<TAB>com_A|SEM_A (candidatos a takeover)

Lição central: atrás de CDN, o IP do curinga muda a cada consulta. Comparar por
IP deixa passar quase tudo. Compara-se pelo CNAME; o IP só entra quando o
curinga não tem CNAME.
"""
import ipaddress
import json
import sys
from pathlib import Path


def raiz_de(host, raizes):
    melhores = [r for r in raizes if host == r or host.endswith("." + r)]
    return max(melhores, key=len) if melhores else None


# Só faixas realmente internas. ipaddress.is_private também marca as faixas de
# documentação (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), que não são internas.
INTERNAS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10")]


def interno(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in INTERNAS if n.version == a.version)


def so_privados(ips):
    return bool(ips) and all(interno(i) for i in ips)


def carregar_curingas(caminho, raizes):
    """raiz -> {"cnames": set, "ips": set} para as raízes cujo rótulo aleatório resolveu."""
    cur = {}
    for linha in Path(caminho).read_text().splitlines():
        if not linha.strip():
            continue
        d = json.loads(linha)
        if d.get("status_code", "NOERROR") != "NOERROR" or not (d.get("a") or d.get("cname")):
            continue
        r = raiz_de(d["host"], raizes)
        if r:
            c = cur.setdefault(r, {"cnames": set(), "ips": set()})
            c["cnames"].update(x.rstrip(".").lower() for x in d.get("cname") or [])
            c["ips"].update(d.get("a") or [])
    return cur


def classificar(registros, raizes, curingas, proprios=()):
    out = {"httpx": [], "curinga": [], "internos": [], "nxdomain_a": [], "terceiros": []}
    for d in registros:
        host = d["host"].lower()
        a = d.get("a") or []
        cnames = [x.rstrip(".").lower() for x in d.get("cname") or []]
        status = d.get("status_code", "NOERROR")
        r = raiz_de(host, raizes)

        if status == "NXDOMAIN":
            if a:
                out["nxdomain_a"].append(host)
            continue
        if not a and not cnames and not d.get("aaaa"):
            continue

        cur = curingas.get(r)
        if cur and host != r:
            if cur["cnames"]:
                if set(cnames) & cur["cnames"]:
                    out["curinga"].append((host, r))
                    continue
            elif a and set(a) <= cur["ips"]:
                out["curinga"].append((host, r))
                continue

        if cnames and not raiz_de(cnames[-1], list(raizes) + list(proprios)):
            out["terceiros"].append((host, cnames[-1], "com_A" if a else "SEM_A"))

        if so_privados(a) and not d.get("aaaa"):
            out["internos"].append((host, ",".join(a)))
            continue
        if a or d.get("aaaa"):
            out["httpx"].append(host)
    return out


def main():
    if len(sys.argv) not in (5, 6):
        sys.exit(__doc__)
    dnsx, raizes_f, sondas, saida = sys.argv[1:5]
    proprios = []
    if len(sys.argv) == 6:
        proprios = [l.strip().lower() for l in Path(sys.argv[5]).read_text().splitlines()
                    if l.strip() and not l.startswith("#")]
    raizes = [l.strip().lower() for l in Path(raizes_f).read_text().splitlines() if l.strip()]
    regs = [json.loads(l) for l in Path(dnsx).read_text().splitlines() if l.strip()]
    o = classificar(regs, raizes, carregar_curingas(sondas, raizes), proprios)
    s = Path(saida)

    def grava(nome, linhas):
        (s / nome).write_text("".join(l + "\n" for l in linhas))

    grava("httpx_alvos.txt", sorted(set(o["httpx"])))
    grava("dns_curinga.txt", sorted("\t".join(x) for x in set(o["curinga"])))
    grava("dns_ips_internos.tsv", sorted("\t".join(x) for x in set(o["internos"])))
    grava("dns_nxdomain_com_a.txt", sorted(set(o["nxdomain_a"])))
    grava("cname_terceiros.tsv", sorted("\t".join(x) for x in set(o["terceiros"])))
    print("registros={} httpx={} curinga={} internos={} nxdomain_com_a={} cname_terceiros={} (SEM_A={})".format(
        len(regs), len(set(o["httpx"])), len(set(o["curinga"])), len(set(o["internos"])),
        len(set(o["nxdomain_a"])), len(set(o["terceiros"])),
        sum(1 for x in set(o["terceiros"]) if x[2] == "SEM_A")))


if __name__ == "__main__":
    main()
