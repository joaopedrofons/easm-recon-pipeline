#!/usr/bin/env python3
"""Gera um conjunto de dados 100% sintético (TLD reservado .example) que reproduz
os casos que o pipeline precisa tratar. Nenhum dado de programa real.

  acme.example        raiz principal
  acme-docs.example   raiz com DNS curinga atrás de CDN (CNAME fixo, IPs que mudam)
  notas.acme.example  curinga HTTP: 30 subdomínios com o mesmo 302
  *-dev / *staging*   sem bounty
  intra-*             só IP privado
  velho-*             CNAME pendurado (sem A)
  sumiu-*             NXDOMAIN com A (resolvedor "ajudando")
"""
import json
import random
from pathlib import Path

random.seed(7)
AQUI = Path(__file__).parent
E = AQUI / "entrada"
E.mkdir(exist_ok=True)

(E / "raizes.txt").write_text("acme.example\nacme-docs.example\n")
(E / "proprios.txt").write_text("# infraestrutura do alvo fora das raízes de escopo\nacme-dns.example\n")
(E / "fora_de_escopo.txt").write_text(
    "# exclusões do programa\nsuporte.acme.example\n*.legado.acme.example\n"
    "blog.acme.example (só crítico, ex. RCE)\n*dev* / *staging* (sem bounty)\n")

TS = "2026-01-10T12:00:00.000000000-03:00"
cdn = lambda: [f"198.51.100.{random.randint(1, 254)}" for _ in range(4)]
dns, http, nomes = [], [], []


def d(host, a=None, cname=None, status="NOERROR"):
    nomes.append(host)
    r = {"host": host, "status_code": status, "timestamp": TS}
    if a: r["a"] = a
    if cname: r["cname"] = cname
    dns.append(r)


def h(host, status, srv, tech, title="", loc="", tam=1200, ip="203.0.113.10", cname=None):
    r = {"timestamp": TS, "port": "443", "url": f"https://{host}", "input": host, "scheme": "https",
         "host": host, "host_ip": ip, "a": [ip], "status_code": status, "webserver": srv,
         "tech": tech, "content_length": tam, "failed": False}
    if title: r["title"] = title
    if loc: r["location"] = loc
    if cname: r["cname"] = [cname]
    http.append(r)


# aplicações reais
for sub, st, srv, tech, title in [
    ("www", 200, "envoy", ["Envoy", "HSTS"], "Acme"),
    ("app", 200, "envoy", ["Envoy", "HSTS", "React"], "Acme App"),
    ("api", 404, "envoy", ["Envoy"], ""),
    ("status", 200, "AtlassianEdge", ["Atlassian Statuspage"], "Acme Status"),
    ("ajuda", 200, "cloudflare", ["Cloudflare"], "Central de ajuda"),
    ("arquivos", 403, "AmazonS3", ["Amazon S3", "Amazon Web Services"], ""),
    ("formularios", 200, "AmazonS3", ["Amazon S3", "Amazon CloudFront"], "Frame interno"),
    ("blog", 200, "Apache", ["Apache HTTP Server"], "Blog"),
]:
    d(f"{sub}.acme.example", ["203.0.113.10"])
    h(f"{sub}.acme.example", st, srv, tech, title)

# curinga HTTP: mesmo 302 para todos
for i in range(30):
    host = f"{random.getrandbits(40):x}.notas.acme.example"
    d(host, ["203.0.113.20"], ["borda.acme-dns.example"])
    h(host, 302, "nginx", ["Nginx"], loc="https://acme.example/notas", tam=154,
      ip="203.0.113.20", cname="borda.acme-dns.example")

# curinga DNS atrás de CDN: CNAME fixo, IPs diferentes a cada consulta
for i in range(25):
    d(f"cliente{i}.acme-docs.example", cdn(), ["d1abc.cdn-terceiro.example"])
d("acme-docs.example", ["203.0.113.30"])
h("acme-docs.example", 200, "cloudflare", ["Cloudflare"], "Docs")
d("painel.acme-docs.example", ["203.0.113.31"])  # próprio: outro CNAME/IP
h("painel.acme-docs.example", 200, "cloudflare", ["Cloudflare"], "Painel")

# sem bounty
for host in ["api-dev.acme.example", "staging.acme.example"]:
    d(host, ["203.0.113.40"])
# só IP privado
for host in ["intra-admin.acme.example", "intra-ldap.acme.example"]:
    d(host, ["10.20.30.40"])
# CNAMEs pendurados
d("velho-cdn.acme.example", cname=["dzzz.cdn-terceiro.example"])
d("velho-lb.acme.example", cname=["lb-123456.nuvem.example"])
# CNAME de terceiro que responde
d("eventos.acme.example", ["203.0.113.50"], ["eventos.saas-terceiro.example"])
h("eventos.acme.example", 404, "Vercel", ["Vercel"], tam=0, ip="203.0.113.50", cname="eventos.saas-terceiro.example")
# NXDOMAIN com A
d("sumiu-1.acme.example", ["192.0.2.1"], status="NXDOMAIN")
# fora de escopo / fora das raízes (só aparecem na coleta passiva)
nomes += ["suporte.acme.example", "x.legado.acme.example", "acme.example.login-seguro.example"]

(E / "subs_brutos.txt").write_text("\n".join(sorted(set(nomes))) + "\n")
(E / "dnsx.jsonl").write_text("".join(json.dumps(r) + "\n" for r in dns))
(E / "curinga_sondas.jsonl").write_text(json.dumps(
    {"host": "f00ba4-naoexiste.acme-docs.example", "status_code": "NOERROR",
     "a": cdn(), "cname": ["d1abc.cdn-terceiro.example"]}) + "\n")
(E / "httpx.jsonl").write_text("".join(json.dumps(r) + "\n" for r in http))
print(f"nomes={len(set(nomes))} dns={len(dns)} http={len(http)} -> {E}")
