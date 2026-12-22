import json
import subprocess
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "pipeline"))

import classifica_dns as cd  # noqa: E402
import pos_httpx as ph  # noqa: E402
import separa_padroes as sp  # noqa: E402


# ---------- escopo ----------
def test_filtro_escopo(tmp_path):
    (tmp_path / "r.txt").write_text("acme.example\n")
    (tmp_path / "x.txt").write_text(
        "suporte.acme.example\n*.legado.acme.example\nblog.acme.example (só crítico)\n*dev* / *staging*\n")
    (tmp_path / "in.txt").write_text(
        "www.acme.example\nsuporte.acme.example\na.legado.acme.example\nblog.acme.example\n"
        "acme.example.golpe.example\nnotacme.example\n")
    subprocess.run([sys.executable, RAIZ / "pipeline/filtro_escopo.py", tmp_path / "r.txt",
                    tmp_path / "x.txt", tmp_path / "in.txt", tmp_path], check=True, capture_output=True)
    escopo = (tmp_path / "subs_escopo.txt").read_text().split()
    assert escopo == ["www.acme.example", "blog.acme.example"]  # restrito continua, anotado
    assert "blog.acme.example" in (tmp_path / "subs_restritos.txt").read_text()
    removidos = (tmp_path / "subs_removidos.txt").read_text()
    assert "acme.example.golpe.example\tfora das raizes" in removidos  # domínio de phishing
    assert "notacme.example\tfora das raizes" in removidos           # sufixo sem ponto não vale


# ---------- sem bounty ----------
def test_separa_padroes():
    pad = ["dev", "staging"]
    assert sp.casa("api-dev.acme.example", pad)
    assert sp.casa("staging.acme.example", pad)
    assert sp.casa("devportal.acme.example", pad)       # parcial: por isso é revisão humana
    assert not sp.casa("www.acme.example", pad)
    assert not sp.casa("devacme.example", pad)           # nunca olha o domínio registrável


# ---------- DNS ----------
RAIZES = ["acme.example", "docs.example"]


def reg(host, a=None, cname=None, status="NOERROR"):
    r = {"host": host, "status_code": status}
    if a: r["a"] = a
    if cname: r["cname"] = cname
    return r


def test_curinga_por_cname_com_ip_rotativo():
    cur = {"docs.example": {"cnames": {"d1.cdn.example"}, "ips": {"198.51.100.1"}}}
    o = cd.classificar([reg("c1.docs.example", ["198.51.100.77"], ["d1.cdn.example"]),
                        reg("painel.docs.example", ["203.0.113.5"])], RAIZES, cur)
    assert o["curinga"] == [("c1.docs.example", "docs.example")]  # IP diferente, mesmo CNAME
    assert o["httpx"] == ["painel.docs.example"]
    assert o["terceiros"] == []                                    # curinga não é candidato a takeover


def test_curinga_sem_cname_usa_ip():
    cur = {"acme.example": {"cnames": set(), "ips": {"203.0.113.9"}}}
    o = cd.classificar([reg("x.acme.example", ["203.0.113.9"]),
                        reg("y.acme.example", ["203.0.113.8"])], RAIZES, cur)
    assert o["curinga"] == [("x.acme.example", "acme.example")]
    assert o["httpx"] == ["y.acme.example"]


def test_ip_interno_vs_documentacao():
    assert cd.so_privados(["10.1.2.3", "192.168.0.1"])
    assert not cd.so_privados(["10.1.2.3", "203.0.113.1"])
    assert not cd.so_privados(["203.0.113.1"])    # ipaddress.is_private diria True
    assert not cd.so_privados([])
    o = cd.classificar([reg("intra.acme.example", ["10.0.0.1"])], RAIZES, {})
    assert o["internos"] == [("intra.acme.example", "10.0.0.1")] and o["httpx"] == []


def test_cname_pendurado_e_proprios():
    o = cd.classificar([
        reg("velho.acme.example", cname=["lb-1.nuvem.example"]),
        reg("app.acme.example", ["203.0.113.2"], ["borda.acme-dns.example"]),
        reg("sumiu.acme.example", ["192.0.2.1"], status="NXDOMAIN"),
    ], RAIZES, {}, proprios=["acme-dns.example"])
    assert o["terceiros"] == [("velho.acme.example", "lb-1.nuvem.example", "SEM_A")]
    assert o["nxdomain_a"] == ["sumiu.acme.example"]
    assert o["httpx"] == ["app.acme.example"]


# ---------- HTTP ----------
def test_curinga_http():
    regs = [{"host": f"h{i}.notas.acme.example", "status_code": 302, "location": "/notas",
             "content_length": 154, "webserver": "nginx"} for i in range(25)]
    regs.append({"host": "www.acme.example", "status_code": 200, "content_length": 900, "webserver": "envoy"})
    g = ph.grupos_curinga(regs, 20)
    assert len(g) == 1 and len(next(iter(g.values()))) == 25
    assert ph.grupos_curinga(regs, 30) == {}


# ---------- laboratório ----------
def test_analisa_janela_deslizante(tmp_path):
    # 3 no fim de um segundo + 3 no começo do seguinte: calendário diz 3, janela diz 6
    ts = [100.7, 100.8, 100.9, 101.0, 101.1, 101.2]
    log = tmp_path / "s.jsonl"
    log.write_text("".join(json.dumps({"ts": t, "porta": 1}) + "\n" for t in ts))
    out = subprocess.run([sys.executable, RAIZ / "ratelimit-lab/analisa.py", log, "--limite", "5"],
                         check=True, capture_output=True, text=True).stdout
    r = json.loads(out)
    assert r["pico_seg_calendario"] == 3
    assert r["pico_janela_1s"] == 6
    assert r["segs_acima_limite"] == 0
