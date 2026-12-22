#!/usr/bin/env python3
"""Alvo de laboratório: vários servidores HTTPS em 127.0.0.1 que registram CADA requisição.

É a fonte de verdade do teste: conta o que realmente chegou, independentemente do
que a ferramenta diz no -stats ou no trace.

Uso: servidor_contador.py --portas 18001-18030 --log servidor.jsonl [--cert lab.pem]

Comportamento por porta, para imitar alvos reais:
  porta % 3 == 0 -> "/" responde 302 para "/inicio" (200); demais caminhos 404
  porta % 3 == 1 -> tudo 404
  porta % 3 == 2 -> "/" responde 200; demais caminhos 404
"""
import argparse
import json
import os
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCK = threading.Lock()
LOG = None


def registrar(d):
    with LOCK:
        LOG.write(json.dumps(d) + "\n")
        LOG.flush()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "lab-contador"

    def log_message(self, *a):  # silencia o log padrão no stderr
        pass

    def _responder(self):
        porta = self.server.server_address[1]
        registrar({
            "ts": time.time(),
            "porta": porta,
            "metodo": self.command,
            "caminho": self.path,
            "ua": self.headers.get("User-Agent", ""),
            "cabecalhos_extra": sorted(k for k in self.headers.keys()
                                       if k.lower().startswith("x-")),
        })
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        tipo = porta % 3
        if tipo == 0 and self.path == "/":
            self._enviar(302, b"", {"Location": "/inicio"})
        elif (tipo == 0 and self.path == "/inicio") or (tipo == 2 and self.path == "/"):
            self._enviar(200, b"<html><title>lab</title><body>ok</body></html>")
        else:
            self._enviar(404, b"not found")

    def _enviar(self, codigo, corpo, extra=None):
        self.send_response(codigo)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(corpo)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(corpo)

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_PATCH = _responder


def garantir_cert(caminho):
    if os.path.exists(caminho):
        return
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", caminho, "-out", caminho, "-days", "30",
                    "-subj", "/CN=127.0.0.1"], check=True, capture_output=True)


def main():
    global LOG
    ap = argparse.ArgumentParser()
    ap.add_argument("--portas", default="18001-18030")
    ap.add_argument("--log", default="servidor.jsonl")
    ap.add_argument("--cert", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "lab.pem"))
    a = ap.parse_args()

    ini, fim = (int(x) for x in a.portas.split("-"))
    garantir_cert(a.cert)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(a.cert)
    LOG = open(a.log, "a")

    for p in range(ini, fim + 1):
        srv = ThreadingHTTPServer(("127.0.0.1", p), Handler)  # só loopback
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"[i] {fim - ini + 1} servidores HTTPS em 127.0.0.1:{ini}-{fim}; log em {a.log}", file=sys.stderr)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
