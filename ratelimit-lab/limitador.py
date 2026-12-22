"""Addon do mitmproxy: limitador de taxa GLOBAL, que registra cada requisição liberada.

Qualquer ferramenta que aceite proxy (nuclei, ffuf, httpx, curl, Burp/Caido como
upstream) passa a respeitar um teto rígido por segundo, independentemente do que
o próprio -rl dela faz.

Uso:
  mitmdump -q --listen-host 127.0.0.1 -p 8899 -s limitador.py \\
      --set rps=3 --set log_taxa=limitador.jsonl \\
      --set connection_strategy=lazy \\
      [--set cabecalhos=cabecalhos.txt] [--set hosts_permitidos=hosts.txt]

Garantias:
  - Uma requisição por vez passa pela trava, com intervalo mínimo de 1/rps
    entre liberações, mais a margem (medido depois de cada liberação, então o
    atraso do agendador nunca encurta o intervalo seguinte). Com a margem, cabem
    no máximo ceil(rps) requisições em QUALQUER janela de 1 s, e não só no
    segundo de calendário.
  - connection_strategy=lazy: o mitmproxy só abre a conexão com o alvo quando
    a primeira requisição é liberada, e não no CONNECT. Nada sai antes da trava.
  - cabecalhos: arquivo com "Nome: valor" por linha, injetados em toda requisição
    (ex.: os cabeçalhos exigidos pelo programa).
  - hosts_permitidos: arquivo com um host por linha. Host fora da lista recebe
    403 do próprio proxy e não sai.
"""
import asyncio
import json
import time

from mitmproxy import ctx, http


class Limitador:
    def __init__(self):
        self.trava = asyncio.Lock()
        self.proxima = 0.0  # time.monotonic() da próxima liberação permitida
        self.log = None
        self.cabecalhos = []
        self.permitidos = None
        self.liberadas = 0
        self.bloqueadas = 0

    def load(self, loader):
        loader.add_option("rps", str, "3", "Teto de requisições por segundo (global; aceita decimal).")
        loader.add_option("margem", str, "0.05", "Folga somada ao intervalo (0.05 = +5%), para o teto valer em qualquer janela de 1 s.")
        loader.add_option("log_taxa", str, "limitador.jsonl", "Arquivo JSONL com cada requisição liberada.")
        loader.add_option("cabecalhos", str, "", "Arquivo 'Nome: valor' por linha, injetados em toda requisição.")
        loader.add_option("hosts_permitidos", str, "", "Arquivo com um host por linha; vazio = sem filtro.")

    def configure(self, updated):
        if "log_taxa" in updated or self.log is None:
            self.log = open(ctx.options.log_taxa, "a")
        if "cabecalhos" in updated and ctx.options.cabecalhos:
            self.cabecalhos = []
            for linha in open(ctx.options.cabecalhos):
                linha = linha.strip()
                if linha and not linha.startswith("#") and ":" in linha:
                    k, v = linha.split(":", 1)
                    self.cabecalhos.append((k.strip(), v.strip()))
        if "hosts_permitidos" in updated and ctx.options.hosts_permitidos:
            self.permitidos = {l.strip().lower() for l in open(ctx.options.hosts_permitidos)
                               if l.strip() and not l.startswith("#")}

    def _registrar(self, flow, evento, espera=0.0):
        self.log.write(json.dumps({
            "ts": time.time(), "evento": evento, "metodo": flow.request.method,
            "url": flow.request.pretty_url, "espera_s": round(espera, 3),
        }) + "\n")
        self.log.flush()

    async def request(self, flow: http.HTTPFlow):
        host = flow.request.pretty_host.lower()
        if self.permitidos is not None and host not in self.permitidos:
            self.bloqueadas += 1
            self._registrar(flow, "bloqueada_host")
            flow.response = http.Response.make(403, b"limitador: host fora da lista\n")
            return

        intervalo = (1.0 / float(ctx.options.rps)) * (1.0 + float(ctx.options.margem))
        async with self.trava:
            chegada = time.monotonic()
            espera = self.proxima - chegada
            if espera > 0:
                await asyncio.sleep(espera)
            self.proxima = time.monotonic() + intervalo
            self.liberadas += 1
            self._registrar(flow, "liberada", max(espera, 0.0))

        for k, v in self.cabecalhos:
            flow.request.headers[k] = v

    def done(self):
        ctx.log.info(f"limitador: {self.liberadas} liberadas, {self.bloqueadas} bloqueadas")


addons = [Limitador()]
