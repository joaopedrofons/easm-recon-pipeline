# Laboratório de limite de taxa

Programas de bug bounty limitam a automação (por exemplo, "no máximo 5 req/s"). Este laboratório mede **o que realmente chega ao servidor** quando um scanner roda com as flags de limite. Ele também traz um **proxy limitador** que garante o teto para qualquer ferramenta e registra cada requisição.

Tudo roda em `127.0.0.1`. Nenhum tráfego sai da máquina: o nuclei roda com `-ni` (sem OAST), `-duc` e `-pt http` (sem templates DNS).

## Por que existe

O limite de um programa vale por segundo, não pela média. Com `-rl 4 -c 1 -bs 1`, o nuclei mantém a média abaixo do teto, mas não se sabia se segurava o pico por segundo. Além disso, o log de conferência (o `-trace-log`) registrava só dois terços do que o `-stats` dizia ter enviado. Medir pelo lado da ferramenta não bastava.

## Peças

| Arquivo | Função |
|---|---|
| `servidor_contador.py` | N servidores HTTPS em 127.0.0.1 que gravam cada requisição (fonte de verdade). As portas imitam alvos reais: um terço responde 302, um terço 404 e um terço 200. |
| `limitador.py` | Addon do mitmproxy: teto global de N req/s (com margem, para valer em qualquer janela de 1 s), log JSONL de cada requisição liberada, injeção de cabeçalhos obrigatórios e lista de hosts permitidos. |
| `analisa.py` | Pico por segundo de calendário, pico em janela deslizante de 1 s, pico por host, rajadas (< 100 ms) e comparação servidor × `-stats` × trace. |
| `roda_lab.sh` | Roda a matriz de testes T1–T7. |

## Uso

```bash
./roda_lab.sh 30            # matriz completa, 30 alvos (~20 min)
./roda_lab.sh 3 T2 T5       # fumaça
```

Para usar o proxy num alvo real:
```bash
mitmdump -q --listen-host 127.0.0.1 -p 8899 -s limitador.py \
  --set rps=3 --set connection_strategy=lazy \
  --set log_taxa=limitador.jsonl \
  --set cabecalhos=cabecalhos.txt --set hosts_permitidos=escopo_hosts.txt
nuclei ... -proxy http://127.0.0.1:8899 -timeout 30
```
- `connection_strategy=lazy`: o proxy só abre a conexão com o alvo depois de liberar a primeira requisição.
- Sem `ssl_insecure` fora do laboratório. O nuclei não verifica o certificado do mitmproxy, mas o mitmproxy verifica o do alvo.
- Se o proxy cair, o nuclei aborta (`all proxies are dead`) e **não** volta a mandar direto. Ou seja, falha fechado.
- O log do limitador (`limitador.jsonl`) vira o registro oficial de conformidade.

## Resultados

Rodada de 2026-12-14: 30 alvos HTTPS locais e os templates `-tags takeover -s high,critical` (só HTTP). O servidor recebeu 400 requisições por rodada. Resumo em `resultados/resumo_2026-12-14.jsonl`.

| Teste | Flags do nuclei | Média | Pico/seg (calendário) | Pico em janela de 1 s | Seg. > 5 | Rajadas < 100 ms | Intervalo mín. |
|---|---|---:|---:|---:|---:|---:|---:|
| T1 | `-rl 4 -c 1 -bs 1` (= etapa real) | 4,5 | 6 | **10** | 8 | 310 | 0,4 ms |
| T2 | `-rl 2 -c 1 -bs 1` | 2,2 | 3 | **6** | 0 | 220 | 0,3 ms |
| T3 | `-rl 4 ... -pc 1` | 4,5 | 8 | **11** | 8 | 310 | 0,4 ms |
| T4 | `-rl 2 ... -pc 1` | 2,2 | 4 | **6** | 0 | 220 | 0,4 ms |
| **T5** | proxy 3 req/s + `-rl 3 -c 1 -bs 1 -pc 1` | 2,8 | **3** | **3** | 0 | **0** | 348 ms |
| **T6** | proxy 3 req/s + `-rl 50 -c 10 -bs 10` | 2,6 | **3** | **3** | 0 | **0** | 342 ms |
| T7 | `-rl 2 ... -pc 1`, **sem `-nh`** (hosts sem esquema) | 2,4 | **23** | **34** | 2 | 249 | 0,2 ms |

Contagens (iguais em T1–T5): **servidor 400 · `-stats` 630 · trace 360**.

### Conclusões
1. **O `-rl` do nuclei é um balde que deixa sair rajadas.** Com `-rl 2`, as requisições saem em pares e trios separados por menos de 1 ms. A média fica certa, mas a janela de 1 s chega a 6. Só `-rl` não garante o teto.
2. **`-pc 1` não muda nada** (T3 = T1, T4 = T2). As rajadas não vêm da concorrência de payloads.
3. **O trace não registra os redirecionamentos que o nuclei segue.** Os 40 `/inicio` que faltam (360 + 40 = 400) são exatamente isso. Em alvos com muitos 301/302, o check baseado no trace conta a menos.
4. **O `-stats` conta a mais** (630 contra 400 reais, +57%). Ele não serve como medida do que foi enviado.
5. **A sondagem httpx interna** (entrada sem esquema, sem `-nh`) mandou 30 requisições quase ao mesmo tempo (34 numa janela de 1 s), ignorando o `-rl` e fora do trace.
6. **O proxy limitador segura o teto em qualquer configuração**, inclusive com o nuclei solto (T6), sempre com intervalo ≥ 342 ms. O custo do T6: 42 erros de timeout (a fila passou de 60 s) e 21 requisições que o proxy liberou mas que não chegaram ao servidor (provavelmente o cliente já tinha desistido delas). Por isso, **deixe o `-rl` da ferramenta próximo do teto do proxy** (T5: 0 erros).
