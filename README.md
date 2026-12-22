# easm-recon-pipeline

Pipeline de **reconhecimento de superfície de ataque externa (EASM)** para bug bounty: vai da coleta passiva de subdomínios até um inventário de ativos HTTP. Respeita o escopo e o **limite de taxa** do programa, e o limite é medido, não presumido.

O pipeline nasceu de um programa público real com curingas (`*.dominio`) e limite de 5 req/s para automação. Este repositório não contém nenhum dado daquele programa. O `exemplo/` é 100% sintético, no TLD reservado `.example`.

**Estudo de caso:** [`docs/ESTUDO_DE_CASO.md`](docs/ESTUDO_DE_CASO.md) traz o resultado do uso real em versão genérica: funil, triagem e a garantia do limite de taxa com proxy limitador.

```mermaid
flowchart LR
  A[subfinder<br>crt.sh<br>amass] -->|nomes| B[filtro de escopo]
  B --> C[separa dev/staging<br>p/ revisão]
  C --> D[dnsx]
  D --> E{classifica DNS}
  E -->|curinga por CNAME| X1[fora]
  E -->|só IP interno| X2[fora]
  E -->|NXDOMAIN com A| X3[fora]
  E -->|CNAME de terceiro| T[candidatos a takeover]
  E -->|resto| F[httpx via<br>proxy limitador]
  F --> G{pós-processa}
  G -->|curinga HTTP| X4[1 representante]
  G --> H[inventário.csv<br>tecnologias.csv<br>alvos p/ scanner]
```

## Uso

```bash
cp alvo.example.conf alvo.conf        # ajuste raízes, exclusões, UA, cabeçalhos, RPS
# veja SCOPE.example.md para montar escopo/raizes.txt e escopo/fora_de_escopo.txt

# limitador em outro terminal: o teto por segundo é garantido aqui, não no -rl da ferramenta
mitmdump -q --listen-host 127.0.0.1 -p 8899 -s ratelimit-lab/limitador.py \
  --set rps=3 --set connection_strategy=lazy --set log_taxa=saida/limitador.jsonl \
  --set hosts_permitidos=saida/exemplo/httpx_alvos.txt

./recon.sh alvo.conf               # todas as etapas
./recon.sh alvo.conf httpx         # uma etapa só
```

- **Retomável:** cada etapa pula se a saída já existe. Se a máquina reiniciar no meio, rode de novo.
- **Tráfego para o alvo:** só na etapa `httpx`. `passivo` consulta fontes de terceiros e `dns` consulta resolvedores públicos.
- Exemplo offline: `exemplo/roda_exemplo.sh`. Testes: `python3 -m pytest -q tests`.

| Etapa | Script | Saída principal |
|---|---|---|
| passivo | subfinder, crt.sh (com novas tentativas), amass 5 | `subs_brutos.txt` |
| escopo | `pipeline/filtro_escopo.py` | `subs_escopo.txt`, `subs_removidos.txt`, `subs_restritos.txt` |
| separa | `pipeline/separa_padroes.py` | `subs_principal.txt`, `subs_sem_bounty.txt` |
| dns | dnsx + `pipeline/classifica_dns.py` | `httpx_alvos.txt`, `dns_curinga.txt`, `cname_terceiros.tsv`… |
| httpx | httpx (`-rl`, `-t 1`, proxy) | `httpx.jsonl` |
| pos | `pipeline/pos_httpx.py` | `inventario.csv`, `tecnologias.csv`, `curinga_http.tsv`, `scanner_alvos*.txt` |

## Conformidade com o limite de taxa

- `ratelimit-lab/`: um servidor local que conta cada requisição, mais um **proxy limitador** (addon do mitmproxy) e a matriz de testes. Os resultados estão no [README do laboratório](ratelimit-lab/README.md).
- `conformidade/tlog_ts.py`: carimba a hora no `-trace-log` do nuclei. `conformidade/check_ratelimit.sh` lista os segundos acima do limite.
- O log do proxy (`limitador.jsonl`) é o registro oficial. Pelo que o laboratório mediu, o trace do nuclei é só um limite inferior.

## Problemas encontrados

Cada item abaixo custou tempo num alvo real e virou código ou regra neste repositório.

1. **crt.sh instável.** Ele dá timeout e devolve HTML de erro no lugar de JSON. O `recon.sh` faz até 4 tentativas com espera crescente, valida que a resposta é um array JSON e, se nada der certo, segue sem o crt.sh em vez de abortar.
2. **amass 5 mudou a interface.** O `enum` grava no banco local e não imprime os nomes. É preciso rodar `amass subs -names -d <dominio>` depois. Ele também pode rodar por muito tempo, então fica com `timeout`.
3. **Domínios de phishing nas fontes passivas.** Nomes como `marca.com.golpe.example` aparecem em logs de CT. O filtro de escopo exige `host == raiz` ou `host.endswith("." + raiz)`, e eles vão para `subs_removidos.txt` com o motivo.
4. **Exclusões com anotação.** "blog.x (só crítico)" é uma restrição, não uma exclusão. O host continua no escopo e vai para `subs_restritos.txt`, para não ser esquecido nos testes manuais.
5. **DNS curinga atrás de CDN.** Um domínio do programa tinha curinga apontando por CNAME para uma CDN. Os IPs mudavam a cada consulta, então o filtro por IP (como faz o `-wd` do dnsx) deixava passar mais de mil nomes "válidos". A solução foi resolver um rótulo aleatório por raiz e **filtrar pelo CNAME**. O IP só entra quando o curinga não tem CNAME. Além disso, subdomínios de clientes num produto multi-inquilino são conteúdo de terceiros: o foco é a plataforma.
6. **Curinga HTTP.** Centenas de subdomínios de um produto resolviam e existiam em CT, mas respondiam todos o mesmo redirecionamento. O `pos_httpx.py` agrupa por (domínio pai, status, Location, tamanho, servidor) e manda só um representante para o scanner. Isso economizou metade do limite de taxa.
7. **`ipaddress.is_private` mente para recon.** Ele marca as faixas de documentação (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) como privadas. O classificador usa uma lista explícita (RFC 1918, CGNAT, loopback, link-local, ULA).
8. **O limitador do nuclei não garante o teto por segundo.** Com `-rl 4 -c 1 -bs 1`, a média fica em ~2 req/s, mas, medido em laboratório, o pico numa janela de 1 s chega a 10: o `-rl` solta rajadas de 2 a 3 requisições com menos de 1 ms entre elas, e `-pc 1` não muda nada. A **sondagem httpx interna** (entrada sem `https://` e sem `-nh`) roda com concorrência 50, ignora o `-rl` e não aparece no trace. O trace também **omite os redirecionamentos seguidos**, e o `-stats` **conta a mais**. A correção é sempre passar URLs completas com `-nh` e mandar tudo por um proxy limitador com teto rígido.
9. **Conferência pelo lado errado.** Um "check OK" baseado no log da própria ferramenta não prova nada se a ferramenta tem fases que não passam pelo log. Só o contador do lado do servidor mostrou o que realmente saiu.

## Ética e escopo

Use só em programas que autorizam automação, dentro do escopo publicado e abaixo do limite de taxa. Resultados de scanner precisam de verificação humana antes de qualquer report. Takeover só vale se for comprovado conforme as regras do programa.

## Licença

MIT
