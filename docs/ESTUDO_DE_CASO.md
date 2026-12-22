# Estudo de caso: recon de superfície externa num programa de bug bounty com limite de taxa

> Versão genérica de um trabalho real feito em dezembro de 2026 num programa público de bug bounty.
> Nomes, domínios, IPs e qualquer detalhe que identifique o alvo foram removidos, como exigem as regras do programa.
> Os números foram arredondados.

## Contexto

| | |
|---|---|
| Alvo | empresa de software, vários domínios raiz com curinga (`*.dominio`) |
| Regras | automação limitada a **5 req/s no total**, UA e cabeçalho de identificação obrigatórios, dev/staging sem bounty |
| Objetivo | mapear a superfície exposta, separar o que importa e rodar scanners **sem violar o limite** |
| Ferramentas | subfinder, crt.sh, amass, dnsx, httpx, nuclei, mitmproxy, Caido, Python |

## Resultado em números

| Etapa | Qtde |
|---|---:|
| Subdomínios coletados (passivo) | ~10.500 |
| Respostas DNS | ~3.300 |
| Hosts respondendo HTTP | ~1.300 |
| └ um único serviço com curinga HTTP | ~700 (testado uma vez só) |
| Alvos de scanner (takeover) | ~620 |
| Alvos de scanner (exposição), status 200 | 36 |
| Requisições do scan de exposição | ~98.000 em ~11 h, **pico de 3 req/s** |
| Vulnerabilidades reportáveis | 0 |

Zero achados é um resultado comum num programa maduro. O valor do trabalho está no inventário, na triagem e no processo, que pode ser repetido e auditado.

## Metodologia

```
passivo (subfinder + crt.sh + amass)
  → filtro de escopo (curingas, exclusões, hosts com restrição)
  → separação de dev/staging (sem bounty)
  → dnsx
  → filtros: curinga DNS por CNAME, NXDOMAIN-com-A, hosts só com IP privado
  → httpx (≤ 3 req/s) → inventário CSV com tecnologias
  → nuclei: takeover
  → laboratório de limite de taxa (127.0.0.1)
  → nuclei: exposure, pelo proxy limitador
  → triagem manual dos candidatos (proxy de interceptação)
```

## O que a triagem ensinou

1. **DNS curinga atrás de CDN:** o IP muda a cada consulta, então filtrar por IP não funciona. O filtro certo é pelo **CNAME** (~1.700 nomes separados assim).
2. **Curinga HTTP é diferente de curinga DNS:** ~700 nomes existiam em fontes passivas e resolviam, mas todos devolviam o mesmo redirect. Testar um basta.
3. **CNAME pendurado nem sempre dá takeover:** ELB, RDS e CloudFront usam nomes aleatórios ou fixos por conta, então não dá para recriar o mesmo nome. Num 404 da Vercel, o que decide é o cabeçalho `x-vercel-error: DEPLOYMENT_NOT_FOUND`, não o status.
4. **Hosts só com IP privado** (~80) mostram como a rede interna se organiza, mas sozinhos não têm impacto. Eles ficam no inventário e não viram report.
5. **Plataformas de terceiros** (páginas de status, CMS de marketing, automação de e-mail) saíram do scan. Um achado nelas seria do fornecedor, e o scan geraria tráfego em infraestrutura alheia.

## Garantindo o limite de taxa

O limite do programa vale por segundo, não pela média. Por isso o comportamento do nuclei foi **medido num laboratório local** (servidores HTTPS em 127.0.0.1 que contam cada requisição recebida):
- O `-rl` do nuclei controla a média, mas **solta rajadas** de 2 a 3 requisições com menos de 1 ms entre elas. Templates com vários caminhos, rodando em paralelo contra vários hosts, somam requisições no mesmo segundo.
- `-pc 1` não muda nada.
- Com hosts sem esquema e sem `-nh`, a **sondagem httpx interna** do nuclei roda com concorrência 50 e ignora o `-rl`.
- O `-stats` **conta a mais** (+57%) e o `-trace-log` **não registra redirects seguidos**. Medir pelo lado da ferramenta não basta.

**Solução:** toda automação passa por um **proxy limitador** (addon do mitmproxy) que:
- libera no máximo N req/s, com margem, para o teto valer em **qualquer janela de 1 s**;
- injeta os cabeçalhos obrigatórios do programa;
- barra hosts fora de uma lista permitida, inclusive quando um redirect leva para fora do escopo;
- registra cada requisição em JSONL, que vira **o registro oficial de conformidade**;
- falha fechado: se o proxy cai, o scanner para e não volta a mandar direto.

| Configuração (laboratório) | Pico em janela de 1 s |
|---|---:|
| `-rl 4 -c 1 -bs 1` | 10 |
| `-rl 2 -c 1 -bs 1 -pc 1` | 6 |
| proxy 3 req/s + `-rl 3` | **3** |
| proxy 3 req/s + nuclei solto (`-rl 50 -c 10`) | **3** |

No scan de exposição (~98 mil requisições), o pico ficou em **3 req/s do início ao fim**.

**Outro problema resolvido no caminho:** com `-c 1`, o nuclei **travava** depois de templates que falham com "unresolved variables" (precisam de credenciais). O único worker ficava preso e a fila parava. A solução foi excluir esses templates e subir para `-c 5`. O teto continua garantido pelo proxy, não pela ferramenta.

## Lições

- **O limite de taxa vale para o tráfego total**, somando todos os hosts. Navegação manual em paralelo também entra na conta.
- **Meça do lado do servidor.** Contadores da ferramenta mentem para os dois lados.
- **Teto rígido por fora da ferramenta** (proxy) é mais confiável que flags de cada scanner.
- **Guarde o log do proxy** como prova de conformidade de cada scan.
- **Resultado de scanner não é achado.** Cada candidato passa por verificação manual antes de virar report.

## Código

O pipeline, o laboratório de limite de taxa e o proxy limitador estão neste repositório: `recon.sh`, `pipeline/`, `ratelimit-lab/` e `conformidade/`.
