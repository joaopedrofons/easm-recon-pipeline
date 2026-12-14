# Escopo: modelo

Preencha a partir da página do programa **antes** de rodar qualquer coisa. Os arquivos abaixo ficam em `escopo/`, que é ignorado pelo git.

## escopo/raizes.txt
Uma raiz por linha. Só os curingas `*.dominio` que o programa lista como dentro do escopo.
```
acme.example
acme-docs.example
```

## escopo/fora_de_escopo.txt
- Host exato ou padrão com `*`: **excluído**.
- `host (anotação)`: **restrito**. Continua no escopo, mas a anotação vai para `subs_restritos.txt`.
- Linhas que não são host, como nomes de app ou `*dev* / *staging*`, são ignoradas pelo filtro. Use `PADROES_SEM_BOUNTY` no `alvo.conf` para elas.
```
suporte.acme.example
*.legado.acme.example
blog.acme.example (só crítico, ex. RCE)
*dev* / *staging* (sem bounty)
```

## escopo/proprios.txt (opcional)
Domínios de infraestrutura do alvo que não são raízes de escopo (por exemplo, o domínio dos CNAMEs internos). Um CNAME para eles não entra como "terceiro".

## escopo/cabecalhos.txt
Cabeçalhos que o programa exige para identificar o pesquisador:
```
X-Plataforma-Usuario: seu_usuario
```

## Checklist das regras
- [ ] Limite de automação (req/s): ____. `RPS` no `alvo.conf` fica abaixo dele, com folga.
- [ ] User-Agent exigido: ____
- [ ] Cabeçalhos exigidos: ____
- [ ] Contas de teste: como criar e qual domínio de e-mail usar
- [ ] O que não aceitam (ex.: takeover sem prova, relatórios de scanner sem verificação)
- [ ] Ambientes sem bounty (dev/staging)
