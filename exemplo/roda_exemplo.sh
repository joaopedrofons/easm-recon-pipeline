#!/usr/bin/env bash
# Roda as etapas offline do pipeline sobre os dados sintéticos. Nenhum tráfego de rede.
set -euo pipefail
cd "$(dirname "$0")"
P=../pipeline; E=entrada; S=saida
rm -rf "$S"; mkdir -p "$S"
python3 -I gera_exemplo.py
python3 -I $P/filtro_escopo.py  $E/raizes.txt $E/fora_de_escopo.txt $E/subs_brutos.txt $S
python3 -I $P/separa_padroes.py $S/subs_escopo.txt $S/subs_principal.txt $S/subs_sem_bounty.txt dev staging
# no recon.sh o dnsx só recebe subs_principal.txt; aqui simulamos isso filtrando o JSON sintético
python3 -I -c 'import json,sys; h=set(open(sys.argv[1]).read().split()); [print(l,end="") for l in open(sys.argv[2]) if json.loads(l)["host"] in h]' $S/subs_principal.txt $E/dnsx.jsonl > $S/dnsx.jsonl
python3 -I $P/classifica_dns.py $S/dnsx.jsonl $E/raizes.txt $E/curinga_sondas.jsonl $S $E/proprios.txt
python3 -I $P/pos_httpx.py      $E/httpx.jsonl $S --min-grupo 20
