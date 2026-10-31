#!/bin/sh
# Dentro da microVM: /work é a única área gravável (o agente cria-a e
# limpa-a em cada execução); /sandbox tem o programa e as entradas, só
# de leitura. Ver docs/HANDOFF.md.
echo "Ola da microVM"
echo "escrevi um ficheiro" > /work/dentro-da-vm.txt
ls /work
