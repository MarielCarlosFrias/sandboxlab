# Comparação e verificação pós-execução

Estas funções transformam os relatórios em regressões verificáveis para CI,
agentes e revisão humana. **Não executam o programa novamente, não alteram o
isolamento e não declaram que um programa é seguro.**

## Comparar duas execuções

~~~bash
sandboxlab runs compare BASE_ID NEW_ID --json
sandboxlab runs compare ./base-report.json ./new-report.json --json

# Útil como gate: código 1 se não for identical ou estiver incompleta
sandboxlab runs compare BASE_ID NEW_ID --require-identical --json
~~~

A resposta `sandboxlab.comparison/v1` separa:

- `same_request`: pedido equivalente;
- `captured_behavior_equal`: exit, saída, ficheiros, rede, syscalls, risco,
  isolamento real, processos e pico de memória observados equivalentes;
- `complete`: não falta evidência por truncamento ou schema incompatível;
- `classification`: `identical`, `same_behavior`, `changed` ou `incomplete`;
- diferenças de SHA-256/tamanho dos ficheiros, stdout/stderr, rede e recursos.

Tempos, timestamps e consumo de recursos são apresentados separadamente; não se
confunde uma variação de duração com uma mudança de comportamento. Uma
comparação **não prova reprodutibilidade**: só compara as duas evidências
capturadas. `identical` exige pedido e comportamento iguais e evidência completa.

## Quality gates para CI e agentes

~~~bash
sandboxlab runs verify NEW_ID \
  --require-exit 0 \
  --max-risk low \
  --forbid-network \
  --forbid-file-changes \
  --forbid-blocked-syscalls \
  --max-duration-ms 5000 \
  --max-memory-mb 512 \
  --json
~~~

Também aceita um caminho para `report.json`. O resultado usa o schema
`sandboxlab.verification/v1`, com `ok`, uma lista de `checks` e `warnings`.
Cada check contém o esperado, o observado e uma explicação.

- Exit code 0: todas as regras passaram;
- exit code 1: pelo menos uma regra falhou ou não foi fornecida qualquer regra;
- erro de input: relatório inexistente/inválido ou regra inválida.

As regras são **pós-hoc**: não impediram a ação. `forbid_file_changes` cobre as
alterações observadas no diff do relatório, não qualquer escrita possível fora
desse âmbito. `forbid_network` cobre tentativas observadas, não uma prova
absoluta de ausência de comunicação.

## API autenticada

A API aceita apenas run IDs, nunca caminhos arbitrários do host:

~~~bash
curl -H "X-API-Token: $TOKEN" \
  "http://127.0.0.1:8765/runs/compare?left=BASE_ID&right=NEW_ID"

curl -X POST -H "X-API-Token: $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"require_exit":0,"max_risk":"low","forbid_network":true}' \
  "http://127.0.0.1:8765/runs/NEW_ID/verify"
~~~

`verify` devolve HTTP 200 com `ok=false` quando uma regra falha; regra inválida
usa HTTP 400 e relatório inexistente HTTP 404. Todos exigem o token da API.

## GUI desktop

No **Histórico**, selecione exatamente duas execuções com Ctrl/Shift e clique
**Comparar 2 execuções**. A análise corre fora da thread da interface e abre
**Resultado → Diagnóstico → Comparação**, onde pode copiar o JSON completo.
A primeira linha indica a classificação e se a evidência está completa.
