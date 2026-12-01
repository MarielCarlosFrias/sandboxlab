# Adaptador LLM real configurável

`src/sandboxlab/core/llm_worker.py` implementa um cliente OpenAI-compatible
com `urllib`, sem dependências externas. Só faz chamadas quando o utilizador
configura explicitamente endpoint/modelo ou as variáveis:

- `SANDBOXLAB_LLM_BASE_URL`
- `SANDBOXLAB_LLM_API_KEY` (opcional)
- `SANDBOXLAB_LLM_MODEL`

O adaptador valida JSON, limita resposta, recusa redirects, aplica timeout e
falha fechado em erros HTTP, timeout ou resposta inválida. A política
`Action.NETWORK` é aplicada ao host/porta; `ASK` exige uma aprovação
one-shot explícita com o mesmo âmbito. `as_worker()` integra o adaptador num
`SubagentRegistry`, mantendo DELEGATE/EXECUTE no registo.

Os 29 testes usam um servidor HTTP local em `127.0.0.1`, não um fornecedor
externo. Cobrem sucesso, autenticação, respostas inválidas, erros, timeout,
limites, redirects, política e integração com aprovações. **Nenhum fornecedor
externo foi contactado ou validado.**
