# Control plane avançado

A aplicação FastAPI existente continua a correr apenas em `127.0.0.1` e
exige `X-API-Token` ou `Authorization: Bearer`. O token é criado com
permissões restritas. As rotas abaixo não iniciam código hostil sem um pedido
explícito.

## CLI de utilização

Além de `run`, `vm`, `api`, `mcp` e `gui`, a CLI expõe:

- `doctor`: capacidades reais, imagem VM, minisign, Podman e próximos comandos.
- `guide`: ligação para `docs/USAGE.md` e primeiros comandos seguros.
- `jobs submit/list/show/cancel/events/audit/work`: submissão persistente e
  processamento explícito da fila com `work`.
- `policy evaluate/request/approve/consume/show/audit`: políticas e aprovações
  persistentes one-shot em `approvals.db`.
- `schedule create/list/pause/resume/delete/poll/run-once`: RRULE e entrega
  apenas a um destinatário explícito com `--agent`.
- `agents list/create/send/run/messages/cancel`: agentes persistentes e workers
  LLM opt-in. `agents run --llm` exige `SANDBOXLAB_LLM_ENDPOINT` e
  `SANDBOXLAB_LLM_MODEL`; nenhum fornecedor é escolhido implicitamente.

A CLI e a API partilham `agents/registry.json`. `schedule run-once` usa o
mesmo destinatário persistente. O serviço duradouro com reutilização de VMs e
entrega em background deve ser executado pela API, não por uma CLI isolada.

## Jobs

- `POST /jobs`: persiste um job `queued`; o runner reclama-o atomicamente.
- `GET /jobs/{id}`: estado e resultado, quando disponível.
- `POST /jobs/{id}/cancel`: cancelamento cooperativo e transição auditada.
- `GET /jobs/{id}/events`: eventos de transição.
- `POST /run` continua síncrono e não cria um job implícito.

O SQLite usa WAL, transições válidas, quotas/backpressure, recuperação de jobs
`running` após crash e cadeia de auditoria. Um processo que desaparece deixa a
linha durável para recuperação; não é apresentado como cancelamento real.

## Políticas e aprovações

- `POST /policy/evaluate`: devolve `allow`, `ask` ou `deny`.
- `POST /policy/approvals`: cria um pedido pendente para uma ação/scope.
- `GET /policy/approvals/{id}`: consulta o estado.
- `POST /policy/approvals/{id}/approve`: aprovação explícita.
- `POST /policy/approvals/{id}/consume`: consome uma única vez.

As regras são fail-closed: desconhecido é `deny`, `deny > ask > allow`, e
caminhos são canonicalizados com proteção contra `..`, escapes e symlinks.
A aprovação não altera a política nem permite uma ação `deny`. Tokens têm
expiração, scope vinculado, consumo atómico e auditoria hash-chain. A API usa
`PersistentApprovalManager` com SQLite WAL e `BEGIN IMMEDIATE`; pedidos,
aprovações e consumos sobrevivem a restart e não podem ser repetidos. O SDK
continua a permitir memória explícita para testes.

## Scheduler

- `POST /schedule`, `GET /schedule`, `GET /schedule/{id}`.
- `POST /schedule/poll`: devolve apenas a última ocorrência perdida de cada
  tarefa devida.
- `POST /schedule/{id}/acknowledge`: reconhece explicitamente a ocorrência e
  calcula a seguinte.
- `pause`, `resume` e `DELETE` controlam o ciclo de vida.

O motor aceita DTSTART UTC ou TZID IANA e RRULE com intervalos, COUNT/UNTIL,
BYHOUR/BYMINUTE/BYSECOND/BYDAY/BYMONTHDAY/BYWEEKNO/BYYEARDAY/BYSETPOS. Hora
local é preservada, horas inexistentes são ignoradas e a primeira ocorrência de
uma hora repetida é usada. `SchedulerService` adiciona `run_once` e uma thread
opt-in com handlers explícitos, retries/backoff, idempotency key e dead-letter.
A entrega padrão é at-least-once; não se promete exactly-once após crash.
`TransactionalSchedulerService` suporta exactly-once apenas para handlers que
aceitam `(sqlite3.Connection, DeliveryContext)` e fazem todos os efeitos na
mesma transação SQLite: efeitos, resultado e ack fazem commit juntos. Efeitos
externos continuam fora dessa garantia e usam idempotency key. Os endpoints
`/schedule/service`, `start`, `stop`, `run-once` e `/schedule/deliveries`
expoem o serviço sem o iniciar automaticamente.

## Goals e subagentes

- Goals: `POST /goals`, `GET`, `pause`, `resume`, `round`, `block`
  e `complete`. Revisões são otimistas; bloqueio exige três rondas consecutivas
  com a mesma razão concreta.
- Subagentes: `GET/POST /agents`, mensagens, consulta e cancelamento
  recursivo. A árvore valida nomes, cria diretórios de trabalho isolados e
  fornece eventos de cancelamento. Workers explícitos recebem o objeto
  `Subagent`, guardam resultado/erro e terminam a ronda; política opcional
  controla DELEGATE/EXECUTE. Não há chamada LLM ou ferramenta implícita.

## Consola e artefactos

`/web` serve HTML/JS/CSS locais com separadores Executar, Jobs, Políticas,
Scheduler, Agentes e Sistema. Jobs, eventos, cancelamento, políticas,
scheduler, subagentes, selftest, benchmarks e artefactos exigem o mesmo token.
`/system/doctor`, `/system/selftest`, `/system/benchmark` e `/policy/audit`
suportam essas áreas. A consola aplica CSP, `X-Content-Type-Options`,
`Referrer-Policy` e insere output como texto, nunca HTML executável. Uploads
são streaming com limites; downloads verificam SHA-256 e não expõem caminhos do
host.

## Análise e quality gates

`runs compare` produz `sandboxlab.comparison/v1` com hashes de saída, diffs de
ficheiros, rede, syscalls, risco, isolamento e recursos. Truncamento/schema
divergente marca `incomplete`; `identical` exige pedido, comportamento e
cobertura completa, sem alegar reprodutibilidade. `runs verify` produz
`sandboxlab.verification/v1` com regras pós-hoc de exit, risco, rede, ficheiros,
syscalls, duração e memória. A API autenticada expõe `/runs/compare` e
`/runs/{id}/verify` apenas para run IDs. A GUI compara duas execuções em
background e apresenta o JSON em Resultado → Diagnóstico → Comparação.

## Limites verificados nesta máquina

- Pipeline global final: **750 testes passados e 6 skips**, wheel e sdist
  construídos com sucesso.
- Kernel minimalista: selftest 12/12, Python/bundle reais, memória de pico
  observada cerca de 80 MB.
- Benchmark VM oficial: boot frio `vm_boot.p95=392,1 ms` (meta 1500 ms cumprida)
  e warm-pool `vm_warm_acquire.p95<0,03 ms`.
- Probe inicial: `platform=linux`, `podman=false` global, `wsl2=false`,
  `whpx=false`. Podman rootless local foi depois validado com contentor real
  sem rede/capabilities. Windows/WSL/WHPX continua não validado.
- Adaptador LLM real OpenAI-compatible com política e testes HTTP locais;
  nenhum fornecedor externo foi contactado. Entrega transacional exactly-once
  disponível apenas para efeitos na mesma transação SQLite.
- Workflow CI multi-plataforma e script local reproduzível; sem remote Git
  configurado, portanto sem alegação de execução remota.
- `minisign 0.12` real instalado em cache local; `.deb` validado por SHA-256.
  Assinatura/verificação real e rejeição de adulteração passaram. O executável
  pode ser escolhido com `SANDBOXLAB_MINISIGN`.
- Warm-pool real opt-in: `vm_warm_acquire.p95=0,025 ms`; benchmark frio
  oficial `vm_boot.p95=392,1 ms`, com todas as métricas dentro das metas.
  O guest usa época sintética por `sandboxlab_no_rtc=1`; o host mantém os
  timestamps dos relatórios.
