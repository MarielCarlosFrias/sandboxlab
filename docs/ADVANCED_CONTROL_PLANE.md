# Control plane avançado

A aplicação FastAPI existente continua a correr apenas em `127.0.0.1` e
exige `X-API-Token` ou `Authorization: Bearer`. O token é criado com
permissões restritas. As rotas abaixo não iniciam código hostil sem um pedido
explícito.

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
expiração, scope vinculado, consumo atómico e auditoria hash-chain. O manager
da API é por processo; após restart, pedidos antigos não são aceites
implicitamente.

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
uma hora repetida é usada. Não há worker de entrega automática nesta etapa.

## Goals e subagentes

- Goals: `POST /goals`, `GET`, `pause`, `resume`, `round`, `block`
  e `complete`. Revisões são otimistas; bloqueio exige três rondas consecutivas
  com a mesma razão concreta.
- Subagentes: `GET/POST /agents`, mensagens, consulta e cancelamento
  recursivo. A árvore valida nomes, cria diretórios de trabalho isolados e
  fornece eventos de cancelamento. Não chama um LLM nem executa ferramentas por
  si própria; isso é responsabilidade de um worker explícito.

## Consola e artefactos

`/web` serve HTML/JS/CSS locais. Jobs, eventos, cancelamento e artefactos
exigem o mesmo token. A consola aplica CSP, `X-Content-Type-Options`,
`Referrer-Policy` e insere output como texto, nunca HTML executável. Uploads
são streaming com limites; downloads verificam SHA-256 e não expõem caminhos do
host.

## Limites verificados nesta máquina

- Suite global: **515 testes passados e 3 skips** após as integrações.
- Kernel minimalista: selftest 12/12, Python/bundle reais, memória de pico
  observada cerca de 80 MB.
- Benchmark VM: `p95=1836,8 ms`; a meta de 1500 ms continua pendente.
- Probe real: `platform=linux`, `podman=false`, `wsl2=false`, `whpx=false`.
  Não existe validação Windows/WSL/WHPX nem Podman rootless nesta máquina.
  Essas plataformas permanecem não validadas, não simuladas.
- `minisign 0.12` real instalado em cache local; `.deb` validado por SHA-256.
  Assinatura/verificação real e rejeição de adulteração passaram. O executável
  pode ser escolhido com `SANDBOXLAB_MINISIGN`.
- Warm-pool real opt-in: `vm_warm_acquire.p95=0,025 ms`, `pool_boot_ms=1782`;
  o benchmark frio continua separado e acima de 1500 ms.
