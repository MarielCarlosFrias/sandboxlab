# Relatório — Schema 1.0 (contrato estável)

JSON versionado (`schema_version: "1.0"`), validado por pydantic
(`src/sandboxlab/core/models.py`). **Nunca remover nem renomear campos**
numa mesma versão maior; adições retrocompatíveis são permitidas.

## Campos

| Campo | Tipo | Descrição |
| --- | --- | --- |
| `schema_version` | str | "1.0" |
| `run_id` | str | Identificador único da execução |
| `started_at` | str | ISO-8601 UTC |
| `duration_ms` | int | Duração total medida |
| `request` | obj | `{binary, args, profile}` |
| `isolation` | obj | `{level (0–4), backend, notes[]}` — nível REAL usado |
| `result` | obj | `{exit_code, signal, timed_out, killed_by_limit}` |
| `output` | obj | `{untrusted: true, stdout, stderr, truncated}` — **sempre não confiável** |
| `files` | obj | `{created[], modified[], deleted[], truncated}` — sha256 + tamanho |
| `network` | obj | `{mode, attempts[{destination, port, protocol, count}], unavailable_reason}` |
| `resources` | obj | `{peak_memory_mb, cpu_time_ms, wall_time_ms, processes}` — medidos |
| `syscalls_blocked` | list[str] | Syscalls que falharam (EPERM/EACCES/ENOSYS), agregadas `nome ×N` |
| `syscalls_trace` | list[obj] | Em `detail=full`, grupos `{name, args, result, errno, pid, count}` de TODAS as syscalls observadas |
| `syscalls_trace_truncated` | bool | Indica omissão de grupos ou corte de valores no trace agregado |
| `monitors_unavailable` | list[str] | Monitores que não correram + motivo (honesta degradação) |
| `risk` | obj | `{level: low\|medium\|high, reasons[]}` — **heurístico** |
| `warnings` | list[str] | Avisos (ex.: rede ativa) |
| `vm` | obj? | `{image_version, boot_ms}` — só em execuções microVM (§8.1) |
| `sandboxlab_exit_code` | int | Exit code do SandboxLab (0/2/3/4/5) |
| `error` | str? | Mensagem de erro quando aplicável |

## Garantias

1. **Não existe `safe: true`** — o risco é sempre heurístico com razões.
2. **`output.untrusted` é sempre `true`** — texto sanitizado (sem ANSI,
   sem controlo), truncado a `MAX_FIELD_CHARS` (200k).
3. **`network.attempts` agregadas por destino** (10 000 ligações = 1 entrada
   com `count`, §2.1.5).
4. **`timed_out`** só é verdadeiro quando o temporizador do SandboxLab
   disparou; **`killed_by_limit`** vem do cgroup (`oom_kill`) ou das
   rlimits — nunca deduzido de exit codes (§8.3.5).
5. **Níveis de detalhe**: `brief` (sem output, listas cortadas), `normal`,
   `full`; campos individuais com `--field`. No backend bwrap, `full` ativa
   `strace -f -e trace=%all` mesmo sem `profile.monitor_syscalls`; `light=true`
   desativa essa captura e regista a degradação em `monitors_unavailable`.

## Exemplo

```json
{
  "schema_version": "1.0",
  "run_id": "a1b2c3",
  "started_at": "2026-10-21T12:00:00+00:00",
  "duration_ms": 123,
  "request": {"binary": "/bin/echo", "args": ["ola"], "profile": "strict"},
  "isolation": {"level": 1, "backend": "bwrap", "notes": []},
  "result": {"exit_code": 0, "signal": null, "timed_out": false, "killed_by_limit": null},
  "output": {"untrusted": true, "stdout": "ola\n", "stderr": "", "truncated": false},
  "files": {"created": [], "modified": [], "deleted": [], "truncated": false},
  "network": {"mode": "none", "attempts": []},
  "resources": {"peak_memory_mb": 2.1, "cpu_time_ms": 1, "wall_time_ms": 123, "processes": 1},
  "syscalls_blocked": [],
  "syscalls_trace": [
    {"name": "write", "args": "1, \"ola\\n\", 4", "result": 4, "errno": null, "pid": 123, "count": 1}
  ],
  "syscalls_trace_truncated": false,
  "monitors_unavailable": [],
  "risk": {"level": "low", "reasons": ["sem sinais de comportamento hostil na superfície observada — isto não significa que seja seguro"]},
  "warnings": [],
  "vm": null,
  "sandboxlab_exit_code": 0,
  "error": null
}
```

## Adições (schema 1.0, campos novos — nunca removidos)

| Campo | Tipo | Significado |
| --- | --- | --- |
| `vm` | objeto/null | `{image_version, boot_ms}` — só nas execuções microVM (D19) |
| `files_accessed` | lista de texto | Ficheiros de dados que o programa abriu (observado via strace; requer `--monitor` ou um perfil com `monitor_syscalls`). Lista limitada a 400 entradas. |
| `files_accessed_truncated` | booleano | A lista de ficheiros foi truncada (há mais) |
| `syscalls_executed` | lista de texto | Syscalls perigosas que o programa EXECUTOU com sucesso (ex.: `unshare`) — executadas não é fuga, mas o relatório não as esconde (D36) |
| `syscalls_trace` | lista de objetos | Inventário integral agregado por `(name, errno)`; não substitui nem altera `syscalls_blocked`/`syscalls_executed` |
| `syscalls_trace_truncated` | booleano | `true` quando o limite de 512 grupos omitiu registos ou um valor representativo excedeu 1024 caracteres |

### Análise estática e explicação (`static`, `explanation`)

`static` é evidência recolhida **sem executar** o ficheiro: tipo
(PE/ELF/scripts), SHA-256, secções e entropia (PE), DLLs e imports
sensíveis, indicadores por padrões em scripts (persistência, execução
remota, evasão, roubo de credenciais, destrutivo, privilégio) e URLs/IPs
embutidos. `explanation` traduz a evidência da execução em frases simples
em português (ficheiros criados, destinos de rede, syscalls contidas,
tempo limite). Nenhum dos dois é um veredicto de segurança: ausência de
indicadores não prova que o programa é seguro. O mesmo bloco está
disponível sem executar nada via `sandboxlab analyze <ficheiro> --json`,
`POST /system/analyze` e o botão «Analisar (1 clique)» da GUI.

### Trace integral agregado

Cada registo de `syscalls_trace` contém `name`, `args`, `result`, `errno`,
`pid` e `count`. `count` é o número de chamadas no grupo `(name, errno)`;
`args`, `result` e `pid` descrevem apenas o **primeiro exemplo observado**, pelo
que a lista não é uma cronologia nem preserva os argumentos de cada chamada.
Chamadas ainda incompletas têm `result: null`; valores não numéricos do strace,
como `?` ou endereços hexadecimais, permanecem texto. `errno` é `null` nos
resultados sem erro.

O parser conserva no máximo 512 grupos e 1024 caracteres por valor
representativo, assinalando qualquer corte em `syscalls_trace_truncated`. O
strace também limita strings renderizadas a 256 bytes e pode usar as suas
próprias abreviaturas (`...`). Assim, `detail=full` significa todas as syscalls
capturáveis, não um dump ilimitado de memória ou argumentos. Se o strace não
estiver disponível, ou em `light=true`, a lista fica vazia e a razão é
declarada em `monitors_unavailable`; ausência de captura não é apresentada
como truncamento. Em builds do strace que rejeitam a grafia `%all`, é feito
um preflight benigno e usado `trace=all` (o equivalente integral); essa
substituição fica registada em `isolation.notes` e no comando de replay.
