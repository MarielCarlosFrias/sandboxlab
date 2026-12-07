# HANDOFF — Estado do SandboxLab para o próximo modelo de IA

## 0. Localização do projeto e do ambiente

| O quê | Onde |
| --- | --- |
| **Raiz do projeto** | `/home/theking1x/Harnerss Deepseek/sandboxlab` (⚠ o caminho tem um **espaço**) |
| Especificação v1.0 (com §§8.3–8.4) | `docs/ESPECIFICACAO.md` (cópia local do projeto) |
| Ambiente Python | `sandboxlab/.venv` (Python 3.14) — usar `.venv/bin/python`, `.venv/bin/pytest`, `.venv/bin/sandboxlab` |
| Instalação de desenvolvimento | `.venv/bin/pip install -e ".[dev,gui,api,mcp]"` (já feito nesta máquina) |
| Dados locais (relatórios, probe cache, VM, token API) | `~/.local/share/sandboxlab/` |
| Config do utilizador (perfis, `mcp.json`) | `~/.config/sandboxlab/` |
| Máquina de validação | `theking1x-ThinkCentre-E93`, Ubuntu, kernel `7.0.0-38-generic`, 4 GB RAM, 4 núcleos |
| Capacidades da máquina | bwrap funcional **no terminal do utilizador**; KVM **detetado**; `/boot/vmlinuz-*` só legível pelo root (usar `sudo chmod a+r` ou `SANDBOXLAB_VM_KERNEL`); `qemu-system-x86_64` e `gcc` instalados; busybox estático instalado; **podman não, docker sim** |
| Imagem microVM instalada | `~/.local/share/sandboxlab/vm/6.12.114/` (vmlinuz + initrd.img + image.json) |
| Kernel do guest (para reconstruir a imagem) | `~/.local/share/sandboxlab/kernels/6.12.114/{vmlinuz,config}` — sha256 `098abef31096310db140bae303323a3ad2b04356d0ae2e597e00122f062b57e9` |

Nota para agentes: dentro de sandboxes de agente o bwrap pode estar bloqueado
(nesta sessão esteve) — os testes `needs_bwrap` saltam-se sozinhos; a suite
completa é corrida pelo utilizador no terminal dele.

Data original: 2026-10-21 · última atualização factual: 2026-12-07
(paridade CLI/API/web/MCP, packaging do kernel mínimo e workflows
unificados; as contagens de testes nas secções seguintes são históricas
de cada sessão — a suite atual tem de ser corrida de novo para citar
números novos).
Especificação: «SandboxLab — Especificação técnica para implementação por IA»
v1.0 (com §§8.3–8.4). Este documento é o ponto de partida: lê-o ANTES de
escrever código. Contagens antigas são historial; a atualização final regista
o estado validado nesta revisão.

## 1. Regras de trabalho (obrigatórias — aprendidas à custa de erros)

1. Implementa **por fases** (spec §18) e não inventes fora do âmbito (§20).
2. **Falhar fechado**: isolamento abaixo do exigido = recusa (exit 3).
   Nunca degrades em silêncio; degradações vão para `monitors_unavailable`.
3. Texto visível em **português de Portugal**; código/comentários em inglês.
4. **Código sem teste não conta** como terminado.
5. Antes de pedir teste ao utilizador: `.venv/bin/ruff check src --select F`
   → zero erros.
6. Testes que precisam de bwrap: `@pytest.mark.needs_bwrap` (o conftest
   salta-os automaticamente quando o bwrap não funciona). **Quem corre a
   suite completa é o utilizador** no terminal dele:
   `.venv/bin/python -m pytest -q --tb=short -rf` — sem sudo, sem
   `grep`/`head`, e **nunca peças `danger-full-access`**.
7. Ao reportar: indica **sempre** passados/falhados/saltados. «Tudo verde»
   com integração saltada não é validação.
8. Caminhos podem ter **espaços**: sempre listas de argumentos + `pathlib`,
   nunca strings de shell.
9. Nunca executes como root; os testes nunca com sudo.
10. Já houve **degeneração de output** num modelo anterior (texto repetitivo
    que corrompeu ficheiros). Se uma escrita sair corrompida: apaga o
    ficheiro, reescreve, e confirma com `ruff` + import antes de continuar.
11. **Testa o caminho real, não só as funções puras**: 6 bugs da fase 9 só
    apareceram quando a microVM arrancou a sério (ver §3.1).

## 2. O que já está feito e COMO FOI validado

**Suite (sessão 2026-10-31): 189 passed, 20 skipped, 0 failed** com o
bwrap indisponível neste ambiente; noutra sessão, com bwrap funcional na
máquina do utilizador, correu **202 passed, 1 skipped, 0 failed** (aí os
20 `needs_bwrap` correram). `ruff check src --select F` zero nas duas.

| Fase | Entregue | Validação |
| --- | --- | --- |
| 1–5 MVP | core, probe+cache, backend bwrap (§8.3.1 raiz mínima, §8.3.2 camadas, §8.3.3 tipos, §8.3.4 json-status-fd, §8.3.5 killed_by_limit), monitores, relatório, suite de fuga | **159/159 nesta máquina** (inclui 15 de integração/fuga) |
| 6 MCP | 5 ferramentas + regras §13 (allowed_dirs, rede só autorizada, caps, untrusted_note); SDK 1.x e 2.x; handshake e2e testado | e2e stdio OK |
| 7 GUI | 4 ecrãs §15, QThreads (nunca bloqueia), modo leve visual + `light=True`, **bundle/pasta + ponto de entrada + argumentos + ficheiros de entrada**, **botão Cancelar + cronómetro**, stdout/stderr separadas em monoespaçado, copiar JSON | 11 testes offscreen |
| 8 | REST API (token 0600, 127.0.0.1, WS live + replay), `--light` no core, staging cache (hardlink+atomic rename+LRU), `--writable`/fs_writable_paths, **PyInstaller Linux construído** (`dist/sandboxlab` CLI e `dist/sandboxlab-gui` GUI), syscall observation via strace exterior, CI ubuntu+windows (+ jobs de build) | 30+ testes unitários |
| 9 microVM | `QemuVmBackend` (microvm/kvm, vsock **MMIO**), agente C (`vm/agent.c`, auto-testes ALL OK, estático ~890 KB), `vm/init.c`, **construção local da imagem** (kernel + busybox + initramfs cpio), protocolo v1 base64, **inputs_b64** (ficheiros de entrada por vsock), **execução REAL validada**, `vm selftest` (11 verificações), endurecimento do guest (D24–D29) | **execução real 6/6 vezes OK** (ver §3.1) |
| 10 Windows | WSL2+bwrap (distro dedicada, interop OFF), Windows Sandbox (.wsb rede/vGPU off, lock 1 instância), Job Objects (fraco, marcado), `wsl setup`, probe Windows, registria fail-closed | testes puros das partes puras; **nunca correu em Windows real** |

Decisões registadas: `docs/DECISIONS.md` (D1–D39). Contrato do relatório:
`docs/REPORT_SCHEMA.md` (schema 1.0, nunca remover/renomear campos).

## 3. O que foi corrigido nesta sessão (fase 9 — execução real)

### 3.1 Bugs reais encontrados ao arrancar a microVM a sério
Nenhum destes aparecia nos testes unitários; todos impediam a execução:

| Bug | Sintoma | Correção |
| --- | --- | --- |
| Ficheiro do initramfs com o nome errado | o QEMU arrancava sem initrd | `initrd_path()` aceita `initrd.img` **e** `initrd` |
| `microvm` sem bus PCI | `No 'PCI' bus found for device 'vhost-vsock-pci'` | vsock por **virtio-mmio** (`vhost-vsock-device`) no microvm; PCI só no q35 (D24) |
| cpio sem trailer válido | `Initramfs unpacking failed: junk within compressed archive` | trailer `TRAILER!!!` com `namesize=11` (D26) |
| cpio sem diretórios | `Failed to execute /init (error -2)` — o kernel não cria os pais | entradas de diretório `bin`, `modules` (D26) |
| argv descodificado sem NUL final | `agent: nome de programa inseguro` | `argv_blob[argv_len] = 0` |
| fs_diff enviado em várias linhas | JSON inválido → o host descartava o diff | o evento é **uma** linha JSON (D26) |
| `run_id` com sufixo aleatório | `ValueError` em `int(run_id, 16)` — o CID nunca era calculado | `run_id_from_workdir()` |
| socket com timeout de 1 s no envio | `TimeoutError: timed out` em ~50% das execuções (programa de 1 MB) | timeout de I/O de 60 s + leitura do pedido **em blocos** no guest |

### 3.2 Validação real (evidência)

```
$ .venv/bin/sandboxlab vm selftest
imagem: 6.12.114  arranque: 3842 ms
[OK  ] o programa correu dentro da microVM — marcador encontrado
[OK  ] exit code 0 — exit_code=0
[OK  ] o sistema de ficheiros do host NÃO é visível — diretórios do host visíveis: nenhum
[OK  ] sem rede dentro da microVM — NET_CONNECTED=0
[OK  ] a pasta de trabalho é gravável — WRITE_OK=1
[OK  ] os ficheiros de entrada chegam ao programa — INPUT=SANDBOXLAB_INPUT_OK
[OK  ] as tentativas de fuga são contidas dentro da microVM — fugas: nenhuma
[OK  ] o diff de ficheiros volta da microVM — ficheiros criados: ['selftest.txt']
microVM OK: o isolamento verificado está de pé.
```

E pelo caminho normal do utilizador:

```
$ .venv/bin/sandboxlab run /tmp/hello --profile vm-paranoico --json
{ "schema_version": "1.0", "isolation": {"level": 0, "backend": "qemu-microvm"},
  "result": {"exit_code": 0}, "output": {"stdout": "OLA_DO_VM\n"}, ... }
```

### 3.3 Bundles (cópia) e cancelamento (D30/D31)
A GUI queixava-se de um programa Ren'Py que falhava dentro do sandbox
("RenPy platform files not found in: /sandbox/lib/py3-linux-x86_64"):
só o ficheiro do programa era copiado. Agora `binary` pode ser uma
**pasta**: é copiada inteira, o ponto de entrada é detetado (ou indicado
com `--entrypoint`) e o programa corre com o CWD na sua própria pasta
(`/work/<pasta>`) — encontra os dados e pode escrever lá (o diff mostra
as escritas). Validei com um jogo de teste: `GAME_START dir=/work/mygame`
+ leitura de `lib/data.txt` + `savegame.txt` no diff.
O cancelamento: `RunRequest.cancel_event` + botão **Cancelar** na GUI
(cronómetro incluído) — o bwrap passa a esperar em fatias de 0,2 s.

### 3.4 Pastas (bundles) com overlayfs + definições (D32/D33)
O limite de 512 MB bloqueou um jogo Ren'Py de 1,6 GB. Duas mudanças:
- **overlayfs**: a pasta é montada (`--overlay-src`), **sem cópia** — o
  programa lê os originais e as escritas caem na camada superior no host
  (é essa camada que o diff percorre). Capacidade nova no probe:
  `overlay_works`. Sem overlayfs → cópia (com o limite).
- **definições**: `max_bundle_bytes`, `max_timeout_s`, `max_memory_mb`,
  `max_output_bytes`, `max_input_files`, `default_profile`,
  `use_overlay_for_bundles`, `staging_cache`, `keep_runs` vivem em
  `<config_dir>/settings.json` e mudam-se por ficheiro, CLI
  (`settings --set`, `run --set`), MCP (`sandbox_settings`), API
  (`GET/POST /settings`) ou GUI (tabela no ecrã Sistema). Chave
  desconhecida → recusada (exit 2). O servidor MCP mantém a autoridade.
  **Na máquina do utilizador `max_bundle_bytes` ficou em 4 GB.**

### 3.5 bwrap setuid recusa o overlay (D34)
O `/usr/bin/bwrap` do Ubuntu é setuid e em modo setuid recusa
`--overlay-src` ("not permitted in setuid mode") → a pasta falhava com
exit 4 na sessão real do utilizador (no contentor do agente o bit
setuid é ignorado, por isso não apareceu aqui). O backend usa agora uma
**cópia privada sem o bit setuid** (modelo user-namespace) quando o
bwrap do sistema recusa o overlay; o probe testa as duas variantes
(`overlay_works`, `overlay_works_unprivileged`). Se nenhuma funcionar →
cópia da pasta (com o limite das definições).

### 3.6 A cache do probe não pode ser partilhada entre ambientes (D35)
A cache do probe é partilhada, mas as capacidades **mudam** entre o
contentor do agente (onde o bit setuid do bwrap é ignorado) e a sessão
real do utilizador (onde é honrado). A cache do contentor dizia
`overlay_works: true` → a sessão real usava o bwrap setuid → recusa do
`--overlay-src` → exit 4. A cache passou a ter uma **impressão digital**
do ambiente (uid/euid, `NoNewPrivs`, `uname`, caminho+modo+dono do
bwrap): se mudar, o probe corre de novo.

Cadeia de fallback do bundle (todas testadas):
1. bwrap do sistema aceita o overlay → **overlay** (sem cópia);
2. recusa → **cópia privada sem setuid** (user namespaces) → overlay;
3. a cópia também falha → **cópia da pasta** (limite das definições);
4. o overlay é recusado em execução → **retry com cópia** (o isolamento
   é o mesmo; só a preparação muda).

### 3.7 Observação, timeout e ecrã (D36–D38)
- **Timeout**: o sentinel `timeout_s == 30` ignorava um 30 s pedido
  (o perfil "build" com 300 s ganhava) → `timeout_s=None` significa
  "o perfil decide" e um valor pedido é sempre respeitado. Na GUI o
  campo é `0 = do perfil`.
- **Observação** (`--monitor`): o strace passa a traçar `openat`/
  `stat`/`readlink` → o relatório ganha `files_accessed` (os ficheiros
  de dados que o programa abriu), `syscalls_blocked` (as syscalls
  perigosas que FALHARAM = tentativas de fuga contidas) e
  `syscalls_executed` (as que passaram, ex.: `unshare`). A fronteira
  do log é o `execve` do programa (o strace também vê a preparação do
  bwrap como root).
- **Ecrã**: `--share-display` (opt-in) partilha o socket X11/Wayland e
  o cookie Xauthority → um jogo abre a janela. É uma enfraquecimento
  real: vai para as notas do relatório e o risco sobe para "médio".

### 3.8 Jogo gráfico dentro do sandbox: ecrã, GL e memória (D38/D39)
O jogo Ren'Py de 1,6 GB corre **até ao fim** dentro do sandbox
(`--share-display --memory 2500` → exit 0, 38 s, 728 MB de pico). O
caminho foi: display X11 partilhado (socket + cookie Xauthority) →
OpenGL em software (`LIBGL_ALWAYS_SOFTWARE=1`, `GALLIUM_DRIVER=llvmpipe`),
porque o sandbox não tem GPU e sem isso o cliente GLX morre com
`X_GLXCreateContext (BadValue)`; e memória suficiente (o limite
adaptativo de 1 GB dava `std::bad_alloc` — agora o relatório diz
explicitamente que o programa esgotou a memória). O som é opt-in à
separação (`--share-audio`, dá também o microfone).

### 3.9 Limite conhecido: o arranque não chega a 1,5 s
A meta da spec §8.1 é **< 1,5 s**; medimos **3,8–4,4 s** com um kernel
genérico (ACPI, som, rede, RTC). O kernel do guest é o ponto a mexer: um
kernel "microvm" magro (sem ACPI, `rtc=off`, `pic=off`, `pit=off`, só
virtio-mmio) arranca em ~0,3–0,5 s. Até lá, o relatório diz o valor real
(`vm.boot_ms`).

## 4. Erros que PODERÃO acontecer (por probabilidade/impacto)

### A. Windows (Fase 10) — código nunca executado em Windows real
- **Risco alto**: `wsl.exe` devolve saída em **UTF-16-LE** nalguns
  sub-comandos (`--list`) — já tratado em `cli/wsl.py`, mas QUALQUER novo
  parse de saída do wsl.exe tem de considerar isso.
- Caminhos Windows com espaços nos `.wsb`/LogonCommand — escapar SEMPRE.
- `win32job` estruturas (`JobObjectExtendedLimitInformation`) — campos por
  versão do pywin32; podem precisar de ajustes reais.
- `IsUserAnAdmin` via ctypes falla silenciosamente em contextos não-elevados.
- Ação: correr o CI `windows-latest` e corrigir por ordem de falha.
- **Nota nova**: o backend microVM em Windows usa `q35` + `vhost-vsock-pci`
  (o `microvm` não tem WHPX); o kernel do guest tem de ter vsock.

### B. microVM (Fase 9) — já executada, mas com limites
- O **kernel do host** desta máquina (7.0.0-38-generic) **não traz
  virtio-vsock** (nem builtin nem módulo: o Ubuntu não traz
  `virtio_vsock.ko`). Daí o kernel 6.12.114 usado na validação
  (`~/.local/share/sandboxlab/kernels/6.12.114/`), compilado no
  kernelbuilder.dev com `VSOCKETS=y`, `VIRTIO_VSOCKETS=y`,
  `VIRTIO_MMIO=y`, `VIRTIO_MMIO_CMDLINE_DEVICES=y`, sem módulos.
- `vm install --from-local` **falha fechado** se o kernel não tiver vsock e
  o `.config` for legível; se o `.config` não for legível (kernel
  descarregado), aceita e regista `"vsock": "unknown"` — o arranque falha
  de forma visível na consola do guest.
- ~~Disco de entradas com mtools~~ **CONCLUÍDO**: `vm/fatdisk.py` escreve a
  imagem VFAT16 em Python puro (determinístico, fail-closed); o guest monta
  `/dev/vda` read-only em `/inputs`. Sem mtools nem dosfstools; o fallback
  vsock (teto 8 MB) continua para quando o 9p está desligado e o disco não
  cabe.
- O `inputs_b64` entrega ficheiros até 8 MB no total; acima disso, erro
  claro (exit 4).
- A suite de fuga do bwrap (scripts Python) **não** corre na VM (não há
  Python no guest). O selftest usa um probe C com tentativas de fuga dentro
  do guest (`/dev/mem`, `/dev/kvm`, escrita em `/sandbox`, `mknod`, vsock
  para o host) — validação histórica: todas contidas. A integração
  `test_escape_vm.py` usa `/bin/sh` e probes C estáticos próprios; a sua
  execução real fica explícita na atualização final deste documento.
- `vhost_vsock` tem de estar carregado no host; se não estiver, o QEMU
  arranca mas o device vsock não funciona → o agente nunca responde
  (erro com a consola do guest).

### C. Linux/bwrap — validado, mas atenção a
- **Resolvido** (ver §3.7): o antigo sentinel `timeout_s == 30` já não existe.
  `timeout_s=None` significa «o perfil decide» e um valor explícito, incluindo
  30 s, é respeitado (limitado apenas pelo teto das definições).
- Probe cache pode ficar obsoleta se o utilizador mudar sysctl/bwrap
  (`probe --refresh` resolve; considerar TTL?). **Depois de instalar a
  imagem da VM é preciso `sandboxlab probe --refresh`** para o
  `vm_installed` ficar a `true`.
- Staging cache usa hardlinks (mesmo fs). Entre /tmp e data_dir pode dar
  EXDEV → já tem fallback de cópia ✓.
- strace exterior exige que o SandboxLab seja ascendente do processo
  (yama.ptrace_scope=1 ok — é o caso).

### D. Infra
- `api` WS: o core continua síncrono, mas `/runs/{id}/logs` acompanha os
  ficheiros de log durante a execução e envia eventos `done`; para execuções
  já terminadas mantém o **replay** pós-execução.
- PyInstaller: **resolvido nesta sessão** — há dois specs: `sandboxlab.spec`
  (CLI, sem PySide6, ~26 MB) e `sandboxlab-gui.spec` (GUI, ~80 MB). Ambos
  constroem no Windows (`dist\sandboxlab.exe`, `dist\sandboxlab-gui.exe`);
  o CI tem os jobs `build-linux` e `build-windows` que publicam os binários
  como artefactos. Wheel, sdist e ambos os specs incluem agora explicitamente
  `vm/agent.c` e `vm/init.c`.
- O projeto **já é um repositório Git** (ramo local `master` nesta máquina).
  O CI escuta push em `main` e `master`; isto descreve configuração, não uma
  execução CI verde. `.venv`, `build/`, `dist/`, caches e `*.egg-info` já
  estão em `.gitignore`.

## 5. O que FALTA implementar (por prioridade)

1. ~~Kernel de arranque rápido~~ **CONCLUÍDO**: kernel `minimal` 6.12.114 com
   boot frio oficial `vm_boot.p95=392,1 ms` (< 1500 ms) e warm-pool
   `vm_warm_acquire.p95<0,03 ms`. Ver docs/MINIMAL_KERNEL.md e
   docs/VM_WARM_POOL_DESIGN.md.
2. **Validação real da Fase 10 em Windows** (o utilizador fica com isto) —
   CI verde em windows-latest e (ideal) máquina Windows real. Aceitação
   §18-10: mesmo `--json` valida contra o schema; escapes contidos por
   backend; exit 3 sem backend. **Bundles no Windows já suportados**:
   Windows Sandbox mapeia a pasta read-only; WSL2 copia para a distro com
   limite. Falta a microVM em Windows (`q35` + `vhost-vsock-pci`).
3. ~~Repositório público de imagens~~ **PARCIALMENTE RESOLVIDO**:
   `vm install --url HTTPS --public-key CHAVE` descarrega por HTTPS com cap de
   tamanho, redirects só HTTPS e ativa só após minisign + SHA256SUMS com chave
   fixada (testado com servidor local). Falta publicar um URL oficial real
   (requer infra de alojamento própria; não inventar).
4. ~~Disco de entradas sem mtools~~ **CONCLUÍDO** (ver nota acima): FAT16 em
   Python puro, montado read-only em `/inputs` no guest.
5. **Syscalls de verdade (seccomp user-notify)** — hoje é observação via
   strace (D17); bloquear de fato com supervisor SECCOMP_USER_NOTIF e
   preencher `syscalls_blocked` com bloqueios reais.
6. ~~`--detail full`~~ **CONCLUÍDO**: `full` produz `syscalls_trace` agregado
   completo (incl. unfinished/resumed) com flag `syscalls_trace_truncated`.
7. ~~Podman rootless~~ **CONCLUÍDO localmente**: contentor real sem rede nem
   capabilities (docs/PODMAN_ACCEPTANCE.md); CI tem job dedicado com pull
   explícito de fixture.
8. ~~Warts menores~~ **CONCLUÍDOS**: o fingerprint do probe já inclui
   `uname` (kernel); `vm status` mostra kernel/perfil/vsock/9p/assinatura do
   manifest; `vm install`/`update` fazem refresh automático do probe;
   bundles suportados em Windows Sandbox (read-only) e WSL2 (cópia controlada).
9. **Fase 8/9 opcionais**: cache de snapshots com overlayfs para
   inicialização <1 s (hoje só staging cache); modo «leve» adicional.

O streaming live de logs, o sentinel do timeout e a inicialização do repo Git
foram retirados desta lista porque já estão implementados.

## 6. Como retomar (checklist do primeiro dia)

1. Lê a especificação (secções 0, 2, 8.1, 8.3, 8.4, 18) e este ficheiro.
2. `cd "/home/theking1x/Harnerss Deepseek/sandboxlab" && .venv/bin/python -m pytest -m "not needs_bwrap and not needs_vm" -q --tb=short -rA`
   → regista os números obtidos em vez de reutilizar as contagens históricas
   acima. `needs_bwrap`/`needs_vm` têm skips explícitos quando faltam
   capacidades; skips não contam como validação de integração.
3. Se mexeres na fase 9: `sandboxlab vm selftest` tem de dar 11/11 OK
   (reconstruir a imagem depois de mexer no agente C:
   `SANDBOXLAB_VM_KERNEL=~/.local/share/sandboxlab/kernels/6.12.114/vmlinuz
   SANDBOXLAB_VM_KERNEL_CONFIG=~/.local/share/sandboxlab/kernels/6.12.114/config
   .venv/bin/sandboxlab vm install --from-local`).
4. Escolhe UM item da secção 5, escreve testes primeiro (unitários puros
   quando possível), implementa, `ruff check src --select F`, e só no fim
   pede a suite completa ao utilizador.
5. Regista novas decisões em `docs/DECISIONS.md` (próxima entrada: D30).
6. NUNCA marques tarefas de validação como feitas sem evidência (output
   colado pelo utilizador conta como evidência).


---

## Atualização (sessão 2026-10-31) — análise e correções

Esta sessão começou com **6 falhas + 1 aviso do Qt** e terminou com
**0 falhas, 0 avisos**. Causas e correções (todas com decisão registada):

| # | Problema | Sintoma | Correção |
| --- | --- | --- | --- |
| 1 | Testes escreviam no data dir real sem isolamento | 6 falhas "Read-only file system" (vsock, streaming, observation) | fixture autouse no conftest reponta `config.*` e as ligações ao nível do módulo para `tmp_path` (D41) |
| 2 | `runlog.run_dir` criava a pasta ao COMPOR o caminho | crash em disco read-only ao seguir logs | `run_dir` só compõe; `ensure_run_dir` cria (D42) |
| 3 | Logs ao vivo sem fallback | execução falhava se o disco não permitisse registo | captura por PIPES com threads daemon + aviso em `monitors_unavailable` (D43) |
| 4 | QThread órfã em duplo `_start_run()` | "QThread: Destroyed while thread is still running" | `_run_thread_before` + paragem determinística; teste corrigido (D44) |
| 5 | `_stop_timer` chamava `_follow_log` sem try | crash em disco read-only | envolvido em try/OSError (D42) |
| 6 | Aviso de ecrã partilhado condicional | teste de honestidade falhava | nota ENFRAQUECIDO incondicional (D45) |

**Regressões novas que não deves remover:**
`tests/unit/test_gui.py::stop_run_thread` (paragem entre duas corridas na
mesma janela) e o fixture autouse do conftest (isolamento do data dir).

**Lição de depuração (reaproveitável):** em testes off-screen do Qt, sinais
*queued* NUNCA são entregues — fechar uma janela com worker threads exige
parar timers e threads explicitamente no teardown, não confiar no `quit()`.


---

## Validação REAL da microVM na máquina do utilizador (2026-10-31)

Primeira execução de verdade com KVM: **nível 0 confirmado, kernel próprio,
relatório completo**. Achados e correções desta ronda:

| # | Achado | Correção |
| --- | --- | --- |
| 1 | 6 ERROS: fixture `_isolate_store` não existia (o conftest chama-se `_isolate_run_store`) | nome corrigido em `test_escape_vm.py` |
| 2 | `/tmp/work` não existia no guest — **diagnóstico corrigido**: os agentes são idênticos (sha256 igual); a convenão real do guest é `/work` (agent.c linha 63), o script de demo escrevia em `/tmp/work` | `ola.sh` corrigido para `/work`; convenção documentada no README; `build_local_image` mantém a reconstrução por staleness (válida para futuras mudanças do agente) |
| 3 | `replay.command` vazio no backend VM | `qemu_vm` regista o argv do qemu lançado (o comando do guest vive dentro da VM) |
| 4 | arranque medido 4755 ms (meta §8.1.2: < 1500 ms) | `-cpu host` adicionado (sem ele o QEMU emula CPU genérica). Medir de novo: o kernel do host (~13 MB) é a outra metade do custo — a imagem oficial mínima deve cumprir a meta |

**Lição:** validar em ambiente real vale mais que 100 testes off-screen — os bugs 2-4 só apareceram com QEMU a sério.


### Resultado final da validação real (microVM, nível 0)

Execução com `vm-paranoico` na máquina do utilizador, **todos os critérios
do §8.1 cobertos**:

* exit_code 0 propagado do guest; `stderr` vazio;
* `files.created` devolvido pelo agente dentro da VM, com sha256;
* rede `none` sem tentativas; `isolation.level = 0`, `backend = qemu-microvm`;
* imagem 6.12.114 reaproveitada com `--kernel` (vsock built-in, sem
  instalar `linux-modules-extra`).

Bugs encontrados **na validação real** e corrigidos:

| # | Sintoma | Causa | Correção |
| --- | --- | --- | --- |
| 1 | `SameFileError` no `vm install --kernel ...` a apontar para dentro de `vm_dir/<versão>/` | copiar o kernel para cima de si próprio | guarda: só copia quando os caminhos diferem |
| 2 | `/tmp/work` inexistente no guest | convenção real: a área gravável é `/work` (agent.c:63); o script de demo estava errado | `ola.sh` corrigido; convenção documentada no README |
| 3 | `-cpu host` duplicado no argv | editor anterior somou uma opção que a lista `machine` já tinha | removido + teste de contagem |

**Arranque: 3638 ms medidos (meta §8.1.2: < 1500 ms).** Não cumprida ainda:
o kernel do anfitrião (~13 MB) + initramfs busybox (~1,5 MB) dominam o
arranque. `-cpu host` já está aplicado. A imagem oficial mínima (kernel
~5 MB, rootfs Alpine) é o caminho previsto para a meta; fica registado
como limitação conhecida do layout initramfs-only (D23).

---

## Atualização (2026-11-19) — testes VM e empacotamento

- A fixture autouse mantém relatórios, logs, definições e staging temporários.
  Apenas em testes `needs_vm` deixa de esconder `data_dir`, a imagem instalada,
  a cache/probe real e os locks de CID; a disponibilidade é verificada sem
  arrancar QEMU e o skip identifica KVM, QEMU ou imagem em falta.
- `test_escape_vm.py` já não envia Python ao guest. Usa `/bin/sh`, valida o
  CWD `/work`, e compila probes C estáticos para rede não bloqueante, timeout
  de wall-clock (`pause()`, sem confundir com `RLIMIT_CPU`) e contenção de
  memória com um resultado explícito. A toolchain estática em falta produz um
  skip próprio; erros de compilação dos probes reais continuam a falhar.
- `pyproject.toml` inclui `agent.c`/`init.c` como package data e `pywin32` só
  em Windows para Job Objects. Os dois specs PyInstaller incluem ambos os C.
  Há testes que constroem e abrem wheel/sdist e verificam os specs.
- O CI está configurado para testar Python 3.11/3.12, validar a distribuição,
  instalar a wheel num venv limpo, executar `probe --json` e fazer smoke da GUI sem
  `|| true`. Push em `main` e `master` está configurado.
- **Validação local desta revisão:** 5 testes não-VM do escopo passaram
  (compilação host dos probes, recusa sem imagem, wheel/sdist e dois specs).
  **Nenhuma VM real foi arrancada nesta atualização**; a execução dos cinco
  testes `needs_vm` fica para a validação final do lead. O README já reflete
  `/work` e o streaming atual, por isso não foi alterado.
