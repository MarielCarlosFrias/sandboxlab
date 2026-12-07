# SandboxLab

Sandbox **leve e descartável** para testar programas (binários, scripts,
código gerado por IA) sem os instalar na tua máquina — com um relatório
estruturado que humanos **e agentes de IA** conseguem consumir.

- Humanos: CLI, GUI e consola Web `/web`.
- Agentes de IA: CLI com `--json`, MCP, API e adaptador LLM explícito.
- Linux com bubblewrap/microVM KVM; Windows com WSL2/WHPX quando disponível.

**Guia completo de utilização:** [docs/USAGE.md](<docs/USAGE.md>).
Inclui jobs, políticas, scheduler, subagentes, LLM, warm-pool e CI.

## Instalação

A partir do repositório (a publicação no PyPI está preparada no workflow
de release, mas ainda não foi feita — quando sair, `pip install sandboxlab`
passa a funcionar diretamente):

```bash
git clone https://github.com/MarielCarlosFrias/sandboxlab.git
cd sandboxlab
python3 -m venv .venv
.venv/bin/pip install .                    # CLI núcleo
.venv/bin/pip install ".[api]"             # + API REST local e consola Web /web
.venv/bin/pip install ".[gui]"             # + GUI desktop (PySide6)
.venv/bin/pip install ".[mcp]"             # + servidor MCP para agentes de IA
.venv/bin/pip install ".[dev]"             # + pytest, ruff, build, twine
```

(Os extras são os mesmos que a futura instalação do PyPI usará:
`sandboxlab[api]`, `sandboxlab[gui]`, `sandboxlab[mcp]`.)

Requisitos de sistema para isolamento real em Linux: `bubblewrap`, `strace`,
`libseccomp2`; para a microVM (nível 0): KVM, `qemu-system-x86`, `mtools`,
`dosfstools` e `minisign`. Em Windows: WSL2 para programas Linux e Windows
Sandbox (Pro/Enterprise/Education) para `.exe`. Veja `sandboxlab probe` e
`sandboxlab doctor` para o diagnóstico real da máquina.

## Instalação (desenvolvimento)

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/sandboxlab --help
```

## Uso rápido

```bash
# Executar isolado, sem rede, relatório JSON
sandboxlab run ./o-meu-programa --json

# Ver as capacidades de isolamento desta máquina
sandboxlab probe

# Perfis disponíveis
sandboxlab profiles list

# Histórico
sandboxlab runs list
sandboxlab runs show <run_id> --json

# Modo leve (sem monitores pesados) / áreas graváveis (perfil build)
sandboxlab run ./prog --light
sandboxlab run ./build.sh --profile build --writable ~/projeto

# Executar um programa que é uma PASTA (bundle: jogo, app, jar)
sandboxlab run ./meu-jogo --entrypoint run.sh
sandboxlab run ./meu-jogo --input dados.txt --json

# Cancelar com Ctrl-C; o relatório fica na mesma
sandboxlab run ./prog --json

# Observar o que o programa faz (ficheiros usados + tentativas de fuga)
sandboxlab run ./meu-jogo --entrypoint run.sh --monitor --json

# Dar-lhe o ecrã (para um jogo abrir a janela) — ENFRAQUECE O ISOLAMENTO
sandboxlab run ./meu-jogo --entrypoint run.sh --share-display --memory 2500

# Dar-lhe o som (também o microfone) — ENFRAQUECE O ISOLAMENTO
sandboxlab run ./meu-jogo --entrypoint run.sh --share-audio

# Isolamento reforçado (microVM, nível 0) — exige KVM
sandboxlab vm install --from-local     # imagem local (kernel + busybox + agente)
sandboxlab vm selftest                 # arranca uma VM real e prova o isolamento
sandboxlab run ./prog --profile vm-paranoico --json

### Dentro da microVM (convenção do guest)

| Caminho no guest | O quê |
| --- | --- |
| `/sandbox` | programa + ficheiros de entrada, montado só de leitura |
| `/work` | **a única área gravável** (criada e limpa em cada execução) |
| `/inputs` | disco de entradas read-only quando há `mtools` (opcional) |

O relatório devolve o diff de `/work` calculado pelo agente dentro da VM.

# Servidor MCP para agentes de IA (stdio)
sandboxlab mcp

# API REST local (127.0.0.1, token em <data_dir>/api_token)
sandboxlab api --port 8765

# Interface gráfica
sandboxlab gui
```

## Output em direto e cancelamento

A saída de cada execução fica em `<data_dir>/runs/<run_id>/stdout.log`
(enquanto corre) e `stderr.log`; a GUI mostra-a em direto, a API
transmite-a pelo WebSocket e o MCP pode lê-la. `Ctrl-C` na CLI cancela
a execução (o relatório é na mesma escrito). O relatório inclui um
bloco `replay` com o comando exacto, o sha256 do programa e um comando
pronto a repetir.

## Definições (o utilizador e o agente de IA mudam os limites)

```bash
sandboxlab settings                        # mostra tudo + o caminho do ficheiro
sandboxlab settings --set max_timeout_s=120
sandboxlab settings --reset
sandboxlab run ./prog --set max_output_bytes=200000   # só nesta execução
```

O ficheiro é `<config_dir>/settings.json` (`~/.config/sandboxlab` no
Linux, `%APPDATA%\sandboxlab` no Windows) — o mesmo em todas as
plataformas. Um agente de IA usa a ferramenta MCP `sandbox_settings` ou
a API `GET/POST /settings`; os tetos do servidor MCP prevalecem sempre.

| Chave | Predefinição | O que faz |
| --- | --- | --- |
| `max_bundle_bytes` | 512 MB | tamanho máximo de um programa em pasta |
| `max_bundle_files` | 20 000 | ficheiros máximo num bundle |
| `max_timeout_s` | 3600 | timeout máximo (s) |
| `max_memory_mb` | 16384 | memória máxima (MB) |
| `max_output_bytes` | 1 000 000 | stdout/stderr guardados (bytes) |
| `max_input_files` | 64 | ficheiros de entrada por execução |
| `default_profile` | strict | perfil por omissão |
| `use_overlay_for_bundles` | true | overlayfs: pastas sem cópia nem limite |
| `staging_cache` | true | cache de staging (hardlinks) |
| `keep_runs` | 200 | relatórios no histórico |

## Windows

O mesmo comando e o mesmo schema em Windows:

```powershell
pip install -e ".[dev,gui,api,mcp]"
.venv\Scripts\pytest -m "not needs_bwrap" -q   # suite sem bwrap nativo
wsl --install                                    # antes do backend principal
.venv\Scripts\sandboxlab wsl setup              # distro dedicada, acesso a C:\ DESLIGADO
.venv\Scripts\sandboxlab run prog.exe --json    # nível 1 (WSL2+bwrap)
```

| Nível | Windows |
|---|---|
| 0 | microVM QEMU com WHPX (`vm install`) |
| 1 | **WSL2 + bwrap** (distro dedicada, interop desligado) |
| 2 | Windows Sandbox (Pro/Enterprise/Education) |
| 4 | Job Objects — **fraco**, só com `--allow-weak-isolation` |

### `.exe` no Windows e no Linux

Um `.exe` Windows (PE/COFF) só é executado como programa Windows num host
Windows compatível. No Linux, o SandboxLab não o executa nativamente e não usa
Wine como fallback. No Windows, use o perfil explícito `windows-sandbox`:

```powershell
.venv\Scripts\sandboxlab probe
.venv\Scripts\sandboxlab run .\programa.exe --profile windows-sandbox --json
```

Este perfil restringe a seleção ao Windows Sandbox (nível 2), evita escolher
WSL/microVM Linux por engano e falha fechado se o componente não existir. O
Windows Sandbox não propaga o exit code (`exit_code=null`) e permite uma
instância de cada vez. CPU/process quotas e monitorização de syscalls não são
suportados por este backend e falham explicitamente quando solicitados.
Job Objects é uma alternativa fraca, apenas com
`--allow-weak-isolation`; WSL2 é para programas Linux, não para `.exe`.

## microVM (nível 0, opcional)

A imagem local é montada a partir do **kernel do host** (ou de um kernel
indicado em `SANDBOXLAB_VM_KERNEL`), do busybox estático e do agente
compilado — nada é descarregado. O kernel do guest tem de suportar
virtio-vsock; se não suportar, a instalação explica o que falta e falha
fechado.

```bash
sandboxlab vm install --from-local
sandboxlab vm selftest      # 12 verificações: execução, isolamento, fugas e SHA
```

## Interface gráfica

```bash
.venv/bin/sandboxlab gui     # 4 ecrãs: Executar, Resultado, Histórico, Sistema
```

## Consola visual completa

Depois de `sandboxlab api --port 8765`, abrir `http://127.0.0.1:8765/web`.
A consola visual inclui separadores para Executar, Jobs, Políticas, Scheduler,
Agentes e Sistema, incluindo aprovações one-shot, entrega RRULE, subagentes
LLM, selftest e benchmarks frio/quente. Tem logs incrementais, artefactos de
ficheiros, navegação por teclado, resumo de capacidades e opções de execução
avançadas. A GUI desktop abre Resultado/Saída ao vivo durante a execução e
inclui Diagnóstico, tema, histórico e replay. O token é o mesmo da API.

## Análise e quality gates

```bash
sandboxlab runs compare BASE_ID NEW_ID --json
sandboxlab runs verify NEW_ID --require-exit 0 --max-risk low --forbid-network --json
```

Compara saída, ficheiros, rede e syscalls sem declarar reprodutibilidade
indevida. A verificação pós-execução devolve exit 1 quando uma regra falha,
para CI e agentes. Na GUI, selecione duas execuções no Histórico e use
**Comparar 2 execuções**. Ver [docs/ANALYSIS.md](<docs/ANALYSIS.md>).

## Capacidades avançadas

```bash
# Diagnóstico e guia
sandboxlab doctor --json
sandboxlab guide --json

# Jobs duráveis (submit não executa; work processa a fila)
sandboxlab jobs submit ./ola.sh --profile vm-paranoico --json
sandboxlab jobs work --json

# Políticas e aprovações one-shot
sandboxlab policy evaluate read --path /tmp/ficheiro --json
sandboxlab policy audit --json

# Scheduler e subagentes persistentes
sandboxlab agents create worker --json
sandboxlab schedule create "exemplo" "trabalho" --rrule $'DTSTART:20260101T090000Z\nRRULE:FREQ=DAILY;COUNT=1' --json
sandboxlab schedule run-once --agent worker --json

# LLM só com configuração explícita
export SANDBOXLAB_LLM_ENDPOINT=http://127.0.0.1:8000/v1/chat/completions
export SANDBOXLAB_LLM_MODEL=local-model
sandboxlab agents run llm-worker --message "Resume" --llm --json
```

O guia completo está em [docs/USAGE.md](<docs/USAGE.md>).

O ecrã **Executar** aceita: programa (ficheiro **ou pasta**), ponto de
entrada, argumentos, ficheiros de entrada, perfil, timeout, memória, CPU,
observação de syscalls/ficheiros e partilha do ecrã.

**Pasta ou ficheiro?** O *ponto de entrada* é o executável dentro da
pasta (`SexNote.sh`); os *ficheiros de entrada* são os ficheiros de
**dados** que o programa vai ler (um save, um config) — para um jogo
costuma ser vazio, porque os dados já vêm na pasta.
Durante a execução há um **Cancelar** e um cronómetro (a interface nunca
fica «travada»). No ecrã **Resultado** a stdout e a stderr estão
separadas, em fonte monoespaçada, e há um botão para copiar o relatório
JSON. Com a observação ligada vêem-se os **ficheiros usados** pelo
programa e as **syscalls perigosas bloqueadas** (evidência de tentativas
de fuga contidas) e as que **passaram** (ex.: `unshare`).

Um programa gráfico (um jogo) **não abre janela** dentro do sandbox:
não há ecrã. Com *Partilhar a sessão gráfica* o socket X11/Wayland e o
cookie são partilhados e o OpenGL corre em software (llvmpipe) — o
relatório avisa que o isolamento ficou mais fraco.

Precisa de **PySide6** (`pip install -e ".[gui]"`) e de uma sessão gráfica
(X11/Wayland). Num terminal sem ecrã (SSH) a janela não abre — para um
teste sem ecrã:

```bash
QT_QPA_PLATFORM=offscreen .venv/bin/python -m pytest tests/unit/test_gui.py -q
```

## Binários únicos (sem instalação)

```bash
.venv/bin/pip install pyinstaller

# CLI (linha de comandos) — Linux: dist/sandboxlab
.venv/bin/pyinstaller sandboxlab.spec --noconfirm

# GUI (janela) — Linux: dist/sandboxlab-gui
.venv/bin/pyinstaller sandboxlab-gui.spec --noconfirm
```

No Windows, os mesmos comandos geram `dist\sandboxlab.exe` e
`dist\sandboxlab-gui.exe` (o PyInstaller **não** cruza plataformas: o
`.exe` tem de ser construído numa máquina Windows — o workflow CI prepara
isso quando executado numa máquina Windows; a execução remota ainda não foi
corrida neste checkout).

O binário da CLI **não** inclui o PySide6 (de propósito: é mais leve e
corre em servidores); a GUI é um build separado.

## Exit codes

| Código | Significado |
| --- | --- |
| 0 | execução concluída (o exit code do programa vai no relatório) |
| 2 | pedido inválido |
| 3 | isolamento exigido não disponível (falhar fechado) |
| 4 | erro interno |
| 5 | timeout/limite do próprio SandboxLab |

## Importante

O relatório **nunca** declara um programa «seguro» — dá evidências e um
risco heurístico com razões. Ver `docs/SECURITY.md` para o que não é
protegido.
