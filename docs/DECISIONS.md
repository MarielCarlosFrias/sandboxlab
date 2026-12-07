# Decisões de implementação

## D1 — Cache do probe invalidada por versão, não por tempo
O cache do probe (`probe_cache.json`) inclui um `probe_version`. Mudanças no
código do probe incrementam a versão, em vez de usar TTLs arbitrários. O
utilizador força re-teste com `sandboxlab probe --refresh`. (Espec. secção 7:
"probe em cache em menos de 20 ms".)

## D2 — Registo de perfis: utilizador substitui builtin por nome
Perfis em `~/.config/sandboxlab/profiles/` com o mesmo nome de um builtin
substituem-no, exceto as regras de segurança (nível mínimo < 2 precisa de
`--allow-weak-isolation`), que se aplicam só a perfis não-builtin.

## D3 — `isolation_level()` calculado nos modelos, não no probe
A tradução de capacidades → nível fica em `Capabilities.isolation_level()`
para ser testável como unidade pura, sem tocar no sistema.

## D4 — `runs list`/`runs show` leem JSON já gravado
O histórico de execuções é derivado dos relatórios em
`<data_dir>/runs/<run_id>/report.json`; não há base de dados separada no MVP.

## D5 — Camadas do argv e assinatura de `build_argv` (spec §8.3.2)
`build_argv(req, ctx, profile, caps, status_fd) -> (argv, notes)` recebe o fd
do `--json-status-fd` como parâmetro (o pipe é criado pelo chamador, que faz
`pass_fds`). Cada camada (systemd-run → strace → bwrap) é construída a partir
da sua própria lista; é proibido `cmd[1:]`/`.index()` sobre argv já embrulhado.

## D6 — strace corre no host, fora do sandbox (spec §8.3.6)
O log de rede fica na pasta de trabalho do HOST (`ctx.workdir`), nunca em
`/work`; é lido e apagado depois da execução. Sem strace/ptrace, o relatório
recebe `monitors_unavailable` com o motivo e a rede continua desligada.

## D7 — Origem do `killed_by_limit` (spec §8.3.5)
Vem do cgroup (`memory.events` → `oom_kill`, lido ao vivo pelo ResourceSampler)
ou do conhecimento das nossas rlimits (`prlimit --as/--cpu` matam com SIGKILL).
Nunca se deduz de exit codes: `timed_out` só é verdadeiro quando o temporizador
do SandboxLab expira.

## D8 — Tipos de programa e `--interpreter` (spec §8.3.3)
Detecção pelo conteúdo (ELF `\x7fELF`, shebang `#!`) e depois pela extensão
(.py → `/usr/bin/python3`, .sh → `/bin/sh`); outros recusam com exit 2.
`--interpreter` aceita nome (`python3`, `sh`) ou caminho absoluto, mapeado
para `/usr/bin/<nome>` quando não há `/` (dentro do sandbox, nunca
`sys.executable`, que aponta para o `.venv` do host).

## D9 — SDK MCP: suporte a 1.x e 2.x
O SDK oficial passou de `mcp.server.fastmcp.FastMCP` (1.x) para
`mcp.server.mcpserver.MCPServer` (2.x), com a mesma API de decorators. O
`server.py` tenta os dois imports; as regras de segurança vivem em
`tools.py`, testável sem SDK. A configuração do servidor MCP
(`mcp.json`) falha fechada: ficheiro ausente/corrompido volta aos defaults
restritivos (só a home autorizada, sem perfis de rede, 300 s / 2048 MB).

## D12 — API REST: token e autenticação (spec §14)
Token gerado na primeira arranque, guardado com permissões 0600 em
`<data_dir>/api_token`; aceito via `X-API-Token`, `Authorization: Bearer`
ou `?token=` (só para WebSockets — **revogado pela D48**: o token nunca
vai na URL). O servidor escuta SEMPRE em 127.0.0.1.

## D13 — WS /runs/{id}/logs repete o log depois da execução
O core é síncrono (MVP), pelo que o endpoint WebSocket envia o stdout/stderr
do relatório no fim da execução e fecha. Streaming ao vivo exige um core
assíncrono; fica documentado como limite honesto até lá.

## D14 — Cache de staging com hardlinks e LRU (fase 8)
Chave de conteúdo (sha256 do binário + inputs); os ficheiros entram na
área de input por hardlink — seguro porque `/sandbox` é montado read-only.
Cache limitada às 50 entradas mais recentes; falha de cache degrada para
cópia direta sem nunca partir a execução.

## D15 — Modo leve no core (fase 8)
`RunRequest.light=True` desativa o monitor pesado de rede (strace) e é
assinalado em `monitors_unavailable`; a rede permanece desligada. NUNCA
altera a semântica de isolamento do perfil (princípio «falhar fechado»).

## D16 — fs_writable_paths (perfil build, §9)
Diretórios do host montados em `/work/extra*`; o engine recusa `/` e a
pasta pessoal; o relatório declara honestamente que essas alterações ficam
fora do diff (o diff cobre só a área temporária).

## D17 — Syscalls: denylist seccomp imposta pelo kernel + observação via strace
Com `monitor_syscalls=true` (perfil paranoico), o strace exterior cresce
para as syscalls perigosas; as que falham com EPERM/EACCES/ENOSYS entram
agregadas em `syscalls_blocked`. O relatório diz «observado pelo strace,
bloqueado pelo kernel via EPERM». Uma supervisão seccomp user-notify com
decisões dinâmicas por pedido continua trabalho futuro; o relatório declara
sempre o que foi observado vs. bloqueado de verdade.

## D18 — microVM: falha fechada sem imagem (fase 9)
`QemuVmBackend` só fica disponível com imagem instalada + KVM/WHPX +
qemu-system-x86_64. Perfis de nível 0 recusam com exit 3 e sugerem
`sandboxlab vm install`. Sem repositório oficial de imagens, `vm install`
exige `SANDBOXLAB_VM_URL` e verifica SHA-256 do SHA256SUMS publicado;
a extração recusa caminhos absolutos e `..` (§16). Atualização: `vm install
--url` (HTTPS + `--public-key` fixada + minisign/SHA256SUMS verificados) é a
via remota opt-in; `--from-local` continua a via offline por omissão.

## D19 — Report: campo `vm` adicionado (§8.1)
`vm: {image_version, boot_ms}` só presente em execuções microVM.
Adição retrocompatível ao schema 1.0 (nunca remover nem renomear).

## D20 — WSL2: sem --json-status-fd através do wsl.exe
Fds não atravessam a fronteira wsl.exe → o backend omite o flag e detecta
falhas de preparação pelo stderr (`bwrap: …`), com InternalError (exit 4).
systemd-run não é assumido na distro (limites por rlimits). O diff de
ficheiros é calculado dentro da distro (sha256sum) e passado como
`fs_diff_override` ao builder. Nomes com quebras de linha quebram o
listing (limitação documentada); espaços são tratados com -print0/xargs -0.

## D21 — Windows Sandbox: exit code não propagado (§8.2)
O .wsb desliga rede e vGPU; a pasta de entrada é read-only e a de saída é
a ÚNICA partilha com o host. O stdout/stderr chegam por redirecionamento
para ficheiros na pasta de saída; o exit code do programa NÃO é propagado
(result.exit_code = None, honesto). Uma instância de cada vez é imposta
por lock em <data_dir>/wsb.lock (stale > 1 h é limpo).

## D22 — Job Objects: nível 4 fraco, só com consentimento (§8.2)
Limites de memória/processos + KILL_ON_JOB_CLOSE via pywin32. Não é
sandbox: o programa pode ler os ficheiros do utilizador e a rede não é
bloqueada — o relatório diz sempre «ISOLAMENTO FRACO». Selecionável só
com --allow-weak-isolation e perfis de nível mínimo 4.

## D23 — microVM local: kernel do host + initramfs (fase 9)
Sem repositório oficial de imagens, `vm install --from-local` constrói a
imagem com recursos LOCAIS: kernel de /boot (legível; SANDBOXLAB_VM_KERNEL
como alternativa), busybox estático e o agente compilado com gcc -static
(src/sandboxlab/vm/agent.c). A initramfs-only boot usa rdinit=/init;
o rootfs Alpine fica para o repositório oficial. Protocolo do agente:
argv e dados em base64 (binário-seguro); entrega do programa por disco
read-only (mtools) OU por vsock com teto de 8 MB; fs_diff calculado
dentro da VM pelo agente e passado como fs_diff_override.

## D24 — microVM: vsock sobre virtio-mmio e kernel com vsock (fase 9)
A máquina `microvm` do QEMU **não tem bus PCI** (só com `pcie=on`, que o
Firecracker não usa): o device de vsock é ligado por **virtio-mmio**
(`vhost-vsock-device`) e só no `q35` (Windows/WHPX) é PCI
(`vhost-vsock-pci`). Sem isto o device nem era instanciado
(`No 'PCI' bus found for device 'vhost-vsock-pci'`) e a execução morria
aos 15 s sem agente.

O agente fala **vsock**, logo o kernel do guest tem de suportar
`CONFIG_VIRTIO_VSOCKETS`. Se for builtin, não é preciso nada mais; se for
módulo, o módulo (e as dependências, lidas de `modules.dep`) são copiados
para o initramfs e carregados pelo init. Se não houver nem builtin nem
módulo, a construção da imagem **falha fechado** com o comando exato para
resolver. Um kernel que não é o do host (descargado) é aceite com
`SANDBOXLAB_VM_KERNEL` + `SANDBOXLAB_VM_KERNEL_CONFIG`.

## D25 — Os ficheiros de entrada via vsock (inputs_b64)
Os `input_files` chegam ao guest dentro do mesmo JSON line, em base64, num
blob binário (`SLIN`: magic, versão, contagem, e por entrada `name_len`,
`size`, nome e dados — tudo little endian). O agente escreve-os em
`/sandbox`, ao lado do programa, e **não** os conta no diff (o diff cobre
só `/work`). Teto: 8 MB (igual ao do programa). Nomes de ficheiro têm de
ser nomes simples (sem `/` nem `..`) — validados dos dois lados.

## D26 — initramfs: cpio novo com diretórios e trailer (fase 9)
O initramfs é um cpio `newc` gzipado com **entradas de diretório**
(`bin`, `modules`) e um **trailer `TRAILER!!!` válido** (`namesize = 11`).
O kernel não cria os diretórios-pai por si e recusa o arquivo sem trailer
("Initramfs unpacking failed: junk within compressed archive") — dois
motivos de arranque falhado que só apareceram na execução real.

O layout do guest espelha o do bwrap (§8.3.1): programa e entradas em
`/sandbox` (remontado **read-only** pelo agente antes do exec) e `/work`
como pasta de trabalho gravável — que é o que o diff percorre.

## D27 — `sandboxlab vm selftest`: a evidência da fase 9
Novo comando que arranca uma microVM **real**, corre um programa estático
dentro dela e verifica: o programa correu, o exit code, o sistema de
ficheiros do host não é visível, não há rede, `/work` é gravável, os
ficheiros de entrada chegam, o diff volta e as tentativas de fuga ficam
contidas. Sai com 0 (tudo OK) ou 4 (falha). É a prova de que o caminho
microVM funciona — os testes unitários só provam o argv e o protocolo.

## D28 — Endurecimento do guest (fase 9)
O agente, antes de exec, remove `/dev/mem`, `/dev/kmem`, `/dev/port`,
`/dev/kvm`, `/dev/mapper/control`, `/dev/dri/*`, `/dev/snd/*`, `/dev/full`
e `/dev/random`; e o programa corre sem `CAP_MKNOD`, `CAP_SYS_MODULE`,
`CAP_SYS_RAWIO`, `CAP_SYS_PTRACE`, `CAP_SYS_ADMIN`, `CAP_NET_ADMIN`,
`CAP_NET_RAW`, com `PR_SET_NO_NEW_PRIVS`. Assim o programa não recria
device nodes nem recupera privilégios por binários setuid.

## D29 — CID da microVM reservado com lock (fase 9)
O CID (3..65535) é derivado do run_id mas **reservado** com `flock` em
`<data_dir>/vm/cid-locks/<cid>.lock`: duas microVMs em paralelo nunca
partilham o mesmo CID (o host falaria a falar com o guest errado). O
ficheiro fica aberto enquanto a VM vive; o `run_id` é extraído do nome do
directório temporário (`sandboxlab-<run_id>-<sufixo aleatório>`).

## D30 — Bundles: executar uma PASTA, não só um ficheiro
Até agora só o ficheiro do programa era copiado para `/sandbox`: um
programa com ficheiros companions (um jogo Ren'Py com `lib/`, uma app
Electron com `resources/`, um `.jar`) falhava com erros crípticos dentro
do sandbox — era o que se via na GUI ("RenPy platform files not found in:
/sandbox/lib/py3-linux-x86_64").

Agora `binary` pode ser uma **pasta** (bundle). A pasta é copiada
inteira, o ponto de entrada é detetado (`--entrypoint`, um ficheiro com
o nome da pasta, `run.sh`/`start.sh`/`main.py`/…, ou o único executável)
e o programa corre **com o CWD na sua própria pasta** (`/work/<pasta>`).
Porquê na área gravável e não em `/sandbox`: o programa tem de encontrar
os seus dados relativos e poder escrever (guardados, logs) ao lado — o
diff do relatório mostra essas escritas, e os originais do host nunca são
tocados. Os ficheiros de entrada continuam em `/sandbox`, só de leitura.
Limites: 512 MB e 20 000 ficheiros por bundle.

## D31 — Cancelamento de execuções
`RunRequest.cancel_event` (um `threading.Event`, fora do relatório) deixa
qualquer cliente cancelar uma execução: o backend bwrap passa a esperar
em fatias de 0,2 s e, quando o evento é posto, mata a árvore do programa e
marca a execução como cancelada. No relatório isso aparece como aviso
("Execução cancelada pelo utilizador"), sem mudar o schema 1.0. Na GUI
há um botão **Cancelar** e um cronómetro: a interface deixa de parecer
travada durante um run de 30 s.

## D32 — Pastas (bundles) montadas com overlayfs, sem cópia
Uma pasta de 1,6 GB (um jogo Ren'Py) não pode ser copiada para o sandbox
a cada execução: lento e sem espaço. Quando o bwrap consegue montar um
overlayfs dentro do user namespace (capacidade `overlay_works`, testada
pelo probe), a pasta é montada com `--overlay-src <pasta>` +
`--overlay <upper> <work> /work/<pasta>`: o programa lê os ficheiros
originais e as **escritas** caem na camada superior, no host, fora do
alcance do programa — e é essa camada que o diff do relatório percorre.
Sem cópia, sem limite de tamanho, arranque instantâneo.

Sem overlayfs (kernel antigo, ou `use_overlay_for_bundles=false`), o
fallback é copiar a pasta para `/work` — aí o limite `max_bundle_bytes`
aplica-se. A montagem do overlay vem **depois** do `--bind /work` (se
viesse antes, o bind esconderia a montagem).

## D33 — Definições: o utilizador e o agente de IA mudam os limites
Os limites deixaram de estar no código. Vivem em
`<config_dir>/settings.json` (platformdirs: `~/.config/sandboxlab` no
Linux, `%APPDATA%\sandboxlab` no Windows) e são alteráveis por:
ficheiro (editor), `sandboxlab settings --set chave=valor`,
`sandboxlab run --set chave=valor` (só nessa execução), ferramenta MCP
`sandbox_settings` e API `GET/POST /settings` (com o token). A GUI tem
uma tabela editável no ecrã Sistema.

Chaves: `max_bundle_bytes`, `max_bundle_files`, `max_timeout_s`,
`max_memory_mb`, `max_output_bytes`, `max_input_files`,
`default_profile`, `use_overlay_for_bundles`, `staging_cache`,
`keep_runs`. Uma chave desconhecida é **recusada** (exit 2) — uma
gralha nunca deve manter o limite antigo em silêncio. O servidor MCP
mantém a autoridade: os tetos do `mcp.json` (max_timeout_s,
max_memory_mb, max_bundle_bytes) prevalecem sobre o pedido do agente.

## D34 — bwrap setuid recusa `--overlay-src`: cópia privada sem setuid
O `/usr/bin/bwrap` do Ubuntu é **setuid** (para funcionar sem user
namespaces não privilegiados). Em modo setuid o bwrap recusa
`--overlay-src` — "The --overlay-src option is not permitted in setuid
mode" — e a execução de uma pasta falhava com exit 4. Num contentor do
agente o bit setuid é ignorado (no_new_privs) e por isso o problema só
aparecia na sessão real do utilizador.

Solução: quando o bwrap do sistema recusa o overlay, o backend usa uma
**cópia privada sem o bit setuid** (dentro da workdir 0700), que usa o
modelo das user namespaces — o suficiente para montar o overlay. O probe
testa as duas variantes (`overlay_works`, `overlay_works_unprivileged`).
Se nenhuma funcionar, o fallback é a cópia da pasta (com o limite das
definições).

## D35 — A cache do probe tem uma impressão digital do ambiente
A cache do probe é partilhada por todas as execuções do utilizador — mas
as capacidades **não são as mesmas** em todo o lado: dentro de um
contentor (ou de um sandbox de agente) o bit setuid do `bwrap` é
ignorado (no_new_privs), no host é honrado. A cache guardada pelo
contentor dizia `overlay_works: true` e a sessão real do utilizador
usava o bwrap setuid → recusa do `--overlay-src` → exit 4.

Agora a cache é guardada com uma **impressão digital** do ambiente: uid/
euid, `NoNewPrivs`, `uname`, e o caminho + modo + dono do binário do
bwrap. Se a impressão digital mudar, o probe corre de novo. É a mesma
filosofia do `probe_version`: a cache nunca mente sobre o ambiente.

## D36 — Observação: que ficheiros o programa usa e que syscalls tentou
Com `--monitor` (ou um perfil com `monitor_syscalls`), a camada strace
— que fica FORA do sandbox (§8.3.6) — passa a traçar também `openat`,
`stat` e `readlink`. O relatório ganha:

- `files_accessed`: os ficheiros de dados que o programa abriu (dentro
  de /sandbox, /work, /inputs; o ruído do sistema é filtrado);
- `syscalls_blocked`: as syscalls perigosas que **falharam** (EPERM,
  EACCES, ENOSYS) — a evidência de tentativas de fuga contidas;
- `syscalls_executed`: as syscalls perigosas que **passaram** (ex.:
  `unshare` cria um user namespace aninhado — não é uma fuga, mas o
  relatório não o esconde).

O log do strace também contém a preparação do bwrap (as suas montage
como root). A fronteira é o `execve` do programa: só as linhas a
partir daí são do programa (o pid do status-fd é o do bwrap, não o do
programa).

## D37 — Timeout: `None` = o perfil decide, um valor é sempre respeitado
O sentinel `if req.timeout_s == 30` ignorava um 30 s pedido
deliberadamente (o perfil "build" com 300 s ganhava). Agora
`timeout_s=None` significa "o perfil decide" e qualquer valor pedido
— pela CLI, pela GUI ou pela API — é respeitado. Na GUI o campo
mostra `0 = do perfil`.

## D38 — Partilha opcional da sessão gráfica
Um programa gráfico (um jogo) não abre janela: o sandbox não tem
ecrã. Com `--share-display` (ou a caixa na GUI) o socket X11/Wayland
e o cookie `Xauthority` são partilhados — o programa vê o ecrã. É uma
**enfraquecimento real** do isolamento: o relatório diz-o nas notas e o
risco sobe para "médio".

Como o sandbox não tem GPU, a partilha define `LIBGL_ALWAYS_SOFTWARE=1`
e `GALLIUM_DRIVER=llvmpipe`: o Mesa desenha em software (llvmpipe) e o
jogo tem janela e contexto GL. Sem isto, o cliente GLX morre com
`X_GLXCreateContext (BadValue)` — o erro que o jogo dava. Validado:
`glxinfo` dentro do sandbox → "OpenGL renderer: llvmpipe", core
profile 4.5.

## D39 — Memória esgotada é evidência, e o som é opt-in
O jogo Ren'Py (1,6 GB) dentro do sandbox morria com
`terminate called after throwing an instance of 'std::bad_alloc'`: o
limite adaptativo (25% da RAM livre) chega-lhe curto. O relatório
passa a **dizer isso** (risco "médio": "o programa esgotou a memória") em
vez de esconder o sintoma — com `--memory 2500` o jogo corre até ao
fim (exit 0, 38 s, 728 MB de pico).

O som é partilhado à parte (`--share-audio`, ou a caixa na GUI): sem
isso o programa não tem placa de som (erros ALSA) e o jogo continua.
Com isso, o programa também pode abrir o **microfone** — o relatório
avisa que o isolamento ficou mais fraco.

## D40 — Output em direto: o log vive na pasta da execução
O backend escreve stdout/stderr em `<data_dir>/runs/<run_id>/stdout.log`
e `stderr.log` **enquanto o programa corre** (o Popen escreve directement
nos ficheiros, sem pipes). Três ganhos: a GUI mostra o output em
directo; o WebSocket da API transmite em vez de repetir no fim; um
agente MCP pode ler o log de uma execução em segundo plano.

Consequências: o `run_id` tem de ser conhecido **antes** da execução
(`engine.run(req, run_id=...)`), o core passou a esperar por `proc.wait()`
em vez de `communicate()`, e há um **tecto duro de 64 MB** de output (o
programa é terminado e o relatório avisa) para que um programa não
encha o disco. A pasta da execução passa a ser podada pela definição
`keep_runs`.

## D41 — Cancelar a partir de qualquer cliente
`core/cancel.py` é um registo de execuções: o cliente escolhe o
`run_id` antes de arrancar e depois pode cancelar
(`POST /runs/{id}/cancel`, ferramenta MCP `sandbox_cancel`, `Ctrl-C` na
CLI). O evento de cancelamento é o mesmo que a GUI já usava
(`RunRequest.cancel_event`).

## D42 — O relatório sabe repetir a execução
Novo bloco `replay` no relatório: o comando exacto do host, o argv
dentro do sandbox, o **sha256 do programa**, o perfil aplicado e um
**comando pronto a copiar e colar** (`sandboxlab run ... --profile ...
--timeout ... --entrypoint ...`). Um caso pode ser reproduzido noutra
máquina e comparado byte a byte.

## D43 — Sem user namespaces aninhados
Dentro do sandbox o programa conseguia criar um user namespace
aninhado (`unshare(CLONE_NEWUSER)` → EPERM? não, passava). Não é uma
fuga (continua dentro do namespace de mounts do sandbox), mas é uma
técnica conhecida. O bwrap recebe agora `--disable-userns` (que põe
`max_user_namespaces=0` lá dentro) → o `unshare` passa a falhar com
EPERM e o relatório mostra-o nas syscalls bloqueadas. O bwrap exige
`--unshare-user` explícito com esta opção (verifica a flag antes de
expandir `--unshare-all`), pelo que a regra "não repetir
`--unshare-user`" da §8.3.2 tem aqui uma exceção documentada.

## D41 — Testes nunca tocam no data dir real (rede de segurança)
O conftest tem um fixture autouse que reponta `config.*` E as ligações
ao nível do módulo (`store.runs_dir`, `runlog.runs_dir`, `qemu_vm.vm_dir`,
`vm_build.vm_dir`, `tools.mcp_config_path`, …) para `tmp_path`. Iso refuta
a causa-raiz de 6 falhas "Read-only file system" (a casa do utilizador é
read-only em sandboxes de agente) e protege testes futuros por omissão.

## D42 — `run_dir` compõe; `ensure_run_dir` cria (D40 runlog)
Um teste (GUI a seguir logs) mostrava que criar a pasta do run no momento
de COMPOR o caminho faz crashar leituras em disco read-only. Agora só os
escritores criam; o `runlog.tail` continua tolerante a OSError.

## D43 — Backend degrada sem logs ao vivo, com aviso honesto
Se não conseguir abrir `stdout.log`/`stderr.log` (disco read-only/lotado),
o bwrap captura por PIPES drenados em threads daemon (nunca bloqueia o
programa) e regista em `monitors_unavailable`. A execução NUNCA falha por
causa do registo. Teto duro de 64 MB preservado em ambos os modos.

## D44 — Sem threads órfãs na GUI
Um segundo `_start_run()` (duplo clique / corrida após cancelar) deixava a
QThread anterior a correr sem referência — aviso do Qt na destruição e
risco de leak. `MainWindow` guarda `_run_thread_before` e pára a anterior
antes de criar a nova; o teste correspondente usa `stop_run_thread()`.
Nota de lição: off-screen, sinais queued nunca são entregues — fechar
janela exige parar timers + threads explicitamente.

## D45 — Partilha de ecrã avisa sempre (ENFRAQUECIDO)
`share_display=True` notifica incondicionalmente que o isolamento está
enfraquecido, mesmo que a sessão acabe inutilizável (socket ausente) —
honestidade primeiro (spec §2.3).

## D46 — Suite de fuga também dentro da microVM (§8.1)
Novo `tests/integration/test_escape_vm.py` corre os mesmos programas
hostis com `--profile vm-paranoico`: contidos e reportados (rede off sem
tentativas, escritas só no área da VM devolvidas pelo agente, timeout,
memória) e recusa com exit 3 sem imagem. Marcador `needs_vm` salta quando
KVM/qemu/imagem faltam — salto sempre contabilizado (§8.4.3).

## D47 — `--detail full` é agora distinto de `normal` (§2.1.5)
`full` não corta nada, avisa que está completo e declara em
`monitors_unavailable` quando as syscalls não foram observadas (perfil sem
monitor_syscalls). `brief` continua a reduzir.

## D48 — Token da API nunca na URL (WebSocket incluído)
O WebSocket de logs aceitava `?token=`; URLs com segredos ficam em logs e
histórico. Passa a aceitar apenas os mesmos headers do REST
(`X-API-Token` ou `Authorization: Bearer`). A consola web não usa o
WebSocket (polling incremental), por isso nada perde funcionalidade.
