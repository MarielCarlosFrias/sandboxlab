# Onde e como usar o SandboxLab

O SandboxLab executa programas isolados e devolve um relatório estruturado.
Pode ser usado pela CLI, pela API REST/consola Web, por MCP ou por workers
explícitos de subagentes. O relatório apresenta evidências, não uma declaração
de que o programa é seguro.

## Onde executar

Neste checkout:

```bash
cd "/home/theking1x/Harnerss Deepseek/sandboxlab"
.venv/bin/sandboxlab doctor --json
.venv/bin/sandboxlab guide --json
.venv/bin/sandboxlab probe --json
```

Depois de `pip install .`, o comando é simplesmente `sandboxlab`. Os
binários opcionais ficam em `dist/sandboxlab` e `dist/sandboxlab-gui`.
A wheel e o sdist são criados em `dist/` com `python -m build`.

Nesta máquina existe KVM/QEMU, imagem VM otimizada, minisign e Podman
rootless em cache. Windows/WSL/WHPX não está disponível e não é simulado.

## Primeiros passos

```bash
.venv/bin/sandboxlab doctor
.venv/bin/sandboxlab vm selftest
.venv/bin/sandboxlab run ./ola.sh --profile vm-paranoico --json
```

O selftest executa uma microVM real e verifica 12 propriedades de isolamento.
O benchmark frio medido nesta máquina foi `vm_boot.p95=392,1 ms`.

Gestão da imagem da microVM:

```bash
sandboxlab vm status                                  # kernel/perfil/vsock/9p/assinatura
sandboxlab vm install --from-local                    # build offline local
sandboxlab vm install --url https://HOST/imagem --public-key chave.pub
sandboxlab vm verify PASTA --public-key chave.pub     # verifica antes de instalar
```

`--url` exige HTTPS (HTTP de loopback só com `SANDBOXLAB_ALLOW_INSECURE_IMPORT=1`,
só para testes), cap de tamanho, redirects apenas para HTTPS e chave pública
minisign **fixada**; a imagem só ativa depois de assinatura + SHA256SUMS
válidos. O disco de entradas VFAT (fallback quando o 9p está desligado) é
escrito em Python puro (`vm/fatdisk.py`), sem `mtools`/`dosfstools`, e o guest
monta-o read-only em `/inputs`.

## Executar programas e bundles

```bash
# Perfil normal (bwrap quando disponível)
sandboxlab run ./programa --json

# MicroVM KVM (nível 0)
sandboxlab run ./ola.sh --profile vm-paranoico --json

# Bundle com ponto de entrada e dados
sandboxlab run ./minha-app --entrypoint bin/main.py --input dados.txt --json

# Warm-pool process-local; uma CLI isolada ainda paga o boot inicial
sandboxlab run ./ola.sh --profile vm-paranoico --warm-pool --json

# Medição fria e aquisição quente separadas
sandboxlab benchmark --include-vm --include-warm-pool --json
```

O pool é opt-in. Em API/jobs, VMs podem ser reutilizadas enquanto o processo
está ativo. Cancelamento ou erro de protocolo destrói a VM afetada.

## Jobs duráveis

```bash
# Persistir sem iniciar um worker
sandboxlab jobs submit ./ola.sh --profile vm-paranoico --json

# Ver a fila sem executar nada
sandboxlab jobs list --json
sandboxlab jobs show <job_id> --json

# Processar a fila neste processo e terminar quando estiver vazia
sandboxlab jobs work --json

# Consultar ou cancelar
sandboxlab jobs events <job_id> --json
sandboxlab jobs cancel <job_id> --json
sandboxlab jobs audit --json
```

`jobs submit` não executa o programa. `jobs work` é o comando explícito
que inicia o processamento local. A API REST oferece o serviço duradouro
equivalente.

## Políticas e aprovações one-shot

Exemplo de política que permite pedir aprovação apenas para leitura numa pasta:

```bash
cat > /tmp/policy.json <<'JSON'
{"default_decision":"deny","rules":[{"action":"read","decision":"ask","path":"/tmp/sandboxlab-allow"}]}
JSON
mkdir -p /tmp/sandboxlab-allow

sandboxlab policy evaluate read --path /tmp/sandboxlab-allow/file.txt --policy @/tmp/policy.json --json
sandboxlab policy request read --path /tmp/sandboxlab-allow/file.txt --policy @/tmp/policy.json --json
```

O segundo comando devolve `"id"` com estado `pending`. A aprovação e o
consumo são passos explícitos:

```bash
sandboxlab policy approve "$ID" --policy @/tmp/policy.json --json
sandboxlab policy consume "$ID" --path /tmp/sandboxlab-allow/file.txt --policy @/tmp/policy.json --json
sandboxlab policy show "$ID" --policy @/tmp/policy.json --json
sandboxlab policy audit --policy @/tmp/policy.json --json
```

Uma segunda utilização do mesmo ID falha. A API usa SQLite em
`<data_dir>/approvals.db`; a cadeia de auditoria também é verificada.

## Scheduler e subagentes

```bash
# Criar um destinatário persistente
sandboxlab agents create worker --json

# Criar uma tarefa sem iniciar trabalho
sandboxlab schedule create "exemplo" "executar tarefa" \
  --rrule $'DTSTART:20260101T090000Z\nRRULE:FREQ=DAILY;COUNT=1' --json

# Entregar uma ocorrência apenas ao destinatário explícito
sandboxlab schedule run-once --agent worker --json

# Consultar estado e histórico
sandboxlab schedule list --json
sandboxlab agents messages worker --json
sandboxlab schedule delete <task_id> --json
```

Sem `--agent`, `run-once` não executa nem reconhece ocorrências. A entrega
normal é at-least-once. `TransactionalSchedulerService` suporta exactly-once
apenas para efeitos feitos na mesma transação SQLite.

## LLM explícito

Nenhum fornecedor é escolhido ou contactado por omissão. Configure endpoint e
modelo antes de usar `--llm`:

```bash
export SANDBOXLAB_LLM_ENDPOINT=http://127.0.0.1:8000/v1/chat/completions
export SANDBOXLAB_LLM_MODEL=local-model
# Opcional: export SANDBOXLAB_LLM_API_KEY=...

sandboxlab agents run llm-worker --message "Resume o projeto" --llm --json
```

O adaptador usa HTTP real, valida resposta e aplica políticas de rede. Não
houve validação de um fornecedor externo nesta máquina; os testes usam um
servidor HTTP local.

## API REST e consola Web

```bash
sandboxlab api --port 8765
```

Abrir `http://127.0.0.1:8765/web`. A consola visual tem seis separadores:

- **Executar**: submeter programa/bundle, argumentos com aspas, limites,
  rede, monitorização, warm-pool e opções de isolamento explícitas.
- **Jobs**: projeção sem caminhos do host, logs incrementais UTF-8,
  cancelamento e upload/download de ficheiros.
- **Políticas**: avaliar, criar, aprovar e consumir aprovações one-shot e ver
  auditoria.
- **Scheduler**: criar/pausar/retomar tarefas e entregar ocorrências a um agente;
  `new`/`new_once` só executam com worker LLM explícito.
- **Agentes**: criar subagentes, enviar mensagens e ativar worker LLM explícito.
- **Sistema**: diagnóstico, selftest real e benchmark frio/quente.

A navegação suporta rato, Tab, setas, Home e End. Os separadores têm foco e
estado ARIA; ações longas bloqueiam o botão para evitar submissões duplicadas.
A shell é local, mas os dados exigem o mesmo token da API, guardado em
`<data_dir>/api_token`:

```bash
TOKEN=$(cat ~/.local/share/sandboxlab/api_token)
curl -H "X-API-Token: $TOKEN" http://127.0.0.1:8765/jobs
curl -H "X-API-Token: $TOKEN" http://127.0.0.1:8765/schedule
curl -H "X-API-Token: $TOKEN" http://127.0.0.1:8765/agents
```

Também existem endpoints para políticas, entregas e artefactos. O servidor
fica apenas em `127.0.0.1`; não o exponha publicamente sem outra camada de
autenticação.

## MCP e GUI

```bash
sandboxlab mcp
sandboxlab gui
```

A ferramenta MCP `sandbox_run` expõe só um subconjunto deliberadamente
restrito do `RunRequest` (programa, argumentos, perfil, timeout, memória,
ficheiros de entrada e `entrypoint`, com tetos do servidor que prevalecem).
Rede, CPU, `max_processes`, warm-pool, partilha de ecrã/áudio e
`fs_writable_paths` ficam de fora por design: um agente não pode pedir ao
servidor MCP mais do que a configuração local autorizou. Para essas
opções usa a CLI, a API ou a GUI. A ferramenta aceita ainda
`monitor_syscalls=true` e `detail` (`brief`/`normal`/`full`) para o
relatório vir com a observação completa.

Para um `.exe` ou `.bat` num host Linux (formato não executável aqui),
`sandboxlab analyze <ficheiro> --json` e `POST /system/analyze` devolvem
análise estática sem executar: tipo, secções/imports (PE), padrões de
persistência/execução remota/evasão em scripts e URLs embutidas. Na GUI,
«Analisar (1 clique)» faz o mesmo e, se o formato correr nesta máquina,
executa a seguir com a observação ligada. O relatório de qualquer
execução inclui os blocos `static` e `explanation` (linguagem simples).

A GUI desktop requer PySide6 e uma sessão gráfica. O binário CLI não inclui
PySide6. A janela inclui opções avançadas equivalentes à CLI, tema claro/escuro,
F5 para atualizar o probe, Ctrl+D para alternar o tema, histórico em thread
separada, replay, rede e tabela de syscalls. Ao fechar durante uma execução,
solicita cancelamento e aguarda as threads auxiliares com limite de tempo.

### Executar um programa Linux na GUI desktop

1. Abrir `sandboxlab gui` e ficar na aba **Executar**.
2. Em **Programa**, escolher **Procurar…** e selecionar o executável Linux,
   script ou binário. Ao escolher um symlink no seletor, a GUI resolve e mostra
   o ficheiro real; caminhos symlink escritos manualmente continuam a ser
   rejeitados pelo motor.
3. Escrever argumentos se necessário, por exemplo `"olá GUI Linux"`.
4. Escolher `strict` para bwrap ou `vm-paranoico` para a microVM. Para programas
   de terminal não é necessário partilhar ecrã nem áudio.
5. Clicar **Executar no sandbox**. A aba **Resultado → Saída ao vivo** abre
   imediatamente e mostra stdout/stderr enquanto o processo ainda corre.
6. No fim, abrir **Resultado → Diagnóstico** para Ficheiros, Syscalls, Rede e
   Replay. É possível guardar a saída, guardar/copiar o JSON e abrir a pasta do
   relatório.

Uma aplicação Linux gráfica não fica embutida na aba Resultado: a aba mostra a
saída e as evidências. Para a janela do programa aparecer separadamente, é
necessário ativar explicitamente **Partilhar a sessão gráfica**, o que
enfraquece o isolamento. Num host Windows, executáveis Linux exigem o backend
WSL configurado; não são executados nativamente pelo Windows.

A integração offscreen executa um binário Linux real e comprova que a primeira
linha de stdout aparece antes de o processo terminar.

## Comparação e quality gates

```bash
sandboxlab runs compare BASE_ID NEW_ID --json
sandboxlab runs verify NEW_ID --require-exit 0 --max-risk low \
  --forbid-network --forbid-file-changes --json
```

A comparação também aceita ficheiros `report.json` e sinaliza evidência
truncada como incompleta. A verificação é pós-hoc: exit 0 se todas as regras
passarem, exit 1 se falharem. Na GUI desktop, selecione duas execuções no
Histórico e clique **Comparar 2 execuções**. Detalhes e API em
[ANALYSIS.md](<ANALYSIS.md>).

## CI e validação

```bash
./scripts/ci_local.sh
```

O pipeline local executa Ruff, formatter, testes e build. O workflow está em
`.github/workflows/advanced-platform.yml`. O CI remoto ainda não foi
executado porque este checkout não tem remote configurado; é necessário
configurar um remote e fazer push para obter essa evidência independente.

## Windows

Num host Windows real, use `.venv\\Scripts\\sandboxlab` com os mesmos
perfis e opções. WSL2/WHPX só é usado quando o probe confirma disponibilidade.

### Ficheiros `.exe`

Um `.exe` Windows (PE/COFF) **não é um executável Linux**:

- **Linux:** o SandboxLab não executa PE nativamente. Não há integração com
  Wine nem fallback que finja compatibilidade. Execute binários Linux ELF,
  scripts ou bundles Linux.
- **Windows:** escolha o perfil explícito `windows-sandbox` para usar o backend
  Windows Sandbox (nível 2), disponível apenas quando o probe confirma o
  componente Windows Sandbox em edições suportadas. O perfil evita escolher WSL
  ou a microVM Linux por engano e não faz fallback silencioso.

```powershell
.venv\Scripts\sandboxlab probe
.venv\Scripts\sandboxlab run .\programa.exe --profile windows-sandbox --json
```

Na GUI Windows, escolha o mesmo perfil em **Executar → Perfil**. stdout/stderr
e os diagnósticos aparecem em **Resultado**, como nas execuções Linux. O Windows
Sandbox não devolve o exit code do programa neste backend (`exit_code=null`);
não interprete isso como sucesso. Só uma instância Windows Sandbox é usada de
cada vez. `cpu_percent`, `max_processes`, `monitor_syscalls`, partilha de
ecrã/áudio e pastas graváveis não são suportados neste backend; a GUI impede
essas opções em vez de fingir que foram aplicadas.

Sem Windows Sandbox, um `.exe` pode usar **Job Objects** (nível 4, fraco) apenas
com uma escolha explícita de isolamento fraco; não é equivalente ao Windows
Sandbox nem a uma microVM. WSL2 serve para programas Linux, não para lançar
`.exe` Windows, porque o interop da distro dedicada está desligado.

**Bundles (pastas) no Windows:** `windows-sandbox` mapeia a pasta do programa
só de leitura (nunca gravável; só a pasta de saída é gravável) e o WSL2 copia
a pasta para o sistema próprio da distro com limite das definições. Código e
testes puros existem, mas estes caminhos **não foram validados num host
Windows real** — o CI `windows-latest` é a via de validação.

Neste checkout, Windows não foi validado localmente; os testes condicionais e
o workflow Windows fornecem a via de validação adequada.
