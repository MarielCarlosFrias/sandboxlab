# Modelo de segurança do SandboxLab

## O que o SandboxLab protege (backend bwrap, nível 1)

- **Sistema de ficheiros:** raiz montada só de leitura; escrita apenas numa
  pasta temporária descartável. Nada persiste excepto o relatório.
- **Rede:** desligada por omissão (`--unshare-net`); qualquer acesso exige um
  perfil que o peça explicitamente.
- **Processos:** namespace de PID próprio, limites por cgroup/rlimits, e
  `--die-with-parent` garante que a árvore morre no fim.
- **Capacidades:** `--cap-drop ALL` retira todas as capacidades Linux.
- **Saída do programa:** tratada como não confiável — sanitizada, truncada e
  marcada `untrusted: true` no relatório.

## Rede loopback e proxy-log

- `loopback` cria uma network namespace isolada, sem interfaces externas, com
  `127.0.0.1` funcional. As capabilities temporárias do setup são removidas
  antes do relay e do payload.
- `proxy-log` usa um broker por execução, acessível apenas por um socket UNIX
  explicitamente montado. O payload permanece sem interfaces externas; um relay
  em loopback encaminha HTTP/CONNECT ao broker. Não há partilha da rede do host.
- O broker aplica política de destino, limites e timeouts e regista destino,
  porto, protocolo e bytes. DNS/UDP direto e ligações que ignoram o proxy não
  têm rota externa. Aplicações que não respeitam o proxy não recebem esse
  acesso alternativo.

## Falhar fechado

Se a máquina não consegue garantir o nível exigido pelo perfil, o SandboxLab
**recusa executar** (exit code 3). Nunca degrada em silêncio; quando um
mecanismo mais fraco é usado por necessidade (ex.: rlimits em vez de
cgroups), isso é registado em `monitors_unavailable` no relatório.

## O que o SandboxLab NÃO protege (sê honesto contigo)

1. **Exploits de kernel.** bwrap usa namespaces do kernel Linux; um exploit
   no kernel pode escapar. Para malware desconhecido/hostil, usa um perfil
   com `min_isolation_level = 0` (microVM, fase 9) ou uma VM completa.
2. **Malware avançado** com técnicas anti-análise pode simplesmente não
   mostrar comportamento malicioso dentro do sandbox. O relatório dá
   **evidências e risco heurístico**, nunca um veredicto de «seguro».
3. **Canais laterais de hardware** (Spectre/Meltdown e afins) não são
   mitigados por sandboxes de processos.
4. **Dados fora do sandbox acessíveis pela rede**, se usares um perfil com
   rede ativa (o relatório avisa sempre que isso acontece).
5. O nível 4 (pasta temporária + rlimits) **não é um sandbox** e só existe
   atrás da flag `--allow-weak-isolation`.

## Superfície do próprio SandboxLab

- Nunca corre nada como root (recusa se `euid == 0`).
- Comandos construídos como listas, nunca `shell=True`.
- Variáveis de ambiente do utilizador não entram no sandbox (lista branca).
- Nomes de ficheiros e caminhos são sanitizados (sem `..`, sem symlinks
  para fora).
- O cache do probe e os relatórios ficam em `~/.local/share/sandboxlab/`.
