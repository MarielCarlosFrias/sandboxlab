# Changelog

Todas as mudanças notáveis deste projeto são documentadas neste ficheiro.
O formato segue [Keep a Changelog](https://keepachangelog.com/pt/1.1.0/) e a
versão segue [Semantic Versioning](https://semver.org/lang/pt/).

## [0.1.0] - 2026-11-29

Primeira versão pública.

### Adicionado

- CLI \`sandboxlab\` com \`--json\`: \`run\`, \`probe\`, \`profiles\`, \`runs\` (inclui
  \`compare\` e \`verify\`), \`settings\`, \`benchmark\`, \`doctor\`, \`guide\`, \`vm\`,
  \`wsl\`, \`jobs\`, \`policy\`, \`schedule\`, \`agents\`, \`api\`, \`mcp\`, \`gui\` e
  \`--version\`.
- Backends de isolamento: bubblewrap+seccomp (Linux), microVM QEMU/KVM com
  9p read-only e warm-pool, Podman rootless, WSL2+bwrap, Windows Sandbox e
  Job Objects (fraco, explícito). Seleção pelo perfil, sem fallback silencioso.
- Perfis \`strict\`, \`paranoico\`, \`build\`, \`lenient\`, \`vm-paranoico\` e
  \`windows-sandbox\` (restringe PE/.exe ao Windows Sandbox).
- Rede: \`none\`, \`loopback\` isolado, \`proxy-log\` com broker por execução,
  HTTP/CONNECT, políticas de destino e contabilização de bytes; \`allow\` explícito.
- Observação: strace fora do sandbox, syscalls bloqueadas/executadas, trace
  completo agregado, ficheiros acedidos e diff de \`/work\` com SHA-256.
- microVM: imagem reproduzível local (kernel, busybox, agente C), manifesto
  canónico, SBOM, assinatura/verificação minisign, instalação com staging e
  rollback; sem repositório público nem transferências de rede.
- Jobs duráveis em SQLite com quotas, cancelamento, recuperação de crash e
  auditoria hash-chain; runner assíncrono e endpoints REST.
- Políticas allow/ask/deny com aprovações one-shot persistentes, expiração e
  auditoria; comandos e API dedicados.
- Scheduler RRULE com fusos horários, entregas at-least-once com retries e
  dead-letter, e exactly-once transacional para handlers compatíveis.
- Subagentes persistentes com mensagens, cancelamento e workers LLM explícitos
  (endpoint/modelo via variáveis de ambiente; nenhum fornecedor implícito).
- Consola Web \`/web\` autenticada por token (CSP, sem HTML executável) com
  separadores Executar, Jobs, Políticas, Scheduler, Agentes e Sistema, logs
  incrementais, artefactos com SHA-256 e selftest/benchmarks reais.
- GUI desktop PySide6 com saída ao vivo em Resultado, diagnóstico, histórico,
  comparação de duas execuções, tema claro/escuro e opções avançadas.
- Análise pós-execução: \`runs compare\` (evidência sem declarar
  reprodutibilidade) e \`runs verify\` (quality gates para CI/agentes).
- API REST local em 127.0.0.1 com token, WebSockets e MCP stdio.
- CI multiplataforma (Linux com bwrap/VM/minisign/Podman e Windows), build de
  wheel/sdist e binários PyInstaller opcionais.

### Segurança

- Recusa executar como root, symlinks de programa/entradas, traversal de
  caminhos e opções não suportadas pelo backend escolhido; falha fechada em
  todo o lado.
- Tokens da API comparados em tempo constante; consola e API nunca expõem
  caminhos do host nem segredos no browser.
- O relatório nunca declara um programa "seguro"; dá evidências e risco
  heurístico com razões (ver \`docs/SECURITY.md\`).

## [Unreleased]
