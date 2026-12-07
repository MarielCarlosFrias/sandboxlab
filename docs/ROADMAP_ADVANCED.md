# Roadmap da plataforma avançada

Este documento é um plano de trabalho, não uma declaração de funcionalidades
já existentes. Cada marco só fica concluído com implementação, testes
negativos, documentação e evidência real no ambiente aplicável.

## Regras de segurança do trabalho

- Desenvolvimento no ramo `feat/advanced-platform`; um commit por marco.
- Nenhuma opção incompatível com o isolamento é ativada em silêncio.
- Rede, syscalls e permissões continuam fechadas por omissão.
- Funcionalidades não suportadas falham com erro explícito, nunca fingem
  proxy, quota, monitorização ou contenção.
- Suite completa, Ruff, formatter, ASan/UBSan e selftest real depois de cada
  alteração ao agente VM. Windows/WSL/WHPX só constam como validados quando
  executados nesses sistemas.
- A execução de código hostil fica confinada ao backend adequado; probes
  adversariais nunca correm no host.

## Marcos

1. **Fundação de rede — CONCLUÍDA:** loopback dentro de namespace isolado e
   proxy-log com broker por execução, HTTP/CONNECT, política de destino,
   limites e registo de destino/porto/volume. Evidência: 338 testes passados,
   incluindo ligação loopback real, proxy HTTP e CONNECT, capabilities a zero
   e bloqueio de bypass TCP/UDP. IPv6/DNS especializado e testes de
   concorrência alargada ficam para o reforço contínuo, não como validação
   já realizada.
2. **Enforcement e observação — CONCLUÍDO:** denylist estática seccomp com
   `EPERM`, cgroups verificados com `systemd-run --user`, modo `full` com
   `strace %all` e agregação compatível. Evidência: 375 testes passados e 3
   skips; launcher com I/O normal preservado e chamadas perigosas bloqueadas.
   Benchmarks: help <200 ms, RSS <60 MiB, probe <20 ms e bwrap <300 ms na
   amostra válida; boot VM continua acima de 1,5 s e fica para otimização.
3. **VM para aplicações reais — 9p, warm-pool e meta fria CONCLUÍDOS:**
   bundles e runtimes dinâmicos/Python por 9p read-only, sem limite de 8 MB,
   fallback explícito VFAT/vsock, relatório de transporte/mounts e prova EROFS.
   Evidência: 391 testes passados e 3 skips; selftest 12/12, Python dinâmico e
   bundle com imports/dados reais. A imagem `minimal` também passa o selftest
   12/12 e runtime/bundle. Tentativa intermédia com kernel `minimal` deu
   vm_boot.p95=1836,8 ms; a medición oficial final com o kernel instalado deu
   vm_boot.p95=392,1 ms, abaixo da meta de 1500 ms.
   Detalhes reproduzíveis em docs/MINIMAL_KERNEL.md. Warm-pool opt-in
   implementado com reset, leases, cancelamento destrutivo e testes reais;
   vm_warm_acquire.p95=0,025 ms. Benchmark frio oficial vm_boot.p95=392,1 ms,
   abaixo da meta de 1500 ms; selftest 12/12 e runtime/bundle passaram. Ver
   docs/VM_WARM_POOL_DESIGN.md e docs/MINIMAL_KERNEL.md.
4. **Cadeia de fornecimento — CONCLUÍDA:** manifesto canónico e SBOM,
   initramfs reproduzível, assinatura/verificação minisign com chaves locais,
   instalação/atualização/remoção com staging e rollback. Evidência: 398 testes
   passados e 3 skips; assinatura/adulteração, permissões, rollback e bytes
   reproduzíveis cobertos. Repositório público continua fora de âmbito.
5. **Plataformas:** Podman rootless e Windows/WSL/WHPX reais, com skips
   explícitos quando o ambiente não existir e sem declarar validação simulada.
6. **Jobs e auditoria — CONCLUÍDO:** fila SQLite, estados duráveis,
   quotas/backpressure, recuperação de crashes, concorrência, cancelamento,
   relatório JSON e log append-only com hash chain. API POST/GET jobs, cancel
   e eventos integrada. Evidência: 412 testes passados e 3 skips; 27 testes
   focados no runner/endpoints.
7. **SDK e políticas — CONCLUÍDO:** ferramentas tipadas, scopes de ficheiros,
   rede/processos, allow/ask/deny e exceções one-shot com expiração, auditoria
   hash-chain e API de avaliação/aprovação/consumo. Evidência: 23 testes SDK,
   3 testes API; persistência SQLite transacional e replay após restart
   rejeitado. 15 testes focados no SDK/API persistente.
8. **Orquestração — CONCLUÍDO:** scheduler RRULE com fusos/DST, poll/ack
   explícitos, goals persistentes com revisões e subagentes com árvore,
   mensagens e cancelamento. Evidência: 10 testes scheduler, 6 goals, 5
   subagentes e 4 API. `SchedulerService` adiciona entrega at-least-once,
   retries/dead-letter e histórico; workers explícitos guardam resultados.
   Evidência adicional: 24 testes de workers/entrega e 6 testes API.
9. **Consola e artefactos — CONCLUÍDO:** interface Web autenticada em `/web`,
   CSP, eventos/logs, cancelamento, uploads/downloads com SHA-256 e ligação
   artefacto↔execução↔relatório. Evidência: 35 testes artefactos, 16 Web, 1
   montagem e packaging wheel/sdist/PyInstaller.
10. **Revisão final — CONCLUÍDA:** 661 testes passados e 6 skips na suite
    global, Ruff/formatter limpos, wheel/sdist e selftest frio 12/12.
    GUI desktop/Web com opções avançadas, logs incrementais, artefactos,
    acessibilidade e testes de concorrência. Execução Linux real na GUI com
    stdout antes do fim, diagnóstico separado e parser `strace` validado.
    `vm_boot.p95=392,1 ms` e `vm_warm_acquire.p95<0,03 ms`. Podman rootless
    local validado; adaptador LLM real com testes HTTP locais e entrega
    transacional exactly-once para handlers compatíveis. Workflow CI preparado
    e executado localmente. Windows/WSL/WHPX e CI remoto continuam sem
    evidência por não existir host/remote configurado.

11. **Análise e quality gates — CONCLUÍDO:** comparação estruturada de duas
    execuções com hashes, diffs e evidência incompleta explícita; verificação
    pós-hoc de exit/risco/rede/ficheiros/syscalls/recursos na CLI e API.
    Comparação no Histórico da GUI com worker em background. Evidência: 712
    testes passados e 6 skips, incluindo runs Linux reais, truncamento, inputs
    hostis e quality gates. Detalhes em docs/ANALYSIS.md.
12. **Formatos Windows — CONCLUÍDO:** perfil explícito `windows-sandbox`
    restringe PE/batch ao backend Windows Sandbox e falha fechado quando não
    existe; Linux rejeita PE/batch antes de executar, sem Wine/fallback.
    GUI adapta seletor e opções incompatíveis. Evidência: 719 testes passados
    e 6 skips; testes simulados Windows, sem validação Windows real neste host.
13. **Polimento final — CONCLUÍDO:** `vm status` mostra kernel/perfil/vsock/9p
    do manifest; `vm install` faz refresh automático do probe; bundles
    suportados em Windows Sandbox (read-only) e WSL2 (cópia controlada com
    limite e sem symlinks); docs desatualizados corrigidos.
14. **Supply chain e disco de entradas — CONCLUÍDO:** disco VFAT de entradas
    em Python puro (`vm/fatdisk.py`, sem mtools/dosfstools, determinístico e
    fail-closed), montado read-only em `/inputs`; `vm install --url` com HTTPS,
    cap de tamanho, redirects só HTTPS e ativação só após minisign+SHA256SUMS
    com `--public-key` fixada (testado com servidor HTTP local). Evidência:
    750 testes passados e 6 skips, selftest real da microVM 12/12 OK,
    run bwrap real pós-alterações.
15. **Prontidão de publicação — CONCLUÍDA:** metadados PyPI (classifiers,
    keywords, SPDX MIT), LICENSE, --version, CHANGELOG consistente, índice de
    docs, CONTRIBUTING, RELEASE.md, issue templates e workflow de release por
    tag com PyPI OIDC. Evidência local: wheel+sdist built, twine check PASSED,
    instalação real do wheel num venv limpo com run bwrap real; 727 testes
    passados e 6 skips (738 na suite final). PyPI/remote CI ainda não
    executados (sem remote).

## Baseline

- Commit base: `e2b8ee0` em `master`.
- Evidência existente: 324 testes passados e 3 ignorados; selftest microVM
  11/11; Ruff e formatter limpos; ASan/UBSan do agente `ALL OK`.
- Ainda não existe evidência local de Windows/WSL/WHPX nem de execução do CI
  remoto após as últimas alterações.
