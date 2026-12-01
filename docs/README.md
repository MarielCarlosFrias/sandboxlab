# Documentação do SandboxLab

Índice dos documentos em `docs/`.

## Começar

- [USAGE.md](USAGE.md) — onde e como usar: instalação, primeiros comandos, CLI,
  GUI, consola Web, API, MCP, análise e quality gates, por plataforma.
- [README.md](../README.md) — visão geral e exemplos rápidos.

## Segurança e contratos

- [SECURITY.md](SECURITY.md) — modelo de segurança: o que cada backend protege
  e o que **não** protege; como reportar vulnerabilidades.
- [REPORT_SCHEMA.md](REPORT_SCHEMA.md) — schema 1.0 do relatório JSON (contrato
  estável consumido por humanos e agentes).
- [ESPECIFICACAO.md](ESPECIFICACAO.md) — especificação técnica usada na
  implementação.
- [DECISIONS.md](DECISIONS.md) — decisões de implementação numeradas (D1, D2…).

## Avançado

- [ADVANCED_CONTROL_PLANE.md](ADVANCED_CONTROL_PLANE.md) — jobs, políticas,
  scheduler, goals, subagentes, LLM, consola e limites verificados.
- [ROADMAP_ADVANCED.md](ROADMAP_ADVANCED.md) — marcos concluídos e pendentes,
  com evidências.
- [ANALYSIS.md](ANALYSIS.md) — comparação de duas execuções e quality gates
  pós-execução (`runs compare` / `runs verify`).
- [LLM_WORKER.md](LLM_WORKER.md) — adaptador LLM explícito (endpoint/modelo por
  variáveis de ambiente; nenhum fornecedor implícito).
- [VM_WARM_POOL_DESIGN.md](VM_WARM_POOL_DESIGN.md) — warm-pool de microVMs e
  medições de boot frio/quente.
- [MINIMAL_KERNEL.md](MINIMAL_KERNEL.md) — kernel minimalista da microVM e
  medições.

## Validação e CI

- [CI.md](CI.md) — pipeline CI reproduzível e como correr localmente.
- [PLATFORM_VALIDATION.md](PLATFORM_VALIDATION.md) — matriz de validação por
  plataforma; o que foi e não foi validado.
- [PODMAN_ACCEPTANCE.md](PODMAN_ACCEPTANCE.md) — evidência real de Podman
  rootless sem rede nem capabilities.
- [MINISIGN_ACCEPTANCE.md](MINISIGN_ACCEPTANCE.md) — evidência real de
  assinatura/verificação minisign das imagens da microVM.

## Processo interno

- [HANDOFF.md](HANDOFF.md) — estado do projeto para a próxima sessão/modelo.
- [../CONTRIBUTING.md](../CONTRIBUTING.md) — como contribuir.
- [../RELEASE.md](../RELEASE.md) — checklist de publicação de uma release.
- [../CHANGELOG.md](../CHANGELOG.md) — histórico de versões.
