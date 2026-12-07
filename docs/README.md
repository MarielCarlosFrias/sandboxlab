# SandboxLab documentation

Index of the documents in `docs/`. The complete user guide
([USAGE.md](USAGE.md)) is in European Portuguese; this index and the
repository-level documents (README, CONTRIBUTING, RELEASE, SECURITY)
are in English.

## Getting started

- [USAGE.md](USAGE.md) — where and how to use it: installation, first
  commands, CLI, GUI, Web console, API, MCP, analysis and quality gates,
  per platform. (In Portuguese.)
- [README.md](../README.md) — overview and quick examples.

## Security and contracts

- [SECURITY.md](SECURITY.md) — security model: what each backend protects
  and what it does **not**; how to report vulnerabilities.
- [REPORT_SCHEMA.md](REPORT_SCHEMA.md) — report JSON schema 1.0 (stable
  contract consumed by humans and agents).
- [ESPECIFICACAO.md](ESPECIFICACAO.md) — the technical specification used
  for the implementation. (In Portuguese.)
- [DECISIONS.md](DECISIONS.md) — numbered implementation decisions
  (D1, D2, …). (In Portuguese.)

## Advanced

- [ADVANCED_CONTROL_PLANE.md](ADVANCED_CONTROL_PLANE.md) — jobs, policies,
  scheduler, goals, subagents, LLM, console and verified limits.
- [ROADMAP_ADVANCED.md](ROADMAP_ADVANCED.md) — completed and pending
  milestones, with evidence.
- [ANALYSIS.md](ANALYSIS.md) — comparing two executions and post-execution
  quality gates (`runs compare` / `runs verify`).
- [LLM_WORKER.md](LLM_WORKER.md) — explicit LLM adapter (endpoint/model via
  environment variables; no implicit provider).
- [VM_WARM_POOL_DESIGN.md](VM_WARM_POOL_DESIGN.md) — microVM warm pool and
  cold/warm boot measurements.
- [MINIMAL_KERNEL.md](MINIMAL_KERNEL.md) — minimal microVM kernel and
  measurements.

## Validation and CI

- [CI.md](CI.md) — reproducible CI pipeline and how to run it locally.
- [PLATFORM_VALIDATION.md](PLATFORM_VALIDATION.md) — per-platform
  validation matrix; what was and was not validated.
- [PODMAN_ACCEPTANCE.md](PODMAN_ACCEPTANCE.md) — real rootless Podman
  evidence (no network, no capabilities).
- [MINISIGN_ACCEPTANCE.md](MINISIGN_ACCEPTANCE.md) — real minisign
  signing/verification evidence for microVM images.

## Internal process

- [HANDOFF.md](HANDOFF.md) — project state for the next session/model.
- [../CONTRIBUTING.md](../CONTRIBUTING.md) — how to contribute.
- [../RELEASE.md](../RELEASE.md) — release publication checklist.
- [../CHANGELOG.md](../CHANGELOG.md) — version history.
