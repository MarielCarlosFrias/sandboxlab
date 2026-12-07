# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-11-29

First public release.

### Added

- `sandboxlab` CLI with `--json`: `run`, `probe`, `profiles`, `runs`
  (including `compare` and `verify`), `settings`, `benchmark`, `doctor`,
  `guide`, `vm`, `wsl`, `jobs`, `policy`, `schedule`, `agents`, `api`,
  `mcp`, `gui` and `--version`.
- Isolation backends: bubblewrap+seccomp (Linux), QEMU/KVM microVM with
  read-only 9p and warm pool, rootless Podman, WSL2+bwrap, Windows Sandbox
  and Job Objects (weak, explicit). Backend selected by profile, with no
  silent fallback.
- Profiles `strict`, `paranoico`, `build`, `lenient`, `vm-paranoico` and
  `windows-sandbox` (restricts PE/.exe to Windows Sandbox).
- Networking: `none`, isolated `loopback`, `proxy-log` with a per-run
  broker (HTTP/CONNECT, destination policies, byte accounting); explicit
  `allow`.
- Observation: external strace, blocked/executed syscalls, full aggregated
  trace, accessed files, and `/work` diff with SHA-256.
- microVM: locally reproducible image (kernel, busybox, C agent), canonical
  manifest, SBOM, minisign signing/verification, staged install with
  rollback; no public repository, no downloads.
- Durable SQLite jobs with quotas, cancellation, crash recovery and a
  hash-chain audit log; async runner and REST endpoints.
- Allow/ask/deny policies with persistent one-shot approvals, expiry and
  audit; dedicated commands and API.
- RRULE scheduler with time zones, at-least-once deliveries with retries
  and dead-letter, and transactional exactly-once for compatible handlers.
- Persistent subagents with messaging, cancellation and explicit LLM
  workers (endpoint/model via environment variables; no implicit provider).
- Token-authenticated `/web` console (CSP, no executable HTML) with
  Run/Jobs/Policies/Scheduler/Agents/System tabs, incremental logs,
  SHA-256 artifacts and real selftest/benchmarks.
- PySide6 desktop GUI with live output, diagnostics, history, two-run
  comparison, light/dark themes and advanced options.
- Post-execution analysis: `runs compare` (evidence without claiming
  reproducibility) and `runs verify` (quality gates for CI/agents).
- Local REST API on 127.0.0.1 with token, WebSockets, and stdio MCP.
- Multi-platform CI (Linux with bwrap/VM/minisign/Podman, and Windows),
  wheel/sdist builds and optional PyInstaller binaries.

### Security

- Refuses to run as root, refuses program/input symlinks, path traversal
  and options unsupported by the chosen backend; fails closed everywhere.
- API tokens compared in constant time; console and API never expose host
  paths or secrets in the browser.
- Reports never declare a program "safe"; they provide evidence and a
  heuristic risk level with reasons (see `docs/SECURITY.md`).
