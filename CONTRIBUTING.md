# Contributing to SandboxLab

Thanks for your interest. This is a security project: any change that
weakens isolation, opens the network by default, or loosens input
validation should be rejected in review.

## Setting up a development environment

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev,api,gui,mcp]"
.venv/bin/pip install twine   # to validate packages before publishing
```

System requirements for the full Linux suite: `bubblewrap`, `strace`,
`libseccomp2`, `busybox-static`; for the microVM: KVM + `qemu-system-x86`
+ `mtools`/`dosfstools` + `minisign`. On Windows: Python 3.11+ and,
optionally, WSL2.

## Before submitting changes

```bash
./scripts/ci_local.sh                    # lint, format, tests (coverage gate), build
.venv/bin/pytest -o addopts='' -q        # full suite (some tests are conditional)
.venv/bin/sandboxlab vm selftest         # if you changed the microVM and KVM exists
```

Rules:

- One branch per topic; small commits with descriptive messages.
- `src/` and `tests/` formatted with Ruff (`ruff check` + `ruff format`).
- New tests for any new behaviour; negative tests for security failure paths.
- Never commit build artefacts (`build/`, `dist/`, caches) or secrets.
- Public/project documentation is in English. User-visible strings inside
  the product itself (CLI/GUI messages) remain in European Portuguese
  (pt-PT) by project convention — see `docs/ESPECIFICACAO.md`.
- Tests run under CPU limits locally if needed (e.g. `taskset -c 0,1`)
  so development machines are not saturated; CI is unrestricted.

## Reporting vulnerabilities

Do not open a public issue for security vulnerabilities. Follow
[docs/SECURITY.md](docs/SECURITY.md) for the reporting channel.

## License

By contributing, you agree that your contribution is licensed under the
project's MIT license ([LICENSE](LICENSE)).
