# Release checklist

This project publishes to PyPI and to GitHub Releases. The public
repository is <https://github.com/MarielCarlosFrias/sandboxlab>
(created 2026-12-07); only the PyPI account configuration (Trusted
Publishing) is missing before the tag can trigger automatic publication.

## Current state (2026-12-08)

Verified locally:

- `./scripts/ci_local.sh` green (Ruff, format, **757 tests passed /
  3 skipped** on the unit suite, core coverage 88%, wheel + sdist).
- `python -m build` + `twine check dist/*` → PASSED.
- Real wheel install in a clean venv: `--version`, `profiles`, `probe`,
  and a real bwrap run OK; `bash scripts/smoke_wheel.sh dist` OK.
- Real `sandboxlab vm selftest`: 12/12 OK.
- `feat/advanced-platform` merged into `master`.
- Public repository created with description and topics; `master`
  pushed (CI workflows running on GitHub since 2026-12-07).

Done on 2026-12-07:

- [x] Remote URL configured (`origin` →
      github.com/MarielCarlosFrias/sandboxlab).
- [x] `[project.urls]` in `pyproject.toml` with the real repository URLs.
- [x] Tag `v0.1.0` moved to the current HEAD (the earlier tag was never
      published).
- [x] README installs from the repository until PyPI publication lands.

Pending (needs your PyPI account — not configurable from here):

- [ ] Create the `sandboxlab` project on PyPI and configure a Trusted
      Publishing *pending publisher* (OIDC) for this repository,
      workflow `release.yml`, environment `pypi`:
      https://pypi.org/manage/account/publishing/
- [ ] Then: `git push origin v0.1.0` — the workflow publishes to PyPI
      and creates the GitHub Release with wheel/sdist attached.

## 0. Prerequisites (once)

1. Create the remote repository (GitHub or equivalent) and add the remote:
   `git remote add origin <url>`
2. Add `[project.urls]` to `pyproject.toml` (Homepage, Documentation,
   Bug Tracker, Changelog) pointing at the real remote. Never invent URLs.
3. On PyPI, register the project and configure **Trusted Publishing**
   (OIDC) for the repository and the release workflow — no tokens in secrets.
4. Protect the main branch with required review and green CI.

## 1. Before tagging

- [ ] Version in `src/sandboxlab/__init__.py` == `pyproject.toml` ==
      entry in `CHANGELOG.md` (enforced by `test_packaging.py`).
- [ ] `CHANGELOG.md` updated under the new version; `## [Unreleased]` clean.
- [ ] `./scripts/ci_local.sh` green (Ruff, format, tests, build).
- [ ] Remote CI green on the branch (Linux + Windows), including the
      conditional VM/minisign/Podman jobs when the runner supports them.
- [ ] `docs/PLATFORM_VALIDATION.md` updated: only mark platforms as
      validated if remote CI actually ran them.

## 2. Build and locally validate the package

```bash
rm -rf dist build
.venv/bin/python -m build --wheel --sdist
.venv/bin/python -m twine check dist/*
# real install in a clean venv:
python3 -m venv /tmp/sandboxlab-release-check
/tmp/sandboxlab-release-check/bin/pip install dist/*.whl
/tmp/sandboxlab-release-check/bin/sandboxlab --version
/tmp/sandboxlab-release-check/bin/sandboxlab --help >/dev/null
/tmp/sandboxlab-release-check/bin/sandboxlab probe --json
```

## 3. Tag and publish

```bash
git tag -a v0.1.0 -m "SandboxLab 0.1.0"
git push origin v0.1.0
```

The `.github/workflows/release.yml` workflow runs on the `v*` tag: it
builds, validates with twine, publishes to PyPI via OIDC, and creates the
GitHub Release with the wheel and sdist attached.

## 4. microVM image

There is no public image repository (by scope decision). Users run
`sandboxlab vm install --from-local` or import a signed image with
`sandboxlab vm install --from <dir>` + `sandboxlab vm verify`. If images
are ever distributed, that release must also publish `SHA256SUMS` plus the
minisign signature and update `docs/MINISIGN_ACCEPTANCE.md`.

## 5. Announcement

- Update the README/PyPI page if installation changed.
- Record the release in the CHANGELOG and, if applicable, migration notes.
- Never announce Windows/WSL/WHPX validation, remote CI, or PyPI
  publication without real evidence from those systems.
