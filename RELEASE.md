# Checklist de publicação de uma release

Este projeto publica no PyPI e em releases do repositório remoto. Neste
momento o checkout local **não tem remote configurado** e nenhuma release foi
publicada; os passos abaixo são o plano executável assim que existir remote.

## Estado atual (rehearsal local, 2026-12-01)

Feito e verificado nesta máquina, sem remote público:

- ./scripts/ci_local.sh verde (Ruff, format, **750 testes passados / 6 skips**,
  wheel + sdist).
- python -m build + twine check dist/* → PASSED.
- Instalação real do wheel num venv limpo: --version, profiles, probe e run
  real via bwrap OK.
- sandboxlab vm selftest real: 12/12 OK.
- Ramo feat/advanced-platform fundido no master e tag v0.1.0 criada.
- Push de master + tag provado contra um origin bare local (plumbing OK;
  esse origin de rehearsal foi removido depois). Num remote real, o workflow
  release.yml corre no push da tag v*.

Pendente e IMPOSSÍVEL nesta máquina (não há remote nem credenciais):

- [ ] URL real do remote (GitHub ou equivalente) em "git remote add origin".
- [ ] [project.urls] no pyproject.toml com esse URL.
- [ ] Projeto criado no PyPI + Trusted Publishing (OIDC) ligado ao repositório.
- [ ] git push origin master --tags → dispara CI e, na tag, a release/PyPI.

## 0. Pré-requisitos (uma vez)

1. Criar o repositório remoto (GitHub ou equivalente) e adicionar o remote:
   `git remote add origin <url>`
2. Adicionar `[project.urls]` ao `pyproject.toml` (Homepage, Documentation,
   Bug Tracker, Changelog) apontando para o remote real. Não inventar URLs.
3. No PyPI, registar o projeto e configurar **Trusted Publishing** (OIDC) para o
   repositório e o workflow de release — sem guardar tokens em segredos.
4. Proteger a branch principal com revisão obrigatória e CI verde obrigatório.

## 1. Antes de etiquetar

- [ ] Versão em `src/sandboxlab/__init__.py` == `pyproject.toml` == entrada em
  `CHANGELOG.md` (o teste `test_packaging.py` valida isto).
- [ ] `CHANGELOG.md` atualizado na secção da nova versão; `## [Unreleased]` limpo.
- [ ] `./scripts/ci_local.sh` verde (Ruff, format, testes, build).
- [ ] CI remoto verde no ramo (Linux + Windows), incluindo jobs condicionais
  de VM/minisign/Podman quando o runner os suportar.
- [ ] `docs/PLATFORM_VALIDATION.md` atualizado: só marcar plataformas como
  validadas se o CI remoto as executou de verdade.

## 2. Build e validação local do pacote

```bash
rm -rf dist build
.venv/bin/python -m build --wheel --sdist
.venv/bin/python -m twine check dist/*
# instalação real num venv limpo:
python3 -m venv /tmp/sandboxlab-release-check
/tmp/sandboxlab-release-check/bin/pip install dist/*.whl
/tmp/sandboxlab-release-check/bin/sandboxlab --version
/tmp/sandboxlab-release-check/bin/sandboxlab --help >/dev/null
/tmp/sandboxlab-release-check/bin/sandboxlab probe --json
```

## 3. Etiquetar e publicar

```bash
git tag -a v0.1.0 -m "SandboxLab 0.1.0"
git push origin main --tags
```

O workflow `.github/workflows/release.yml` corre no tag `v*`: compila,
valida com twine, publica no PyPI via OIDC e cria a release no GitHub com o
wheel e o sdist em anexo.

## 4. Imagem da microVM

Não há repositório público de imagens (por decisão de âmbito). Os
utilizadores usam `sandboxlab vm install --from-local` ou importam uma
imagem assinada com `sandboxlab vm install --from <dir>` +
`sandboxlab vm verify`. Se no futuro houver distribuição de imagens, essa
release deve publicar também `SHA256SUMS` + assinatura minisign e
atualizar `docs/MINISIGN_ACCEPTANCE.md`.

## 5. Anúncio

- Atualizar o README/PyPI se a instalação mudar.
- Registar a release no CHANGELOG e, se aplicável, notas de migração.
- Nunca anunciar validação de Windows/WSL/WHPX, CI remoto ou PyPI sem
  evidência real desses sistemas.
