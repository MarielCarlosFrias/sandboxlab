# Checklist de publicação de uma release

Este projeto publica no PyPI e em releases do repositório remoto.
O repositório público é <https://github.com/MarielCarlosFrias/sandboxlab>
(criado em 2026-12-07); falta apenas a configuração da conta no PyPI
(Trusted Publishing) para a tag despoletar a publicação automática.

## Estado atual (2026-12-07)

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

Feito em 2026-12-07: repositório público criado em
https://github.com/MarielCarlosFrias/sandboxlab (description + topics),
`origin` configurado, `[project.urls]` com URLs reais, tag v0.1.0 movida
para o HEAD atual (a anterior nunca foi publicada) e README com
instalação a partir do repositório enquanto o PyPI não sai.

Pendente (precisa da tua conta no PyPI — não é configurável daqui):

- [x] URL real do remote configurada (`origin` → github.com/MarielCarlosFrias/sandboxlab).
- [x] [project.urls] no pyproject.toml com as URLs reais do repositório.
- [ ] Projeto criado no PyPI + Trusted Publishing (OIDC): em
      https://pypi.org/manage/account/publishing/ regista um *pending
      publisher* para este repositório, workflow `release.yml`,
      environment `pypi`. Depois: `git push origin v0.1.0`.
- [ ] `git push origin master` (feito na criação) e, após o Trusted
      Publishing, `git push origin v0.1.0` → dispara CI e, na tag, a
      release no GitHub + PyPI.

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
