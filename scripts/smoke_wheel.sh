#!/usr/bin/env bash
# Smoke do artefacto publicado: instala a wheel num venv próprio e corre a CLI.
#
# Instala como um utilizador real: venv limpo, wheel + dependências
# resolvidas pelo pip (precisa de rede). Isto prova o empacotamento
# (ficheiros, dados, entrypoint) e a instalação a partir da wheel, não do
# 'src/' do repositório. Sem rede o pip falha alto, sem fallback silencioso.
#
# Uso: scripts/smoke_wheel.sh [caminho/para/dist]
set -euo pipefail

PYTHON="${PYTHON:-.venv/bin/python}"
WHEEL_DIR="${1:-${WHEEL_DIR:-dist}}"
VERSION="$("$PYTHON" -c 'import tomllib, pathlib; print(tomllib.loads(pathlib.Path("pyproject.toml").read_text(encoding="utf-8"))["project"]["version"])')"

if [ ! -d "$WHEEL_DIR" ]; then
  echo "smoke_wheel: '$WHEEL_DIR' não existe. Corre 'python -m build --wheel' primeiro." >&2
  exit 2
fi

shopt -s nullglob
WHEELS=("$WHEEL_DIR"/sandboxlab-"$VERSION"-*.whl)
shopt -u nullglob
if [ "${#WHEELS[@]}" -ne 1 ]; then
  echo "smoke_wheel: esperava exactamente uma wheel de $VERSION em '$WHEEL_DIR' (encontrei ${#WHEELS[@]})." >&2
  exit 2
fi

TMP="$(mktemp -d)"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

VENV="$TMP/venv"
"$PYTHON" -m venv "$VENV"
"$VENV/bin/python" -m pip install -q --no-warn-script-location "${WHEELS[0]}"

# A CLI tem de vir da wheel instalada, não do 'src/' do repositório.
"$VENV/bin/python" - <<'PY'
import pathlib
import sys

import sandboxlab

location = pathlib.Path(sandboxlab.__file__).resolve()
prefix = pathlib.Path(sys.prefix).resolve()
if not location.is_relative_to(prefix):
    raise SystemExit(f"sandboxlab importado fora do venv: {location}")
print(f"instalado em: {location.parent}")
PY

"$VENV/bin/sandboxlab" --help > "$TMP/help.txt"
"$VENV/bin/sandboxlab" --version > "$TMP/version.txt"
if [ "$(tr -d '[:space:]' < "$TMP/version.txt")" != "sandboxlab$VERSION" ]; then
  echo "smoke_wheel: --version devolveu '$(cat "$TMP/version.txt")', esperava 'sandboxlab $VERSION'." >&2
  exit 1
fi

mkdir -p "$TMP/config" "$TMP/data"
XDG_CONFIG_HOME="$TMP/config" XDG_DATA_HOME="$TMP/data" \
  "$VENV/bin/sandboxlab" probe --json > "$TMP/probe.json"
"$VENV/bin/python" - "$TMP/probe.json" <<'PY'
import json
import sys

data = json.load(open(sys.argv[1], encoding="utf-8"))
for key in ("platform", "isolation_level"):
    if key not in data:
        raise SystemExit(f"probe --json sem '{key}': {sorted(data)}")
print(f"probe --json: platform={data['platform']} nível={data['isolation_level']}")
PY

# Dados empacotados que a CLI/GUI precisam em tempo de execução.
# Verificados no ZIP da wheel (não via importlib.resources): importar
# sandboxlab.web exigiria o extra [api], e o smoke tem de provar a
# instalação CORE exatamente como um utilizador a faria.
"$VENV/bin/python" - "${WHEELS[0]}" <<'PY'
import sys
import zipfile

checks = (
    "sandboxlab/profiles/builtin/strict.toml",
    "sandboxlab/profiles/builtin/windows-sandbox.toml",
    "sandboxlab/web/static/index.html",
    "sandboxlab/web/static/app.js",
    "sandboxlab/vm/agent.c",
    "sandboxlab/vm/init.c",
    "sandboxlab/vm/kernel-minimal.fragment",
    "sandboxlab/vm/patches/0001-tsc-early-khz-skip-calibration.patch",
)
with zipfile.ZipFile(sys.argv[1]) as wheel:
    names = set(wheel.namelist())
for entry in checks:
    if entry not in names:
        raise SystemExit(f"dado em falta na wheel: {entry}")
    print(f"dado presente: {entry}")
PY

echo "smoke_wheel OK: $VERSION, wheel $(basename "${WHEELS[0]}")"
