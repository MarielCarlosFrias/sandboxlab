# Contribuir para o SandboxLab

Obrigado pelo interesse. Este projeto é de segurança: qualquer alteração que
enfraqueça isolamento, rede fechada por omissão ou validação de entradas deve
ser rejeitada em revisão.

## Preparar o ambiente de desenvolvimento

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev,api,gui,mcp]"
.venv/bin/pip install twine   # para validar pacotes antes de publicar
```

Requisitos do sistema para a suite completa em Linux: `bubblewrap`, `strace`,
`libseccomp2`, `busybox-static`; para a microVM: KVM + `qemu-system-x86` +
`mtools`/`dosfstools` + `minisign`. Em Windows: Python 3.11+ e, opcionalmente,
WSL2.

## Antes de enviar alterações

```bash
./scripts/ci_local.sh                 # lint, format, testes, build
.venv/bin/pytest -o addopts='' -q       # suite completa (alguns testes são condicionais)
.venv/bin/sandboxlab vm selftest        # se alteraste a microVM e há KVM
```

Regras:

- Um ramo por assunto; commits pequenos com mensagem descritiva.
- `src/` e `tests/` formatados com Ruff (`ruff check` + `ruff format`).
- Testes novos para qualquer comportamento novo; testes negativos para
  caminhos de falha de segurança.
- Nunca registar artefactos de build (`build/`, `dist/`, caches) nem segredos.
- Documentação em português (pt-PT), como o resto da CLI.

## Reportar vulnerabilidades

Não abras issue pública para vulnerabilidades. Segue
[docs/SECURITY.md](docs/SECURITY.md) para o canal de reporte.

## Licença

Ao contribuir, aceitas que o teu contributo fica sob a licença MIT do
projeto ([LICENSE](LICENSE)).
