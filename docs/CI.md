# CI reproduzível

O workflow `.github/workflows/advanced-platform.yml` define:

- testes em Python 3.11–3.14, Ruff, formatter e build wheel/sdist;
- gate de cobertura do core (`--cov-fail-under=80`; medição local:
  88% na suite unitária);
- suite Windows na mesma matriz 3.11–3.14;
- selftest e benchmarks VM quando `/dev/kvm` existir;
- aceitação real minisign;
- Podman rootless com imagem Alpine explícita em CI;
- suite em Windows e relatório explícito de WSL indisponível.

O workflow `.github/workflows/ci.yml` trata só do empacotamento: constrói
wheel/sdist e valida-os com `scripts/smoke_wheel.sh` (venv limpo, CLI e
dados empacotados — incluindo `vm/kernel-minimal.fragment` e os patches),
e constrói os binários PyInstaller de Linux e Windows.

`scripts/ci_local.sh` executa as mesmas verificações locais essenciais:

```sh
./scripts/ci_local.sh
```

Não existe remote Git configurado neste checkout. O workflow foi validado
estaticamente e o pipeline local foi executado, mas **não se afirma que o CI
remoto tenha corrido**. Depois de configurar um remote e fazer push, o GitHub
Actions passa a fornecer essa evidência de forma independente.

Resultado local do pipeline completo: **750 testes passados e 6 skips**, Ruff e
formatter limpos, wheel e sdist construídos com sucesso. A licença usa agora a
expressão SPDX `MIT`, sem o aviso depreciado do formato antigo.
