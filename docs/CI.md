# CI reproduzível

O workflow `.github/workflows/advanced-platform.yml` define:

- testes em Python 3.11–3.14, Ruff, formatter e build wheel/sdist;
- selftest e benchmarks VM quando `/dev/kvm` existir;
- aceitação real minisign;
- Podman rootless com imagem Alpine explícita em CI;
- suite em Windows e relatório explícito de WSL indisponível.

`scripts/ci_local.sh` executa as mesmas verificações locais essenciais:

```sh
./scripts/ci_local.sh
```

Não existe remote Git configurado neste checkout. O workflow foi validado
estaticamente e o pipeline local foi executado, mas **não se afirma que o CI
remoto tenha corrido**. Depois de configurar um remote e fazer push, o GitHub
Actions passa a fornecer essa evidência de forma independente.
