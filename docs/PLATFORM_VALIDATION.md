# Validação de plataformas

A validação é condicional e nunca substitui um backend indisponível por outro.

## Resultado nesta máquina

- Sistema: Linux com KVM/QEMU.
- Probe real: `podman=false`, `wsl2=false`, `whpx=false`.
- Podman rootless: **não validado**, porque o executável não está instalado.
- Windows/WSL/WHPX: **não validado**, porque não existe ambiente Windows.
- Testes reais condicionais: **2 passaram e 3 foram ignorados explicitamente**.
  Os dois primeiros verificam o probe e o fail-closed; os skips correspondem a
  Podman, WSL e WHPX.

## Quando o ambiente existir

`tests/integration/test_platform_real.py` contém:

- Podman rootless com imagem local Alpine, sem rede, capabilities removidas,
  `no-new-privileges` e filesystem read-only. Não faz download implícito da
  imagem.
- `wsl.exe --status` e `wsl.exe -e /bin/true`.
- Arranque pausado de QEMU com `-accel whpx`, com encerramento garantido.

Os marcadores `needs_podman` e `needs_windows` tornam a ausência explícita;
não contam como validação simulada.
