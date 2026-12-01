# Validação de plataformas

A validação é condicional e nunca substitui um backend indisponível por outro.

## Resultado nesta máquina

- Sistema: Linux com KVM/QEMU.
- Probe real inicial: `podman=false`, `wsl2=false`, `whpx=false` no PATH global.
- Podman rootless local 5.7.0: **validado**. Foram extraídos 11 pacotes para
  cache, `podman info` confirmou rootless/cgroupfs/v2 e um contentor rootfs
  executou `PODMAN_ROOTLESS_OK` sem rede, capabilities removidas,
  `no-new-privileges` e rootfs read-only. Não houve instalação global, Docker
  nem download de imagem remota.
- Windows/WSL/WHPX: **não validado**, porque não existe ambiente Windows.
- Antes da instalação local de Podman, 2 testes passaram e 3 foram ignorados
  explicitamente; o smoke test Podman real passou depois da configuração
  isolada. Windows mantém skips explícitos.

## Quando o ambiente existir

`tests/integration/test_platform_real.py` contém:

- Podman rootless com imagem local Alpine, sem rede, capabilities removidas,
  `no-new-privileges` e filesystem read-only. Não faz download implícito da
  imagem.
- `wsl.exe --status` e `wsl.exe -e /bin/true`.
- Arranque pausado de QEMU com `-accel whpx`, com encerramento garantido.

Os marcadores `needs_podman` e `needs_windows` tornam a ausência explícita;
não contam como validação simulada.
