# Aceitação real Podman rootless

O Podman 5.7.0 foi executado a partir de `~/.cache/sandboxlab/podman/root`,
sem instalação global e sem Docker. Foram extraídos 11 pacotes `.deb` para
cache, com `newuidmap`/`newgidmap`, subUID/subGID e user namespaces reais.

`podman info` confirmou `security.rootless=true`, `cgroupManager=cgroupfs`,
`cgroupVersion=v2`, `conmon 2.1.13`, `crun 1.21`, `netavark 1.16.1` e
`aardvark-dns 1.16.0`.

O contentor usou um rootfs local, não uma imagem remota:

```sh
podman run --name sandboxlab-rootless-proof \
  --network=none --cap-drop=ALL \
  --security-opt=no-new-privileges --read-only \
  --rootfs ~/.cache/sandboxlab/podman/rootfs \
  /bin/echo PODMAN_ROOTLESS_OK
```

Resultado real: `PODMAN_ROOTLESS_OK`, `exit=0`. A inspeção confirmou
`network=none`, `read_only_rootfs=true`, `no-new-privileges` e `exit_code=0`.
Não houve download de imagens nem instalação de pacotes no sistema.

O teste reproduzível está em `tests/integration/test_platform_real.py` e usa
`CONTAINERS_CONF`, `CONTAINERS_STORAGE_CONF`, `XDG_RUNTIME_DIR`, `TMPDIR` e
`HOME` isolados. Quando Podman não existe globalmente nem em cache, o teste é
ignorado explicitamente. O relatório completo da prova está em
`~/.cache/sandboxlab/podman/resultado-validacao.txt`.
