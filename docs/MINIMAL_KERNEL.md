# Kernel minimalista da microVM

A imagem `minimal` é uma otimização separada da imagem de kernel completa.
Não é obrigatória e não altera o fallback VFAT/vsock.

## Configuração reproduzível

A fonte oficial usada foi `linux-6.12.114.tar.xz`, validada com SHA-256
`7a8589912bd7a8adb07fed074283652cf482a35facef8954554654f0154b4af3`.

```sh
export REPO=/caminho/para/sandboxlab
export SRC=$HOME/.cache/sandboxlab/kernel-src/linux-6.12.114
export TOOLS=$HOME/.cache/sandboxlab/kernel-tools/root
export PATH=$TOOLS/usr/bin:$PATH
export M4=$TOOLS/usr/bin/m4
export BISON_PKGDATADIR=$TOOLS/usr/share/bison
export HOSTCFLAGS=-I$TOOLS/usr/include
export HOSTLDFLAGS="-L$TOOLS/usr/lib/x86_64-linux-gnu -lelf -lz -lzstd"
export LD_LIBRARY_PATH=$TOOLS/usr/lib/x86_64-linux-gnu

cd "$SRC"
make tinyconfig
scripts/kconfig/merge_config.sh -m .config "$REPO/src/sandboxlab/vm/kernel-minimal.fragment"
patch -p1 < "$REPO/src/sandboxlab/vm/patches/0001-tsc-early-khz-skip-calibration.patch"
patch -p1 < "$REPO/src/sandboxlab/vm/patches/0002-disable-serio.patch"
patch -p1 < "$REPO/src/sandboxlab/vm/patches/0003-acpi-without-pnp.patch"
patch -p1 < "$REPO/src/sandboxlab/vm/patches/0004-skip-rtc-read.patch"
make olddefconfig
make -j2
```

As opções `INPUT` e `SERIO` ficam desativadas, mas a consola serial 8250
permanece. `RTC_DRV_CMOS` fica desativado porque a sua espera era um dos
maiores custos reais do arranque. `ACPI`/`PNP` e `PCI` são mantidos para
permitir a descoberta de virtio-mmio. `HZ=1000` evita cálculos incorretos de
`lpj` usados em experiências anteriores.

Para instalar:

```sh
SANDBOXLAB_VM_KERNEL_PROFILE=minimal SANDBOXLAB_VM_KERNEL_CONFIG="$SRC/.config" SANDBOXLAB_VM_KERNEL="$SRC/arch/x86/boot/bzImage"   sandboxlab vm install --from-local
```

O manifesto contém `kernel_profile=minimal`. O backend obtém
`tsc_early_khz` de `/proc/cpuinfo` por execução, sem hardcode da frequência
3100000 usada nos testes. Prefere `base_frequency` e a frequência nominal do
modelo, evitando a frequência turbo atual. Se não conseguir determiná-la,
recusa o arranque em vez de inventar uma frequência.

A opção `sandboxlab_no_rtc=1` evita a espera de um segundo na leitura CMOS.
O guest usa uma época sintética; `started_at` e os relatórios continuam a ser
gerados pelo host. Não é uma alteração de isolamento nem uma leitura de tempo
confiável do hardware.

## Evidência e limite atual

- selftest: 12/12 OK; `ola.sh`, Python dinâmico e bundles passam.
- Memória de pico QEMU observada numa execução simples: cerca de 80 MB, contra
  aproximadamente 157 MB na imagem completa anterior.
- Benchmark oficial com três amostras e um warmup: `vm_boot.p95=392,1 ms`.
- **A meta fria de 1500 ms foi cumprida nesta máquina.** O boot observado no
  selftest foi 392 ms, sem remover o 9p, vsock, privilégios ou verificações.
