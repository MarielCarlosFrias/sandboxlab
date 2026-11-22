# Alternativa para boot abaixo de 1500 ms: warm-pool ou snapshots

O kernel minimalista reduziu o custo de arranque e a memória. O warm-pool
descrito aqui foi implementado de forma opt-in e medido separadamente. Após a
remoção da espera RTC, o benchmark frio oficial atingiu `vm_boot.p95=392,1 ms`,
cumprindo também a meta fria nesta máquina; nenhuma das duas medições é
confundida com a outra.

## Princípio

Manter uma pequena fila de microVMs já inicializadas, ou restaurar um snapshot
verificado, e alugar cada VM a uma única execução. O tempo medido passa a ser
acquire/handshake, não o boot frio. Nenhuma VM é partilhada simultaneamente.

## Estados e leases

- `cold → booting → ready → leased → draining → closed`.
- Um lease é atómico, tem ID/geração e expira por timeout de inatividade.
- Uma VM só volta a `ready` depois de limpeza e handshake verificados.
- Falha de boot, protocolo, isolamento ou limpeza fecha a VM; nunca há fallback
  implícito para execução no host.
- O tamanho da fila, memória total, tempo de vida e número máximo de usos são
  limitados. Shutdown drena leases e fecha QEMU sem deixar processos.

## Reset obrigatório entre execuções

Antes de reutilizar uma VM é necessário:

1. Terminar o payload e todos os descendentes, cancelando o lease ativo.
2. Fechar FDs e conexões antigas; não reutilizar stdin/stdout de outra execução.
3. Remover workdir, ficheiros temporários, variáveis de ambiente e mounts antigos.
4. Criar workdir novo e exports 9p read-only novos para payload e bundle.
5. Confirmar UID/GID, capabilities, RLIMITs, seccomp e cgroups da nova execução.
6. Enviar um novo handshake com nonce; o resultado só é aceite se o nonce e a
   geração coincidirem com o lease atual.
7. Verificar que o relatório não contém ficheiros, output ou eventos da execução
   anterior. Em dúvida, destruir e substituir a VM.

## Snapshot

Snapshots só podem ser usados depois de o kernel, initramfs, agente e configuração
serem assinados e verificados. O snapshot não pode conter segredos, payloads,
workdirs ou sockets de outra execução. O snapshot é read-only, versionado pelo
hash da imagem e invalidado quando a imagem muda.

## Critérios de aceitação antes de ativar

- Selftest 12/12 em cada lease, incluindo EROFS e privilégios.
- Testes de reutilização com ficheiros/output secretos diferentes em execuções
  consecutivas, cancelamento, crash e esgotamento da fila.
- Prova de que não existem FDs, processos, mounts ou dados da execução anterior.
- Benchmark p95 de acquire+execução com pool quente abaixo de 1500 ms, medido
  pelo mesmo harness que mede o boot frio.
- Sem warm-pool ativado por omissão enquanto estes testes não existirem.

## Implementação e evidência real

- `src/sandboxlab/vm/warm_pool.py`: `QemuWarmPool`, `WarmLease`, limites de
  usos/timeout e registo process-local com encerramento `atexit`.
- `QemuVmBackend(warm_pool=pool)`: cada execução abre uma conexão vsock nova,
  reutiliza o QEMU, limpa `/work` no agente e atualiza apenas o conteúdo das
  raízes 9p, sem as apagar.
- Cancelamento, erro de protocolo ou timeout marca o lease como quebrado e
  destrói/substitui a VM. O CID só é libertado no encerramento do worker.
- `--warm-pool` em `run` e `warm_pool` nos pedidos API são opt-in. O pool é
  process-local: uma CLI isolada paga o boot e fecha o pool à saída; jobs/API
  podem reutilizar VMs enquanto o processo estiver ativo.
- Benchmark real `vm_warm_acquire`: **p95=0,025 ms**, cinco amostras, um warmup;
  `pool_boot_ms=1782`. Mede acquire/release sem payload, não é uma alegação de
  execução completa abaixo de 1500 ms.
- Testes reais: duas execuções consecutivas sem fuga de `secret.txt`, Python
  dinâmico, bundle com imports/dados e cancelamento com substituição da VM.

O desenho não altera o benchmark frio atual nem constitui evidência de que a
meta fria foi cumprida. O acquire quente não deve ser confundido com o boot frio.
