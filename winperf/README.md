# WinPerf — analisador e otimizador de processos do Windows

Ferramenta para **descobrir o que está a deixar o Windows lento** e **corrigir**
os principais responsáveis da própria Microsoft (Defender, Windows Search,
SysMain, telemetria, Xbox, manutenção automática…), com **registo de todas as
alterações** para poder voltar atrás.

Não é um "limpador" cego: mede, mostra evidências e só altera o que escolher.

---

## Requisitos

- Windows 8.1, 10 ou 11 (PowerShell 5.1, já incluído).
- Permissões de administrador para otimizar/restaurar (o programa pede).
- Nada para instalar — é um script.

## Como executar

Duplo clique em **`Executar.bat`** (abre o menu e pede administrador), ou:

```powershell
powershell -ExecutionPolicy Bypass -File .\WinPerf.ps1
```

Exemplos sem menu:

```powershell
# 1. Diagnóstico (não altera nada)
powershell -ExecutionPolicy Bypass -File .\WinPerf.ps1 -Modo Diagnostico

# 2. Ver o que cada correção faria, sem aplicar
powershell -ExecutionPolicy Bypass -File .\WinPerf.ps1 -Modo Otimizar -Simular

# 3. Aplicar as correções seguras sem perguntar uma a uma
powershell -ExecutionPolicy Bypass -File .\WinPerf.ps1 -Modo Otimizar -Auto

# 4. Aplicar só correções específicas
powershell -ExecutionPolicy Bypass -File .\WinPerf.ps1 -Modo Otimizar -Apenas DEF-CPU,SRV-SEARCH,SRV-SYSMAIN

# 5. Vigiar 15 minutos e baixar a prioridade dos que abusam da CPU
powershell -ExecutionPolicy Bypass -File .\WinPerf.ps1 -Modo Vigia -Minutos 15 -Limitar

# 5b. Terminar um processo e desativar o serviço/tarefa que o reinicia
powershell -ExecutionPolicy Bypass -File .\WinPerf.ps1 -Modo Processos -SemConfirmacao
#    (no menu: opção 4, indicar o nome; a origem é detetada e proposta)

# 6. Voltar tudo ao estado anterior
powershell -ExecutionPolicy Bypass -File .\WinPerf.ps1 -Modo Restaurar -Tudo

# 7. Desativar o Windows Defender (Tamper Protection tem de estar off)
powershell -ExecutionPolicy Bypass -File .\WinPerf.ps1 -Modo Defender

# 8. Testar a própria ferramenta
powershell -ExecutionPolicy Bypass -File .\WinPerf.ps1 -Modo Teste
```

## Modos

| Modo | O que faz |
|---|---|
| `Menu` | Menu interativo (por omissão) |
| `Diagnostico` | Mede CPU/memória/IO por processo, Defender, serviços, arranque, erros do sistema, SMART e latência DPC. Grava relatório JSON |
| `Otimizar` | Catálogo de correções com impacto/risco e reversão |
| `Vigia` | Observa durante X minutos, mostra os campeões e pode **terminar** ou **limitar** processos |
| `Processos` | Lista tudo com PID, memória e recomendação; permite terminar um |
| `Restaurar` | Reverte as alterações registadas (por número ou todas) |
| `Auditoria` | Mostra o que foi alterado, valor antigo e novo |
| `Defender` | Desativa o serviço `WinDefend` (ver nota sobre Tamper Protection) |
| `Teste` | Corre os testes internos (28 verificações) |

## O que o diagnóstico verifica

1. **CPU real por processo** — amostragem com deltas (não uma fotografia
   instantânea), por isso apanha picos que o Gestor de Tarefas perde.
2. **Memória e I/O de disco por processo** — abre pastas devagar? O culpado
   costuma ser I/O, não CPU.
3. **Microsoft Defender** — proteção em tempo real, idade das assinaturas,
   hora da última varredura, limite de CPU, exclusões e se há outro antivírus.
4. **Serviços Microsoft relevantes** — estado e modo de arranque.
5. **Programas e tarefas que arrancam com o Windows**.
6. **Eventos de erro** (14 dias): disco (NTFS 55, storahci 129/153/157),
   hardware/WHEA, falhas de serviços (7011/7031/7034), apps que penduram
   (1002), Windows Update e Defender.
7. **Saúde dos discos** — SMART: estado, temperatura, horas, desgaste e
   erros de leitura/escrita.
8. **Pressão de memória, fila do disco e latência DPC/interrupções** —
   as causas típicas de "travamentos" e de som/ruído estranho.
9. **Espaço livre**, plano de energia, página de ficheiros e integridade
   do sistema de ficheiros.

## Correções disponíveis

Cada correção indica **impacto** e **risco**, é reversível (exceto limpezas) e
fica registada em `%ProgramData%\WinPerf\estado.json`.

| ID | Correção | Impacto | Risco |
|---|---|---|---|
| `DEF-CPU` | Defender limitado a 15% de CPU nas varreduras | alto | baixo |
| `DEF-HORA` | Varredura agendada do Defender passa para as 03:00 | alto | baixo |
| `DEF-EXCL` | Excluir pastas de temporários/projetos da varredura | alto | médio |
| `DEF-REALTIME` | Desligar a proteção em tempo real | muito alto | **alto** |
| `DEF-SERVICO` | Desativar o serviço `WinDefend` (Defender deixa de arrancar) | muito alto | **alto** |
| `SRV-SEARCH` | Desativar o indexador do Windows Search | muito alto | baixo |
| `IDX-REBUILD` | Reconstruir o índice de pesquisa (com backup) | médio | baixo |
| `SRV-SYSMAIN` | Desativar o SysMain (recomendado em HDD) | muito alto | baixo |
| `SRV-TELEMETRY` | Desativar telemetria (DiagTrack + chaves) | médio | baixo |
| `REG-CONTENT` | Travar instalações/sugestões automáticas e apps em 2.º plano | médio | baixo |
| `SRV-XBOX` | Desativar serviços Xbox | baixo | baixo |
| `SRV-SUPERFLUOS` | Maps, Fax, WerSvc, CDP, Store Install, PCA… | baixo | baixo |
| `SRV-SPOOLER` | Desativar spooler (só se não houver impressoras) | baixo | baixo |
| `SRV-ONEDRIVE` | Tirar o OneDrive do arranque | médio | baixo |
| `UPD-REBOOT` | Windows Update deixa de reiniciar com sessão aberta | médio | baixo |
| `UPD-DELIVERY` | Desligar partilha P2P de atualizações | baixo | baixo |
| `DISK-MAINT` | Desativar manutenção automática que monopoliza o disco | alto | baixo |
| `DISK-TRIM` | TRIM (SSD) / desfragmentação (HDD) | alto | baixo |
| `DISK-CLEAN` | Limpar temporários, cache de updates e lixeira | médio | baixo |
| `DISK-FASTBOOT` | Desativar Fast Startup (reinício necessário) | alto | baixo |
| `DISK-CHECK` | `chkdsk /scan` + `sfc /scannow` (10–40 min) | médio | baixo |
| `UI-ANIM` | Desligar animações e transparência | baixo | baixo |
| `UI-EXPLORER` | Explorador sem miniaturas/consultas de rede | médio | baixo |
| `ENERGY-PERF` | Plano de energia "Alto Desempenho" | médio | baixo |

### Importante sobre o Defender

O `MsMpEng.exe` a 100% de um núcleo durante minutos é normal quando está a
analisar ficheiros. **Não é boa ideia matá-lo** (o Windows reinicia-o e
recomeça a análise). O caminho correto é:

1. `DEF-CPU` (limitar a CPU) — mantém a proteção;
2. `DEF-HORA` (varrer de madrugada);
3. `DEF-EXCL` (excluir pastas de compilação/temporários — nunca `C:\` nem `Downloads`);
4. `DEF-REALTIME` só como **teste temporário**, com confirmação escrita, e
   restaurar logo depois. Com o *Tamper Protection* ligado, esta opção é
   recusada pelo próprio Windows.

Para desligar o Defender de vez (`DEF-SERVICO`, modo `Defender` ou opção 7 do
menu) é preciso **desligar primeiro a Proteção contra adulteração**:

> Segurança do Windows → Proteção contra vírus e ameaças → Gerir definições →
> Proteção contra adulteração = **Desativada**

Depois `WinPerf.ps1 -Modo Defender` (ou `-Modo Otimizar -Apenas DEF-SERVICO`)
desativa e para o serviço `WinDefend`. A Microsoft pode voltar a ativá-lo após
grandes atualizações e o Windows pode recusar enquanto a proteção contra
adulteração estiver ligada. `-Modo Restaurar -Tudo` repõe o serviço.

## Segurança e reversão

- Nenhum processo crítico (`csrss`, `lsass`, `winlogon`, `services`, `svchost`,
  `System`, `explorer`, …) é terminado — há uma lista de proteção.
- Terminar processos pede sempre confirmação (exceto na vigia, onde os nomes
  são indicados de propósito).
- Quando um processo é reiniciado pelo Windows, a ferramenta deteta o serviço,
  tarefa agendada ou entrada de arranque responsável e propõe desativá-la
  (também registada e reversível). Ex.: `MsMpEng` → `WinDefend`,
  `SearchIndexer` → `WSearch`, `CompatTelRunner` → tarefa *Compatibility
  Appraiser*, `OneDrive` → chave `Run`.
- Todas as alterações são guardadas **antes** de serem feitas:
  `%ProgramData%\WinPerf\estado.json`, com log em `winperf.log`.
- `-Modo Restaurar` repõe valores, serviços, tarefas e exclusões.
- `-Simular` mostra tudo sem tocar no sistema.

## "Fica lento, trava e depois faz uns bips" — o que isto costuma ser

O diagnóstico foi feito a pensar nesse sintoma. Por ordem de probabilidade:

1. **Disco mecânico (HDD) a morrer ou saturado.** Cliques/bips + travamentos +
   pastas lentas é o padrão clássico. Verifique a secção *SAÚDE DO DISCO*:
   - estado `Warning`/`Unhealthy`, erros de leitura/escrita a subir, horas
     elevadas → **copie os dados e troque o disco**; nenhum programa resolve isso.
   - eventos NTFS 55, storahci 129/153/157 no relatório confirmam o problema.
   - Num HDD, `SRV-SYSMAIN` + `DISK-TRIM` + `DISK-MAINT` ajudam muito; um SSD
     é a melhor melhoria possível.
2. **Windows Search / SysMain / manutenção automática** a varrer o disco
   exatamente quando abre pastas → `SRV-SEARCH`, `SRV-SYSMAIN`, `DISK-MAINT`.
3. **Defender a analisar** → `DEF-CPU`, `DEF-HORA`, `DEF-EXCL`.
4. **Falta de RAM / página de ficheiros no disco** → ver *PRESSÃO DE MEMÓRIA*.
5. **DPC/interrupções altos** (drivers, Wi-Fi, GPU) → *LATÊNCIA DPC*; atualize
   os drivers do chipset/rede/gráfica.
6. **Erros WHEA** (hardware/RAM) → *ERROS E AVISOS → Hardware*; corra o
   diagnóstico de memória do Windows (`mdsched.exe`).

Os bips também podem ser o altifalante da placa-mãe a indicar erro de hardware
no arranque — nesse caso, o código de bips do fabricante é a pista.

## Configuração

Edite `WinPerf.config.psd1`:

```powershell
@{
    LimiteCpuDefender      = 15
    PastaExclusoesDefender = @('D:\build', 'C:\Users\eu\projetos')
    ProcessosParaMatar     = @()
    ProcessosParaLimitar   = @('MsMpEng', 'SearchIndexer', 'TiWorker', 'CompatTelRunner')
    IntervaloVigia         = 5
    MinutosVigia           = 10
}
```

## Versão de ficheiro único

Para levar para outro PC sem a pasta `lib`:

```powershell
powershell -ExecutionPolicy Bypass -File .\build-standalone.ps1 -ComConfig
```

Gera `WinPerf-Standalone.ps1` (tudo incluído) e copia a configuração.

## Testes

```powershell
powershell -ExecutionPolicy Bypass -File .\WinPerf.ps1 -Modo Teste
```

28 verificações: classificação de processos, proteção de processos críticos,
cálculo de CPU, reversão de registo/serviços/Defender, origem de reinício de
processos, persistência do estado em JSON, modo simulação, relatório e log.

## Limitações

- Não substitui um antivírus; desligar a proteção em tempo real é um risco.
- Com *Tamper Protection* ativo, o Windows recusa alterações ao Defender.
- Drivers e hardware avariado não se corrigem por script.
- Alguns ajustes exigem reinício (indicado no catálogo).
- Feito para Windows em português, inglês e outras línguas (usa APIs
  independentes de idioma; não lê nomes de contadores traduzidos).
