function Get-ConfigWinPerf {
    param([string]$Ficheiro = '')
    $predef = @{
        LimiteCpuDefender        = 15
        PastaExclusoesDefender  = $null
        ProcessosParaMatar       = @()
        ProcessosParaLimitar     = @('MsMpEng', 'SearchIndexer', 'TiWorker', 'CompatTelRunner')
        IntervaloVigia           = 5
        MinutosVigia             = 10
    }
    if (-not $Ficheiro) {
        $candidatos = @(
            (Join-Path $PSScriptRoot 'WinPerf.config.psd1'),
            (Join-Path (Split-Path -Parent $PSScriptRoot) 'WinPerf.config.psd1')
        )
        if ($script:ScriptPath) {
            $candidatos += (Join-Path (Split-Path -Parent $script:ScriptPath) 'WinPerf.config.psd1')
        }
        foreach ($c in $candidatos) {
            if ($c -and (Test-Path -LiteralPath $c)) { $Ficheiro = $c; break }
        }
    }
    if ($Ficheiro -and (Test-Path -LiteralPath $Ficheiro)) {
        try {
            $externo = Import-PowerShellDataFile -LiteralPath $Ficheiro -ErrorAction Stop
            foreach ($k in $externo.Keys) {
                $predef[$k] = $externo[$k]
            }
        } catch {
            Escrever-Log "AVISO: config invalida ($($_.Exception.Message)) - a usar predefinicoes." 'AVISO'
        }
    }
    return $predef
}

function Get-CatalogoCorrecoes {
    param($Contexto)

    $catalogo = @(
        [pscustomobject]@{
            Id = 'DEF-CPU'
            Grupo = 'Microsoft Defender'
            Titulo = 'Limitar o Defender a 15% de CPU durante as varreduras'
            Descricao = 'O Defender (MsMpEng.exe) usa ate 100% de um nucleo a varrer ficheiros. ScanAvgCPULoadFactor passa de 50 (predefinicao) para 15: a varredura fica mais lenta mas o PC mantem-se fluido.'
            Impacto = 'Alto'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return [bool](Get-Command Set-MpPreference -ErrorAction SilentlyContinue) }
            Executar = {
                param($c)
                $antes = (Get-MpPreference -ErrorAction Stop).ScanAvgCPULoadFactor
                $antesTipo = 'DWord'
                Set-MpPreference -ScanAvgCPULoadFactor ([int]$c.Config.LimiteCpuDefender) -ErrorAction Stop
                Registrar-Estado -Tipo 'MpPref' -Alvo 'ScanAvgCPULoadFactor' -Nome 'ScanAvgCPULoadFactor' `
                    -ValorAntes $antes -ValorDepois ([int]$c.Config.LimiteCpuDefender) -TipoValor $antesTipo `
                    -Descricao 'Defender: limite de CPU nas varreduras'
                return $true
            }
        }

        [pscustomobject]@{
            Id = 'DEF-HORA'
            Grupo = 'Microsoft Defender'
            Titulo = 'Mover a varredura agendada do Defender para as 03:00'
            Descricao = 'A varredura agendada arranca quando o Windows arranca ou quando a maquina fica ociosa, precisamente quando esta a pior. Passa a correr de madrugada.'
            Impacto = 'Alto'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return [bool](Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) }
            Executar = {
                param($c)
                $tarefa = Get-ScheduledTask -TaskPath '\Microsoft\Windows\Windows Defender\' -TaskName 'Windows Defender Scheduled Scan' -ErrorAction SilentlyContinue
                if (-not $tarefa) { Escrever-Log 'Tarefa de varredura agendada do Defender nao encontrada.' 'AVISO'; return $false }
                $xmlOriginal = Export-ScheduledTask -TaskName $tarefa.TaskName -TaskPath $tarefa.TaskPath -ErrorAction Stop
                $ficheiroXml = Join-Path $script:WinPerf.Raiz ('defender-scan-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.xml')
                Set-Content -LiteralPath $ficheiroXml -Value $xmlOriginal -Encoding UTF8 -Force
                $objeto = New-Object System.Xml.XmlDocument
                $objeto.LoadXml($xmlOriginal)
                $nos = $objeto.SelectNodes('//*[local-name()="StartBoundary"]')
                foreach ($no in $nos) {
                    $no.InnerText = ([datetime]$no.InnerText).Date.AddHours(3).ToString('yyyy-MM-ddTHH:mm:ss')
                }
                $novoXml = $objeto.OuterXml
                Set-ScheduledTask -TaskName $tarefa.TaskName -TaskPath $tarefa.TaskPath -Xml $novoXml -ErrorAction Stop | Out-Null
                Registrar-Estado -Tipo 'TarefaTrigger' -Alvo "$($tarefa.TaskPath)$($tarefa.TaskName)" `
                    -ValorAntes $ficheiroXml -ValorDepois '03:00' -TipoValor 'Caminho' `
                    -Descricao 'Defender: hora da varredura agendada'
                return $true
            }
        }

        [pscustomobject]@{
            Id = 'DEF-EXCL'
            Grupo = 'Microsoft Defender'
            Titulo = 'Excluir pastas de projeto e cache do Defender'
            Descricao = 'Exclui da varredura as pastas temporarias e de projetos onde os compiladores escrevem milhares de ficheiros. ATENCAO: zonas excluidas nao sao verificadas - nunca exclua C:\, a pasta do utilizador inteira ou Downloads.'
            Impacto = 'Alto'
            Risco = 'Medio'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return [bool](Get-Command Add-MpPreference -ErrorAction SilentlyContinue) }
            Executar = {
                param($c)
                $preferencias = Get-MpPreference -ErrorAction Stop
                $originais = @($preferencias.ExclusionPath)
                $novas = @()
                if ($c.Config.PastaExclusoesDefender) {
                    $novas += @($c.Config.PastaExclusoesDefender)
                } else {
                    $novas += @(
                        $env:TEMP,
                        (Join-Path $env:LOCALAPPDATA 'Temp'),
                        (Join-Path $env:windir 'Temp'),
                        (Join-Path $env:USERPROFILE '.nuget\packages'),
                        (Join-Path $env:USERPROFILE 'source\repos')
                    )
                }
                $novas = @($novas | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)
                if ($novas.Count -eq 0) { Escrever-Log 'Nenhuma pasta valida para excluir.' 'AVISO'; return $false }
                foreach ($p in $novas) {
                    Add-MpPreference -ExclusionPath $p -ErrorAction Stop
                }
                Registrar-Estado -Tipo 'MpExclusoes' -Alvo 'ExclusionPath' -ValorAntes ($originais -join '|') `
                    -ValorDepois ($novas -join '|') -TipoValor 'Caminho' `
                    -Descricao 'Defender: exclusoes de pastas'
                return $true
            }
        }

        [pscustomobject]@{
            Id = 'DEF-REALTIME'
            Grupo = 'Microsoft Defender'
            Titulo = 'Desligar a protecao em tempo real do Defender'
            Descricao = 'Desliga completamente a protecao do Defender. O PC deixa de fazer scans em tempo real e de consumir CPU com o MsMpEng. AVISO SERIO: sem protecao contra malware. Use apenas como teste temporario - o modo Restaurar devolve tudo.'
            Impacto = 'Muito alto'
            Risco = 'Alto'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return [bool](Get-Command Set-MpPreference -ErrorAction SilentlyContinue) }
            Executar = {
                param($c)
                $antes = (Get-MpPreference -ErrorAction Stop).DisableRealtimeMonitoring
                Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop
                Registrar-Estado -Tipo 'MpPref' -Alvo 'DisableRealtimeMonitoring' -Nome 'DisableRealtimeMonitoring' `
                    -ValorAntes $antes -ValorDepois $true -TipoValor 'Boolean' `
                    -Descricao 'Defender: protecao em tempo real'
                return $true
            }
        }

        [pscustomobject]@{
            Id = 'DEF-SERVICO'
            Grupo = 'Microsoft Defender'
            Titulo = 'Desativar o servico do Windows Defender (WinDefend)'
            Descricao = 'Desativa e para o servico WinDefend: e a unica forma de o Defender deixar de arrancar sozinho. Exige desligar primeiro a Protecao contra adulteracao (Tamper Protection) em Seguranca do Windows > Protecao contra virus e ameacas > Gerir definicoes. A Microsoft pode reativa-lo apos grandes atualizacoes. Reversivel no modo Restaurar.'
            Impacto = 'Muito alto'
            Risco = 'Alto'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return [bool](Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) }
            Executar = {
                param($c)
                $estado = $null
                try { $estado = Get-MpComputerStatus -ErrorAction Stop } catch { }
                if ($estado -and $estado.IsTamperProtected) {
                    Escrever-Log 'Tamper Protection ATIVA: o Windows vai recusar. Desliga em: Seguranca do Windows > Protecao contra virus e ameacas > Gerir definicoes > Protecao contra adulteracao.' 'ERRO'
                    return $false
                }
                if (-not (Test-ServicoExiste 'WinDefend')) {
                    Escrever-Log "Servico 'WinDefend' nao encontrado." 'AVISO'
                    return $false
                }
                $ok = Definir-Servico -Nome 'WinDefend' -Modo 'Disabled' -Parar `
                    -Descricao 'Defender: servico WinDefend desativado'
                if ($ok) {
                    Escrever-Log 'Windows Defender desativado. Reativa com: WinPerf.ps1 -Modo Restaurar -Tudo' 'OK'
                }
                return $ok
            }
        }

        [pscustomobject]@{
            Id = 'SRV-SEARCH'
            Grupo = 'Windows Search'
            Titulo = 'Parar e desativar o indexador do Windows (WSearch)'
            Descricao = 'O SearchIndexer.exe.exe reindexa o disco e trava o Explorador ao abrir pastas com muitos ficheiros. Desativar o servico deixa de arrastar o disco durante o arranque e as pastas abrem muito mais rapido. A pesquisa do menu Iniciar passa a ser mais lenta.'
            Impacto = 'Muito alto'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return (Test-ServicoExiste 'WSearch') }
            Executar = {
                param($c)
                $ok = Definir-Servico -Nome 'WSearch' -Modo 'Disabled' -Parar -Descricao 'Servico Windows Search desativado'
                if ($ok) { try { Stop-Service -Name 'WSearch' -Force -ErrorAction SilentlyContinue } catch { } }
                return $ok
            }
        }

        [pscustomobject]@{
            Id = 'IDX-REBUILD'
            Grupo = 'Windows Search'
            Titulo = 'Reconstruir a base de dados do indice de pesquisa'
            Descricao = 'Apaga o indice corrompido do Windows Search e forca a reindexacao. Corrige pastas que demoram uma eternidade a abrir e resultados de pesquisa vazios.'
            Impacto = 'Medio'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return $true }
            Executar = {
                param($c)
                $base = Join-Path $env:ProgramData 'Microsoft\Search\Data\Applications\Windows\Windows.edb'
                $parar = $false
                try {
                    Stop-Service -Name 'WSearch' -Force -ErrorAction SilentlyContinue
                    $parar = $true
                } catch { }
                if (Test-Path -LiteralPath $base) {
                    $copia = Join-Path $script:WinPerf.Raiz ('Windows.edb.backup-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
                    try {
                        Copy-Item -LiteralPath $base -Destination $copia -Force -ErrorAction Stop
                        Remove-Item -LiteralPath $base -Force -ErrorAction Stop
                    } catch {
                        Escrever-Log "ERRO ao reiniciar indice: $($_.Exception.Message)" 'ERRO'
                        return $false
                    }
                    Registrar-Estado -Tipo 'Ficheiro' -Alvo $base -ValorAntes $copia -ValorDepois $null `
                        -TipoValor 'Caminho' -Descricao 'Indice de pesquisa (Windows.edb) copiado para backup'
                }
                try { Start-Service -Name 'WSearch' -ErrorAction SilentlyContinue } catch { }
                return $true
            }
        }

        [pscustomobject]@{
            Id = 'SRV-SYSMAIN'
            Grupo = 'Arranque e disco'
            Titulo = 'Desativar o SysMain (Superfetch) - recomendado em discos HDD'
            Descricao = 'O SysMain le o disco todo para "pre-aquecer" a cache. Em discos mecanicos esto consome 100% do disco durante o arranque e faz o PC ficar lento. Em SSD mantem-se ligado.'
            Impacto = 'Muito alto'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return (Test-ServicoExiste 'SysMain') }
            Executar = {
                param($c)
                $discos = Get-SaudeDisco
                $temHdd = $false
                foreach ($d in $discos) { if ($d.TipoMido -match 'HDD') { $temHdd = $true } }
                if (-not $temHdd -and $discos.Count -gt 0) {
                    Escrever-Log 'AVISO: nao foi detetado nenhum disco HDD (parece SSD). O SysMain vai ser apenas parado, nao desativado.' 'AVISO'
                    return (Definir-Servico -Nome 'SysMain' -Modo 'Manual' -Parar -Descricao 'SysMain parado (mantem arranque automatico)')
                }
                return (Definir-Servico -Nome 'SysMain' -Modo 'Disabled' -Parar -Descricao 'SysMain (Superfetch) desativado')
            }
        }

        [pscustomobject]@{
            Id = 'SRV-TELEMETRY'
            Grupo = 'Telemetria'
            Titulo = 'Desativar a telemetria da Microsoft (DiagTrack)'
            Descricao = 'O servico DiagTrack envia telemetria de forma continua e faz trabalhos de verificacao de compatibilidade que travam o arranque. Desativar o servico e desligar as chaves de telemetria.'
            Impacto = 'Medio'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return (Test-ServicoExiste 'DiagTrack') }
            Executar = {
                param($c)
                $ok = Definir-Servico -Nome 'DiagTrack' -Modo 'Disabled' -Parar -Descricao 'Telemetria DiagTrack desativada'
                Definir-ValorRegisto -Caminho 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Nome 'AllowTelemetry' -Valor 0 -Tipo 'DWord' -Descricao 'Telemetria: AllowTelemetry=0'
                Definir-ValorRegisto -Caminho 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection' -Nome 'AllowTelemetry' -Valor 0 -Tipo 'DWord' -Descricao 'Telemetria: AllowTelemetry=0 (usuario)'
                Definir-ValorRegisto -Caminho 'HKCU:\Software\Microsoft\Siuf\Rules' -Nome 'NumberOfSIUFInPeriod' -Valor 0 -Tipo 'DWord' -Descricao 'Telemetria: Compatibility Telemetry desligada'
                Definir-ValorRegisto -Caminho 'HKCU:\Control Panel\Advertising' -Nome 'InfoTask' -Valor 0 -Tipo 'DWord' -Descricao 'Publicidade: InfoTask=0'
                return $ok
            }
        }

        [pscustomobject]@{
            Id = 'REG-CONTENT'
            Grupo = 'Telemetria'
            Titulo = 'Desativar o Content Delivery Manager (instaladores que aparecem sozinhos)'
            Descricao = 'O Windows descarrega e instala actualizacoes, jogos e apps em segundo plano. Este processo consome rede, disco e CPU sem o utilizador pedir.'
            Impacto = 'Medio'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return $true }
            Executar = {
                param($c)
                Definir-ValorRegisto -Caminho 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\ContentDeliveryManager' -Nome 'SilentInstalledAppsEnabled' -Valor 0 -Tipo 'DWord' -Descricao 'Content Delivery: apps silenciosas desligadas'
                Definir-ValorRegisto -Caminho 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\ContentDeliveryManager' -Nome 'SystemPaneSuggestionsEnabled' -Valor 0 -Tipo 'DWord' -Descricao 'Content Delivery: sugestoes desligadas'
                Definir-ValorRegisto -Caminho 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\ContentDeliveryManager' -Nome 'SoftLandingEnabled' -Valor 0 -Tipo 'DWord' -Descricao 'Content Delivery: soft landing desligado'
                Definir-ValorRegisto -Caminho 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -Nome 'SilentInstalledAppsEnabled' -Valor 0 -Tipo 'DWord' -Descricao 'Content Delivery: apps silenciosas (utilizador)'
                Definir-ValorRegisto -Caminho 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -Nome 'SystemPaneSuggestionsEnabled' -Valor 0 -Tipo 'DWord' -Descricao 'Content Delivery: sugestoes (utilizador)'
                Definir-ValorRegisto -Caminho 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -Nome 'SubscribedContent-338388Enabled' -Valor 0 -Tipo 'DWord' -Descricao 'Content Delivery: assinaturas nao usadas desligadas'
                Definir-ValorRegisto -Caminho 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -Nome 'SubscribedContent-338389Enabled' -Valor 0 -Tipo 'DWord' -Descricao 'Content Delivery: publicidade bloqueada'
                Definir-ValorRegisto -Caminho 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -Nome 'SubscribedContent-310093Enabled' -Valor 0 -Tipo 'DWord' -Descricao 'Content Delivery: dicas do Windows bloqueadas'
                Definir-ValorRegisto -Caminho 'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications' -Nome 'GlobalUserDisabled' -Valor 1 -Tipo 'DWord' -Descricao 'Apps em segundo plano desligados'
                return $true
            }
        }

        [pscustomobject]@{
            Id = 'SRV-XBOX'
            Grupo = 'Servicos Microsoft'
            Titulo = 'Desativar os servicos Xbox (se nao jogas no PC)'
            Descricao = 'XblAuthManager, XblGameSave, XboxNetApiSvc e XboxGipSvc fazem login de jogos e ficam a tentar ligar-se a servers.'
            Impacto = 'Baixo'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return (Test-ServicoExiste 'XblAuthManager') }
            Executar = {
                param($c)
                foreach ($n in @('XblAuthManager', 'XblGameSave', 'XboxNetApiSvc', 'XboxGipSvc')) {
                    if (Test-ServicoExiste $n) {
                        Definir-Servico -Nome $n -Modo 'Disabled' -Parar -Descricao "Servico Xbox $n desativado"
                    }
                }
                return $true
            }
        }

        [pscustomobject]@{
            Id = 'SRV-SUPERFLUOS'
            Grupo = 'Servicos Microsoft'
            Titulo = 'Desativar servicos Microsoft superfluos'
            Descricao = 'MapsBroker, Fax, WerSvc (relatorios de erros), RetailDemo, CDPSvc (Dispositivos Ligados), InstallService (Store), WSAIFabricSvc e PcaSvc (assistente de compatibilidade). Todos sem efeito no uso normal do PC.'
            Impacto = 'Baixo'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return $true }
            Executar = {
                param($c)
                $alvos = @('MapsBroker', 'Fax', 'WerSvc', 'RetailDemo', 'CDPSvc', 'InstallService', 'WSAIFabricSvc', 'PcaSvc', 'dmwappushservice', 'TabletInputService')
                foreach ($n in $alvos) {
                    if (Test-ServicoExiste $n) {
                        Definir-Servico -Nome $n -Modo 'Disabled' -Parar -Descricao "Servico $n desativado"
                    }
                }
                return $true
            }
        }

        [pscustomobject]@{
            Id = 'SRV-SPOOLER'
            Grupo = 'Servicos Microsoft'
            Titulo = 'Desativar o spooler de impressao (se nao tem impressora)'
            Descricao = 'O spoolsv.exe fica a ocupar memoria mesmo sem impressoras. A deteccao e automatica: so desativa se nao houver nenhuma impressora instalada.'
            Impacto = 'Baixo'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return $true }
            Executar = {
                param($c)
                $impressoras = @()
                try { $impressoras = @(Get-CimInstance -ClassName Win32_Printer -ErrorAction Stop | Where-Object { $_.Name -ne 'Microsoft Print to PDF' -and $_.Name -ne 'Microsoft XPS Document Writer' }) } catch { }
                if ($impressoras.Count -gt 0) {
                    Escrever-Log "AVISO: foram encontradas $($impressoras.Count) impressoras. Spooler mantido activo." 'AVISO'
                    return $false
                }
                if (-not (Test-ServicoExiste 'Spooler')) { return $false }
                return (Definir-Servico -Nome 'Spooler' -Modo 'Disabled' -Parar -Descricao 'Spooler de impressao desativado')
            }
        }

        [pscustomobject]@{
            Id = 'SRV-ONEDRIVE'
            Grupo = 'Servicos Microsoft'
            Titulo = 'Desligar o arranque automatico do OneDrive'
            Descricao = 'O OneDrive arranca com o Windows, indexa todas as pastas sincronizadas e come RAM e disco. Se usa OneDrive para documentos, pode religar quando quiser.'
            Impacto = 'Medio'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return $true }
            Executar = {
                param($c)
                Definir-ValorRegisto -Caminho 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Nome 'OneDrive' -Valor '' -Tipo 'String' -Descricao 'OneDrive: arranque automatico desligado'
                Get-Process -Name 'OneDrive' -ErrorAction SilentlyContinue | ForEach-Object {
                    try { Stop-Process -Id $_.Id -Force -ErrorAction Stop } catch { }
                }
                return $true
            }
        }

        [pscustomobject]@{
            Id = 'UPD-REBOOT'
            Grupo = 'Windows Update'
            Titulo = 'Impedir o Windows Update de reiniciar o PC a meio do trabalho'
            Descricao = 'Define NoAutoRebootWithLoggedOnUsers=1: o Windows Update deixa de reiniciar a maquina sem avisar enquanto houver um utilizador com sessao iniciada.'
            Impacto = 'Medio'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return $true }
            Executar = {
                param($c)
                Definir-ValorRegisto -Caminho 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Nome 'NoAutoRebootWithLoggedOnUsers' -Valor 1 -Tipo 'DWord' -Descricao 'Windows Update: sem reinicio automatico'
                return $true
            }
        }

        [pscustomobject]@{
            Id = 'UPD-DELIVERY'
            Grupo = 'Windows Update'
            Titulo = 'Desligar o Delivery Optimization (partilha de updates via P2P)'
            Descricao = 'O Windows usa a sua banda para enviar updates a outros PCs, o que consome disco e rede em segundo plano.'
            Impacto = 'Baixo'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return $true }
            Executar = {
                param($c)
                Definir-ValorRegisto -Caminho 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Config' -Nome 'DownloadMode' -Valor 0 -Tipo 'DWord' -Descricao 'Delivery Optimization: sem P2P'
                return $true
            }
        }

        [pscustomobject]@{
            Id = 'DISK-MAINT'
            Grupo = 'Disco e arranque'
            Titulo = 'Desativar a manutencao automatica que congela o disco'
            Descricao = 'A "manutencao automatica" do Windows (limpeza silenciosa, diagnostico de disco) corre em segundo plano e monopoliza o disco durante minutos. Desliga as tarefas de manutencao que causam os travamentos e os "bips".'
            Impacto = 'Alto'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return [bool](Get-Command Get-ScheduledTask -ErrorAction SilentlyContinue) }
            Executar = {
                param($c)
                $tarefas = @(
                    '\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector',
                    '\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticScheduledTask',
                    '\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticSQM',
                    '\Microsoft\Windows\Defrag\ScheduledDefrag',
                    '\Microsoft\Windows\DiskFootprint\Diagnostics',
                    '\Microsoft\Windows\DiskFootprint\StorageSense'
                )
                foreach ($t in $tarefas) {
                    $nome = Split-Path -Leaf $t
                    $caminho = $t.Substring(0, $t.Length - $nome.Length)
                    $tarefa = Get-ScheduledTask -TaskPath $caminho -TaskName $nome -ErrorAction SilentlyContinue
                    if (-not $tarefa) { continue }
                    $antes = $tarefa.State
                    try {
                        Disable-ScheduledTask -TaskPath $caminho -TaskName $nome -ErrorAction Stop | Out-Null
                        Registrar-Estado -Tipo 'TarefaEstado' -Alvo "$caminho$nome" -ValorAntes $antes -ValorDepois 'Disabled' -TipoValor 'Estado' -Descricao "Tarefa de manutencao desativada: $nome"
                    } catch { }
                }
                Definir-ValorRegisto -Caminho 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\ScheduledMaintenance' -Nome 'MaintenanceDisabled' -Valor 1 -Tipo 'DWord' -Descricao 'Manutencao automatica desligada'
                foreach ($t in @('\Microsoft\Windows\TaskScheduler\Idle Maintenance', '\Microsoft\Windows\TaskScheduler\Regular Maintenance')) {
                    $nome = Split-Path -Leaf $t
                    $caminho = $t.Substring(0, $t.Length - $nome.Length)
                    $tarefa = Get-ScheduledTask -TaskPath $caminho -TaskName $nome -ErrorAction SilentlyContinue
                    if ($tarefa -and $tarefa.State -ne 'Disabled') {
                        try {
                            Disable-ScheduledTask -TaskPath $caminho -TaskName $nome -ErrorAction Stop | Out-Null
                            Registrar-Estado -Tipo 'TarefaEstado' -Alvo "$caminho$nome" -ValorAntes $tarefa.State -ValorDepois 'Disabled' -TipoValor 'Estado' -Descricao "Tarefa desativada: $nome"
                        } catch { }
                    }
                }
                return $true
            }
        }

        [pscustomobject]@{
            Id = 'DISK-TRIM'
            Grupo = 'Disco e arranque'
            Titulo = 'Reotimizar os volumes (TRIM em SSD, desfragmentacao em HDD)'
            Descricao = 'Executa a otimizacao do volume: TRIM nos SSD (liberta blocos e evita que o disco fique lento com o tempo) e desfragmentacao nos discos mecanicos.'
            Impacto = 'Alto'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return [bool](Get-Command Optimize-Volume -ErrorAction SilentlyContinue) }
            Executar = {
                param($c)
                $discos = Get-SaudeDisco
                $hdd = @($discos | Where-Object { $_.TipoMido -match 'HDD' })
                $ssd = @($discos | Where-Object { $_.TipoMido -match 'SSD' })
                $ok = $false
                try {
                    foreach ($v in (Get-Volume -ErrorAction Stop | Where-Object { $_.DriveLetter })) {
                        $opcao = 'ReTrim'
                        if ($hdd.Count -gt 0) { $opcao = 'Defrag' }
                        try {
                            if ($opcao -eq 'Defrag') {
                                Optimize-Volume -DriveLetter $v.DriveLetter -Defrag -ErrorAction Stop
                            } else {
                                Optimize-Volume -DriveLetter $v.DriveLetter -ReTrim -ErrorAction Stop
                            }
                            $ok = $true
                        } catch {
                            Escrever-Log "AVISO: nao foi possivel otimizar $($v.DriveLetter): $($_.Exception.Message)" 'AVISO'
                        }
                    }
                } catch { }
                Registrar-Estado -Tipo 'Comando' -Alvo 'Optimize-Volume' -ValorAntes 'n/a' -ValorDepois 'executado' -Descricao 'Otimizacao de volumes executada'
                return $ok
            }
        }

        [pscustomobject]@{
            Id = 'DISK-CLEAN'
            Grupo = 'Disco e arranque'
            Titulo = 'Limpar ficheiros temporarios, cache de updates e lixeira'
            Descricao = 'Apaga a cache do Windows Update, Delivery Optimization, ficheiros temporarios do sistema e do utilizador, relatorios de erro antigos e a lixeira. Liberta espaco no disco.'
            Impacto = 'Medio'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $false
            Condicao = { param($c) return $true }
            Executar = {
                param($c)
                $antes = Get-PSDrive -Name C -ErrorAction SilentlyContinue
                $livreAntes = if ($antes) { [math]::Round($antes.Free / 1GB, 2) } else { 0 }

                Executar-Comando -Programa 'DISM.exe' -Argumentos @('/Online', '/Cleanup-Image', '/StartComponentCleanup') -Descricao 'Limpeza de componentes do Windows (DISM)' -Silencioso
                $cacheDo = Join-Path $env:ProgramData 'Microsoft\Windows\DeliveryOptimization\Cache'
                if (Test-Path -LiteralPath $cacheDo) {
                    Get-ChildItem -LiteralPath $cacheDo -Force -ErrorAction SilentlyContinue |
                        ForEach-Object { try { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction Stop } catch { } }
                }

                $pastas = @(
                    $env:TEMP,
                    (Join-Path $env:windir 'Temp'),
                    (Join-Path $env:windir 'SoftwareDistribution\Download'),
                    (Join-Path $env:windir 'Logs\CBS'),
                    (Join-Path $env:windir 'Minidump'),
                    (Join-Path $env:ProgramData 'Microsoft\Windows\WER\ReportQueue'),
                    (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\INetCache')
                )
                foreach ($p in $pastas) {
                    if (-not (Test-Path -LiteralPath $p)) { continue }
                    Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue |
                        Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-2) } |
                        ForEach-Object {
                            try { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction Stop } catch { }
                        }
                }
                try { Clear-RecycleBin -Force -ErrorAction SilentlyContinue } catch { }
                try {
                    Get-ChildItem -Path "$env:LOCALAPPDATA\Microsoft\Windows\Explorer" -Filter 'thumbcache_*.db' -Force -ErrorAction SilentlyContinue |
                        ForEach-Object { try { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop } catch { } }
                } catch { }

                $depois = Get-PSDrive -Name C -ErrorAction SilentlyContinue
                $livreDepois = if ($depois) { [math]::Round($depois.Free / 1GB, 2) } else { 0 }
                Registrar-Estado -Tipo 'Comando' -Alvo 'Limpeza' -ValorAntes "${livreAntes} GB" -ValorDepois "${livreDepois} GB" -Descricao 'Limpeza de ficheiros temporarios'
                Escrever-Log "Espaco livre em C: $livreAntes GB -> $livreDepois GB" 'OK'
                return $true
            }
        }

        [pscustomobject]@{
            Id = 'DISK-FASTBOOT'
            Grupo = 'Disco e arranque'
            Titulo = 'Desativar o arranque rapido (Fast Startup)'
            Descricao = 'O Fast Startup hiberna o Windows em vez de o desligar. Em discos mecanicos torna o arranque mais lento e desgasta o disco. Tambem faz com que o PC as vezes arranque com erros estranhos.'
            Impacto = 'Alto'
            Risco = 'Baixo'
            Reinicio = $true
            Reversivel = $true
            Condicao = { param($c) return $true }
            Executar = {
                param($c)
                Definir-ValorRegisto -Caminho 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Nome 'HiberbootEnabled' -Valor 0 -Tipo 'DWord' -Descricao 'Fast Startup desativado'
                return $true
            }
        }

        [pscustomobject]@{
            Id = 'DISK-CHECK'
            Grupo = 'Disco e arranque'
            Titulo = 'Verificar o sistema de ficheiros e os ficheiros do Windows'
            Descricao = 'Corre chkdsk /scan (verificacao do disco, sem reiniciar) e sfc /scannow (repara ficheiros do Windows corrompidos). Demora 10 a 40 minutos. E a melhor forma de detectar sectors maus - causa de travamentos e de cliques/bips do disco.'
            Impacto = 'Medio'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $false
            Condicao = { param($c) return $true }
            Executar = {
                param($c)
                Executar-Comando -Programa 'chkdsk.exe' -Argumentos @('C:', '/scan') -Descricao 'Verificacao do disco (chkdsk /scan)' -Silencioso
                Executar-Comando -Programa 'sfc.exe' -Argumentos @('/scannow') -Descricao 'Reparacao de ficheiros do Windows (sfc)' -Silencioso
                Registrar-Estado -Tipo 'Comando' -Alvo 'chkdsk/sfc' -ValorAntes 'n/a' -ValorDepois 'executado' -Descricao 'Verificacao de disco e integridade de ficheiros'
                return $true
            }
        }

        [pscustomobject]@{
            Id = 'UI-ANIM'
            Grupo = 'Interface'
            Titulo = 'Desligar animacoes, transparecia e efeitos visuais'
            Descricao = 'Reduz o trabalho da placa de video e da CPU ao abrir janelas e menus. Tambem faz o Explorer responder mais depressa ao abrir pastas.'
            Impacto = 'Baixo'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return $true }
            Executar = {
                param($c)
                Definir-ValorRegisto -Caminho 'HKCU:\Control Panel\Desktop\WindowMetrics' -Nome 'MinAnimate' -Valor '0' -Tipo 'String' -Descricao 'Animacoes de minimizar desligadas'
                Definir-ValorRegisto -Caminho 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -Nome 'EnableTransparency' -Valor 0 -Tipo 'DWord' -Descricao 'Transparencia desligada'
                Definir-ValorRegisto -Caminho 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects' -Nome 'VisualFXSetting' -Valor 2 -Tipo 'DWord' -Descricao 'Efeitos visuais: ajuste automatico'
                Definir-ValorRegisto -Caminho 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Nome 'TaskbarAnimations' -Valor 0 -Tipo 'DWord' -Descricao 'Animacoes da barra de tarefas desligadas'
                Definir-ValorRegisto -Caminho 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Nome 'ListviewAlphaSelect' -Valor 0 -Tipo 'DWord' -Descricao 'Suavizar listas de ficheiros desligado'
                Definir-ValorRegisto -Caminho 'HKCU:\Software\Microsoft\Windows\DWM' -Nome 'EnableAeroPeek' -Valor 0 -Tipo 'DWord' -Descricao 'Aero Peek desligado'
                return $true
            }
        }

        [pscustomobject]@{
            Id = 'UI-EXPLORER'
            Grupo = 'Interface'
            Titulo = 'Tornar o Explorador de ficheiros mais rapido a abrir pastas'
            Descricao = 'Desliga as consultas a rede, a visualizacao de miniaturas em pastas e a comparacao automatica de datas (que trava quando haMany ficheiros). Reduz o tempo de espera ao abrir pastas.'
            Impacto = 'Medio'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return $true }
            Executar = {
                param($c)
                Definir-ValorRegisto -Caminho 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Nome 'DisableThumbnailCache' -Valor 1 -Tipo 'DWord' -Descricao 'Miniaturas em pastas desligadas'
                Definir-ValorRegisto -Caminho 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Nome 'NoRemoteConnect' -Valor 1 -Tipo 'DWord' -Descricao 'Explorador: sem consultas de rede'
                Definir-ValorRegisto -Caminho 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Nome 'NoRemoteConnect' -Valor 1 -Tipo 'DWord' -Descricao 'Explorador (sistema): sem consultas de rede'
                Definir-ValorRegisto -Caminho 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Nome 'FolderContentsInfoTip' -Valor 0 -Tipo 'DWord' -Descricao 'Explorador: informacoes de pasta desactivadas'
                Definir-ValorRegisto -Caminho 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Nome 'SeparateProcess' -Valor 0 -Tipo 'DWord' -Descricao 'Explorador: janelas nao correm em processo separado'
                Definir-ValorRegisto -Caminho 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' -Nome 'ExtendedUIHoverTime' -Valor 5000 -Tipo 'DWord' -Descricao 'Explorador: atraso das pre-visualizacoes'
                return $true
            }
        }

        [pscustomobject]@{
            Id = 'ENERGY-PERF'
            Grupo = 'Desempenho'
            Titulo = 'Plano de energia "Alto Desempenho"'
            Descricao = 'Evita que o Windows poupe energia e baixe a frequencia da CPU. Ganho de resposta, ao custo de mais temperatura, consumo e ruido de ventoinha.'
            Impacto = 'Medio'
            Risco = 'Baixo'
            Reinicio = $false
            Reversivel = $true
            Condicao = { param($c) return $true }
            Executar = {
                param($c)
                $antes = ((& powercfg /getactivescheme 2>$null) | Out-String) -replace '\s+', ' '
                Executar-Comando -Programa 'powercfg.exe' -Argumentos @('/setactive', 'SCHEME_MIN') -Descricao 'Plano de energia: alto desempenho' -Silencioso
                Registrar-Estado -Tipo 'Comando' -Alvo 'powercfg' -ValorAntes $antes.Trim() -ValorDepois 'SCHEME_MIN (Alto Desempenho)' -Descricao 'Plano de energia alterado'
                return $true
            }
        }
    )
    return $catalogo
}

function Test-CorrecaoAplicavel {
    param($Correcao, $Contexto)
    try {
        if ($Correcao.Condicao) {
            return [bool](& $Correcao.Condicao $Contexto)
        }
    } catch {
        Escrever-Log "AVISO: condicao de '$($Correcao.Id)' falhou: $($_.Exception.Message)" 'AVISO'
        return $false
    }
    return $true
}

function Invoke-Correcao {
    param($Correcao, $Contexto)
    if ($script:WinPerf.Simular) {
        Escrever-Log "SIMULAR: aplicaria [$($Correcao.Id)] $($Correcao.Titulo)" 'ACAO'
        return $true
    }
    Escrever-Log "A aplicar: [$($Correcao.Id)] $($Correcao.Titulo)" 'ACAO'
    try {
        $resultado = & $Correcao.Executar $Contexto
        if ($resultado -eq $false) {
            Escrever-Log "  -> $($Correcao.Id) nao se aplicou (sem efeito ou condicoes nao cumpridas)." 'AVISO'
            return $false
        }
        Escrever-Log "  -> $($Correcao.Id) aplicado." 'OK'
        return $true
    } catch {
        Escrever-Log "  -> ERRO em $($Correcao.Id): $($_.Exception.Message)" 'ERRO'
        return $false
    }
}

function Invoke-Otimizacao {
    param(
        [string[]]$Apenas = @(),
        [switch]$Auto,
        [switch]$Simular
    )
    if ($Simular) { $script:WinPerf.Simular = $true }

    $config = Get-ConfigWinPerf
    $contexto = @{
        Config      = $config
        Diagnostico = $null
    }

    Escrever-Titulo 'WINPERF - OTIMIZACAO'
    if ($script:WinPerf.Simular) {
        Escrever-Log 'MODO SIMULACAO: nada e alterado, apenas e mostrado o que seria feito.' 'AVISO'
    }

    $catalogo = Get-CatalogoCorrecoes -Contexto $contexto
    $grupos = @($catalogo | Group-Object Grupo)

    foreach ($g in $grupos) {
        Escrever-Secao $g.Name
        foreach ($c in $g.Group) {
            if ($Apenas.Count -gt 0 -and ($Apenas -notcontains $c.Id)) { continue }
            $aplicavel = Test-CorrecaoAplicavel -Correcao $c -Contexto $contexto
            $marca = if ($aplicavel) { '[ ]' } else { '[-]' }
            $cor = if ($aplicavel) { 'White' } else { 'DarkGray' }
            Write-Host ("  {0} {1,-16} {2}" -f $marca, $c.Id, $c.Titulo) -ForegroundColor $cor
            Write-Host ("      impacto={0} risco={1} reversivel={2}{3}" -f $c.Impacto, $c.Risco, $c.Reversivel, $(if ($c.Reinicio) { ' REINICIO NECESSARIO' } else { '' })) -ForegroundColor DarkGray
            if ($aplicavel) {
                Write-Host ("      {0}" -f $c.Descricao) -ForegroundColor DarkGray
            } else {
                Write-Host "      (nao se aplica a este sistema)" -ForegroundColor DarkGray
            }
        }
    }

    $seleccionadas = @()
    if ($Auto) {
        $seleccionadas = @($catalogo | Where-Object { (Test-CorrecaoAplicavel -Correcao $_ -Contexto $contexto) -and $_.Risco -ne 'Alto' })
        $perigosas = @($catalogo | Where-Object { (Test-CorrecaoAplicavel -Correcao $_ -Contexto $contexto) -and $_.Risco -eq 'Alto' })
        Escrever-Secao 'EXECUCAO'
        Escrever-Log "A aplicar $($seleccionadas.Count) correcoes em modo automatico." 'ACAO'
        if ($perigosas.Count -gt 0) {
            Escrever-Log "Ignoradas $($perigosas.Count) correcoes de risco elevado em modo automatico: $($perigosas.Id -join ', ')" 'AVISO'
            Escrever-Log 'Para as aplicar, indique explicitamente o ID com -Apenas.' 'AVISO'
        }
    } else {
        Escrever-Secao 'EXECUCAO'
        Write-Host '  Escreva os IDs das correcoes que quer aplicar, separados por virgula.' -ForegroundColor Cyan
        Write-Host '  Exemplo: DEF-CPU,SRV-SEARCH,SRV-SYSMAIN        (ou "todas", ou "nada")' -ForegroundColor DarkGray
        $resposta = Read-Host '  > '
        if ($null -eq $resposta) { $resposta = '' }
        $resposta = $resposta.Trim()
        if ($resposta -eq '' -or $resposta -match '^(nada|n|nao)$') {
            Escrever-Log 'Nada a aplicar.' 'INFO'
            return @()
        }
        if ($resposta -match '^(todas|all)$') {
            $seleccionadas = @($catalogo | Where-Object { (Test-CorrecaoAplicavel -Correcao $_ -Contexto $contexto) })
            $arriscadas = @($seleccionadas | Where-Object { $_.Risco -eq 'Alto' })
            if ($arriscadas.Count -gt 0) {
                Escrever-Log "Incluidas correcoes de risco elevado: $($arriscadas.Id -join ', ')" 'AVISO'
            }
        } else {
            foreach ($id in ($resposta -split ',')) {
                $id = $id.Trim().ToUpper()
                if (-not $id) { continue }
                $correcao = $catalogo | Where-Object { $_.Id -eq $id } | Select-Object -First 1
                if (-not $correcao) {
                    Escrever-Log "ID desconhecido: $id" 'AVISO'
                    continue
                }
                if (-not (Test-CorrecaoAplicavel -Correcao $correcao -Contexto $contexto)) {
                    Escrever-Log "$id nao se aplica a este sistema." 'AVISO'
                    continue
                }
                $seleccionadas += $correcao
            }
        }
    }

    $vistos = @{}
    $seleccionadas = @($seleccionadas | Where-Object {
        if ($vistos.ContainsKey($_.Id)) { $false } else { $vistos[$_.Id] = $true; $true }
    })

    $aplicadas = New-Object System.Collections.ArrayList
    foreach ($c in $seleccionadas) {
        $perigo = ($c.Risco -eq 'Alto')
        $confirmacao = "Aplicar '$($c.Id)' - $($c.Titulo)?"
        $palavra = ''
        if ($perigo) {
            $confirmacao = "RISCO ELEVADO: $($c.Titulo). $($c.Descricao)"
            $palavra = 'CONFIRMO'
        }
        if (Confirmar-Acao -Pergunta $confirmacao -PorDefectoNao -PalavraChave $palavra) {
            if (Invoke-Correcao -Correcao $c -Contexto $contexto) {
                [void]$aplicadas.Add($c.Id)
            }
        }
    }

    Escrever-Secao 'RESUMO'
    if ($aplicadas.Count -gt 0) {
        Escrever-LinhaChave 'Correcoes aplicadas' ($aplicadas -join ', ') 'Green'
    } else {
        Escrever-LinhaChave 'Correcoes aplicadas' 'nenhuma' 'Yellow'
    }
    Escrever-LinhaChave 'Alteracoes registadas' "$($script:WinPerf.Mudancas) (reversiveis com: WinPerf.ps1 -Modo Restaurar)" 'Cyan'
    if ($seleccionadas.Count -gt 0) {
        $precisaReinicio = @($seleccionadas | Where-Object { $_.Reinicio })
        if ($precisaReinicio.Count -gt 0) {
            Escrever-LinhaChave 'Reinicio' 'necessario para aplicar totalmente' 'Yellow'
        }
    }
    return @($aplicadas)
}
