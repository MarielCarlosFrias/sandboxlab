function Get-SnapshotProcessos {
    $mapa = @{}
    try {
        foreach ($p in (Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)) {
            $mapa[[string]$p.ProcessId] = [pscustomobject]@{
                Id      = [int]$p.ProcessId
                Nome    = [string]$p.Name
                Kernel  = [uint64]$p.KernelModeTime
                User    = [uint64]$p.UserModeTime
                Leitura = [uint64]$p.ReadTransferCount
                Escrita = [uint64]$p.WriteTransferCount
                Memoria = [uint64]$p.WorkingSetSize
                threads = [int]$p.ThreadCount
                Sessoes = [int]$p.SessionId
                Execucao = $p.ExecutablePath
            }
        }
    } catch {
        Escrever-Log "AVISO: nao foi possivel listar processos: $($_.Exception.Message)" 'AVISO'
    }
    return $mapa
}

function Measure-CargaProcessos {
    param([int]$Intervalo = 3)

    $cpus = Obter-NumeroCpus
    if ($cpus -lt 1) { $cpus = 1 }
    $inicio = Get-Date
    $a = Get-SnapshotProcessos
    Start-Sleep -Seconds $Intervalo
    $b = Get-SnapshotProcessos
    $fim = Get-Date
    $segundos = ($fim - $inicio).TotalSeconds
    if ($segundos -le 0) { $segundos = 1 }

    $lista = New-Object System.Collections.ArrayList
    foreach ($chave in $b.Keys) {
        $novo = $b[$chave]
        if (-not $a.ContainsKey($chave)) { continue }
        $antigo = $a[$chave]
        $cpuDelta = (($novo.Kernel - $antigo.Kernel) + ($novo.User - $antigo.User)) / 10000000.0
        $leitura = [int64]($novo.Leitura - $antigo.Leitura)
        $escrita = [int64]($novo.Escrita - $antigo.Escrita)
        $cpuNucleo = ($cpuDelta / $segundos) * 100.0
        [void]$lista.Add([pscustomobject]@{
            Id         = $novo.Id
            Nome       = $novo.Nome
            CpuNucleo  = [math]::Round($cpuNucleo, 1)
            CpuTotal   = [math]::Round($cpuNucleo / $cpus, 1)
            MemoriaMB  = [math]::Round($novo.Memoria / 1MB, 1)
            LeituraMB  = [math]::Round($leitura / 1MB, 2)
            EscritaMB  = [math]::Round($escrita / 1MB, 2)
            IO_MB      = [math]::Round(($leitura + $escrita) / 1MB, 2)
            IO_MBs     = if ($segundos -gt 0) { [math]::Round((($leitura + $escrita) / 1MB) / $segundos, 2) } else { 0 }
            Threads    = $novo.threads
            Execucao   = $novo.Execucao
        })
    }
    return [pscustomobject]@{
        Amostras    = $lista
        Segundos    = [math]::Round($segundos, 2)
        NumeroCpus  = $cpus
        Momento      = $fim
    }
}

function Get-ClassificarProcesso {
    param([string]$Nome)
    $catalogo = Obter-CatalogoMicrosoft
    $chave = $Nome
    if ($chave.EndsWith('.exe')) { $chave = $chave.Substring(0, $chave.Length - 4) }
    if ($catalogo.ContainsKey($chave)) {
        $info = $catalogo[$chave]
        return [pscustomobject]@{
            Conhecido    = $true
            Descricao   = $info.Descricao
            Categoria   = $info.Categoria
            Recomendacao= $info.Recomendacao
            Nota        = $info.Nota
        }
    }
    return [pscustomobject]@{
        Conhecido    = $false
        Descricao   = ''
        Categoria   = 'Outro'
        Recomendacao= 'desconhecido'
        Nota        = ''
    }
}

function Get-TopCpu {
    param($Medida, [int]$Top = 12)
    return @($Medida.Amostras | Sort-Object CpuNucleo -Descending | Select-Object -First $Top)
}

function Get-TopMemoria {
    param([int]$Top = 12)
    return @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue |
        Select-Object ProcessId, Name, @{n='MemoriaMB';e={[math]::Round($_.WorkingSetSize/1MB,1)}},
            @{n='PrivadoMB';e={[math]::Round($_.PrivatePageCount/1MB,1)}}, ThreadCount |
        Sort-Object MemoriaMB -Descending | Select-Object -First $Top)
}

function Get-TopDisco {
    param($Medida, [int]$Top = 12)
    return @($Medida.Amostras | Sort-Object IO_MB -Descending | Select-Object -First $Top)
}

function Get-InfoDefender {
    $info = [ordered]@{
        Disponivel            = $false
        Estado                 = 'desconhecido'
        ProtecaoTempoReal      = $null
        AntispywareAtivo       = $null
        MonitorComportamento   = $null
        ProteccaoIoav          = $null
        ProteccaoTamper        = $null
        VersaoMotor            = ''
        VersaoAssinatura       = ''
        AssinaturaAtualizada   = ''
        VarreduraCompletaEm    = ''
        VarreduraRapidaEm      = ''
        IdadeVarreduraDias     = $null
        LimiteCpuVarredura     = $null
        ProtecaoRealTempoDesl  = $null
        ExclusoesCaminho       = @()
        ExclusoesProcesso      = @()
        ExclusoesExtensao      = @()
        ComportamentoDesl      = $null
        ScriptScanningDesl     = $null
        ArchiveScanningDesl    = $null
        NivelBloqueioNuvem     = $null
        EnvioAmostras          = $null
        RelatorioMapas         = $null
        PastaProtegida         = $null
        AntivirusTerceiros     = @()
        Nota                   = ''
    }

    if (-not (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue)) {
        $info.Nota = 'Cmdlets do Defender nao disponiveis (versao antiga do Windows ou outro antivirus instalado).'
        return [pscustomobject]$info
    }
    try {
        $s = Get-MpComputerStatus -ErrorAction Stop
        $info.Disponivel = $true
        $info.ProtecaoTempoReal = $s.RealTimeProtectionEnabled
        $info.AntispywareAtivo = $s.AntispywareEnabled
        $info.MonitorComportamento = $s.BehaviorMonitorEnabled
        $info.ProteccaoIoav = $s.IoavProtectionEnabled
        $info.ProteccaoTamper = $s.IsTamperProtected
        $info.VersaoMotor = "$($s.AMEngineVersion)"
        $info.VersaoAssinatura = "$($s.AMProductVersion)"
        $info.AssinaturaAtualizada = if ($s.AntivirusSignatureLastUpdated) { $s.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd HH:mm') } else { '' }
        $info.VarreduraCompletaEm = if ($s.FullScanEndTime -and $s.FullScanEndTime.Year -gt 2000) { $s.FullScanEndTime.ToString('yyyy-MM-dd HH:mm') } else { 'nunca' }
        $info.VarreduraRapidaEm = if ($s.QuickScanEndTime -and $s.QuickScanEndTime.Year -gt 2000) { $s.QuickScanEndTime.ToString('yyyy-MM-dd HH:mm') } else { 'nunca' }
        $info.IdadeVarreduraDias = if ($s.FullScanAge -gt 3650) { 'nunca' } else { $s.FullScanAge }
        if ($s.RealTimeProtectionEnabled) { $info.Estado = 'ativo' } else { $info.Estado = 'desligado' }
    } catch {
        $info.Nota = "Erro ao ler o estado do Defender: $($_.Exception.Message)"
    }

    try {
        $p = Get-MpPreference -ErrorAction Stop
        $info.LimiteCpuVarredura = $p.ScanAvgCPULoadFactor
        $info.ProtecaoRealTempoDesl = $p.DisableRealtimeMonitoring
        $info.ExclusoesCaminho = @($p.ExclusionPath)
        $info.ExclusoesProcesso = @($p.ExclusionProcess)
        $info.ExclusoesExtensao = @($p.ExclusionExtension)
        $info.ComportamentoDesl = $p.DisableBehaviorMonitoring
        $info.ScriptScanningDesl = $p.DisableScriptScanning
        $info.ArchiveScanningDesl = $p.DisableArchiveScanning
        $info.NivelBloqueioNuvem = $p.CloudBlockLevel
        $info.EnvioAmostras = $p.SubmitSamplesConsent
        $info.RelatorioMapas = $p.MAPSReporting
        $info.PastaProtegida = $p.EnableControlledFolderAccess
    } catch {
        if (-not $info.Nota) { $info.Nota = "Erro ao ler as preferencias do Defender: $($_.Exception.Message)" }
    }

    try {
        $terceiros = @()
        foreach ($av in (Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue)) {
            $terceiros += ("{0} ({1})" -f $av.displayName, $av.productState)
        }
        $info.AntivirusTerceiros = $terceiros
    } catch { }

    return [pscustomobject]$info
}


function Get-ServicosInteressantes {
    $nomes = @(
        'WSearch', 'SysMain', 'DiagTrack', 'dmwappushservice', 'MapsBroker', 'ltntservice',
        'WerSvc', 'Fax', 'XblAuthManager', 'XblGameSave', 'XboxNetApiSvc', 'XboxGipSvc',
        'WSAIFabricSvc', 'Spooler', 'RetailDemo', 'PcaSvc', 'CDPSvc', 'WbioSvc',
        'InstallService', 'TabletInputService', 'DispBrokerDesktopShare', 'OneSyncSvc',
        'WaaSMedicSvc', 'UsoSvc', 'wuauserv', 'BITS', 'CryptSvc', 'ClickToRunSvc',
        'WSearchFilter', 'WPSService', 'WidgetService', 'PhoneSvc', 'WSAIFabric', 'msiserver'
    )
    $lista = New-Object System.Collections.ArrayList
    foreach ($svc in (Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue)) {
        if ($nomes -notcontains $svc.Name) { continue }
        [void]$lista.Add([pscustomobject]@{
            Nome        = $svc.Name
            Descricao   = $svc.DisplayName
            Estado      = $svc.State
            ModoInicial = $svc.StartMode
            Executavel  = $svc.PathName
            Pid         = $svc.ProcessId
            Grupo       = if ($svc.ServiceType -match 'OwnProcess') { 'proprio' } else { 'compartilhado' }
        })
    }
    return @($lista)
}

function Get-ProgramasArranque {
    $lista = New-Object System.Collections.ArrayList
    try {
        foreach ($c in (Get-CimInstance -ClassName Win32_StartupCommand -ErrorAction Stop)) {
            [void]$lista.Add([pscustomobject]@{
                Origem  = $c.Location
                Comando = $c.Command
                Utilizador = $c.User
                Tipo    = 'Autoexec'
            })
        }
    } catch { }
    try {
        $caminhos = @(
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
        )
        foreach ($c in $caminhos) {
            if (-not (Test-Path -LiteralPath $c)) { continue }
            $chave = Get-Item -LiteralPath $c -ErrorAction SilentlyContinue
            foreach ($nome in $chave.GetValueNames()) {
                [void]$lista.Add([pscustomobject]@{
                    Origem  = "$c :: $nome"
                    Comando = [string]$chave.GetValue($nome)
                    Utilizador = 'utilizador'
                    Tipo    = 'Registo'
                })
            }
        }
    } catch { }
    try {
        $tarefas = Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.State -ne 'Disabled' }
        foreach ($t in $tarefas) {
            $gatilho = ($t.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -join ','
            if ($gatilho -notmatch 'LogonTrigger|BootTrigger') { continue }
            [void]$lista.Add([pscustomobject]@{
                Origem  = "$($t.TaskPath)$($t.TaskName)"
                Comando = (($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | ')
                Utilizador = $t.Principal.UserId
                Tipo    = 'Tarefa agendada'
            })
        }
    } catch { }
    return @($lista)
}

function Get-ErrosRecentes {
    param([int]$Dias = 14)
    $resultado = [ordered]@{
        Disco         = New-Object System.Collections.ArrayList
        Hardware      = New-Object System.Collections.ArrayList
        Servicos      = New-Object System.Collections.ArrayList
        Aplicacoes    = New-Object System.Collections.ArrayList
        WindowsUpdate = New-Object System.Collections.ArrayList
        Defender      = New-Object System.Collections.ArrayList
        Resumo        = New-Object System.Collections.ArrayList
    }

    $fim = (Get-Date).AddDays(-$Dias)
    $defs = @(
        @{ Chave='Disco'; Log='System'; Ids=@(7,11,15,51,55,98,129,140,153,157,161,162) },
        @{ Chave='Hardware'; Log='System'; Ids=@(1,17,18,19,20,46,47,55) },
        @{ Chave='Servicos'; Log='System'; Ids=@(7000,7001,7009,7011,7022,7023,7024,7031,7034,7045) }
    )
    foreach ($d in $defs) {
        try {
            $evs = Get-WinEvent -FilterHashtable @{ LogName = $d.Log; StartTime = $fim; Id = $d.Ids } -ErrorAction Stop
            $agrupado = $evs | Group-Object Id | Sort-Object Count -Descending
            foreach ($g in $agrupado) {
                $ultimo = $g.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
                [void]$resultado[$d.Chave].Add([pscustomobject]@{
                    Id       = $g.Name
                    Count    = $g.Count
                    Fonte    = $ultimo.ProviderName
                    Ultimo   = $ultimo.TimeCreated
                    Mensagem = ((($ultimo.Message -replace '\s+', ' ').Trim()))
                })
            }
        } catch { }
    }

    try {
        $evs = Get-WinEvent -FilterHashtable @{ LogName='Application'; StartTime=$fim; Id=@(1000,1001,1002) } -ErrorAction Stop
        foreach ($g in ($evs | Group-Object Id | Sort-Object Count -Descending)) {
            $ultimo = $g.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
            [void]$resultado.Aplicacoes.Add([pscustomobject]@{
                Id = $g.Name; Count = $g.Count; Fonte = $ultimo.ProviderName
                Ultimo = $ultimo.TimeCreated
                Mensagem = ((($ultimo.Message -replace '\s+', ' ').Trim()))
            })
        }
    } catch { }

    try {
        $evs = Get-WinEvent -FilterHashtable @{ LogName='System'; StartTime=$fim; Id=@(41,42,109,172) } -ErrorAction Stop
        foreach ($g in ($evs | Group-Object Id | Sort-Object Count -Descending)) {
            $ultimo = $g.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
            [void]$resultado.Resumo.Add([pscustomobject]@{
                Id = $g.Name; Count = $g.Count; Fonte = $ultimo.ProviderName
                Ultimo = $ultimo.TimeCreated
                Mensagem = ((($ultimo.Message -replace '\s+', ' ').Trim()))
            })
        }
    } catch { }

    try {
        $evs = Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-WindowsUpdateClient/Operational'; StartTime=$fim; Level=@(2,3) } -ErrorAction Stop
        foreach ($g in ($evs | Group-Object Id | Sort-Object Count -Descending | Select-Object -First 5)) {
            $ultimo = $g.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
            [void]$resultado.WindowsUpdate.Add([pscustomobject]@{
                Id = $g.Name; Count = $g.Count; Fonte = $ultimo.ProviderName
                Ultimo = $ultimo.TimeCreated
                Mensagem = ((($ultimo.Message -replace '\s+', ' ').Trim()))
            })
        }
    } catch { }

    try {
        $evs = Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Windows Defender/Operational'; StartTime=$fim; Level=@(2,3) } -ErrorAction Stop
        foreach ($g in ($evs | Group-Object Id | Sort-Object Count -Descending | Select-Object -First 5)) {
            $ultimo = $g.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
            [void]$resultado.Defender.Add([pscustomobject]@{
                Id = $g.Name; Count = $g.Count; Fonte = $ultimo.ProviderName
                Ultimo = $ultimo.TimeCreated
                Mensagem = ((($ultimo.Message -replace '\s+', ' ').Trim()))
            })
        }
    } catch { }

    $final = [ordered]@{}
    foreach ($k in $resultado.Keys) { $final[$k] = @($resultado[$k]) }
    return [pscustomobject]$final
}

function Get-SaudeDisco {
    $discos = New-Object System.Collections.ArrayList
    try {
        foreach ($d in (Get-PhysicalDisk -ErrorAction Stop)) {
            $contador = $null
            try { $contador = $d | Get-StorageReliabilityCounter -ErrorAction Stop } catch { }
            $rotacao = $null
            if ($contador) { $rotacao = $contador.RotationRate }
            $tipo = "$($d.MediaType)"
            if (-not $tipo -or $tipo -eq 'Unspecified') {
                if ($null -ne $rotacao) {
                    if ([int]$rotacao -eq 0) { $tipo = 'SSD' } else { $tipo = 'HDD' }
                } elseif ("$($d.BusType)" -eq 'NVMe') {
                    $tipo = 'SSD'
                } elseif ("$($d.BusType)" -eq 'USB') {
                    $tipo = 'USB'
                } else {
                    $tipo = 'Desconhecido'
                }
            }
            [void]$discos.Add([pscustomobject]@{
                Nome          = $d.FriendlyName
                TipoMido      = $tipo
                Saude         = "$($d.HealthStatus)"
                EstadoOperacional = "$($d.OperationalStatus)"
                TamanhoGB     = [math]::Round($d.Size / 1GB, 1)
                Rotacao       = $rotacao
                Temperatura   = if ($contador) { $contador.Temperature } else { $null }
                HorasLigado   = if ($contador) { $contador.PowerOnHours } else { $null }
                Desgaste      = if ($contador) { $contador.Wear } else { $null }
                ErrosLeitura  = if ($contador) { $contador.ReadErrorsTotal } else { $null }
                ErrosEscrita  = if ($contador) { $contador.WriteErrorsTotal } else { $null }
            })
        }
    } catch { }
    if ($discos.Count -eq 0) {
        try {
            foreach ($d in (Get-CimInstance -ClassName Win32_DiskDrive -ErrorAction Stop)) {
                $tipo = 'Desconhecido'
                if ($d.MediaType -match 'SSD|Solid') { $tipo = 'SSD' }
                elseif ($d.MediaType -match 'Fixed|Hard') { $tipo = 'HDD' }
                [void]$discos.Add([pscustomobject]@{
                    Nome = $d.Model
                    TipoMido = $tipo
                    Saude = "$($d.Status)"
                    EstadoOperacional = "$($d.Status)"
                    TamanhoGB = [math]::Round($d.Size / 1GB, 1)
                    Rotacao = $null
                    Temperatura = $null
                    HorasLigado = $null
                    Desgaste = $null
                    ErrosLeitura = $null
                    ErrosEscrita = $null
                })
            }
        } catch { }
    }
    return @($discos)
}

function Get-Volumes {
    $lista = New-Object System.Collections.ArrayList
    try {
        foreach ($v in (Get-Volume -ErrorAction Stop | Where-Object { $_.DriveLetter })) {
            [void]$lista.Add([pscustomobject]@{
                Letra      = $v.DriveLetter
                Etiqueta   = $v.FileSystemLabel
                Sistema    = $v.FileSystem
                TotalGB    = [math]::Round($v.Size / 1GB, 1)
                LivreGB    = [math]::Round($v.SizeRemaining / 1GB, 1)
                LivrePerc  = if ($v.Size -gt 0) { [math]::Round(($v.SizeRemaining / $v.Size) * 100, 1) } else { 0 }
            })
        }
    } catch { }
    if ($lista.Count -eq 0) {
        try {
            foreach ($v in (Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop)) {
                $total = [double]$v.Size
                $livre = [double]$v.FreeSpace
                [void]$lista.Add([pscustomobject]@{
                    Letra = $v.DeviceID.TrimEnd(':')
                    Etiqueta = $v.VolumeName
                    Sistema = $v.FileSystem
                    TotalGB = [math]::Round($total / 1GB, 1)
                    LivreGB = [math]::Round($livre / 1GB, 1)
                    LivrePerc = if ($total -gt 0) { [math]::Round(($livre / $total) * 100, 1) } else { 0 }
                })
            }
        } catch { }
    }
    return @($lista)
}

function Get-InfoSistema {
    $info = [ordered]@{
        SO             = ''
        Versao        = ''
        Build         = ''
        Arquitetura  = ''
        NomePC        = ''
        Utilizador    = ''
        UltimoArranque= ''
        RamGB         = 0
        RamLivreGB    = 0
        Cpus          = 1
        CpuModelo     = ''
        PaginaFicheiro= ''
        PaginaGerida  = $null
        PlanoEnergia  = ''
        ChkdskPendente= $false
        BcdeditBoot    = ''
    }
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $info.SO = $os.Caption
        $info.Versao = $os.Version
        $info.Build = $os.BuildNumber
        $info.Arquitectura = $os.OSArchitecture
        $info.Utilizador = $os.RegisteredUser
        $info.UltimoArranque = $os.LastBootUpTime
        $info.RamLivreGB = [math]::Round($os.FreePhysicalMemory / 1MB, 2)
    } catch { }
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $info.NomePC = $cs.Name
        $info.RamGB = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
        $info.Cpus = [int]$cs.NumberOfLogicalProcessors
        $info.PaginaGerida = $cs.AutomaticManagedPagefile
    } catch { }
    try {
        $cpu = Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop | Select-Object -First 1
        $info.CpuModelo = $cpu.Name
    } catch { }
    try {
        $pf = Get-CimInstance -ClassName Win32_PageFileUsage -ErrorAction Stop | Select-Object -First 1
        if ($pf) { $info.PaginaFicheiro = "$($pf.Name) ($([math]::Round($pf.AllocatedBaseSize/1024,1)) MB, em uso $($pf.CurrentUsage) MB)" }
    } catch { }
    try {
        $plano = & powercfg /getactivescheme 2>$null
        $info.PlanoEnergia = (($plano | Out-String) -replace '\s+', ' ').Trim()
    } catch { }
    try {
        $v = Get-CimInstance -ClassName Win32_Volume -Filter "DriveLetter='C:'" -ErrorAction Stop
        $info.ChkdskPendente = ($v.Dirty -eq $true)
    } catch {
        try {
            $sujo = & fsutil dirty query C: 2>$null
            if (($sujo | Out-String) -match 'sujo|dirty') { $info.ChkdskPendente = $true }
        } catch { }
    }
    try {
        $bcd = & bcdedit /enum '{current}' 2>$null
        $linha = $bcd | Where-Object { $_ -match 'bootmenuentry|description' } | Select-Object -First 1
        $info.BcdeditBoot = (($linha | Out-String) -replace '\s+', ' ').Trim()
    } catch { }
    return [pscustomobject]$info
}

function Get-MetricasDiscoDesempenho {
    $lista = New-Object System.Collections.ArrayList
    try {
        foreach ($d in (Get-CimInstance -ClassName Win32_PerfFormattedData_PerfDisk_PhysicalDisk -ErrorAction Stop)) {
            if ($d.Name -eq '_Total') { continue }
            [void]$lista.Add([pscustomobject]@{
                Disco       = $d.Name
                TempoPerc   = $d.PercentDiskTime
                FilaLeitura = $d.CurrentDiskQueueLength
                LeituraKBs  = [math]::Round($d.DiskReadBytesPersec / 1KB, 0)
                EscritaKBs  = [math]::Round($d.DiskWriteBytesPersec / 1KB, 0)
            })
        }
    } catch { }
    return @($lista)
}

function Get-MetricasMemoria {
    $info = [ordered]@{ Disponivel = $false }
    try {
        $m = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_Memory -ErrorAction Stop
        $info.Disponivel = $true
        $info.AvailableMB = $m.AvailableMBytes
        $info.PagesPerSec = $m.PagesPersec
        $info.CacheMB = [math]::Round($m.CacheBytes / 1MB, 1)
        $info.CommitTotalMB = [math]::Round($m.CommittedBytes / 1MB, 1)
        $info.CommitLimiteMB = [math]::Round($m.CommitLimit / 1MB, 1)
    } catch { }
    return [pscustomobject]$info
}

function Get-MetricasDpc {
    $resultado = New-Object System.Collections.ArrayList
    try {
        $amostras = @()
        for ($i = 0; $i -lt 2; $i++) {
            $p = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction Stop
            $amostras += [pscustomobject]@{ Dpc = [double]$p.PercentDPCTime; Interr = [double]$p.PercentInterruptTime }
            if ($i -eq 0) { Start-Sleep -Seconds 2 }
        }
        $dpc = ($amostras | Measure-Object -Property Dpc -Average).Average
        $interr = ($amostras | Measure-Object -Property Interr -Average).Average
        [void]$resultado.Add([pscustomobject]@{ Medida = 'DPC (processamento diferido)'; Valor = [math]::Round($dpc, 2); Limite = 5.0 })
        [void]$resultado.Add([pscustomobject]@{ Medida = 'Interrupcoes'; Valor = [math]::Round($interr, 2); Limite = 5.0 })
    } catch { }
    return @($resultado)
}

function Get-ProcessosProblematicos {
    param($Medida)
    $resultado = New-Object System.Collections.ArrayList
    $catalogo = Obter-CatalogoMicrosoft
    foreach ($p in $Medida.Amostras) {
        if ($p.CpuNucleo -lt 5 -and $p.IO_MB -lt 1) { continue }
        $class = Get-ClassificarProcesso -Nome $p.Nome
        $chave = $p.Nome
        if ($chave.EndsWith('.exe')) { $chave = $chave.Substring(0, $chave.Length - 4) }
        $recomendado = $class.Recomendacao
        if (-not $class.Conhecido) { $recomendado = 'rever' }
        [void]$resultado.Add([pscustomobject]@{
            Id        = $p.Id
            Nome      = $p.Nome
            Descricao = $class.Descricao
            Categoria = $class.Categoria
            CpuNucleo = $p.CpuNucleo
            MemoriaMB = $p.MemoriaMB
            IO_MB     = $p.IO_MB
            Recomendacao = $recomendado
            Nota      = $class.Nota
            Conhecido = $class.Conhecido
            Microsoft = ($catalogo.ContainsKey($chave))
        })
    }
    return @($resultado | Sort-Object CpuNucleo -Descending)
}

function Invoke-Diagnostico {
    param([int]$Intervalo = 4)

    Escrever-Titulo 'WINPERF - DIAGNOSTICO COMPLETO'
    Escrever-Log "Intervalo de amostragem: ${Intervalo}s" 'INFO'

    $sistema = Get-InfoSistema
    Escrever-Secao 'SISTEMA'
    Escrever-LinhaChave 'Sistema' "$($sistema.SO) $($sistema.Versao) (build $($sistema.Build))" 'White'
    Escrever-LinhaChave 'PC / Utilizador' "$($sistema.NomePC) / $($sistema.Utilizador)"
    Escrever-LinhaChave 'CPU' "$($sistema.CpuModelo) - $($sistema.Cpus) threads"
    Escrever-LinhaChave 'Memoria' "$($sistema.RamGB) GB (livres $($sistema.RamLivreGB) GB)"
    Escrever-LinhaChave 'Ultimo arranque' "$($sistema.UltimoArranque)"
    Escrever-LinhaChave 'Pagina de ficheiros' "$($sistema.PaginaFicheiro) - gerida: $($sistema.PaginaGerida)"
    Escrever-LinhaChave 'Plano de energia' "$($sistema.PlanoEnergia)"

    $volumes = Get-Volumes
    Escrever-Secao 'UNIDADES'
    foreach ($v in $volumes) {
        $cor = 'Green'
        if ($v.LivrePerc -lt 10) { $cor = 'Red' }
        elseif ($v.LivrePerc -lt 20) { $cor = 'Yellow' }
        Escrever-LinhaChave ("{0}: {1}" -f $v.Letra, $v.Etiqueta) ("{0} GB livres de {1} GB ({2}%) - {3}" -f $v.LivreGB, $v.TotalGB, $v.LivrePerc, $v.Sistema) $cor
    }

    $discos = Get-SaudeDisco
    Escrever-Secao 'SAUDE DO DISCO (SMART)'
    if ($discos.Count -eq 0) {
        Escrever-LinhaChave 'Estado' 'Nao foi possivel ler contadores SMART (requer Windows 8+ e Storage module).' 'Yellow'
    } else {
        foreach ($d in $discos) {
            $cor = 'Green'
            if ($d.Saude -notmatch 'Healthy|^OK$') { $cor = 'Yellow' }
            if ($d.Saude -match 'Critical|Unhealthy|Pred Fail') { $cor = 'Red' }
            $extra = ''
            if ($null -ne $d.Temperatura) { $extra += " temp=$($d.Temperatura)C" }
            if ($null -ne $d.HorasLigado) { $extra += " horas=$($d.HorasLigado)" }
            if ($null -ne $d.ErrosLeitura) { $extra += " errosLeitura=$($d.ErrosLeitura)" }
            if ($null -ne $d.ErrosEscrita) { $extra += " errosEscrita=$($d.ErrosEscrita)" }
            Escrever-LinhaChave $d.Nome ("$($d.TipoMido) | saude=$($d.Saude) | $($d.EstadoOperacional) | $($d.TamanhoGB) GB$extra") $cor
        }
    }

    $defender = Get-InfoDefender
    Escrever-Secao 'MICROSOFT DEFENDER'
    if ($defender.Disponivel) {
        Escrever-LinhaChave 'Estado' "$($defender.Estado) (tempo real: $($defender.ProtecaoTempoReal))" 'White'
        Escrever-LinhaChave 'Versao motor' "$($defender.VersaoMotor) / assinaturas $($defender.VersaoAssinatura)"
        Escrever-LinhaChave 'Assinaturas' "$($defender.AssinaturaAtualizada)"
        Escrever-LinhaChave 'Varredura completa' "$($defender.VarreduraCompletaEm) (ha $($defender.IdadeVarreduraDias) dias)"
        Escrever-LinhaChave 'Limite CPU das varreduras' "$($defender.LimiteCpuVarredura) %"
        Escrever-LinhaChave 'Exclusoes' "caminhos=$(@($defender.ExclusoesCaminho).Count) processos=$(@($defender.ExclusoesProcesso).Count)"
        if (@($defender.AntivirusTerceiros).Count -gt 0) {
            Escrever-LinhaChave 'Outro antivirus' (@($defender.AntivirusTerceiros) -join '; ') 'Yellow'
        }
    } else {
        Escrever-LinhaChave 'Estado' 'Indisponivel' 'Yellow'
    }
    if ($defender.Nota) { Escrever-LinhaChave 'Nota' $defender.Nota 'Yellow' }

    $medida = Measure-CargaProcessos -Intervalo $Intervalo
    Escrever-Secao "PROCESSOS: TOP CPU (amostra de $($medida.Segundos)s; 100% = 1 nucleo)"
    $topCpu = Get-TopCpu -Medida $medida
    Write-Host ("  {0,-26} {1,7} {2,9} {3,10}  {4}" -f 'PROCESSO', 'CPU%', 'MEM(MB)', 'IO(MB/s)', 'CATEGORIA') -ForegroundColor DarkCyan
    foreach ($p in $topCpu) {
        $class = Get-ClassificarProcesso -Nome $p.Nome
        $nome = if ($p.Nome.Length -gt 25) { $p.Nome.Substring(0, 25) } else { $p.Nome }
        $cor = 'Gray'
        if ($p.CpuNucleo -ge 50) { $cor = 'Red' }
        elseif ($p.CpuNucleo -ge 15) { $cor = 'Yellow' }
        Write-Host ("  {0,-26} {1,7} {2,9} {3,10}  {4}" -f $nome, $p.CpuNucleo, $p.MemoriaMB, $p.IO_MBs, $class.Categoria) -ForegroundColor $cor
    }

    Escrever-Secao 'PROCESSOS: TOP MEMORIA'
    foreach ($p in (Get-TopMemoria -Top 8)) {
        $class = Get-ClassificarProcesso -Nome $p.Name
        $nome = if ($p.Name.Length -gt 25) { $p.Name.Substring(0, 25) } else { $p.Name }
        Write-Host ("  {0,-26} {1,9} MB  {2}" -f $nome, $p.MemoriaMB, $class.Categoria) -ForegroundColor Gray
    }

    Escrever-Secao 'PROCESSOS: TOP I/O DE DISCO'
    foreach ($p in (Get-TopDisco -Medida $medida)) {
        $class = Get-ClassificarProcesso -Nome $p.Nome
        $nome = if ($p.Nome.Length -gt 25) { $p.Nome.Substring(0, 25) } else { $p.Nome }
        Write-Host ("  {0,-26} {1,8} MB/s  {2}" -f $nome, $p.IO_MBs, $class.Categoria) -ForegroundColor Gray
    }

    $problemas = Get-ProcessosProblematicos -Medida $medida
    if ($problemas.Count -gt 0) {
        Escrever-Secao 'CULPRADOS DETECTADOS'
        foreach ($p in $problemas) {
            $cor = 'Gray'
            switch ($p.Recomendacao) {
                'limitar' { $cor = 'Yellow' }
                'parar'   { $cor = 'Red' }
                'ignorar' { $cor = 'DarkGray' }
                'desconhecido' { $cor = 'Magenta' }
            }
            Write-Host ("  {0,-24} CPU={1,6}  IO={2,7}MB  {3}" -f $p.Nome, $p.CpuNucleo, $p.IO_MB, $p.Recomendacao) -ForegroundColor $cor
            if ($p.Descricao) { Write-Host ("      {0} - {1}" -f $p.Descricao, $p.Nota) -ForegroundColor DarkGray }
        }
    }

    $memoria = Get-MetricasMemoria
    if ($memoria.Disponivel) {
        Escrever-Secao 'PRESSAO DE MEMORIA'
        Escrever-LinhaChave 'Disponivel' "$($memoria.AvailableMB) MB"
        Escrever-LinhaChave 'Paginas/s' "$($memoria.PagesPerSec)"
        Escrever-LinhaChave 'Commit' "$($memoria.CommitTotalMB) MB de $($memoria.CommitLimiteMB) MB"
    }

    $dpc = Get-MetricasDpc
    if ($dpc.Count -gt 0) {
        Escrever-Secao 'LATENCIA DPC / INTERRUPCOES (causa de sons e travamentos)'
        foreach ($m in $dpc) {
            $cor = 'Green'
            if ($m.Valor -gt $m.Limite) { $cor = 'Yellow' }
            Escrever-LinhaChave $m.Medida ("{0}% (limite saudavel < {1}%)" -f $m.Valor, $m.Limite) $cor
        }
    }

    $perfDisco = Get-MetricasDiscoDesempenho
    if ($perfDisco.Count -gt 0) {
        Escrever-Secao 'DESEMPENHO DO DISCO (fila = travamentos)'
        foreach ($d in $perfDisco) {
            $cor = 'Green'
            if ($d.FilaLeitura -ge 2) { $cor = 'Yellow' }
            if ($d.FilaLeitura -ge 8) { $cor = 'Red' }
            Escrever-LinhaChave $d.Disco ("ocupacao={0}% fila={1} leitura={2}KB/s escrita={3}KB/s" -f $d.TempoPerc, $d.FilaLeitura, $d.LeituraKBs, $d.EscritaKBs) $cor
        }
    }

    $servicos = Get-ServicosInteressantes
    Escrever-Secao 'SERVICOS MICROSOFT RELEVANTES'
    foreach ($s in $servicos) {
        $cor = 'Gray'
        if ($s.Estado -eq 'Running') { $cor = 'Green' }
        elseif ($s.Estado -eq 'Stopped') { $cor = 'DarkGray' }
        Write-Host ("  {0,-26} {1,-10} {2,-10} {3}" -f $s.Nome, $s.Estado, $s.ModoInicial, $s.Descricao) -ForegroundColor $cor
    }

    $arranque = Get-ProgramasArranque
    Escrever-Secao "PROGRAMAS DE ARRANQUE ($($arranque.Count))"
    foreach ($a in $arranque) {
        $cmd = $a.Comando
        if ($cmd.Length -gt 90) { $cmd = $cmd.Substring(0, 90) + '...' }
        Write-Host ("  [{0}] {1}" -f $a.Tipo, $cmd) -ForegroundColor DarkGray
    }

    $erros = Get-ErrosRecentes
    Escrever-Secao 'ERROS E AVISOS (14 dias)'
    foreach ($chave in @('Disco', 'Hardware', 'Servicos', 'Aplicacoes', 'WindowsUpdate', 'Defender')) {
        $lista = $erros.$chave
        if (@($lista).Count -eq 0) { continue }
        Write-Host "  [$chave]" -ForegroundColor Yellow
        foreach ($e in @($lista)) {
            $msg = $e.Mensagem
            if ($msg -and $msg.Length -gt 140) { $msg = $msg.Substring(0, 140) + '...' }
            Write-Host ("    id={0} x{1} {2} :: {3}" -f $e.Id, $e.Count, $e.Ultimo, $msg) -ForegroundColor DarkGray
        }
    }

    $diagnostico = [pscustomobject]@{
        GeradoEm      = (Get-Date).ToString('o')
        Sistema       = $sistema
        Volumes       = $volumes
        Discos        = $discos
        Defender      = $defender
        Medida        = $medida
        TopCpu        = $topCpu
        TopMemoria    = (Get-TopMemoria -Top 15)
        TopDisco      = (Get-TopDisco -Medida $medida)
        Problemas     = $problemas
        Memoria       = $memoria
        Dpc           = $dpc
        DiscoPerf     = $perfDisco
        Servicos      = $servicos
        Arranque      = $arranque
        Erros         = $erros
    }

    $ficheiro = Salvar-RelatorioJson -Dados $diagnostico
    if ($ficheiro) {
        Escrever-Secao 'RELATORIO'
        Escrever-LinhaChave 'Ficheiro JSON' $ficheiro 'Cyan'
        Escrever-LinhaChave 'Log' $script:WinPerf.FicheiroLog 'DarkGray'
    }
    return $diagnostico
}
