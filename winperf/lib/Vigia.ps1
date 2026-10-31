function Get-MapaReinicio {
    return @{
        'MsMpEng'            = @{ Tipo = 'Servico'; Nome = 'WinDefend' }
        'SearchIndexer'      = @{ Tipo = 'Servico'; Nome = 'WSearch' }
        'SearchProtocolHost' = @{ Tipo = 'Servico'; Nome = 'WSearch' }
        'SearchFilterHost'   = @{ Tipo = 'Servico'; Nome = 'WSearch' }
        'SysMain'            = @{ Tipo = 'Servico'; Nome = 'SysMain' }
        'MoUsoCoreWorker'    = @{ Tipo = 'Servico'; Nome = 'UsoSvc' }
        'TiWorker'           = @{ Tipo = 'Servico'; Nome = 'TrustedInstaller' }
        'CompatTelRunner'    = @{ Tipo = 'Tarefa'; Caminho = '\Microsoft\Windows\Application Experience\'; NomeTarefa = 'Microsoft Compatibility Appraiser' }
        'OneDrive'           = @{ Tipo = 'Registo'; Chave = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Valor = 'OneDrive' }
    }
}

function Formatar-OrigemReinicio {
    param($Origem)
    switch ($Origem.Tipo) {
        'Servico' { return "servico '$($Origem.Nome)'" }
        'Tarefa'  { return "tarefa agendada '$($Origem.NomeTarefa)'" }
        'Registo' { return "entrada de arranque '$($Origem.Valor)'" }
    }
    return [string]$Origem.Tipo
}

function Get-OrigemConhecida {
    param([string]$Nome)
    $base = $Nome -replace '\.exe$', ''
    $mapa = Get-MapaReinicio
    if ($mapa.ContainsKey($base)) { return (Formatar-OrigemReinicio -Origem $mapa[$base]) }
    return ''
}

function Get-OrigemReinicio {
    param([string]$Nome, [int]$Id = 0)
    $base = $Nome -replace '\.exe$', ''
    $origens = New-Object System.Collections.ArrayList
    $mapa = Get-MapaReinicio
    if ($mapa.ContainsKey($base)) { [void]$origens.Add($mapa[$base]) }

    if ($Id -gt 0) {
        try {
            $servicos = @(Get-CimInstance -ClassName Win32_Service -Filter "ProcessId=$Id" -ErrorAction Stop)
            foreach ($svc in $servicos) {
                $jaExiste = @($origens | Where-Object { $_.Tipo -eq 'Servico' -and $_.Nome -eq $svc.Name })
                if ($jaExiste.Count -eq 0) { [void]$origens.Add(@{ Tipo = 'Servico'; Nome = $svc.Name }) }
            }
        } catch { }
    }

    foreach ($chave in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
                         'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
                         'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')) {
        try {
            $item = Get-ItemProperty -Path $chave -ErrorAction Stop
            foreach ($prop in $item.PSObject.Properties) {
                if ($prop.Name -like 'PS*') { continue }
                $valor = [string]$prop.Value
                if ($prop.Name -ieq $base -or $valor -match [regex]::Escape($base + '.exe')) {
                    $jaExiste = @($origens | Where-Object { $_.Tipo -eq 'Registo' -and $_.Chave -eq $chave -and $_.Valor -eq $prop.Name })
                    if ($jaExiste.Count -eq 0) { [void]$origens.Add(@{ Tipo = 'Registo'; Chave = $chave; Valor = $prop.Name }) }
                }
            }
        } catch { }
    }
    return @($origens)
}

function Disable-OrigemProcesso {
    param($Origem)
    $desc = Formatar-OrigemReinicio -Origem $Origem
    if ($script:WinPerf.Simular) {
        Escrever-Log "SIMULAR: desativaria a $desc" 'ACAO'
        return $true
    }
    switch ($Origem.Tipo) {
        'Servico' {
            $ok = Definir-Servico -Nome $Origem.Nome -Modo 'Disabled' -Parar -Descricao "Servico desativado (reiniciava processos): $($Origem.Nome)"
            if (-not $ok -and $Origem.Nome -eq 'WinDefend') {
                Escrever-Log 'O WinDefend recusou. Desliga primeiro a Protecao contra adulteracao (Tamper Protection) em Seguranca do Windows > Protecao contra virus e ameacas > Gerir definicoes.' 'AVISO'
            }
            return $ok
        }
        'Tarefa' {
            try {
                $t = Get-ScheduledTask -TaskPath $Origem.Caminho -TaskName $Origem.NomeTarefa -ErrorAction Stop
                Disable-ScheduledTask -TaskPath $Origem.Caminho -TaskName $Origem.NomeTarefa -ErrorAction Stop | Out-Null
                Registrar-Estado -Tipo 'TarefaEstado' -Alvo "$($Origem.Caminho)$($Origem.NomeTarefa)" `
                    -ValorAntes ([string]$t.State) -ValorDepois 'Disabled' -TipoValor 'Estado' `
                    -Descricao "Tarefa desativada (reiniciava processos): $($Origem.NomeTarefa)"
                Escrever-Log "Tarefa desativada: $($Origem.NomeTarefa)" 'OK'
                return $true
            } catch {
                Escrever-Log "ERRO ao desativar a tarefa '$($Origem.NomeTarefa)': $($_.Exception.Message)" 'ERRO'
                return $false
            }
        }
        'Registo' {
            return (Remover-ValorRegisto -Caminho $Origem.Chave -Nome $Origem.Valor)
        }
    }
    return $false
}

function Stop-ProcessoSeguro {
    param(
        [Parameter(Mandatory = $true)]$Processo,
        [switch]$Forcar,
        [switch]$SemConfirmacao
    )
    $nome = [string]$Processo.Name
    if ($script:WinPerf.Simular) {
        Escrever-Log "SIMULAR: terminaria o processo '$nome' (PID $($Processo.ProcessId))" 'ACAO'
        return $true
    }
    $base = $nome
    if ($base.EndsWith('.exe')) { $base = $base.Substring(0, $base.Length - 4) }

    if (Test-ProcessoProibido $base) {
        Escrever-Log "RECUSADO: '$base' e um processo critico do Windows - nunca e terminado." 'ERRO'
        return $false
    }
    if (-not $SemConfirmacao) {
        $class = Get-ClassificarProcesso -Nome $nome
        $msg = "Terminar o processo '$nome' (PID $($Processo.ProcessId))"
        if ($class.Conhecido) { $msg += " - $($class.Descricao)" }
        $msg += ". $($class.Nota)"
        if (-not (Confirmar-Acao -Pergunta $msg)) { return $false }
    }
    try {
        if ($Forcar) {
            Stop-Process -Id $Processo.ProcessId -Force -ErrorAction Stop
        } else {
            Stop-Process -Id $Processo.ProcessId -ErrorAction Stop
        }
        Escrever-Log "Processo terminado: $nome (PID $($Processo.ProcessId))" 'OK'
        return $true
    } catch {
        Escrever-Log "ERRO ao terminar ${nome}: $($_.Exception.Message)" 'ERRO'
        return $false
    }
}

function Set-PrioridadeProcesso {
    param([Parameter(Mandatory = $true)]$Processo, [string]$Prioridade = 'BelowNormal')
    if ($script:WinPerf.Simular) {
        Escrever-Log "SIMULAR: baixaria a prioridade de $($Processo.Name) para $Prioridade" 'ACAO'
        return $true
    }
    try {
        $enum = [System.Enum]::Parse([System.Diagnostics.ProcessPriorityClass], $Prioridade, $true)
        $p = Get-Process -Id $Processo.ProcessId -ErrorAction Stop
        $p.PriorityClass = $enum
        Escrever-Log "Prioridade de $($p.ProcessName) alterada para $Prioridade" 'OK'
        return $true
    } catch {
        Escrever-Log "AVISO: nao foi possivel alterar a prioridade de $($Processo.ProcessName): $($_.Exception.Message)" 'AVISO'
        return $false
    }
}

function Invoke-Vigia {
    param(
        [int]$Minutos = 10,
        [int]$Intervalo = 5,
        [string[]]$Matar = @(),
        [switch]$Limitar,
        [int]$LimiarCpu = 20,
        [int]$MaxCiclos = 0,
        [switch]$Simular
    )
    if ($Simular) { $script:WinPerf.Simular = $true }
    $config = Get-ConfigWinPerf
    if ($Minutos -le 0) { $Minutos = $config.MinutosVigia }
    if ($Intervalo -le 0) { $Intervalo = $config.IntervaloVigia }
    if (-not $Matar -or $Matar.Count -eq 0) { $Matar = @($config.ProcessosParaMatar) }

    Escrever-Titulo 'WINPERF - VIGIA DE PROCESSOS'
    Escrever-Log "Vigilando durante $Minutos minuto(s), a cada ${Intervalo}s" 'INFO'
    if ($Matar.Count -gt 0) {
        Escrever-Log "Processos a terminar quando aparecerem: $($Matar -join ', ')" 'ACAO'
    }
    if ($Limitar) {
        Escrever-Log "Processos a limitar (prioridade baixa): $($config.ProcessosParaLimitar -join ', ')" 'ACAO'
    }

    $acumulado = @{}
    $jaLimitados = @{}
    $fim = (Get-Date).AddMinutes($Minutos)
    $ciclo = 0
    while ((Get-Date) -lt $fim) {
        if ($MaxCiclos -gt 0 -and $ciclo -ge $MaxCiclos) { break }
        $ciclo++
        $medida = Measure-CargaProcessos -Intervalo $Intervalo
        foreach ($p in $medida.Amostras) {
            $chave = [string]$p.Id
            if (-not $acumulado.ContainsKey($chave)) {
                $acumulado[$chave] = [pscustomobject]@{
                    Id = $p.Id; Nome = $p.Nome
                    CpuMax = 0.0; CpuSoma = 0.0; Amostras = 0
                    IoSoma = 0.0; MemoriaMB = $p.MemoriaMB
                    CpuMedio = 0.0
                }
            }
            $a = $acumulado[$chave]
            if ($p.CpuNucleo -gt $a.CpuMax) { $a.CpuMax = $p.CpuNucleo }
            $a.CpuSoma += $p.CpuNucleo
            $a.IoSoma += $p.IO_MB
            $a.Amostras++
            $a.CpuMedio = [math]::Round($a.CpuSoma / $a.Amostras, 1)
            if ($p.MemoriaMB -gt $a.MemoriaMB) { $a.MemoriaMB = $p.MemoriaMB }
        }
        Write-Host ("  [ciclo {0}] {1} processos observados, {2} acumulado" -f $ciclo, $medida.Amostras.Count, $acumulado.Count) -ForegroundColor DarkGray

        if ($Limitar) {
            foreach ($nome in @($config.ProcessosParaLimitar)) {
                foreach ($proc in @(Get-Process -Name $nome -ErrorAction SilentlyContinue)) {
                    $base = $nome
                    if ($base.EndsWith('.exe')) { $base = $base.Substring(0, $base.Length - 4) }
                    if (Test-ProcessoProibido $base) { continue }
                    $medido = $medida.Amostras | Where-Object { $_.Id -eq $proc.Id } | Select-Object -First 1
                    if ($medido -and $medido.CpuNucleo -ge $LimiarCpu -and -not $jaLimitados.ContainsKey([string]$proc.Id)) {
                        Escrever-Log "Limitando $($proc.ProcessName) (PID $($proc.Id), CPU $($medido.CpuNucleo)%)" 'ACAO'
                        if (Set-PrioridadeProcesso -Processo $proc -Prioridade 'BelowNormal') {
                            $jaLimitados[[string]$proc.Id] = $true
                        }
                    }
                }
            }
        }

        if ($Matar.Count -gt 0) {
            foreach ($nome in $Matar) {
                $alvo = $nome
                if (-not $alvo.EndsWith('.exe')) { $alvo = $alvo + '.exe' }
                foreach ($proc in @(Get-Process -Name $alvo -ErrorAction SilentlyContinue)) {
                    $base = $alvo
                    if ($base.EndsWith('.exe')) { $base = $base.Substring(0, $base.Length - 4) }
                    if (Test-ProcessoProibido $base) {
                        Escrever-Log "RECUSADO: '$base' e critico para o Windows." 'ERRO'
                        continue
                    }
                    $medido = $medida.Amostras | Where-Object { $_.Id -eq $proc.Id } | Select-Object -First 1
                    $cpu = if ($medido) { $medido.CpuNucleo } else { 0 }
                    Escrever-Log "A terminar $($proc.ProcessName) (PID $($proc.Id), CPU $cpu%)" 'ACAO'
                    if ($script:WinPerf.Simular) {
                        Escrever-Log "SIMULAR: terminaria o PID $($proc.Id)" 'ACAO'
                    } else {
                        Stop-ProcessoSeguro -Processo $proc -Forcar -SemConfirmacao
                    }
                }
            }
        }
    }

    Escrever-Secao 'RESULTADO DA VIGIA'
    $tabela = @($acumulado.Values | Sort-Object CpuMax -Descending | Select-Object -First 20)
    Write-Host ("  {0,-26} {1,8} {2,8} {3,10} {4}" -f 'PROCESSO', 'CPU MAX', 'CPU MED', 'IO TOTAL', 'MEM MB') -ForegroundColor DarkCyan
    foreach ($a in $tabela) {
        $class = Get-ClassificarProcesso -Nome $a.Nome
        $cor = 'Gray'
        if ($a.CpuMax -ge 80) { $cor = 'Red' }
        elseif ($a.CpuMax -ge 25) { $cor = 'Yellow' }
        $nome = if ($a.Nome.Length -gt 25) { $a.Nome.Substring(0, 25) } else { $a.Nome }
        Write-Host ("  {0,-26} {1,8} {2,8} {3,10} {4}  {5}" -f $nome, $a.CpuMax, $a.CpuMedio, [math]::Round($a.IoSoma, 1), $a.MemoriaMB, $class.Descricao) -ForegroundColor $cor
    }

    $ofensores = @($acumulado.Values | Where-Object { $_.CpuMax -ge 50 } | Sort-Object CpuMax -Descending)
    if ($ofensores.Count -gt 0) {
        Escrever-Secao 'PROCESSOS QUE CONSUMIRAM METADE DE UM NUCLEO OU MAIS'
        foreach ($o in $ofensores) {
            $class = Get-ClassificarProcesso -Nome $o.Nome
            Write-Host ("  {0} (PID {1}) - CPU max {2}%, media {3}%" -f $o.Nome, $o.Id, $o.CpuMax, $o.CpuMedio) -ForegroundColor Yellow
            if ($class.Conhecido) {
                Write-Host ("      {0} | {1}" -f $class.Descricao, $class.Nota) -ForegroundColor DarkGray
            }
        }
    }

    $relatorio = [pscustomobject]@{
        GeradoEm  = (Get-Date).ToString('o')
        Minutos   = $Minutos
        Intervalo = $Intervalo
        Processos = @($acumulado.Values | Sort-Object CpuMax -Descending)
    }
    $ficheiro = Salvar-RelatorioJson -Dados $relatorio
    if ($ficheiro) { Escrever-LinhaChave 'Relatorio' $ficheiro 'Cyan' }
    return $relatorio
}

function Show-ProcessosParaMatar {
    Escrever-Titulo 'PROCESSOS EM EXECUCAO'
    $processos = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
    $lista = @()
    foreach ($p in $processos) {
        $class = Get-ClassificarProcesso -Nome $p.Name
        $lista += [pscustomobject]@{
            Id = [int]$p.ProcessId
            Nome = $p.Name
            Descricao = $class.Descricao
            Categoria = $class.Categoria
            Recomendacao = $class.Recomendacao
            MemoriaMB = [math]::Round($p.WorkingSetSize / 1MB, 1)
            Bloqueado = $false
            Protegido = (Test-ProcessoProibido ($p.Name -replace '\.exe$', ''))
            Caminho = $p.ExecutablePath
        }
    }
    $lista = @($lista | Sort-Object MemoriaMB -Descending)
    foreach ($p in $lista) { if (-not $p.Protegido) { $p | Add-Member -NotePropertyName Origem -NotePropertyValue (Get-OrigemConhecida -Nome $p.Nome) -Force } }
    Write-Host ("  {0,-7} {1,-26} {2,10} {3,-12} {4}" -f 'PID', 'PROCESSO', 'MEM MB', 'SITUACAO', 'DESCRICAO') -ForegroundColor DarkCyan
    foreach ($p in $lista) {
        $situacao = if ($p.Protegido) { 'PROTEGIDO' } else { $p.Recomendacao }
        $cor = if ($p.Protegido) { 'DarkGray' } elseif ($p.Recomendacao -eq 'parar') { 'Yellow' } else { 'Gray' }
        $nome = if ($p.Nome.Length -gt 25) { $p.Nome.Substring(0, 25) } else { $p.Nome }
        Write-Host ("  {0,-7} {1,-26} {2,10} {3,-12} {4}" -f $p.Id, $nome, $p.MemoriaMB, $situacao, $p.Descricao) -ForegroundColor $cor
    }
    $comOrigem = @($lista | Where-Object { $_.Origem })
    if ($comOrigem.Count -gt 0) {
        Escrever-Secao 'REINICIADOS AUTOMATICAMENTE PELO WINDOWS'
        foreach ($p in $comOrigem) {
            Write-Host ("  {0,-24} <- {1}" -f $p.Nome, $p.Origem) -ForegroundColor Yellow
        }
        Write-Host '  Ao terminar estes processos, desativa tambem a origem (opcao 4 ou -Origem).' -ForegroundColor DarkGray
    }
    return $lista
}

function Invoke-MatarProcessoPorNome {
    param([string]$Nome, [switch]$Origem, [switch]$SemConfirmacao)
    $alvo = $Nome.Trim()
    if (-not $alvo) { return $false }
    if (-not $alvo.EndsWith('.exe')) { $alvo = $alvo + '.exe' }
    $processos = @(Get-Process -Name $alvo -ErrorAction SilentlyContinue)
    if ($processos.Count -eq 0) {
        Escrever-Log "Nenhum processo chamado '$alvo' esta em execucao." 'AVISO'
        return $false
    }
    foreach ($p in $processos) {
        $proc = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$($p.Id)" -ErrorAction SilentlyContinue
        $obj = if ($proc) { $proc } else { [pscustomobject]@{ Name = $p.Name; ProcessId = $p.Id } }
        $origens = @()
        if ($Origem) {
            $origens = @(Get-OrigemReinicio -Nome $p.Name -Id $p.Id)
        }
        $terminado = Stop-ProcessoSeguro -Processo $obj -Forcar -SemConfirmacao:$SemConfirmacao
        if (-not $terminado -or -not $Origem) { continue }
        if ($origens.Count -eq 0) {
            Escrever-Log "Nao encontrei servico, tarefa ou entrada de arranque que reinicie '$($p.Name)'." 'INFO'
            continue
        }
        foreach ($o in $origens) {
            $desc = Formatar-OrigemReinicio -Origem $o
            if (-not $SemConfirmacao) {
                if (-not (Confirmar-Acao -Pergunta "Desativar a $desc que reinicia $($p.Name)?")) { continue }
            }
            Disable-OrigemProcesso -Origem $o | Out-Null
        }
    }
    return $true
}
