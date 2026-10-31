function Reverter-RegValue {
    param($Registo)
    $caminho = $registo.Alvo
    $nome = $registo.Nome
    try {
        if (-not $registo.ExistiaAntes) {
            if (Test-Path -LiteralPath $caminho) {
                Remove-ItemProperty -LiteralPath $caminho -Name $nome -Force -ErrorAction SilentlyContinue
            }
            Escrever-Log "Revertido (valor removido): $caminho -> $nome" 'OK'
            return $true
        }
        $valor = $registo.ValorAntes
        switch ($registo.TipoValor) {
            'MultiString'  { Set-ItemProperty -LiteralPath $caminho -Name $nome -Value ([string[]]$valor) -Type MultiString -Force -ErrorAction Stop }
            'DWord'        { Set-ItemProperty -LiteralPath $caminho -Name $nome -Value ([int]$valor) -Type DWord -Force -ErrorAction Stop }
            'QWord'        { Set-ItemProperty -LiteralPath $caminho -Name $nome -Value ([long]$valor) -Type QWord -Force -ErrorAction Stop }
            'ExpandString' { Set-ItemProperty -LiteralPath $caminho -Name $nome -Value ([string]$valor) -Type ExpandString -Force -ErrorAction Stop }
            default        { Set-ItemProperty -LiteralPath $caminho -Name $nome -Value ([string]$valor) -Type String -Force -ErrorAction Stop }
        }
        Escrever-Log "Revertido: $caminho -> $nome = $valor" 'OK'
        return $true
    } catch {
        Escrever-Log "ERRO ao reverter ${caminho}: $($_.Exception.Message)" 'ERRO'
        return $false
    }
}

function Reverter-Servico {
    param($Registo)
    $nome = $registo.Alvo
    $modo = Converter-ModoArranque ([string]$registo.EstadoAnterior)
    $estado = $registo.ValorAntes
    try {
        if (-not (Test-ServicoExiste $nome)) { return $false }
        Set-Service -Name $nome -StartupType $modo -ErrorAction Stop
        if ($estado -eq 'Running') {
            Start-Service -Name $nome -ErrorAction SilentlyContinue
        }
        Escrever-Log "Servico '$nome' reposto em '$modo' (estado anterior: $estado)" 'OK'
        return $true
    } catch {
        Escrever-Log "ERRO ao reverter servico '$nome': $($_.Exception.Message)" 'ERRO'
        return $false
    }
}

function Reverter-MpPref {
    param($Registo)
    try {
        $valor = $registo.ValorAntes
        if ($registo.Alvo -eq 'DisableRealtimeMonitoring') {
            Set-MpPreference -DisableRealtimeMonitoring ([bool]$valor) -ErrorAction Stop
        } elseif ($registo.Alvo -eq 'ScanAvgCPULoadFactor') {
            Set-MpPreference -ScanAvgCPULoadFactor ([int]$valor) -ErrorAction Stop
        } else {
            return $false
        }
        Escrever-Log "Defender reposto: $($registo.Alvo) = $valor" 'OK'
        return $true
    } catch {
        Escrever-Log "ERRO ao reverter preferencia do Defender: $($_.Exception.Message)" 'ERRO'
        return $false
    }
}

function Reverter-MpExclusoes {
    param($Registo)
    try {
        $actuais = @((Get-MpPreference -ErrorAction Stop).ExclusionPath)
        foreach ($p in $actuais) {
            try { Remove-MpPreference -ExclusionPath $p -ErrorAction SilentlyContinue } catch { }
        }
        $originais = @()
        if ($registo.ValorAntes) { $originais = @($registo.ValorAntes -split '\|' | Where-Object { $_ }) }
        foreach ($p in $originais) {
            Add-MpPreference -ExclusionPath $p -ErrorAction SilentlyContinue
        }
        Escrever-Log "Exclusoes do Defender repostas ( $($originais.Count) )" 'OK'
        return $true
    } catch {
        Escrever-Log "ERRO ao reverter exclusoes: $($_.Exception.Message)" 'ERRO'
        return $false
    }
}

function Reverter-TarefaTrigger {
    param($Registo)
    try {
        $alvo = [string]$registo.Alvo
        $nome = Split-Path -Leaf $alvo
        $caminho = $alvo.Substring(0, $alvo.Length - $nome.Length)
        $xml = [string]$registo.ValorAntes
        if (-not (Test-Path -LiteralPath $xml)) {
            Escrever-Log "ERRO: XML de backup da tarefa nao encontrado ($xml)" 'ERRO'
            return $false
        }
        $conteudo = Get-Content -LiteralPath $xml -Raw -Encoding UTF8
        Set-ScheduledTask -TaskName $nome -TaskPath $caminho -Xml $conteudo -ErrorAction Stop | Out-Null
        Escrever-Log "Tarefa '$nome' reposta" 'OK'
        return $true
    } catch {
        Escrever-Log "ERRO ao reverter tarefa: $($_.Exception.Message)" 'ERRO'
        return $false
    }
}

function Reverter-TarefaEstado {
    param($Registo)
    try {
        $alvo = [string]$registo.Alvo
        $nome = Split-Path -Leaf $alvo
        $caminho = $alvo.Substring(0, $alvo.Length - $nome.Length)
        if ([string]$registo.ValorAntes -eq 'Disabled') {
            Disable-ScheduledTask -TaskPath $caminho -TaskName $nome -ErrorAction Stop | Out-Null
        } else {
            Enable-ScheduledTask -TaskPath $caminho -TaskName $nome -ErrorAction Stop | Out-Null
        }
        Escrever-Log "Tarefa '$nome' reposta" 'OK'
        return $true
    } catch {
        Escrever-Log "ERRO ao reverter estado da tarefa: $($_.Exception.Message)" 'ERRO'
        return $false
    }
}

function Invoke-Restaurar {
    param(
        [string[]]$Apenas = @(),
        [switch]$Tudo,
        [switch]$Simular
    )
    if ($Simular) { $script:WinPerf.Simular = $true }

    Escrever-Titulo 'WINPERF - RESTAURAR ALTERACOES'
    Carregar-Estado
    $registos = @($script:WinPerf.Estado)
    if ($registos.Count -eq 0) {
        Escrever-LinhaChave 'Estado' 'Nenhuma alteracao registada. Nada a reverter.' 'Green'
        return 0
    }

    Escrever-Secao 'ALTERACOES REGISTADAS'
    $i = 0
    foreach ($r in $registos) {
        $i++
        Write-Host ("  {0,3}. [{1,-14}] {2}" -f $i, $r.Tipo, $r.Descricao) -ForegroundColor Gray
        Write-Host ("       alvo: {0} {1}" -f $r.Alvo, $r.Nome) -ForegroundColor DarkGray
    }

    if ($Apenas.Count -gt 0) {
        $seleccionados = @()
        foreach ($n in $Apenas) {
            $n = [string]$n
            if ($n -match '^\d+$') {
                $idx = [int]$n - 1
                if ($idx -ge 0 -and $idx -lt $registos.Count) { $seleccionados += $idx }
            }
        }
        if ($seleccionados.Count -eq 0) {
            Escrever-Log 'Nenhum numero valido indicado em -Apenas.' 'AVISO'
            return 0
        }
    } elseif (-not $Tudo) {
        Write-Host ''
        Write-Host '  Escreva os numeros a reverter separados por virgula, ou "todas".' -ForegroundColor Cyan
        $resposta = Read-Host '  > '
        if ($null -eq $resposta) { $resposta = '' }
        $resposta = $resposta.Trim()
        if ($resposta -eq '' -or $resposta -match '^(nada|n|nao)$') {
            Escrever-Log 'Nada a reverter.' 'INFO'
            return 0
        }
        if ($resposta -match '^(todas|all)$') {
            $seleccionados = @(0..($registos.Count - 1))
        } else {
            $seleccionados = @()
            foreach ($n in ($resposta -split ',')) {
                $n = $n.Trim()
                if ($n -match '^\d+$') {
                    $idx = [int]$n - 1
                    if ($idx -ge 0 -and $idx -lt $registos.Count) { $seleccionados += $idx }
                }
            }
        }
    } else {
        $seleccionados = @(0..($registos.Count - 1))
    }

    $revertidos = New-Object System.Collections.ArrayList
    $porReverter = @()
    foreach ($idx in ($seleccionados | Sort-Object -Descending)) {
        $r = $registos[$idx]
        Escrever-Log "A reverter: $($r.Descricao)" 'ACAO'
        if ($script:WinPerf.Simular) {
            Escrever-Log "SIMULAR: reverteria '$($r.Descricao)'" 'ACAO'
            [void]$revertidos.Add($r)
            continue
        }
        $ok = $false
        switch ($r.Tipo) {
            'RegValue'      { $ok = Reverter-RegValue -Registo $r }
            'Servico'       { $ok = Reverter-Servico -Registo $r }
            'MpPref'        { $ok = Reverter-MpPref -Registo $r }
            'MpExclusoes'   { $ok = Reverter-MpExclusoes -Registo $r }
            'TarefaTrigger' { $ok = Reverter-TarefaTrigger -Registo $r }
            'TarefaEstado'  { $ok = Reverter-TarefaEstado -Registo $r }
            'Comando'       { $ok = $true; Escrever-Log '  (sem efeito a reverter)' 'INFO' }
            'Ficheiro'      { $ok = $true; Escrever-Log "  (ficheiro preservado em $($r.ValorAntes))" 'INFO' }
            default         { $ok = $true; Escrever-Log "  (tipo '$($r.Tipo)' sem reversao automatica)" 'AVISO' }
        }
        if ($ok) { [void]$revertidos.Add($r) } else { $porReverter += $r }
    }

    if ($revertidos.Count -gt 0) {
        $restantes = @()
        foreach ($r in $script:WinPerf.Estado) {
            $igual = $false
            foreach ($rev in $revertidos) {
                if ($rev.Data -eq $r.Data -and $rev.Alvo -eq $r.Alvo -and $rev.Descricao -eq $r.Descricao) { $igual = $true; break }
            }
            if (-not $igual) { $restantes += $r }
        }
        $script:WinPerf.Estado = $restantes
        Guardar-Estado -Silencioso
    }

    Escrever-Secao 'RESUMO'
    Escrever-LinhaChave 'Revertidas' "$($revertidos.Count)" 'Green'
    if ($porReverter.Count -gt 0) {
        Escrever-LinhaChave 'Por reverter' "$($porReverter.Count) (ver log)" 'Yellow'
    }
    Escrever-LinhaChave 'Restantes no estado' "$($script:WinPerf.Estado.Count)"
    return $revertidos.Count
}

function Show-Auditoria {
    Escrever-Titulo 'WINPERF - AUDITORIA'
    Carregar-Estado
    $registos = @($script:WinPerf.Estado)
    if ($registos.Count -eq 0) {
        Escrever-LinhaChave 'Alteracoes registadas' 'nenhuma' 'Green'
        return
    }
    foreach ($r in $registos) {
        Write-Host ("  [{0}] {1,-16} {2}" -f $r.Tipo, $r.Alvo, $r.Descricao) -ForegroundColor Gray
        Write-Host ("      antes: {0}   depois: {1}   ({2})" -f $r.ValorAntes, $r.ValorDepois, $r.Data) -ForegroundColor DarkGray
    }
    Escrever-LinhaChave 'Total' "$($registos.Count)" 'Cyan'
}
