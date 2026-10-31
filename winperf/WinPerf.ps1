[CmdletBinding()]
param(
    [ValidateSet('Menu', 'Diagnostico', 'Otimizar', 'Restaurar', 'Vigia', 'Processos', 'Auditoria', 'Defender', 'Teste', 'Ajuda')]
    [string]$Modo = 'Menu',

    [ValidateSet('Sim', 'Nao')]
    [string]$Elevar = 'Sim',

    [switch]$Simular,
    [switch]$Auto,
    [switch]$Tudo,
    [switch]$Limitar,
    [switch]$SemConfirmacao,
    [switch]$Origem,

    [string[]]$Apenas = @(),
    [string[]]$Matar = @(),

    [int]$Minutos = 0,
    [int]$Intervalo = 0,
    [int]$LimiarCpu = 20,

    [string]$Raiz = '',
    [switch]$Versao
)

$script:ScriptPath = $PSCommandPath
if (-not $script:ScriptPath) { $script:ScriptPath = $MyInvocation.MyCommand.Path }
$script:VersaoWinPerf = '1.0.0'

if ($Apenas.Count -gt 0) {
    $Apenas = @($Apenas | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}
if ($Matar.Count -gt 0) {
    $Matar = @($Matar | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

. (Join-Path $PSScriptRoot 'lib\Carregar.ps1')

function Show-Ajuda {
    Write-Host ''
    Write-Host ('WINPERF v{0} - analisador e otimizador de processos do Windows' -f $script:VersaoWinPerf) -ForegroundColor Cyan
    Write-Host '=============================================================' -ForegroundColor DarkCyan
    Write-Host ''
    Write-Host 'USO' -ForegroundColor Yellow
    Write-Host '  powershell -ExecutionPolicy Bypass -File .\WinPerf.ps1 -Modo <modo> [opcoes]'
    Write-Host ''
    Write-Host 'MODOS' -ForegroundColor Yellow
    Write-Host '  Menu         Menu interativo (por omissao)'
    Write-Host '  Diagnostico  Mede CPU, memoria, disco, Defender, servicos, erros e saude do disco'
    Write-Host '  Otimizar     Catalogo de correcoes Microsoft (Defender, Search, SysMain, telemetria...)'
    Write-Host '  Vigia        Vigia processos durante X minutos e opcionalmente termina/limita'
    Write-Host '  Processos    Lista os processos e permite terminar um'
    Write-Host '  Restaurar    Reverte todas as alteracoes feitas pelo WinPerf'
    Write-Host '  Auditoria    Mostra o que foi alterado e como reverter'
    Write-Host '  Defender     Desativa o servico WinDefend (requer Tamper Protection off)'
    Write-Host '  Teste        Corre os testes internos (nao altera nada)'
    Write-Host '  Ajuda        Esta ajuda'
    Write-Host ''
    Write-Host 'OPCOES' -ForegroundColor Yellow
    Write-Host '  -Auto            Aplica as correcoes sem perguntar uma a uma'
    Write-Host '  -Simular         Mostra o que faria sem alterar nada'
    Write-Host '  -Apenas DEF-CPU,SRV-SEARCH   Aplica so estas correcoes (no Restaurar: numeros)'
    Write-Host '  -Tudo            Restaura tudo sem perguntar'
    Write-Host '  -Minutos 10      Duracao da vigia'
    Write-Host '  -Intervalo 5     Intervalo entre amostras (segundos)'
    Write-Host '  -Matar MsMpEng   Termina o processo indicado durante a vigia'
    Write-Host '  -Limitar         Baixa a prioridade dos processos problematicos durante a vigia'
    Write-Host '  -Origem          Ao terminar, desativa tambem o servico/tarefa que o reinicia'
    Write-Host '  -Elevar Nao      Nao pede privilegios de administrador'
    Write-Host ''
    Write-Host 'EXEMPLOS' -ForegroundColor Yellow
    Write-Host '  .\WinPerf.ps1 -Modo Diagnostico'
    Write-Host '  .\WinPerf.ps1 -Modo Otimizar -Simular'
    Write-Host '  .\WinPerf.ps1 -Modo Otimizar -Apenas DEF-CPU,SRV-SEARCH,SRV-SYSMAIN -Auto'
    Write-Host '  .\WinPerf.ps1 -Modo Vigia -Minutos 15 -Limitar'
    Write-Host '  .\WinPerf.ps1 -Modo Restaurar -Tudo'
    Write-Host ''
}

function Test-ModoPrecisaAdmin {
    param([string]$M)
    return ($M -in @('Diagnostico', 'Otimizar', 'Restaurar', 'Vigia', 'Processos', 'Auditoria', 'Defender'))
}

function Invoke-ElevacaoSeNecessario {
    param([string]$ModoActual)

    if ($Elevar -eq 'Nao') { return $false }
    if (Test-PrivilegiosAdmin) { return $false }
    if (-not (Test-ModoPrecisaAdmin -M $ModoActual)) { return $false }

    Escrever-Log 'A pedir privilegios de administrador...' 'INFO'
    $argumentos = @('-Modo', $ModoActual)
    if ($Simular) { $argumentos += '-Simular' }
    if ($Auto) { $argumentos += '-Auto' }
    if ($Tudo) { $argumentos += '-Tudo' }
    if ($Limitar) { $argumentos += '-Limitar' }
    if ($Minutos -gt 0) { $argumentos += @('-Minutos', "$Minutos") }
    if ($Intervalo -gt 0) { $argumentos += @('-Intervalo', "$Intervalo") }
    if ($Apenas.Count -gt 0) { $argumentos += @('-Apenas', ($Apenas -join ',')) }
    if ($Matar.Count -gt 0) { $argumentos += @('-Matar', ($Matar -join ',')) }
    if ($Origem) { $argumentos += '-Origem' }
    if ($SemConfirmacao) { $argumentos += '-SemConfirmacao' }
    $argumentos += @('-Elevar', 'Nao')

    if (Pedir-Elevacao -Argumentos $argumentos) {
        return $true
    }
    return $false
}

function Invoke-ControloDefender {
    Write-Host ''
    Write-Host '  ATENCAO: isto desativa por completo o servico WinDefend (Windows Defender).' -ForegroundColor Yellow
    Write-Host '  Antes, desliga a Protecao contra adulteracao:' -ForegroundColor Yellow
    Write-Host '    Seguranca do Windows > Protecao contra virus e ameacas > Gerir definicoes' -ForegroundColor Gray
    Write-Host '    > Protecao contra adulteracao = Desativada' -ForegroundColor Gray
    Write-Host '  A Microsoft pode reativa-lo apos grandes atualizacoes. Reversivel em Restaurar.' -ForegroundColor DarkGray
    Write-Host ''
    $contexto = @{ Config = (Get-ConfigWinPerf) }
    $fix = @(Get-CatalogoCorrecoes -Contexto $contexto) | Where-Object { $_.Id -eq 'DEF-SERVICO' } | Select-Object -First 1
    if (-not $fix) {
        Write-Host '  Correcao DEF-SERVICO nao disponivel neste sistema.' -ForegroundColor Red
        return
    }
    if (Confirmar-Acao -Pergunta '  Desativar o Windows Defender agora?') {
        Invoke-Correcao -Correcao $fix -Contexto $contexto | Out-Null
    }
}

function Show-Menu {
    while ($true) {
        Clear-Host
        Write-Host ''
        Write-Host '  ============================================================' -ForegroundColor DarkCyan
        Write-Host '   WINPERF  -  Analisador e otimizador do Windows' -ForegroundColor Cyan
        Write-Host '  ============================================================' -ForegroundColor DarkCyan
        Write-Host ''
        $admin = Test-PrivilegiosAdmin
        Write-Host ("   Administrador: {0}" -f $(if ($admin) { 'SIM' } else { 'NAO' })) -ForegroundColor $(if ($admin) { 'Green' } else { 'Yellow' })
        Write-Host ("   Estado guardado em: {0}" -f $script:WinPerf.Raiz) -ForegroundColor DarkGray
        if (-not $admin) {
            Write-Host '   Dica: para limitar/terminar processos do sistema, abra o Executar.bat como administrador.' -ForegroundColor DarkGray
        }
        Write-Host ''
        Write-Host '   1) Diagnostico completo      - mede tudo e diz o que esta a atrasar o PC' -ForegroundColor White
        Write-Host '   2) Otimizar                  - corrige os servicos e ajustes Microsoft' -ForegroundColor White
        Write-Host '   3) Vigia de processos        - observa e termina/limita o que consome CPU' -ForegroundColor White
        Write-Host '   4) Lista de processos        - ver e terminar um processo' -ForegroundColor White
        Write-Host '   5) Restaurar alteracoes      - volta tudo ao estado anterior' -ForegroundColor White
        Write-Host '   6) Auditoria                 - ver tudo o que ja foi alterado' -ForegroundColor White
        Write-Host '   7) Desativar o Windows Defender - servico WinDefend (Tamper Protection!)' -ForegroundColor White
        Write-Host '   0) Sair' -ForegroundColor DarkGray
        Write-Host ''
        $opcao = Read-Host '   Escolha'
        if ($null -eq $opcao) { return }
        $opcao = $opcao.Trim()

        switch ($opcao) {
            '1' {
                Invoke-Diagnostico -Intervalo 4 | Out-Null
                Write-Host ''
                Read-Host '   Prima Enter para voltar ao menu' | Out-Null
            }
            '2' {
                if (-not (Test-PrivilegiosAdmin)) {
                    Write-Host '   Esta opcao precisa de administrador.' -ForegroundColor Yellow
                    if (Confirmar-Acao -Pergunta '   Pedir privilegios de administrador agora?') {
                        $argumentos = @('-Modo', 'Otimizar', '-Elevar', 'Nao')
                        if (Pedir-Elevacao -Argumentos $argumentos) { return }
                    }
                    continue
                }
                Invoke-Otimizacao | Out-Null
                Write-Host ''
                Read-Host '   Prima Enter para voltar ao menu' | Out-Null
            }
            '3' {
                Write-Host ''
                Write-Host '   Duracao da vigia em minutos (default 10):' -ForegroundColor Cyan
                $m = Read-Host '   > '
                $min = 10
                if ($m -and $m -match '^\d+$') { $min = [int]$m }
                Write-Host '   Terminar algum processo durante a vigia? (nome separado por virgula, vazio = nao)' -ForegroundColor Cyan
                $mk = Read-Host '   > '
                $matar = @()
                if ($mk) { $matar = @($mk -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
                Write-Host '   Baixar a prioridade dos processos que usam muito CPU? (S/N)' -ForegroundColor Cyan
                $lim = Read-Host '   > '
                Invoke-Vigia -Minutos $min -Intervalo 5 -Matar $matar -Limitar:($lim -match '^[sSyY]') -LimiarCpu $LimiarCpu | Out-Null
                Write-Host ''
                Read-Host '   Prima Enter para voltar ao menu' | Out-Null
            }
            '4' {
                Show-ProcessosParaMatar | Out-Null
                Write-Host ''
                Write-Host '   Nome do processo a terminar (vazio = voltar):' -ForegroundColor Cyan
                $nome = Read-Host '   > '
                if ($nome) { Invoke-MatarProcessoPorNome -Nome $nome -Origem | Out-Null }
                Write-Host ''
                Read-Host '   Prima Enter para voltar ao menu' | Out-Null
            }
            '5' {
                if (-not (Test-PrivilegiosAdmin)) {
                    Write-Host '   Esta opcao precisa de administrador.' -ForegroundColor Yellow
                    if (Confirmar-Acao -Pergunta '   Pedir privilegios de administrador agora?') {
                        $argumentos = @('-Modo', 'Restaurar', '-Elevar', 'Nao')
                        if (Pedir-Elevacao -Argumentos $argumentos) { return }
                    }
                    continue
                }
                Invoke-Restaurar | Out-Null
                Write-Host ''
                Read-Host '   Prima Enter para voltar ao menu' | Out-Null
            }
            '6' {
                Show-Auditoria
                Write-Host ''
                Read-Host '   Prima Enter para voltar ao menu' | Out-Null
            }
            '7' {
                if (-not (Test-PrivilegiosAdmin)) {
                    if (Confirmar-Acao -Pergunta '   Precisa de administrador. Pedir privilegios agora?') {
                        $argumentos = @('-Modo', 'Defender', '-Elevar', 'Nao')
                        if (Pedir-Elevacao -Argumentos $argumentos) { return }
                    }
                    continue
                }
                Invoke-ControloDefender
                Read-Host '   Prima Enter para voltar ao menu' | Out-Null
            }
            '0' { return }
            default {
                Write-Host '   Opcao invalida.' -ForegroundColor Red
                Start-Sleep -Seconds 1
            }
        }
    }
}

if ($Versao) {
    Write-Host "WINPERF $script:VersaoWinPerf"
    exit 0
}

if ($env:OS -ne 'Windows_NT' -and $Modo -notin @('Teste', 'Ajuda')) {
    Write-Host 'ERRO: o WinPerf foi feito para Windows (Windows 8.1/10/11).' -ForegroundColor Red
    Write-Host 'Neste sistema apenas os modos Teste e Ajuda estao disponiveis.' -ForegroundColor Yellow
    exit 2
}

Inicializar-WinPerf -RaizAlternativa $Raiz

if ($Simular) { $script:WinPerf.Simular = $true }

switch ($Modo) {
    'Ajuda' { Show-Ajuda }
    'Menu' {
        if (Invoke-ElevacaoSeNecessario -ModoActual 'Menu') { exit 0 }
        Show-Menu
    }
    'Diagnostico' {
        if (Invoke-ElevacaoSeNecessario -ModoActual 'Diagnostico') { exit 0 }
        Invoke-Diagnostico -Intervalo 4 | Out-Null
    }
    'Otimizar' {
        if (Invoke-ElevacaoSeNecessario -ModoActual 'Otimizar') { exit 0 }
        Invoke-Otimizacao -Apenas $Apenas -Auto:$Auto -Simular:$Simular | Out-Null
    }
    'Restaurar' {
        if (Invoke-ElevacaoSeNecessario -ModoActual 'Restaurar') { exit 0 }
        Invoke-Restaurar -Apenas $Apenas -Tudo:$Tudo -Simular:$Simular | Out-Null
    }
    'Vigia' {
        if (Invoke-ElevacaoSeNecessario -ModoActual 'Vigia') { exit 0 }
        Invoke-Vigia -Minutos $Minutos -Intervalo $Intervalo -Matar $Matar -Limitar:$Limitar -LimiarCpu $LimiarCpu -Simular:$Simular | Out-Null
    }
    'Processos' {
        if (Invoke-ElevacaoSeNecessario -ModoActual 'Processos') { exit 0 }
        Show-ProcessosParaMatar | Out-Null
        if (-not $SemConfirmacao) {
            Write-Host ''
            Write-Host 'Nome do processo a terminar (vazio = nao terminar nada):' -ForegroundColor Cyan
            $nome = Read-Host '> '
            if ($nome) { Invoke-MatarProcessoPorNome -Nome $nome -Origem:$Origem | Out-Null }
        }
    }
    'Defender' {
        if (Invoke-ElevacaoSeNecessario -ModoActual 'Defender') { exit 0 }
        Invoke-ControloDefender
    }
    'Auditoria' {
        if (Invoke-ElevacaoSeNecessario -ModoActual 'Auditoria') { exit 0 }
        Show-Auditoria
    }
    'Teste' {
        $teste = Join-Path (Join-Path $PSScriptRoot 'testes') 'Testes-WinPerf.ps1'
        if (-not (Test-Path -LiteralPath $teste)) {
            Write-Host "ERRO: ficheiro de testes nao encontrado: $teste" -ForegroundColor Red
            exit 4
        }
        & $teste
        exit $LASTEXITCODE
    }
}

exit 0
