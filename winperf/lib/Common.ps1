$script:WinPerf = [ordered]@{
    Raiz        = $null
    FicheiroEstado = $null
    FicheiroLog = $null
    FicheiroRelatorio = $null
    Simular     = $false
    Estado      = @()
    Mudancas    = 0
}

$script:ProcessosProibidos = @(
    'System', 'System Idle Process', 'Registry', 'Memory Compression', 'smss', 'csrss',
    'wininit', 'winlogon', 'services', 'lsass', 'svchost', 'dwm', 'fontdrvhost',
    'sihost', 'ctfmon', 'conhost', 'explorer', 'RuntimeBroker', 'wudfhost'
)

$script:ProcessosMicrosoft = @{
    'MsMpEng'                 = @{ Descricao='Microsoft Defender Antimalware Service'; Categoria='Seguranca'; Recomendacao='limitar'; Nota='Pesado durante analyses. Limitar a CPU e adicionar exclusoes em vez de terminar.' }
    'MsSense'                 = @{ Descricao='Microsoft Defender Sensor'; Categoria='Seguranca'; Recomendacao='parar'; Nota='Associado ao Defender.' }
    'Sensei'                  = @{ Descricao='Microsoft Defender Sensor'; Categoria='Seguranca'; Recomendacao='parar'; Nota='Associado ao Defender.' }
    'NisSrv'                  = @{ Descricao='Microsoft Defender Network Inspection'; Categoria='Seguranca'; Recomendacao='parar'; Nota='Associado ao Defender.' }
    'SearchIndexer'           = @{ Descricao='Windows Search (indexador)'; Categoria='Sistema'; Recomendacao='limitar'; Nota='Causa travamentos ao abrir pastas com muitos ficheiros.' }
    'SearchProtocolHost'      = @{ Descricao='Windows Search (protocolo)'; Categoria='Sistema'; Recomendacao='parar'; Nota='Reinicia se for terminado.' }
    'SearchFilterHost'        = @{ Descricao='Windows Search (filtro)'; Categoria='Sistema'; Recomendacao='parar'; Nota='Reinicia se for terminado.' }
    'SearchHost'              = @{ Descricao='Windows Search (pesquisa)'; Categoria='Sistema'; Recomendacao='parar'; Nota='Reinicia se for terminado.' }
    'TiWorker'                = @{ Descricao='Windows Update (modulo de instalacao)'; Categoria='Update'; Recomendacao='limitar'; Nota='Trabalho legitimo do Windows Update. Pode ficar horas a 100%% CPU.' }
    'TrustedInstaller'        = @{ Descricao='Windows Modules Installer'; Categoria='Update'; Recomendacao='limitar'; Nota='Nao terminar: bloqueia instalacoes.' }
    'MoUsoCoreWorker'         = @{ Descricao='Windows Update (worker)'; Categoria='Update'; Recomendacao='limitar'; Nota='Legitimo do Windows Update.' }
    'wuauclt'                 = @{ Descricao='Windows Update (cliente)'; Categoria='Update'; Recomendacao='parar'; Nota='Legitimo do Windows Update.' }
    'UsoClient'               = @{ Descricao='Windows Update (orcamento)'; Categoria='Update'; Recomendacao='parar'; Nota='Legitimo do Windows Update.' }
    'CompatTelRunner'         = @{ Descricao='Microsoft Compatibility Telemetry'; Categoria='Telemetria'; Recomendacao='limitar'; Nota='Consome CPU na verificacao de compatibilidade.' }
    'dllhost'                 = @{ Descricao='COM Surrogate'; Categoria='Sistema'; Recomendacao='parar'; Nota='Pode reiniciar; se reiniciar em loop, ha um problema de registo.' }
    'WerFault'                = @{ Descricao='Windows Error Reporting'; Categoria='Sistema'; Recomendacao='parar'; Nota='So aparece quando uma app falha.' }
    'WmiPrvSE'                = @{ Descricao='Windows Management Instrumentation'; Categoria='Sistema'; Recomendacao='limitar'; Nota='Nunca terminar: trava o Windows.' }
    'ShellExperienceHost'     = @{ Descricao='Windows Shell Experience'; Categoria='Interface'; Recomendacao='limitar'; Nota='Reinicia automaticamente.' }
    'StartMenuExperienceHost' = @{ Descricao='Menu Iniciar'; Categoria='Interface'; Recomendacao='parar'; Nota='Reinicia automaticamente.' }
    'ApplicationFrameHost'    = @{ Descricao='Host de Aplicacoes UWP'; Categoria='Interface'; Recomendacao='parar'; Nota='Reinicia automaticamente.' }
    'RuntimeBroker'           = @{ Descricao='Runtime Broker'; Categoria='Sistema'; Recomendacao='ignorar'; Nota='Nao tocar: reinicia o Windows.' }
    'OneDrive'                = @{ Descricao='Microsoft OneDrive'; Categoria='Sync'; Recomendacao='parar'; Nota='Sincroniza pasta; para de sincronizar.' }
    'MicrosoftTeams'          = @{ Descricao='Microsoft Teams'; Categoria='Aplicacao'; Recomendacao='parar'; Nota='Pode ser fechado se nao usar.' }
    'ms-teams'                = @{ Descricao='Microsoft Teams (novo)'; Categoria='Aplicacao'; Recomendacao='parar'; Nota='Pode ser fechado se nao usar.' }
    'Widgets'                 = @{ Descricao='Widgets da barra de tarefas'; Categoria='Interface'; Recomendacao='parar'; Nota='Consome memoria e rede.' }
    'WidgetService'           = @{ Descricao='Servico de Widgets'; Categoria='Interface'; Recomendacao='parar'; Nota='Consome memoria e rede.' }
    'PhoneExperienceHost'     = @{ Descricao='Phone Link'; Categoria='Interface'; Recomendacao='parar'; Nota='Consome memoria e rede.' }
    'spoolsv'                 = @{ Descricao='Spooler de impressao'; Categoria='Servico'; Recomendacao='parar'; Nota='Desligar so se nao usa impressora.' }
    'FontCache'               = @{ Descricao='Cache de fontes'; Categoria='Sistema'; Recomendacao='parar'; Nota='Reinicia automaticamente.' }
    'BackgroundTaskHost'      = @{ Descricao='Tarefas de fundo UWP'; Categoria='Interface'; Recomendacao='limitar'; Nota='Reinicia automaticamente.' }
    'PreRelease'              = @{ Descricao='Windows Insider / pre-release'; Categoria='Update'; Recomendacao='parar'; Nota='Instalacoes Insider.' }
    'FontCacheHost'           = @{ Descricao='Cache de fontes do Windows'; Categoria='Sistema'; Recomendacao='parar'; Nota='Reinicia automaticamente.' }
}

function Inicializar-WinPerf {
    param([string]$RaizAlternativa)

    $raiz = $RaizAlternativa
    if (-not $raiz) {
        if ($env:ProgramData) {
            $raiz = Join-Path $env:ProgramData 'WinPerf'
        } elseif ($env:LOCALAPPDATA) {
            $raiz = Join-Path $env:LOCALAPPDATA 'WinPerf'
        } elseif ($env:TEMP) {
            $raiz = Join-Path $env:TEMP 'WinPerf'
        } else {
            $raiz = Join-Path ([System.IO.Path]::GetTempPath()) 'WinPerf'
        }
    }
    if (-not (Test-Path -LiteralPath $raiz)) {
        try {
            New-Item -ItemType Directory -Path $raiz -Force | Out-Null
        } catch {
            $raiz = Join-Path $env:TEMP 'WinPerf'
            if (-not (Test-Path -LiteralPath $raiz)) {
                New-Item -ItemType Directory -Path $raiz -Force | Out-Null
            }
        }
    }
    $script:WinPerf.Raiz = $raiz
    $script:WinPerf.FicheiroEstado = Join-Path $raiz 'estado.json'
    $script:WinPerf.FicheiroLog = Join-Path $raiz 'winperf.log'
    $script:WinPerf.FicheiroRelatorio = Join-Path $raiz ('relatorio-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json')
    Carregar-Estado
}

function Carregar-Estado {
    if (Test-Path -LiteralPath $script:WinPerf.FicheiroEstado) {
        try {
            $json = Get-Content -LiteralPath $script:WinPerf.FicheiroEstado -Raw -Encoding UTF8
            if ($json.Trim()) {
                $dados = $json | ConvertFrom-Json
                if ($dados -is [array]) {
                    $script:WinPerf.Estado = @($dados)
                } elseif ($null -ne $dados.PSObject.Properties['Alteracoes']) {
                    $script:WinPerf.Estado = @($dados.Alteracoes | Where-Object { $null -ne $_ })
                } else {
                    $script:WinPerf.Estado = @()
                }
            } else {
                $script:WinPerf.Estado = @()
            }
        } catch {
            $script:WinPerf.Estado = @()
            Escrever-Log "AVISO: estado.json ilegivel ($($_.Exception.Message)). A comecar vazio." 'AVISO'
        }
    } else {
        $script:WinPerf.Estado = @()
    }
}

function Guardar-Estado {
    param([switch]$Silencioso)
    try {
        $payload = @{
            Versao      = 1
            Actualizado = (Get-Date).ToString('o')
            Alteracoes  = @($script:WinPerf.Estado)
        }
        $json = $payload | ConvertTo-Json -Depth 8
        Set-Content -LiteralPath $script:WinPerf.FicheiroEstado -Value $json -Encoding UTF8 -Force
    } catch {
        if (-not $Silencioso) { Escrever-Log "ERRO: nao foi possivel guardar o estado: $($_.Exception.Message)" 'ERRO' }
    }
}

function Escrever-Log {
    param(
        [Parameter(Mandatory = $true)][string]$Mensagem,
        [ValidateSet('INFO', 'AVISO', 'ERRO', 'OK', 'ACAO')][string]$Nivel = 'INFO',
        [switch]$SoFicheiro
    )
    $linha = '[{0}] {1,-5} {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Nivel, $Mensagem
    try {
        Add-Content -LiteralPath $script:WinPerf.FicheiroLog -Value $linha -Encoding UTF8 -ErrorAction Stop
    } catch { }
    if ($SoFicheiro) { return }
    $cor = 'Gray'
    switch ($Nivel) {
        'AVISO' { $cor = 'Yellow' }
        'ERRO'  { $cor = 'Red' }
        'OK'    { $cor = 'Green' }
        'ACAO'  { $cor = 'Cyan' }
    }
    Write-Host $linha -ForegroundColor $cor
}

function Test-PrivilegiosAdmin {
    try {
        $identidade = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identidade)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Pedir-Elevacao {
    param([string[]]$Argumentos = @())

    if (Test-PrivilegiosAdmin) { return $true }

    $executavel = $null
    try {
        if ($PSVersionTable.PSEdition -eq 'Core') {
            $executavel = (Get-Process -Id $PID).Path
        } else {
            $executavel = Join-Path $PSHOME 'powershell.exe'
        }
    } catch { $executavel = 'powershell.exe' }
    if (-not $executavel) { $executavel = 'powershell.exe' }

    $linhaComando = @()
    $linhaComando += '-NoProfile'
    $linhaComando += '-ExecutionPolicy'
    $linhaComando += 'Bypass'
    $linhaComando += '-File'
    $linhaComando += ('"' + $script:ScriptPath + '"')
    foreach ($a in $Argumentos) { $linhaComando += $a }

    try {
        Start-Process -FilePath $executavel -ArgumentList $linhaComando -Verb RunAs -ErrorAction Stop | Out-Null
        return $true
    } catch {
        Escrever-Log "Elevacao cancelada ou falhou: $($_.Exception.Message)" 'ERRO'
        return $false
    }
}

function Registrar-Estado {
    param(
        [Parameter(Mandatory = $true)][string]$Tipo,
        [Parameter(Mandatory = $true)][string]$Alvo,
        [string]$Nome = '',
        $ValorAntes = $null,
        $ValorDepois = $null,
        [string]$TipoValor = 'String',
        [string]$Descricao = '',
        [string]$EstadoAnterior = '',
        [string]$EstadoNovo = '',
        [bool]$ExistiaAntes = $true
    )
    if ($script:WinPerf.Simular) { return }
    $registo = [ordered]@{
        Data          = (Get-Date).ToString('o')
        Tipo          = $Tipo
        Alvo          = $Alvo
        Nome          = $Nome
        TipoValor     = $TipoValor
        ExistiaAntes  = $ExistiaAntes
        ValorAntes    = $ValorAntes
        ValorDepois   = $ValorDepois
        EstadoAnterior= $EstadoAnterior
        EstadoNovo    = $EstadoNovo
        Descricao     = $Descricao
    }
    $script:WinPerf.Estado += [pscustomobject]$registo
    $script:WinPerf.Mudancas++
    Guardar-Estado -Silencioso
    Escrever-Log "Alteracao registada para reversao: $Descricao" 'ACAO' -SoFicheiro
}

function Obter-ValorRegisto {
    param(
        [Parameter(Mandatory = $true)][string]$Caminho,
        [string]$Nome
    )
    try {
        if (-not (Test-Path -LiteralPath $Caminho)) {
            return [pscustomobject]@{ Existe = $false; Valor = $null; Tipo = '' }
        }
        $chave = Get-Item -LiteralPath $Caminho -ErrorAction Stop
        if ($Nome -eq '') {
            return [pscustomobject]@{ Existe = $true; Valor = $chave.GetValue(''); Tipo = 'String' }
        }
        $nomes = $chave.GetValueNames()
        if ($nomes -notcontains $Nome) {
            return [pscustomobject]@{ Existe = $false; Valor = $null; Tipo = '' }
        }
        $v = $chave.GetValue($Nome, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $tipo = $chave.GetValueKind($Nome).ToString()
        return [pscustomobject]@{ Existe = $true; Valor = $v; Tipo = $tipo }
    } catch {
        return [pscustomobject]@{ Existe = $false; Valor = $null; Tipo = '' }
    }
}

function Definir-ValorRegisto {
    param(
        [Parameter(Mandatory = $true)][string]$Caminho,
        [string]$Nome = '',
        $Valor = $null,
        [ValidateSet('String', 'ExpandString', 'DWord', 'MultiString', 'QWord', 'Binary')][string]$Tipo = 'DWord',
        [string]$Descricao = ''
    )

    $antes = Obter-ValorRegisto -Caminho $Caminho -Nome $Nome
    if ($script:WinPerf.Simular) {
        Escrever-Log "SIMULAR: $Descricao ($Caminho -> $Nome = $Valor)" 'ACAO'
        return $true
    }

    try {
        if (-not (Test-Path -LiteralPath $Caminho)) {
            New-Item -Path $Caminho -Force | Out-Null
        }
        switch ($Tipo) {
            'MultiString' { Set-ItemProperty -LiteralPath $Caminho -Name $Nome -Value ([string[]]$Valor) -Type MultiString -Force -ErrorAction Stop }
            'DWord'       { Set-ItemProperty -LiteralPath $Caminho -Name $Nome -Value ([int]$Valor) -Type DWord -Force -ErrorAction Stop }
            'QWord'       { Set-ItemProperty -LiteralPath $Caminho -Name $Nome -Value ([long]$Valor) -Type QWord -Force -ErrorAction Stop }
            'Binary'      { Set-ItemProperty -LiteralPath $Caminho -Name $Nome -Value ([byte[]]$Valor) -Type Binary -Force -ErrorAction Stop }
            'ExpandString'{ Set-ItemProperty -LiteralPath $Caminho -Name $Nome -Value ([string]$Valor) -Type ExpandString -Force -ErrorAction Stop }
            default       { Set-ItemProperty -LiteralPath $Caminho -Name $Nome -Value ([string]$Valor) -Type String -Force -ErrorAction Stop }
        }
    } catch {
        Escrever-Log "ERRO ao escrever em ${Caminho}: $($_.Exception.Message)" 'ERRO'
        return $false
    }

    Registrar-Estado -Tipo 'RegValue' -Alvo $Caminho -Nome $Nome -ValorAntes $antes.Valor -ValorDepois $Valor `
        -TipoValor $Tipo -Descricao $Descricao -ExistiaAntes $antes.Existe
    return $true
}

function Remover-ValorRegisto {
    param(
        [Parameter(Mandatory = $true)][string]$Caminho,
        [string]$Nome = '',
        [string]$Descricao = ''
    )
    $antes = Obter-ValorRegisto -Caminho $Caminho -Nome $Nome
    if (-not $antes.Existe) { return $true }
    if ($script:WinPerf.Simular) {
        Escrever-Log "SIMULAR: removeria $Descricao ($Caminho -> $Nome)" 'ACAO'
        return $true
    }
    try {
        if ($Nome -eq '') {
            Remove-Item -LiteralPath $Caminho -Force -Recurse -ErrorAction Stop
        } else {
            Remove-ItemProperty -LiteralPath $Caminho -Name $Nome -Force -ErrorAction Stop
        }
    } catch {
        Escrever-Log "ERRO ao remover ${Caminho}: $($_.Exception.Message)" 'ERRO'
        return $false
    }
    Registrar-Estado -Tipo 'RegValue' -Alvo $Caminho -Nome $Nome -ValorAntes $antes.Valor -ValorDepois $null `
        -TipoValor $antes.Tipo -Descricao $Descricao -ExistiaAntes $true
    return $true
}

function Converter-ModoArranque {
    param([string]$Modo)
    switch ($Modo) {
        'Auto'     { return 'Automatic' }
        'Automatic'{ return 'Automatic' }
        'Manual'   { return 'Manual' }
        'Disabled' { return 'Disabled' }
        'Boot'     { return 'Automatic' }
        'System'   { return 'Automatic' }
        default    { return 'Manual' }
    }
}

function Definir-Servico {
    param(
        [Parameter(Mandatory = $true)][string]$Nome,
        [ValidateSet('Automatic', 'Manual', 'Disabled')][string]$Modo,
        [string]$Descricao = '',
        [switch]$Parar
    )
    $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Nome'" -ErrorAction SilentlyContinue
    if (-not $svc) {
        Escrever-Log "Servico '$Nome' nao encontrado." 'AVISO'
        return $false
    }
    $modoAntes = Converter-ModoArranque $svc.StartMode
    $estadoAntes = $svc.State
    if ($script:WinPerf.Simular) {
        Escrever-Log "SIMULAR: servico '$Nome' passaria de $modoAntes para $Modo" 'ACAO'
        return $true
    }
    try {
        Set-Service -Name $Nome -StartupType $Modo -ErrorAction Stop
        if ($Parar) {
            Stop-Service -Name $Nome -Force -ErrorAction SilentlyContinue
        }
    } catch {
        Escrever-Log "ERRO ao alterar servico '$Nome': $($_.Exception.Message)" 'ERRO'
        return $false
    }
    $estadoDepois = (Get-CimInstance -ClassName Win32_Service -Filter "Name='$Nome'" -ErrorAction SilentlyContinue).State
    Registrar-Estado -Tipo 'Servico' -Alvo $Nome -EstadoAnterior $modoAntes -EstadoNovo $Modo `
        -ValorAntes $estadoAntes -ValorDepois $estadoDepois -Descricao $Descricao
    return $true
}

function Test-ServicoExiste {
    param([Parameter(Mandatory = $true)][string]$Nome)
    try {
        return [bool](Get-CimInstance -ClassName Win32_Service -Filter "Name='$Nome'" -ErrorAction Stop)
    } catch {
        return $false
    }
}

function Formatar-Bytes {
    param([double]$Bytes)
    if ($Bytes -le 0) { return '0 B' }
    $unidades = @('B', 'KB', 'MB', 'GB', 'TB')
    $i = 0
    $v = $Bytes
    while ($v -ge 1024 -and $i -lt ($unidades.Count - 1)) { $v = $v / 1024; $i++ }
    return ('{0:N1} {1}' -f $v, $unidades[$i])
}


function Obter-NumeroCpus {
    try {
        return [int](Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).NumberOfLogicalProcessors
    } catch {
        return [int]$env:NUMBER_OF_PROCESSORS
    }
}

function Confirmar-Acao {
    param(
        [Parameter(Mandatory = $true)][string]$Pergunta,
        [switch]$PorDefectoNao,
        [string]$PalavraChave = ''
    )
    if ($script:WinPerf.Simular) {
        Escrever-Log "SIMULAR: $($Pergunta)" 'ACAO'
        return $true
    }
    while ($true) {
        Write-Host ''
        if ($PalavraChave) {
            Write-Host "$Pergunta" -ForegroundColor Yellow
            Write-Host "  Escreva '$PalavraChave' para confirmar, ou 'n' para cancelar." -ForegroundColor Yellow
        } else {
            Write-Host "$Pergunta (s/n)" -ForegroundColor Yellow
        }
        $resposta = Read-Host '  > '
        if ($null -eq $resposta) { $resposta = '' }
        $resposta = $resposta.Trim()
        if ($resposta -match '^(n|nao|no)$') {
            Escrever-Log 'Cancelado pelo utilizador.' 'AVISO'
            return $false
        }
        if ($PalavraChave) {
            if ($resposta -eq $PalavraChave) { return $true }
            if ($resposta -eq '') { return (-not $PorDefectoNao) }
            Escrever-Log "Escreva '$PalavraChave' para confirmar ou 'n' para cancelar." 'AVISO'
            continue
        }
        if ($resposta -match '^(s|sim|y|yes)$') { return $true }
        if ($resposta -eq '') { return (-not $PorDefectoNao) }
        Escrever-Log 'Responda s (sim) ou n (nao).' 'AVISO'
    }
}

function Test-Comando {
    param([Parameter(Mandatory = $true)][string]$Comando)
    return [bool](Get-Command $Comando -ErrorAction SilentlyContinue)
}

function Executar-Comando {
    param(
        [Parameter(Mandatory = $true)][string]$Programa,
        [string[]]$Argumentos = @(),
        [string]$Descricao = '',
        [switch]$Silencioso
    )
    if ($script:WinPerf.Simular) {
        Escrever-Log "SIMULAR: $Programa $($Argumentos -join ' ') -- $Descricao" 'ACAO'
        return 0
    }
    try {
        $saida = & $Programa @Argumentos 2>&1
        $codigo = $LASTEXITCODE
        if (-not $Silencioso) {
            foreach ($linha in @($saida)) { Write-Host "    $linha" -ForegroundColor DarkGray }
        }
        Escrever-Log "$Descricao (codigo $codigo)" 'INFO' -SoFicheiro
        return $codigo
    } catch {
        Escrever-Log "ERRO ao executar ${Programa}: $($_.Exception.Message)" 'ERRO'
        return 1
    }
}

function Obter-CatalogoMicrosoft {
    return $script:ProcessosMicrosoft
}

function Test-ProcessoProibido {
    param([string]$Nome)
    return ($script:ProcessosProibidos -contains $Nome)
}

function Escrever-Titulo {
    param([Parameter(Mandatory = $true)][string]$Texto)
    Write-Host ''
    Write-Host ('=' * 78) -ForegroundColor DarkCyan
    Write-Host "  $Texto" -ForegroundColor Cyan
    Write-Host ('=' * 78) -ForegroundColor DarkCyan
}

function Escrever-Secao {
    param([Parameter(Mandatory = $true)][string]$Texto)
    Write-Host ''
    Write-Host "-- $Texto " -ForegroundColor Yellow -NoNewline
    Write-Host ('-' * [math]::Max(1, 74 - $Texto.Length)) -ForegroundColor DarkGray
}

function Escrever-LinhaChave {
    param([string]$Chave, $Valor, [string]$Cor = 'Gray')
    Write-Host ("  {0,-34}" -f ($Chave + ':')) -NoNewline
    Write-Host $Valor -ForegroundColor $Cor
}

function Salvar-RelatorioJson {
    param([Parameter(Mandatory = $true)]$Dados, [string]$Ficheiro)
    if (-not $Ficheiro) { $Ficheiro = $script:WinPerf.FicheiroRelatorio }
    try {
        $json = $Dados | ConvertTo-Json -Depth 8
        Set-Content -LiteralPath $Ficheiro -Value $json -Encoding UTF8 -Force
        return $Ficheiro
    } catch {
        Escrever-Log "ERRO ao gravar relatorio: $($_.Exception.Message)" 'ERRO'
        return $null
    }
}

function Exportar-Csv {
    param([Parameter(Mandatory = $true)]$Objetos, [Parameter(Mandatory = $true)][string]$Ficheiro)
    try {
        $Objetos | Export-Csv -LiteralPath $Ficheiro -NoTypeInformation -Encoding UTF8 -Force
        return $true
    } catch {
        Escrever-Log "ERRO ao gravar CSV: $($_.Exception.Message)" 'ERRO'
        return $false
    }
}
