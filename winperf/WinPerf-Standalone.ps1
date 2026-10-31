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
