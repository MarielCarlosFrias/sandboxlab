$script:TestesOk = 0
$script:TestesKo = 0
$script:Falhas = New-Object System.Collections.ArrayList

function Testar {
    param([string]$Nome, [scriptblock]$Bloco)
    try {
        $resultado = & $Bloco
        if ($resultado -eq $true) {
            $script:TestesOk++
            Write-Host "  [OK]   $Nome" -ForegroundColor Green
        } else {
            $script:TestesKo++
            [void]$script:Falhas.Add("$Nome -> resultado: $resultado")
            Write-Host "  [FALHA] $Nome" -ForegroundColor Red
        }
    } catch {
        $script:TestesKo++
        [void]$script:Falhas.Add("$Nome -> $($_.Exception.Message)")
        Write-Host "  [ERRO]  $Nome :: $($_.Exception.Message)" -ForegroundColor Red
    }
}

$raiz = Split-Path -Parent $PSScriptRoot
$lib = Join-Path $raiz 'lib'
foreach ($f in @('Common.ps1', 'Diagnostico.ps1', 'Otimizar.ps1', 'Vigia.ps1', 'Restaurar.ps1')) {
    . (Join-Path $lib $f)
}

$raizTemporaria = Join-Path ([System.IO.Path]::GetTempPath()) ('winperf-teste-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $raizTemporaria -Force | Out-Null
Inicializar-WinPerf -RaizAlternativa $raizTemporaria

$script:ChamadasRegisto = New-Object System.Collections.ArrayList
$script:ChamadasServico = New-Object System.Collections.ArrayList
$script:ChamadasDefender = New-Object System.Collections.ArrayList
$script:UsarStubCim = $false
$script:StubCimChamadas = 0

function Set-ItemProperty {
    param($LiteralPath, $Name, $Value, [string]$Type, [switch]$Force)
    [void]$script:ChamadasRegisto.Add(@{ Caminho = $LiteralPath; Nome = $Name; Valor = $Value; Tipo = $Type })
}
function Remove-ItemProperty { param($LiteralPath, $Name, [switch]$Force) }
function Set-Service { param([string]$Name, [string]$StartupType) [void]$script:ChamadasServico.Add(@{ Nome = $Name; Modo = $StartupType }) }
function Start-Service { param([string]$Name) }
function Stop-Service { param([string]$Name, [switch]$Force) }
function Test-ServicoExiste { param([string]$Nome) return $true }
function Get-MpPreference { return [pscustomobject]@{ ExclusionPath = @('C:\A', 'C:\B') } }
function Remove-MpPreference { param([string]$ExclusionPath) [void]$script:ChamadasDefender.Add("REMOVE:$ExclusionPath") }
function Add-MpPreference { param([string]$ExclusionPath) [void]$script:ChamadasDefender.Add("ADD:$ExclusionPath") }

function Get-CimInstance {
    param([string]$ClassName, [string]$Filter)
    if (-not $script:UsarStubCim) {
        return Microsoft.PowerShell.Management\Get-CimInstance -ClassName $ClassName -Filter $Filter -ErrorAction SilentlyContinue
    }
    if ($ClassName -eq 'Win32_ComputerSystem') {
        return [pscustomobject]@{ NumberOfLogicalProcessors = 4 }
    }
    $script:StubCimChamadas++
    if ($script:StubCimChamadas -eq 1) {
        return @(
            [pscustomobject]@{ ProcessId = 10; Name = 'MsMpEng.exe'; KernelModeTime = 0; UserModeTime = 0; ReadTransferCount = 0; WriteTransferCount = 0; WorkingSetSize = 200MB; ThreadCount = 10; SessionId = 1; ExecutablePath = 'C:\MsMpEng.exe' }
        )
    }
    return @(
        [pscustomobject]@{ ProcessId = 10; Name = 'MsMpEng.exe'; KernelModeTime = 5000000; UserModeTime = 5000000; ReadTransferCount = 1000000; WriteTransferCount = 2000000; WorkingSetSize = 200MB; ThreadCount = 10; SessionId = 1; ExecutablePath = 'C:\MsMpEng.exe' }
    )
}

Write-Host ''
Write-Host 'WINPERF - TESTES' -ForegroundColor Cyan
Write-Host '==================' -ForegroundColor DarkCyan
Write-Host ''

Testar 'Formatacao de bytes usa a separacao decimal do sistema' {
    $sep = [System.Globalization.CultureInfo]::CurrentCulture.NumberFormat.NumberDecimalSeparator
    (Formatar-Bytes 0) -eq '0 B' -and (Formatar-Bytes 1024) -eq ("1${sep}0 KB") -and (Formatar-Bytes (1GB)) -eq ("1${sep}0 GB")
}

Testar 'Classificacao de processos Microsoft conhecidos' {
    $c = Get-ClassificarProcesso -Nome 'MsMpEng.exe'
    $c.Conhecido -and $c.Categoria -eq 'Seguranca' -and $c.Recomendacao -eq 'limitar'
}

Testar 'Classificacao de processos desconhecidos' {
    $c = Get-ClassificarProcesso -Nome 'programa-qualquer.exe'
    (-not $c.Conhecido) -and $c.Recomendacao -eq 'desconhecido'
}

Testar 'Processos criticos do Windows sao protegidos' {
    (Test-ProcessoProibido 'csrss') -and (Test-ProcessoProibido 'lsass') -and (-not (Test-ProcessoProibido 'MsMpEng'))
}

Testar 'Definicao de valor de registo regista o estado para reversao' {
    $script:ChamadasRegisto.Clear()
    $script:WinPerf.Simular = $false
    Definir-ValorRegisto -Caminho 'HKLM:\TESTE' -Nome 'Valor' -Valor 1 -Tipo 'DWord' -Descricao 'teste' | Out-Null
    ($script:ChamadasRegisto.Count -eq 1) -and ($script:ChamadasRegisto[0].Tipo -eq 'DWord')
}

Testar 'Reversao de valor de registo usa o valor anterior' {
    $registo = [pscustomobject]@{
        Tipo = 'RegValue'; Alvo = 'HKLM:\TESTE'; Nome = 'Valor'; TipoValor = 'DWord'
        ExistiaAntes = $true; ValorAntes = 7; ValorDepois = 1; Descricao = 'teste'
    }
    $script:ChamadasRegisto.Clear()
    Reverter-RegValue -Registo $registo | Out-Null
    ($script:ChamadasRegisto.Count -eq 1) -and ($script:ChamadasRegisto[0].Valor -eq 7)
}

Testar 'Reversao remove o valor que nao existia antes' {
    $registo = [pscustomobject]@{
        Tipo = 'RegValue'; Alvo = 'HKLM:\TESTE'; Nome = 'Valor'; TipoValor = 'DWord'
        ExistiaAntes = $false; ValorAntes = $null; ValorDepois = 1; Descricao = 'teste'
    }
    $script:ChamadasRegisto.Clear()
    Reverter-RegValue -Registo $registo | Out-Null
    ($script:ChamadasRegisto.Count -eq 0)
}

Testar 'O estado das alteracoes sobrevive a gravar e ler o JSON' {
    $script:WinPerf.Estado = @()
    Registrar-Estado -Tipo 'RegValue' -Alvo 'HKLM:\A' -Nome 'X' -ValorAntes 1 -ValorDepois 2 -TipoValor 'DWord' -Descricao 'a'
    Registrar-Estado -Tipo 'RegValue' -Alvo 'HKLM:\B' -Nome 'Y' -ValorAntes 3 -ValorDepois 4 -TipoValor 'DWord' -Descricao 'b'
    Guardar-Estado -Silencioso
    $script:WinPerf.Estado = @()
    Carregar-Estado
    ($script:WinPerf.Estado.Count -eq 2) -and ($script:WinPerf.Estado[1].Descricao -eq 'b')
}

Testar 'Um unico registo no estado continua a ser uma lista' {
    $script:WinPerf.Estado = @()
    Registrar-Estado -Tipo 'Comando' -Alvo 'x' -ValorAntes 'a' -ValorDepois 'b' -Descricao 'unico'
    Guardar-Estado -Silencioso
    $script:WinPerf.Estado = @()
    Carregar-Estado
    $script:WinPerf.Estado.Count -eq 1
}

Testar 'O catalogo de correcoes tem IDs unicos e nao vazios' {
    $catalogo = @(Get-CatalogoCorrecoes -Contexto @{ Config = (Get-ConfigWinPerf) })
    $ids = @($catalogo | ForEach-Object { $_.Id })
    ($catalogo.Count -ge 15) -and (($ids | Select-Object -Unique).Count -eq $ids.Count) -and (-not ($ids | Where-Object { -not $_ }))
}

Testar 'Todas as correcoes tem condicao e execucao' {
    $catalogo = @(Get-CatalogoCorrecoes -Contexto @{ Config = (Get-ConfigWinPerf) })
    $invalidas = @($catalogo | Where-Object { -not $_.Condicao -or -not $_.Executar })
    $invalidas.Count -eq 0
}

Testar 'A medicao de CPU calcula a percentagem a partir dos deltas' {
    $script:UsarStubCim = $true
    $script:StubCimChamadas = 0
    $medida = Measure-CargaProcessos -Intervalo 1
    $script:UsarStubCim = $false
    $proc = $medida.Amostras | Select-Object -First 1
    ($proc.CpuNucleo -gt 50) -and ($proc.MemoriaMB -gt 150) -and ($proc.IO_MB -gt 0)
}

Testar 'A deteccao de culpados ordena por CPU e ignora processos inertes' {
    $medida = [pscustomobject]@{
        Amostras = @(
            [pscustomobject]@{ Id = 1; Nome = 'MsMpEng.exe'; CpuNucleo = 90; MemoriaMB = 300; IO_MB = 5 },
            [pscustomobject]@{ Id = 2; Nome = 'outro.exe'; CpuNucleo = 1; MemoriaMB = 50; IO_MB = 0 }
        )
        Segundos = 1; NumeroCpus = 4
    }
    $problemas = @(Get-ProcessosProblematicos -Medida $medida)
    ($problemas.Count -eq 1) -and ($problemas[0].Nome -eq 'MsMpEng.exe') -and ($problemas[0].Microsoft -eq $true)
}

Testar 'A vigia acumula e identifica o processo que mais consome' {
    function Measure-CargaProcessos {
        param([int]$Intervalo)
        return [pscustomobject]@{
            Amostras = @(
                [pscustomobject]@{ Id = 1; Nome = 'MsMpEng.exe'; CpuNucleo = 80; MemoriaMB = 300; IO_MB = 10 },
                [pscustomobject]@{ Id = 2; Nome = 'idle.exe'; CpuNucleo = 1; MemoriaMB = 10; IO_MB = 0 }
            )
            Segundos = 1; NumeroCpus = 4
        }
    }
    $resultado = Invoke-Vigia -Minutos 1 -Intervalo 1 -MaxCiclos 2
    ($resultado.Processos.Count -eq 2) -and ($resultado.Processos[0].Nome -eq 'MsMpEng.exe') -and ($resultado.Processos[0].CpuMax -eq 80)
}

Testar 'O servico registado e revertido para o modo anterior' {
    $script:ChamadasServico.Clear()
    $registo = [pscustomobject]@{
        Tipo = 'Servico'; Alvo = 'WSearch'; EstadoAnterior = 'Automatic'; EstadoNovo = 'Disabled'
        ValorAntes = 'Running'; ValorDepois = 'Stopped'; Descricao = 'teste'
    }
    Reverter-Servico -Registo $registo | Out-Null
    ($script:ChamadasServico.Count -eq 1) -and ($script:ChamadasServico[0].Modo -eq 'Automatic')
}

Testar 'As exclusoes do Defender sao repostas' {
    $script:ChamadasDefender.Clear()
    $registo = [pscustomobject]@{
        Tipo = 'MpExclusoes'; Alvo = 'ExclusionPath'; ValorAntes = 'C:\Original'
        ValorDepois = 'C:\Novo'; TipoValor = 'Caminho'; Descricao = 'teste'
    }
    Reverter-MpExclusoes -Registo $registo | Out-Null
    ($script:ChamadasDefender -contains 'REMOVE:C:\A') -and ($script:ChamadasDefender -contains 'ADD:C:\Original')
}

Testar 'O modo simulacao nao altera nada' {
    $script:WinPerf.Simular = $true
    $script:ChamadasRegisto.Clear()
    Definir-ValorRegisto -Caminho 'HKLM:\TESTE' -Nome 'Valor' -Valor 1 -Tipo 'DWord' -Descricao 'teste' | Out-Null
    $script:WinPerf.Simular = $false
    $script:ChamadasRegisto.Count -eq 0
}

Testar 'O estado do Defender e lido corretamente' {
    function Get-MpComputerStatus {
        return [pscustomobject]@{
            RealTimeProtectionEnabled = $true; AntispywareEnabled = $true; BehaviorMonitorEnabled = $true
            IoavProtectionEnabled = $true; IsTamperProtected = $true
            AMEngineVersion = '1.1.24080.9'; AMProductVersion = '4.18.24080.9'
            AntivirusSignatureLastUpdated = (Get-Date).AddHours(-2)
            FullScanEndTime = (Get-Date).AddDays(-3); QuickScanEndTime = (Get-Date).AddDays(-1)
            FullScanAge = 3
        }
    }
    function Get-MpPreference {
        return [pscustomobject]@{
            ScanAvgCPULoadFactor = 15; DisableRealtimeMonitoring = $false
            ExclusionPath = @('C:\Temp'); ExclusionProcess = @('MsMpEng.exe'); ExclusionExtension = @()
            DisableBehaviorMonitoring = $false; DisableScriptScanning = $false; DisableArchiveScanning = $false
            CloudBlockLevel = 'Default'; SubmitSamplesConsent = 1; MAPSReporting = 2; EnableControlledFolderAccess = 0
        }
    }
    $d = Get-InfoDefender
    ($d.Disponivel -eq $true) -and ($d.Estado -eq 'ativo') -and ($d.LimiteCpuVarredura -eq 15) -and (@($d.ExclusoesCaminho).Count -eq 1)
}

Testar 'O relatorio JSON e gravado e legivel' {
    $f = Salvar-RelatorioJson -Dados ([pscustomobject]@{ a = 1; b = @(1, 2) }) -Ficheiro (Join-Path $script:WinPerf.Raiz 'teste-relatorio.json')
    (Test-Path -LiteralPath $f) -and ((Get-Content -LiteralPath $f -Raw | ConvertFrom-Json).a -eq 1)
}

Testar 'Em simulacao as confirmacoes sao automaticas' {
    $script:WinPerf.Simular = $true
    $resposta = Confirmar-Acao -Pergunta 'Teste?' -PorDefectoNao
    $script:WinPerf.Simular = $false
    $resposta -eq $true
}

Testar 'Aplicar SRV-SEARCH grava o estado e o restauro repoe Auto' {
    $script:ChamadasServico.Clear()
    function Get-CimInstance {
        param([string]$ClassName, [string]$Filter)
        if ($ClassName -eq 'Win32_Service') { return [pscustomobject]@{ State = 'Running'; StartMode = 'Auto' } }
        return @()
    }
    function Get-Process { param([string]$Name) return @() }
    $script:WinPerf.Simular = $false
    $script:WinPerf.Estado = @()
    $catalogo = @(Get-CatalogoCorrecoes -Contexto @{ Config = (Get-ConfigWinPerf) })
    $correcao = $catalogo | Where-Object { $_.Id -eq 'SRV-SEARCH' } | Select-Object -First 1
    $okAplicar = & $correcao.Executar @{ Config = (Get-ConfigWinPerf) }
    $registos = @($script:WinPerf.Estado | Where-Object { $_.Tipo -eq 'Servico' })
    $okAplicar = ($okAplicar -eq $true) -and ($script:ChamadasServico.Count -ge 1) -and ($script:ChamadasServico[0].Modo -eq 'Disabled') -and ($registos.Count -eq 1) -and ($registos[0].EstadoAnterior -eq 'Automatic')
    $script:ChamadasServico.Clear()
    Reverter-Servico -Registo $registos[0] | Out-Null
    $okReverter = ($script:ChamadasServico.Count -eq 1) -and ($script:ChamadasServico[0].Modo -eq 'Automatic')
    $okAplicar -and $okReverter
}

Testar 'Em simulacao nenhuma correcao e executada' {
    $script:WinPerf.Simular = $true
    $script:Executou = $false
    $correcao = [pscustomobject]@{
        Id = 'TESTE'; Titulo = 'teste'
        Condicao = { param($c) return $true }
        Executar = { param($c) $script:Executou = $true; return $true }
    }
    $resultado = Invoke-Correcao -Correcao $correcao -Contexto @{}
    $script:WinPerf.Simular = $false
    ($resultado -eq $true) -and ($script:Executou -eq $false)
}

Testar 'Origem de reinicio: MsMpEng aponta para o servico WinDefend' {
    $origens = @(Get-OrigemReinicio -Nome 'MsMpEng.exe')
    @($origens | Where-Object { $_.Tipo -eq 'Servico' -and $_.Nome -eq 'WinDefend' }).Count -eq 1
}

Testar 'Origem de reinicio: CompatTelRunner aponta para a tarefa agendada' {
    $origens = @(Get-OrigemReinicio -Nome 'CompatTelRunner.exe' | Where-Object { $_.Tipo -eq 'Tarefa' })
    ($origens.Count -eq 1) -and ($origens[0].NomeTarefa -eq 'Microsoft Compatibility Appraiser')
}

Testar 'Origem conhecida e legivel para a lista de processos' {
    $texto = Get-OrigemConhecida -Nome 'SysMain.exe'
    $texto -like "*servico 'SysMain'*"
}

Testar 'Desativar origem em simulacao nao toca no sistema' {
    $script:WinPerf.Simular = $true
    $antes = $script:WinPerf.Estado.Count
    $ok = Disable-OrigemProcesso -Origem @{ Tipo = 'Servico'; Nome = 'WSearch' }
    $depois = $script:WinPerf.Estado.Count
    $script:WinPerf.Simular = $false
    ($ok -eq $true) -and ($antes -eq $depois)
}

Testar 'O catalogo inclui DEF-SERVICO de risco alto' {
    $cat = @(Get-CatalogoCorrecoes -Contexto @{ Config = (Get-ConfigWinPerf) })
    $fix = @($cat | Where-Object { $_.Id -eq 'DEF-SERVICO' })
    ($fix.Count -eq 1) -and ($fix[0].Risco -eq 'Alto')
}

Testar 'O ficheiro de log e escrito' {
    $antes = (Get-Item -LiteralPath $script:WinPerf.FicheiroLog).Length
    Escrever-Log 'mensagem de teste' 'INFO'
    $depois = (Get-Item -LiteralPath $script:WinPerf.FicheiroLog).Length
    $depois -gt $antes
}

Remove-Item -LiteralPath $raizTemporaria -Recurse -Force -ErrorAction SilentlyContinue

Write-Host ''
Write-Host "  Resultado: $script:TestesOk passaram, $script:TestesKo falharam" -ForegroundColor $(if ($script:TestesKo -eq 0) { 'Green' } else { 'Red' })
if ($script:Falhas.Count -gt 0) {
    Write-Host ''
    foreach ($f in $script:Falhas) { Write-Host "  - $f" -ForegroundColor Red }
}
Write-Host ''

if ($script:TestesKo -gt 0) { exit 1 }
exit 0
