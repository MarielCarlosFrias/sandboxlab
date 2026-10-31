[CmdletBinding()]
param(
    [string]$Destino = '',
    [switch]$ComConfig
)

$raiz = $PSScriptRoot
$modulos = @('Common.ps1', 'Diagnostico.ps1', 'Otimizar.ps1', 'Vigia.ps1', 'Restaurar.ps1')
$partes = @()
foreach ($m in $modulos) {
    $caminho = Join-Path (Join-Path $raiz 'lib') $m
    if (-not (Test-Path -LiteralPath $caminho)) {
        throw "Modulo em falta: $caminho"
    }
    $partes += (Get-Content -LiteralPath $caminho -Raw -Encoding UTF8)
}

$principal = Get-Content -LiteralPath (Join-Path $raiz 'WinPerf.ps1') -Raw -Encoding UTF8
$marcador = ". (Join-Path `$PSScriptRoot 'lib\Carregar.ps1')"
if (-not $principal.Contains($marcador)) {
    throw 'Marcador de carregamento nao encontrado em WinPerf.ps1'
}

$final = $principal.Replace($marcador, ($partes -join "`r`n`r`n"))
if (-not $Destino) {
    $Destino = Join-Path $raiz 'WinPerf-Standalone.ps1'
}

$utf8bom = New-Object System.Text.UTF8Encoding($true)
[System.IO.File]::WriteAllText($Destino, $final, $utf8bom)

if ($ComConfig) {
    $configDestino = Join-Path (Split-Path -Parent $Destino) 'WinPerf.config.psd1'
    if (-not (Test-Path -LiteralPath $configDestino)) {
        $configOrigem = Join-Path $raiz 'WinPerf.config.psd1'
        if (Test-Path -LiteralPath $configOrigem) {
            Copy-Item -LiteralPath $configOrigem -Destination $configDestino -Force
            Write-Host "Configuracao copiada para: $configDestino"
        }
    }
}

Write-Host "Gerado: $Destino" -ForegroundColor Green
Write-Host 'Para usar no Windows: powershell -ExecutionPolicy Bypass -File .\WinPerf-Standalone.ps1' -ForegroundColor DarkGray
