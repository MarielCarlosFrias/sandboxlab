$pastaLib = $PSScriptRoot
foreach ($modulo in @('Common.ps1', 'Diagnostico.ps1', 'Otimizar.ps1', 'Vigia.ps1', 'Restaurar.ps1')) {
    $caminhoModulo = Join-Path $pastaLib $modulo
    if (-not (Test-Path -LiteralPath $caminhoModulo)) {
        throw "Modulo em falta: $caminhoModulo"
    }
    . $caminhoModulo
}
