@{
    LimiteCpuDefender       = 15

    PastaExclusoesDefender = @(
    )

    ProcessosParaMatar     = @(
    )

    ProcessosParaLimitar   = @(
        'MsMpEng'
        'SearchIndexer'
        'TiWorker'
        'CompatTelRunner'
    )

    IntervaloVigia         = 5
    MinutosVigia           = 10
}
