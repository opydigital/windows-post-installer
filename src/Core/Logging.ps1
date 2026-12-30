#Requires -Version 5.1
<#
.SYNOPSIS
    Structured JSONL logging, readable transcript, and AppXDeployment-Server event collection.
.DESCRIPTION
    In -DryRun mode, nothing is written to disk: entries remain in memory and are emitted
    to the console according to -Quiet / -Json flags.
#>

$script:LogContexto = @{
    RunId               = ''
    CaminhoJsonl        = $null
    CaminhoTranscript   = $null
    CaminhoRelatorioDir = $null
    DryRun              = $false
    Quiet               = $false
    ModoJson            = $false
    TranscriptAtivo     = $false
    EntradasMemoria     = New-Object 'System.Collections.Generic.List[object]'
}

function Initialize-LogBootstrap {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$RunId = ([guid]::NewGuid().ToString('N')),

        [Parameter(Mandatory = $false)]
        [string]$LogPath,

        [Parameter(Mandatory = $false)]
        [switch]$DryRun,

        [Parameter(Mandatory = $false)]
        [switch]$Quiet,

        [Parameter(Mandatory = $false)]
        [switch]$ModoJson
    )

    $script:LogContexto.RunId = $RunId
    $script:LogContexto.DryRun = [bool]$DryRun
    $script:LogContexto.Quiet = [bool]$Quiet
    $script:LogContexto.ModoJson = [bool]$ModoJson
    $script:LogContexto.EntradasMemoria = New-Object 'System.Collections.Generic.List[object]'
    $script:LogContexto.CaminhoJsonl = $null
    $script:LogContexto.CaminhoTranscript = $null
    $script:LogContexto.CaminhoRelatorioDir = $null
    $script:LogContexto.TranscriptAtivo = $false

    # In DryRun mode, guarantee zero disk writes (do not create log directories or transcripts)
    if ($DryRun) {
        return [pscustomobject]@{
            RunId               = $RunId
            CaminhoJsonl        = $null
            CaminhoTranscript   = $null
            CaminhoRelatorioDir = $null
        }
    }

    $prov = Get-ProvedorSistema
    if ([string]::IsNullOrWhiteSpace($LogPath)) {
        $progData = & $prov.GetProgramDataPath
        $LogPath = [System.IO.Path]::Combine($progData, 'WindowsPostInstaller', 'Logs')
    }

    if (-not (Test-Path -LiteralPath $LogPath)) {
        $null = New-Item -ItemType Directory -Path $LogPath -Force
    }

    $carimbo = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
    $script:LogContexto.CaminhoJsonl = [System.IO.Path]::Combine($LogPath, "bootstrap-$carimbo-$RunId.jsonl")
    $script:LogContexto.CaminhoTranscript = [System.IO.Path]::Combine($LogPath, "bootstrap-$carimbo-$RunId.log")
    $script:LogContexto.CaminhoRelatorioDir = $LogPath

    # Transcript only on Windows outside pure JSON mode to keep structured stdout clean
    if ((& $prov.TestPlataformaWindows) -and -not $ModoJson) {
        try {
            Start-Transcript -Path $script:LogContexto.CaminhoTranscript -Force | Out-Null
            $script:LogContexto.TranscriptAtivo = $true
        }
        catch {
            Write-Warning "Failed to start Start-Transcript: $($_.Exception.Message)"
        }
    }

    return [pscustomobject]@{
        RunId               = $RunId
        CaminhoJsonl        = $script:LogContexto.CaminhoJsonl
        CaminhoTranscript   = $script:LogContexto.CaminhoTranscript
        CaminhoRelatorioDir = $script:LogContexto.CaminhoRelatorioDir
    }
}

function Stop-LogBootstrap {
    [CmdletBinding()]
    param()

    if ($script:LogContexto.TranscriptAtivo) {
        try {
            Stop-Transcript | Out-Null
        }
        catch {
            Write-Verbose "Transcript was already stopped: $($_.Exception.Message)"
        }
        $script:LogContexto.TranscriptAtivo = $false
    }
}

function Get-LogContexto {
    [CmdletBinding()]
    param()
    return [pscustomobject]@{
        RunId               = $script:LogContexto.RunId
        CaminhoJsonl        = $script:LogContexto.CaminhoJsonl
        CaminhoTranscript   = $script:LogContexto.CaminhoTranscript
        CaminhoRelatorioDir = $script:LogContexto.CaminhoRelatorioDir
        DryRun              = $script:LogContexto.DryRun
        EntradasMemoria     = $script:LogContexto.EntradasMemoria.ToArray()
    }
}

function Write-LogEstruturado {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [ValidateSet('INFO', 'OK', 'SKIP', 'WARN', 'ERROR')]
        [string]$Nivel = 'INFO',

        [Parameter(Mandatory = $false)]
        [string]$Fase = 'CORE',

        [Parameter(Mandatory = $false)]
        [string]$Etapa = '-',

        [Parameter(Mandatory = $true)]
        [string]$Mensagem,

        [Parameter(Mandatory = $false)]
        [string]$HResult = '',

        [Parameter(Mandatory = $false)]
        [hashtable]$Dados = @{}
    )

    $entrada = [ordered]@{
        TimestampUtc = [System.DateTime]::UtcNow.ToString('o')
        RunId        = $script:LogContexto.RunId
        Nivel        = $Nivel
        Fase         = $Fase
        Etapa        = $Etapa
        Mensagem     = $Mensagem
        HResult      = $HResult
        Dados        = $Dados
    }

    $script:LogContexto.EntradasMemoria.Add([pscustomobject]$entrada)

    if (-not $script:LogContexto.DryRun -and $script:LogContexto.CaminhoJsonl) {
        try {
            $jsonLinha = ($entrada | ConvertTo-Json -Compress -Depth 6) + [System.Environment]::NewLine
            $utf8SemBom = New-Object System.Text.UTF8Encoding($false)
            [System.IO.File]::AppendAllText($script:LogContexto.CaminhoJsonl, $jsonLinha, $utf8SemBom)
        }
        catch {
            Write-Warning "Failed to append JSONL log entry: $($_.Exception.Message)"
        }
    }

    # In -Json or -Quiet mode, do not pollute stdout with human-readable lines
    if (-not $script:LogContexto.Quiet -and -not $script:LogContexto.ModoJson) {
        $prefixoHr = if ($HResult) { " [$HResult]" } else { '' }
        $linha = "[{0}] [{1}] [{2}/{3}] {4}{5}" -f $entrada.TimestampUtc, $Nivel, $Fase, $Etapa, $Mensagem, $prefixoHr
        $cor = switch ($Nivel) {
            'OK'    { 'Green' }
            'SKIP'  { 'DarkGray' }
            'WARN'  { 'Yellow' }
            'ERROR' { 'Red' }
            default { 'Gray' }
        }
        Write-Host $linha -ForegroundColor $cor
    }
}

function Get-EventosAppXRecentes {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [int]$Horas = 24
    )

    $prov = Get-ProvedorSistema
    try {
        return @(& $prov.GetEventosAppX -Horas $Horas)
    }
    catch {
        Write-LogEstruturado -Nivel 'WARN' -Fase 'F5' -Etapa 'CollectAppXLog' `
            -Mensagem "Unable to read Microsoft-Windows-AppXDeploymentServer/Operational: $($_.Exception.Message)" `
            -HResult (Get-HResultDeErro -Erro $_)
        return @()
    }
}
