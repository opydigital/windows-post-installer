#Requires -Version 5.1
<#
.SYNOPSIS
    Controlled adapter for the Softhe/Store-LTSC v1.1.3 base repository.
.DESCRIPTION
    Valida host pinado, tag pinada e SHA-256 congelado no manifesto antes de invocar install.ps1,
    and maps upstream exit codes (0..9) while preserving UpstreamExitCode in the JSONL log (7.1/C4).
#>

function Invoke-AdaptadorStoreLtsc {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Manifesto,

        [Parameter(Mandatory = $false)]
        [switch]$Offline,

        [Parameter(Mandatory = $false)]
        [string]$Source = '',

        [Parameter(Mandatory = $false)]
        [switch]$FixServices,

        [Parameter(Mandatory = $false)]
        [string]$LogDir = '',

        [Parameter(Mandatory = $false)]
        [string]$DiretorioCache = '',

        [Parameter(Mandatory = $false)]
        [pscustomobject]$Estado = $null
    )

    $prov = Get-ProvedorSistema
    $meta = $Manifesto.storeLtscBase

    if ([string]::IsNullOrWhiteSpace($DiretorioCache)) {
        $tmpBase = & $prov.GetTempPath
        $DiretorioCache = [System.IO.Path]::Combine($tmpBase, 'WPI-StoreLtsc')
    }

    $scriptPath = [System.IO.Path]::Combine($DiretorioCache, [string]$meta.fileName)
    $sigPolicy = if ($meta.signaturePolicy) { [string]$meta.signaturePolicy } else { 'sha256-only' }

    if ($Offline) {
        $candOffline = [System.IO.Path]::Combine($Source, 'tools', [string]$meta.fileName)
        if (-not (& $prov.TestArquivoExiste -Path $candOffline)) {
            return [pscustomobject]@{
                Sucesso          = $false
                CodigoSaida      = 4
                UpstreamExitCode = -1
                Detalhes         = "Offline Store-LTSC script not found: $candOffline"
            }
        }
        $check = Test-IntegridadeArtefato -Caminho $candOffline -HashEsperado ([string]$meta.sha256) -SignaturePolicy $sigPolicy -ExigirAuthenticode ([bool]$meta.requireAuthenticode)
        if (-not $check.Valido) {
            return [pscustomobject]@{
                Sucesso          = $false
                CodigoSaida      = 5
                UpstreamExitCode = -1
                Detalhes         = "Offline Store-LTSC failed hash verification: $($check.Motivo)"
            }
        }
        Invoke-RemoverMotwPosHash -Caminho $candOffline -HashValidado $check.HashObtido -Estado $Estado
        $scriptPath = $candOffline
    }
    else {
        $dl = Invoke-DownloadVerificado `
            -Uri ([string]$meta.url) `
            -Destino $scriptPath `
            -HashEsperado ([string]$meta.sha256) `
            -SignaturePolicy $sigPolicy `
            -ExigirAuthenticode ([bool]$meta.requireAuthenticode) `
            -PinnedHost ([string]$meta.pinnedHost) `
            -AllowedHosts @($meta.allowedHosts) `
            -Estado $Estado
        if (-not $dl.Sucesso) {
            return [pscustomobject]@{
                Sucesso          = $false
                CodigoSaida      = $dl.CodigoSaida
                UpstreamExitCode = -1
                Detalhes         = $dl.Motivo
            }
        }
    }

    if ($null -ne $Estado) {
        Add-ExcecaoAssinaturaEstado -Estado $Estado `
            -Artefato ([string]$meta.fileName) `
            -Versao ([string]$meta.version) `
            -SignaturePolicy $sigPolicy `
            -Sha256 ([string]$meta.sha256) `
            -Motivo ([string]$meta.authenticodeExceptionReason)
    }

    $argsPs = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', $scriptPath)
    if ($Offline) {
        $storeDir = [System.IO.Path]::Combine($Source, 'store')
        $argsPs += @('-Source', 'Local', '-WorkDir', $storeDir)
    }
    else {
        $argsPs += @('-Source', 'Online')
    }
    if ($FixServices) {
        $argsPs += '-FixServices'
    }
    if ($LogDir) {
        $argsPs += @('-LogDir', $LogDir)
    }

    $exec = & $prov.InvokeComandoExterno -Arquivo 'powershell.exe' -Argumentos $argsPs -TimeoutSegundos 1800
    $saidaCombinada = ($exec.StdOut + ' ' + $exec.StdErr)

    $contexto = @{
        ErroIntegridade  = ($saidaCombinada -match 'hash|signature|tamper|assinatura|digest')
        ReinicioPendente = ($saidaCombinada -match 'restart Windows|reiniciar')
        NenhumaAlteracao = ($saidaCombinada -match 'already installed' -and $saidaCombinada -notmatch 'Installed:')
    }
    $mapeado = ConvertFrom-StoreLtscExitCode -CodigoStoreLtsc ([int]$exec.ExitCode) -Contexto $contexto

    Write-LogEstruturado -Nivel 'INFO' -Fase 'F1' -Etapa 'StoreLtscAdapter' `
        -Mensagem $mapeado.Motivo `
        -Dados @{ UpstreamExitCode = $mapeado.UpstreamExitCode; CodigoSaida = $mapeado.CodigoSaida }

    return [pscustomobject]@{
        Sucesso          = ($mapeado.CodigoSaida -in @(0, 1))
        CodigoSaida      = $mapeado.CodigoSaida
        UpstreamExitCode = $mapeado.UpstreamExitCode
        Detalhes         = "$($mapeado.Motivo) (UpstreamExitCode=$($exec.ExitCode))"
    }
}
