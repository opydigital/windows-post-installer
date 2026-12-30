#Requires -Version 5.1
<#
.SYNOPSIS
    Canonical exit code table (0 to 10) and upstream exit code mapping.
.DESCRIPTION
    Defines the official exit codes for the Windows LTSC bootstrap (Section 3,
    including amendment C4 for code 7) and maps exit codes from
    Softhe/Store-LTSC v1.1.3 (gap 7.1). Descriptions respect the active runtime
    language from Localization.ps1 (en-US default, pt-BR selectable).
#>

function Get-DescricaoCodigoSaida {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$Codigo
    )

    if ($Codigo -ge 0 -and $Codigo -le 10) {
        if (Get-Command -Name 'Get-LocalizedText' -ErrorAction SilentlyContinue) {
            return (Get-LocalizedText -Key "ExitCode_$Codigo")
        }
    }

    if (Get-Command -Name 'Get-LocalizedText' -ErrorAction SilentlyContinue) {
        return (Get-LocalizedText -Key 'ExitCode_Unknown' -Args @($Codigo))
    }
    return "Unknown exit code ($Codigo)"
}

function Get-ExitCodeDescription {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$Code
    )

    return (Get-DescricaoCodigoSaida -Codigo $Code)
}

function ConvertFrom-StoreLtscExitCode {
    <#
    .SYNOPSIS
        Translates Softhe/Store-LTSC v1.1.3 exit codes to the canonical 0..10 table.
    .DESCRIPTION
        Mapping audited against install.ps1 v1.1.3 (commit 44b5a53):
          0 -> 0 (or 1 when NenhumaAlteracao = $true)
          1 -> 3 (Missing administrator privileges)
          2 -> 2 (Unsupported build < 19041)
          3 -> 6 (PowerShell not in FullLanguage / blocking policy)
          4 -> 5 (when ErroIntegridade = $true) or 7 (invalid AppX package/dependency)
          5 -> 10 (Partial failure, repair pending)
          6 -> 7 (Store registration failure or Session 0 denial)
          7 -> 7 (Fatal/internal error logged with context)
          8 -> 5 (when ErroIntegridade = $true) or 4 (network/download/disk failure)
          9 -> 9 (when ReinicioPendente = $true) or 6 (AppXSvc/StateRepository disabled)
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$CodigoStoreLtsc,

        [Parameter(Mandatory = $false)]
        [hashtable]$Contexto = @{}
    )

    $noChanges = [bool]($Contexto['NenhumaAlteracao'])
    $integrityError = [bool]($Contexto['ErroIntegridade'])
    $rebootPending = [bool]($Contexto['ReinicioPendente'])

    $canonicalCode = 7
    $reason = ''

    switch ($CodigoStoreLtsc) {
        0 {
            if ($noChanges) {
                $canonicalCode = 1
                $reason = 'Store-LTSC returned 0 with no changes required.'
            }
            else {
                $canonicalCode = 0
                $reason = 'Store-LTSC completed successfully.'
            }
        }
        1 {
            $canonicalCode = 3
            $reason = 'Store-LTSC required administrator privileges.'
        }
        2 {
            $canonicalCode = 2
            $reason = 'Store-LTSC detected a build older than 19041.'
        }
        3 {
            $canonicalCode = 6
            $reason = 'Store-LTSC detected PowerShell outside FullLanguage mode (policy restriction).'
        }
        4 {
            if ($integrityError) {
                $canonicalCode = 5
                $reason = 'Store-LTSC rejected offline package manifest, hash, or signature.'
            }
            else {
                $canonicalCode = 7
                $reason = 'Store-LTSC detected a missing or incompatible AppX package or dependency.'
            }
        }
        5 {
            $canonicalCode = 10
            $reason = 'Store-LTSC installed the Store, but reported partial failure on a companion app, provisioning, or winget.'
        }
        6 {
            $canonicalCode = 7
            $reason = 'Store-LTSC failed to register Microsoft Store or was denied in Session 0.'
        }
        7 {
            $canonicalCode = 7
            $reason = 'Store-LTSC exited due to an internal error, invalid argument, or inaccessible drive.'
        }
        8 {
            if ($integrityError) {
                $canonicalCode = 5
                $reason = 'Store-LTSC failed hash or signature verification during download.'
            }
            else {
                $canonicalCode = 4
                $reason = 'Store-LTSC failed query, download, or disk space verification.'
            }
        }
        9 {
            if ($rebootPending) {
                $canonicalCode = 9
                $reason = 'Store-LTSC re-enabled a service via registry; reboot required to apply.'
            }
            else {
                $canonicalCode = 6
                $reason = 'Store-LTSC blocked: AppXSvc or StateRepository is disabled or missing.'
            }
        }
        default {
            $canonicalCode = 7
            $reason = "Store-LTSC returned an unmapped exit code ($CodigoStoreLtsc)."
        }
    }

    return [pscustomobject]@{
        CodigoSaida      = $canonicalCode
        CodigoOrigem     = $CodigoStoreLtsc
        UpstreamExitCode = $CodigoStoreLtsc
        Origem           = 'Softhe/Store-LTSC v1.1.3'
        Descricao        = Get-DescricaoCodigoSaida -Codigo $canonicalCode
        Motivo           = $reason
    }
}

function Select-CodigoSaidaAgregado {
    <#
    .SYNOPSIS
        Computes the global exit code from the list of step results.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$Resultados
    )

    if (-not $Resultados -or $Resultados.Count -eq 0) {
        return 1
    }

    foreach ($r in $Resultados) {
        if ($r.Status -eq 'ReinicioNecessario' -or $r.CodigoSaida -eq 9) {
            return 9
        }
    }

    # Blocking error priority: honor the first critical code found (2..8)
    foreach ($r in $Resultados) {
        if ($r.Status -eq 'Falha' -and $r.CodigoSaida -ge 2 -and $r.CodigoSaida -le 8) {
            return [int]$r.CodigoSaida
        }
    }

    foreach ($r in $Resultados) {
        if ($r.Status -eq 'ParcialAviso' -or $r.CodigoSaida -eq 10) {
            return 10
        }
    }

    $didAction = $false
    foreach ($r in $Resultados) {
        if ($r.Status -eq 'Concluido' -or $r.Status -eq 'SimuladoDryRun' -or $r.CodigoSaida -eq 0) {
            $didAction = $true
            break
        }
    }

    if ($didAction) {
        return 0
    }
    return 1
}
