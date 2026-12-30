#Requires -Version 5.1
<#
.SYNOPSIS
    Atomic step contract: detect -> act -> verify -> log.
.DESCRIPTION
    Enforces idempotency, complete exception isolation, side-effect-free -DryRun support,
    independent post-action verification, and locale-invariant HRESULT extraction.
#>

function Get-HResultDeErro {
    <#
    .SYNOPSIS
        Extracts the first hexadecimal 0xXXXXXXXX code from an exception chain (locale-invariant).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        $Erro
    )

    if ($null -eq $Erro) {
        return ''
    }

    $exc = $null
    if ($Erro -is [System.Management.Automation.ErrorRecord]) {
        $exc = $Erro.Exception
        # Also inspect ErrorDetails.Message (common in AppX cmdlets)
        if ($Erro.ErrorDetails -and $Erro.ErrorDetails.Message -match '0x[0-9A-Fa-f]{8}') {
            return ('0x' + $Matches[0].Substring(2).ToUpperInvariant())
        }
    }
    elseif ($Erro -is [System.Exception]) {
        $exc = $Erro
    }
    else {
        $texto = [string]$Erro
        if ($texto -match '0x[0-9A-Fa-f]{8}') {
            return ('0x' + $Matches[0].Substring(2).ToUpperInvariant())
        }
        return ''
    }

    # Prefer explicit HRESULT embedded in message text (e.g. "HRESULT: 0x80073CF9")
    $atual = $exc
    while ($null -ne $atual) {
        $msg = [string]$atual.Message
        if ($msg -match '0x[0-9A-Fa-f]{8}') {
            return ('0x' + $Matches[0].Substring(2).ToUpperInvariant())
        }
        $atual = $atual.InnerException
    }

    # Fallback to native exception HResult property
    $atual = $exc
    while ($null -ne $atual) {
        if ($atual.HResult -ne 0) {
            return ('0x{0:X8}' -f ($atual.HResult -band 0xFFFFFFFFL))
        }
        $atual = $atual.InnerException
    }

    return ''
}

function New-ResultadoEtapa {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Fase,

        [Parameter(Mandatory = $true)]
        [string]$Etapa,

        [Parameter(Mandatory = $true)]
        [ValidateSet('Concluido', 'JaSatisfeito', 'SimuladoDryRun', 'ReinicioNecessario', 'ParcialAviso', 'Falha')]
        [string]$Status,

        [Parameter(Mandatory = $false)]
        [string]$AcaoTomada = '',

        [Parameter(Mandatory = $false)]
        [string]$VersaoAntes = '',

        [Parameter(Mandatory = $false)]
        [string]$VersaoDepois = '',

        [Parameter(Mandatory = $false)]
        [string]$HResult = '',

        [Parameter(Mandatory = $false)]
        [int]$CodigoSaida = 0,

        [Parameter(Mandatory = $false)]
        [long]$DuracaoMs = 0,

        [Parameter(Mandatory = $false)]
        [string]$Detalhes = '',

        [Parameter(Mandatory = $false)]
        [hashtable]$Dados = @{}
    )

    return [pscustomobject]@{
        Fase         = $Fase
        Etapa        = $Etapa
        Status       = $Status
        AcaoTomada   = $AcaoTomada
        VersaoAntes  = $VersaoAntes
        VersaoDepois = $VersaoDepois
        HResult      = $HResult
        CodigoSaida  = $CodigoSaida
        DuracaoMs    = $DuracaoMs
        Detalhes     = $Detalhes
        Dados        = $Dados
        TimestampUtc = [System.DateTime]::UtcNow.ToString('o')
    }
}

$script:FiltroOnlyEtapas = @()
$script:FiltroSkipEtapas = @()

function Set-FiltroEtapas {
    [CmdletBinding()]
    param(
        [string[]]$Only = @(),
        [string[]]$Skip = @()
    )
    $script:FiltroOnlyEtapas = @($Only | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    $script:FiltroSkipEtapas = @($Skip | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
}

function Invoke-Etapa {
    <#
    .SYNOPSIS
        Executes an atomic step using the detect -> act -> verify -> log contract.
    .DESCRIPTION
        Never throws outside the step; always returns a standardized result object.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Fase,

        [Parameter(Mandatory = $true)]
        [string]$Etapa,

        [Parameter(Mandatory = $true)]
        [scriptblock]$Detectar,

        [Parameter(Mandatory = $true)]
        [scriptblock]$Agir,

        [Parameter(Mandatory = $true)]
        [scriptblock]$Verificar,

        [Parameter(Mandatory = $false)]
        [switch]$DryRun,

        [Parameter(Mandatory = $false)]
        [string]$DescricaoAcao = ''
    )

    if ($Fase -ne 'F0') {
        if ($script:FiltroSkipEtapas.Count -gt 0 -and ($script:FiltroSkipEtapas -contains $Etapa -or $script:FiltroSkipEtapas -contains $Fase)) {
            return New-ResultadoEtapa -Fase $Fase -Etapa $Etapa -Status 'JaSatisfeito' -CodigoSaida 1 `
                -AcaoTomada 'Skipped via -Skip' -Detalhes 'Step skipped by -Skip parameter.'
        }
        if ($script:FiltroOnlyEtapas.Count -gt 0 -and -not ($script:FiltroOnlyEtapas -contains $Etapa -or $script:FiltroOnlyEtapas -contains $Fase)) {
            return New-ResultadoEtapa -Fase $Fase -Etapa $Etapa -Status 'JaSatisfeito' -CodigoSaida 1 `
                -AcaoTomada 'Skipped via -Only' -Detalhes 'Step is outside the scope of -Only parameter.'
        }
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $versaoAntes = ''
    $versaoDepois = ''
    $acaoTomada = ''
    $hresult = ''
    $detalhes = ''
    $dadosExtra = @{}
    $status = 'Falha'
    $codigoSaida = 7

    try {
        # 1. DETECT
        $det = & $Detectar
        if ($null -eq $det) {
            throw "Detect block for step '$Etapa' returned null."
        }
        if ($det.PSObject.Properties['Versao']) { $versaoAntes = [string]$det.Versao }
        if ($det.PSObject.Properties['Detalhes']) { $detalhes = [string]$det.Detalhes }
        if ($det.PSObject.Properties['Dados'] -and $det.Dados -is [hashtable]) { $dadosExtra = $det.Dados }

        if ($det.PSObject.Properties['ErroFatal'] -and [bool]$det.ErroFatal) {
            $status = 'Falha'
            $codigoSaida = if ($det.PSObject.Properties['CodigoSaida']) { [int]$det.CodigoSaida } else { 7 }
            $hresult = if ($det.PSObject.Properties['HResult']) { [string]$det.HResult } else { '' }
            $acaoTomada = 'Aborted during detection'
        }
        elseif ([bool]$det.Satisfeito) {
            $status = 'JaSatisfeito'
            $codigoSaida = 1
            $versaoDepois = $versaoAntes
            $acaoTomada = 'None (already satisfied)'
            if (-not $detalhes) { $detalhes = 'Condition was already met before action.' }
        }
        elseif ($DryRun) {
            # Dry run simulation with zero side effects
            $status = 'SimuladoDryRun'
            $codigoSaida = 0
            $versaoDepois = $versaoAntes
            $acaoPlanejada = if ($det.PSObject.Properties['AcaoPlanejada'] -and $det.AcaoPlanejada) {
                [string]$det.AcaoPlanejada
            }
            elseif ($DescricaoAcao) {
                $DescricaoAcao
            }
            else {
                "Execute $Etapa"
            }
            $acaoTomada = "DryRun: $acaoPlanejada"
            if (-not $detalhes) { $detalhes = 'Simulation completed with no system changes.' }
        }
        else {
            # 2. ACT
            $resAcao = & $Agir $det
            if ($null -ne $resAcao) {
                if ($resAcao.PSObject.Properties['AcaoTomada']) { $acaoTomada = [string]$resAcao.AcaoTomada }
                if ($resAcao.PSObject.Properties['HResult'] -and $resAcao.HResult) { $hresult = [string]$resAcao.HResult }
                if ($resAcao.PSObject.Properties['Detalhes'] -and $resAcao.Detalhes) { $detalhes = [string]$resAcao.Detalhes }
                if ($resAcao.PSObject.Properties['Dados'] -and $resAcao.Dados -is [hashtable]) {
                    foreach ($k in $resAcao.Dados.Keys) { $dadosExtra[$k] = $resAcao.Dados[$k] }
                }
            }

            $statusAcao = if ($null -ne $resAcao -and $resAcao.PSObject.Properties['Status']) { [string]$resAcao.Status } else { 'Concluido' }
            $codigoAcao = if ($null -ne $resAcao -and $resAcao.PSObject.Properties['CodigoSaida']) { [int]$resAcao.CodigoSaida } else { 0 }

            if ($statusAcao -eq 'ReinicioNecessario' -or $codigoAcao -eq 9) {
                $status = 'ReinicioNecessario'
                $codigoSaida = 9
                $versaoDepois = $versaoAntes
            }
            elseif ($statusAcao -eq 'Falha') {
                $status = 'Falha'
                $codigoSaida = if ($codigoAcao -gt 0) { $codigoAcao } else { 7 }
                $versaoDepois = $versaoAntes
            }
            elseif ($statusAcao -eq 'ParcialAviso') {
                # 3. VERIFY even on partial warning to record actual state
                $ver = & $Verificar $det $resAcao
                if ($ver -and $ver.PSObject.Properties['Versao']) { $versaoDepois = [string]$ver.Versao }
                if ($ver -and $ver.PSObject.Properties['Detalhes'] -and $ver.Detalhes) {
                    $detalhes = ($detalhes + ' | ' + [string]$ver.Detalhes).Trim(' ', '|')
                }
                if ($ver -and $ver.PSObject.Properties['Dados'] -and $ver.Dados -is [hashtable]) {
                    foreach ($k in $ver.Dados.Keys) { $dadosExtra[$k] = $ver.Dados[$k] }
                }
                $status = 'ParcialAviso'
                $codigoSaida = if ($codigoAcao -eq 10 -or $codigoAcao -eq 0) { 10 } else { $codigoAcao }
            }
            else {
                # 3. VERIFY (independent of installer exit code)
                $ver = & $Verificar $det $resAcao
                if ($null -eq $ver) {
                    throw "Verify block for step '$Etapa' returned null."
                }
                if ($ver.PSObject.Properties['Versao']) { $versaoDepois = [string]$ver.Versao }
                if ($ver.PSObject.Properties['HResult'] -and $ver.HResult) { $hresult = [string]$ver.HResult }
                if ($ver.PSObject.Properties['Dados'] -and $ver.Dados -is [hashtable]) {
                    foreach ($k in $ver.Dados.Keys) { $dadosExtra[$k] = $ver.Dados[$k] }
                }

                if ([bool]$ver.Satisfeito) {
                    if ($ver.PSObject.Properties['Parcial'] -and [bool]$ver.Parcial) {
                        $status = 'ParcialAviso'
                        $codigoSaida = 10
                    }
                    else {
                        $status = 'Concluido'
                        $codigoSaida = 0
                    }
                    if ($ver.PSObject.Properties['Detalhes'] -and $ver.Detalhes) { $detalhes = [string]$ver.Detalhes }
                }
                else {
                    $status = 'Falha'
                    $codigoSaida = if ($ver.PSObject.Properties['CodigoSaida'] -and [int]$ver.CodigoSaida -gt 0) { [int]$ver.CodigoSaida } else { 7 }
                    $detalhes = if ($ver.PSObject.Properties['Detalhes'] -and $ver.Detalhes) { [string]$ver.Detalhes } else { 'Independent post-action verification failed.' }
                }
            }
        }
    }
    catch {
        $status = 'Falha'
        $hresult = Get-HResultDeErro -Erro $_
        if ($codigoSaida -eq 0 -or $codigoSaida -eq 1) {
            $codigoSaida = 7
        }
        $detalhes = "Isolated exception in step '$Etapa': $($_.Exception.Message)"
        if (-not $acaoTomada) { $acaoTomada = 'Interrupted by exception' }
        $versaoDepois = $versaoAntes
    }
    finally {
        $sw.Stop()
    }

    # 4. LOG
    $resultado = New-ResultadoEtapa `
        -Fase $Fase `
        -Etapa $Etapa `
        -Status $status `
        -AcaoTomada $acaoTomada `
        -VersaoAntes $versaoAntes `
        -VersaoDepois $versaoDepois `
        -HResult $hresult `
        -CodigoSaida $codigoSaida `
        -DuracaoMs $sw.ElapsedMilliseconds `
        -Detalhes $detalhes `
        -Dados $dadosExtra

    $nivelLog = switch ($status) {
        'Concluido'          { 'OK' }
        'JaSatisfeito'       { 'SKIP' }
        'SimuladoDryRun'     { 'INFO' }
        'ReinicioNecessario' { 'WARN' }
        'ParcialAviso'       { 'WARN' }
        default              { 'ERROR' }
    }

    Write-LogEstruturado -Nivel $nivelLog -Fase $Fase -Etapa $Etapa `
        -Mensagem ("{0} | Action: {1} | {2}" -f $status, $acaoTomada, $detalhes) `
        -HResult $hresult `
        -Dados @{
            Status       = $status
            CodigoSaida  = $codigoSaida
            VersaoAntes  = $versaoAntes
            VersaoDepois = $versaoDepois
            DuracaoMs    = $sw.ElapsedMilliseconds
        }

    return $resultado
}
