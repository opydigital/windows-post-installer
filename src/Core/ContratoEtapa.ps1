#Requires -Version 5.1
<#
.SYNOPSIS
    Contrato atômico de etapa: detectar -> agir -> verificar -> registrar.
.DESCRIPTION
    Garante idempotência, isolamento total de exceções, suporte a -DryRun sem efeito colateral,
    verificação independente do exit code do instalador e extração de HRESULT invariante ao idioma.
#>

function Get-HResultDeErro {
    <#
    .SYNOPSIS
        Extrai o primeiro código hexadecimal 0xXXXXXXXX da cadeia de exceção (invariante ao idioma).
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
        # Verifica também o ErrorDetails.Message (comum em cmdlets AppX)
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

    # Prioriza o HRESULT presente no texto da mensagem (ex.: "HRESULT: 0x80073CF9")
    $atual = $exc
    while ($null -ne $atual) {
        $msg = [string]$atual.Message
        if ($msg -match '0x[0-9A-Fa-f]{8}') {
            return ('0x' + $Matches[0].Substring(2).ToUpperInvariant())
        }
        $atual = $atual.InnerException
    }

    # Fallback para o HResult nativo da exceção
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
        Executa uma etapa atômica segundo o contrato detectar -> agir -> verificar -> registrar.
    .DESCRIPTION
        Nunca lança exceção para fora da etapa. Retorna sempre um objeto padronizado de resultado.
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
                -AcaoTomada 'Ignorada via -Skip' -Detalhes "Etapa ignorada pelo parâmetro -Skip."
        }
        if ($script:FiltroOnlyEtapas.Count -gt 0 -and -not ($script:FiltroOnlyEtapas -contains $Etapa -or $script:FiltroOnlyEtapas -contains $Fase)) {
            return New-ResultadoEtapa -Fase $Fase -Etapa $Etapa -Status 'JaSatisfeito' -CodigoSaida 1 `
                -AcaoTomada 'Ignorada via -Only' -Detalhes "Etapa fora do escopo do parâmetro -Only."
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
        # 1. DETECTAR
        $det = & $Detectar
        if ($null -eq $det) {
            throw "O bloco Detectar da etapa '$Etapa' retornou nulo."
        }
        if ($det.PSObject.Properties['Versao']) { $versaoAntes = [string]$det.Versao }
        if ($det.PSObject.Properties['Detalhes']) { $detalhes = [string]$det.Detalhes }
        if ($det.PSObject.Properties['Dados'] -and $det.Dados -is [hashtable]) { $dadosExtra = $det.Dados }

        if ($det.PSObject.Properties['ErroFatal'] -and [bool]$det.ErroFatal) {
            $status = 'Falha'
            $codigoSaida = if ($det.PSObject.Properties['CodigoSaida']) { [int]$det.CodigoSaida } else { 7 }
            $hresult = if ($det.PSObject.Properties['HResult']) { [string]$det.HResult } else { '' }
            $acaoTomada = 'Abortado na detecção'
        }
        elseif ([bool]$det.Satisfeito) {
            $status = 'JaSatisfeito'
            $codigoSaida = 1
            $versaoDepois = $versaoAntes
            $acaoTomada = 'Nenhuma (estado já satisfeito)'
            if (-not $detalhes) { $detalhes = 'Condição já atendida antes da ação.' }
        }
        elseif ($DryRun) {
            # Simulação sem nenhum efeito colateral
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
                "Executar $Etapa"
            }
            $acaoTomada = "DryRun: $acaoPlanejada"
            if (-not $detalhes) { $detalhes = 'Simulação concluída sem alterações no sistema.' }
        }
        else {
            # 2. AGIR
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
                # 3. VERIFICAR mesmo em aviso parcial para registrar estado real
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
                # 3. VERIFICAR (independente da ação; não confia no exit do instalador)
                $ver = & $Verificar $det $resAcao
                if ($null -eq $ver) {
                    throw "O bloco Verificar da etapa '$Etapa' retornou nulo."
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
                    $detalhes = if ($ver.PSObject.Properties['Detalhes'] -and $ver.Detalhes) { [string]$ver.Detalhes } else { 'Verificação independente pós-ação falhou.' }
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
        $detalhes = "Exceção isolada na etapa '$Etapa': $($_.Exception.Message)"
        if (-not $acaoTomada) { $acaoTomada = 'Interrompido por exceção' }
        $versaoDepois = $versaoAntes
    }
    finally {
        $sw.Stop()
    }

    # 4. REGISTRAR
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
        -Mensagem ("{0} | Ação: {1} | {2}" -f $status, $acaoTomada, $detalhes) `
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
