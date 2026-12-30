#Requires -Version 5.1
<#
.SYNOPSIS
    Detecção de sistema operacional via Registro (nunca por nome comercial/Caption).
.DESCRIPTION
    Lê exclusivamente HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion e avalia o
    estado real da camada UWP (Microsoft.WindowsStore em -AllUsers e provisionamento),
    determinando o ramo operacional por estado + build.
#>

function Get-InfoSistema {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Manifesto
    )

    $prov = Get-ProvedorSistema
    $chaveCv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'

    $editionIdObj = & $prov.GetRegistroValor -Caminho $chaveCv -Nome 'EditionID'
    $buildObj = & $prov.GetRegistroValor -Caminho $chaveCv -Nome 'CurrentBuild'
    $ubrObj = & $prov.GetRegistroValor -Caminho $chaveCv -Nome 'UBR'
    $displayVerObj = & $prov.GetRegistroValor -Caminho $chaveCv -Nome 'DisplayVersion'
    $installTypeObj = & $prov.GetRegistroValor -Caminho $chaveCv -Nome 'InstallationType'

    $editionId = if ($editionIdObj) { [string]$editionIdObj.Valor } else { '' }
    $currentBuild = if ($buildObj) { [int]$buildObj.Valor } else { 0 }
    $ubr = if ($ubrObj) { [int]$ubrObj.Valor } else { 0 }
    $displayVersion = if ($displayVerObj) { [string]$displayVerObj.Valor } else { '' }
    $installationType = if ($installTypeObj) { [string]$installTypeObj.Valor } else { 'Client' }

    $edicaoN = ($editionId -match 'N$')
    $arquitetura = & $prov.GetArquiteturaSO
    $isLtsc = ($editionId -match 'EnterpriseS') -or (@($Manifesto.systemRules.ltscBuilds) -contains $currentBuild -and $editionId -match 'IoTEnterpriseS|EnterpriseS')
    $buildMin = [int]$Manifesto.systemRules.minimumSupportedBuild
    $buildSuportado = ($currentBuild -ge $buildMin) -and (@($Manifesto.systemRules.unsupportedBuilds) -notcontains $currentBuild)

    # Verifica estado real da Store (eixo de decisão = estado + build)
    $storeAllUsers = @()
    $storeProvisioned = @()
    try {
        $storeAllUsers = @(& $prov.GetAppxAllUsers -Nome 'Microsoft.WindowsStore')
    }
    catch {
        Write-Verbose "Falha ao consultar GetAppxAllUsers para Microsoft.WindowsStore: $($_.Exception.Message)"
    }
    try {
        $todosProv = @(& $prov.GetAppxProvisioned)
        $storeProvisioned = @($todosProv | Where-Object { $_.DisplayName -like '*WindowsStore*' })
    }
    catch {
        Write-Verbose "Falha ao consultar GetAppxProvisioned para WindowsStore: $($_.Exception.Message)"
    }

    $storeRegistradaOk = (@($storeAllUsers | Where-Object { $_.Status -eq 'Ok' -or [string]::IsNullOrWhiteSpace($_.Status) }).Count -gt 0)
    $storeProvisionada = ($storeProvisioned.Count -gt 0)
    $storePresenteEmDisco = ($storeAllUsers.Count -gt 0)

    $ramoUwp = 'NaoSuportado'
    if (-not $buildSuportado) {
        $ramoUwp = 'NaoSuportado'
    }
    elseif ($storeRegistradaOk -and $storeProvisionada) {
        $ramoUwp = 'JaSatisfeito'
    }
    elseif ($isLtsc) {
        $ramoUwp = 'ProvisionarLTSC'
    }
    else {
        # Consumer (19045 / 22631+): pós-debloat, política ou regional "Inglês (Mundo)" (en-001)
        $ramoUwp = 'ReparoConsumer'
    }

    return [pscustomobject]@{
        EditionID            = $editionId
        CurrentBuild         = $currentBuild
        UBR                  = $ubr
        DisplayVersion       = $displayVersion
        InstallationType     = $installationType
        EdicaoN              = $edicaoN
        Arquitetura          = $arquitetura
        IsLtsc               = $isLtsc
        BuildSuportado       = $buildSuportado
        StoreRegistradaOk    = $storeRegistradaOk
        StoreProvisionada    = $storeProvisionada
        StorePresenteEmDisco = $storePresenteEmDisco
        StorePacotes         = $storeAllUsers
        StoreProvisionados   = $storeProvisioned
        RamoUwp              = $ramoUwp
        EhAdmin              = [bool](& $prov.TestAdmin)
        EhSystem             = [bool](& $prov.TestSystem)
        SessionId            = [int](& $prov.GetSessionId)
        EmDominio            = [bool](& $prov.TestDominio)
    }
}
