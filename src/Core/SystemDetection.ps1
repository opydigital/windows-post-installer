#Requires -Version 5.1
<#
.SYNOPSIS
    Operating system detection via the Windows Registry (never by marketing name/Caption).
.DESCRIPTION
    Reads exclusively from HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion and checks
    the real state of the UWP layer (Microsoft.WindowsStore in -AllUsers and provisioning),
    selecting the operational branch by state + build.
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

    # Check actual Store state (decision axis = state + build)
    $storeAllUsers = @()
    $storeProvisioned = @()
    try {
        $storeAllUsers = @(& $prov.GetAppxAllUsers -Nome 'Microsoft.WindowsStore')
    }
    catch {
        Write-Verbose "Failed to query GetAppxAllUsers for Microsoft.WindowsStore: $($_.Exception.Message)"
    }
    try {
        $todosProv = @(& $prov.GetAppxProvisioned)
        $storeProvisioned = @($todosProv | Where-Object { $_.DisplayName -like '*WindowsStore*' })
    }
    catch {
        Write-Verbose "Failed to query GetAppxProvisioned for WindowsStore: $($_.Exception.Message)"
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
        # Consumer editions (19045 / 22631+): post-debloat, policy block, or en-001 regional install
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
