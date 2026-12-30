#Requires -Version 5.1
<#
.SYNOPSIS
    Utilitário Authenticode para assinar os módulos PowerShell (.ps1/.psm1) do repositório.
.DESCRIPTION
    Permite assinar todos os scripts com certificado Code Signing corporativo (por thumbprint)
    ou criar certificado autoassinado de laboratório para uso com ExecutionPolicy RemoteSigned/AllSigned,
    evitando relaxamento da política de execução do PowerShell (Seção 8).
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$Thumbprint = '',

    [Parameter(Mandatory = $false)]
    [string]$TimestampServer = 'http://timestamp.digicert.com',

    [Parameter(Mandatory = $false)]
    [switch]$GerarCertificadoLaboratorio,

    [Parameter(Mandatory = $false)]
    [string]$NomeCertificadoLab = 'CN=WindowsPostInstaller Local Code Signing',

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$raiz = Split-Path -Parent $PSScriptRoot

$certificado = $null
if ($GerarCertificadoLaboratorio) {
    if ($DryRun) {
        Write-Host "DryRun: geraria certificado Code Signing '$NomeCertificadoLab' em Cert:\CurrentUser\My."
    }
    else {
        $certificado = New-SelfSignedCertificate `
            -Type CodeSigningCert `
            -Subject $NomeCertificadoLab `
            -CertStoreLocation 'Cert:\CurrentUser\My' `
            -NotAfter (Get-Date).AddYears(2)
        Write-Host "Certificado de laboratório criado: $($certificado.Thumbprint)"
    }
}
elseif (-not [string]::IsNullOrWhiteSpace($Thumbprint)) {
    $certificado = Get-ChildItem -Path 'Cert:\CurrentUser\My', 'Cert:\LocalMachine\My' -CodeSigningCert -ErrorAction SilentlyContinue |
        Where-Object { $_.Thumbprint -eq $Thumbprint } |
        Select-Object -First 1
    if (-not $certificado) {
        throw "Certificado Code Signing com thumbprint '$Thumbprint' não encontrado."
    }
}
else {
    throw 'Informe -Thumbprint <HEX> ou -GerarCertificadoLaboratorio.'
}

$alvos = @(Get-ChildItem -LiteralPath $raiz -Include '*.ps1', '*.psm1' -Recurse -File)
$assinados = 0
foreach ($arq in $alvos) {
    if ($DryRun) {
        Write-Host "DryRun: assinaria $($arq.FullName)"
        continue
    }
    $paramsAss = @{
        FilePath    = $arq.FullName
        Certificate = $certificado
        HashAlgorithm = 'SHA256'
        ErrorAction = 'Stop'
    }
    if (-not $GerarCertificadoLaboratorio -and $TimestampServer) {
        $paramsAss['TimestampServer'] = $TimestampServer
    }
    $res = Set-AuthenticodeSignature @paramsAss
    if ($res.Status -ne 'Valid' -and -not $GerarCertificadoLaboratorio) {
        throw "Falha ao assinar $($arq.FullName): Status=$($res.Status) ($($res.StatusMessage))"
    }
    Write-Host "Assinado: $($arq.FullName) [$($res.Status)]"
    $assinados++
}

Write-Host "Concluído: $assinados arquivo(s) processado(s)."
