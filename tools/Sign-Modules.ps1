#Requires -Version 5.1
<#
.SYNOPSIS
    Authenticode signing utility for PowerShell modules (.ps1/.psm1) in this repository.
.DESCRIPTION
    Signs all repository scripts with an enterprise Code Signing certificate (by thumbprint)
    or generates a self-signed lab certificate for RemoteSigned/AllSigned environments
    without relaxing PowerShell execution policy (Section 8).
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$Thumbprint = '',

    [Parameter(Mandatory = $false)]
    [string]$TimestampServer = 'http://timestamp.digicert.com',

    [Parameter(Mandatory = $false)]
    [switch]$NewLabCertificate,

    [Parameter(Mandatory = $false)]
    [string]$LabCertificateSubject = 'CN=WindowsPostInstaller Local Code Signing',

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot

$certificate = $null
if ($NewLabCertificate) {
    if ($DryRun) {
        Write-Host "DryRun: would generate Code Signing certificate '$LabCertificateSubject' in Cert:\CurrentUser\My."
    }
    else {
        $certificate = New-SelfSignedCertificate `
            -Type CodeSigningCert `
            -Subject $LabCertificateSubject `
            -CertStoreLocation 'Cert:\CurrentUser\My' `
            -NotAfter (Get-Date).AddYears(2)
        Write-Host "Lab certificate created: $($certificate.Thumbprint)"
    }
}
elseif (-not [string]::IsNullOrWhiteSpace($Thumbprint)) {
    $certificate = Get-ChildItem -Path 'Cert:\CurrentUser\My', 'Cert:\LocalMachine\My' -CodeSigningCert -ErrorAction SilentlyContinue |
        Where-Object { $_.Thumbprint -eq $Thumbprint } |
        Select-Object -First 1
    if (-not $certificate) {
        throw "Code Signing certificate with thumbprint '$Thumbprint' was not found."
    }
}
else {
    throw 'Specify either -Thumbprint <HEX> or -NewLabCertificate.'
}

$targets = @(Get-ChildItem -LiteralPath $repoRoot -Include '*.ps1', '*.psm1' -Recurse -File)
$signedCount = 0
foreach ($file in $targets) {
    if ($DryRun) {
        Write-Host "DryRun: would sign $($file.FullName)"
        continue
    }
    $signParams = @{
        FilePath      = $file.FullName
        Certificate   = $certificate
        HashAlgorithm = 'SHA256'
        ErrorAction   = 'Stop'
    }
    if (-not $NewLabCertificate -and $TimestampServer) {
        $signParams['TimestampServer'] = $TimestampServer
    }
    $result = Set-AuthenticodeSignature @signParams
    if ($result.Status -ne 'Valid' -and -not $NewLabCertificate) {
        throw "Failed to sign $($file.FullName): Status=$($result.Status) ($($result.StatusMessage))"
    }
    Write-Host "Signed: $($file.FullName) [$($result.Status)]"
    $signedCount++
}

Write-Host "Done: $signedCount file(s) processed."
