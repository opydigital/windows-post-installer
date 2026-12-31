#Requires -Version 5.1
<#
.SYNOPSIS
    Builds and verifies a local offline bundle for windows-post-installer.
.DESCRIPTION
    Downloads all pinned runtime installers and (optionally) Microsoft Store UWP packages
    defined in manifest\manifest.json into a local directory structured for:
        Bootstrap-LTSC.ps1 -Offline -Source "<OutputDir>"

    Uses the same SHA-256, pinned-host, signaturePolicy, and post-hash MOTW removal checks
    as the main pipeline. Never creates antivirus exclusions.
.EXAMPLE
    .\tools\Build-OfflineBundle.ps1 -OutputDir C:\WPI-Offline
.EXAMPLE
    .\tools\Build-OfflineBundle.ps1 -OutputDir C:\WPI-Offline -IncludeDotNetDesktop -IncludeCodecFallback
.EXAMPLE
    .\tools\Build-OfflineBundle.ps1 -OutputDir C:\WPI-Offline -SkipStore
.EXAMPLE
    .\tools\Build-OfflineBundle.ps1 -OutputDir C:\WPI-Offline -VerifyOnly
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutputDir = '',

    [Parameter(Mandatory = $false)]
    [ValidateSet('', 'x64', 'arm64')]
    [string]$Architecture = '',

    [Parameter(Mandatory = $false)]
    [switch]$IncludeDotNetDesktop,

    [Parameter(Mandatory = $false)]
    [switch]$IncludeCodecFallback,

    [Parameter(Mandatory = $false)]
    [switch]$SkipStore,

    [Parameter(Mandatory = $false)]
    [switch]$VerifyOnly
)

$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$ManifestPath = [System.IO.Path]::Combine($RepoRoot, 'manifest', 'manifest.json')

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = [System.IO.Path]::Combine($RepoRoot, 'offline-bundle')
}

if ([string]::IsNullOrWhiteSpace($Architecture)) {
    $archEnv = if ($env:PROCESSOR_ARCHITECTURE) { $env:PROCESSOR_ARCHITECTURE.ToLowerInvariant() } else { 'amd64' }
    $Architecture = if ($archEnv -match 'arm64') { 'arm64' } else { 'x64' }
}

# Dot-source core modules required for verified downloads and FE3 queries
. ([System.IO.Path]::Combine($RepoRoot, 'src', 'Core', 'Localization.ps1'))
. ([System.IO.Path]::Combine($RepoRoot, 'src', 'Core', 'ExitCodes.ps1'))
. ([System.IO.Path]::Combine($RepoRoot, 'src', 'Core', 'SystemProvider.ps1'))
. ([System.IO.Path]::Combine($RepoRoot, 'src', 'Core', 'Logging.ps1'))
. ([System.IO.Path]::Combine($RepoRoot, 'src', 'Core', 'StateMachine.ps1'))
. ([System.IO.Path]::Combine($RepoRoot, 'src', 'Core', 'DownloadVerification.ps1'))
. ([System.IO.Path]::Combine($RepoRoot, 'src', 'Core', 'StoreCdnClient.ps1'))

if (-not (Test-Path -LiteralPath $ManifestPath)) {
    Write-Host "ERROR: manifest.json not found at $ManifestPath" -ForegroundColor Red
    exit 7
}

$manifest = (Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8) | ConvertFrom-Json

$runId = [guid]::NewGuid().ToString('N').Substring(0, 12)
$null = Initialize-LogBootstrap -RunId $runId -LogPath '' -Quiet:$false -ModoJson:$false

if ($VerifyOnly) {
    Write-Host "[INFO] Verifying offline bundle at: $OutputDir" -ForegroundColor Cyan
    $check = Test-PacoteOfflineCompleto `
        -OfflineRoot $OutputDir `
        -Manifesto $manifest `
        -Arquitetura $Architecture `
        -EdicaoN $false `
        -InstallDotNetDesktop:$IncludeDotNetDesktop `
        -EnableCodecFallback:$IncludeCodecFallback
    if ($check.Valido) {
        Write-Host "[OK] Offline bundle is valid." -ForegroundColor Green
        exit 0
    }
    Write-Host "[ERROR] Offline bundle verification failed:" -ForegroundColor Red
    foreach ($e in @($check.Erros)) {
        Write-Host "  - $e" -ForegroundColor Red
    }
    exit $check.CodigoSaida
}

Enable-TlsSeguro

$dirStore = [System.IO.Path]::Combine($OutputDir, 'store')
$dirRuntimes = [System.IO.Path]::Combine($OutputDir, 'runtimes')
$dirSxs = [System.IO.Path]::Combine($OutputDir, 'sxs')
$dirFod = [System.IO.Path]::Combine($OutputDir, 'fod')

foreach ($d in @($OutputDir, $dirStore, $dirRuntimes, $dirSxs, $dirFod)) {
    if (-not (Test-Path -LiteralPath $d)) {
        $null = New-Item -ItemType Directory -Path $d -Force
    }
}

Copy-Item -LiteralPath $ManifestPath -Destination ([System.IO.Path]::Combine($OutputDir, 'manifest.json')) -Force

$sxsNote = @"
Copy the contents of sources\sxs\ from your matching Windows ISO into this folder
if target machines do not have internet access for NetFx3 enablement.
"@
Set-Content -LiteralPath ([System.IO.Path]::Combine($dirSxs, 'README.txt')) -Value $sxsNote -Encoding ASCII

$fodNote = @"
On Windows N editions without internet access, copy the matching Media Feature Pack
Feature on Demand (.cab) packages into this folder.
"@
Set-Content -LiteralPath ([System.IO.Path]::Combine($dirFod, 'README.txt')) -Value $fodNote -Encoding ASCII

$collected = New-Object 'System.Collections.Generic.List[object]'
$warnings = New-Object 'System.Collections.Generic.List[string]'
$failures = New-Object 'System.Collections.Generic.List[string]'

function Add-BundleArtifact {
    param(
        [string]$Category,
        [string]$Name,
        [string]$Uri,
        [string]$Destination,
        [string]$ExpectedSha256,
        [string]$SignaturePolicy,
        [bool]$RequireAuthenticode,
        [string]$PinnedHost = '',
        [string[]]$AllowedHosts = @(),
        [switch]$AllowHttpMicrosoftCdn
    )

    Write-Host "[INFO] [$Category] Downloading $Name ..." -ForegroundColor Cyan
    $dl = Invoke-DownloadVerificado `
        -Uri $Uri `
        -Destino $Destination `
        -HashEsperado $ExpectedSha256 `
        -SignaturePolicy $SignaturePolicy `
        -ExigirAuthenticode $RequireAuthenticode `
        -PinnedHost $PinnedHost `
        -AllowedHosts $AllowedHosts `
        -AllowHttpMicrosoftCdn:$AllowHttpMicrosoftCdn

    if (-not $dl.Sucesso) {
        Write-Host "[ERROR] [$Category] Failed: $Name -> $($dl.Motivo)" -ForegroundColor Red
        $failures.Add("${Category}/${Name}: $($dl.Motivo)")
        return $false
    }

    $size = if (Test-Path -LiteralPath $Destination) { (Get-Item -LiteralPath $Destination).Length } else { 0 }
    $collected.Add([pscustomobject]@{
        Category        = $Category
        Name            = $Name
        FileName        = [System.IO.Path]::GetFileName($Destination)
        RelativePath    = "$Category/$([System.IO.Path]::GetFileName($Destination))"
        SizeBytes       = $size
        Sha256          = $ExpectedSha256
        SignaturePolicy = $SignaturePolicy
    })
    Write-Host "[OK] [$Category] Verified $Name ($size bytes)" -ForegroundColor Green
    return $true
}

# 1. VC++ Redistributable AIO (sha256-only approved exception)
$vcMeta = $manifest.runtimes.vcredist
$vcArt = $vcMeta.artifacts.$Architecture
if ($vcArt) {
    $null = Add-BundleArtifact `
        -Category 'runtimes' `
        -Name ([string]$vcArt.fileName) `
        -Uri ([string]$vcArt.url) `
        -Destination ([System.IO.Path]::Combine($dirRuntimes, [string]$vcArt.fileName)) `
        -ExpectedSha256 ([string]$vcArt.sha256) `
        -SignaturePolicy ([string]$vcArt.signaturePolicy) `
        -RequireAuthenticode $false `
        -PinnedHost ([string]$vcMeta.pinnedHost) `
        -AllowedHosts @($vcMeta.allowedHosts)
}

# 2. DirectX Jun2010 Redistributable
$dxMeta = $manifest.runtimes.directxJun2010
$null = Add-BundleArtifact `
    -Category 'runtimes' `
    -Name ([string]$dxMeta.fileName) `
    -Uri ([string]$dxMeta.url) `
    -Destination ([System.IO.Path]::Combine($dirRuntimes, [string]$dxMeta.fileName)) `
    -ExpectedSha256 ([string]$dxMeta.sha256) `
    -SignaturePolicy ([string]$dxMeta.signaturePolicy) `
    -RequireAuthenticode ([bool]$dxMeta.requireAuthenticode) `
    -PinnedHost ([string]$dxMeta.pinnedHost) `
    -AllowedHosts @($dxMeta.allowedHosts)

# 3. winget XML license
$licMeta = $manifest.wingetRelease
$null = Add-BundleArtifact `
    -Category 'store' `
    -Name 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.xml' `
    -Uri ([string]$licMeta.licenseUrl) `
    -Destination ([System.IO.Path]::Combine($dirStore, 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.xml')) `
    -ExpectedSha256 ([string]$licMeta.licenseSha256) `
    -SignaturePolicy ([string]$licMeta.licenseSignaturePolicy) `
    -RequireAuthenticode $false `
    -PinnedHost ([string]$licMeta.pinnedHost) `
    -AllowedHosts @($licMeta.allowedHosts)

# 4. Optional: .NET Desktop Runtime 10
if ($IncludeDotNetDesktop) {
    $dnMeta = $manifest.runtimes.dotnetDesktop10
    $dnArt = $dnMeta.artifacts.$Architecture
    if ($dnArt) {
        $null = Add-BundleArtifact `
            -Category 'runtimes' `
            -Name ([string]$dnArt.fileName) `
            -Uri ([string]$dnArt.url) `
            -Destination ([System.IO.Path]::Combine($dirRuntimes, [string]$dnArt.fileName)) `
            -ExpectedSha256 ([string]$dnArt.sha256) `
            -SignaturePolicy ([string]$dnArt.signaturePolicy) `
            -RequireAuthenticode ([bool]$dnMeta.requireAuthenticode) `
            -PinnedHost ([string]$dnMeta.pinnedHost) `
            -AllowedHosts @($dnMeta.allowedHosts)
    }
}

# 5. Optional: Codec fallbacks (LAV Filters & Icaros)
if ($IncludeCodecFallback) {
    foreach ($fb in @($manifest.optionalCodecFallbacks)) {
        $null = Add-BundleArtifact `
            -Category 'runtimes' `
            -Name ([string]$fb.fileName) `
            -Uri ([string]$fb.url) `
            -Destination ([System.IO.Path]::Combine($dirRuntimes, [string]$fb.fileName)) `
            -ExpectedSha256 ([string]$fb.sha256) `
            -SignaturePolicy ([string]$fb.signaturePolicy) `
            -RequireAuthenticode ([bool]$fb.requireAuthenticode) `
            -PinnedHost ([string]$fb.pinnedHost) `
            -AllowedHosts @($fb.allowedHosts)
    }
}

# 6. Microsoft Store / FE3 UWP packages + frameworks
$storeFiles = New-Object 'System.Collections.Generic.List[object]'
if (-not $SkipStore) {
    $buildNumber = 19044
    try {
        $osVer = [System.Environment]::OSVersion.Version
        if ($osVer.Build -ge 19041) { $buildNumber = $osVer.Build }
    }
    catch {
        Write-Verbose 'Using default build 19044 for FE3 query.'
    }

    $sysInfo = [pscustomobject]@{
        CurrentBuild = $buildNumber
        Arquitetura  = $Architecture
    }

    $seenFrameworks = @{}
    $storePkgs = @($manifest.uwpPackages | Where-Object { $_.phase -in @('F1', 'F3', 'F4') })
    foreach ($pkg in $storePkgs) {
        try {
            $cat = Resolve-CatalogoDisplayCatalog -Pacote $pkg -Manifesto $manifest
            $fe3List = @(Get-PacotesFe3PorCategoria -CategoryId $cat.WuCategoryId -InfoSistema $sysInfo -Manifesto $manifest)

            # Download newest matching frameworks once
            $fws = @($fe3List | Where-Object { $_.IsFramework -and ($_.Architecture -eq $Architecture -or $_.Architecture -eq 'neutral') })
            foreach ($grp in ($fws | Group-Object -Property Nome)) {
                $newest = $grp.Group | Sort-Object -Property Version -Descending | Select-Object -First 1
                if ($seenFrameworks.ContainsKey($newest.FileName)) { continue }
                $seenFrameworks[$newest.FileName] = $true
                $urlFw = Get-Fe3UrlDownload -PacoteFe3 $newest -Manifesto $manifest
                $destFw = [System.IO.Path]::Combine($dirStore, $newest.FileName)
                $okFw = Add-BundleArtifact `
                    -Category 'store' `
                    -Name $newest.FileName `
                    -Uri $urlFw `
                    -Destination $destFw `
                    -ExpectedSha256 $newest.Sha256 `
                    -SignaturePolicy 'authenticode-microsoft-and-sha256' `
                    -RequireAuthenticode $true `
                    -AllowHttpMicrosoftCdn
                if ($okFw) {
                    $storeFiles.Add([pscustomobject]@{ Name = $newest.FileName; Sha256 = $newest.Sha256; Package = [string]$newest.Nome; IsFramework = $true })
                }
            }

            $apps = @($fe3List | Where-Object { -not $_.IsFramework -and $_.Nome -eq $pkg.name })
            $downloadedApp = $false
            foreach ($cand in $apps) {
                $urlApp = Get-Fe3UrlDownload -PacoteFe3 $cand -Manifesto $manifest
                $destApp = [System.IO.Path]::Combine($dirStore, $cand.FileName)
                $okApp = Add-BundleArtifact `
                    -Category 'store' `
                    -Name $cand.FileName `
                    -Uri $urlApp `
                    -Destination $destApp `
                    -ExpectedSha256 $cand.Sha256 `
                    -SignaturePolicy 'authenticode-microsoft-and-sha256' `
                    -RequireAuthenticode $true `
                    -AllowHttpMicrosoftCdn
                if (-not $okApp) { continue }

                $compat = Test-PacoteCompativelComSistema -CaminhoPacote $destApp -CurrentBuild $buildNumber -Arquitetura $Architecture
                if (-not $compat.Compativel) {
                    Write-Host "[WARN] [store] Removing incompatible candidate $($cand.FileName): $($compat.Motivo)" -ForegroundColor Yellow
                    Remove-Item -LiteralPath $destApp -Force -ErrorAction SilentlyContinue
                    continue
                }

                $storeFiles.Add([pscustomobject]@{ Name = $cand.FileName; Sha256 = $cand.Sha256; Package = [string]$pkg.name; IsFramework = $false })
                $downloadedApp = $true
                break
            }

            if (-not $downloadedApp) {
                $msg = "No compatible Store package downloaded for $($pkg.name)."
                Write-Host "[WARN] [store] $msg" -ForegroundColor Yellow
                $warnings.Add($msg)
            }
        }
        catch {
            $msg = "Failed to export $($pkg.name) via FE3: $($_.Exception.Message)"
            Write-Host "[WARN] [store] $msg" -ForegroundColor Yellow
            $warnings.Add($msg)
        }
    }

    $storeManifest = [ordered]@{
        SchemaVersion = 1
        Build         = $buildNumber
        OsArch        = $Architecture
        GeneratedAt   = [System.DateTime]::UtcNow.ToString('o')
        Files         = @($storeFiles.ToArray())
    }
    Set-Content -LiteralPath ([System.IO.Path]::Combine($dirStore, 'store-packages.json')) -Value ($storeManifest | ConvertTo-Json -Depth 6) -Encoding UTF8
}

# 7. Copy self-contained local installer (.ps1 + .cmd + required modules/manifests) into the bundle folder
Write-Host '[INFO] Copying local installer scripts and modules into offline bundle...' -ForegroundColor Cyan
Copy-Item -LiteralPath ([System.IO.Path]::Combine($RepoRoot, 'Bootstrap-LTSC.ps1')) -Destination ([System.IO.Path]::Combine($OutputDir, 'Bootstrap-LTSC.ps1')) -Force
Copy-Item -LiteralPath ([System.IO.Path]::Combine($RepoRoot, 'tools', 'Run-OfflineInstall.cmd')) -Destination ([System.IO.Path]::Combine($OutputDir, 'Run-OfflineInstall.cmd')) -Force

$dirSrcDest = [System.IO.Path]::Combine($OutputDir, 'src')
$dirManifestDest = [System.IO.Path]::Combine($OutputDir, 'manifest')
$dirToolsDest = [System.IO.Path]::Combine($OutputDir, 'tools')
foreach ($d in @($dirSrcDest, $dirManifestDest, $dirToolsDest)) {
    if (-not (Test-Path -LiteralPath $d)) {
        $null = New-Item -ItemType Directory -Path $d -Force
    }
}
Copy-Item -Path ([System.IO.Path]::Combine($RepoRoot, 'src', '*')) -Destination $dirSrcDest -Recurse -Force
Copy-Item -Path ([System.IO.Path]::Combine($RepoRoot, 'manifest', '*')) -Destination $dirManifestDest -Recurse -Force
$signScript = [System.IO.Path]::Combine($RepoRoot, 'tools', 'Sign-Modules.ps1')
if (Test-Path -LiteralPath $signScript) {
    Copy-Item -LiteralPath $signScript -Destination ([System.IO.Path]::Combine($dirToolsDest, 'Sign-Modules.ps1')) -Force
}

$totalBytes = 0L
foreach ($item in $collected) { $totalBytes += [long]$item.SizeBytes }

$summary = [ordered]@{
    SchemaVersion = 1
    GeneratedAt   = [System.DateTime]::UtcNow.ToString('o')
    Architecture  = $Architecture
    OutputDir     = $OutputDir
    FileCount     = $collected.Count
    TotalBytes    = $totalBytes
    LocalLauncher = 'Run-OfflineInstall.cmd'
    LocalScript   = 'Bootstrap-LTSC.ps1'
    Warnings      = @($warnings.ToArray())
    Failures      = @($failures.ToArray())
    Files         = @($collected.ToArray())
}
Set-Content -LiteralPath ([System.IO.Path]::Combine($OutputDir, 'offline-bundle-summary.json')) -Value ($summary | ConvertTo-Json -Depth 6) -Encoding UTF8

Write-Host ''
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Offline bundle built at: $OutputDir" -ForegroundColor Cyan
Write-Host "Files: $($collected.Count) | Size: $([Math]::Round($totalBytes / 1MB, 2)) MB | Warnings: $($warnings.Count) | Failures: $($failures.Count)" -ForegroundColor Cyan
Write-Host "Self-contained launcher added: $OutputDir\Run-OfflineInstall.cmd (runs Bootstrap-LTSC.ps1 -Offline)" -ForegroundColor Green
Write-Host "Run on target machine (double-click or CLI):" -ForegroundColor Cyan
Write-Host "  `"$OutputDir\Run-OfflineInstall.cmd`"" -ForegroundColor White
Write-Host "========================================" -ForegroundColor Cyan

if ($failures.Count -gt 0) {
    exit 4
}
exit 0
