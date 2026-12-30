#Requires -Version 5.1
<#
.SYNOPSIS
    Web bootstrapper (iex) for opydigital/windows-post-installer.
.DESCRIPTION
    Downloads the requested (or latest) release archive and SHA256SUMS.txt from
    pinned GitHub hosts, verifies the archive SHA-256 hash, extracts it to
    %ProgramData%\WindowsPostInstaller\releases\<tag>\, verifies every module
    against manifest\module-hashes.json before removing MOTW (Zone.Identifier),
    and invokes Bootstrap-LTSC.ps1.

    Supports both:
      1) irm https://raw.githubusercontent.com/opydigital/windows-post-installer/main/install.ps1 | iex
      2) & ([scriptblock]::Create((irm https://raw.githubusercontent.com/opydigital/windows-post-installer/main/install.ps1))) -DryRun -Language en-US
.NOTES
    Code standard: en-US | Runtime UI languages: [1] en-US (default), [2] pt-BR.
    Does not touch Windows activation/licensing and never creates antivirus exclusions.
#>

[CmdletBinding()]
param(
    [string]$Tag = '',
    [string]$Repo = 'opydigital/windows-post-installer',
    [ValidateSet('', 'en-US', 'pt-BR')]
    [string]$Language = '',
    [switch]$NoPrompt,
    [switch]$DryRun,
    [switch]$FixServices,
    [switch]$AllowPolicyOverride,
    [switch]$IncludeOptional,
    [switch]$IncludeLegacyRuntimes,
    [switch]$InstallDotNetDesktop,
    [switch]$EnableCodecFallback,
    [switch]$NoReboot,
    [ValidateSet('ScheduledTask', 'RunOnce')]
    [string]$ResumeMode = 'ScheduledTask',
    [ValidateSet('NativeFE3', 'StoreLtsc')]
    [string]$F1Backend = 'NativeFE3',
    [switch]$Json,
    [switch]$Quiet,
    [switch]$SkipRun,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs = @()
)

$ErrorActionPreference = 'Stop'

$script:AllowedGitHubHosts = @(
    'api.github.com',
    'github.com',
    'raw.githubusercontent.com',
    'objects.githubusercontent.com',
    'release-assets.githubusercontent.com'
)

function Set-WpiTlsProtocol {
    try {
        $current = [Net.ServicePointManager]::SecurityProtocol
        $tls12 = [Net.SecurityProtocolType]::Tls12
        $updated = $current -bor $tls12
        try {
            $tls13 = [Net.SecurityProtocolType]::Tls13
            $updated = $updated -bor $tls13
        }
        catch {
            Write-Verbose 'TLS 1.3 enum value not available on this runtime.'
        }
        [Net.ServicePointManager]::SecurityProtocol = $updated
    }
    catch {
        Write-Verbose "Unable to update TLS SecurityProtocol: $($_.Exception.Message)"
    }
}

function Test-PinnedGitHubUri {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Uri
    )

    $parsed = $null
    if (-not [Uri]::TryCreate($Uri, [UriKind]::Absolute, [ref]$parsed)) {
        return $false
    }
    if ($parsed.Scheme -ne 'https') {
        return $false
    }
    return ($script:AllowedGitHubHosts -contains $parsed.Host.ToLowerInvariant())
}

function Get-FileSha256Hex {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath
    )

    $sha = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($FilePath)
    try {
        return ([System.BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '').ToLowerInvariant()
    }
    finally {
        $stream.Dispose()
        $sha.Dispose()
    }
}

function Get-ExpectedHashFromSums {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SumsContent,

        [Parameter(Mandatory = $true)]
        [string]$FileName
    )

    foreach ($line in ($SumsContent -split "\r?\n")) {
        $trimmed = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
        if ($trimmed -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            $hash = $Matches[1].ToLowerInvariant()
            $name = $Matches[2].Trim()
            if ($name -ieq $FileName) {
                return $hash
            }
        }
    }
    return ''
}

function Resolve-WpiReleaseInfo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Repository,

        [Parameter(Mandatory = $false)]
        [string]$RequestedTag = '',

        [Parameter(Mandatory = $false)]
        [scriptblock]$FetchJson = $null
    )

    if (-not [string]::IsNullOrWhiteSpace($RequestedTag)) {
        $resolvedTag = $RequestedTag.Trim()
    }
    else {
        $apiUri = "https://api.github.com/repos/$Repository/releases?per_page=10"
        if (-not (Test-PinnedGitHubUri -Uri $apiUri)) {
            throw "Blocked non-pinned URI: $apiUri"
        }
        $rawJson = if ($null -ne $FetchJson) {
            & $FetchJson $apiUri
        }
        else {
            $headers = @{ 'User-Agent' = 'windows-post-installer-iex/1.0'; 'Accept' = 'application/vnd.github+json' }
            (Invoke-WebRequest -Uri $apiUri -Headers $headers -UseBasicParsing -ErrorAction Stop).Content
        }
        $releases = @($rawJson | ConvertFrom-Json)
        $latest = @($releases | Where-Object { -not [bool]$_.draft } | Select-Object -First 1)
        if ($latest.Count -eq 0 -or [string]::IsNullOrWhiteSpace([string]$latest[0].tag_name)) {
            throw "No published release found for repository '$Repository'."
        }
        $resolvedTag = [string]$latest[0].tag_name
    }

    $zipName = "windows-post-installer-$resolvedTag.zip"
    $baseUrl = "https://github.com/$Repository/releases/download/$resolvedTag"
    $zipUrl = "$baseUrl/$zipName"
    $sumsUrl = "$baseUrl/SHA256SUMS.txt"

    if (-not (Test-PinnedGitHubUri -Uri $zipUrl) -or -not (Test-PinnedGitHubUri -Uri $sumsUrl)) {
        throw "Blocked non-pinned release asset URL for tag '$resolvedTag'."
    }

    return [pscustomobject]@{
        Tag     = $resolvedTag
        ZipName = $zipName
        ZipUrl  = $zipUrl
        SumsUrl = $sumsUrl
    }
}

function Test-WpiExtractedModules {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RootDir,

        [switch]$RemoveMotwOnMatch
    )

    $hashesPath = [System.IO.Path]::Combine($RootDir, 'manifest', 'module-hashes.json')
    if (-not (Test-Path -LiteralPath $hashesPath)) {
        throw "Missing module-hashes.json at: $hashesPath"
    }

    $hashesObj = ([System.IO.File]::ReadAllText($hashesPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
    $verified = 0
    foreach ($prop in $hashesObj.files.PSObject.Properties) {
        $rel = $prop.Name -replace '/', [System.IO.Path]::DirectorySeparatorChar
        $fullPath = [System.IO.Path]::Combine($RootDir, $rel)
        if (-not (Test-Path -LiteralPath $fullPath)) {
            throw "Missing module listed in module-hashes.json: $($prop.Name)"
        }
        $actual = Get-FileSha256Hex -FilePath $fullPath
        $expected = ([string]$prop.Value).ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "SHA-256 mismatch for '$($prop.Name)': expected $expected, got $actual."
        }
        if ($RemoveMotwOnMatch -and $env:OS -eq 'Windows_NT') {
            if (Get-Item -LiteralPath $fullPath -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue) {
                Unblock-File -LiteralPath $fullPath -ErrorAction Stop
            }
        }
        $verified++
    }
    return $verified
}

function Test-IsAdministrator {
    if ($env:OS -ne 'Windows_NT') {
        return $false
    }
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-WpiWebInstaller {
    [CmdletBinding()]
    param(
        [hashtable]$BoundParams = @{}
    )

    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        Write-Host 'ERROR: PowerShell FullLanguage mode is required (policy/WDAC/AppLocker restriction detected).' -ForegroundColor Red
        return 6
    }

    Set-WpiTlsProtocol

    if ($env:OS -eq 'Windows_NT' -and -not $DryRun -and -not (Test-IsAdministrator)) {
        Write-Host 'ERROR: Administrator privileges are required. Open PowerShell as Administrator and re-run the command.' -ForegroundColor Red
        return 3
    }

    Write-Host '[INFO] Resolving release metadata from GitHub...' -ForegroundColor Cyan
    $rel = Resolve-WpiReleaseInfo -Repository $Repo -RequestedTag $Tag
    Write-Host "[INFO] Selected release: $($rel.Tag) ($($rel.ZipName))" -ForegroundColor Cyan

    # Use protected ProgramData location on Windows outside DryRun; temp folder for DryRun/non-Windows
    if ($env:OS -eq 'Windows_NT' -and -not $DryRun) {
        $baseDir = [System.IO.Path]::Combine($env:ProgramData, 'WindowsPostInstaller', 'releases')
    }
    else {
        $baseDir = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), 'WindowsPostInstaller-iex')
    }

    $stageDir = [System.IO.Path]::Combine($baseDir, "stage-$($rel.Tag)")
    $extractDir = [System.IO.Path]::Combine($baseDir, $rel.Tag)
    $zipPath = [System.IO.Path]::Combine($stageDir, $rel.ZipName)
    $sumsPath = [System.IO.Path]::Combine($stageDir, 'SHA256SUMS.txt')

    if (-not (Test-Path -LiteralPath $stageDir)) {
        $null = New-Item -ItemType Directory -Path $stageDir -Force
    }

    $headers = @{ 'User-Agent' = 'windows-post-installer-iex/1.0' }
    Write-Host "[INFO] Downloading $($rel.SumsUrl)..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $rel.SumsUrl -OutFile $sumsPath -Headers $headers -UseBasicParsing -ErrorAction Stop

    $sumsText = [System.IO.File]::ReadAllText($sumsPath, [System.Text.Encoding]::UTF8)
    $expectedZipHash = Get-ExpectedHashFromSums -SumsContent $sumsText -FileName $rel.ZipName
    if ([string]::IsNullOrWhiteSpace($expectedZipHash)) {
        Write-Host "[ERROR] SHA-256 entry for '$($rel.ZipName)' not found in SHA256SUMS.txt." -ForegroundColor Red
        return 5
    }

    Write-Host "[INFO] Downloading $($rel.ZipUrl)..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $rel.ZipUrl -OutFile $zipPath -Headers $headers -UseBasicParsing -ErrorAction Stop

    $actualZipHash = Get-FileSha256Hex -FilePath $zipPath
    if ($actualZipHash -ne $expectedZipHash) {
        Remove-Item -LiteralPath $zipPath -Force -ErrorAction SilentlyContinue
        Write-Host "[ERROR] Archive SHA-256 mismatch! Expected: $expectedZipHash | Got: $actualZipHash" -ForegroundColor Red
        return 5
    }
    Write-Host "[OK] Archive SHA-256 verified: $actualZipHash" -ForegroundColor Green

    if (Test-Path -LiteralPath $extractDir) {
        Remove-Item -LiteralPath $extractDir -Recurse -Force
    }
    $null = New-Item -ItemType Directory -Path $extractDir -Force

    Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force

    # Verify every module against manifest\module-hashes.json before removing MOTW
    $verifiedCount = Test-WpiExtractedModules -RootDir $extractDir -RemoveMotwOnMatch
    Write-Host "[OK] Verified $verifiedCount file(s) against manifest\module-hashes.json." -ForegroundColor Green

    $bootstrapScript = [System.IO.Path]::Combine($extractDir, 'Bootstrap-LTSC.ps1')
    if (-not (Test-Path -LiteralPath $bootstrapScript)) {
        Write-Host "[ERROR] Bootstrap-LTSC.ps1 not found after extraction at: $bootstrapScript" -ForegroundColor Red
        return 7
    }

    if ($SkipRun) {
        Write-Host "[OK] -SkipRun specified. Verified files ready at: $extractDir" -ForegroundColor Green
        return 0
    }

    # Build forwarded arguments for Bootstrap-LTSC.ps1
    $forwardArgs = @()
    if (-not [string]::IsNullOrWhiteSpace($Language)) { $forwardArgs += @('-Language', $Language) }
    if ($NoPrompt) { $forwardArgs += '-NoPrompt' }
    if ($DryRun) { $forwardArgs += '-DryRun' }
    if ($FixServices) { $forwardArgs += '-FixServices' }
    if ($AllowPolicyOverride) { $forwardArgs += '-AllowPolicyOverride' }
    if ($IncludeOptional) { $forwardArgs += '-IncludeOptional' }
    if ($IncludeLegacyRuntimes) { $forwardArgs += '-IncludeLegacyRuntimes' }
    if ($InstallDotNetDesktop) { $forwardArgs += '-InstallDotNetDesktop' }
    if ($EnableCodecFallback) { $forwardArgs += '-EnableCodecFallback' }
    if ($NoReboot) { $forwardArgs += '-NoReboot' }
    if ($BoundParams.ContainsKey('ResumeMode')) { $forwardArgs += @('-ResumeMode', $ResumeMode) }
    if ($BoundParams.ContainsKey('F1Backend')) { $forwardArgs += @('-F1Backend', $F1Backend) }
    if ($Json) { $forwardArgs += '-Json' }
    if ($Quiet) { $forwardArgs += '-Quiet' }
    if ($ExtraArgs -and $ExtraArgs.Count -gt 0) { $forwardArgs += $ExtraArgs }

    if ($env:OS -eq 'Windows_NT') {
        $ps51 = [System.IO.Path]::Combine($env:SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
        if (-not (Test-Path -LiteralPath $ps51)) {
            $ps51 = 'powershell.exe'
        }
        Write-Host "[INFO] Launching Bootstrap-LTSC.ps1..." -ForegroundColor Cyan
        & $ps51 -NoProfile -ExecutionPolicy RemoteSigned -File $bootstrapScript @forwardArgs
        return [int]$LASTEXITCODE
    }
    else {
        Write-Host "[INFO] Non-Windows host detected. Launching Bootstrap-LTSC.ps1 in current PowerShell..." -ForegroundColor Cyan
        & $bootstrapScript @forwardArgs
        return [int]$LASTEXITCODE
    }
}

# Do not auto-execute when dot-sourced by unit tests
if ($MyInvocation.InvocationName -ne '.') {
    try {
        $exitCode = Invoke-WpiWebInstaller -BoundParams $PSBoundParameters
        $global:LASTEXITCODE = $exitCode
        if (-not [string]::IsNullOrEmpty($PSCommandPath)) {
            exit $exitCode
        }
    }
    catch {
        Write-Host "[ERROR] Web bootstrapper failed: $($_.Exception.Message)" -ForegroundColor Red
        $global:LASTEXITCODE = 7
        if (-not [string]::IsNullOrEmpty($PSCommandPath)) {
            exit 7
        }
    }
}
