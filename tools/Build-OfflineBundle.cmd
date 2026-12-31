@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul

set "SCRIPT_DIR=%~dp0"
set "REPO_ROOT=%SCRIPT_DIR%.."
set "OFFLINE_PS1=%SCRIPT_DIR%Build-OfflineBundle.ps1"
set "MODULE_HASHES=%REPO_ROOT%\manifest\module-hashes.json"
set "TOOLS_HASHES=%REPO_ROOT%\manifest\tools-hashes.json"

REM Detect 64-bit Windows PowerShell 5.1 (supports 32-bit cmd via Sysnative)
set "PS51=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" (
    set "PS51=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
)

if not exist "%PS51%" (
    echo [ERROR] Windows PowerShell 5.1 not found at "%PS51%".
    if "%~1"=="" pause
    exit /b 6
)

if not exist "%OFFLINE_PS1%" (
    echo [ERROR] Offline bundle script not found: "%OFFLINE_PS1%".
    if "%~1"=="" pause
    exit /b 7
)

REM 1. Check administrator privileges and request UAC elevation if required
net session >nul 2>&1
if not "%errorLevel%"=="0" (
    echo [INFO] Requesting administrator elevation ^(UAC^)...
    set "CMD_SELF=%~f0"
    set "CMD_ARGS=%*"
    "%PS51%" -NoProfile -NonInteractive -Command ^
        "$exe = $env:CMD_SELF; $argLine = $env:CMD_ARGS; $wd = $env:SCRIPT_DIR.TrimEnd('\');" ^
        "try {" ^
        "  $pArgs = @('/c', ('\"' + $exe + '\"' + $(if ($argLine) { ' ' + $argLine } else { '' })));" ^
        "  Start-Process -FilePath 'cmd.exe' -ArgumentList $pArgs -WorkingDirectory $wd -Verb RunAs -ErrorAction Stop;" ^
        "  exit 0" ^
        "} catch {" ^
        "  exit 3" ^
        "}"
    set "ELEV_EXIT=%errorLevel%"
    if not "%ELEV_EXIT%"=="0" (
        echo [ERROR] Administrator elevation was denied or failed ^(exit 3^).
        if "%~1"=="" pause
        exit /b 3
    )
    exit /b 0
)

REM 2. Verify SHA-256 against manifest\module-hashes.json and manifest\tools-hashes.json before removing MOTW (Zone.Identifier)
if exist "%MODULE_HASHES%" (
    echo [INFO] Verifying SHA-256 integrity of modules before unblocking files...
    "%PS51%" -NoProfile -NonInteractive -Command ^
        "$ErrorActionPreference = 'Stop';" ^
        "$root = [System.IO.Path]::GetFullPath($env:REPO_ROOT);" ^
        "$mhPath = $env:MODULE_HASHES;" ^
        "$mh = ([System.IO.File]::ReadAllText($mhPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json;" ^
        "$sha = [System.Security.Cryptography.SHA256]::Create();" ^
        "try {" ^
        "  $lists = @($mh);" ^
        "  if (Test-Path -LiteralPath $env:TOOLS_HASHES) { $lists += (([System.IO.File]::ReadAllText($env:TOOLS_HASHES, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json) }" ^
        "  foreach ($list in $lists) { foreach ($prop in $list.files.PSObject.Properties) {" ^
        "    $rel = $prop.Name -replace '/', '\';" ^
        "    $full = [System.IO.Path]::Combine($root, $rel);" ^
        "    if (-not (Test-Path -LiteralPath $full)) { Write-Host ('[ERROR] Missing file: ' + $prop.Name); exit 5 }" ^
        "    $fs = [System.IO.File]::OpenRead($full);" ^
        "    try { $hash = ([System.BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '').ToLowerInvariant() } finally { $fs.Dispose() }" ^
        "    if ($hash -ne ([string]$prop.Value).ToLowerInvariant()) { Write-Host ('[ERROR] SHA-256 mismatch: ' + $prop.Name); exit 5 }" ^
        "    if (Get-Item -LiteralPath $full -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue) {" ^
        "      Unblock-File -LiteralPath $full -ErrorAction Stop;" ^
        "      Write-Host ('[INFO] MOTW removed after valid SHA-256: ' + $prop.Name)" ^
        "    }" ^
        "  } }" ^
        "} finally { $sha.Dispose() }"
    if not "%errorLevel%"=="0" (
        echo [ERROR] Module integrity verification failed ^(exit 5^). Execution aborted.
        if "%~1"=="" pause
        exit /b 5
    )
) else (
    echo [WARN] "%MODULE_HASHES%" not found. Continuing without automatic MOTW removal.
)

REM 3. Run the offline bundle builder in 64-bit Windows PowerShell 5.1 with ExecutionPolicy RemoteSigned
echo [INFO] Starting Build-OfflineBundle.ps1...
"%PS51%" -NoProfile -ExecutionPolicy RemoteSigned -File "%OFFLINE_PS1%" %*
set "EXIT_CODE=%errorLevel%"

echo.
echo [INFO] Build-OfflineBundle.ps1 exited with code: %EXIT_CODE%
if not "%EXIT_CODE%"=="0" if not "%EXIT_CODE%"=="1" (
    echo [HINT] If a Windows GPO ^(AllSigned^) blocks unsigned scripts, sign all modules using tools\Sign-Modules.ps1.
)

if "%~1"=="" pause
exit /b %EXIT_CODE%
