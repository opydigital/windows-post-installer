@echo off
setlocal EnableExtensions DisableDelayedExpansion
chcp 65001 >nul

set "SCRIPT_DIR=%~dp0"
set "BOOTSTRAP_PS1=%SCRIPT_DIR%Bootstrap-LTSC.ps1"
set "MODULE_HASHES=%SCRIPT_DIR%manifest\module-hashes.json"

REM Detecta PowerShell 5.1 64-bit (suporta execucao a partir de cmd 32-bit via Sysnative)
set "PS51=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" (
    set "PS51=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
)

if not exist "%PS51%" (
    echo [ERRO] Windows PowerShell 5.1 nao encontrado em "%PS51%".
    if "%~1"=="" pause
    exit /b 6
)

if not exist "%BOOTSTRAP_PS1%" (
    echo [ERRO] Script principal nao encontrado: "%BOOTSTRAP_PS1%".
    if "%~1"=="" pause
    exit /b 7
)

REM 1. Verifica privilegio administrativo e solicita elevacao (UAC) se necessario
net session >nul 2>&1
if not "%errorLevel%"=="0" (
    echo [INFO] Solicitando elevacao de administrador ^(UAC^)...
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
        echo [ERRO] Elevacao administrativa recusada ou falhou ^(exit 3^).
        if "%~1"=="" pause
        exit /b 3
    )
    exit /b 0
)

REM 2. Confere SHA-256 contra manifest\module-hashes.json antes de remover MOTW (Zone.Identifier)
if exist "%MODULE_HASHES%" (
    echo [INFO] Validando integridade SHA-256 dos modulos antes de desbloquear arquivos...
    "%PS51%" -NoProfile -NonInteractive -Command ^
        "$ErrorActionPreference = 'Stop';" ^
        "$root = $env:SCRIPT_DIR.TrimEnd('\');" ^
        "$mhPath = $env:MODULE_HASHES;" ^
        "$mh = ([System.IO.File]::ReadAllText($mhPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json;" ^
        "$sha = [System.Security.Cryptography.SHA256]::Create();" ^
        "try {" ^
        "  foreach ($prop in $mh.files.PSObject.Properties) {" ^
        "    $rel = $prop.Name -replace '/', '\';" ^
        "    $full = [System.IO.Path]::Combine($root, $rel);" ^
        "    if (-not (Test-Path -LiteralPath $full)) { Write-Host ('[ERRO] Arquivo ausente: ' + $prop.Name); exit 5 }" ^
        "    $fs = [System.IO.File]::OpenRead($full);" ^
        "    try { $hash = ([System.BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '').ToLowerInvariant() } finally { $fs.Dispose() }" ^
        "    if ($hash -ne ([string]$prop.Value).ToLowerInvariant()) { Write-Host ('[ERRO] SHA-256 divergente: ' + $prop.Name); exit 5 }" ^
        "    if (Get-Item -LiteralPath $full -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue) {" ^
        "      Unblock-File -LiteralPath $full -ErrorAction Stop;" ^
        "      Write-Host ('[INFO] MOTW removido apos SHA-256 valido: ' + $prop.Name)" ^
        "    }" ^
        "  }" ^
        "} finally { $sha.Dispose() }"
    if not "%errorLevel%"=="0" (
        echo [ERRO] Falha na validacao de integridade dos modulos ^(exit 5^). Execucao abortada.
        if "%~1"=="" pause
        exit /b 5
    )
) else (
    echo [AVISO] "%MODULE_HASHES%" nao encontrado. Prosseguindo sem desbloqueio automatico de MOTW.
)

REM 3. Executa o pipeline em Windows PowerShell 5.1 64-bit com ExecutionPolicy RemoteSigned
echo [INFO] Iniciando Bootstrap-LTSC.ps1...
"%PS51%" -NoProfile -ExecutionPolicy RemoteSigned -File "%BOOTSTRAP_PS1%" %*
set "EXIT_CODE=%errorLevel%"

echo.
echo [INFO] Bootstrap-LTSC.ps1 finalizado com codigo de saida: %EXIT_CODE%
if not "%EXIT_CODE%"=="0" if not "%EXIT_CODE%"=="1" (
    echo [DICA] Se a politica do Windows ^(GPO/AllSigned^) bloquear scripts nao assinados, assine os modulos com tools\Sign-Modulos.ps1.
)

if "%~1"=="" pause
exit /b %EXIT_CODE%
