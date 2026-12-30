# Windows LTSC Post-Install Bootstrap (v1.0)

**Language:** English (US) | [Português (BR)](README.pt-BR.md)

This repository provides a modular set of **Windows PowerShell 5.1 (64-bit, `FullLanguage`)** scripts that configure clean installations of Windows LTSC 2021 (`19044`) and Windows LTSC 2024 (`26100` and `26200`). It rebuilds the UWP provisioning layer, installs legacy runtimes, sets up the Xbox and PC Game Pass ecosystem, and adds video and image codecs. On consumer or standard enterprise editions (`19045` and `22631+`), the same pipeline runs in repair mode when the Microsoft Store is missing or broken.

To start by double-clicking or from the command line, run [`Run-Bootstrap.cmd`](Run-Bootstrap.cmd). The launcher requests administrator elevation (UAC), verifies the SHA-256 hash of every module before removing the download mark, and starts [`Bootstrap-LTSC.ps1`](Bootstrap-LTSC.ps1) without permanently changing the Windows execution policy.

## Scope and boundaries

- **Supported:** Windows 10 LTSC 2021 (`19044`), Windows 11 LTSC 2024 (`26100` and `26200`), and repair on consumer editions (`19045` and `22631+`).
- **Out of scope:** Windows 10 LTSC 2019 (`17763`, which exits with code `2`), Windows activation or licensing, Microsoft Defender or antivirus exclusions, drivers, and Windows Update.
- **Language standard:** all source code, filenames, comments, and default runtime logs follow **en-US**. When started interactively without `-Language`, the bootstrap asks the operator to pick `[1] en-US (English)` or `[2] pt-BR (Português)` (default `1`). The chosen language is stored in `state.json` and preserved across `-Resume`. See [`README.pt-BR.md`](README.pt-BR.md) for the Brazilian Portuguese guide (ACSA v0046c).

## Quick start

### One-line install via `iex` (elevated PowerShell)

Open PowerShell as Administrator and run:

```powershell
irm https://raw.githubusercontent.com/opydigital/windows-post-installer/main/install.ps1 | iex
```

To pass parameters (for example, dry run or pre-selected language):

```powershell
$global:WpiInstallArgs = @{ DryRun = $true; Language = 'en-US' }
irm https://raw.githubusercontent.com/opydigital/windows-post-installer/main/install.ps1 | iex
```

`install.ps1` downloads the latest published release archive and `SHA256SUMS.txt` from pinned GitHub HTTPS hosts, verifies the archive SHA-256 hash, validates every extracted file against `manifest\module-hashes.json` before removing MOTW (`Zone.Identifier`), and launches `Bootstrap-LTSC.ps1` with `-ExecutionPolicy RemoteSigned`.

### Running directly on Windows (downloaded archive)

1. Download and extract the release archive to a local folder.
2. Double-click `Run-Bootstrap.cmd` or run it from Command Prompt.
3. Approve the administrator permission prompt (UAC) when Windows displays it.
4. Choose `[1] en-US` or `[2] pt-BR` when prompted (press Enter for `en-US`).
5. Wait for the process to finish. On `N` editions, the pipeline installs the Media Feature Pack, requests a reboot, and resumes automatically at the next sign-in **of the same administrator account**.

Logs, the final JSON report, and the state file (`state.json`) are stored in `%ProgramData%\WindowsPostInstaller\`.

To simulate all steps without modifying files, the registry, or services:

```cmd
Run-Bootstrap.cmd -DryRun
```

To forward parameters directly to the main script:

```cmd
Run-Bootstrap.cmd -FixServices -IncludeOptional
```

The launcher invokes 64-bit Windows PowerShell 5.1 with `-ExecutionPolicy RemoteSigned` to avoid unrestricted bypass policies. If a Group Policy (`AllSigned`) blocks unsigned scripts, sign the modules with `tools\Sign-Modules.ps1`.

### Running directly from PowerShell

```powershell
# Simulate all steps with no disk, registry, or service changes
.\Bootstrap-LTSC.ps1 -DryRun

# Default online run (VC++ uses /aiV /gm2; C1 scheduled task handles resume)
.\Bootstrap-LTSC.ps1

# Re-enable disabled services (AppXSvc, wlidsvc, Schedule, etc.) and include optional packages
.\Bootstrap-LTSC.ps1 -FixServices -IncludeOptional

# Include legacy runtimes (VC++ /ai /gm2), pinned .NET Desktop 10, and LAV/Icaros fallbacks
.\Bootstrap-LTSC.ps1 -IncludeLegacyRuntimes -InstallDotNetDesktop -EnableCodecFallback

# Use the alternative Softhe/Store-LTSC v1.1.3 backend for phase F1
.\Bootstrap-LTSC.ps1 -F1Backend StoreLtsc

# Download and export a verified offline bundle on a connected machine
.\Bootstrap-LTSC.ps1 -DownloadOnly -ExportOffline D:\LTSC-Offline

# Run on an isolated machine from the offline bundle
.\Bootstrap-LTSC.ps1 -Offline -Source D:\LTSC-Offline

# Handle the reboot manually and resume later
.\Bootstrap-LTSC.ps1 -NoReboot
.\Bootstrap-LTSC.ps1 -Resume

# Opt in to RunOnce (logs a UAC warning) or temporarily override blocking policies
.\Bootstrap-LTSC.ps1 -ResumeMode RunOnce
.\Bootstrap-LTSC.ps1 -AllowPolicyOverride
.\Bootstrap-LTSC.ps1 -RevertPolicies
```

## Repository layout

```text
├── Run-Bootstrap.cmd          # UAC launcher with pre-MOTW SHA-256 check and PS 5.1 RemoteSigned
├── Bootstrap-LTSC.ps1              # CLI orchestrator and state machine
├── manifest/
│   ├── manifest.json               # Frozen v1.0 manifest (2026-12-30) with amendments C1-C4 and A1-A3
│   └── module-hashes.json          # SHA-256 hashes verified on resume (amendment C1)
├── src/
│   ├── Core/
│   │   ├── ExitCodes.ps1        # Exit codes 0..10 (C4) and Softhe/Store-LTSC v1.1.3 mapping (7.1)
│   │   ├── SystemProvider.ps1     # Injectable Windows API abstraction for cross-platform tests
│   │   ├── Logging.ps1             # Structured JSONL log, transcript, and AppXDeployment-Server collector
│   │   ├── StepContract.ps1       # detect -> act -> verify -> log step contract and HRESULT parser
│   │   ├── SystemDetection.ps1     # Registry reader (build, EditionID, N edition, and UWP branch)
│   │   ├── StateMachine.ps1      # Atomic state.json, C1 ACL, scheduled task or RunOnce (C2), and anti-loop
│   │   ├── DownloadVerification.ps1 # Pinned host, SHA-256, signaturePolicy, post-hash MOTW, and offline mode
│   │   ├── SystemElevation.ps1      # Ephemeral NT AUTHORITY\SYSTEM elevation for Gaming Services repair (7.3)
│   │   ├── StoreCdnClient.ps1     # DisplayCatalog v7, FE3 CDN, winget license, C3, and 7.9 HRESULTs
│   │   └── StoreLtscAdapter.ps1  # SHA-256-verified adapter for Softhe/Store-LTSC v1.1.3
│   └── Phases/
│       ├── F0-Preflight.ps1        # System check, privilege, 10 services (C2), policies, clock, and A1
│       ├── F1-UwpBase.ps1          # Store, Purchase App, App Installer with XML license, and XboxIdentity
│       ├── F2-Runtimes.ps1         # VC++ AIO, NetFx3, .NET 4.8, .NET 10 (A3), DirectX, and MFP (N)
│       ├── F3-Xbox.ps1             # Inbox _cw5n1h2txyewy apps, wlidsvc, TokenBroker, Gaming Services, and Xbox
│       ├── F4-Codecs.ps1           # Free OEM HEVC, AV1, VP9, WebMedia, WebP, HEIF, Raw, and fallbacks
│       └── F5-Validation.ps1        # Final matrix, Xbox services, 24-hour events, and JSON report (A2)
├── tools/
│   └── Sign-Modules.ps1            # Authenticode signing for .ps1 and .psm1 modules
└── tests/
    └── Run-Tests.ps1               # Isolated suite covering AST, PS 5.1, guardrails, and section 10 matrix
```

## Exit codes (canonical 0–10 table)

| Code | Meaning |
|---|---|
| `0` | Completed |
| `1` | Nothing to do (desired state already met) |
| `2` | Unsupported build or edition (includes `17763` / LTSC 2019) |
| `3` | Missing administrator privileges |
| `4` | Network or download failure |
| `5` | Hash or signature mismatch |
| `6` | Blocking service or policy |
| `7` | AppX install or registration failure, or fatal error with context *(amendment C4)* |
| `8` | DISM failure |
| `9` | Reboot required; resume armed |
| `10` | Partially completed; repair pending |

`ConvertFrom-StoreLtscExitCode` in `src/Core/ExitCodes.ps1` maps `Softhe/Store-LTSC v1.1.3` exit codes `0–9` to the table above while preserving `UpstreamExitCode` in the JSONL log.

## Operational amendments and policies

- **C1 (ACL and resume task binding against local privilege escalation):** `%ProgramData%\WindowsPostInstaller\` receives a protected ACL granting full control to `SYSTEM` and `BUILTIN\Administrators`, and read and execute access to `BUILTIN\Users`. The `WindowsPostInstaller_Resume` scheduled task (`AtLogOn`, `RunLevel Highest`, no stored password) points exclusively to `%ProgramData%\WindowsPostInstaller\runtime\Bootstrap-LTSC.ps1`, never to `%TEMP%` or user profile directories. The SHA-256 fingerprint of the task XML is stored in `state.json`, modules are verified against `manifest/module-hashes.json` during `-Resume`, and the task is removed in `finally` upon final completion. Resume waits for the initiating administrator account to sign in; signing in with another account leaves the state pending without failing.
- **C2 (`Schedule` service):** preflight F0 checks Task Scheduler. If `Schedule` is disabled and `-FixServices` is not provided, the pipeline falls back to `RunOnce`, logs a filtered-token/UAC warning, and records the degradation in the F5 report.
- **C3 (version exception via `allowForceUpdateFromAnyVersion`):** enabled exclusively for `Microsoft.XboxIdentityProvider`, allowing `-ForceUpdateFromAnyVersion` when transitioning from the legacy version scheme (`2017.*`) to the current scheme (`12.*`), with a warning logged. All other packages enforce the strict no-downgrade rule.
- **A1 (restore point):** if System Protection is disabled, the script logs a warning and continues without enabling the feature.
- **A2 (offline deployment limits reported in F5):**
  - `winget` works offline with the provisioned license XML.
  - `Microsoft Store` and `Store Purchase App` acquire their licenses on the first online connection.
  - Xbox sign-in and the Game Pass library require network access and manual user interaction.
- **A3 (pinned `.NET Desktop Runtime 10`):** updates happen exclusively by bumping the version and SHA-256 hash in `manifest/manifest.json` (`10.0.16`). Dynamic runtime version resolution is prohibited.
- **`sha256-only` exception:** restricted to `VisualCppRedist_AIO_x86_x64.exe` and `VisualCppRedist_AIO-arm64.exe` `v0.107.0` and to scripts or fallbacks explicitly listed in the manifest, always with pinned host, tag, and filename, highlighted in the F5 report. The `-SignedOnly` flag is reserved in the manifest for future implementation with individual Microsoft-signed redistributables.
- **MOTW (`Zone.Identifier`):** `Unblock-File` runs only after a positive SHA-256 match against the manifest, with each removal recorded in the JSONL log and F5 report.

## Offline directory layout (`-Offline -Source <DIR>`)

```text
<OfflineRoot>\
├── manifest.json
├── store\
│   ├── store-packages.json
│   ├── Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.xml
│   └── *.msixbundle / *.appxbundle / *.appx
├── runtimes\
│   ├── VisualCppRedist_AIO_x86_x64.exe (or -arm64.exe)
│   ├── directx_Jun2010_redist.exe
│   └── windowsdesktop-runtime-10.0.16-win-<arch>.exe (optional)
├── sxs\        # Contents of <ISO>:\sources\sxs for NetFx3
└── fod\        # Required only on N editions (ISO Languages and Optional Features)
```

## Module signing

For environments governed by policies requiring signed scripts:

```powershell
# Enterprise certificate
.\tools\Sign-Modules.ps1 -Thumbprint <THUMBPRINT>

# Self-signed lab certificate
.\tools\Sign-Modules.ps1 -NewLabCertificate
```

## Automated tests and manual VM validation

Run the isolated test suite with:

```powershell
pwsh -NoProfile -NonInteractive -File .\tests\Run-Tests.ps1
```

On built-in Windows PowerShell 5.1, replace `pwsh` with `powershell.exe`.

After running the bootstrap inside a Windows virtual machine (Section 10 of the brief), manually confirm five items:

1. Sign in with a Microsoft account in both the Xbox app and the Microsoft Store.
2. Verify that the PC Game Pass library is visible.
3. Capture with Game Bar using the hardware encoder.
4. On an `N` edition (`EnterpriseSN`), sign in with a different account after the mandatory reboot and verify that resume waits without failing while preserving `state.json` and the scheduled task.
5. During the first real Windows run of `VisualCppRedist_AIO_*.exe`, record the observed switches and self-extractor behavior in the JSONL log.
