#Requires -Version 5.1
<#
.SYNOPSIS
    Modular post-install bootstrap for Windows LTSC 2021 / 2024 and UWP layer repair.
.DESCRIPTION
    Rebuilds the UWP layer (Microsoft Store, Store Purchase App, App Installer/winget with
    license XML, Xbox Identity Provider), installs system runtimes (VC++ AIO, NetFx3,
    DirectX Jun2010, Media Feature Pack on N editions with reboot gate), the Xbox ecosystem,
    and codecs. Includes amendments C1-C4 and A1-A3.
.NOTES
    Code standard: en-US | Runtime UI languages: [1] en-US (default), [2] pt-BR.
    Requires 64-bit Windows PowerShell 5.1 in FullLanguage mode.
    Does not touch Windows activation/licensing and never creates antivirus exclusions.
#>

[CmdletBinding()]
param(
    [ValidateSet('', 'en-US', 'pt-BR')]
    [string]$Language = '',
    [switch]$NoPrompt,
    [switch]$DryRun,
    [string[]]$Phase = @(),
    [string[]]$Only = @(),
    [string[]]$Skip = @(),
    [switch]$Resume,
    [string]$StatePath = '',
    [switch]$ResetState,
    [ValidateSet('ScheduledTask', 'RunOnce')]
    [string]$ResumeMode = 'ScheduledTask',
    [switch]$Offline,
    [string]$Source = '',
    [switch]$DownloadOnly,
    [string]$ExportOffline = '',
    [switch]$NoReboot,
    [switch]$FixServices,
    [switch]$AllowPolicyOverride,
    [switch]$RevertPolicies,
    [ValidateSet('NativeFE3', 'StoreLtsc')]
    [string]$F1Backend = 'NativeFE3',
    [switch]$IncludeOptional,
    [switch]$IncludeLegacyRuntimes,
    [switch]$InstallDotNetDesktop,
    [switch]$EnableCodecFallback,
    [string]$LogPath = '',
    [switch]$Json,
    [switch]$Quiet,
    [switch]$NoSleep,
    [switch]$NoRelaunch
)

$ErrorActionPreference = 'Stop'

# 1. Require FullLanguage mode (exit 6: policy/restriction blocking)
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    Write-Host 'ERROR: PowerShell FullLanguage mode is required (policy/WDAC/AppLocker restriction detected).' -ForegroundColor Red
    exit 6
}

# 2. Relaunch in 64-bit Windows PowerShell 5.1 when running on Windows from another host
if (-not $NoRelaunch -and $env:OS -eq 'Windows_NT' -and ($PSVersionTable.PSVersion.Major -ne 5 -or [IntPtr]::Size -ne 8)) {
    $ps51Path = [System.IO.Path]::Combine($env:SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
    if (Test-Path -LiteralPath $ps51Path) {
        $relaunchArgs = @('-NoProfile', '-ExecutionPolicy', 'RemoteSigned', '-File', $PSCommandPath)
        foreach ($kv in $PSBoundParameters.GetEnumerator()) {
            if ($kv.Value -is [switch]) {
                if ($kv.Value.IsPresent) { $relaunchArgs += "-$($kv.Key)" }
            }
            elseif ($kv.Value -is [array]) {
                foreach ($item in $kv.Value) { $relaunchArgs += @("-$($kv.Key)", [string]$item) }
            }
            else {
                $relaunchArgs += @("-$($kv.Key)", [string]$kv.Value)
            }
        }
        & $ps51Path @relaunchArgs
        exit $LASTEXITCODE
    }
}

$RaizScript = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($RaizScript)) {
    $RaizScript = Split-Path -Parent $MyInvocation.MyCommand.Path
}

# 3. Load Core and Phase modules (en-US filenames)
$coreModules = @(
    'Localization.ps1',
    'ExitCodes.ps1',
    'SystemProvider.ps1',
    'Logging.ps1',
    'StepContract.ps1',
    'SystemDetection.ps1',
    'StateMachine.ps1',
    'DownloadVerification.ps1',
    'SystemElevation.ps1',
    'StoreCdnClient.ps1',
    'StoreLtscAdapter.ps1'
)
foreach ($m in $coreModules) {
    . ([System.IO.Path]::Combine($RaizScript, 'src', 'Core', $m))
}

$phaseModules = @(
    'F0-Preflight.ps1',
    'F1-UwpBase.ps1',
    'F2-Runtimes.ps1',
    'F3-Xbox.ps1',
    'F4-Codecs.ps1',
    'F5-Validation.ps1'
)
foreach ($f in $phaseModules) {
    . ([System.IO.Path]::Combine($RaizScript, 'src', 'Phases', $f))
}

function Invoke-ExportarPacoteOffline {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Destino,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$Manifesto,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$InfoSistema,

        [Parameter(Mandatory = $false)]
        [pscustomobject]$Estado = $null
    )

    $prov = Get-ProvedorSistema
    $dirStore = [System.IO.Path]::Combine($Destino, 'store')
    $dirRuntimes = [System.IO.Path]::Combine($Destino, 'runtimes')
    $dirSxs = [System.IO.Path]::Combine($Destino, 'sxs')
    $dirFod = [System.IO.Path]::Combine($Destino, 'fod')

    foreach ($d in @($Destino, $dirStore, $dirRuntimes, $dirSxs, $dirFod)) {
        if (-not (Test-Path -LiteralPath $d)) {
            $null = New-Item -ItemType Directory -Path $d -Force
        }
    }

    & $prov.CopyArquivo -Origem ([System.IO.Path]::Combine($RaizScript, 'manifest', 'manifest.json')) -Destino ([System.IO.Path]::Combine($Destino, 'manifest.json'))

    # Download pinned runtime artifacts and winget license XML
    $vcMeta = $Manifesto.runtimes.vcredist
    $vcArt = $vcMeta.artifacts.($InfoSistema.Arquitetura)
    if ($vcArt) {
        $dlVc = Invoke-DownloadVerificado -Uri ([string]$vcArt.url) -Destino ([System.IO.Path]::Combine($dirRuntimes, [string]$vcArt.fileName)) `
            -HashEsperado ([string]$vcArt.sha256) -SignaturePolicy ([string]$vcArt.signaturePolicy) -ExigirAuthenticode $false `
            -PinnedHost ([string]$vcMeta.pinnedHost) -AllowedHosts @($vcMeta.allowedHosts) -Estado $Estado
        if (-not $dlVc.Sucesso) { return $dlVc }
    }

    $dxMeta = $Manifesto.runtimes.directxJun2010
    $dlDx = Invoke-DownloadVerificado -Uri ([string]$dxMeta.url) -Destino ([System.IO.Path]::Combine($dirRuntimes, [string]$dxMeta.fileName)) `
        -HashEsperado ([string]$dxMeta.sha256) -SignaturePolicy ([string]$dxMeta.signaturePolicy) -ExigirAuthenticode $true `
        -PinnedHost ([string]$dxMeta.pinnedHost) -AllowedHosts @($dxMeta.allowedHosts) -Estado $Estado
    if (-not $dlDx.Sucesso) { return $dlDx }

    $licMeta = $Manifesto.wingetRelease
    $dlLic = Invoke-DownloadVerificado -Uri ([string]$licMeta.licenseUrl) -Destino ([System.IO.Path]::Combine($dirStore, 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.xml')) `
        -HashEsperado ([string]$licMeta.licenseSha256) -SignaturePolicy ([string]$licMeta.licenseSignaturePolicy) -ExigirAuthenticode $false `
        -PinnedHost ([string]$licMeta.pinnedHost) -AllowedHosts @($licMeta.allowedHosts) -Estado $Estado
    if (-not $dlLic.Sucesso) { return $dlLic }

    if ($InstallDotNetDesktop) {
        $dnMeta = $Manifesto.runtimes.dotnetDesktop10
        $dnArt = $dnMeta.artifacts.($InfoSistema.Arquitetura)
        if ($dnArt) {
            $dlDn = Invoke-DownloadVerificado -Uri ([string]$dnArt.url) -Destino ([System.IO.Path]::Combine($dirRuntimes, [string]$dnArt.fileName)) `
                -HashEsperado ([string]$dnArt.sha256) -SignaturePolicy ([string]$dnArt.signaturePolicy) -ExigirAuthenticode $true `
                -PinnedHost ([string]$dnMeta.pinnedHost) -AllowedHosts @($dnMeta.allowedHosts) -Estado $Estado
            if (-not $dlDn.Sucesso) { return $dlDn }
        }
    }

    if ($EnableCodecFallback) {
        foreach ($fb in @($Manifesto.optionalCodecFallbacks)) {
            $dlFb = Invoke-DownloadVerificado -Uri ([string]$fb.url) -Destino ([System.IO.Path]::Combine($dirRuntimes, [string]$fb.fileName)) `
                -HashEsperado ([string]$fb.sha256) -SignaturePolicy ([string]$fb.signaturePolicy) -ExigirAuthenticode $false `
                -PinnedHost ([string]$fb.pinnedHost) -AllowedHosts @($fb.allowedHosts) -Estado $Estado
            if (-not $dlFb.Sucesso) { return $dlFb }
        }
    }

    # Download Store packages via FE3 and record SHA-256 hashes in store-packages.json
    $storeFiles = @()
    $storePkgs = @($Manifesto.uwpPackages | Where-Object { $_.phase -in @('F1', 'F3', 'F4') })
    foreach ($p in $storePkgs) {
        try {
            $cat = Resolve-CatalogoDisplayCatalog -Pacote $p -Manifesto $Manifesto
            $lista = @(Get-PacotesFe3PorCategoria -CategoryId $cat.WuCategoryId -InfoSistema $InfoSistema -Manifesto $Manifesto)
            $app = @($lista | Where-Object { -not $_.IsFramework -and $_.Nome -eq $p.name } | Select-Object -First 1)
            if ($app.Count -gt 0) {
                $url = Get-Fe3UrlDownload -PacoteFe3 $app[0] -Manifesto $Manifesto
                $dest = [System.IO.Path]::Combine($dirStore, $app[0].FileName)
                $dl = Invoke-DownloadVerificado -Uri $url -Destino $dest -HashEsperado $app[0].Sha256 -SignaturePolicy 'authenticode-microsoft-and-sha256' -ExigirAuthenticode $true -Estado $Estado
                if ($dl.Sucesso) {
                    $storeFiles += [pscustomobject]@{ Name = $app[0].FileName; Sha256 = $app[0].Sha256; Package = [string]$p.name }
                }
            }
        }
        catch {
            Write-LogEstruturado -Nivel 'WARN' -Fase 'EXPORT' -Etapa ([string]$p.name) `
                -Mensagem "Failed to export $($p.name) via FE3: $($_.Exception.Message)"
        }
    }

    $storeManifest = [ordered]@{
        SchemaVersion = 1
        Build         = $InfoSistema.CurrentBuild
        OsArch        = $InfoSistema.Arquitetura
        GeneratedAt   = [System.DateTime]::UtcNow.ToString('o')
        Files         = $storeFiles
    }
    $provRef = Get-ProvedorSistema
    & $provRef.WriteArquivoTexto -Path ([System.IO.Path]::Combine($dirStore, 'store-packages.json')) -Conteudo ($storeManifest | ConvertTo-Json -Depth 6)

    return [pscustomobject]@{
        Sucesso     = $true
        CodigoSaida = 0
        Motivo      = "Offline bundle exported to $Destino (copy sources\sxs to sxs\ and, on N editions, FoD content to fod\)."
    }
}

function Invoke-BootstrapPrincipal {
    param(
        [hashtable]$ScriptBoundParams = @{}
    )
    $prov = Get-ProvedorSistema
    $manifestPath = [System.IO.Path]::Combine($RaizScript, 'manifest', 'manifest.json')
    if (-not (& $prov.TestArquivoExiste -Path $manifestPath)) {
        Write-Host "ERROR: manifest not found at $manifestPath" -ForegroundColor Red
        return 7
    }
    $manifesto = (& $prov.ReadArquivoTexto -Path $manifestPath) | ConvertFrom-Json

    if ([string]::IsNullOrWhiteSpace($StatePath)) {
        $StatePath = Get-CaminhoEstadoPadrao
    }

    # Resolve operator language ([1] en-US / [2] pt-BR) before starting execution
    $existingForLang = Get-EstadoPersistido -CaminhoEstado $StatePath
    $savedLang = ''
    if ($Resume -and $null -ne $existingForLang -and $existingForLang.PSObject.Properties['Language']) {
        $savedLang = [string]$existingForLang.Language
    }
    $selectedLanguage = Select-OperatorLanguage `
        -ExplicitLanguage $Language `
        -SavedLanguage $savedLang `
        -NonInteractive:([bool]($Quiet -or $Json -or $NoPrompt))

    $runId = [guid]::NewGuid().ToString('N').Substring(0, 12)
    $null = Initialize-LogBootstrap -RunId $runId -LogPath $LogPath -DryRun:$DryRun -Quiet:$Quiet -ModoJson:$Json

    $estado = $null
    $todosResultados = New-Object 'System.Collections.Generic.List[object]'
    $codigoFinal = 7
    $aguardandoOutraConta = $false
    $relatorioFinal = $null

    try {
        # C1: ensure immutable pipeline directory with restricted ACL outside DryRun
        if (-not $DryRun) {
            $null = Initialize-DiretorioPipelineSeguro
        }

        # -RevertPolicies: restore snapshot saved in state.json and exit
        if ($RevertPolicies) {
            $estadoExistente = Get-EstadoPersistido -CaminhoEstado $StatePath
            if ($null -eq $estadoExistente) {
                Write-LogEstruturado -Nivel 'INFO' -Fase 'CORE' -Etapa 'RevertPolicies' -Mensagem 'No state.json found; nothing to revert.'
                $codigoFinal = 1
                return $codigoFinal
            }
            $qtd = Restore-PoliticasBackup -Estado $estadoExistente -DryRun:$DryRun
            Save-EstadoPersistido -Estado $estadoExistente -CaminhoEstado $StatePath -DryRun:$DryRun
            $codigoFinal = if ($qtd -gt 0) { 0 } else { 1 }
            return $codigoFinal
        }

        # -ResetState: remove state.json and resume triggers
        if ($ResetState) {
            Clear-RetomadaPosReinicio -DryRun:$DryRun
            if (-not $DryRun -and (& $prov.TestArquivoExiste -Path $StatePath)) {
                & $prov.RemoveArquivo -Path $StatePath
            }
            Write-LogEstruturado -Nivel 'OK' -Fase 'CORE' -Etapa 'ResetState' -Mensagem 'Persisted state and resume triggers removed.'
            $codigoFinal = 0
            return $codigoFinal
        }

        # Validate existing state against -Resume
        $estadoAnterior = Get-EstadoPersistido -CaminhoEstado $StatePath
        if ($Resume) {
            if ($null -eq $estadoAnterior) {
                Write-LogEstruturado -Nivel 'ERROR' -Fase 'CORE' -Etapa 'Resume' -Mensagem "-Resume was specified, but $StatePath does not exist."
                $codigoFinal = 7
                return $codigoFinal
            }
            $estado = $estadoAnterior

            # C1: verify initiating administrator account and task XML fingerprint
            $chkUser = Test-RetomadaUsuarioEFingerprint -Estado $estado
            if ($chkUser.AguardarContaIniciadora) {
                $aguardandoOutraConta = $true
                Write-LogEstruturado -Nivel 'INFO' -Fase 'CORE' -Etapa 'Resume' -Mensagem (Get-LocalizedText -Key 'WarnResumeWaitUser' -Args @($chkUser.Motivo))
                $codigoFinal = 9
                return $codigoFinal
            }
            if (-not $chkUser.Permitido) {
                Write-LogEstruturado -Nivel 'ERROR' -Fase 'CORE' -Etapa 'Resume' -Mensagem (Get-LocalizedText -Key 'ErrResumeUserXml' -Args @($chkUser.Motivo))
                $codigoFinal = $chkUser.CodigoSaida
                return $codigoFinal
            }

            # C1: verify SHA-256 of all modules before executing any resumed step
            $chkMod = Test-IntegridadeModulosResume -RaizPipeline $RaizScript -Manifesto $manifesto
            if (-not $chkMod.Valido) {
                $mismatchList = ($chkMod.Divergencias -join ' | ')
                Write-LogEstruturado -Nivel 'ERROR' -Fase 'CORE' -Etapa 'ModuleIntegrity' `
                    -Mensagem (Get-LocalizedText -Key 'ErrResumeIntegrity' -Args @($mismatchList))
                $codigoFinal = 5
                return $codigoFinal
            }

            # Restore original parameters if not overridden on this invocation
            if ($estado.ParametrosOriginais) {
                if (-not $ScriptBoundParams.ContainsKey('Offline') -and $estado.ParametrosOriginais.PSObject.Properties['Offline']) {
                    $Offline = [bool]$estado.ParametrosOriginais.Offline
                }
                if (-not $ScriptBoundParams.ContainsKey('Source') -and $estado.ParametrosOriginais.PSObject.Properties['Source']) {
                    $Source = [string]$estado.ParametrosOriginais.Source
                }
                if (-not $ScriptBoundParams.ContainsKey('FixServices') -and $estado.ParametrosOriginais.PSObject.Properties['FixServices']) {
                    $FixServices = [bool]$estado.ParametrosOriginais.FixServices
                }
                if (-not $ScriptBoundParams.ContainsKey('AllowPolicyOverride') -and $estado.ParametrosOriginais.PSObject.Properties['AllowPolicyOverride']) {
                    $AllowPolicyOverride = [bool]$estado.ParametrosOriginais.AllowPolicyOverride
                }
                if (-not $ScriptBoundParams.ContainsKey('IncludeOptional') -and $estado.ParametrosOriginais.PSObject.Properties['IncludeOptional']) {
                    $IncludeOptional = [bool]$estado.ParametrosOriginais.IncludeOptional
                }
                if (-not $ScriptBoundParams.ContainsKey('IncludeLegacyRuntimes') -and $estado.ParametrosOriginais.PSObject.Properties['IncludeLegacyRuntimes']) {
                    $IncludeLegacyRuntimes = [bool]$estado.ParametrosOriginais.IncludeLegacyRuntimes
                }
                if (-not $ScriptBoundParams.ContainsKey('InstallDotNetDesktop') -and $estado.ParametrosOriginais.PSObject.Properties['InstallDotNetDesktop']) {
                    $InstallDotNetDesktop = [bool]$estado.ParametrosOriginais.InstallDotNetDesktop
                }
                if (-not $ScriptBoundParams.ContainsKey('EnableCodecFallback') -and $estado.ParametrosOriginais.PSObject.Properties['EnableCodecFallback']) {
                    $EnableCodecFallback = [bool]$estado.ParametrosOriginais.EnableCodecFallback
                }
                if (-not $ScriptBoundParams.ContainsKey('ResumeMode') -and $estado.ResumeMode) {
                    $ResumeMode = [string]$estado.ResumeMode
                }
            }
            $estado | Add-Member -MemberType NoteProperty -Name 'Language' -Value $selectedLanguage -Force
            $estado.Status = 'EmExecucao'
            Write-LogEstruturado -Nivel 'INFO' -Fase 'CORE' -Etapa 'Resume' `
                -Mensagem "Resuming RunId=$($estado.RunId) (RebootCount=$($estado.RebootCount), Language=$selectedLanguage)."
        }
        else {
            if ($null -ne $estadoAnterior -and $estadoAnterior.Status -eq 'ReinicioPendente' -and -not $DryRun) {
                Write-LogEstruturado -Nivel 'ERROR' -Fase 'CORE' -Etapa 'PendingState' `
                    -Mensagem "A pending resume state exists at $StatePath. Use -Resume to continue or -ResetState to clear it."
                $codigoFinal = 9
                return $codigoFinal
            }
            $paramsOrig = @{
                Offline               = [bool]$Offline
                Source                = [string]$Source
                FixServices           = [bool]$FixServices
                AllowPolicyOverride   = [bool]$AllowPolicyOverride
                IncludeOptional       = [bool]$IncludeOptional
                IncludeLegacyRuntimes = [bool]$IncludeLegacyRuntimes
                InstallDotNetDesktop  = [bool]$InstallDotNetDesktop
                EnableCodecFallback   = [bool]$EnableCodecFallback
                F1Backend             = [string]$F1Backend
                Language              = [string]$selectedLanguage
            }
            $estado = New-EstadoInicial `
                -RunId $runId `
                -MaxReboots ([int]$manifesto.systemRules.maxReboots) `
                -ResumeMode $ResumeMode `
                -InitiatingUser ([string](& $prov.GetUsuarioAtual)) `
                -ParametrosOriginais $paramsOrig
            $estado | Add-Member -MemberType NoteProperty -Name 'Language' -Value $selectedLanguage -Force
            Save-EstadoPersistido -Estado $estado -CaminhoEstado $StatePath -DryRun:$DryRun
        }

        # Active phases (F0 always runs first)
        $allPhases = @('F0', 'F1', 'F2', 'F3', 'F4', 'F5')
        $activePhases = if ($Phase -and $Phase.Count -gt 0) {
            @('F0') + @($Phase | ForEach-Object { $_.ToUpperInvariant() }) | Select-Object -Unique
        }
        else {
            $allPhases
        }
        Set-FiltroEtapas -Only $Only -Skip $Skip

        $opcoes = @{
            DryRun                = [bool]$DryRun
            Offline               = [bool]$Offline
            Source                = [string]$Source
            DownloadOnly          = [bool]$DownloadOnly
            NoReboot              = [bool]$NoReboot
            FixServices           = [bool]$FixServices
            AllowPolicyOverride   = [bool]$AllowPolicyOverride
            ResumeMode            = [string]$ResumeMode
            F1Backend             = [string]$F1Backend
            IncludeOptional       = [bool]$IncludeOptional
            IncludeLegacyRuntimes = [bool]$IncludeLegacyRuntimes
            InstallDotNetDesktop  = [bool]$InstallDotNetDesktop
            EnableCodecFallback   = [bool]$EnableCodecFallback
            SemSleep              = [bool]$NoSleep
            Language              = [string]$selectedLanguage
        }

        # F0 - Preflight (always runs)
        $resF0 = Invoke-FaseF0Preflight -Manifesto $manifesto -Estado $estado -Opcoes $opcoes -FasesAtivas $activePhases
        foreach ($r in $resF0.Resultados) { $todosResultados.Add($r) }
        $infoSistema = $resF0.InfoSistema

        # -DownloadOnly / -ExportOffline mode
        if (($DownloadOnly -or -not [string]::IsNullOrWhiteSpace($ExportOffline)) -and -not $resF0.Abortar) {
            $dirExp = if ($ExportOffline) { $ExportOffline } else { [System.IO.Path]::Combine((& $prov.GetTempPath), "WPI-Offline-$runId") }
            if ($DryRun) {
                Write-LogEstruturado -Nivel 'INFO' -Fase 'EXPORT' -Etapa 'DownloadOnly' -Mensagem "DryRun: would export offline bundle to $dirExp."
                $codigoFinal = 0
                return $codigoFinal
            }
            $resExp = Invoke-ExportarPacoteOffline -Destino $dirExp -Manifesto $manifesto -InfoSistema $infoSistema -Estado $estado
            $codigoFinal = $resExp.CodigoSaida
            Write-LogEstruturado -Nivel $(if ($resExp.Sucesso) { 'OK' } else { 'ERROR' }) -Fase 'EXPORT' -Etapa 'DownloadOnly' -Mensagem $resExp.Motivo
            return $codigoFinal
        }

        $abortFlow = [bool]$resF0.Abortar

        # F1 - Base UWP layer
        if (-not $abortFlow -and ($activePhases -contains 'F1')) {
            $estado.FaseAtual = 'F1'
            $resF1 = Invoke-FaseF1UwpBase -Manifesto $manifesto -InfoSistema $infoSistema -Estado $estado -Opcoes $opcoes
            foreach ($r in $resF1.Resultados) { $todosResultados.Add($r) }
            if ($resF1.Abortar) { $abortFlow = $true }
        }

        # F2 - System runtimes (before Xbox to isolate N-edition reboot gate)
        if (-not $abortFlow -and ($activePhases -contains 'F2')) {
            $estado.FaseAtual = 'F2'
            $resF2 = Invoke-FaseF2Runtimes -Manifesto $manifesto -InfoSistema $infoSistema -Estado $estado -Opcoes $opcoes
            foreach ($r in $resF2.Resultados) { $todosResultados.Add($r) }
            if ($resF2.Abortar) { $abortFlow = $true }
        }

        # F3 - Xbox ecosystem
        if (-not $abortFlow -and ($activePhases -contains 'F3')) {
            $estado.FaseAtual = 'F3'
            $resF3 = Invoke-FaseF3Xbox -Manifesto $manifesto -InfoSistema $infoSistema -Estado $estado -Opcoes $opcoes
            foreach ($r in $resF3.Resultados) { $todosResultados.Add($r) }
            if ($resF3.Abortar) { $abortFlow = $true }
        }

        # F4 - Codecs and image extensions
        if (-not $abortFlow -and ($activePhases -contains 'F4')) {
            $estado.FaseAtual = 'F4'
            $resF4 = Invoke-FaseF4Codecs -Manifesto $manifesto -InfoSistema $infoSistema -Estado $estado -Opcoes $opcoes
            foreach ($r in $resF4.Resultados) { $todosResultados.Add($r) }
        }

        # Compute aggregate exit code before reboot gate
        $codigoFinal = Select-CodigoSaidaAgregado -Resultados $todosResultados.ToArray()

        # Reboot gate handling (exit 9)
        if ($codigoFinal -eq 9) {
            $rebootItem = @($todosResultados | Where-Object { $_.Status -eq 'ReinicioNecessario' -or $_.CodigoSaida -eq 9 } | Select-Object -First 1)
            $rebootReason = if ($rebootItem.Count -gt 0 -and $rebootItem[0].Dados -and $rebootItem[0].Dados['MotivoReinicio']) {
                [string]$rebootItem[0].Dados['MotivoReinicio']
            }
            else {
                'Mandatory reboot gate.'
            }

            # C1: ensure resume always points to immutable %ProgramData%\WindowsPostInstaller\runtime\
            $immutableBootstrap = Copy-PipelineParaDiretorioImutavel -RaizOrigem $RaizScript -DryRun:$DryRun
            $resRet = Register-RetomadaPosReinicio `
                -Estado $estado `
                -CaminhoEstado $StatePath `
                -CaminhoBootstrap $immutableBootstrap `
                -Motivo $rebootReason `
                -ResumeMode ([string]$opcoes.ResumeMode) `
                -NoReboot:$NoReboot `
                -DryRun:$DryRun

            if ($resRet.LoopDetectado) {
                $codigoFinal = 10
                Write-LogEstruturado -Nivel 'ERROR' -Fase 'CORE' -Etapa 'AntiLoopReboot' -Mensagem $resRet.Detalhes
            }
            else {
                Write-LogEstruturado -Nivel 'WARN' -Fase 'CORE' -Etapa 'RebootGate' -Mensagem $resRet.Detalhes
                if (-not $Quiet -and -not $Json) {
                    Write-Host (Get-LocalizedText -Key 'LabelRebootArmed') -ForegroundColor Yellow
                }
                if (-not $NoReboot -and -not $DryRun) {
                    & $prov.InvokeReinicioSistema -AtrasoSegundos 15 -Motivo $rebootReason
                }
            }
        }
        else {
            # F5 - Validation and final report
            if ($infoSistema -and ($activePhases -contains 'F5')) {
                $estado.FaseAtual = 'F5'
                $resF5 = Invoke-FaseF5Validacao -Manifesto $manifesto -InfoSistema $infoSistema -Estado $estado -ResultadosAnteriores $todosResultados.ToArray() -Opcoes $opcoes
                $relatorioFinal = $resF5.Relatorio
                $todosResultados.Add($resF5.ResultadoEtapa)
            }
            $estado.Status = if ($codigoFinal -in @(0, 1)) { 'Concluido' } elseif ($codigoFinal -eq 10) { 'ConcluidoParcial' } else { 'Falha' }
            Save-EstadoPersistido -Estado $estado -CaminhoEstado $StatePath -DryRun:$DryRun
        }

        return $codigoFinal
    }
    catch {
        $hrExc = Get-HResultDeErro -Erro $_
        Write-LogEstruturado -Nivel 'ERROR' -Fase 'CORE' -Etapa 'Fatal' -Mensagem "Unhandled fatal error: $($_.Exception.Message)" -HResult $hrExc
        $codigoFinal = 7
        return $codigoFinal
    }
    finally {
        if ($null -ne $estado -and -not $aguardandoOutraConta) {
            # Restore temporary policy overrides even on Ctrl+C, failure, or reboot gate
            if (@($estado.BackupPoliticas).Count -gt 0) {
                try {
                    $null = Restore-PoliticasBackup -Estado $estado -DryRun:$DryRun
                    Save-EstadoPersistido -Estado $estado -CaminhoEstado $StatePath -DryRun:$DryRun
                }
                catch {
                    Write-LogEstruturado -Nivel 'ERROR' -Fase 'CORE' -Etapa 'RestorePolicy' `
                        -Mensagem "Failed to restore temporary policy overrides in finally block: $($_.Exception.Message)" `
                        -HResult (Get-HResultDeErro -Erro $_)
                }
            }
            # C1: auto-remove scheduled task/RunOnce on final completion (not when RebootPending)
            if ($codigoFinal -ne 9 -and -not $DryRun) {
                Clear-RetomadaPosReinicio
            }
        }

        $exitDesc = Get-ExitCodeDescription -Code $codigoFinal
        if (-not $Quiet -and -not $Json) {
            $logCtxSummary = Get-LogContexto
            Write-Host ''
            Write-Host (Get-LocalizedText -Key 'BannerSummary' -Args @($codigoFinal, $exitDesc, $runId)) -ForegroundColor Cyan
            if ($logCtxSummary.CaminhoJsonl) {
                Write-Host ("  " + (Get-LocalizedText -Key 'LabelLogPath') + ": $($logCtxSummary.CaminhoJsonl)")
            }
            Write-Host ("  " + (Get-LocalizedText -Key 'LabelStatePath') + ": $StatePath")
            if ($Offline) {
                Write-Host ("  " + (Get-LocalizedText -Key 'LabelOfflineNote')) -ForegroundColor Yellow
            }
        }

        if ($Json) {
            $logCtx = Get-LogContexto
            $jsonOutput = [ordered]@{
                Language             = $selectedLanguage
                CodigoSaida          = $codigoFinal
                DescricaoCodigoSaida = $exitDesc
                DryRun               = [bool]$DryRun
                CaminhoLogJsonl      = $logCtx.CaminhoJsonl
                CaminhoTranscript    = $logCtx.CaminhoTranscript
                Etapas               = $todosResultados.ToArray()
                Relatorio            = $relatorioFinal
            }
            Write-Output ($jsonOutput | ConvertTo-Json -Depth 10)
        }

        Stop-LogBootstrap
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $bootstrapExitCode = Invoke-BootstrapPrincipal -ScriptBoundParams $PSBoundParameters
    exit $bootstrapExitCode
}
