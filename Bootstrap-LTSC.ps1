#Requires -Version 5.1
<#
.SYNOPSIS
    Bootstrap modular pós-instalação para Windows LTSC 2021 / 2024 e reparo de camada UWP.
.DESCRIPTION
    Reconstrói a camada UWP (Microsoft Store, Store Purchase App, App Installer/winget com XML
    de licença, Xbox Identity Provider), instala runtimes de sistema (VC++ AIO, NetFx3, DirectX
    Jun2010, Media Feature Pack em edição N com gate de reinício), ecossistema Xbox e codecs.
    Inclui emendas C1-C4 e A1-A3.
.NOTES
    Idioma: pt-BR | Requer Windows PowerShell 5.1 64-bit em modo FullLanguage.
    Não altera ativação/licenciamento do Windows e nunca cria exclusões em antivírus.
#>

[CmdletBinding()]
param(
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
    [switch]$SemSleep,
    [switch]$SemRelaunch
)

$ErrorActionPreference = 'Stop'

# 1. Restrição FullLanguage (exit 6: política/restrição bloqueando)
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    Write-Host 'ERRO: modo FullLanguage do PowerShell é obrigatório (política/WDAC/AppLocker detectada).' -ForegroundColor Red
    exit 6
}

# 2. Relançamento automático em Windows PowerShell 5.1 64-bit somente em Windows
if (-not $SemRelaunch -and $env:OS -eq 'Windows_NT' -and ($PSVersionTable.PSVersion.Major -ne 5 -or [IntPtr]::Size -ne 8)) {
    $ps51Path = [System.IO.Path]::Combine($env:SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
    if (Test-Path -LiteralPath $ps51Path) {
        $argsRelaunch = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', $PSCommandPath)
        foreach ($kv in $PSBoundParameters.GetEnumerator()) {
            if ($kv.Value -is [switch]) {
                if ($kv.Value.IsPresent) { $argsRelaunch += "-$($kv.Key)" }
            }
            elseif ($kv.Value -is [array]) {
                foreach ($item in $kv.Value) { $argsRelaunch += @("-$($kv.Key)", [string]$item) }
            }
            else {
                $argsRelaunch += @("-$($kv.Key)", [string]$kv.Value)
            }
        }
        & $ps51Path @argsRelaunch
        exit $LASTEXITCODE
    }
}

$RaizScript = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($RaizScript)) {
    $RaizScript = Split-Path -Parent $MyInvocation.MyCommand.Path
}

# 3. Carregamento dos módulos Core e Phases
$modulosCore = @(
    'CodigosSaida.ps1',
    'ProvedorSistema.ps1',
    'Logging.ps1',
    'ContratoEtapa.ps1',
    'DeteccaoSistema.ps1',
    'MaquinaEstados.ps1',
    'DownloadVerificacao.ps1',
    'ElevacaoSystem.ps1',
    'ClienteStoreCdn.ps1',
    'AdaptadorStoreLtsc.ps1'
)
foreach ($m in $modulosCore) {
    . ([System.IO.Path]::Combine($RaizScript, 'src', 'Core', $m))
}

$modulosFases = @(
    'F0-Preflight.ps1',
    'F1-UwpBase.ps1',
    'F2-Runtimes.ps1',
    'F3-Xbox.ps1',
    'F4-Codecs.ps1',
    'F5-Validacao.ps1'
)
foreach ($f in $modulosFases) {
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

    # Baixa artefatos fixos de runtimes e licença winget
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

    # Baixa pacotes Store via FE3 e registra hashes em store-packages.json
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
                -Mensagem "Não foi possível exportar $($p.name) via FE3: $($_.Exception.Message)"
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

    return [pscustomobject]@{ Sucesso = $true; CodigoSaida = 0; Motivo = "Bundle offline exportado para $Destino (copie sources\sxs para sxs\ e, em edição N, FoD para fod\)." }
}

function Invoke-BootstrapPrincipal {
    param(
        [hashtable]$ScriptBoundParams = @{}
    )
    $prov = Get-ProvedorSistema
    $manifestPath = [System.IO.Path]::Combine($RaizScript, 'manifest', 'manifest.json')
    if (-not (& $prov.TestArquivoExiste -Path $manifestPath)) {
        Write-Host "ERRO: manifesto não encontrado em $manifestPath" -ForegroundColor Red
        return 7
    }
    $manifesto = (& $prov.ReadArquivoTexto -Path $manifestPath) | ConvertFrom-Json

    if ([string]::IsNullOrWhiteSpace($StatePath)) {
        $StatePath = Get-CaminhoEstadoPadrao
    }

    $runId = [guid]::NewGuid().ToString('N').Substring(0, 12)
    $null = Initialize-LogBootstrap -RunId $runId -LogPath $LogPath -DryRun:$DryRun -Quiet:$Quiet -ModoJson:$Json

    $estado = $null
    $todosResultados = New-Object 'System.Collections.Generic.List[object]'
    $codigoFinal = 7
    $aguardandoOutraConta = $false
    $relatorioFinal = $null

    try {
        # C1: garante diretório imutável com ACL restrita fora de DryRun
        if (-not $DryRun) {
            $null = Initialize-DiretorioPipelineSeguro
        }

        # -RevertPolicies: restaura snapshot salvo em state.json e encerra
        if ($RevertPolicies) {
            $estadoExistente = Get-EstadoPersistido -CaminhoEstado $StatePath
            if ($null -eq $estadoExistente) {
                Write-LogEstruturado -Nivel 'INFO' -Fase 'CORE' -Etapa 'RevertPolicies' -Mensagem 'Nenhum state.json encontrado; nada a reverter.'
                $codigoFinal = 1
                return $codigoFinal
            }
            $qtd = Restore-PoliticasBackup -Estado $estadoExistente -DryRun:$DryRun
            Save-EstadoPersistido -Estado $estadoExistente -CaminhoEstado $StatePath -DryRun:$DryRun
            $codigoFinal = if ($qtd -gt 0) { 0 } else { 1 }
            return $codigoFinal
        }

        # -ResetState: limpa state.json e gatilhos de retomada
        if ($ResetState) {
            Clear-RetomadaPosReinicio -DryRun:$DryRun
            if (-not $DryRun -and (& $prov.TestArquivoExiste -Path $StatePath)) {
                & $prov.RemoveArquivo -Path $StatePath
            }
            Write-LogEstruturado -Nivel 'OK' -Fase 'CORE' -Etapa 'ResetState' -Mensagem 'Estado persistido e gatilhos de retomada removidos.'
            $codigoFinal = 0
            return $codigoFinal
        }

        # Validação de estado existente vs -Resume
        $estadoAnterior = Get-EstadoPersistido -CaminhoEstado $StatePath
        if ($Resume) {
            if ($null -eq $estadoAnterior) {
                Write-LogEstruturado -Nivel 'ERROR' -Fase 'CORE' -Etapa 'Resume' -Mensagem "Flag -Resume informada, mas $StatePath não existe."
                $codigoFinal = 7
                return $codigoFinal
            }
            $estado = $estadoAnterior

            # C1: verifica se logon atual é da conta iniciadora e valida fingerprint XML da tarefa
            $chkUser = Test-RetomadaUsuarioEFingerprint -Estado $estado
            if ($chkUser.AguardarContaIniciadora) {
                $aguardandoOutraConta = $true
                Write-LogEstruturado -Nivel 'INFO' -Fase 'CORE' -Etapa 'Resume' -Mensagem $chkUser.Motivo
                $codigoFinal = 9
                return $codigoFinal
            }
            if (-not $chkUser.Permitido) {
                Write-LogEstruturado -Nivel 'ERROR' -Fase 'CORE' -Etapa 'Resume' -Mensagem $chkUser.Motivo
                $codigoFinal = $chkUser.CodigoSaida
                return $codigoFinal
            }

            # C1: valida SHA-256 de todos os módulos antes de executar qualquer etapa no resume
            $chkMod = Test-IntegridadeModulosResume -RaizPipeline $RaizScript -Manifesto $manifesto
            if (-not $chkMod.Valido) {
                Write-LogEstruturado -Nivel 'ERROR' -Fase 'CORE' -Etapa 'IntegridadeModulos' `
                    -Mensagem ("C1: falha na verificação SHA-256 dos módulos no resume: " + ($chkMod.Divergencias -join ' | '))
                $codigoFinal = 5
                return $codigoFinal
            }

            # Restaura parâmetros originais relevantes se não sobrescritos na chamada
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
            $estado.Status = 'EmExecucao'
            Write-LogEstruturado -Nivel 'INFO' -Fase 'CORE' -Etapa 'Resume' `
                -Mensagem "Retomando execução RunId=$($estado.RunId) (RebootCount=$($estado.RebootCount))."
        }
        else {
            if ($null -ne $estadoAnterior -and $estadoAnterior.Status -eq 'ReinicioPendente' -and -not $DryRun) {
                Write-LogEstruturado -Nivel 'ERROR' -Fase 'CORE' -Etapa 'EstadoPendente' `
                    -Mensagem "Existe uma execução pendente de retomada em $StatePath. Use -Resume para continuar ou -ResetState para limpar."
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
            }
            $estado = New-EstadoInicial `
                -RunId $runId `
                -MaxReboots ([int]$manifesto.systemRules.maxReboots) `
                -ResumeMode $ResumeMode `
                -InitiatingUser ([string](& $prov.GetUsuarioAtual)) `
                -ParametrosOriginais $paramsOrig
            Save-EstadoPersistido -Estado $estado -CaminhoEstado $StatePath -DryRun:$DryRun
        }

        # Determina fases ativas (F0 e F5 sempre acompanham quando aplicável)
        $todasFases = @('F0', 'F1', 'F2', 'F3', 'F4', 'F5')
        $fasesAtivas = if ($Phase -and $Phase.Count -gt 0) {
            @('F0') + @($Phase | ForEach-Object { $_.ToUpperInvariant() }) | Select-Object -Unique
        }
        else {
            $todasFases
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
            SemSleep              = [bool]$SemSleep
        }

        # F0 — Preflight (sempre executa)
        $resF0 = Invoke-FaseF0Preflight -Manifesto $manifesto -Estado $estado -Opcoes $opcoes -FasesAtivas $fasesAtivas
        foreach ($r in $resF0.Resultados) { $todosResultados.Add($r) }
        $infoSistema = $resF0.InfoSistema

        # Modo -DownloadOnly / -ExportOffline
        if (($DownloadOnly -or -not [string]::IsNullOrWhiteSpace($ExportOffline)) -and -not $resF0.Abortar) {
            $dirExp = if ($ExportOffline) { $ExportOffline } else { [System.IO.Path]::Combine((& $prov.GetTempPath), "WPI-Offline-$runId") }
            if ($DryRun) {
                Write-LogEstruturado -Nivel 'INFO' -Fase 'EXPORT' -Etapa 'DownloadOnly' -Mensagem "DryRun: exportaria pacote offline para $dirExp."
                $codigoFinal = 0
                return $codigoFinal
            }
            $resExp = Invoke-ExportarPacoteOffline -Destino $dirExp -Manifesto $manifesto -InfoSistema $infoSistema -Estado $estado
            $codigoFinal = $resExp.CodigoSaida
            Write-LogEstruturado -Nivel $(if ($resExp.Sucesso) { 'OK' } else { 'ERROR' }) -Fase 'EXPORT' -Etapa 'DownloadOnly' -Mensagem $resExp.Motivo
            return $codigoFinal
        }

        $abortarFluxo = [bool]$resF0.Abortar

        # F1 — Camada UWP base
        if (-not $abortarFluxo -and ($fasesAtivas -contains 'F1')) {
            $estado.FaseAtual = 'F1'
            $resF1 = Invoke-FaseF1UwpBase -Manifesto $manifesto -InfoSistema $infoSistema -Estado $estado -Opcoes $opcoes
            foreach ($r in $resF1.Resultados) { $todosResultados.Add($r) }
            if ($resF1.Abortar) { $abortarFluxo = $true }
        }

        # F2 — Runtimes de sistema (antes do Xbox para isolar reboot de edição N)
        if (-not $abortarFluxo -and ($fasesAtivas -contains 'F2')) {
            $estado.FaseAtual = 'F2'
            $resF2 = Invoke-FaseF2Runtimes -Manifesto $manifesto -InfoSistema $infoSistema -Estado $estado -Opcoes $opcoes
            foreach ($r in $resF2.Resultados) { $todosResultados.Add($r) }
            if ($resF2.Abortar) { $abortarFluxo = $true }
        }

        # F3 — Ecossistema Xbox
        if (-not $abortarFluxo -and ($fasesAtivas -contains 'F3')) {
            $estado.FaseAtual = 'F3'
            $resF3 = Invoke-FaseF3Xbox -Manifesto $manifesto -InfoSistema $infoSistema -Estado $estado -Opcoes $opcoes
            foreach ($r in $resF3.Resultados) { $todosResultados.Add($r) }
            if ($resF3.Abortar) { $abortarFluxo = $true }
        }

        # F4 — Codecs e extensões de imagem
        if (-not $abortarFluxo -and ($fasesAtivas -contains 'F4')) {
            $estado.FaseAtual = 'F4'
            $resF4 = Invoke-FaseF4Codecs -Manifesto $manifesto -InfoSistema $infoSistema -Estado $estado -Opcoes $opcoes
            foreach ($r in $resF4.Resultados) { $todosResultados.Add($r) }
        }

        # Calcula código de saída antes do gate de reinício
        $codigoFinal = Select-CodigoSaidaAgregado -Resultados $todosResultados.ToArray()

        # Tratamento de gate de reinício (exit 9)
        if ($codigoFinal -eq 9) {
            $itemReinicio = @($todosResultados | Where-Object { $_.Status -eq 'ReinicioNecessario' -or $_.CodigoSaida -eq 9 } | Select-Object -First 1)
            $motivoReinicio = if ($itemReinicio.Count -gt 0 -and $itemReinicio[0].Dados -and $itemReinicio[0].Dados['MotivoReinicio']) {
                [string]$itemReinicio[0].Dados['MotivoReinicio']
            }
            else {
                'Gate de reinício obrigatório.'
            }

            # C1: garante que a retomada aponte exclusivamente para caminho imutável em %ProgramData%\WindowsPostInstaller\runtime\
            $bootstrapImutavel = Copy-PipelineParaDiretorioImutavel -RaizOrigem $RaizScript -DryRun:$DryRun
            $resRet = Register-RetomadaPosReinicio `
                -Estado $estado `
                -CaminhoEstado $StatePath `
                -CaminhoBootstrap $bootstrapImutavel `
                -Motivo $motivoReinicio `
                -ResumeMode ([string]$opcoes.ResumeMode) `
                -NoReboot:$NoReboot `
                -DryRun:$DryRun

            if ($resRet.LoopDetectado) {
                $codigoFinal = 10
                Write-LogEstruturado -Nivel 'ERROR' -Fase 'CORE' -Etapa 'AntiLoopReinicio' -Mensagem $resRet.Detalhes
            }
            else {
                Write-LogEstruturado -Nivel 'WARN' -Fase 'CORE' -Etapa 'GateReinicio' -Mensagem $resRet.Detalhes
                if (-not $NoReboot -and -not $DryRun) {
                    & $prov.InvokeReinicioSistema -AtrasoSegundos 15 -Motivo $motivoReinicio
                }
            }
        }
        else {
            # F5 — Validação e relatório final
            if ($infoSistema -and ($fasesAtivas -contains 'F5')) {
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
        Write-LogEstruturado -Nivel 'ERROR' -Fase 'CORE' -Etapa 'Fatal' -Mensagem "Erro fatal não tratado: $($_.Exception.Message)" -HResult $hrExc
        $codigoFinal = 7
        return $codigoFinal
    }
    finally {
        if ($null -ne $estado -and -not $aguardandoOutraConta) {
            # Restaura políticas temporárias mesmo em caso de Ctrl+C, falha ou gate de reinício
            if (@($estado.BackupPoliticas).Count -gt 0) {
                try {
                    $null = Restore-PoliticasBackup -Estado $estado -DryRun:$DryRun
                    Save-EstadoPersistido -Estado $estado -CaminhoEstado $StatePath -DryRun:$DryRun
                }
                catch {
                    Write-LogEstruturado -Nivel 'ERROR' -Fase 'CORE' -Etapa 'RestaurarPolitica' `
                        -Mensagem "Falha ao restaurar políticas temporárias no finally: $($_.Exception.Message)" `
                        -HResult (Get-HResultDeErro -Erro $_)
                }
            }
            # C1: auto-remove tarefa agendada/RunOnce quando o fluxo encerra definitivamente (não em ReinicioPendente)
            if ($codigoFinal -ne 9 -and -not $DryRun) {
                Clear-RetomadaPosReinicio
            }
        }

        if ($Json) {
            $logCtx = Get-LogContexto
            $saidaJson = [ordered]@{
                CodigoSaida          = $codigoFinal
                DescricaoCodigoSaida = Get-DescricaoCodigoSaida -Codigo $codigoFinal
                DryRun               = [bool]$DryRun
                CaminhoLogJsonl      = $logCtx.CaminhoJsonl
                CaminhoTranscript    = $logCtx.CaminhoTranscript
                Etapas               = $todosResultados.ToArray()
                Relatorio            = $relatorioFinal
            }
            Write-Output ($saidaJson | ConvertTo-Json -Depth 10)
        }

        Stop-LogBootstrap
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $codigoRetornoBootstrap = Invoke-BootstrapPrincipal -ScriptBoundParams $PSBoundParameters
    exit $codigoRetornoBootstrap
}
