#Requires -Version 5.1
<#
.SYNOPSIS
    Phase F0 - Preflight (no package installations).
.DESCRIPTION
    Runs Registry detection, privilege/session checks, audit of the 10 required services
    (including Schedule - amendment C2), policy audit (read-only unless -AllowPolicyOverride),
    clock skew check, disk/network or offline pre-validation, and restore point (A1).
#>

function Invoke-FaseF0Preflight {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Manifesto,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$Estado,

        [Parameter(Mandatory = $true)]
        [hashtable]$Opcoes,

        [Parameter(Mandatory = $true)]
        [string[]]$FasesAtivas
    )

    $prov = Get-ProvedorSistema
    $resultados = New-Object 'System.Collections.Generic.List[object]'
    $dryRun = [bool]$Opcoes.DryRun
    $offline = [bool]$Opcoes.Offline
    $source = [string]$Opcoes.Source
    $fixServices = [bool]$Opcoes.FixServices
    $allowPolicy = [bool]$Opcoes.AllowPolicyOverride
    $downloadOnly = [bool]$Opcoes.DownloadOnly

    # Shared variable across steps in this phase and returned to the orchestrator
    $script:F0InfoSistema = $null

    # F0.01 - System detection (never by marketing name/Caption)
    $r1 = Invoke-Etapa -Fase 'F0' -Etapa 'F0.01-DetectarSistema' -DryRun:$false -Detectar {
        $info = Get-InfoSistema -Manifesto $Manifesto
        $script:F0InfoSistema = $info
        $Estado.Build = $info.CurrentBuild
        $Estado.Arquitetura = $info.Arquitetura

        if (-not $info.BuildSuportado) {
            return [pscustomobject]@{
                Satisfeito  = $false
                ErroFatal   = $true
                CodigoSaida = 2
                Versao      = "$($info.CurrentBuild).$($info.UBR)"
                Detalhes    = "Build $($info.CurrentBuild) ($($info.EditionID)) is not supported. LTSC 2019 (17763) and builds < $($Manifesto.systemRules.minimumSupportedBuild) are out of scope."
                Dados       = @{ InfoSistema = $info }
            }
        }

        $arqsSuportadas = @($Manifesto.systemRules.supportedArchitectures)
        if ($arqsSuportadas -notcontains $info.Arquitetura) {
            return [pscustomobject]@{
                Satisfeito  = $false
                ErroFatal   = $true
                CodigoSaida = 2
                Versao      = "$($info.CurrentBuild).$($info.UBR)"
                Detalhes    = "Architecture '$($info.Arquitetura)' is not supported. Supported: $($arqsSuportadas -join ', ')."
                Dados       = @{ InfoSistema = $info }
            }
        }

        return [pscustomobject]@{
            Satisfeito = $true
            Versao     = "$($info.CurrentBuild).$($info.UBR)"
            Detalhes   = "Sistema detectado: EditionID=$($info.EditionID), Build=$($info.CurrentBuild).$($info.UBR), DisplayVersion=$($info.DisplayVersion), Arch=$($info.Arquitetura), EdicaoN=$($info.EdicaoN), RamoUwp=$($info.RamoUwp)."
            Dados      = @{ InfoSistema = $info }
        }
    } -Agir {
        return [pscustomobject]@{ Status = 'Concluido' }
    } -Verificar {
        return [pscustomobject]@{ Satisfeito = $true }
    }
    $resultados.Add($r1)
    $info = $script:F0InfoSistema
    if ($r1.Status -eq 'Falha') {
        return [pscustomobject]@{ InfoSistema = $info; Resultados = $resultados.ToArray(); Abortar = $true }
    }

    # F0.02 - Administrator privileges and Session 0 warning
    $r2 = Invoke-Etapa -Fase 'F0' -Etapa 'F0.02-VerificarPrivilegios' -DryRun:$false -Detectar {
        if (-not $downloadOnly -and -not $info.EhAdmin) {
            return [pscustomobject]@{
                Satisfeito  = $false
                ErroFatal   = $true
                CodigoSaida = 3
                Detalhes    = 'Administrator privileges are required. Run the bootstrap in an elevated session.'
            }
        }
        $notaSessao = ''
        if ($info.SessionId -eq 0 -and -not $info.EhSystem -and $info.CurrentBuild -ge 26100) {
            $notaSessao = ' WARNING: Session 0 under a non-SYSTEM account on build >= 26100 may fail AppX registration with 0x80070005.'
            Write-LogEstruturado -Nivel 'WARN' -Fase 'F0' -Etapa 'F0.02-VerificarPrivilegios' -Mensagem $notaSessao.Trim()
        }
        return [pscustomobject]@{
            Satisfeito = $true
            Detalhes   = "Admin=$($info.EhAdmin), SYSTEM=$($info.EhSystem), SessionId=$($info.SessionId).$notaSessao"
        }
    } -Agir {
        return [pscustomobject]@{ Status = 'Concluido' }
    } -Verificar {
        return [pscustomobject]@{ Satisfeito = $true }
    }
    $resultados.Add($r2)
    if ($r2.Status -eq 'Falha') {
        return [pscustomobject]@{ InfoSistema = $info; Resultados = $resultados.ToArray(); Abortar = $true }
    }

    # F0.03 - Status of the 10 monitored services (including Schedule - amendment C2)
    $r3 = Invoke-Etapa -Fase 'F0' -Etapa 'F0.03-VerificarServicos' -DryRun:$dryRun -Detectar {
        $bloqueadores = @()
        $desativadosOpcionais = @()
        $scheduleBloqueado = $false
        $mapaServicos = @()

        foreach ($svcDef in @($Manifesto.services)) {
            $st = & $prov.GetServicoStatus -Nome ([string]$svcDef.name)
            $desativado = (-not $st.Existe -or $st.StartValue -eq 4 -or $st.StartType -eq 'Disabled')
            $mapaServicos += [pscustomobject]@{
                Name       = [string]$svcDef.name
                Existe     = $st.Existe
                Status     = $st.Status
                StartType  = $st.StartType
                StartValue = $st.StartValue
                Required   = [bool]$svcDef.required
            }

            if ($desativado) {
                if ([bool]$svcDef.required) {
                    $bloqueadores += [string]$svcDef.name
                }
                elseif ([bool]$svcDef.resumeDependency) {
                    $scheduleBloqueado = $true
                    $desativadosOpcionais += [string]$svcDef.name
                }
                else {
                    $desativadosOpcionais += [string]$svcDef.name
                }
            }
        }

        if ($bloqueadores.Count -gt 0 -and -not $fixServices) {
            return [pscustomobject]@{
                Satisfeito  = $false
                ErroFatal   = $true
                CodigoSaida = 6
                Detalhes    = "Required service(s) disabled or missing: $($bloqueadores -join ', '). Re-run with -FixServices to set them to Manual."
                Dados       = @{ Servicos = $mapaServicos }
            }
        }

        if ($bloqueadores.Count -gt 0 -or ($desativadosOpcionais.Count -gt 0 -and $fixServices)) {
            return [pscustomobject]@{
                Satisfeito    = $false
                AcaoPlanejada = "Re-enable service(s) to Manual: $((@($bloqueadores) + @($desativadosOpcionais)) -join ', ')"
                Detalhes      = "Disabled services detected."
                Dados         = @{
                    Bloqueadores         = $bloqueadores
                    DesativadosOpcionais = $desativadosOpcionais
                    ScheduleBloqueado    = $scheduleBloqueado
                    Servicos             = $mapaServicos
                }
            }
        }

        # C2: Schedule disabled without -FixServices -> degrade to RunOnce with explicit WARN
        if ($scheduleBloqueado -and -not $fixServices -and $Opcoes.ResumeMode -eq 'ScheduledTask') {
            $Opcoes.ResumeMode = 'RunOnce'
            $msgC2 = 'C2: Schedule service (Task Scheduler) is disabled without -FixServices. Resume degraded to RunOnce (subject to filtered token/UAC prompt).'
            Write-LogEstruturado -Nivel 'WARN' -Fase 'F0' -Etapa 'F0.03-VerificarServicos' -Mensagem $msgC2
            $Estado.ResumeMode = 'RunOnce'
            $Estado.DegradacaoRetomada = [pscustomobject]@{
                Motivo       = $msgC2
                ModoOriginal = 'ScheduledTask'
                ModoEfetivo  = 'RunOnce'
                Servico      = 'Schedule'
                EmUtc        = [System.DateTime]::UtcNow.ToString('o')
            }
        }

        if ($desativadosOpcionais.Count -gt 0) {
            Write-LogEstruturado -Nivel 'WARN' -Fase 'F0' -Etapa 'F0.03-VerificarServicos' `
                -Mensagem "Auxiliary services disabled (reported without changes): $($desativadosOpcionais -join ', '). Use -FixServices to configure them as Manual."
        }

        return [pscustomobject]@{
            Satisfeito = $true
            Detalhes   = "All $(@($Manifesto.services).Count) services verified (Schedule/C2 evaluated)."
            Dados      = @{ Servicos = $mapaServicos }
        }
    } -Agir {
        param($det)
        $alvos = @($det.Dados.Bloqueadores) + @($det.Dados.DesativadosOpcionais) | Select-Object -Unique
        $precisaReboot = $false
        $acoes = @()
        $scheduleFalhou = $false

        foreach ($nomeSvc in $alvos) {
            $resSvc = & $prov.SetServicoManual -Nome $nomeSvc
            $acoes += "$nomeSvc ($($resSvc.Mensagem))"
            if (-not $resSvc.AplicavelAgora -and (@($det.Dados.Bloqueadores) -contains $nomeSvc)) {
                $precisaReboot = $true
            }
            if ($resSvc.AplicavelAgora -and ($nomeSvc -in @('AppXSvc', 'StateRepository', 'Schedule'))) {
                try {
                    & $prov.StartServico -Nome $nomeSvc
                }
                catch {
                    if ($nomeSvc -eq 'Schedule') {
                        $scheduleFalhou = $true
                    }
                    Write-LogEstruturado -Nivel 'WARN' -Fase 'F0' -Etapa 'F0.03-VerificarServicos' `
                        -Mensagem "Unable to start service ${nomeSvc} immediately: $($_.Exception.Message)" `
                        -HResult (Get-HResultDeErro -Erro $_)
                }
            }
        }

        if ($scheduleFalhou -and $Opcoes.ResumeMode -eq 'ScheduledTask') {
            $msgC2 = 'C2: Task Scheduler (Schedule) could not be started. Resume degraded to RunOnce (UAC WARN).'
            Write-LogEstruturado -Nivel 'WARN' -Fase 'F0' -Etapa 'F0.03-VerificarServicos' -Mensagem $msgC2
            $Opcoes.ResumeMode = 'RunOnce'
            $Estado.DegradacaoRetomada = [pscustomobject]@{
                Motivo       = $msgC2
                ModoOriginal = 'ScheduledTask'
                ModoEfetivo  = 'RunOnce'
                Servico      = 'Schedule'
                EmUtc        = [System.DateTime]::UtcNow.ToString('o')
            }
        }

        if ($precisaReboot) {
            return [pscustomobject]@{
                Status      = 'ReinicioNecessario'
                CodigoSaida = 9
                AcaoTomada  = 'Re-enabled via registry (AppXSvc/StateRepository)'
                Detalhes    = ($acoes -join ' | ') + ' | Reboot required for SCM to apply the new startup type.'
                Dados       = @{ MotivoReinicio = 'AppXSvc/StateRepository alterados via registro (-FixServices).' }
            }
        }

        return [pscustomobject]@{
            Status      = 'Concluido'
            CodigoSaida = 0
            AcaoTomada  = "Re-enabled services: $($alvos -join ', ')"
            Detalhes    = ($acoes -join ' | ')
        }
    } -Verificar {
        param($det, $resAcao)
        foreach ($nomeReq in @($det.Dados.Bloqueadores)) {
            $st = & $prov.GetServicoStatus -Nome $nomeReq
            if (-not $st.Existe -or $st.StartValue -eq 4 -or $st.StartType -eq 'Disabled') {
                return [pscustomobject]@{
                    Satisfeito  = $false
                    CodigoSaida = 6
                    Detalhes    = "Required service $nomeReq remains disabled after remediation attempt."
                }
            }
        }
        return [pscustomobject]@{
            Satisfeito = $true
            Detalhes   = 'Required services confirmed enabled.'
        }
    }
    $resultados.Add($r3)
    if ($r3.Status -eq 'Falha' -or $r3.Status -eq 'ReinicioNecessario') {
        return [pscustomobject]@{ InfoSistema = $info; Resultados = $resultados.ToArray(); Abortar = $true }
    }

    # F0.04 - Policy audit (read-only by default; override requires -AllowPolicyOverride)
    $r4 = Invoke-Etapa -Fase 'F0' -Etapa 'F0.04-AuditarPoliticas' -DryRun:$dryRun -Detectar {
        $ativasBloqueantes = @()
        $reportadas = @()

        foreach ($pol in @($Manifesto.policies)) {
            $hives = @([string]$pol.hive)
            if ([bool]$pol.checkUserHive) {
                $hives += 'HKCU'
            }
            $afetaFasesAtivas = (@(@($pol.phases) | Where-Object { $FasesAtivas -contains $_ }).Count -gt 0)

            foreach ($hv in $hives) {
                $caminho = "${hv}:\$($pol.key)"
                $valObj = & $prov.GetRegistroValor -Caminho $caminho -Nome ([string]$pol.name)
                if ($null -ne $valObj -and $valObj.Valor -eq $pol.blockingValue) {
                    $reportadas += "$caminho\$($pol.name)=$($valObj.Valor)"
                    if ($afetaFasesAtivas) {
                        $ativasBloqueantes += [pscustomobject]@{
                            Hive          = $hv
                            Key           = [string]$pol.key
                            Name          = [string]$pol.name
                            OverrideValue = $pol.overrideValue
                            Description   = [string]$pol.description
                        }
                    }
                }
            }
        }

        if ($ativasBloqueantes.Count -gt 0 -and -not $allowPolicy) {
            $listaTxt = ($ativasBloqueantes | ForEach-Object { "$($_.Hive):\$($_.Key)\$($_.Name)" }) -join ', '
            return [pscustomobject]@{
                Satisfeito  = $false
                ErroFatal   = $true
                CodigoSaida = 6
                Detalhes    = "Policy(ies) blocking active phases: $listaTxt. No policies were modified (use -AllowPolicyOverride for temporary override with automatic revert)."
                Dados       = @{ PoliticasReportadas = $reportadas }
            }
        }

        if ($ativasBloqueantes.Count -gt 0 -and $allowPolicy) {
            if ($info.EmDominio) {
                Write-LogEstruturado -Nivel 'WARN' -Fase 'F0' -Etapa 'F0.04-AuditarPoliticas' `
                    -Mensagem 'Domain-joined machine: GPO/MDM may overwrite temporary policy overrides.'
            }
            return [pscustomobject]@{
                Satisfeito    = $false
                AcaoPlanejada = "Back up and temporarily override $($ativasBloqueantes.Count) policy(ies)"
                Detalhes      = "Temporary override authorized via -AllowPolicyOverride."
                Dados         = @{ Bloqueantes = $ativasBloqueantes; PoliticasReportadas = $reportadas }
            }
        }

        return [pscustomobject]@{
            Satisfeito = $true
            Detalhes   = if ($reportadas.Count -gt 0) { "Non-blocking policies reported: $($reportadas -join ', ')" } else { 'No blocking policies active.' }
            Dados      = @{ PoliticasReportadas = $reportadas }
        }
    } -Agir {
        param($det)
        $alteradas = @()
        foreach ($p in @($det.Dados.Bloqueantes)) {
            $null = Save-BackupPolitica -Estado $Estado -Hive $p.Hive -Key $p.Key -Name $p.Name
            $caminho = "$($p.Hive):\$($p.Key)"
            & $prov.SetRegistroValor -Caminho $caminho -Nome $p.Name -Valor ([int]$p.OverrideValue) -Tipo 'DWord'
            $alteradas += "$caminho\$($p.Name)=$($p.OverrideValue)"
        }
        return [pscustomobject]@{
            Status      = 'Concluido'
            CodigoSaida = 0
            AcaoTomada  = "Temporary override applied (backup saved in state.json): $($alteradas -join ', ')"
            Detalhes    = 'Policies will be restored automatically in the finally block or via -RevertPolicies.'
        }
    } -Verificar {
        param($det, $resAcao)
        foreach ($p in @($det.Dados.Bloqueantes)) {
            $caminho = "$($p.Hive):\$($p.Key)"
            $v = & $prov.GetRegistroValor -Caminho $caminho -Nome $p.Name
            if ($null -eq $v -or $v.Valor -ne $p.OverrideValue) {
                return [pscustomobject]@{
                    Satisfeito  = $false
                    CodigoSaida = 6
                    Detalhes    = "Failed to verify temporary override at $caminho\$($p.Name)."
                }
            }
        }
        return [pscustomobject]@{
            Satisfeito = $true
            Detalhes   = 'Temporary overrides confirmed (revert armed).'
        }
    }
    $resultados.Add($r4)
    if ($r4.Status -eq 'Falha') {
        return [pscustomobject]@{ InfoSistema = $info; Resultados = $resultados.ToArray(); Abortar = $true }
    }

    # F0.05 - Clock skew check and resync (skew >= 5 min breaks licensing and sign-in)
    $r5 = Invoke-Etapa -Fase 'F0' -Etapa 'F0.05-VerificarRelogio' -DryRun:$dryRun -Detectar {
        if ($offline) {
            return [pscustomobject]@{
                Satisfeito = $true
                Detalhes   = '-Offline mode active: HTTP clock skew check skipped.'
            }
        }
        try {
            $horaRemota = & $prov.GetCabecalhoDateHttp -Uri ([string]$Manifesto.endpoints.displayCatalogRoot)
            if ($null -eq $horaRemota) {
                return [pscustomobject]@{
                    Satisfeito = $true
                    Detalhes   = 'HTTP Date header unavailable; continuing without resync.'
                }
            }
            $horaLocal = & $prov.GetAmbienteTimeUtc
            $desvioMin = [Math]::Abs(($horaRemota - $horaLocal).TotalMinutes)
            $limite = [double]$Manifesto.systemRules.maxClockSkewMinutes
            if ($desvioMin -ge $limite) {
                return [pscustomobject]@{
                    Satisfeito    = $false
                    AcaoPlanejada = "Executar w32tm /resync /force (desvio=$([Math]::Round($desvioMin, 1)) min)"
                    Detalhes      = "Clock skew detected: $([Math]::Round($desvioMin, 1)) minutes (limit: $limite min)."
                    Dados         = @{ DesvioMin = $desvioMin }
                }
            }
            return [pscustomobject]@{
                Satisfeito = $true
                Detalhes   = "Clock within tolerance (skew=$([Math]::Round($desvioMin, 1)) min)."
            }
        }
        catch {
            return [pscustomobject]@{
                Satisfeito = $true
                Detalhes   = "Clock check incomplete (will be rechecked when connected): $($_.Exception.Message)"
            }
        }
    } -Agir {
        $resSync = & $prov.ResyncRelogio
        return [pscustomobject]@{
            Status      = 'Concluido'
            CodigoSaida = 0
            AcaoTomada  = 'w32tm /resync /force'
            Detalhes    = "UpstreamExitCode=$($resSync.ExitCode) $($resSync.StdOut) $($resSync.StdErr)".Trim()
            Dados       = @{ UpstreamExitCode = $resSync.ExitCode }
        }
    } -Verificar {
        $horaRemota = & $prov.GetCabecalhoDateHttp -Uri ([string]$Manifesto.endpoints.displayCatalogRoot)
        if ($null -eq $horaRemota) {
            return [pscustomobject]@{ Satisfeito = $true; Parcial = $true; Detalhes = 'Resync executed, but Date header could not be confirmed.' }
        }
        $horaLocal = & $prov.GetAmbienteTimeUtc
        $desvioMin = [Math]::Abs(($horaRemota - $horaLocal).TotalMinutes)
        if ($desvioMin -ge [double]$Manifesto.systemRules.maxClockSkewMinutes) {
            return [pscustomobject]@{
                Satisfeito = $true
                Parcial    = $true
                Detalhes   = "Clock skew remains >= 5 min ($([Math]::Round($desvioMin, 1)) min) after resync."
            }
        }
        return [pscustomobject]@{ Satisfeito = $true; Detalhes = "Clock synchronized (skew=$([Math]::Round($desvioMin, 1)) min)." }
    }
    $resultados.Add($r5)

    # F0.06 - Disk space and network connectivity (or full -Offline pre-validation)
    $r6 = Invoke-Etapa -Fase 'F0' -Etapa 'F0.06-VerificarDiscoERedeOuOffline' -DryRun:$false -Detectar {
        $drive = & $prov.GetSystemDrive
        $livre = [long](& $prov.GetEspacoLivreBytes -Caminho $drive)
        $minimo = [long]$Manifesto.systemRules.minFreeDiskBytes
        if ($livre -lt $minimo) {
            return [pscustomobject]@{
                Satisfeito  = $false
                ErroFatal   = $true
                CodigoSaida = 4
                Detalhes    = "Insufficient free space on $drive ($([Math]::Round($livre / 1GB, 2)) GB < $([Math]::Round($minimo / 1GB, 2)) GB)."
            }
        }

        if ($offline) {
            $resOff = Test-PacoteOfflineCompleto `
                -OfflineRoot $source `
                -Manifesto $Manifesto `
                -InfoSistema $info `
                -FasesAtivas $FasesAtivas `
                -InstallDotNetDesktop:([bool]$Opcoes.InstallDotNetDesktop) `
                -EnableCodecFallback:([bool]$Opcoes.EnableCodecFallback) `
                -Estado $Estado `
                -DryRun:$dryRun
            if (-not $resOff.Valido) {
                return [pscustomobject]@{
                    Satisfeito  = $false
                    ErroFatal   = $true
                    CodigoSaida = $resOff.CodigoSaida
                    Detalhes    = "Offline pre-validation failed: $($resOff.Erros -join ' | ')"
                }
            }
            return [pscustomobject]@{
                Satisfeito = $true
                Detalhes   = "Disk OK ($([Math]::Round($livre / 1GB, 2)) GB) and offline bundle pre-validated at $source."
            }
        }

        # Online: check connectivity before any mutation (no network without -Offline -> exit 4)
        $hostsTeste = @(
            [string]$Manifesto.endpoints.displayCatalogRoot,
            [string]$Manifesto.endpoints.fe3Delivery
        )
        foreach ($urlTeste in $hostsTeste) {
            $resHttp = & $prov.TestEndpointHttp -Uri $urlTeste
            if (-not $resHttp.Alcancavel) {
                return [pscustomobject]@{
                    Satisfeito  = $false
                    ErroFatal   = $true
                    CodigoSaida = 4
                    Detalhes    = "No connectivity to $urlTeste ($($resHttp.Erro)) and -Offline was not specified. No changes made."
                }
            }
        }

        return [pscustomobject]@{
            Satisfeito = $true
            Detalhes   = "Disk OK ($([Math]::Round($livre / 1GB, 2)) GB) and Microsoft endpoints reachable."
        }
    } -Agir {
        return [pscustomobject]@{ Status = 'Concluido' }
    } -Verificar {
        return [pscustomobject]@{ Satisfeito = $true }
    }
    $resultados.Add($r6)
    if ($r6.Status -eq 'Falha') {
        return [pscustomobject]@{ InfoSistema = $info; Resultados = $resultados.ToArray(); Abortar = $true }
    }

    # F0.07 - Restore point (Adjustment A1: if System Protection is disabled, log WARN and continue)
    $r7 = Invoke-Etapa -Fase 'F0' -Etapa 'F0.07-PontoRestauracao' -DryRun:$dryRun -Detectar {
        if ($downloadOnly) {
            return [pscustomobject]@{ Satisfeito = $true; Detalhes = '-DownloadOnly mode: restore point skipped.' }
        }

        # Strict idempotency (Section 10): skip restore point when no active phase has pending changes
        $haPendencia = $false
        if (($FasesAtivas -contains 'F1') -and $info.RamoUwp -ne 'JaSatisfeito') { $haPendencia = $true }
        if (-not $haPendencia -and ($FasesAtivas -contains 'F2')) {
            $vcMeta = $Manifesto.runtimes.vcredist
            $chaveV14 = if ($info.Arquitetura -eq 'arm64') { 'HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\arm64' } else { 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\x64' }
            $verObj = & $prov.GetRegistroValor -Caminho $chaveV14 -Nome 'Version'
            $verParsed = if ($verObj) { Convert-VersaoSegura -Texto (([string]$verObj.Valor).TrimStart('v', 'V')) } else { $null }
            if ($null -eq $verParsed -or $verParsed -lt [System.Version]$vcMeta.minV14Version) { $haPendencia = $true }
            if (-not $haPendencia -and (& $prov.GetOptionalFeature -FeatureName 'NetFx3').State -ne 'Enabled') { $haPendencia = $true }
            if (-not $haPendencia -and $info.EdicaoN -and (& $prov.GetCapability -Name ([string]$Manifesto.runtimes.mediaFeaturePack.capabilityName)).State -ne 'Installed') { $haPendencia = $true }
            if (-not $haPendencia) {
                foreach ($dll in @($Manifesto.runtimes.directxJun2010.verifyDlls)) {
                    if (-not (& $prov.TestDllSistemaExiste -NomeDll $dll)) { $haPendencia = $true; break }
                }
            }
        }
        if (-not $haPendencia -and (($FasesAtivas -contains 'F3') -or ($FasesAtivas -contains 'F4'))) {
            $provsAll = @(& $prov.GetAppxProvisioned)
            foreach ($pCheck in @($Manifesto.uwpPackages | Where-Object { $_.phase -in @('F3', 'F4') -and $FasesAtivas -contains $_.phase -and -not [bool]$_.optional })) {
                $okU = @(& $prov.GetAppxAllUsers -Nome ([string]$pCheck.name) | Where-Object { $_.Status -eq 'Ok' -or [string]::IsNullOrWhiteSpace($_.Status) })
                $okP = @($provsAll | Where-Object { $_.DisplayName -eq [string]$pCheck.name })
                if ($okU.Count -eq 0 -or $okP.Count -eq 0) { $haPendencia = $true; break }
            }
        }
        if (-not $haPendencia -and ([bool]$Opcoes.IncludeLegacyRuntimes -or [bool]$Opcoes.InstallDotNetDesktop -or [bool]$Opcoes.EnableCodecFallback)) {
            $haPendencia = $true
        }

        if (-not $haPendencia) {
            return [pscustomobject]@{
                Satisfeito = $true
                Detalhes   = 'System already satisfied: restore point not required (idempotency).'
            }
        }

        return [pscustomobject]@{
            Satisfeito    = $false
            AcaoPlanejada = 'Create restore point (if System Protection is enabled)'
            Detalhes      = 'Pre-run restore point creation attempt.'
        }
    } -Agir {
        try {
            & $prov.NewPontoRestauracao -Descricao "Bootstrap LTSC ($($Estado.RunId))"
            return [pscustomobject]@{
                Status      = 'Concluido'
                CodigoSaida = 0
                AcaoTomada  = 'Restore point created'
                Detalhes    = 'Checkpoint recorded before making changes.'
            }
        }
        catch {
            # A1: NEVER enable System Restore and NEVER fail the bootstrap; log WARN and continue
            $msgA1 = "A1: restore point unavailable or System Protection disabled ($($_.Exception.Message)). Continuing without enabling System Restore."
            Write-LogEstruturado -Nivel 'WARN' -Fase 'F0' -Etapa 'F0.07-PontoRestauracao' -Mensagem $msgA1 -HResult (Get-HResultDeErro -Erro $_)
            $Estado.AvisosPendentes = @($Estado.AvisosPendentes) + $msgA1
            return [pscustomobject]@{
                Status      = 'Concluido'
                CodigoSaida = 0
                AcaoTomada  = 'Ignorado com WARN (A1)'
                Detalhes    = $msgA1
            }
        }
    } -Verificar {
        return [pscustomobject]@{ Satisfeito = $true; Detalhes = 'Restore point step completed (A1).' }
    }
    $resultados.Add($r7)

    return [pscustomobject]@{
        InfoSistema = $info
        Resultados  = $resultados.ToArray()
        Abortar     = $false
    }
}
