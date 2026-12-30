#Requires -Version 5.1
<#
.SYNOPSIS
    Fase F0 — Preflight (nenhuma instalação de pacotes).
.DESCRIPTION
    Executa detecção via Registro, checagem de privilégios/sessão, auditoria dos 10 serviços
    (incluindo Schedule — emenda C2), auditoria de políticas (sem alterar sem -AllowPolicyOverride),
    verificação de relógio, disco/rede ou pré-validação offline e ponto de restauração (A1).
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

    # Variável compartilhada entre etapas desta fase e retorno para o orquestrador
    $script:F0InfoSistema = $null

    # F0.01 — Detecção do sistema (nunca por nome comercial/Caption)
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
                Detalhes    = "Build $($info.CurrentBuild) ($($info.EditionID)) não suportada. LTSC 2019 (17763) e builds < $($Manifesto.systemRules.minimumSupportedBuild) estão fora de escopo."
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
                Detalhes    = "Arquitetura '$($info.Arquitetura)' não suportada. Suportadas: $($arqsSuportadas -join ', ')."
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

    # F0.02 — Privilégios administrativos e alerta Session 0
    $r2 = Invoke-Etapa -Fase 'F0' -Etapa 'F0.02-VerificarPrivilegios' -DryRun:$false -Detectar {
        if (-not $downloadOnly -and -not $info.EhAdmin) {
            return [pscustomobject]@{
                Satisfeito  = $false
                ErroFatal   = $true
                CodigoSaida = 3
                Detalhes    = 'Privilégio administrativo obrigatório. Execute o bootstrap em sessão elevada.'
            }
        }
        $notaSessao = ''
        if ($info.SessionId -eq 0 -and -not $info.EhSystem -and $info.CurrentBuild -ge 26100) {
            $notaSessao = ' AVISO: Session 0 sob conta não-SYSTEM em build >= 26100 pode falhar no registro AppX com 0x80070005.'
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

    # F0.03 — Estado dos 10 serviços (incluindo Schedule — emenda C2)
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
                Detalhes    = "Serviço(s) obrigatório(s) desativado(s) ou ausente(s): $($bloqueadores -join ', '). Execute com -FixServices para reabilitar para Manual."
                Dados       = @{ Servicos = $mapaServicos }
            }
        }

        if ($bloqueadores.Count -gt 0 -or ($desativadosOpcionais.Count -gt 0 -and $fixServices)) {
            return [pscustomobject]@{
                Satisfeito    = $false
                AcaoPlanejada = "Reabilitar serviço(s) para Manual: $((@($bloqueadores) + @($desativadosOpcionais)) -join ', ')"
                Detalhes      = "Serviços desativados detectados."
                Dados         = @{
                    Bloqueadores         = $bloqueadores
                    DesativadosOpcionais = $desativadosOpcionais
                    ScheduleBloqueado    = $scheduleBloqueado
                    Servicos             = $mapaServicos
                }
            }
        }

        # C2: Schedule desativado sem -FixServices -> degradação para RunOnce com WARN explícito
        if ($scheduleBloqueado -and -not $fixServices -and $Opcoes.ResumeMode -eq 'ScheduledTask') {
            $Opcoes.ResumeMode = 'RunOnce'
            $msgC2 = 'C2: serviço Schedule (Task Scheduler) desativado sem -FixServices. Retomada degradada para RunOnce (sujeito a token filtrado/prompt UAC).'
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
                -Mensagem "Serviços auxiliares desativados (reportados sem alteração): $($desativadosOpcionais -join ', '). Use -FixServices se desejar configurá-los como Manual."
        }

        return [pscustomobject]@{
            Satisfeito = $true
            Detalhes   = "Todos os $(@($Manifesto.services).Count) serviços verificados (Schedule/C2 avaliado)."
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
                        -Mensagem "Não foi possível iniciar imediatamente o serviço ${nomeSvc}: $($_.Exception.Message)" `
                        -HResult (Get-HResultDeErro -Erro $_)
                }
            }
        }

        if ($scheduleFalhou -and $Opcoes.ResumeMode -eq 'ScheduledTask') {
            $msgC2 = 'C2: Task Scheduler (Schedule) não pôde ser iniciado. Retomada degradada para RunOnce (WARN UAC).'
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
                AcaoTomada  = 'Reabilitação via registro (AppXSvc/StateRepository)'
                Detalhes    = ($acoes -join ' | ') + ' | Reinício obrigatório para o SCM aplicar o novo tipo de inicialização.'
                Dados       = @{ MotivoReinicio = 'AppXSvc/StateRepository alterados via registro (-FixServices).' }
            }
        }

        return [pscustomobject]@{
            Status      = 'Concluido'
            CodigoSaida = 0
            AcaoTomada  = "Serviços reabilitados: $($alvos -join ', ')"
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
                    Detalhes    = "Serviço obrigatório $nomeReq permanece desativado após tentativa de correção."
                }
            }
        }
        return [pscustomobject]@{
            Satisfeito = $true
            Detalhes   = 'Serviços obrigatórios confirmados como habilitados.'
        }
    }
    $resultados.Add($r3)
    if ($r3.Status -eq 'Falha' -or $r3.Status -eq 'ReinicioNecessario') {
        return [pscustomobject]@{ InfoSistema = $info; Resultados = $resultados.ToArray(); Abortar = $true }
    }

    # F0.04 — Auditoria de políticas (padrão: somente leitura; override exige -AllowPolicyOverride)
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
                Detalhes    = "Política(s) bloqueando fases ativas: $listaTxt. Nenhuma política foi alterada (use -AllowPolicyOverride para override temporário com reversão automática)."
                Dados       = @{ PoliticasReportadas = $reportadas }
            }
        }

        if ($ativasBloqueantes.Count -gt 0 -and $allowPolicy) {
            if ($info.EmDominio) {
                Write-LogEstruturado -Nivel 'WARN' -Fase 'F0' -Etapa 'F0.04-AuditarPoliticas' `
                    -Mensagem 'Máquina em domínio AD: GPO/MDM pode sobrescrever o override temporário de política.'
            }
            return [pscustomobject]@{
                Satisfeito    = $false
                AcaoPlanejada = "Salvar backup e aplicar override temporário em $($ativasBloqueantes.Count) política(s)"
                Detalhes      = "Override temporário autorizado via -AllowPolicyOverride."
                Dados         = @{ Bloqueantes = $ativasBloqueantes; PoliticasReportadas = $reportadas }
            }
        }

        return [pscustomobject]@{
            Satisfeito = $true
            Detalhes   = if ($reportadas.Count -gt 0) { "Políticas não bloqueantes reportadas: $($reportadas -join ', ')" } else { 'Nenhuma política bloqueante ativa.' }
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
            AcaoTomada  = "Override temporário aplicado (backup salvo em state.json): $($alteradas -join ', ')"
            Detalhes    = 'As políticas serão restauradas automaticamente no bloco finally ou via -RevertPolicies.'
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
                    Detalhes    = "Falha ao confirmar override temporário em $caminho\$($p.Name)."
                }
            }
        }
        return [pscustomobject]@{
            Satisfeito = $true
            Detalhes   = 'Overrides temporários confirmados (reversão armada).'
        }
    }
    $resultados.Add($r4)
    if ($r4.Status -eq 'Falha') {
        return [pscustomobject]@{ InfoSistema = $info; Resultados = $resultados.ToArray(); Abortar = $true }
    }

    # F0.05 — Verificação e resync de relógio (desvio >= 5 min quebra licença e login)
    $r5 = Invoke-Etapa -Fase 'F0' -Etapa 'F0.05-VerificarRelogio' -DryRun:$dryRun -Detectar {
        if ($offline) {
            return [pscustomobject]@{
                Satisfeito = $true
                Detalhes   = 'Modo -Offline ativo: verificação HTTP de desvio de relógio ignorada.'
            }
        }
        try {
            $horaRemota = & $prov.GetCabecalhoDateHttp -Uri ([string]$Manifesto.endpoints.displayCatalogRoot)
            if ($null -eq $horaRemota) {
                return [pscustomobject]@{
                    Satisfeito = $true
                    Detalhes   = 'Cabeçalho Date indisponível; prosseguindo sem resync.'
                }
            }
            $horaLocal = & $prov.GetAmbienteTimeUtc
            $desvioMin = [Math]::Abs(($horaRemota - $horaLocal).TotalMinutes)
            $limite = [double]$Manifesto.systemRules.maxClockSkewMinutes
            if ($desvioMin -ge $limite) {
                return [pscustomobject]@{
                    Satisfeito    = $false
                    AcaoPlanejada = "Executar w32tm /resync /force (desvio=$([Math]::Round($desvioMin, 1)) min)"
                    Detalhes      = "Desvio de relógio detectado: $([Math]::Round($desvioMin, 1)) minutos (limite: $limite min)."
                    Dados         = @{ DesvioMin = $desvioMin }
                }
            }
            return [pscustomobject]@{
                Satisfeito = $true
                Detalhes   = "Relógio dentro da tolerância (desvio=$([Math]::Round($desvioMin, 1)) min)."
            }
        }
        catch {
            return [pscustomobject]@{
                Satisfeito = $true
                Detalhes   = "Checagem de relógio não concluída (será reavaliada em conectividade): $($_.Exception.Message)"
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
            return [pscustomobject]@{ Satisfeito = $true; Parcial = $true; Detalhes = 'Resync executado, mas não foi possível confirmar cabeçalho Date.' }
        }
        $horaLocal = & $prov.GetAmbienteTimeUtc
        $desvioMin = [Math]::Abs(($horaRemota - $horaLocal).TotalMinutes)
        if ($desvioMin -ge [double]$Manifesto.systemRules.maxClockSkewMinutes) {
            return [pscustomobject]@{
                Satisfeito = $true
                Parcial    = $true
                Detalhes   = "Desvio de relógio permanece >= 5 min ($([Math]::Round($desvioMin, 1)) min) após resync."
            }
        }
        return [pscustomobject]@{ Satisfeito = $true; Detalhes = "Relógio sincronizado (desvio=$([Math]::Round($desvioMin, 1)) min)." }
    }
    $resultados.Add($r5)

    # F0.06 — Espaço em disco e conectividade de rede (ou pré-validação completa -Offline)
    $r6 = Invoke-Etapa -Fase 'F0' -Etapa 'F0.06-VerificarDiscoERedeOuOffline' -DryRun:$false -Detectar {
        $drive = & $prov.GetSystemDrive
        $livre = [long](& $prov.GetEspacoLivreBytes -Caminho $drive)
        $minimo = [long]$Manifesto.systemRules.minFreeDiskBytes
        if ($livre -lt $minimo) {
            return [pscustomobject]@{
                Satisfeito  = $false
                ErroFatal   = $true
                CodigoSaida = 4
                Detalhes    = "Espaço livre insuficiente em $drive ($([Math]::Round($livre / 1GB, 2)) GB < $([Math]::Round($minimo / 1GB, 2)) GB)."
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
                    Detalhes    = "Pré-validação offline falhou: $($resOff.Erros -join ' | ')"
                }
            }
            return [pscustomobject]@{
                Satisfeito = $true
                Detalhes   = "Disco OK ($([Math]::Round($livre / 1GB, 2)) GB) e pacote offline pré-validado em $source."
            }
        }

        # Online: valida conectividade antes de qualquer mutação (sem rede sem -Offline -> exit 4)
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
                    Detalhes    = "Sem conectividade com $urlTeste ($($resHttp.Erro)) e -Offline não foi especificado. Nenhuma alteração realizada."
                }
            }
        }

        return [pscustomobject]@{
            Satisfeito = $true
            Detalhes   = "Disco OK ($([Math]::Round($livre / 1GB, 2)) GB) e endpoints Microsoft acessíveis."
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

    # F0.07 — Ponto de restauração (Ajuste A1: com Proteção do Sistema desativada, reportar WARN e seguir)
    $r7 = Invoke-Etapa -Fase 'F0' -Etapa 'F0.07-PontoRestauracao' -DryRun:$dryRun -Detectar {
        if ($downloadOnly) {
            return [pscustomobject]@{ Satisfeito = $true; Detalhes = 'Modo -DownloadOnly: ponto de restauração dispensado.' }
        }

        # Idempotência estrita (Seção 10): se nenhuma fase ativa tem alteração pendente, não cria novo restore point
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
                Detalhes   = 'Sistema já satisfeito: ponto de restauração não necessário (idempotência).'
            }
        }

        return [pscustomobject]@{
            Satisfeito    = $false
            AcaoPlanejada = 'Criar ponto de restauração (se Proteção do Sistema estiver ativa)'
            Detalhes      = 'Tentativa de criação de ponto de restauração pré-execução.'
        }
    } -Agir {
        try {
            & $prov.NewPontoRestauracao -Descricao "Bootstrap LTSC ($($Estado.RunId))"
            return [pscustomobject]@{
                Status      = 'Concluido'
                CodigoSaida = 0
                AcaoTomada  = 'Ponto de restauração criado'
                Detalhes    = 'Checkpoint registrado antes das alterações.'
            }
        }
        catch {
            # A1: NÃO habilita System Restore e NÃO falha o bootstrap; reporta WARN e segue
            $msgA1 = "A1: ponto de restauração indisponível ou Proteção do Sistema desativada ($($_.Exception.Message)). Prosseguindo sem habilitar System Restore."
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
        return [pscustomobject]@{ Satisfeito = $true; Detalhes = 'Etapa de ponto de restauração finalizada (A1).' }
    }
    $resultados.Add($r7)

    return [pscustomobject]@{
        InfoSistema = $info
        Resultados  = $resultados.ToArray()
        Abortar     = $false
    }
}
