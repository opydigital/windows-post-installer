#Requires -Version 5.1
<#
.SYNOPSIS
    Fase F3 — Ecossistema Xbox.
.DESCRIPTION
    Verifica SystemApps inbox (_cw5n1h2txyewy), valida wlidsvc/TokenBroker e instala em
    ordem rígida os pacotes Store (_8wekyb3d8bbwe): GamingServices (com reparo condicional
    SYSTEM da lacuna 7.3), TCUI, Game Bar, Speech Overlay (opcional) e App Xbox.
    Nunca instala pacotes listados em excludedPackages no manifesto.
#>

function Invoke-FaseF3Xbox {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Manifesto,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$InfoSistema,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$Estado,

        [Parameter(Mandatory = $true)]
        [hashtable]$Opcoes
    )

    $prov = Get-ProvedorSistema
    $resultados = New-Object 'System.Collections.Generic.List[object]'
    $dryRun = [bool]$Opcoes.DryRun
    $offline = [bool]$Opcoes.Offline
    $source = [string]$Opcoes.Source
    $fixServices = [bool]$Opcoes.FixServices
    $excluidos = @($Manifesto.excludedPackages)

    # F3.01 — SystemApps inbox (_cw5n1h2txyewy): apenas verificar / re-registrar, nunca provisionar
    $rInbox = Invoke-Etapa -Fase 'F3' -Etapa 'F3.01-SystemAppsInbox' -DryRun:$dryRun -Detectar {
        $faltandoOuQuebrados = @()
        foreach ($app in @($Manifesto.inboxSystemApps)) {
            $pkgs = @(& $prov.GetAppxAllUsers -Nome ([string]$app.name))
            $ok = @($pkgs | Where-Object { $_.Status -eq 'Ok' -or [string]::IsNullOrWhiteSpace($_.Status) })
            if ($ok.Count -eq 0) {
                $faltandoOuQuebrados += [pscustomobject]@{ Name = [string]$app.name; Family = [string]$app.packageFamilyName; Pacotes = $pkgs }
            }
        }
        if ($faltandoOuQuebrados.Count -eq 0) {
            return [pscustomobject]@{ Satisfeito = $true; Detalhes = 'SystemApps inbox (_cw5n1h2txyewy) íntegros.' }
        }
        return [pscustomobject]@{
            Satisfeito    = $false
            AcaoPlanejada = "Re-registrar SystemApps inbox: $(($faltandoOuQuebrados | ForEach-Object { $_.Name }) -join ', ')"
            Detalhes      = 'Componentes inbox exigem apenas verificação/re-registro (nunca provisionamento Store).'
            Dados         = @{ Quebrados = $faltandoOuQuebrados }
        }
    } -Agir {
        param($det)
        $reparados = @()
        $ausentesEmDisco = @()
        foreach ($item in @($det.Dados.Quebrados)) {
            if ($item.Pacotes.Count -gt 0 -and $item.Pacotes[0].InstallLocation) {
                $manifestPath = [System.IO.Path]::Combine([string]$item.Pacotes[0].InstallLocation, 'AppXManifest.xml')
                & $prov.AddAppxPackage -Path $manifestPath -DisableDevelopmentMode -Register
                $reparados += $item.Name
            }
            else {
                $ausentesEmDisco += $item.Name
            }
        }
        if ($ausentesEmDisco.Count -gt 0) {
            return [pscustomobject]@{
                Status      = 'ParcialAviso'
                CodigoSaida = 10
                AcaoTomada  = "Re-registrados: $($reparados -join ', ')"
                Detalhes    = "SystemApp(s) inbox não encontrados na imagem: $($ausentesEmDisco -join ', ')."
            }
        }
        return [pscustomobject]@{
            Status      = 'Concluido'
            CodigoSaida = 0
            AcaoTomada  = "Re-registro de SystemApps inbox: $($reparados -join ', ')"
            Detalhes    = 'Manifestos inbox re-registrados.'
        }
    } -Verificar {
        $pendentes = @()
        foreach ($app in @($Manifesto.inboxSystemApps)) {
            $ok = @(& $prov.GetAppxAllUsers -Nome ([string]$app.name) | Where-Object { $_.Status -eq 'Ok' -or [string]::IsNullOrWhiteSpace($_.Status) })
            if ($ok.Count -eq 0) {
                $pendentes += [string]$app.name
            }
        }
        if ($pendentes.Count -gt 0) {
            return [pscustomobject]@{ Satisfeito = $true; Parcial = $true; Detalhes = "SystemApp(s) inbox ainda pendentes: $($pendentes -join ', ')." }
        }
        return [pscustomobject]@{ Satisfeito = $true; Detalhes = 'Todos os SystemApps inbox verificados.' }
    }
    $resultados.Add($rInbox)

    # F3.02 — Serviços críticos de login Xbox: wlidsvc e TokenBroker
    $rSvcs = Invoke-Etapa -Fase 'F3' -Etapa 'F3.02-ServicosLoginXbox' -DryRun:$dryRun -Detectar {
        $desativados = @()
        foreach ($nomeSvc in @('wlidsvc', 'TokenBroker')) {
            $st = & $prov.GetServicoStatus -Nome $nomeSvc
            if (-not $st.Existe -or $st.StartValue -eq 4 -or $st.StartType -eq 'Disabled') {
                $desativados += $nomeSvc
            }
        }
        if ($desativados.Count -eq 0) {
            return [pscustomobject]@{ Satisfeito = $true; Detalhes = 'Serviços wlidsvc e TokenBroker habilitados.' }
        }
        if (-not $fixServices) {
            return [pscustomobject]@{
                Satisfeito  = $false
                ErroFatal   = $true
                CodigoSaida = 6
                Detalhes    = "Serviço(s) de login Xbox desativado(s): $($desativados -join ', '). wlidsvc desativado quebra o login Xbox. Execute com -FixServices."
            }
        }
        return [pscustomobject]@{
            Satisfeito    = $false
            AcaoPlanejada = "Configurar para Manual e iniciar: $($desativados -join ', ')"
            Detalhes      = 'Corrigindo serviços de autenticação Xbox.'
            Dados         = @{ Desativados = $desativados }
        }
    } -Agir {
        param($det)
        foreach ($nomeSvc in @($det.Dados.Desativados)) {
            $null = & $prov.SetServicoManual -Nome $nomeSvc
            try {
                & $prov.StartServico -Nome $nomeSvc
            }
            catch {
                Write-LogEstruturado -Nivel 'WARN' -Fase 'F3' -Etapa 'F3.02-ServicosLoginXbox' `
                    -Mensagem "Não foi possível iniciar imediatamente ${nomeSvc}: $($_.Exception.Message)" `
                    -HResult (Get-HResultDeErro -Erro $_)
            }
        }
        return [pscustomobject]@{ Status = 'Concluido'; CodigoSaida = 0; AcaoTomada = "Habilitados: $(@($det.Dados.Desativados) -join ', ')" }
    } -Verificar {
        foreach ($nomeSvc in @('wlidsvc', 'TokenBroker')) {
            $st = & $prov.GetServicoStatus -Nome $nomeSvc
            if (-not $st.Existe -or $st.StartValue -eq 4 -or $st.StartType -eq 'Disabled') {
                return [pscustomobject]@{ Satisfeito = $false; CodigoSaida = 6; Detalhes = "$nomeSvc ainda desativado." }
            }
        }
        return [pscustomobject]@{ Satisfeito = $true; Detalhes = 'wlidsvc e TokenBroker confirmados como habilitados.' }
    }
    $resultados.Add($rSvcs)
    if ($rSvcs.Status -eq 'Falha') {
        return [pscustomobject]@{ Resultados = $resultados.ToArray(); Abortar = $true }
    }

    # Ordem rígida: GamingServices -> TCUI -> Game Bar -> Speech Overlay (opt) -> App Xbox
    $pacotesF3 = @($Manifesto.uwpPackages | Where-Object { $_.phase -eq 'F3' } | Sort-Object -Property order)
    foreach ($pkg in $pacotesF3) {
        if ($excluidos -contains [string]$pkg.name) {
            continue
        }
        if ([bool]$pkg.optional -and -not [bool]$Opcoes.IncludeOptional) {
            $rOpt = New-ResultadoEtapa -Fase 'F3' -Etapa ([string]$pkg.stepId) -Status 'JaSatisfeito' -CodigoSaida 1 `
                -AcaoTomada 'Opcional ignorado' -Detalhes "Pacote opcional $($pkg.name) ignorado (use -IncludeOptional)."
            $resultados.Add($rOpt)
            continue
        }

        $ehGamingServices = ([string]$pkg.name -eq 'Microsoft.GamingServices')

        $rPkg = Invoke-Etapa -Fase 'F3' -Etapa ([string]$pkg.stepId) -DryRun:$dryRun -Detectar {
            $allUsers = @(& $prov.GetAppxAllUsers -Nome ([string]$pkg.name))
            $okUser = @($allUsers | Where-Object { $_.Status -eq 'Ok' -or [string]::IsNullOrWhiteSpace($_.Status) })
            $provs = @(& $prov.GetAppxProvisioned | Where-Object { $_.DisplayName -eq [string]$pkg.name })
            $verAtual = if ($allUsers.Count -gt 0) { [string]$allUsers[0].Version } else { '' }

            if ($ehGamingServices) {
                $gs1 = & $prov.GetServicoStatus -Nome 'GamingServices'
                $gs2 = & $prov.GetServicoStatus -Nome 'GamingServicesNet'
                $servicosOk = ($gs1.Existe -and $gs2.Existe -and $gs1.StartValue -ne 4 -and $gs2.StartValue -ne 4)
                if ($okUser.Count -gt 0 -and $provs.Count -gt 0 -and $servicosOk) {
                    return [pscustomobject]@{
                        Satisfeito = $true
                        Versao     = $verAtual
                        Detalhes   = 'GamingServices e serviços GamingServices/GamingServicesNet íntegros.'
                    }
                }
                $precisaReparo = ($allUsers.Count -gt 0 -and -not $servicosOk) -or ($okUser.Count -eq 0 -and ($gs1.Existe -or $gs2.Existe))
                return [pscustomobject]@{
                    Satisfeito    = $false
                    Versao        = $verAtual
                    AcaoPlanejada = if ($precisaReparo) { 'Executar reparo condicional GamingServices (7.3) e reprovisionar' } else { 'Provisionar e registrar Microsoft.GamingServices' }
                    Detalhes      = "GS=$($gs1.Existe)/$($gs1.Status), GSNet=$($gs2.Existe)/$($gs2.Status), ReparoCondicional=$precisaReparo."
                    Dados         = @{ ReparoCondicional = $precisaReparo; PacotesAtuais = $allUsers; ProvsAtuais = $provs }
                }
            }

            if ($okUser.Count -gt 0 -and $provs.Count -gt 0) {
                return [pscustomobject]@{ Satisfeito = $true; Versao = $verAtual; Detalhes = "$($pkg.name) já registrado e provisionado ($verAtual)." }
            }
            return [pscustomobject]@{
                Satisfeito    = $false
                Versao        = $verAtual
                AcaoPlanejada = "Provisionar e registrar $($pkg.name) ($($pkg.productId))"
                Detalhes      = "Presente=$($allUsers.Count -gt 0), Provisionado=$($provs.Count -gt 0)."
            }
        } -Agir {
            param($det)
            # Reparo condicional de GamingServices (lacuna 7.3)
            if ($ehGamingServices -and [bool]$det.Dados.ReparoCondicional) {
                $procsXbox = @(& $prov.GetProcessosPorNome -Nomes @('GamingServices', 'GamingServicesNet', 'XboxPcApp', 'GameBar'))
                foreach ($p in $procsXbox) {
                    try {
                        & $prov.StopProcesso -Id ([int]$p.Id) -Nome ([string]$p.Name)
                    }
                    catch {
                        Write-Verbose "Processo $($p.Name) já encerrado: $($_.Exception.Message)"
                    }
                }
                foreach ($svcGs in @('GamingServices', 'GamingServicesNet')) {
                    try {
                        & $prov.StopServico -Nome $svcGs
                    }
                    catch {
                        Write-Verbose "Serviço $svcGs não pôde ser parado: $($_.Exception.Message)"
                    }
                }
                foreach ($pAnt in @($det.Dados.PacotesAtuais)) {
                    try {
                        & $prov.RemoveAppxPackage -PackageFullName ([string]$pAnt.PackageFullName) -AllUsers
                    }
                    catch {
                        Write-LogEstruturado -Nivel 'WARN' -Fase 'F3' -Etapa 'ReparoGamingServices' `
                            -Mensagem "Falha ao remover pacote antigo $($pAnt.PackageFullName): $($_.Exception.Message)" `
                            -HResult (Get-HResultDeErro -Erro $_)
                    }
                }
                foreach ($prAnt in @($det.Dados.ProvsAtuais)) {
                    try {
                        & $prov.RemoveAppxProvisioned -PackageName ([string]$prAnt.PackageName)
                    }
                    catch {
                        Write-LogEstruturado -Nivel 'WARN' -Fase 'F3' -Etapa 'ReparoGamingServices' `
                            -Mensagem "Falha ao remover provisionamento antigo $($prAnt.PackageName): $($_.Exception.Message)" `
                            -HResult (Get-HResultDeErro -Erro $_)
                    }
                }

                # Limpeza de chaves de serviço sob SYSTEM (7.3)
                $resLimp = Invoke-LimpezaChavesGamingServicesComoSystem
                if ($resLimp.ReinicioNecessario) {
                    return [pscustomobject]@{
                        Status      = 'ReinicioNecessario'
                        CodigoSaida = 9
                        HResult     = $resLimp.HResult
                        AcaoTomada  = 'Reparo GamingServices (SYSTEM)'
                        Detalhes    = $resLimp.Detalhes
                        Dados       = @{ MotivoReinicio = 'Chave de serviço GamingServices marcada para exclusão (Win32 1072).' }
                    }
                }
                if (-not $resLimp.Sucesso) {
                    return [pscustomobject]@{
                        Status      = 'ParcialAviso'
                        CodigoSaida = 10
                        HResult     = $resLimp.HResult
                        AcaoTomada  = 'Reparo GamingServices (SYSTEM)'
                        Detalhes    = "Limpeza SYSTEM incompleta: $($resLimp.Detalhes)"
                    }
                }
            }

            $resInst = Install-PacoteUwpOrquestrado `
                -Pacote $pkg `
                -InfoSistema $InfoSistema `
                -Manifesto $Manifesto `
                -Offline:$offline `
                -Source $source `
                -Estado $Estado `
                -SemSleep:([bool]$Opcoes.SemSleep)

            $st = if ($resInst.CodigoSaida -in @(0, 1)) {
                'Concluido'
            }
            elseif ($resInst.CodigoSaida -eq 10) {
                'ParcialAviso'
            }
            else {
                'Falha'
            }

            return [pscustomobject]@{
                Status      = $st
                CodigoSaida = $resInst.CodigoSaida
                HResult     = $resInst.HResult
                AcaoTomada  = "Instalar $($pkg.name)"
                Detalhes    = $resInst.Detalhes
            }
        } -Verificar {
            $okUser = @(& $prov.GetAppxAllUsers -Nome ([string]$pkg.name) | Where-Object { $_.Status -eq 'Ok' -or [string]::IsNullOrWhiteSpace($_.Status) })
            $provs = @(& $prov.GetAppxProvisioned | Where-Object { $_.DisplayName -eq [string]$pkg.name })
            $verDepois = if ($okUser.Count -gt 0) { [string]$okUser[0].Version } elseif ($provs.Count -gt 0) { [string]$provs[0].Version } else { '' }

            if (-not $InfoSistema.EhSystem -and $okUser.Count -eq 0) {
                return [pscustomobject]@{ Satisfeito = $false; CodigoSaida = 7; Versao = $verDepois; Detalhes = "$($pkg.name) não registrado após instalação." }
            }
            if ($ehGamingServices) {
                $gs1 = & $prov.GetServicoStatus -Nome 'GamingServices'
                $gs2 = & $prov.GetServicoStatus -Nome 'GamingServicesNet'
                if (-not $gs1.Existe -or -not $gs2.Existe) {
                    return [pscustomobject]@{ Satisfeito = $false; CodigoSaida = 7; Versao = $verDepois; Detalhes = "Serviços GamingServices/GamingServicesNet ausentes após provisionamento." }
                }
            }
            if ($provs.Count -eq 0) {
                return [pscustomobject]@{ Satisfeito = $true; Parcial = $true; Versao = $verDepois; Detalhes = "$($pkg.name) registrado, mas sem provisionamento para novos perfis." }
            }
            return [pscustomobject]@{ Satisfeito = $true; Versao = $verDepois; Detalhes = "$($pkg.name) verificado ($verDepois)." }
        }

        $resultados.Add($rPkg)
        if ($rPkg.Status -eq 'ReinicioNecessario' -or ($ehGamingServices -and $rPkg.Status -eq 'Falha')) {
            return [pscustomobject]@{ Resultados = $resultados.ToArray(); Abortar = $true }
        }
    }

    return [pscustomobject]@{
        Resultados = $resultados.ToArray()
        Abortar    = $false
    }
}
