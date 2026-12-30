#Requires -Version 5.1
<#
.SYNOPSIS
    Fase F1 — Camada UWP base (Store, Purchase App, App Installer + licença XML, Xbox Identity).
.DESCRIPTION
    Decide o ramo por estado + build (ProvisionarLTSC vs ReparoConsumer vs JaSatisfeito),
    suporta backends NativeFE3 (padrão) e StoreLtsc (Softhe/Store-LTSC v1.1.3 com mapeamento 7.1),
    aplica a emenda C3 em Microsoft.XboxIdentityProvider e verifica independentemente
    Get-AppxPackage -AllUsers, Get-AppxProvisionedPackage e winget --version.
#>

function Invoke-FaseF1UwpBase {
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
    $backend = if ($Opcoes.F1Backend) { [string]$Opcoes.F1Backend } else { 'NativeFE3' }
    $pacotesF1 = @($Manifesto.uwpPackages | Where-Object { $_.phase -eq 'F1' } | Sort-Object -Property order)

    # Backend alternativo controlado: Softhe/Store-LTSC v1.1.3 (com mapeamento 7.1)
    if ($backend -eq 'StoreLtsc') {
        $rLtsc = Invoke-Etapa -Fase 'F1' -Etapa 'F1.00-BackendStoreLtsc' -DryRun:$dryRun -Detectar {
            $todosOk = $true
            foreach ($p in $pacotesF1) {
                $u = @(& $prov.GetAppxAllUsers -Nome ([string]$p.name) | Where-Object { $_.Status -eq 'Ok' -or [string]::IsNullOrWhiteSpace($_.Status) })
                $pr = @(& $prov.GetAppxProvisioned | Where-Object { $_.DisplayName -eq [string]$p.name })
                if ($u.Count -eq 0 -or $pr.Count -eq 0) {
                    $todosOk = $false
                    break
                }
            }
            if ($todosOk) {
                return [pscustomobject]@{ Satisfeito = $true; Detalhes = 'Camada UWP base já presente e provisionada.' }
            }
            return [pscustomobject]@{
                Satisfeito    = $false
                AcaoPlanejada = 'Executar adaptador Softhe/Store-LTSC v1.1.3 (SHA-256 validado)'
                Detalhes      = "Ramo=$($InfoSistema.RamoUwp), Backend=StoreLtsc."
            }
        } -Agir {
            $res = Invoke-AdaptadorStoreLtsc -Manifesto $Manifesto -Offline:$offline -Source $source -FixServices:([bool]$Opcoes.FixServices) -Estado $Estado
            $status = if ($res.CodigoSaida -in @(0, 1)) { 'Concluido' } elseif ($res.CodigoSaida -eq 9) { 'ReinicioNecessario' } elseif ($res.CodigoSaida -eq 10) { 'ParcialAviso' } else { 'Falha' }
            return [pscustomobject]@{
                Status      = $status
                CodigoSaida = $res.CodigoSaida
                AcaoTomada  = 'Softhe/Store-LTSC v1.1.3'
                Detalhes    = $res.Detalhes
                Dados       = @{ UpstreamExitCode = $res.UpstreamExitCode }
            }
        } -Verificar {
            $storeOk = (@(& $prov.GetAppxAllUsers -Nome 'Microsoft.WindowsStore' | Where-Object { $_.Status -eq 'Ok' -or [string]::IsNullOrWhiteSpace($_.Status) }).Count -gt 0)
            if (-not $storeOk) {
                return [pscustomobject]@{ Satisfeito = $false; CodigoSaida = 7; Detalhes = 'Microsoft.WindowsStore não confirmada após execução do Store-LTSC.' }
            }
            return [pscustomobject]@{ Satisfeito = $true; Detalhes = 'Microsoft.WindowsStore confirmada após Store-LTSC.' }
        }
        $resultados.Add($rLtsc)
        if ($rLtsc.Status -eq 'Falha' -or $rLtsc.Status -eq 'ReinicioNecessario') {
            return [pscustomobject]@{ Resultados = $resultados.ToArray(); Abortar = $true }
        }
    }
    else {
        # Backend nativo (NativeFE3): executa cada app de F1 em etapa atômica independente
        foreach ($pkg in $pacotesF1) {
            $rPkg = Invoke-Etapa -Fase 'F1' -Etapa ([string]$pkg.stepId) -DryRun:$dryRun -Detectar {
                $allUsers = @(& $prov.GetAppxAllUsers -Nome ([string]$pkg.name))
                $okUser = @($allUsers | Where-Object { $_.Status -eq 'Ok' -or [string]::IsNullOrWhiteSpace($_.Status) })
                $provs = @(& $prov.GetAppxProvisioned | Where-Object { $_.DisplayName -eq [string]$pkg.name })
                $verAtual = if ($allUsers.Count -gt 0) { [string]$allUsers[0].Version } else { '' }

                # C3: mesmo presente, Microsoft.XboxIdentityProvider em esquema legado 2017.* exige atualização para 12.*
                $ehLegadoXboxId = ($pkg.PSObject.Properties['allowForceUpdateFromAnyVersion'] -and [bool]$pkg.allowForceUpdateFromAnyVersion -and $verAtual -match '^2017\.')
                if ($okUser.Count -gt 0 -and $provs.Count -gt 0 -and -not $ehLegadoXboxId) {
                    return [pscustomobject]@{
                        Satisfeito = $true
                        Versao     = $verAtual
                        Detalhes   = "$($pkg.name) já registrado e provisionado (versão $verAtual)."
                    }
                }

                $acaoDesc = if ($ehLegadoXboxId) {
                    "Atualizar esquema legado ($verAtual -> 12.*) de $($pkg.name) (emenda C3)"
                }
                elseif ($InfoSistema.RamoUwp -eq 'ReparoConsumer' -and $allUsers.Count -gt 0) {
                    "Reparar/re-registrar $($pkg.name) (ramo consumer pós-debloat/regional en-001)"
                }
                else {
                    "Provisionar e registrar $($pkg.name) ($($pkg.productId))"
                }

                return [pscustomobject]@{
                    Satisfeito    = $false
                    Versao        = $verAtual
                    AcaoPlanejada = $acaoDesc
                    Detalhes      = "Ramo=$($InfoSistema.RamoUwp), PresenteEmDisco=$($allUsers.Count -gt 0), Provisionado=$($provs.Count -gt 0)."
                    Dados         = @{ PresenteEmDisco = ($allUsers.Count -gt 0); EhLegadoXboxId = $ehLegadoXboxId }
                }
            } -Agir {
                param($det)
                # Ramo de reparo consumer: se já existe em disco e não é legado 2017.*, tenta re-registrar primeiro
                if ($InfoSistema.RamoUwp -eq 'ReparoConsumer' -and $det.Dados.PresenteEmDisco -and -not $det.Dados.EhLegadoXboxId) {
                    try {
                        & $prov.AddAppxPackage -RegisterByFamilyName -MainPackage ([string]$pkg.packageFamilyName) -ForceTargetApplicationShutdown
                        $checkReg = @(& $prov.GetAppxAllUsers -Nome ([string]$pkg.name) | Where-Object { $_.Status -eq 'Ok' -or [string]::IsNullOrWhiteSpace($_.Status) })
                        $checkProv = @(& $prov.GetAppxProvisioned | Where-Object { $_.DisplayName -eq [string]$pkg.name })
                        if ($checkReg.Count -gt 0 -and $checkProv.Count -gt 0) {
                            return [pscustomobject]@{
                                Status      = 'Concluido'
                                CodigoSaida = 0
                                AcaoTomada  = "Re-registro local (RegisterByFamilyName) de $($pkg.name)"
                                Detalhes    = 'Reparo local concluído sem necessidade de download.'
                            }
                        }
                    }
                    catch {
                        Write-LogEstruturado -Nivel 'WARN' -Fase 'F1' -Etapa ([string]$pkg.stepId) `
                            -Mensagem "Re-registro local falhou para $($pkg.name); prosseguindo com provisionamento completo: $($_.Exception.Message)" `
                            -HResult (Get-HResultDeErro -Erro $_)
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

                $st = if ($resInst.CodigoSaida -eq 1) {
                    'Concluido'
                }
                elseif ($resInst.CodigoSaida -eq 0) {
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
                    AcaoTomada  = if ($offline) { "Provisionar/registrar offline $($pkg.name)" } else { "Provisionar/registrar $($pkg.name)" }
                    Detalhes    = $resInst.Detalhes
                }
            } -Verificar {
                $okUser = @(& $prov.GetAppxAllUsers -Nome ([string]$pkg.name) | Where-Object { $_.Status -eq 'Ok' -or [string]::IsNullOrWhiteSpace($_.Status) })
                $provs = @(& $prov.GetAppxProvisioned | Where-Object { $_.DisplayName -eq [string]$pkg.name })
                $verDepois = if ($okUser.Count -gt 0) { [string]$okUser[0].Version } elseif ($provs.Count -gt 0) { [string]$provs[0].Version } else { '' }

                if ($InfoSistema.EhSystem) {
                    if ($provs.Count -eq 0) {
                        return [pscustomobject]@{ Satisfeito = $false; CodigoSaida = 7; Versao = $verDepois; Detalhes = "$($pkg.name) não confirmado como provisionado (modo SYSTEM)." }
                    }
                    return [pscustomobject]@{ Satisfeito = $true; Versao = $verDepois; Detalhes = "$($pkg.name) provisionado com sucesso (SYSTEM)." }
                }

                if ($okUser.Count -eq 0) {
                    return [pscustomobject]@{ Satisfeito = $false; CodigoSaida = 7; Versao = $verDepois; Detalhes = "$($pkg.name) não encontrado registrado com Status Ok após instalação." }
                }
                if ($provs.Count -eq 0) {
                    return [pscustomobject]@{ Satisfeito = $true; Parcial = $true; Versao = $verDepois; Detalhes = "$($pkg.name) registrado para usuário atual, mas ausente no provisionamento para novos perfis." }
                }
                return [pscustomobject]@{ Satisfeito = $true; Versao = $verDepois; Detalhes = "$($pkg.name) registrado e provisionado (versão $verDepois)." }
            }

            $resultados.Add($rPkg)
            # Pré-requisito bloqueante: se a Store ou AppInstaller falhar fatalmente, interrompe F1
            if ($rPkg.Status -eq 'Falha') {
                return [pscustomobject]@{ Resultados = $resultados.ToArray(); Abortar = $true }
            }
        }
    }

    # F1.05 — Verificação independente de winget --version
    $rWinget = Invoke-Etapa -Fase 'F1' -Etapa 'F1.05-VerificarWinget' -DryRun:$dryRun -Detectar {
        if ($InfoSistema.EhSystem) {
            return [pscustomobject]@{ Satisfeito = $true; Detalhes = 'Execução como SYSTEM: alias winget não existe para SYSTEM; verificação adiada para logon de usuário.' }
        }
        $chk = & $prov.InvokeComandoExterno -Arquivo 'winget.exe' -Argumentos @('--version') -TimeoutSegundos 30
        if ($chk.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($chk.StdOut)) {
            return [pscustomobject]@{
                Satisfeito = $true
                Versao     = $chk.StdOut.Trim()
                Detalhes   = "winget funcional: $($chk.StdOut.Trim())"
                Dados      = @{ UpstreamExitCode = $chk.ExitCode }
            }
        }
        if ($InfoSistema.SessionId -eq 0 -and $chk.StdErr -match '1920') {
            Write-LogEstruturado -Nivel 'WARN' -Fase 'F1' -Etapa 'F1.05-VerificarWinget' `
                -Mensagem 'Alias do winget inacessível em Session 0 (Win32 1920); verifique após logon interativo.' `
                -Dados @{ UpstreamExitCode = $chk.ExitCode }
            return [pscustomobject]@{ Satisfeito = $true; Detalhes = 'Session 0: alias winget indisponível (Win32 1920).' }
        }
        return [pscustomobject]@{
            Satisfeito  = $false
            ErroFatal   = $true
            CodigoSaida = 7
            HResult     = (Get-HResultDeErro -Erro ($chk.StdErr + ' ' + $chk.StdOut))
            Detalhes    = "winget --version falhou (UpstreamExitCode=$($chk.ExitCode)): $($chk.StdErr) $($chk.StdOut)".Trim()
            Dados       = @{ UpstreamExitCode = $chk.ExitCode }
        }
    } -Agir {
        return [pscustomobject]@{ Status = 'Concluido' }
    } -Verificar {
        return [pscustomobject]@{ Satisfeito = $true }
    }
    $resultados.Add($rWinget)

    return [pscustomobject]@{
        Resultados = $resultados.ToArray()
        Abortar    = ($rWinget.Status -eq 'Falha')
    }
}
