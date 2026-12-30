#Requires -Version 5.1
<#
.SYNOPSIS
    Fase F4 — Codecs e extensões de imagem.
.DESCRIPTION
    HEVC (OEM condicional, nunca automatiza compra da variante paga 9NMZLZ57R3T7),
    AV1, VP9, Web Media, WebP, HEIF e Raw Image. Fallbacks LAV Filters e Icaros somente
    sob flag explícita -EnableCodecFallback (política sha256-only registrada em F5).
#>

function Invoke-FaseF4Codecs {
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
    $tempDir = [System.IO.Path]::Combine((& $prov.GetTempPath), 'WPI-Codecs')
    $pacotesF4 = @($Manifesto.uwpPackages | Where-Object { $_.phase -eq 'F4' } | Sort-Object -Property order)

    foreach ($pkg in $pacotesF4) {
        $ehHevc = ([string]$pkg.name -eq 'Microsoft.HEVCVideoExtension')
        $rPkg = Invoke-Etapa -Fase 'F4' -Etapa ([string]$pkg.stepId) -DryRun:$dryRun -Detectar {
            $okOem = @(& $prov.GetAppxAllUsers -Nome ([string]$pkg.name) | Where-Object { $_.Status -eq 'Ok' -or [string]::IsNullOrWhiteSpace($_.Status) })
            $provs = @(& $prov.GetAppxProvisioned | Where-Object { $_.DisplayName -eq [string]$pkg.name })

            # HEVC: aceita também a variante paga se o usuário já a tiver adquirido manualmente
            if ($ehHevc -and $pkg.PSObject.Properties['paidVariantDetectOnly']) {
                $nomePago = [string]$pkg.paidVariantDetectOnly.name
                $okPago = @(& $prov.GetAppxAllUsers -Nome $nomePago | Where-Object { $_.Status -eq 'Ok' -or [string]::IsNullOrWhiteSpace($_.Status) })
                if ($okPago.Count -gt 0) {
                    return [pscustomobject]@{
                        Satisfeito = $true
                        Versao     = [string]$okPago[0].Version
                        Detalhes   = "HEVC pago ($nomePago) já adquirido/instalado pelo usuário (nenhuma compra automatizada)."
                    }
                }
            }

            if ($okOem.Count -gt 0 -and $provs.Count -gt 0) {
                return [pscustomobject]@{
                    Satisfeito = $true
                    Versao     = [string]$okOem[0].Version
                    Detalhes   = "$($pkg.name) já registrado e provisionado ($($okOem[0].Version))."
                }
            }

            return [pscustomobject]@{
                Satisfeito    = $false
                Versao        = if ($okOem.Count -gt 0) { [string]$okOem[0].Version } else { '' }
                AcaoPlanejada = if ($ehHevc) { "Tentar HEVC OEM ($($pkg.productId)) via FE3/offline sem automatizar compra" } else { "Provisionar e registrar $($pkg.name) ($($pkg.productId))" }
                Detalhes      = "Presente=$($okOem.Count -gt 0), Provisionado=$($provs.Count -gt 0)."
            }
        } -Agir {
            $resInst = Install-PacoteUwpOrquestrado `
                -Pacote $pkg `
                -InfoSistema $InfoSistema `
                -Manifesto $Manifesto `
                -Offline:$offline `
                -Source $source `
                -PermitirFallbackWinget:([bool]$pkg.wingetMsstoreAvailable) `
                -Estado $Estado `
                -SemSleep:([bool]$Opcoes.SemSleep)

            if ($ehHevc -and -not $resInst.Sucesso) {
                # Política 7.7: indisponibilidade de HEVC OEM nunca quebra F4 e nunca compra a variante paga
                $msgHevc = 'HEVC OEM indisponível neste dispositivo/pacote offline. Nenhuma compra automatizada foi executada (use -EnableCodecFallback se desejar LAV Filters/Icaros).'
                Write-LogEstruturado -Nivel 'WARN' -Fase 'F4' -Etapa ([string]$pkg.stepId) -Mensagem $msgHevc
                $Estado.AvisosPendentes = @($Estado.AvisosPendentes) + $msgHevc
                return [pscustomobject]@{
                    Status      = 'ParcialAviso'
                    CodigoSaida = 10
                    AcaoTomada  = 'HEVC OEM indisponível (sem compra)'
                    Detalhes    = $msgHevc
                }
            }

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
            $ver = if ($okUser.Count -gt 0) { [string]$okUser[0].Version } elseif ($provs.Count -gt 0) { [string]$provs[0].Version } else { '' }
            if ($ehHevc -and $okUser.Count -eq 0 -and $provs.Count -eq 0) {
                return [pscustomobject]@{ Satisfeito = $true; Parcial = $true; Detalhes = 'HEVC não instalado (condicional OEM).' }
            }
            if (-not $InfoSistema.EhSystem -and $okUser.Count -eq 0) {
                return [pscustomobject]@{ Satisfeito = $false; CodigoSaida = 7; Versao = $ver; Detalhes = "$($pkg.name) não registrado após instalação." }
            }
            if ($provs.Count -eq 0) {
                return [pscustomobject]@{ Satisfeito = $true; Parcial = $true; Versao = $ver; Detalhes = "$($pkg.name) registrado, mas não provisionado." }
            }
            return [pscustomobject]@{ Satisfeito = $true; Versao = $ver; Detalhes = "$($pkg.name) verificado ($ver)." }
        }
        $resultados.Add($rPkg)
    }

    # Fallbacks opcionais (nunca padrão): LAV Filters e Icaros apenas com -EnableCodecFallback
    if ([bool]$Opcoes.EnableCodecFallback) {
        foreach ($fb in @($Manifesto.optionalCodecFallbacks)) {
            $rFb = Invoke-Etapa -Fase 'F4' -Etapa "F4.Fallback-$($fb.name)" -DryRun:$dryRun -Detectar {
                $chaveUninst = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$($fb.name)_is1"
                if (& $prov.TestRegistroChaveExiste -Caminho $chaveUninst) {
                    return [pscustomobject]@{ Satisfeito = $true; Versao = [string]$fb.version; Detalhes = "Fallback $($fb.name) já instalado." }
                }
                return [pscustomobject]@{
                    Satisfeito    = $false
                    AcaoPlanejada = "Instalar fallback opcional $($fb.name) $($fb.version) (sha256-only)"
                    Detalhes      = 'Cobre players DirectShow e miniaturas Explorer; não substitui decoder MFT nativo HEIC no app Fotos.'
                }
            } -Agir {
                $exeFb = ''
                $sigPol = [string]$fb.signaturePolicy
                if ($offline) {
                    $exeFb = [System.IO.Path]::Combine($source, 'runtimes', [string]$fb.fileName)
                    $chk = Test-IntegridadeArtefato -Caminho $exeFb -HashEsperado ([string]$fb.sha256) -SignaturePolicy $sigPol -ExigirAuthenticode ([bool]$fb.requireAuthenticode)
                    if (-not $chk.Valido) {
                        return [pscustomobject]@{ Status = 'Falha'; CodigoSaida = 5; Detalhes = $chk.Motivo }
                    }
                    Invoke-RemoverMotwPosHash -Caminho $exeFb -HashValidado $chk.HashObtido -Estado $Estado
                }
                else {
                    $dest = [System.IO.Path]::Combine($tempDir, [string]$fb.fileName)
                    $dl = Invoke-DownloadVerificado `
                        -Uri ([string]$fb.url) `
                        -Destino $dest `
                        -HashEsperado ([string]$fb.sha256) `
                        -SignaturePolicy $sigPol `
                        -ExigirAuthenticode ([bool]$fb.requireAuthenticode) `
                        -PinnedHost ([string]$fb.pinnedHost) `
                        -AllowedHosts @($fb.allowedHosts) `
                        -Estado $Estado
                    if (-not $dl.Sucesso) {
                        return [pscustomobject]@{ Status = 'Falha'; CodigoSaida = $dl.CodigoSaida; HResult = $dl.HResult; Detalhes = $dl.Motivo }
                    }
                    $exeFb = $dl.Caminho
                }

                Add-ExcecaoAssinaturaEstado -Estado $Estado `
                    -Artefato ([string]$fb.fileName) `
                    -Versao ([string]$fb.version) `
                    -SignaturePolicy $sigPol `
                    -Sha256 ([string]$fb.sha256) `
                    -Motivo ([string]$fb.authenticodeExceptionReason)

                $swLista = ([string]$fb.switches -split '\s+' | Where-Object { $_ })
                $exec = & $prov.InvokeComandoExterno -Arquivo $exeFb -Argumentos $swLista -TimeoutSegundos 300
                if ($exec.ExitCode -ne 0) {
                    return [pscustomobject]@{ Status = 'Falha'; CodigoSaida = 7; Detalhes = "Fallback $($fb.name) falhou (UpstreamExitCode=$($exec.ExitCode))." }
                }
                return [pscustomobject]@{ Status = 'Concluido'; CodigoSaida = 0; AcaoTomada = "Fallback $($fb.name) instalado" }
            } -Verificar {
                return [pscustomobject]@{ Satisfeito = $true; Versao = [string]$fb.version; Detalhes = "Fallback $($fb.name) finalizado." }
            }
            $resultados.Add($rFb)
        }
    }

    return [pscustomobject]@{
        Resultados = $resultados.ToArray()
        Abortar    = $false
    }
}
