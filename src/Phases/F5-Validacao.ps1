#Requires -Version 5.1
<#
.SYNOPSIS
    Fase F5 — Validação final e geração do relatório JSON estruturado.
.DESCRIPTION
    Consolida matriz pacote/versão/registrado/provisionado, serviços Xbox, eventos
    AppXDeployment-Server das últimas 24h, exceções sha256-only executadas (Resposta #3),
    degradação de retomada C2, limites do deploy offline (A2) e checklist manual obrigatório.
#>

function Invoke-FaseF5Validacao {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Manifesto,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$InfoSistema,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$Estado,

        [Parameter(Mandatory = $true)]
        [object[]]$ResultadosAnteriores,

        [Parameter(Mandatory = $true)]
        [hashtable]$Opcoes
    )

    $prov = Get-ProvedorSistema
    $dryRun = [bool]$Opcoes.DryRun
    $logCtx = Get-LogContexto

    $matrizPacotes = @()
    $todosPacotes = @($Manifesto.uwpPackages) + @($Manifesto.inboxSystemApps)
    $provsTodos = @()
    try {
        $provsTodos = @(& $prov.GetAppxProvisioned)
    }
    catch {
        Write-LogEstruturado -Nivel 'WARN' -Fase 'F5' -Etapa 'MatrizPacotes' `
            -Mensagem "Falha ao listar pacotes provisionados: $($_.Exception.Message)" `
            -HResult (Get-HResultDeErro -Erro $_)
    }

    foreach ($p in $todosPacotes) {
        $users = @()
        try {
            $users = @(& $prov.GetAppxAllUsers -Nome ([string]$p.name))
        }
        catch {
            Write-Verbose "Falha ao consultar $($p.name): $($_.Exception.Message)"
        }
        $pr = @($provsTodos | Where-Object { $_.DisplayName -eq [string]$p.name })
        $matrizPacotes += [pscustomobject]@{
            Fase         = [string]$p.phase
            Pacote       = [string]$p.name
            Classificacao = [string]$p.classification
            Versao       = if ($users.Count -gt 0) { [string]$users[0].Version } elseif ($pr.Count -gt 0) { [string]$pr[0].Version } else { '' }
            Status       = if ($users.Count -gt 0) { [string]$users[0].Status } else { 'Absent' }
            Registrado   = ($users.Count -gt 0)
            Provisionado = ($pr.Count -gt 0)
        }
    }

    $servicosXbox = @()
    foreach ($nomeSvc in @('GamingServices', 'GamingServicesNet', 'wlidsvc', 'TokenBroker')) {
        $st = & $prov.GetServicoStatus -Nome $nomeSvc
        $servicosXbox += [pscustomobject]@{
            Nome      = $nomeSvc
            Existe    = $st.Existe
            Status    = $st.Status
            StartType = $st.StartType
        }
    }

    $eventosAppX = if ($dryRun) { @() } else { @(Get-EventosAppXRecentes -Horas 24) }
    $codigoAgregado = Select-CodigoSaidaAgregado -Resultados $ResultadosAnteriores

    $limitesOffline = if ($Manifesto.PSObject.Properties['offlineLimits']) {
        $Manifesto.offlineLimits
    }
    else {
        [pscustomobject]@{
            winget               = 'Funcional offline via XML de licença provisionado.'
            storeAndPurchaseApp  = 'Adquirem licença no primeiro acesso online.'
            xboxLoginAndGamePass = 'Exigem conectividade de rede e interação manual do usuário.'
        }
    }

    $relatorio = [ordered]@{
        SchemaVersion        = '1.0'
        RunId                = $Estado.RunId
        GeradoEmUtc          = [System.DateTime]::UtcNow.ToString('o')
        DryRun               = $dryRun
        CodigoSaida          = $codigoAgregado
        DescricaoCodigoSaida = Get-DescricaoCodigoSaida -Codigo $codigoAgregado
        CaminhoLogJsonl      = $logCtx.CaminhoJsonl
        CaminhoTranscript    = $logCtx.CaminhoTranscript
        Sistema              = [ordered]@{
            EditionID      = $InfoSistema.EditionID
            CurrentBuild   = $InfoSistema.CurrentBuild
            UBR            = $InfoSistema.UBR
            DisplayVersion = $InfoSistema.DisplayVersion
            EdicaoN        = $InfoSistema.EdicaoN
            Arquitetura    = $InfoSistema.Arquitetura
            RamoUwp        = $InfoSistema.RamoUwp
        }
        MatrizPacotes        = $matrizPacotes
        ServicosXbox         = $servicosXbox
        EventosAppX24h       = $eventosAppX
        ExcecoesAssinatura   = @($Estado.ExcecoesAssinaturaExecutadas)
        ArquivosMotwRemovido = @($Estado.ArquivosMotwRemovido)
        DegradacaoRetomada   = $Estado.DegradacaoRetomada
        LimitesDeployOffline = $limitesOffline
        AvisosPendentes      = @($Estado.AvisosPendentes)
        ChecklistValidacaoManual = @(
            'Login com conta Microsoft no aplicativo Xbox e na Microsoft Store.',
            'Biblioteca do PC Game Pass visível e atualizada.',
            'Captura do Game Bar utilizando codificador de hardware (não software).'
        )
        ResultadosEtapas     = @($ResultadosAnteriores)
    }

    $caminhoRelatorio = $null
    if (-not $dryRun -and $logCtx.CaminhoRelatorioDir) {
        $caminhoRelatorio = [System.IO.Path]::Combine($logCtx.CaminhoRelatorioDir, "report-$($Estado.RunId).json")
        $jsonRelatorio = $relatorio | ConvertTo-Json -Depth 10
        & $prov.WriteArquivoTexto -Path $caminhoRelatorio -Conteudo $jsonRelatorio
    }

    # Destaca exceções sha256-only no log estruturado (Resposta #3)
    if (@($Estado.ExcecoesAssinaturaExecutadas).Count -gt 0) {
        foreach ($ex in @($Estado.ExcecoesAssinaturaExecutadas)) {
            Write-LogEstruturado -Nivel 'WARN' -Fase 'F5' -Etapa 'ExcecaoAssinatura' `
                -Mensagem "DESTAQUE (Resposta #3): artefato executado sob política '$($ex.SignaturePolicy)': $($ex.Artefato) $($ex.Versao) [SHA-256=$($ex.Sha256)]"
        }
    }

    if ($null -ne $Estado.DegradacaoRetomada) {
        Write-LogEstruturado -Nivel 'WARN' -Fase 'F5' -Etapa 'DegradacaoRetomada' `
            -Mensagem "DESTAQUE (C2): $($Estado.DegradacaoRetomada.Motivo)"
    }

    $rF5 = New-ResultadoEtapa -Fase 'F5' -Etapa 'F5.01-ValidacaoERelatorio' `
        -Status $(if ($dryRun) { 'SimuladoDryRun' } else { 'Concluido' }) `
        -CodigoSaida $(if ($codigoAgregado -eq 1 -and -not $dryRun) { 1 } else { 0 }) `
        -AcaoTomada $(if ($dryRun) { 'DryRun: relatório gerado apenas em memória' } else { "Relatório salvo em $caminhoRelatorio" }) `
        -Detalhes "Pacotes verificados=$($matrizPacotes.Count), EventosAppX24h=$($eventosAppX.Count), ExcecoesAssinatura=$(@($Estado.ExcecoesAssinaturaExecutadas).Count)." `
        -Dados @{ CaminhoRelatorio = $caminhoRelatorio }

    return [pscustomobject]@{
        Relatorio        = [pscustomobject]$relatorio
        CaminhoRelatorio = $caminhoRelatorio
        ResultadoEtapa   = $rF5
    }
}
