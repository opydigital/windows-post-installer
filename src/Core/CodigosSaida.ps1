#Requires -Version 5.1
<#
.SYNOPSIS
    Tabela canônica de códigos de saída (0 a 10) e tradução de exit codes de repositórios base.
.DESCRIPTION
    Define os códigos de saída oficiais do bootstrap Windows LTSC (seção 3) e realiza o
    mapeamento explícito dos códigos de retorno de Softhe/Store-LTSC v1.1.3 (lacuna 7.1).
#>

$script:CodigosSaida = @{
    0  = 'Concluído'
    1  = 'Nada a fazer (estado já satisfeito)'
    2  = 'Build ou edição não suportada'
    3  = 'Sem privilégio administrativo'
    4  = 'Falha de rede ou download'
    5  = 'Hash ou assinatura divergente'
    6  = 'Serviço ou política bloqueando'
    7  = 'Falha de instalação/registro AppX ou erro fatal com contexto'
    8  = 'Falha DISM'
    9  = 'Reinício necessário, retomada armada'
    10 = 'Concluído parcialmente, reparo pendente'
}

function Get-DescricaoCodigoSaida {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$Codigo
    )

    if ($script:CodigosSaida.ContainsKey($Codigo)) {
        return $script:CodigosSaida[$Codigo]
    }
    return "Código de saída desconhecido ($Codigo)"
}

function ConvertFrom-StoreLtscExitCode {
    <#
    .SYNOPSIS
        Traduz os exit codes reais de Softhe/Store-LTSC v1.1.3 para a tabela canônica 0..10.
    .DESCRIPTION
        Mapeamento auditado contra install.ps1 v1.1.3 (commit 44b5a53):
          0 -> 0 (ou 1 se NenhumaAlteracao = $true)
          1 -> 3 (Sem privilégio administrativo)
          2 -> 2 (Build < 19041 não suportada)
          3 -> 6 (PowerShell fora de FullLanguage / política bloqueando)
          4 -> 5 (se ErroIntegridade = $true) ou 7 (pacote/dependência AppX inválida)
          5 -> 10 (Falha parcial, reparo pendente)
          6 -> 7 (Falha de registro/instalação da Store ou negação em Session 0)
          7 -> 7 (Erro fatal/interno registrado com contexto)
          8 -> 5 (se ErroIntegridade = $true) ou 4 (falha de rede/download/espaço)
          9 -> 9 (se ReinicioPendente = $true) ou 6 (serviço AppXSvc/StateRepository desativado)
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$CodigoStoreLtsc,

        [Parameter(Mandatory = $false)]
        [hashtable]$Contexto = @{}
    )

    $nenhumaAlteracao = [bool]($Contexto['NenhumaAlteracao'])
    $erroIntegridade = [bool]($Contexto['ErroIntegridade'])
    $reinicioPendente = [bool]($Contexto['ReinicioPendente'])

    $codigoCanonico = 7
    $motivo = ''

    switch ($CodigoStoreLtsc) {
        0 {
            if ($nenhumaAlteracao) {
                $codigoCanonico = 1
                $motivo = 'Store-LTSC retornou 0 sem alterações necessárias.'
            }
            else {
                $codigoCanonico = 0
                $motivo = 'Store-LTSC concluiu com sucesso.'
            }
        }
        1 {
            $codigoCanonico = 3
            $motivo = 'Store-LTSC exigiu privilégio administrativo.'
        }
        2 {
            $codigoCanonico = 2
            $motivo = 'Store-LTSC identificou build inferior a 19041.'
        }
        3 {
            $codigoCanonico = 6
            $motivo = 'Store-LTSC detectou PowerShell fora do modo FullLanguage (restrição de política).'
        }
        4 {
            if ($erroIntegridade) {
                $codigoCanonico = 5
                $motivo = 'Store-LTSC rejeitou manifesto, hash ou assinatura de pacote offline.'
            }
            else {
                $codigoCanonico = 7
                $motivo = 'Store-LTSC detectou pacote ou dependência AppX ausente ou incompatível.'
            }
        }
        5 {
            $codigoCanonico = 10
            $motivo = 'Store-LTSC instalou a Store, mas registrou falha parcial em app complementar, provisionamento ou winget.'
        }
        6 {
            $codigoCanonico = 7
            $motivo = 'Store-LTSC falhou ao registrar a Microsoft Store ou teve acesso negado em Session 0.'
        }
        7 {
            $codigoCanonico = 7
            $motivo = 'Store-LTSC encerrou por erro interno, parâmetro inválido ou unidade inacessível.'
        }
        8 {
            if ($erroIntegridade) {
                $codigoCanonico = 5
                $motivo = 'Store-LTSC falhou na verificação de hash ou assinatura durante download.'
            }
            else {
                $codigoCanonico = 4
                $motivo = 'Store-LTSC falhou na consulta, download ou verificação de espaço em disco.'
            }
        }
        9 {
            if ($reinicioPendente) {
                $codigoCanonico = 9
                $motivo = 'Store-LTSC reabilitou serviço via registro; reinício necessário para aplicar.'
            }
            else {
                $codigoCanonico = 6
                $motivo = 'Store-LTSC bloqueado: AppXSvc ou StateRepository desativado/ausente.'
            }
        }
        default {
            $codigoCanonico = 7
            $motivo = "Store-LTSC retornou código não mapeado ($CodigoStoreLtsc)."
        }
    }

    return [pscustomobject]@{
        CodigoSaida      = $codigoCanonico
        CodigoOrigem     = $CodigoStoreLtsc
        UpstreamExitCode = $CodigoStoreLtsc
        Origem           = 'Softhe/Store-LTSC v1.1.3'
        Descricao        = Get-DescricaoCodigoSaida -Codigo $codigoCanonico
        Motivo           = $motivo
    }
}

function Select-CodigoSaidaAgregado {
    <#
    .SYNOPSIS
        Calcula o código de saída global a partir da lista de resultados de etapas.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$Resultados
    )

    if (-not $Resultados -or $Resultados.Count -eq 0) {
        return 1
    }

    foreach ($r in $Resultados) {
        if ($r.Status -eq 'ReinicioNecessario' -or $r.CodigoSaida -eq 9) {
            return 9
        }
    }

    # Prioridade de erro bloqueante: respeita primeiro código crítico encontrado (2..8)
    foreach ($r in $Resultados) {
        if ($r.Status -eq 'Falha' -and $r.CodigoSaida -ge 2 -and $r.CodigoSaida -le 8) {
            return [int]$r.CodigoSaida
        }
    }

    foreach ($r in $Resultados) {
        if ($r.Status -eq 'ParcialAviso' -or $r.CodigoSaida -eq 10) {
            return 10
        }
    }

    $houveAcao = $false
    foreach ($r in $Resultados) {
        if ($r.Status -eq 'Concluido' -or $r.Status -eq 'SimuladoDryRun' -or $r.CodigoSaida -eq 0) {
            $houveAcao = $true
            break
        }
    }

    if ($houveAcao) {
        return 0
    }
    return 1
}
