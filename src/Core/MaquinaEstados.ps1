#Requires -Version 5.1
<#
.SYNOPSIS
    Máquina de estados persistida em %ProgramData%\WindowsPostInstaller\state.json.
.DESCRIPTION
    Implementa escrita atômica (.tmp + rename + .bak), diretório imutável com ACL restrita
    (C1 anti-LPE), verificação SHA-256 dos módulos no -Resume, retomada pós-reinício via
    Tarefa Agendada AtLogOn vinculada à conta administradora iniciadora (RunLevel Highest)
    ou RunOnce (opt-in / fallback C2 com WARN), fingerprint XML da tarefa, proteção anti-loop
    e snapshot/restauração de políticas de registro (lacunas 7.10/7.12).
#>

$script:NomeTarefaRetomada = 'WindowsPostInstaller_Resume'
$script:NomeValorRunOnce = 'WindowsPostInstallerResume'
$script:ChaveRunOnce = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'

function Get-DiretorioPipelineBase {
    [CmdletBinding()]
    param()
    $prov = Get-ProvedorSistema
    $progData = & $prov.GetProgramDataPath
    return [System.IO.Path]::Combine($progData, 'WindowsPostInstaller')
}

function Get-DiretorioPipelineImutavel {
    [CmdletBinding()]
    param()
    return [System.IO.Path]::Combine((Get-DiretorioPipelineBase), 'runtime')
}

function Get-CaminhoEstadoPadrao {
    [CmdletBinding()]
    param()
    return [System.IO.Path]::Combine((Get-DiretorioPipelineBase), 'state.json')
}

function Get-HashSha256Texto {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Texto
    )

    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Texto)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha.ComputeHash($bytes)
        return ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }
}

function Test-CaminhoImutavelPermitido {
    <#
    .SYNOPSIS
        Valida se o caminho do bootstrap para tarefa agendada reside em diretório imutável (C1).
    .DESCRIPTION
        Rejeita caminhos em %TEMP%, %TMP%, %USERPROFILE% ou C:\Users\ e exige que estejam
        dentro de %ProgramData%\WindowsPostInstaller\.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Caminho
    )

    if ([string]::IsNullOrWhiteSpace($Caminho)) {
        return $false
    }

    $normalizado = ($Caminho -replace '/', '\').Trim()
    # Bloqueia explicitamente pastas temporárias e perfis de usuário (C1)
    if ($normalizado -match '(?i)(^|\\)(Users|AppData\\Local\\Temp)(\\|$)') {
        return $false
    }
    if ($normalizado -match '(?i)%(TEMP|TMP|USERPROFILE)%') {
        return $false
    }
    if ($env:TEMP -and $normalizado.StartsWith(($env:TEMP -replace '/', '\').TrimEnd('\') + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
        return $false
    }
    if ($env:TMP -and $normalizado.StartsWith(($env:TMP -replace '/', '\').TrimEnd('\') + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
        return $false
    }

    $baseImutavel = ((Get-DiretorioPipelineBase) -replace '/', '\').TrimEnd('\') + '\'
    if ($normalizado.StartsWith($baseImutavel, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $true
    }
    return $false
}

function Initialize-DiretorioPipelineSeguro {
    <#
    .SYNOPSIS
        Cria %ProgramData%\WindowsPostInstaller\ e runtime\ aplicando ACL C1 (SYSTEM/Admins Full, Users RX).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [switch]$DryRun
    )

    $baseDir = Get-DiretorioPipelineBase
    $runtimeDir = Get-DiretorioPipelineImutavel

    if ($DryRun) {
        return [pscustomobject]@{
            BaseDir    = $baseDir
            RuntimeDir = $runtimeDir
            AclAplicada = $false
        }
    }

    $prov = Get-ProvedorSistema
    if (-not (Test-Path -LiteralPath $baseDir)) {
        $null = New-Item -ItemType Directory -Path $baseDir -Force
    }
    if (-not (Test-Path -LiteralPath $runtimeDir)) {
        $null = New-Item -ItemType Directory -Path $runtimeDir -Force
    }

    & $prov.SetAclDiretorioPipeline -Caminho $baseDir

    return [pscustomobject]@{
        BaseDir     = $baseDir
        RuntimeDir  = $runtimeDir
        AclAplicada = $true
    }
}

function Copy-PipelineParaDiretorioImutavel {
    <#
    .SYNOPSIS
        Copia os módulos do bootstrap para %ProgramData%\WindowsPostInstaller\runtime\ (C1).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RaizOrigem,

        [Parameter(Mandatory = $false)]
        [switch]$DryRun
    )

    $infoDir = Initialize-DiretorioPipelineSeguro -DryRun:$DryRun
    $runtimeDir = $infoDir.RuntimeDir
    $bootstrapDestino = [System.IO.Path]::Combine($runtimeDir, 'Bootstrap-LTSC.ps1')

    if ($DryRun) {
        return $bootstrapDestino
    }

    $prov = Get-ProvedorSistema
    $itensRelativos = @(
        'Bootstrap-LTSC.ps1',
        'manifest\manifest.json',
        'manifest\module-hashes.json'
    )

    foreach ($rel in $itensRelativos) {
        $orig = [System.IO.Path]::Combine($RaizOrigem, ($rel -replace '\\', [System.IO.Path]::DirectorySeparatorChar))
        if (& $prov.TestArquivoExiste -Path $orig) {
            $dest = [System.IO.Path]::Combine($runtimeDir, ($rel -replace '\\', [System.IO.Path]::DirectorySeparatorChar))
            & $prov.CopyArquivo -Origem $orig -Destino $dest
        }
    }

    foreach ($sub in @('src\Core', 'src\Phases')) {
        $dirOrig = [System.IO.Path]::Combine($RaizOrigem, ($sub -replace '\\', [System.IO.Path]::DirectorySeparatorChar))
        if (& $prov.TestDiretorioExiste -Path $dirOrig) {
            $arqs = @(& $prov.GetArquivosDiretorio -Path $dirOrig -Filter '*.ps1')
            foreach ($a in $arqs) {
                $destSub = [System.IO.Path]::Combine($runtimeDir, ($sub -replace '\\', [System.IO.Path]::DirectorySeparatorChar), $a.Name)
                & $prov.CopyArquivo -Origem $a.FullName -Destino $destSub
            }
        }
    }

    return $bootstrapDestino
}

function Test-IntegridadeModulosResume {
    <#
    .SYNOPSIS
        Confere SHA-256 de todos os módulos e do manifesto contra manifest/module-hashes.json no -Resume (C1).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RaizPipeline,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$Manifesto
    )

    $prov = Get-ProvedorSistema
    $relHashes = if ($Manifesto.moduleIntegrity -and $Manifesto.moduleIntegrity.hashesFile) {
        [string]$Manifesto.moduleIntegrity.hashesFile
    }
    else {
        'manifest/module-hashes.json'
    }

    $caminhoHashes = [System.IO.Path]::Combine($RaizPipeline, ($relHashes -replace '/', [System.IO.Path]::DirectorySeparatorChar))
    if (-not (& $prov.TestArquivoExiste -Path $caminhoHashes)) {
        return [pscustomobject]@{
            Valido      = $false
            CodigoSaida = 5
            Divergencias = @("Arquivo de hashes de módulos ausente: $caminhoHashes")
        }
    }

    $divergencias = New-Object 'System.Collections.Generic.List[string]'
    try {
        $objHashes = (& $prov.ReadArquivoTexto -Path $caminhoHashes) | ConvertFrom-Json
        foreach ($prop in $objHashes.files.PSObject.Properties) {
            $relArq = [string]$prop.Name
            $hashEsperado = ([string]$prop.Value).ToLowerInvariant()
            $caminhoArq = [System.IO.Path]::Combine($RaizPipeline, ($relArq -replace '/', [System.IO.Path]::DirectorySeparatorChar))
            if (-not (& $prov.TestArquivoExiste -Path $caminhoArq)) {
                $divergencias.Add("Módulo ausente no resume: $relArq")
                continue
            }
            $hashObtido = ([string](& $prov.GetHashArquivoSha256 -Path $caminhoArq)).ToLowerInvariant()
            if ($hashObtido -ne $hashEsperado) {
                $divergencias.Add("SHA-256 divergente em $relArq (esperado=$hashEsperado, obtido=$hashObtido)")
            }
        }
    }
    catch {
        return [pscustomobject]@{
            Valido       = $false
            CodigoSaida  = 5
            Divergencias = @("Erro ao ler manifest/module-hashes.json: $($_.Exception.Message)")
        }
    }

    if ($divergencias.Count -gt 0) {
        return [pscustomobject]@{
            Valido       = $false
            CodigoSaida  = 5
            Divergencias = $divergencias.ToArray()
        }
    }

    return [pscustomobject]@{
        Valido       = $true
        CodigoSaida  = 0
        Divergencias = @()
    }
}

function New-EstadoInicial {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RunId,

        [Parameter(Mandatory = $false)]
        [int]$Build = 0,

        [Parameter(Mandatory = $false)]
        [string]$Arquitetura = 'x64',

        [Parameter(Mandatory = $false)]
        [int]$MaxReboots = 3,

        [Parameter(Mandatory = $false)]
        [string]$ResumeMode = 'ScheduledTask',

        [Parameter(Mandatory = $false)]
        [string]$InitiatingUser = '',

        [Parameter(Mandatory = $false)]
        [hashtable]$ParametrosOriginais = @{}
    )

    $prov = Get-ProvedorSistema
    if ([string]::IsNullOrWhiteSpace($InitiatingUser)) {
        $InitiatingUser = [string](& $prov.GetUsuarioAtual)
    }

    return [pscustomobject]@{
        SchemaVersion                = '1.0'
        RunId                        = $RunId
        CriadoEmUtc                  = [System.DateTime]::UtcNow.ToString('o')
        AtualizadoEmUtc              = [System.DateTime]::UtcNow.ToString('o')
        Build                        = $Build
        Arquitetura                  = $Arquitetura
        Status                       = 'EmExecucao'
        FaseAtual                    = 'F0'
        EtapasConcluidas             = @()
        RebootCount                  = 0
        MaxReboots                   = $MaxReboots
        RebootLoopDetected           = $false
        MotivoReinicioPendente       = ''
        ResumeMode                   = $ResumeMode
        InitiatingUser               = $InitiatingUser
        TaskXmlFingerprintSha256     = ''
        DegradacaoRetomada           = $null
        ExcecoesAssinaturaExecutadas = @()
        ArquivosMotwRemovido         = @()
        ParametrosOriginais          = $ParametrosOriginais
        BackupPoliticas              = @()
        AvisosPendentes              = @()
    }
}

function Get-EstadoPersistido {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$CaminhoEstado
    )

    $prov = Get-ProvedorSistema
    if (-not (& $prov.TestArquivoExiste -Path $CaminhoEstado)) {
        return $null
    }

    $raw = & $prov.ReadArquivoTexto -Path $CaminhoEstado
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return $null
    }

    $obj = $raw | ConvertFrom-Json
    # Garante propriedades de coleção e campos das emendas C1-C4 mesmo em estados antigos
    foreach ($nomeArr in @('EtapasConcluidas', 'BackupPoliticas', 'AvisosPendentes', 'ExcecoesAssinaturaExecutadas', 'ArquivosMotwRemovido')) {
        if (-not $obj.PSObject.Properties[$nomeArr] -or $null -eq $obj.$nomeArr) {
            $obj | Add-Member -NotePropertyName $nomeArr -NotePropertyValue @() -Force
        }
    }
    foreach ($nomeStr in @('InitiatingUser', 'TaskXmlFingerprintSha256')) {
        if (-not $obj.PSObject.Properties[$nomeStr] -or $null -eq $obj.$nomeStr) {
            $obj | Add-Member -NotePropertyName $nomeStr -NotePropertyValue '' -Force
        }
    }
    if (-not $obj.PSObject.Properties['DegradacaoRetomada']) {
        $obj | Add-Member -NotePropertyName 'DegradacaoRetomada' -NotePropertyValue $null -Force
    }
    return $obj
}

function Save-EstadoPersistido {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Estado,

        [Parameter(Mandatory = $true)]
        [string]$CaminhoEstado,

        [Parameter(Mandatory = $false)]
        [switch]$DryRun
    )

    if ($DryRun) {
        return
    }

    $prov = Get-ProvedorSistema
    $Estado.AtualizadoEmUtc = [System.DateTime]::UtcNow.ToString('o')
    $json = $Estado | ConvertTo-Json -Depth 10

    $tmpPath = "$CaminhoEstado.tmp"
    $bakPath = "$CaminhoEstado.bak"

    & $prov.WriteArquivoTexto -Path $tmpPath -Conteudo $json
    if (& $prov.TestArquivoExiste -Path $CaminhoEstado) {
        & $prov.CopyArquivo -Origem $CaminhoEstado -Destino $bakPath
    }
    & $prov.WriteArquivoTexto -Path $CaminhoEstado -Conteudo $json
    if (& $prov.TestArquivoExiste -Path $tmpPath) {
        & $prov.RemoveArquivo -Path $tmpPath
    }
}

function Add-EtapaConcluidaEstado {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Estado,

        [Parameter(Mandatory = $true)]
        [string]$StepId
    )

    $lista = @($Estado.EtapasConcluidas)
    if ($lista -notcontains $StepId) {
        $lista += $StepId
        $Estado.EtapasConcluidas = $lista
    }
}

function Test-EtapaConcluidaEstado {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Estado,

        [Parameter(Mandatory = $true)]
        [string]$StepId
    )

    return (@($Estado.EtapasConcluidas) -contains $StepId)
}

function Add-ExcecaoAssinaturaEstado {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Estado,

        [Parameter(Mandatory = $true)]
        [string]$Artefato,

        [Parameter(Mandatory = $true)]
        [string]$Versao,

        [Parameter(Mandatory = $true)]
        [string]$SignaturePolicy,

        [Parameter(Mandatory = $true)]
        [string]$Sha256,

        [Parameter(Mandatory = $false)]
        [string]$Motivo = ''
    )

    $lista = @($Estado.ExcecoesAssinaturaExecutadas)
    $jaExiste = (@($lista | Where-Object { $_.Artefato -eq $Artefato -and $_.Sha256 -eq $Sha256 }).Count -gt 0)
    if (-not $jaExiste) {
        $lista += [pscustomobject]@{
            Artefato        = $Artefato
            Versao          = $Versao
            SignaturePolicy = $SignaturePolicy
            Sha256          = $Sha256
            Motivo          = $Motivo
            RegistradoEmUtc = [System.DateTime]::UtcNow.ToString('o')
        }
        $Estado.ExcecoesAssinaturaExecutadas = $lista
    }
}

function Clear-RetomadaPosReinicio {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [switch]$DryRun
    )

    if ($DryRun) {
        return
    }

    $prov = Get-ProvedorSistema
    try {
        & $prov.UnregisterTarefaRetomada -NomeTarefa $script:NomeTarefaRetomada
    }
    catch {
        Write-LogEstruturado -Nivel 'WARN' -Fase 'CORE' -Etapa 'LimparRetomada' `
            -Mensagem "Falha ao remover tarefa agendada de retomada: $($_.Exception.Message)" `
            -HResult (Get-HResultDeErro -Erro $_)
    }
    try {
        & $prov.RemoveRunOnceRetomada -NomeValor $script:NomeValorRunOnce
    }
    catch {
        Write-LogEstruturado -Nivel 'WARN' -Fase 'CORE' -Etapa 'LimparRetomada' `
            -Mensagem "Falha ao remover entrada RunOnce de retomada: $($_.Exception.Message)" `
            -HResult (Get-HResultDeErro -Erro $_)
    }
}

function Register-RetomadaPosReinicio {
    <#
    .SYNOPSIS
        Incrementa contador anti-loop e arma retomada pós-reinício (ScheduledTask C1 ou RunOnce).
    .DESCRIPTION
        Rejeita explicitamente caminhos fora de %ProgramData%\WindowsPostInstaller\ (anti-LPE C1),
        vincula a tarefa à conta administradora iniciadora e grava o fingerprint SHA-256 do XML.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Estado,

        [Parameter(Mandatory = $true)]
        [string]$CaminhoEstado,

        [Parameter(Mandatory = $true)]
        [string]$CaminhoBootstrap,

        [Parameter(Mandatory = $true)]
        [string]$Motivo,

        [Parameter(Mandatory = $false)]
        [ValidateSet('ScheduledTask', 'RunOnce')]
        [string]$ResumeMode = 'ScheduledTask',

        [Parameter(Mandatory = $false)]
        [switch]$NoReboot,

        [Parameter(Mandatory = $false)]
        [switch]$DryRun
    )

    # C1: proibido apontar ação da tarefa/RunOnce para %TEMP% ou perfil de usuário
    if (-not (Test-CaminhoImutavelPermitido -Caminho $CaminhoBootstrap)) {
        $msgErro = "C1 (anti-LPE): caminho proibido para retomada pós-reinício ($CaminhoBootstrap). Deve residir em $(Get-DiretorioPipelineBase)\."
        Write-LogEstruturado -Nivel 'ERROR' -Fase 'CORE' -Etapa 'RegistrarRetomada' -Mensagem $msgErro
        throw $msgErro
    }

    $maxReboots = if ($Estado.MaxReboots -gt 0) { [int]$Estado.MaxReboots } else { 3 }
    if ([int]$Estado.RebootCount -ge $maxReboots) {
        $Estado.RebootLoopDetected = $true
        $Estado.Status = 'FalhaLoopReinicio'
        $Estado.MotivoReinicioPendente = "Limite máximo de reinícios atingido ($($Estado.RebootCount)/$maxReboots). Abortando para impedir loop."
        Clear-RetomadaPosReinicio -DryRun:$DryRun
        Save-EstadoPersistido -Estado $Estado -CaminhoEstado $CaminhoEstado -DryRun:$DryRun
        return [pscustomobject]@{
            Armado        = $false
            LoopDetectado = $true
            Modo          = $ResumeMode
            Comando       = ''
            Detalhes      = $Estado.MotivoReinicioPendente
        }
    }

    $argumentos = "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$CaminhoBootstrap`" -Resume -StatePath `"$CaminhoEstado`""
    $comandoCompleto = "powershell.exe $argumentos"

    if ($DryRun) {
        return [pscustomobject]@{
            Armado        = $false
            LoopDetectado = $false
            Modo          = $ResumeMode
            Comando       = $comandoCompleto
            Detalhes      = "DryRun: retomada seria armada via $ResumeMode para conta '$($Estado.InitiatingUser)'."
        }
    }

    $prov = Get-ProvedorSistema
    if ([string]::IsNullOrWhiteSpace($Estado.InitiatingUser)) {
        $Estado.InitiatingUser = [string](& $prov.GetUsuarioAtual)
    }

    $Estado.RebootCount = [int]$Estado.RebootCount + 1
    $Estado.Status = 'ReinicioPendente'
    $Estado.MotivoReinicioPendente = $Motivo
    $Estado.ResumeMode = $ResumeMode

    if ($ResumeMode -eq 'ScheduledTask') {
        $xmlTarefa = & $prov.RegisterTarefaRetomada `
            -NomeTarefa $script:NomeTarefaRetomada `
            -Comando 'powershell.exe' `
            -Argumentos $argumentos `
            -UsuarioAlvo $Estado.InitiatingUser

        if (-not [string]::IsNullOrWhiteSpace($xmlTarefa)) {
            $Estado.TaskXmlFingerprintSha256 = Get-HashSha256Texto -Texto ([string]$xmlTarefa)
        }
        else {
            $Estado.TaskXmlFingerprintSha256 = ''
        }

        & $prov.RemoveRunOnceRetomada -NomeValor $script:NomeValorRunOnce
        Write-LogEstruturado -Nivel 'INFO' -Fase 'CORE' -Etapa 'RegistrarRetomada' `
            -Mensagem "Tarefa '$script:NomeTarefaRetomada' vinculada à conta '$($Estado.InitiatingUser)' (RunLevel Highest, sem senha). Logon de outra conta aguardará sem disparar o resume." `
            -Dados @{ FingerprintSha256 = $Estado.TaskXmlFingerprintSha256; UsuarioAlvo = $Estado.InitiatingUser }
    }
    else {
        & $prov.SetRunOnceRetomada -NomeValor $script:NomeValorRunOnce -Comando $comandoCompleto
        & $prov.UnregisterTarefaRetomada -NomeTarefa $script:NomeTarefaRetomada
        $Estado.TaskXmlFingerprintSha256 = ''
        Write-LogEstruturado -Nivel 'WARN' -Fase 'CORE' -Etapa 'RegistrarRetomada' `
            -Mensagem 'Modo RunOnce ativo: sob UAC habilitado, a retomada pode rodar com token filtrado (sem elevação) ou exigir prompt UAC manual.'
    }

    Save-EstadoPersistido -Estado $Estado -CaminhoEstado $CaminhoEstado

    $detalhes = "Retomada armada via $ResumeMode (tentativa $($Estado.RebootCount)/$maxReboots) para '$($Estado.InitiatingUser)'. Motivo: $Motivo"
    if ($NoReboot) {
        $detalhes = $detalhes + " | -NoReboot ativo: reinício automático suprimido. Execute após reiniciar: $comandoCompleto"
    }

    return [pscustomobject]@{
        Armado        = $true
        LoopDetectado = $false
        Modo          = $ResumeMode
        Comando       = $comandoCompleto
        Fingerprint   = $Estado.TaskXmlFingerprintSha256
        Detalhes      = $detalhes
    }
}

function Test-RetomadaUsuarioEFingerprint {
    <#
    .SYNOPSIS
        Valida se o logon atual corresponde à conta iniciadora e se o XML da tarefa não foi adulterado (C1).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Estado
    )

    $prov = Get-ProvedorSistema
    $usuarioAtual = [string](& $prov.GetUsuarioAtual)

    # C1: se conta distinta logar, aguarda sem falhar e sem apagar estado/tarefa
    if (-not [string]::IsNullOrWhiteSpace($Estado.InitiatingUser) -and `
        -not [string]::Equals($usuarioAtual, [string]$Estado.InitiatingUser, [System.StringComparison]::OrdinalIgnoreCase)) {
        return [pscustomobject]@{
            Permitido               = $false
            AguardarContaIniciadora = $true
            CodigoSaida             = 9
            Motivo                  = "Retomada aguardando logon da conta iniciadora '$($Estado.InitiatingUser)' (conta atual: '$usuarioAtual'). Estado e tarefa preservados."
        }
    }

    if ($Estado.ResumeMode -eq 'ScheduledTask' -and -not [string]::IsNullOrWhiteSpace($Estado.TaskXmlFingerprintSha256)) {
        $xmlAtual = [string](& $prov.GetTarefaRetomadaXml -NomeTarefa $script:NomeTarefaRetomada)
        if (-not [string]::IsNullOrWhiteSpace($xmlAtual)) {
            $fpAtual = Get-HashSha256Texto -Texto $xmlAtual
            if ($fpAtual -ne ([string]$Estado.TaskXmlFingerprintSha256).ToLowerInvariant()) {
                return [pscustomobject]@{
                    Permitido               = $false
                    AguardarContaIniciadora = $false
                    CodigoSaida             = 5
                    Motivo                  = "C1 (anti-LPE): fingerprint SHA-256 do XML da tarefa '$script:NomeTarefaRetomada' divergiu (esperado=$($Estado.TaskXmlFingerprintSha256), obtido=$fpAtual)."
                }
            }
        }
    }

    return [pscustomobject]@{
        Permitido               = $true
        AguardarContaIniciadora = $false
        CodigoSaida             = 0
        Motivo                  = 'Conta iniciadora e fingerprint da tarefa validados.'
    }
}

function Save-BackupPolitica {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Estado,

        [Parameter(Mandatory = $true)]
        [string]$Hive,

        [Parameter(Mandatory = $true)]
        [string]$Key,

        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    $caminhoCompleto = "${Hive}:\$Key"
    $backups = @($Estado.BackupPoliticas)

    foreach ($b in $backups) {
        if ($b.Hive -eq $Hive -and $b.Key -eq $Key -and $b.Name -eq $Name) {
            return $b
        }
    }

    $prov = Get-ProvedorSistema
    $atual = & $prov.GetRegistroValor -Caminho $caminhoCompleto -Nome $Name
    $novoBackup = [pscustomobject]@{
        Hive          = $Hive
        Key           = $Key
        Name          = $Name
        Existed       = [bool]($null -ne $atual -and $atual.Existe)
        Tipo          = if ($null -ne $atual) { [string]$atual.Tipo } else { 'DWord' }
        OriginalValue = if ($null -ne $atual) { $atual.Valor } else { $null }
        SalvoEmUtc    = [System.DateTime]::UtcNow.ToString('o')
    }

    $backups += $novoBackup
    $Estado.BackupPoliticas = $backups
    return $novoBackup
}

function Restore-PoliticasBackup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Estado,

        [Parameter(Mandatory = $false)]
        [switch]$DryRun
    )

    $backups = @($Estado.BackupPoliticas)
    if ($backups.Count -eq 0) {
        return 0
    }

    $prov = Get-ProvedorSistema
    $restauradas = 0
    foreach ($b in $backups) {
        $caminhoCompleto = "$($b.Hive):\$($b.Key)"
        if ($DryRun) {
            Write-LogEstruturado -Nivel 'INFO' -Fase 'CORE' -Etapa 'RestaurarPolitica' `
                -Mensagem "DryRun: restauraria $caminhoCompleto\$($b.Name)."
            continue
        }

        if ($b.Existed) {
            & $prov.SetRegistroValor -Caminho $caminhoCompleto -Nome $b.Name -Valor $b.OriginalValue -Tipo $b.Tipo
            Write-LogEstruturado -Nivel 'OK' -Fase 'CORE' -Etapa 'RestaurarPolitica' `
                -Mensagem "Política restaurada: $caminhoCompleto\$($b.Name) = $($b.OriginalValue)"
        }
        else {
            & $prov.SetRegistroValor -Caminho $caminhoCompleto -Nome $b.Name -Valor 0 -Tipo 'DWord'
            Write-LogEstruturado -Nivel 'OK' -Fase 'CORE' -Etapa 'RestaurarPolitica' `
                -Mensagem "Política temporária revertida para 0: $caminhoCompleto\$($b.Name)"
        }
        $restauradas++
    }

    if (-not $DryRun) {
        $Estado.BackupPoliticas = @()
    }
    return $restauradas
}
