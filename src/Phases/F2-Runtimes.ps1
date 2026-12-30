#Requires -Version 5.1
<#
.SYNOPSIS
    Fase F2 — Runtimes de sistema (executada antes do Xbox para isolar o reinício da edição N).
.DESCRIPTION
    Inclui VC++ AIO (v0.107.0, /aiV /gm2 padrão ou /ai /gm2 com -IncludeLegacyRuntimes,
    exceção sha256-only registrada para F5), NetFx3 (com tratamento nominal de HRESULTs 7.8),
    .NET Framework 4.8.x (verificar apenas), .NET Desktop Runtime 10 LTS (sob demanda, pino A3),
    DirectX Jun2010 offline (7 DLLs legadas) e Media Feature Pack em edição N (gate de reinício).
#>

function ConvertFrom-DismErro {
    <#
    .SYNOPSIS
        Mapeia códigos e HRESULTs de DISM da lacuna 7.8 para ação e código de saída.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [int]$ExitCode = 0,

        [Parameter(Mandatory = $false)]
        [string]$HResult = '',

        [Parameter(Mandatory = $false)]
        [string]$Mensagem = ''
    )

    $hrNorm = $HResult.ToUpperInvariant()
    if (-not $hrNorm -and $Mensagem -match '0x[0-9A-Fa-f]{8}') {
        $hrNorm = '0x' + $Matches[0].Substring(2).ToUpperInvariant()
    }

    if ($ExitCode -eq 3010 -or $hrNorm -eq '0x00000BC2') {
        return [pscustomobject]@{ Status = 'ReinicioNecessario'; CodigoSaida = 9; HResult = '0x00000BC2'; Motivo = 'DISM concluiu com reinício obrigatório (3010).' }
    }
    if ($hrNorm -eq '0x800F0954') {
        return [pscustomobject]@{ Status = 'Falha'; CodigoSaida = 6; HResult = '0x800F0954'; Motivo = 'Política WSUS (UseWUServer=1) impede download de FoD/NetFx3 (0x800F0954).' }
    }
    if ($hrNorm -eq '0x800F081F') {
        return [pscustomobject]@{ Status = 'Falha'; CodigoSaida = 8; HResult = '0x800F081F'; Motivo = 'Fonte (sxs/FoD) não encontrada ou incompatível com o build instalado (0x800F081F).' }
    }
    if ($hrNorm -eq '0x800F0906') {
        return [pscustomobject]@{ Status = 'Falha'; CodigoSaida = 4; HResult = '0x800F0906'; Motivo = 'Falha de rede ao baixar fonte via Windows Update (0x800F0906).' }
    }
    if ($hrNorm -eq '0x80070422') {
        return [pscustomobject]@{ Status = 'Falha'; CodigoSaida = 6; HResult = '0x80070422'; Motivo = 'Serviço Windows Update (wuauserv) desativado (0x80070422).' }
    }
    if ($ExitCode -eq 0) {
        return [pscustomobject]@{ Status = 'Concluido'; CodigoSaida = 0; HResult = '0x00000000'; Motivo = 'DISM concluído sem erros.' }
    }

    return [pscustomobject]@{
        Status      = 'Falha'
        CodigoSaida = 8
        HResult     = if ($hrNorm) { $hrNorm } else { ('0x{0:X8}' -f ($ExitCode -band 0xFFFFFFFFL)) }
        Motivo      = "Falha DISM (UpstreamExitCode=$ExitCode): $Mensagem"
    }
}

function Invoke-FaseF2Runtimes {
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
    $tempDir = [System.IO.Path]::Combine((& $prov.GetTempPath), 'WPI-Runtimes')

    # F2.01 — VC++ AIO (abbodi1406/vcredist v0.107.0, exceção sha256-only aprovada)
    $rVc = Invoke-Etapa -Fase 'F2' -Etapa 'F2.01-VCRedistAIO' -DryRun:$dryRun -Detectar {
        $vcMeta = $Manifesto.runtimes.vcredist
        $minVer = [System.Version]$vcMeta.minV14Version
        $chaveV14 = if ($InfoSistema.Arquitetura -eq 'arm64') {
            'HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\arm64'
        }
        else {
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\x64'
        }
        $verObj = & $prov.GetRegistroValor -Caminho $chaveV14 -Nome 'Version'
        $verStr = if ($verObj) { ([string]$verObj.Valor).TrimStart('v', 'V') } else { '' }
        $verParsed = Convert-VersaoSegura -Texto $verStr

        $switchesAlvo = if ([bool]$Opcoes.IncludeLegacyRuntimes) {
            [string]$vcMeta.legacyRuntimesSwitches
        }
        else {
            [string]$vcMeta.defaultSwitches
        }

        if ($null -ne $verParsed -and $verParsed -ge $minVer -and -not [bool]$Opcoes.IncludeLegacyRuntimes) {
            return [pscustomobject]@{
                Satisfeito = $true
                Versao     = $verStr
                Detalhes   = "VC++ v14 já instalado em versão $verStr (>= $($vcMeta.minV14Version))."
            }
        }

        return [pscustomobject]@{
            Satisfeito    = $false
            Versao        = $verStr
            AcaoPlanejada = "Instalar VC++ AIO $($vcMeta.version) ($($InfoSistema.Arquitetura)) com switches '$switchesAlvo' (política sha256-only)"
            Detalhes      = "Switches selecionados: $switchesAlvo | IncludeLegacyRuntimes=$([bool]$Opcoes.IncludeLegacyRuntimes)."
            Dados         = @{ Switches = $switchesAlvo }
        }
    } -Agir {
        param($det)
        $vcMeta = $Manifesto.runtimes.vcredist
        $art = $vcMeta.artifacts.($InfoSistema.Arquitetura)
        if (-not $art) {
            return [pscustomobject]@{ Status = 'Falha'; CodigoSaida = 2; Detalhes = "Artefato VC++ AIO não disponível para arquitetura $($InfoSistema.Arquitetura)." }
        }

        $exePath = ''
        $sigPol = if ($art.signaturePolicy) { [string]$art.signaturePolicy } else { [string]$vcMeta.signaturePolicy }
        if ($offline) {
            $exePath = [System.IO.Path]::Combine($source, 'runtimes', [string]$art.fileName)
            $chk = Test-IntegridadeArtefato -Caminho $exePath -HashEsperado ([string]$art.sha256) -SignaturePolicy $sigPol -ExigirAuthenticode ([bool]$vcMeta.requireAuthenticode)
            if (-not $chk.Valido) {
                return [pscustomobject]@{ Status = 'Falha'; CodigoSaida = 5; Detalhes = $chk.Motivo }
            }
            Invoke-RemoverMotwPosHash -Caminho $exePath -HashValidado $chk.HashObtido -Estado $Estado
        }
        else {
            $dest = [System.IO.Path]::Combine($tempDir, [string]$art.fileName)
            $dl = Invoke-DownloadVerificado `
                -Uri ([string]$art.url) `
                -Destino $dest `
                -HashEsperado ([string]$art.sha256) `
                -SignaturePolicy $sigPol `
                -ExigirAuthenticode ([bool]$vcMeta.requireAuthenticode) `
                -PinnedHost ([string]$vcMeta.pinnedHost) `
                -AllowedHosts @($vcMeta.allowedHosts) `
                -Estado $Estado
            if (-not $dl.Sucesso) {
                return [pscustomobject]@{ Status = 'Falha'; CodigoSaida = $dl.CodigoSaida; HResult = $dl.HResult; Detalhes = $dl.Motivo }
            }
            $exePath = $dl.Caminho
        }

        # Registra exceção sha256-only com destaque para o relatório F5
        Add-ExcecaoAssinaturaEstado -Estado $Estado `
            -Artefato ([string]$art.fileName) `
            -Versao ([string]$vcMeta.version) `
            -SignaturePolicy $sigPol `
            -Sha256 ([string]$art.sha256) `
            -Motivo ([string]$vcMeta.authenticodeExceptionReason)

        $switchesLista = ([string]$det.Dados.Switches -split '\s+' | Where-Object { $_ })
        $exec = & $prov.InvokeComandoExterno -Arquivo $exePath -Argumentos $switchesLista -TimeoutSegundos 600
        Write-LogEstruturado -Nivel 'INFO' -Fase 'F2' -Etapa 'F2.01-VCRedistAIO' `
            -Mensagem "VC++ AIO executado com switches '$($det.Dados.Switches)' (UpstreamExitCode=$($exec.ExitCode))." `
            -Dados @{ SwitchesObservados = $det.Dados.Switches; UpstreamExitCode = $exec.ExitCode; SignaturePolicy = $sigPol }

        if ($exec.ExitCode -eq 3010) {
            return [pscustomobject]@{
                Status      = 'ReinicioNecessario'
                CodigoSaida = 9
                AcaoTomada  = "VC++ AIO $($det.Dados.Switches)"
                Detalhes    = "VC++ AIO retornou 3010 (reinício pendente)."
                Dados       = @{ UpstreamExitCode = 3010; SwitchesObservados = $det.Dados.Switches }
            }
        }
        if ($exec.ExitCode -ne 0) {
            return [pscustomobject]@{
                Status      = 'Falha'
                CodigoSaida = 7
                AcaoTomada  = "VC++ AIO $($det.Dados.Switches)"
                Detalhes    = "VC++ AIO falhou (UpstreamExitCode=$($exec.ExitCode)): $($exec.StdErr) $($exec.StdOut)".Trim()
                Dados       = @{ UpstreamExitCode = $exec.ExitCode; SwitchesObservados = $det.Dados.Switches }
            }
        }

        return [pscustomobject]@{
            Status      = 'Concluido'
            CodigoSaida = 0
            AcaoTomada  = "VC++ AIO $($vcMeta.version) ($($det.Dados.Switches))"
            Detalhes    = 'Execução concluída; aguardando verificação independente no registro.'
            Dados       = @{ UpstreamExitCode = $exec.ExitCode; SwitchesObservados = $det.Dados.Switches }
        }
    } -Verificar {
        param($det, $resAcao)
        $vcMeta = $Manifesto.runtimes.vcredist
        $minVer = [System.Version]$vcMeta.minV14Version
        $chaveV14 = if ($InfoSistema.Arquitetura -eq 'arm64') {
            'HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\arm64'
        }
        else {
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\x64'
        }
        $verObj = & $prov.GetRegistroValor -Caminho $chaveV14 -Nome 'Version'
        $verStr = if ($verObj) { ([string]$verObj.Valor).TrimStart('v', 'V') } else { '' }
        $verParsed = Convert-VersaoSegura -Texto $verStr
        if ($null -eq $verParsed -or $verParsed -lt $minVer) {
            return [pscustomobject]@{
                Satisfeito  = $false
                CodigoSaida = 7
                Versao      = $verStr
                Detalhes    = "Divergência na verificação pós-instalação do SFX VC++: versão encontrada '$verStr' < '$($vcMeta.minV14Version)' (switches=$($det.Dados.Switches))."
            }
        }
        return [pscustomobject]@{
            Satisfeito = $true
            Versao     = $verStr
            Detalhes   = "VC++ v14 confirmado no registro ($verStr) com switches '$($det.Dados.Switches)'."
        }
    }
    $resultados.Add($rVc)
    if ($rVc.Status -eq 'Falha' -or $rVc.Status -eq 'ReinicioNecessario') {
        return [pscustomobject]@{ Resultados = $resultados.ToArray(); Abortar = $true }
    }

    # F2.02 — NetFx3 (DISM + fallback -Source <sxs> -LimitAccess + tratamento 7.8)
    $rNet3 = Invoke-Etapa -Fase 'F2' -Etapa 'F2.02-NetFx3' -DryRun:$dryRun -Detectar {
        $feat = & $prov.GetOptionalFeature -FeatureName ([string]$Manifesto.runtimes.netFx3.featureName)
        if ($feat.State -eq 'Enabled') {
            return [pscustomobject]@{ Satisfeito = $true; Versao = 'Enabled'; Detalhes = 'NetFx3 já está habilitado.' }
        }
        return [pscustomobject]@{
            Satisfeito    = $false
            Versao        = [string]$feat.State
            AcaoPlanejada = 'Habilitar NetFx3 via DISM (fallback -Source <ISO>\sources\sxs -LimitAccess)'
            Detalhes      = "Estado atual: $($feat.State)."
        }
    } -Agir {
        $sxsDir = if ($source) { [System.IO.Path]::Combine($source, 'sxs') } else { '' }
        $resDism = $null
        if ($offline) {
            $resDism = & $prov.EnableOptionalFeature -FeatureName 'NetFx3' -Source $sxsDir -LimitAccess
        }
        else {
            try {
                $resDism = & $prov.EnableOptionalFeature -FeatureName 'NetFx3'
            }
            catch {
                $hrTry = Get-HResultDeErro -Erro $_
                $resDism = [pscustomobject]@{ ExitCode = 1; HResult = $hrTry; RestartNeeded = $false; Mensagem = $_.Exception.Message }
            }
            # Fallback offline se falhou online e -Source\sxs foi informado
            if ($resDism.ExitCode -notin @(0, 3010) -and $sxsDir -and (& $prov.TestDiretorioExiste -Path $sxsDir)) {
                $resDism = & $prov.EnableOptionalFeature -FeatureName 'NetFx3' -Source $sxsDir -LimitAccess
            }
        }

        $map = ConvertFrom-DismErro -ExitCode ([int]$resDism.ExitCode) -HResult ([string]$resDism.HResult) -Mensagem ([string]$resDism.Mensagem)
        return [pscustomobject]@{
            Status      = $map.Status
            CodigoSaida = $map.CodigoSaida
            HResult     = $map.HResult
            AcaoTomada  = 'DISM Enable NetFx3'
            Detalhes    = $map.Motivo
            Dados       = @{ UpstreamExitCode = $resDism.ExitCode; MotivoReinicio = 'NetFx3 habilitado via DISM (3010).' }
        }
    } -Verificar {
        $feat = & $prov.GetOptionalFeature -FeatureName 'NetFx3'
        if ($feat.State -eq 'Enabled') {
            return [pscustomobject]@{ Satisfeito = $true; Versao = 'Enabled'; Detalhes = 'NetFx3 confirmado como habilitado.' }
        }
        return [pscustomobject]@{ Satisfeito = $false; CodigoSaida = 8; Versao = [string]$feat.State; Detalhes = "NetFx3 permanece em estado '$($feat.State)'." }
    }
    $resultados.Add($rNet3)
    if ($rNet3.Status -eq 'Falha' -or $rNet3.Status -eq 'ReinicioNecessario') {
        return [pscustomobject]@{ Resultados = $resultados.ToArray(); Abortar = $true }
    }

    # F2.03 — .NET Framework 4.8.x (VERIFICAR apenas, nunca instalar)
    $rNet48 = Invoke-Etapa -Fase 'F2' -Etapa 'F2.03-DotNetFramework48' -DryRun:$false -Detectar {
        $meta = $Manifesto.runtimes.dotnetFramework48
        $valObj = & $prov.GetRegistroValor -Caminho ([string]$meta.registryPath) -Nome 'Release'
        $release = if ($valObj) { [int]$valObj.Valor } else { 0 }
        if ($release -ge [int]$meta.minRelease481) {
            return [pscustomobject]@{ Satisfeito = $true; Versao = "4.8.1 (Release $release)"; Detalhes = '.NET Framework 4.8.1 inbox verificado.' }
        }
        if ($release -ge [int]$meta.minRelease48) {
            return [pscustomobject]@{ Satisfeito = $true; Versao = "4.8 (Release $release)"; Detalhes = '.NET Framework 4.8 inbox verificado.' }
        }
        return [pscustomobject]@{
            Satisfeito  = $false
            ErroFatal   = $true
            CodigoSaida = 2
            Versao      = "Release $release"
            Detalhes    = ".NET Framework 4.8 ou superior não detectado (Release=$release < $($meta.minRelease48)). Etapa é apenas de verificação."
        }
    } -Agir {
        return [pscustomobject]@{ Status = 'Concluido' }
    } -Verificar {
        return [pscustomobject]@{ Satisfeito = $true }
    }
    $resultados.Add($rNet48)
    if ($rNet48.Status -eq 'Falha') {
        return [pscustomobject]@{ Resultados = $resultados.ToArray(); Abortar = $true }
    }

    # F2.04 — .NET Desktop Runtime 10 LTS (sob demanda apenas, pino A3 sem resolução dinâmica)
    $rDotNet10 = Invoke-Etapa -Fase 'F2' -Etapa 'F2.04-DotNetDesktop10' -DryRun:$dryRun -Detectar {
        if (-not [bool]$Opcoes.InstallDotNetDesktop) {
            return [pscustomobject]@{ Satisfeito = $true; Detalhes = 'Sob demanda: ignorado (use -InstallDotNetDesktop para instalar a versão pinada do manifesto).' }
        }
        $metaDn = $Manifesto.runtimes.dotnetDesktop10
        $chaveDn = "HKLM:\SOFTWARE\dotnet\Setup\InstalledVersions\$($InfoSistema.Arquitetura)\sharedfx\Microsoft.WindowsDesktop.App"
        $valDn = & $prov.GetRegistroValor -Caminho $chaveDn -Nome ([string]$metaDn.version)
        if ($null -ne $valDn -and $valDn.Existe) {
            return [pscustomobject]@{ Satisfeito = $true; Versao = [string]$metaDn.version; Detalhes = ".NET Desktop Runtime $($metaDn.version) já instalado." }
        }
        return [pscustomobject]@{
            Satisfeito    = $false
            AcaoPlanejada = "Instalar .NET Desktop Runtime $($metaDn.version) ($($InfoSistema.Arquitetura)) fixado no manifesto (A3)"
            Detalhes      = 'Resolução dinâmica proibida (rotação mensal via bump de manifesto).'
        }
    } -Agir {
        $metaDn = $Manifesto.runtimes.dotnetDesktop10
        $artDn = $metaDn.artifacts.($InfoSistema.Arquitetura)
        if (-not $artDn) {
            return [pscustomobject]@{ Status = 'Falha'; CodigoSaida = 2; Detalhes = ".NET Desktop Runtime 10 não disponível para $($InfoSistema.Arquitetura)." }
        }
        $exeDn = ''
        if ($offline) {
            $exeDn = [System.IO.Path]::Combine($source, 'runtimes', [string]$artDn.fileName)
            $chk = Test-IntegridadeArtefato -Caminho $exeDn -HashEsperado ([string]$artDn.sha256) -SignaturePolicy ([string]$artDn.signaturePolicy) -ExigirAuthenticode $true -AssinanteEsperado ([string]$metaDn.expectedSigner)
            if (-not $chk.Valido) {
                return [pscustomobject]@{ Status = 'Falha'; CodigoSaida = 5; Detalhes = $chk.Motivo }
            }
            Invoke-RemoverMotwPosHash -Caminho $exeDn -HashValidado $chk.HashObtido -Estado $Estado
        }
        else {
            $dest = [System.IO.Path]::Combine($tempDir, [string]$artDn.fileName)
            $dl = Invoke-DownloadVerificado `
                -Uri ([string]$artDn.url) `
                -Destino $dest `
                -HashEsperado ([string]$artDn.sha256) `
                -SignaturePolicy ([string]$artDn.signaturePolicy) `
                -ExigirAuthenticode $true `
                -AssinanteEsperado ([string]$metaDn.expectedSigner) `
                -PinnedHost ([string]$metaDn.pinnedHost) `
                -AllowedHosts @($metaDn.allowedHosts) `
                -Estado $Estado
            if (-not $dl.Sucesso) {
                return [pscustomobject]@{ Status = 'Falha'; CodigoSaida = $dl.CodigoSaida; HResult = $dl.HResult; Detalhes = $dl.Motivo }
            }
            $exeDn = $dl.Caminho
        }

        $swLista = ([string]$metaDn.switches -split '\s+' | Where-Object { $_ })
        $exec = & $prov.InvokeComandoExterno -Arquivo $exeDn -Argumentos $swLista -TimeoutSegundos 600
        if ($exec.ExitCode -eq 3010) {
            return [pscustomobject]@{ Status = 'ReinicioNecessario'; CodigoSaida = 9; Detalhes = '.NET Desktop Runtime 10 requer reinício (3010).'; Dados = @{ UpstreamExitCode = 3010 } }
        }
        if ($exec.ExitCode -ne 0) {
            return [pscustomobject]@{ Status = 'Falha'; CodigoSaida = 7; Detalhes = ".NET Desktop Runtime 10 falhou (UpstreamExitCode=$($exec.ExitCode))."; Dados = @{ UpstreamExitCode = $exec.ExitCode } }
        }
        return [pscustomobject]@{ Status = 'Concluido'; CodigoSaida = 0; AcaoTomada = ".NET Desktop Runtime $($metaDn.version)"; Dados = @{ UpstreamExitCode = 0 } }
    } -Verificar {
        $metaDn = $Manifesto.runtimes.dotnetDesktop10
        $chaveDn = "HKLM:\SOFTWARE\dotnet\Setup\InstalledVersions\$($InfoSistema.Arquitetura)\sharedfx\Microsoft.WindowsDesktop.App"
        $valDn = & $prov.GetRegistroValor -Caminho $chaveDn -Nome ([string]$metaDn.version)
        if ($null -ne $valDn -and $valDn.Existe) {
            return [pscustomobject]@{ Satisfeito = $true; Versao = [string]$metaDn.version; Detalhes = ".NET Desktop Runtime $($metaDn.version) confirmado." }
        }
        return [pscustomobject]@{ Satisfeito = $false; CodigoSaida = 7; Detalhes = ".NET Desktop Runtime $($metaDn.version) não encontrado após instalação." }
    }
    $resultados.Add($rDotNet10)
    if ($rDotNet10.Status -eq 'Falha' -or $rDotNet10.Status -eq 'ReinicioNecessario') {
        return [pscustomobject]@{ Resultados = $resultados.ToArray(); Abortar = $true }
    }

    # F2.05 — DirectX Jun2010 redist offline (não toca DX12)
    $rDx = Invoke-Etapa -Fase 'F2' -Etapa 'F2.05-DirectXJun2010' -DryRun:$dryRun -Detectar {
        $dlls = @($Manifesto.runtimes.directxJun2010.verifyDlls)
        $faltantes = @()
        foreach ($dll in $dlls) {
            if (-not (& $prov.TestDllSistemaExiste -NomeDll $dll)) {
                $faltantes += $dll
            }
        }
        if ($faltantes.Count -eq 0) {
            return [pscustomobject]@{ Satisfeito = $true; Versao = [string]$Manifesto.runtimes.directxJun2010.version; Detalhes = "Todas as $($dlls.Count) DLLs legadas do DirectX Jun2010 presentes." }
        }
        return [pscustomobject]@{
            Satisfeito    = $false
            AcaoPlanejada = "Extrair DirectX Jun2010 e executar DXSETUP.exe /silent (faltantes: $($faltantes -join ', '))"
            Detalhes      = "DLLs ausentes: $($faltantes -join ', ')."
        }
    } -Agir {
        $metaDx = $Manifesto.runtimes.directxJun2010
        $exeDx = ''
        if ($offline) {
            $exeDx = [System.IO.Path]::Combine($source, 'runtimes', [string]$metaDx.fileName)
            $chk = Test-IntegridadeArtefato -Caminho $exeDx -HashEsperado ([string]$metaDx.sha256) -SignaturePolicy ([string]$metaDx.signaturePolicy) -ExigirAuthenticode ([bool]$metaDx.requireAuthenticode) -AssinanteEsperado ([string]$metaDx.expectedSigner)
            if (-not $chk.Valido) {
                return [pscustomobject]@{ Status = 'Falha'; CodigoSaida = 5; Detalhes = $chk.Motivo }
            }
            Invoke-RemoverMotwPosHash -Caminho $exeDx -HashValidado $chk.HashObtido -Estado $Estado
        }
        else {
            $dest = [System.IO.Path]::Combine($tempDir, [string]$metaDx.fileName)
            $dl = Invoke-DownloadVerificado `
                -Uri ([string]$metaDx.url) `
                -Destino $dest `
                -HashEsperado ([string]$metaDx.sha256) `
                -SignaturePolicy ([string]$metaDx.signaturePolicy) `
                -ExigirAuthenticode ([bool]$metaDx.requireAuthenticode) `
                -AssinanteEsperado ([string]$metaDx.expectedSigner) `
                -PinnedHost ([string]$metaDx.pinnedHost) `
                -AllowedHosts @($metaDx.allowedHosts) `
                -Estado $Estado
            if (-not $dl.Sucesso) {
                return [pscustomobject]@{ Status = 'Falha'; CodigoSaida = $dl.CodigoSaida; HResult = $dl.HResult; Detalhes = $dl.Motivo }
            }
            $exeDx = $dl.Caminho
        }

        $pastaExtracao = [System.IO.Path]::Combine($tempDir, 'dx-extracted')
        $resExt = & $prov.InvokeComandoExterno -Arquivo $exeDx -Argumentos @('/Q', "/T:$pastaExtracao") -TimeoutSegundos 300
        if ($resExt.ExitCode -ne 0) {
            return [pscustomobject]@{ Status = 'Falha'; CodigoSaida = 7; Detalhes = "Extração DirectX falhou (UpstreamExitCode=$($resExt.ExitCode))."; Dados = @{ UpstreamExitCode = $resExt.ExitCode } }
        }

        $dxSetup = [System.IO.Path]::Combine($pastaExtracao, 'DXSETUP.exe')
        $resSetup = & $prov.InvokeComandoExterno -Arquivo $dxSetup -Argumentos @('/silent') -TimeoutSegundos 600
        if ($resSetup.ExitCode -ne 0 -and $resSetup.ExitCode -ne 3010) {
            return [pscustomobject]@{ Status = 'Falha'; CodigoSaida = 7; Detalhes = "DXSETUP.exe falhou (UpstreamExitCode=$($resSetup.ExitCode))."; Dados = @{ UpstreamExitCode = $resSetup.ExitCode } }
        }

        return [pscustomobject]@{
            Status      = 'Concluido'
            CodigoSaida = 0
            AcaoTomada  = 'DirectX Jun2010 extraído e instalado (/silent)'
            Detalhes    = "UpstreamExitCode=$($resSetup.ExitCode). Aguardando verificação das 7 DLLs."
            Dados       = @{ UpstreamExitCode = $resSetup.ExitCode }
        }
    } -Verificar {
        $dlls = @($Manifesto.runtimes.directxJun2010.verifyDlls)
        $faltantes = @()
        foreach ($dll in $dlls) {
            if (-not (& $prov.TestDllSistemaExiste -NomeDll $dll)) {
                $faltantes += $dll
            }
        }
        if ($faltantes.Count -gt 0) {
            return [pscustomobject]@{ Satisfeito = $false; CodigoSaida = 7; Detalhes = "DLLs DirectX ainda ausentes após instalação: $($faltantes -join ', ')." }
        }
        return [pscustomobject]@{ Satisfeito = $true; Versao = [string]$Manifesto.runtimes.directxJun2010.version; Detalhes = "Todas as $($dlls.Count) DLLs DirectX Jun2010 verificadas." }
    }
    $resultados.Add($rDx)
    if ($rDx.Status -eq 'Falha') {
        return [pscustomobject]@{ Resultados = $resultados.ToArray(); Abortar = $true }
    }

    # F2.06 — Media Feature Pack (edição N -> GATE DE REINÍCIO obrigatório antes de F3)
    $rMfp = Invoke-Etapa -Fase 'F2' -Etapa 'F2.06-MediaFeaturePack' -DryRun:$dryRun -Detectar {
        if (-not $InfoSistema.EdicaoN) {
            return [pscustomobject]@{ Satisfeito = $true; Detalhes = "Edição '$($InfoSistema.EditionID)' não é N; Media Feature Pack dispensado." }
        }
        $capNome = [string]$Manifesto.runtimes.mediaFeaturePack.capabilityName
        $cap = & $prov.GetCapability -Name $capNome
        if ($cap.State -eq 'Installed') {
            return [pscustomobject]@{ Satisfeito = $true; Versao = 'Installed'; Detalhes = 'Media Feature Pack já instalado.' }
        }
        return [pscustomobject]@{
            Satisfeito    = $false
            Versao        = [string]$cap.State
            AcaoPlanejada = "Instalar $capNome e acionar GATE DE REINÍCIO obrigatório antes de F3"
            Detalhes      = "Edição N detectada ($($InfoSistema.EditionID)); estado atual: $($cap.State)."
        }
    } -Agir {
        $capNome = [string]$Manifesto.runtimes.mediaFeaturePack.capabilityName
        $fodDir = if ($source) { [System.IO.Path]::Combine($source, 'fod') } else { '' }
        $resCap = if ($offline) {
            & $prov.AddCapability -Name $capNome -Source $fodDir -LimitAccess
        }
        else {
            & $prov.AddCapability -Name $capNome
        }

        $map = ConvertFrom-DismErro -ExitCode ([int]$resCap.ExitCode) -HResult ([string]$resCap.HResult) -Mensagem ([string]$resCap.Mensagem)
        if ($map.Status -eq 'Falha') {
            return [pscustomobject]@{
                Status      = 'Falha'
                CodigoSaida = $map.CodigoSaida
                HResult     = $map.HResult
                AcaoTomada  = "Add-WindowsCapability $capNome"
                Detalhes    = $map.Motivo
                Dados       = @{ UpstreamExitCode = $resCap.ExitCode }
            }
        }

        # Edição N: sempre aciona gate de reinício antes de iniciar o provisionamento Xbox (F3)
        return [pscustomobject]@{
            Status      = 'ReinicioNecessario'
            CodigoSaida = 9
            HResult     = '0x00000BC2'
            AcaoTomada  = "Add-WindowsCapability $capNome"
            Detalhes    = 'Media Feature Pack adicionado em edição N; gate de reinício obrigatório armado antes de F3.'
            Dados       = @{ UpstreamExitCode = $resCap.ExitCode; MotivoReinicio = 'Media Feature Pack instalado em edição N.' }
        }
    } -Verificar {
        $capNome = [string]$Manifesto.runtimes.mediaFeaturePack.capabilityName
        $cap = & $prov.GetCapability -Name $capNome
        if ($cap.State -eq 'Installed' -or $cap.State -eq 'InstallPending') {
            return [pscustomobject]@{ Satisfeito = $true; Versao = [string]$cap.State; Detalhes = "Media Feature Pack em estado $($cap.State)." }
        }
        return [pscustomobject]@{ Satisfeito = $false; CodigoSaida = 8; Versao = [string]$cap.State; Detalhes = "Media Feature Pack não confirmado ($($cap.State))." }
    }
    $resultados.Add($rMfp)

    return [pscustomobject]@{
        Resultados = $resultados.ToArray()
        Abortar    = ($rMfp.Status -eq 'Falha' -or $rMfp.Status -eq 'ReinicioNecessario')
    }
}
