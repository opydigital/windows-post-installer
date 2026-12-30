#Requires -Version 5.1
<#
.SYNOPSIS
    Download verificado com host pinado, retry/backoff, SHA-256, signaturePolicy, MOTW e pré-validação offline.
.DESCRIPTION
    Nenhum binário é executado sem validação prévia de hash SHA-256 e política de assinatura
    (authenticode-microsoft-and-sha256 ou sha256-only conforme manifesto). A marca MOTW só é
    removida APÓS conferência positiva de hash contra o manifesto, com registro por arquivo.
#>

function Test-HostPinado {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Uri,

        [Parameter(Mandatory = $false)]
        [string]$PinnedHost = '',

        [Parameter(Mandatory = $false)]
        [string[]]$AllowedHosts = @()
    )

    $uriObj = $null
    if (-not [System.Uri]::TryCreate($Uri, [System.UriKind]::Absolute, [ref]$uriObj)) {
        return [pscustomobject]@{ Valido = $false; Motivo = "URL inválida: $Uri" }
    }
    if ($uriObj.Scheme -ne 'https') {
        return [pscustomobject]@{ Valido = $false; Motivo = "Esquema inseguro ($($uriObj.Scheme)); apenas HTTPS é permitido para $Uri." }
    }

    $listaPermitida = @()
    if ($PinnedHost) { $listaPermitida += $PinnedHost.ToLowerInvariant() }
    foreach ($h in @($AllowedHosts)) {
        if ($h) { $listaPermitida += $h.ToLowerInvariant() }
    }

    if ($listaPermitida.Count -eq 0) {
        return [pscustomobject]@{ Valido = $true; Motivo = 'Sem restrição explícita de host.' }
    }

    $hostAtual = $uriObj.Host.ToLowerInvariant()
    if ($listaPermitida -contains $hostAtual) {
        return [pscustomobject]@{ Valido = $true; Motivo = "Host autorizado: $hostAtual." }
    }

    return [pscustomobject]@{
        Valido = $false
        Motivo = "Host não autorizado ($hostAtual) para URL $Uri. Permitidos: $($listaPermitida -join ', ')."
    }
}

function Test-HashSha256 {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Caminho,

        [Parameter(Mandatory = $true)]
        [string]$HashEsperado
    )

    $prov = Get-ProvedorSistema
    if (-not (& $prov.TestArquivoExiste -Path $Caminho)) {
        return [pscustomobject]@{
            Valido       = $false
            HashObtido   = ''
            HashEsperado = $HashEsperado.ToLowerInvariant()
            Motivo       = "Arquivo não encontrado: $Caminho"
        }
    }

    $obtido = ([string](& $prov.GetHashArquivoSha256 -Path $Caminho)).ToLowerInvariant()
    $esperado = $HashEsperado.Trim().ToLowerInvariant()
    $valido = ($obtido -eq $esperado)
    return [pscustomobject]@{
        Valido       = $valido
        HashObtido   = $obtido
        HashEsperado = $esperado
        Motivo       = if ($valido) { 'SHA-256 confere.' } else { "SHA-256 divergente (esperado=$esperado, obtido=$obtido)." }
    }
}

function Test-AssinaturaMicrosoft {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Caminho,

        [Parameter(Mandatory = $false)]
        [string]$AssinanteEsperado = 'Microsoft Corporation'
    )

    $prov = Get-ProvedorSistema
    $sig = & $prov.GetAssinaturaAuthenticode -Path $Caminho
    $statusValido = ($sig.Status -eq 'Valid')
    $assinanteValido = ($sig.Subject -match [regex]::Escape($AssinanteEsperado))
    $valido = ($statusValido -and $assinanteValido)
    return [pscustomobject]@{
        Valido  = $valido
        Status  = [string]$sig.Status
        Subject = [string]$sig.Subject
        Motivo  = if ($valido) { "Assinatura válida ($AssinanteEsperado)." } else { "Assinatura inválida ou inesperada (Status=$($sig.Status), Subject=$($sig.Subject))." }
    }
}

function Test-IntegridadeArtefato {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Caminho,

        [Parameter(Mandatory = $true)]
        [string]$HashEsperado,

        [Parameter(Mandatory = $false)]
        [ValidateSet('authenticode-microsoft-and-sha256', 'sha256-only', 'store-xml-license-and-sha256')]
        [string]$SignaturePolicy = 'authenticode-microsoft-and-sha256',

        [Parameter(Mandatory = $false)]
        [bool]$ExigirAuthenticode = $true,

        [Parameter(Mandatory = $false)]
        [string]$AssinanteEsperado = 'Microsoft Corporation'
    )

    $resHash = Test-HashSha256 -Caminho $Caminho -HashEsperado $HashEsperado
    if (-not $resHash.Valido) {
        return [pscustomobject]@{
            Valido          = $false
            CodigoSaida     = 5
            SignaturePolicy = $SignaturePolicy
            Motivo          = $resHash.Motivo
            HashObtido      = $resHash.HashObtido
        }
    }

    $politicaEfetiva = $SignaturePolicy
    if (-not $ExigirAuthenticode -and $SignaturePolicy -eq 'authenticode-microsoft-and-sha256') {
        $politicaEfetiva = 'sha256-only'
    }

    if ($politicaEfetiva -eq 'authenticode-microsoft-and-sha256') {
        $resSig = Test-AssinaturaMicrosoft -Caminho $Caminho -AssinanteEsperado $AssinanteEsperado
        if (-not $resSig.Valido) {
            return [pscustomobject]@{
                Valido          = $false
                CodigoSaida     = 5
                SignaturePolicy = $politicaEfetiva
                Motivo          = $resSig.Motivo
                HashObtido      = $resHash.HashObtido
            }
        }
    }
    elseif ($politicaEfetiva -eq 'store-xml-license-and-sha256') {
        $prov = Get-ProvedorSistema
        $conteudo = & $prov.ReadArquivoTexto -Path $Caminho
        if ($conteudo -notmatch 'urn:schemas-microsoft-com:windows:store:licensing:ls') {
            return [pscustomobject]@{
                Valido          = $false
                CodigoSaida     = 5
                SignaturePolicy = $politicaEfetiva
                Motivo          = "XML de licença Store inválido em $Caminho."
                HashObtido      = $resHash.HashObtido
            }
        }
    }

    $msgOk = switch ($politicaEfetiva) {
        'authenticode-microsoft-and-sha256' { 'SHA-256 e assinatura Authenticode Microsoft validados.' }
        'store-xml-license-and-sha256'      { 'SHA-256 e schema XML de licença Store validados.' }
        default                             { 'SHA-256 validado (política sha256-only autorizada no manifesto).' }
    }

    return [pscustomobject]@{
        Valido          = $true
        CodigoSaida     = 0
        SignaturePolicy = $politicaEfetiva
        Motivo          = $msgOk
        HashObtido      = $resHash.HashObtido
    }
}

function Invoke-RemoverMotwPosHash {
    <#
    .SYNOPSIS
        Remove MOTW (Zone.Identifier) SOMENTE após validação positiva de hash SHA-256, registrando por arquivo.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Caminho,

        [Parameter(Mandatory = $true)]
        [string]$HashValidado,

        [Parameter(Mandatory = $false)]
        [pscustomobject]$Estado = $null,

        [Parameter(Mandatory = $false)]
        [switch]$DryRun
    )

    if ($DryRun) {
        return
    }

    $prov = Get-ProvedorSistema
    try {
        & $prov.RemoveMotwArquivo -Path $Caminho
        Write-LogEstruturado -Nivel 'INFO' -Fase 'CORE' -Etapa 'RemoverMOTW' `
            -Mensagem "MOTW removido após conferência SHA-256: $Caminho" `
            -Dados @{ Arquivo = $Caminho; Sha256 = $HashValidado }
        if ($null -ne $Estado -and $Estado.PSObject.Properties['ArquivosMotwRemovido']) {
            $lista = @($Estado.ArquivosMotwRemovido)
            $lista += [pscustomobject]@{
                Arquivo         = $Caminho
                Sha256          = $HashValidado
                RemovidoEmUtc   = [System.DateTime]::UtcNow.ToString('o')
            }
            $Estado.ArquivosMotwRemovido = $lista
        }
    }
    catch {
        Write-LogEstruturado -Nivel 'WARN' -Fase 'CORE' -Etapa 'RemoverMOTW' `
            -Mensagem "Não foi possível remover MOTW de $Caminho : $($_.Exception.Message)" `
            -HResult (Get-HResultDeErro -Erro $_)
    }
}

function Invoke-DownloadVerificado {
    <#
    .SYNOPSIS
        Baixa arquivo de host pinado com retry/backoff, valida SHA-256/signaturePolicy e remove MOTW pós-hash.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Uri,

        [Parameter(Mandatory = $true)]
        [string]$Destino,

        [Parameter(Mandatory = $true)]
        [string]$HashEsperado,

        [Parameter(Mandatory = $false)]
        [ValidateSet('authenticode-microsoft-and-sha256', 'sha256-only', 'store-xml-license-and-sha256')]
        [string]$SignaturePolicy = 'authenticode-microsoft-and-sha256',

        [Parameter(Mandatory = $false)]
        [bool]$ExigirAuthenticode = $true,

        [Parameter(Mandatory = $false)]
        [string]$AssinanteEsperado = 'Microsoft Corporation',

        [Parameter(Mandatory = $false)]
        [string]$PinnedHost = '',

        [Parameter(Mandatory = $false)]
        [string[]]$AllowedHosts = @(),

        [Parameter(Mandatory = $false)]
        [int]$MaxTentativas = 3,

        [Parameter(Mandatory = $false)]
        [int]$TimeoutSegundos = 300,

        [Parameter(Mandatory = $false)]
        [int]$BackoffBaseSegundos = 2,

        [Parameter(Mandatory = $false)]
        [pscustomobject]$Estado = $null
    )

    # Validação obrigatória de host pinado antes de qualquer conexão
    $resHost = Test-HostPinado -Uri $Uri -PinnedHost $PinnedHost -AllowedHosts $AllowedHosts
    if (-not $resHost.Valido) {
        return [pscustomobject]@{
            Sucesso         = $false
            CodigoSaida     = 5
            Caminho         = ''
            HResult         = ''
            SignaturePolicy = $SignaturePolicy
            Motivo          = $resHost.Motivo
        }
    }

    $prov = Get-ProvedorSistema

    if (& $prov.TestArquivoExiste -Path $Destino) {
        $checkLocal = Test-IntegridadeArtefato -Caminho $Destino -HashEsperado $HashEsperado -SignaturePolicy $SignaturePolicy -ExigirAuthenticode $ExigirAuthenticode -AssinanteEsperado $AssinanteEsperado
        if ($checkLocal.Valido) {
            Invoke-RemoverMotwPosHash -Caminho $Destino -HashValidado $checkLocal.HashObtido -Estado $Estado
            return [pscustomobject]@{
                Sucesso         = $true
                CodigoSaida     = 0
                Caminho         = $Destino
                HResult         = ''
                SignaturePolicy = $checkLocal.SignaturePolicy
                Motivo          = 'Artefato já presente em cache local e validado.'
            }
        }
        # Hash/assinatura divergente: remove antes de tentar novo download
        & $prov.RemoveArquivo -Path $Destino
    }

    $ultimoErro = ''
    $ultimoHr = ''
    for ($tentativa = 1; $tentativa -le $MaxTentativas; $tentativa++) {
        try {
            & $prov.InvokeDownloadArquivo -Uri $Uri -Destino $Destino -TimeoutSegundos $TimeoutSegundos
            $check = Test-IntegridadeArtefato -Caminho $Destino -HashEsperado $HashEsperado -SignaturePolicy $SignaturePolicy -ExigirAuthenticode $ExigirAuthenticode -AssinanteEsperado $AssinanteEsperado
            if (-not $check.Valido) {
                # Divergência de hash/assinatura: NUNCA remove MOTW, descarta arquivo e aborta com exit 5
                & $prov.RemoveArquivo -Path $Destino
                return [pscustomobject]@{
                    Sucesso         = $false
                    CodigoSaida     = 5
                    Caminho         = ''
                    HResult         = ''
                    SignaturePolicy = $check.SignaturePolicy
                    Motivo          = $check.Motivo
                }
            }
            # Remove MOTW SOMENTE após hash validado
            Invoke-RemoverMotwPosHash -Caminho $Destino -HashValidado $check.HashObtido -Estado $Estado
            return [pscustomobject]@{
                Sucesso         = $true
                CodigoSaida     = 0
                Caminho         = $Destino
                HResult         = ''
                SignaturePolicy = $check.SignaturePolicy
                Motivo          = $check.Motivo
            }
        }
        catch {
            $ultimoErro = $_.Exception.Message
            $ultimoHr = Get-HResultDeErro -Erro $_
            if ($tentativa -lt $MaxTentativas) {
                $espera = $BackoffBaseSegundos * [Math]::Pow(2, $tentativa - 1)
                if ($espera -gt 0 -and (& $prov.TestPlataformaWindows)) {
                    Start-Sleep -Seconds ([int]$espera)
                }
            }
        }
    }

    return [pscustomobject]@{
        Sucesso         = $false
        CodigoSaida     = 4
        Caminho         = ''
        HResult         = $ultimoHr
        SignaturePolicy = $SignaturePolicy
        Motivo          = "Falha de rede/download após $MaxTentativas tentativas para $Uri : $ultimoErro"
    }
}

function Test-PacoteOfflineCompleto {
    <#
    .SYNOPSIS
        Pré-valida o diretório offline completo (lacuna 7.11) e remove MOTW apenas após hash validado.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$OfflineRoot,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$Manifesto,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$InfoSistema,

        [Parameter(Mandatory = $false)]
        [string[]]$FasesAtivas = @('F0', 'F1', 'F2', 'F3', 'F4', 'F5'),

        [Parameter(Mandatory = $false)]
        [switch]$InstallDotNetDesktop,

        [Parameter(Mandatory = $false)]
        [switch]$EnableCodecFallback,

        [Parameter(Mandatory = $false)]
        [pscustomobject]$Estado = $null,

        [Parameter(Mandatory = $false)]
        [switch]$DryRun
    )

    $prov = Get-ProvedorSistema
    $errosIntegridade = New-Object 'System.Collections.Generic.List[string]'
    $errosAusencia = New-Object 'System.Collections.Generic.List[string]'

    if (-not (& $prov.TestDiretorioExiste -Path $OfflineRoot)) {
        return [pscustomobject]@{
            Valido      = $false
            CodigoSaida = 4
            Erros       = @("Diretório offline não encontrado: $OfflineRoot")
        }
    }

    $manifestoOffline = [System.IO.Path]::Combine($OfflineRoot, 'manifest.json')
    if (-not (& $prov.TestArquivoExiste -Path $manifestoOffline)) {
        $errosAusencia.Add("Arquivo obrigatório ausente: $manifestoOffline")
    }

    $precisaStore = (@($FasesAtivas | Where-Object { @('F1', 'F3', 'F4') -contains $_ }).Count -gt 0)
    if ($precisaStore) {
        $dirStore = [System.IO.Path]::Combine($OfflineRoot, 'store')
        $storeManifestPath = [System.IO.Path]::Combine($dirStore, 'store-packages.json')
        if (-not (& $prov.TestArquivoExiste -Path $storeManifestPath)) {
            $errosAusencia.Add("Manifesto offline da Store ausente: $storeManifestPath")
        }
        else {
            try {
                $storeManifest = (& $prov.ReadArquivoTexto -Path $storeManifestPath) | ConvertFrom-Json
                if ($storeManifest.OsArch -and $storeManifest.OsArch -ne $InfoSistema.Arquitetura) {
                    $errosIntegridade.Add("Arquitetura de store-packages.json ($($storeManifest.OsArch)) diverge do sistema ($($InfoSistema.Arquitetura)).")
                }
                foreach ($arq in @($storeManifest.Files)) {
                    $caminhoPacote = [System.IO.Path]::Combine($dirStore, [string]$arq.Name)
                    if (-not (& $prov.TestArquivoExiste -Path $caminhoPacote)) {
                        $errosAusencia.Add("Pacote Store offline ausente: $caminhoPacote")
                        continue
                    }
                    if ($arq.Sha256) {
                        $res = Test-IntegridadeArtefato -Caminho $caminhoPacote -HashEsperado ([string]$arq.Sha256) -SignaturePolicy 'authenticode-microsoft-and-sha256' -ExigirAuthenticode $true
                        if (-not $res.Valido) {
                            $errosIntegridade.Add("Pacote Store inválido ($($arq.Name)): $($res.Motivo)")
                        }
                        else {
                            Invoke-RemoverMotwPosHash -Caminho $caminhoPacote -HashValidado $res.HashObtido -Estado $Estado -DryRun:$DryRun
                        }
                    }
                }
            }
            catch {
                $errosIntegridade.Add("store-packages.json inválido: $($_.Exception.Message)")
            }
        }

        if ($FasesAtivas -contains 'F1') {
            $licencaPath = [System.IO.Path]::Combine($dirStore, 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.xml')
            $licencaAlt = [System.IO.Path]::Combine($dirStore, [string]$Manifesto.wingetRelease.licenseFileName)
            if (-not (& $prov.TestArquivoExiste -Path $licencaPath) -and -not (& $prov.TestArquivoExiste -Path $licencaAlt)) {
                $errosAusencia.Add('XML de licença do App Installer (winget) ausente em store\.')
            }
        }
    }

    if ($FasesAtivas -contains 'F2') {
        $dirRuntimes = [System.IO.Path]::Combine($OfflineRoot, 'runtimes')
        $vcInfo = $Manifesto.runtimes.vcredist.artifacts.($InfoSistema.Arquitetura)
        if ($vcInfo) {
            $vcPath = [System.IO.Path]::Combine($dirRuntimes, [string]$vcInfo.fileName)
            if (-not (& $prov.TestArquivoExiste -Path $vcPath)) {
                $errosAusencia.Add("Runtime VC++ AIO offline ausente: $vcPath")
            }
            else {
                $polVc = if ($vcInfo.signaturePolicy) { [string]$vcInfo.signaturePolicy } else { [string]$Manifesto.runtimes.vcredist.signaturePolicy }
                $resVc = Test-IntegridadeArtefato -Caminho $vcPath -HashEsperado ([string]$vcInfo.sha256) -SignaturePolicy $polVc -ExigirAuthenticode ([bool]$Manifesto.runtimes.vcredist.requireAuthenticode)
                if (-not $resVc.Valido) {
                    $errosIntegridade.Add("VC++ AIO inválido: $($resVc.Motivo)")
                }
                else {
                    Invoke-RemoverMotwPosHash -Caminho $vcPath -HashValidado $resVc.HashObtido -Estado $Estado -DryRun:$DryRun
                }
            }
        }

        $dxInfo = $Manifesto.runtimes.directxJun2010
        $dxPath = [System.IO.Path]::Combine($dirRuntimes, [string]$dxInfo.fileName)
        if (-not (& $prov.TestArquivoExiste -Path $dxPath)) {
            $errosAusencia.Add("DirectX Jun2010 offline ausente: $dxPath")
        }
        else {
            $resDx = Test-IntegridadeArtefato -Caminho $dxPath -HashEsperado ([string]$dxInfo.sha256) -SignaturePolicy ([string]$dxInfo.signaturePolicy) -ExigirAuthenticode ([bool]$dxInfo.requireAuthenticode) -AssinanteEsperado ([string]$dxInfo.expectedSigner)
            if (-not $resDx.Valido) {
                $errosIntegridade.Add("DirectX Jun2010 inválido: $($resDx.Motivo)")
            }
            else {
                Invoke-RemoverMotwPosHash -Caminho $dxPath -HashValidado $resDx.HashObtido -Estado $Estado -DryRun:$DryRun
            }
        }

        if ($InstallDotNetDesktop) {
            $dnInfo = $Manifesto.runtimes.dotnetDesktop10.artifacts.($InfoSistema.Arquitetura)
            if ($dnInfo) {
                $dnPath = [System.IO.Path]::Combine($dirRuntimes, [string]$dnInfo.fileName)
                if (-not (& $prov.TestArquivoExiste -Path $dnPath)) {
                    $errosAusencia.Add(".NET Desktop Runtime 10 offline ausente: $dnPath")
                }
                else {
                    $resDn = Test-IntegridadeArtefato -Caminho $dnPath -HashEsperado ([string]$dnInfo.sha256) -SignaturePolicy ([string]$dnInfo.signaturePolicy) -ExigirAuthenticode $true
                    if (-not $resDn.Valido) {
                        $errosIntegridade.Add(".NET Desktop Runtime 10 inválido: $($resDn.Motivo)")
                    }
                    else {
                        Invoke-RemoverMotwPosHash -Caminho $dnPath -HashValidado $resDn.HashObtido -Estado $Estado -DryRun:$DryRun
                    }
                }
            }
        }

        $dirSxs = [System.IO.Path]::Combine($OfflineRoot, 'sxs')
        if (-not (& $prov.TestDiretorioExiste -Path $dirSxs)) {
            $errosAusencia.Add("Diretório sxs\ ausente para NetFx3 offline: $dirSxs")
        }

        if ($InfoSistema.EdicaoN) {
            $dirFod = [System.IO.Path]::Combine($OfflineRoot, 'fod')
            if (-not (& $prov.TestDiretorioExiste -Path $dirFod)) {
                $errosAusencia.Add("Edição N detectada: diretório fod\ (ISO Languages and Optional Features) ausente: $dirFod")
            }
        }
    }

    if ($EnableCodecFallback -and ($FasesAtivas -contains 'F4')) {
        $dirFallbacks = [System.IO.Path]::Combine($OfflineRoot, 'runtimes')
        foreach ($fb in @($Manifesto.optionalCodecFallbacks)) {
            $fbPath = [System.IO.Path]::Combine($dirFallbacks, [string]$fb.fileName)
            if (-not (& $prov.TestArquivoExiste -Path $fbPath)) {
                $errosAusencia.Add("Fallback de codec opcional ausente: $fbPath")
            }
            else {
                $resFb = Test-IntegridadeArtefato -Caminho $fbPath -HashEsperado ([string]$fb.sha256) -SignaturePolicy ([string]$fb.signaturePolicy) -ExigirAuthenticode ([bool]$fb.requireAuthenticode)
                if (-not $resFb.Valido) {
                    $errosIntegridade.Add("Fallback inválido ($($fb.name)): $($resFb.Motivo)")
                }
                else {
                    Invoke-RemoverMotwPosHash -Caminho $fbPath -HashValidado $resFb.HashObtido -Estado $Estado -DryRun:$DryRun
                }
            }
        }
    }

    if ($errosIntegridade.Count -gt 0) {
        return [pscustomobject]@{
            Valido      = $false
            CodigoSaida = 5
            Erros       = $errosIntegridade.ToArray() + $errosAusencia.ToArray()
        }
    }
    if ($errosAusencia.Count -gt 0) {
        return [pscustomobject]@{
            Valido      = $false
            CodigoSaida = 4
            Erros       = $errosAusencia.ToArray()
        }
    }

    return [pscustomobject]@{
        Valido      = $true
        CodigoSaida = 0
        Erros       = @()
    }
}
