#Requires -Version 5.1
<#
.SYNOPSIS
    Verified downloader with pinned hosts, retry/backoff, SHA-256, signaturePolicy, MOTW, and offline pre-validation.
.DESCRIPTION
    No binary is executed without prior SHA-256 and signature policy validation
    (authenticode-microsoft-and-sha256 or sha256-only per manifest). MOTW is removed
    ONLY AFTER a positive SHA-256 match against the manifest, logged per file.
#>

function Test-HostPinado {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Uri,

        [Parameter(Mandatory = $false)]
        [string]$PinnedHost = '',

        [Parameter(Mandatory = $false)]
        [string[]]$AllowedHosts = @(),

        [Parameter(Mandatory = $false)]
        [switch]$AllowHttpMicrosoftCdn
    )

    $uriObj = $null
    if (-not [System.Uri]::TryCreate($Uri, [System.UriKind]::Absolute, [ref]$uriObj)) {
        return [pscustomobject]@{ Valido = $false; Motivo = "Invalid URL: $Uri" }
    }
    # Documented exception: the FE3 Microsoft CDN (*.dl.delivery.mp.microsoft.com) serves plain HTTP
    # (its TLS certificate does not cover the multi-level host names). Allowed only when the caller
    # enforces SHA-256 (+ Authenticode) before any use of the file.
    $httpCdnOk = ($AllowHttpMicrosoftCdn -and $uriObj.Scheme -eq 'http' -and $uriObj.Host -match '(?i)\.delivery\.mp\.microsoft\.com$')
    if ($uriObj.Scheme -ne 'https' -and -not $httpCdnOk) {
        return [pscustomobject]@{ Valido = $false; Motivo = "Insecure scheme ($($uriObj.Scheme)); only HTTPS is allowed for $Uri." }
    }

    $listaPermitida = @()
    if ($PinnedHost) { $listaPermitida += $PinnedHost.ToLowerInvariant() }
    foreach ($h in @($AllowedHosts)) {
        if ($h) { $listaPermitida += $h.ToLowerInvariant() }
    }

    if ($listaPermitida.Count -eq 0) {
        return [pscustomobject]@{ Valido = $true; Motivo = 'No explicit host restriction.' }
    }

    $hostAtual = $uriObj.Host.ToLowerInvariant()
    if ($listaPermitida -contains $hostAtual) {
        return [pscustomobject]@{ Valido = $true; Motivo = "Host autorizado: $hostAtual." }
    }

    return [pscustomobject]@{
        Valido = $false
        Motivo = "Unauthorized host ($hostAtual) for URL $Uri. Allowed: $($listaPermitida -join ', ')."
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
            Motivo       = "File not found: $Caminho"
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
        Motivo  = if ($valido) { "Valid signature ($AssinanteEsperado)." } else { "Invalid or unexpected signature (Status=$($sig.Status), Subject=$($sig.Subject))." }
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
                Motivo          = "Invalid Store license XML at $Caminho."
                HashObtido      = $resHash.HashObtido
            }
        }
    }

    $msgOk = switch ($politicaEfetiva) {
        'authenticode-microsoft-and-sha256' { 'SHA-256 e assinatura Authenticode Microsoft validados.' }
        'store-xml-license-and-sha256'      { 'SHA-256 and Store license XML schema validated.' }
        default                             { 'SHA-256 validated (sha256-only policy authorized in manifest).' }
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
        Removes MOTW (Zone.Identifier) ONLY after positive SHA-256 validation, logged per file.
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
            -Mensagem "MOTW removed after SHA-256 verification: $Caminho" `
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
            -Mensagem "Unable to remove MOTW from $Caminho : $($_.Exception.Message)" `
            -HResult (Get-HResultDeErro -Erro $_)
    }
}

function Invoke-DownloadVerificado {
    <#
    .SYNOPSIS
        Downloads from a pinned host with retry/backoff, validates SHA-256/signaturePolicy, and removes MOTW post-hash.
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
        [pscustomobject]$Estado = $null,

        [Parameter(Mandatory = $false)]
        [switch]$AllowHttpMicrosoftCdn
    )

    # Mandatory pinned-host check before opening any connection
    $resHost = Test-HostPinado -Uri $Uri -PinnedHost $PinnedHost -AllowedHosts $AllowedHosts -AllowHttpMicrosoftCdn:$AllowHttpMicrosoftCdn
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
                Motivo          = 'Artifact already present in local cache and verified.'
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
                # Hash/signature mismatch: NEVER remove MOTW, discard file, and abort with exit 5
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
            # Remove MOTW ONLY after hash validation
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
        Motivo          = "Network/download failure after $MaxTentativas attempts for $Uri : $ultimoErro"
    }
}

function Test-PacoteOfflineCompleto {
    <#
    .SYNOPSIS
        Pre-validates the complete offline directory (gap 7.11) and removes MOTW only after hash validation.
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
            Erros       = @("Offline directory not found: $OfflineRoot")
        }
    }

    $manifestoOffline = [System.IO.Path]::Combine($OfflineRoot, 'manifest.json')
    if (-not (& $prov.TestArquivoExiste -Path $manifestoOffline)) {
        $errosAusencia.Add("Missing required file: $manifestoOffline")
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
                            $errosIntegridade.Add("Invalid Store package ($($arq.Name)): $($res.Motivo)")
                        }
                        else {
                            Invoke-RemoverMotwPosHash -Caminho $caminhoPacote -HashValidado $res.HashObtido -Estado $Estado -DryRun:$DryRun
                        }
                    }
                }
            }
            catch {
                $errosIntegridade.Add("Invalid store-packages.json: $($_.Exception.Message)")
            }
        }

        if ($FasesAtivas -contains 'F1') {
            $licencaPath = [System.IO.Path]::Combine($dirStore, 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.xml')
            $licencaAlt = [System.IO.Path]::Combine($dirStore, [string]$Manifesto.wingetRelease.licenseFileName)
            if (-not (& $prov.TestArquivoExiste -Path $licencaPath) -and -not (& $prov.TestArquivoExiste -Path $licencaAlt)) {
                $errosAusencia.Add('App Installer (winget) license XML missing under store\.')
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
                    $errosIntegridade.Add("Invalid VC++ AIO: $($resVc.Motivo)")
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
                $errosIntegridade.Add("Invalid DirectX Jun2010: $($resDx.Motivo)")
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
                        $errosIntegridade.Add("Invalid .NET Desktop Runtime 10: $($resDn.Motivo)")
                    }
                    else {
                        Invoke-RemoverMotwPosHash -Caminho $dnPath -HashValidado $resDn.HashObtido -Estado $Estado -DryRun:$DryRun
                    }
                }
            }
        }

        $dirSxs = [System.IO.Path]::Combine($OfflineRoot, 'sxs')
        if (-not (& $prov.TestDiretorioExiste -Path $dirSxs)) {
            $errosAusencia.Add("Missing sxs\ directory for offline NetFx3: $dirSxs")
        }

        if ($InfoSistema.EdicaoN) {
            $dirFod = [System.IO.Path]::Combine($OfflineRoot, 'fod')
            if (-not (& $prov.TestDiretorioExiste -Path $dirFod)) {
                $errosAusencia.Add("N edition detected: missing fod\ directory (ISO Languages and Optional Features): $dirFod")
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
                    $errosIntegridade.Add("Invalid fallback ($($fb.name)): $($resFb.Motivo)")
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
