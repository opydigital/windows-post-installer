#Requires -Version 5.1
<#
.SYNOPSIS
    DisplayCatalog v7 / FE3 CDN client, Store license validation, and AppX deployment with HRESULT handling.
.DESCRIPTION
    Primary engine for UWP provisioning and registration (F1, F3, and F4) without requiring a Microsoft account.
    Trata nominalmente os HRESULTs 0x80073CF9, 0x80073D02, 0x80073D06 e 0x80073CFB (lacuna 7.9),
    aplica a emenda C3 (allowForceUpdateFromAnyVersion somente em Microsoft.XboxIdentityProvider na
    2017.* -> 12.* transition with WARN) and never uses -ForceApplicationShutdown.
#>

function Get-DependenciasDeclaradasPacote {
    <#
    .SYNOPSIS
        Returns the PackageDependency names declared by an .appx/.msix/.msixbundle, or $null if unreadable.
    .DESCRIPTION
        Windows rejects provisioning (0x80073CF3) when a supplied dependency is not used by the package,
        so callers must pass only the dependencies the package actually declares.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$CaminhoPacote,

        [Parameter(Mandatory = $false)]
        [string]$Arquitetura = 'x64'
    )

    try {
        Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
        $nomes = New-Object System.Collections.Generic.List[string]
        $zip = [System.IO.Compression.ZipFile]::OpenRead($CaminhoPacote)
        try {
            $findEntry = {
                param($archive, [string]$target)
                $norm = ($target -replace '\\', '/').TrimStart('/')
                foreach ($e in $archive.Entries) {
                    if ((($e.FullName -replace '\\', '/').TrimStart('/')) -ieq $norm) { return $e }
                }
                return $null
            }
            $readManifest = {
                param($archive)
                $entry = & $findEntry $archive 'AppxManifest.xml'
                if ($null -eq $entry) { return $null }
                $sr = New-Object System.IO.StreamReader($entry.Open())
                try { return [xml]$sr.ReadToEnd() } finally { $sr.Dispose() }
            }
            $manifests = @()
            $bundleEntry = & $findEntry $zip 'AppxMetadata/AppxBundleManifest.xml'
            if ($null -ne $bundleEntry) {
                $sr = New-Object System.IO.StreamReader($bundleEntry.Open())
                try { $bx = [xml]$sr.ReadToEnd() } finally { $sr.Dispose() }
                foreach ($pkg in @($bx.GetElementsByTagName('Package'))) {
                    if ([string]$pkg.GetAttribute('Type') -ne 'application') { continue }
                    $arch = [string]$pkg.GetAttribute('Architecture')
                    if ($arch -and $arch -ne $Arquitetura -and $arch -ne 'neutral') { continue }
                    $inner = & $findEntry $zip ([string]$pkg.GetAttribute('FileName'))
                    if ($null -eq $inner) { continue }
                    $ms = New-Object System.IO.MemoryStream
                    $es = $inner.Open()
                    try { $es.CopyTo($ms) } finally { $es.Dispose() }
                    $ms.Position = 0
                    $innerZip = New-Object System.IO.Compression.ZipArchive($ms, [System.IO.Compression.ZipArchiveMode]::Read)
                    try { $m = & $readManifest $innerZip; if ($null -ne $m) { $manifests += $m } } finally { $innerZip.Dispose(); $ms.Dispose() }
                }
            }
            else {
                $m = & $readManifest $zip
                if ($null -ne $m) { $manifests += $m }
            }
            if ($manifests.Count -eq 0) { return $null }
            foreach ($m in $manifests) {
                foreach ($d in @($m.GetElementsByTagName('PackageDependency'))) {
                    $n = [string]$d.GetAttribute('Name')
                    if ($n -and -not $nomes.Contains($n)) { $nomes.Add($n) }
                }
            }
        }
        finally {
            $zip.Dispose()
        }
        return , @($nomes.ToArray())
    }
    catch {
        Write-Verbose "Unable to read package dependencies: $($_.Exception.Message)"
        return $null
    }
}

function Select-DependenciasUsadas {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$CaminhoPacote,

        [Parameter(Mandatory = $false)]
        [string[]]$DependencyPaths = @(),

        [Parameter(Mandatory = $false)]
        [string]$Arquitetura = 'x64'
    )

    $declaradas = Get-DependenciasDeclaradasPacote -CaminhoPacote $CaminhoPacote -Arquitetura $Arquitetura
    if ($null -eq $declaradas) { return @($DependencyPaths) }
    $usadas = @()
    $descartadas = @()
    foreach ($dep in @($DependencyPaths)) {
        $arq = ($dep -split '[\\/]')[-1]
        $matched = $false
        foreach ($nome in @($declaradas)) {
            if ($arq.StartsWith($nome + '_', [System.StringComparison]::OrdinalIgnoreCase)) { $matched = $true; break }
        }
        if ($matched) { $usadas += $dep } else { $descartadas += $arq }
    }
    if ($descartadas.Count -gt 0 -and (Get-Command -Name 'Write-LogEstruturado' -ErrorAction SilentlyContinue)) {
        Write-LogEstruturado -Nivel 'INFO' -Fase 'CORE' -Etapa 'SelectDependencies' `
            -Mensagem "Filtered unused dependencies for $(($CaminhoPacote -split '[\\/]')[-1]): $($descartadas -join ', ')" `
            -Dados @{ Kept = $usadas.Count; Dropped = $descartadas }
    }
    return @($usadas)
}

function Test-PacoteCompativelComSistema {
    <#
    .SYNOPSIS
        Checks AppxManifest TargetDeviceFamily and MinVersion against the current OS build.
    .DESCRIPTION
        Prevents installing Windows.Xbox-only bundles or Windows 11-only builds (e.g. MinVersion 10.0.22621.0)
        on Windows 10 LTSC (19044), allowing callers to fall back to the next compatible FE3 candidate.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$CaminhoPacote,

        [Parameter(Mandatory = $true)]
        [int]$CurrentBuild,

        [Parameter(Mandatory = $false)]
        [string]$Arquitetura = 'x64'
    )

    try {
        Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
        $zip = [System.IO.Compression.ZipFile]::OpenRead($CaminhoPacote)
        try {
            $findEntry = {
                param($archive, [string]$target)
                $norm = ($target -replace '\\', '/').TrimStart('/')
                foreach ($e in $archive.Entries) {
                    if ((($e.FullName -replace '\\', '/').TrimStart('/')) -ieq $norm) { return $e }
                }
                return $null
            }
            $readManifest = {
                param($archive)
                $entry = & $findEntry $archive 'AppxManifest.xml'
                if ($null -eq $entry) { return $null }
                $sr = New-Object System.IO.StreamReader($entry.Open())
                try { return [xml]$sr.ReadToEnd() } finally { $sr.Dispose() }
            }
            $manifests = @()
            $bundleEntry = & $findEntry $zip 'AppxMetadata/AppxBundleManifest.xml'
            if ($null -ne $bundleEntry) {
                $sr = New-Object System.IO.StreamReader($bundleEntry.Open())
                try { $bx = [xml]$sr.ReadToEnd() } finally { $sr.Dispose() }
                foreach ($pkg in @($bx.GetElementsByTagName('Package'))) {
                    if ([string]$pkg.GetAttribute('Type') -ne 'application') { continue }
                    $arch = [string]$pkg.GetAttribute('Architecture')
                    if ($arch -and $arch -ne $Arquitetura -and $arch -ne 'neutral') { continue }
                    $inner = & $findEntry $zip ([string]$pkg.GetAttribute('FileName'))
                    if ($null -eq $inner) { continue }
                    $ms = New-Object System.IO.MemoryStream
                    $es = $inner.Open()
                    try { $es.CopyTo($ms) } finally { $es.Dispose() }
                    $ms.Position = 0
                    $innerZip = New-Object System.IO.Compression.ZipArchive($ms, [System.IO.Compression.ZipArchiveMode]::Read)
                    try { $m = & $readManifest $innerZip; if ($null -ne $m) { $manifests += $m } } finally { $innerZip.Dispose(); $ms.Dispose() }
                }
            }
            else {
                $m = & $readManifest $zip
                if ($null -ne $m) { $manifests += $m }
            }

            if ($manifests.Count -eq 0) {
                return [pscustomobject]@{ Compativel = $true; Motivo = 'No readable AppxManifest.xml; deferring check to AppX deployment.' }
            }

            $osMax = [version]"10.0.$CurrentBuild.65535"
            foreach ($m in $manifests) {
                $families = @($m.GetElementsByTagName('TargetDeviceFamily'))
                if ($families.Count -eq 0) { continue }
                $matching = @($families | Where-Object {
                    $name = [string]$_.GetAttribute('Name')
                    $name -ieq 'Windows.Desktop' -or $name -ieq 'Windows.Universal'
                })
                if ($matching.Count -eq 0) {
                    $names = @($families | ForEach-Object { [string]$_.GetAttribute('Name') }) -join ', '
                    return [pscustomobject]@{
                        Compativel = $false
                        Motivo     = "Incompatible TargetDeviceFamily ($names); requires Windows.Desktop or Windows.Universal."
                    }
                }
                $compatFound = $false
                $minRequired = ''
                foreach ($fam in $matching) {
                    $minStr = [string]$fam.GetAttribute('MinVersion')
                    $minVer = Convert-VersaoSegura -Texto $minStr
                    if ($null -eq $minVer -or $minVer -le $osMax) {
                        $compatFound = $true
                        break
                    }
                    $minRequired = "$($fam.GetAttribute('Name')) >= $minStr"
                }
                if (-not $compatFound) {
                    return [pscustomobject]@{
                        Compativel = $false
                        Motivo     = "Requires $minRequired (current build is $CurrentBuild)."
                    }
                }
            }
        }
        finally {
            $zip.Dispose()
        }
        return [pscustomobject]@{ Compativel = $true; Motivo = 'Compatible with current OS build and device family.' }
    }
    catch {
        Write-Verbose "Unable to verify package compatibility: $($_.Exception.Message)"
        return [pscustomobject]@{ Compativel = $true; Motivo = 'Pre-check unavailable; deferring check to AppX deployment.' }
    }
}

function Test-LicencaStoreXml {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$CaminhoXml,

        [Parameter(Mandatory = $true)]
        [string]$PackageFamilyName
    )

    $prov = Get-ProvedorSistema
    if (-not (& $prov.TestArquivoExiste -Path $CaminhoXml)) {
        return $false
    }

    try {
        $conteudo = & $prov.ReadArquivoTexto -Path $CaminhoXml
        $xml = [xml]$conteudo
        $raiz = $xml.DocumentElement
        if (-not $raiz) {
            return $false
        }
        if ($raiz.LocalName -ne 'License' -or $raiz.NamespaceURI -ne 'urn:schemas-microsoft-com:windows:store:licensing:ls') {
            return $false
        }
        if ($conteudo -match 'Microsoft\.DesktopAppInstaller_8wekyb3d8bbwe' -and $PackageFamilyName -ne 'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe') {
            return $false
        }
        return $true
    }
    catch {
        Write-LogEstruturado -Nivel 'WARN' -Fase 'CORE' -Etapa 'ValidarLicencaXml' `
            -Mensagem "Invalid license XML file ($CaminhoXml): $($_.Exception.Message)" `
            -HResult (Get-HResultDeErro -Erro $_)
        return $false
    }
}

function Resolve-CatalogoDisplayCatalog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Pacote,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$Manifesto
    )

    $prov = Get-ProvedorSistema
    $pfn = [System.Uri]::EscapeDataString([string]$Pacote.packageFamilyName)
    $uri = "$($Manifesto.endpoints.displayCatalogLookup)?alternateId=PackageFamilyName&value=$pfn&fieldsTemplate=Details&market=US&languages=en-us"
    try {
        $jsonText = & $prov.InvokeHttpGet -Uri $uri -TimeoutSegundos 30
        $dados = $jsonText | ConvertFrom-Json
        if ($dados.Products -and @($dados.Products).Count -gt 0) {
            $prod = $dados.Products[0]
            $sku = $prod.DisplaySkuAvailabilities[0].Sku
            $fulRaw = $sku.Properties.FulfillmentData
            $wuCat = $null
            if ($fulRaw -is [string]) {
                $wuCat = ($fulRaw | ConvertFrom-Json).WuCategoryId
            }
            elseif ($fulRaw -and $fulRaw.PSObject.Properties['WuCategoryId']) {
                $wuCat = [string]$fulRaw.WuCategoryId
            }
            if ($wuCat) {
                return [pscustomobject]@{
                    ProductId    = [string]$prod.ProductId
                    WuCategoryId = [string]$wuCat
                    Fonte        = 'DisplayCatalogLive'
                }
            }
        }
    }
    catch {
        Write-LogEstruturado -Nivel 'WARN' -Fase 'CORE' -Etapa 'DisplayCatalog' `
            -Mensagem "Lookup online falhou para $($Pacote.name); usando WuCategoryId congelado no manifesto. Erro: $($_.Exception.Message)" `
            -HResult (Get-HResultDeErro -Erro $_)
    }

    return [pscustomobject]@{
        ProductId    = [string]$Pacote.productId
        WuCategoryId = [string]$Pacote.wuCategoryId
        Fonte        = 'ManifestoCongelado'
    }
}

function Get-Fe3TimestampUtc {
    param([int]$AdicionarMinutos = 0)
    return [System.DateTime]::UtcNow.AddMinutes($AdicionarMinutos).ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function Invoke-Fe3Soap {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Action,

        [Parameter(Mandatory = $true)]
        [string]$Body,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$Manifesto,

        [Parameter(Mandatory = $false)]
        [switch]$Secured
    )

    $prov = Get-ProvedorSistema
    $wuNs = [string]$Manifesto.endpoints.wuNamespace
    $baseUrl = [string]$Manifesto.endpoints.fe3Delivery
    $destino = if ($Secured) { "$baseUrl/secured" } else { $baseUrl }
    $msgId = [guid]::NewGuid().ToString()
    $criado = Get-Fe3TimestampUtc
    $expira = Get-Fe3TimestampUtc -AdicionarMinutos 5

    $envelope = @"
<s:Envelope xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:s="http://www.w3.org/2003/05/soap-envelope">
<s:Header>
<a:Action s:mustUnderstand="1">$wuNs/$Action</a:Action>
<a:MessageID>urn:uuid:$msgId</a:MessageID>
<a:To s:mustUnderstand="1">$destino</a:To>
<o:Security s:mustUnderstand="1" xmlns:o="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
<Timestamp xmlns="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"><Created>$criado</Created><Expires>$expira</Expires></Timestamp>
<wuws:WindowsUpdateTicketsToken wsu:id="ClientMSA" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:wuws="http://schemas.microsoft.com/msus/2014/10/WindowsUpdateAuthorization"><TicketType Name="MSA" Version="1.0" Policy="MBI_SSL"><User /></TicketType></wuws:WindowsUpdateTicketsToken>
</o:Security>
</s:Header>
<s:Body>$Body</s:Body>
</s:Envelope>
"@

    $respText = & $prov.InvokeHttpPost -Uri $destino -Body $envelope -ContentType 'application/soap+xml; charset=utf-8' -TimeoutSegundos 120
    return [xml]$respText
}

function Get-PacotesFe3PorCategoria {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$CategoryId,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$InfoSistema,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$Manifesto
    )

    $wuNs = [string]$Manifesto.endpoints.wuNamespace
    $archAttr = if ($InfoSistema.Arquitetura -eq 'arm64') { 'ARM64' } else { 'AMD64' }
    $attrs = "BranchReadinessLevel=CB;CurrentBranch=rs_prerelease;FlightRing=Retail;AttrDataVer=21;InstallLanguage=en-US;OSUILocale=en-US;" +
             "InstallationType=Client;FlightingBranchName=external;OSSkuId=48;FlightContent=Branch;App=WU;AppVer=10.0.$($InfoSistema.CurrentBuild).1;" +
             "OSArchitecture=$archAttr;UpdateManagementGroup=2;IsFlightingEnabled=0;IsDeviceRetailDemo=0;TelemetryLevel=3;" +
             "OSVersion=10.0.$($InfoSistema.CurrentBuild).1;DeviceFamily=Windows.Desktop;"

    $cookieBody = "<GetCookie xmlns=`"$wuNs`"><oldCookie></oldCookie><lastChange>2015-10-21T17:01:07.1472913Z</lastChange><currentTime>$(Get-Fe3TimestampUtc)</currentTime><protocolVersion>1.40</protocolVersion></GetCookie>"
    $cookieXml = Invoke-Fe3Soap -Action 'GetCookie' -Body $cookieBody -Manifesto $Manifesto
    $cookieNode = $cookieXml.GetElementsByTagName('EncryptedData') | Select-Object -First 1
    if (-not $cookieNode) {
        throw 'FE3 GetCookie did not return an encrypted cookie.'
    }
    $cookie = $cookieNode.InnerText

    $nonLeaf = @(1, 2, 3, 11, 19, 544, 549, 2359974, 2359977, 5169044, 8788830, 23110993, 23110994, 54341900, 54343656,
        59830006, 59830007, 59830008, 60484010, 62450018, 62450019, 62450020, 66027979, 66053150, 97657898, 98822896,
        98959022, 98959023, 98959024, 98959025, 98959026, 104433538, 104900364, 105489019, 117765322, 129905029,
        130040031, 132387090, 132393049, 133399034, 138537048, 140377312, 143747671, 158941041, 158941042, 158941043,
        158941044, 159123858, 159130928, 164836897, 164847386, 164848327, 164852241, 164852246, 164852252, 164852253)
    $nonLeafXml = ($nonLeaf | ForEach-Object { "<int>$_</int>" }) -join ''

    $syncBody = "<SyncUpdates xmlns=`"$wuNs`"><cookie><Expiration>2045-03-11T02:02:48Z</Expiration><EncryptedData>$cookie</EncryptedData></cookie>" +
                "<parameters><ExpressQuery>false</ExpressQuery><InstalledNonLeafUpdateIDs>$nonLeafXml</InstalledNonLeafUpdateIDs><OtherCachedUpdateIDs></OtherCachedUpdateIDs>" +
                "<SkipSoftwareSync>false</SkipSoftwareSync><NeedTwoGroupOutOfScopeUpdates>true</NeedTwoGroupOutOfScopeUpdates>" +
                "<FilterAppCategoryIds><CategoryIdentifier><Id>$CategoryId</Id></CategoryIdentifier></FilterAppCategoryIds>" +
                "<TreatAppCategoryIdsAsInstalled>true</TreatAppCategoryIdsAsInstalled><AlsoPerformRegularSync>false</AlsoPerformRegularSync><ComputerSpec/>" +
                "<ExtendedUpdateInfoParameters><XmlUpdateFragmentTypes><XmlUpdateFragmentType>Extended</XmlUpdateFragmentType></XmlUpdateFragmentTypes>" +
                "<Locales><string>en-US</string><string>en</string></Locales></ExtendedUpdateInfoParameters>" +
                "<ClientPreferredLanguages><string>en-US</string></ClientPreferredLanguages><ProductsParameters><SyncCurrentVersionOnly>false</SyncCurrentVersionOnly>" +
                "<DeviceAttributes>$attrs</DeviceAttributes><CallerAttributes>Interactive=1;IsSeeker=0;</CallerAttributes><Products/></ProductsParameters></parameters></SyncUpdates>"

    $xml = Invoke-Fe3Soap -Action 'SyncUpdates' -Body $syncBody -Manifesto $Manifesto
    $ns = @{ w = $wuNs }
    $excluidos = @($Manifesto.wingetRelease.excludedLegacyFrameworks)

    $estendidos = @{}
    foreach ($u in @(Select-Xml -Xml $xml -XPath '//w:ExtendedUpdateInfo/w:Updates/w:Update' -Namespace $ns)) {
        $estendidos[$u.Node.ID] = [xml]('<r>' + $u.Node.Xml + '</r>')
    }

    $pacotes = @()
    foreach ($u in @(Select-Xml -Xml $xml -XPath '//w:NewUpdates/w:UpdateInfo' -Namespace $ns)) {
        $frag = [xml]('<r>' + $u.Node.Xml + '</r>')
        $props = $frag.SelectSingleNode('/r/Properties')
        $meta = $frag.SelectSingleNode('//AppxMetadata')
        if (-not $props -or -not $props.SelectSingleNode('SecuredFragment') -or -not $meta) {
            continue
        }
        $ext = $estendidos[$u.Node.ID]
        if (-not $ext) {
            continue
        }
        $moniker = $meta.GetAttribute('PackageMoniker')
        $nomeBase = ($moniker -split '_')[0]
        if ($excluidos -contains $nomeBase) {
            continue
        }
        $fileNode = $ext.SelectSingleNode("//File[@InstallerSpecificIdentifier='$moniker']")
        if (-not $fileNode) {
            continue
        }
        $sha256Node = $fileNode.SelectSingleNode("AdditionalDigest[@Algorithm='SHA256']")
        $sha256Hex = ''
        if ($sha256Node -and $sha256Node.InnerText) {
            $bytes = [System.Convert]::FromBase64String($sha256Node.InnerText)
            $sha256Hex = ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
        }
        $extensao = [System.IO.Path]::GetExtension($fileNode.GetAttribute('FileName')).ToLowerInvariant()
        $ehCriptografado = ($extensao -match '^\.e(appx|msix)')
        if ($ehCriptografado) {
            continue
        }
        $updateIdNode = $frag.SelectSingleNode('/r/UpdateIdentity')
        $partes = $moniker -split '_'
        $archPkg = if ($partes.Count -ge 3) { $partes[2].ToLowerInvariant() } else { 'neutral' }
        if ($archPkg -ne 'neutral' -and $archPkg -ne $InfoSistema.Arquitetura -and $archPkg -ne 'x86') {
            continue
        }

        $pacotes += [pscustomobject]@{
            Nome             = $nomeBase
            Moniker          = $moniker
            FileName         = "$moniker$extensao"
            Architecture     = $archPkg
            Version          = if ($partes.Count -ge 2) { $partes[1] } else { '' }
            UpdateId         = $updateIdNode.GetAttribute('UpdateID')
            Revision         = $updateIdNode.GetAttribute('RevisionNumber')
            Size             = [long]$fileNode.GetAttribute('Size')
            Sha1Base64       = $fileNode.GetAttribute('Digest')
            Sha256           = $sha256Hex
            IsFramework      = ($props.GetAttribute('IsAppxFramework') -eq 'true')
            IsEncrypted      = $ehCriptografado
            PackageRank      = [int]('0' + $props.GetAttribute('PackageRank'))
            DeviceAttributes = $attrs
        }
    }

    return @($pacotes | Sort-Object -Property `
        @{ Expression = { $_.PackageRank }; Descending = $true }, `
        @{ Expression = { $v = Convert-VersaoSegura -Texto $_.Version; if ($null -ne $v) { $v } else { [version]'0.0.0.0' } }; Descending = $true })
}

function Get-Fe3UrlDownload {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$PacoteFe3,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$Manifesto
    )

    $wuNs = [string]$Manifesto.endpoints.wuNamespace
    $body = "<GetExtendedUpdateInfo2 xmlns=`"$wuNs`"><updateIDs><UpdateIdentity><UpdateID>$($PacoteFe3.UpdateId)</UpdateID>" +
            "<RevisionNumber>$($PacoteFe3.Revision)</RevisionNumber></UpdateIdentity></updateIDs>" +
            "<infoTypes><XmlUpdateFragmentType>FileUrl</XmlUpdateFragmentType><XmlUpdateFragmentType>FileDecryption</XmlUpdateFragmentType></infoTypes>" +
            "<deviceAttributes>$($PacoteFe3.DeviceAttributes)</deviceAttributes></GetExtendedUpdateInfo2>"

    $xml = Invoke-Fe3Soap -Action 'GetExtendedUpdateInfo2' -Body $body -Manifesto $Manifesto -Secured
    foreach ($loc in $xml.GetElementsByTagName('FileLocation')) {
        $digest = $loc.GetElementsByTagName('FileDigest') | Select-Object -First 1
        $url = $loc.GetElementsByTagName('Url') | Select-Object -First 1
        if ($digest -and $url -and $digest.InnerText -eq $PacoteFe3.Sha1Base64) {
            return [string]$url.InnerText
        }
    }
    throw "Nenhuma URL de download retornada pelo FE3 para $($PacoteFe3.Moniker)."
}

function Wait-RegistroUsuarioAppX {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$NomePacote,

        [Parameter(Mandatory = $false)]
        [int]$TimeoutSegundos = 20
    )

    $prov = Get-ProvedorSistema
    $limite = (Get-Date).AddSeconds($TimeoutSegundos)
    while ((Get-Date) -lt $limite) {
        $reg = @(& $prov.GetAppxUsuarioAtual -Nome $NomePacote | Where-Object { $_.Status -eq 'Ok' -or [string]::IsNullOrWhiteSpace($_.Status) })
        if ($reg.Count -gt 0) {
            return $reg[0]
        }
        if (& $prov.TestPlataformaWindows) {
            Start-Sleep -Seconds 2
        }
        else {
            break
        }
    }
    return $null
}

function Resolve-VersaoDeNomeArquivo {
    param([string]$Caminho)
    $nome = [System.IO.Path]::GetFileName($Caminho)
    if ($nome -match '_(\d+\.\d+\.\d+\.\d+)_') {
        return $Matches[1]
    }
    return ''
}

function Install-PacoteUwpComTratamento {
    <#
    .SYNOPSIS
        Provisiona e registra um pacote UWP tratando nominalmente 0x80073CF9, 0x80073D02,
        0x80073D06, 0x80073CFB (7.9), and rule C3 (2017.* -> 12.* exception).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$NomePacote,

        [Parameter(Mandatory = $true)]
        [string]$PackageFamilyName,

        [Parameter(Mandatory = $true)]
        [string]$CaminhoPacote,

        [Parameter(Mandatory = $false)]
        [string]$VersaoAlvo = '',

        [Parameter(Mandatory = $false)]
        [string]$CaminhoLicenca = '',

        [Parameter(Mandatory = $false)]
        [string[]]$DependencyPaths = @(),

        [Parameter(Mandatory = $false)]
        [switch]$AllowForceUpdateFromAnyVersion,

        [Parameter(Mandatory = $false)]
        [int]$LegacyMajorVersion = 2017,

        [Parameter(Mandatory = $false)]
        [int]$ModernMajorVersion = 12,

        [Parameter(Mandatory = $false)]
        [switch]$ApenasProvisionar,

        [Parameter(Mandatory = $false)]
        [switch]$RequerLicenca,

        [Parameter(Mandatory = $false)]
        [int]$SessionId = 1,

        [Parameter(Mandatory = $false)]
        [switch]$SemSleep
    )

    $prov = Get-ProvedorSistema
    $provisionado = $false
    $registrado = $false
    $ultimoHr = ''
    $usarForceAny = $false

    if ([string]::IsNullOrWhiteSpace($VersaoAlvo)) {
        $VersaoAlvo = Resolve-VersaoDeNomeArquivo -Caminho $CaminhoPacote
    }

    # C3: evaluate installed version before taking action (global invariant: no downgrade)
    $instaladoAtual = $null
    try {
        $todos = @(& $prov.GetAppxAllUsers -Nome $NomePacote)
        if ($todos.Count -gt 0) {
            $instaladoAtual = $todos | Sort-Object -Property Version -Descending | Select-Object -First 1
        }
    }
    catch {
        Write-Verbose "Unable to query current version of ${NomePacote}: $($_.Exception.Message)"
    }

    $verAtualObj = if ($instaladoAtual) { Convert-VersaoSegura -Texto ([string]$instaladoAtual.Version) } else { $null }
    $verAlvoObj = Convert-VersaoSegura -Texto $VersaoAlvo

    if ($null -ne $verAtualObj -and $null -ne $verAlvoObj) {
        if ($AllowForceUpdateFromAnyVersion -and $verAtualObj.Major -eq $LegacyMajorVersion -and $verAlvoObj.Major -eq $ModernMajorVersion) {
            # C3: explicit exception only for legacy Microsoft.XboxIdentityProvider (2017.*) -> current (12.*)
            $usarForceAny = $true
            Write-LogEstruturado -Nivel 'WARN' -Fase 'F1' -Etapa $NomePacote `
                -Mensagem "C3: legacy scheme detected ($($verAtualObj.ToString())) on $NomePacote; transition to current scheme ($($verAlvoObj.ToString())) authorized with -ForceUpdateFromAnyVersion."
        }
        elseif ($verAtualObj -ge $verAlvoObj) {
            # Global invariant: never downgrade (and never force on already-current 12.* scheme)
            $provAtual = @(& $prov.GetAppxProvisioned | Where-Object { $_.DisplayName -eq $NomePacote })
            $jaProvisionado = ($provAtual.Count -gt 0)
            $usrAtual = @(& $prov.GetAppxUsuarioAtual -Nome $NomePacote | Where-Object { $_.Status -eq 'Ok' -or [string]::IsNullOrWhiteSpace($_.Status) })
            if ($jaProvisionado -and ($ApenasProvisionar -or $usrAtual.Count -gt 0)) {
                return [pscustomobject]@{
                    Sucesso      = $true
                    CodigoSaida  = 1
                    HResult      = ''
                    Provisionado = $true
                    Registrado   = ($usrAtual.Count -gt 0)
                    UsouForceAny = $false
                    Detalhes     = "No downgrade: $NomePacote is already present at version $($verAtualObj.ToString()) (>= $($verAlvoObj.ToString()))."
                }
            }
        }
    }

    # 1. Provision for new users
    if ($RequerLicenca -and [string]::IsNullOrWhiteSpace($CaminhoLicenca)) {
        return [pscustomobject]@{
            Sucesso      = $false
            CodigoSaida  = 7
            HResult      = ''
            Provisionado = $false
            Registrado   = $false
            UsouForceAny = $usarForceAny
            Detalhes     = "$NomePacote requires a license XML for provisioning (without it, winget fails with No applicable app licenses found)."
        }
    }

    if ($CaminhoLicenca -and -not (Test-LicencaStoreXml -CaminhoXml $CaminhoLicenca -PackageFamilyName $PackageFamilyName)) {
        return [pscustomobject]@{
            Sucesso      = $false
            CodigoSaida  = 5
            HResult      = ''
            Provisionado = $false
            Registrado   = $false
            UsouForceAny = $usarForceAny
            Detalhes     = "Invalid or mismatched license XML for $NomePacote ($CaminhoLicenca)."
        }
    }

    try {
        if ($CaminhoLicenca) {
            & $prov.AddAppxProvisioned -PackagePath $CaminhoPacote -LicensePath $CaminhoLicenca -Regions 'all' -DependencyPackagePath $DependencyPaths
        }
        else {
            & $prov.AddAppxProvisioned -PackagePath $CaminhoPacote -SkipLicense -DependencyPackagePath $DependencyPaths
        }
        $provisionado = $true
    }
    catch {
        $hrProv = Get-HResultDeErro -Erro $_
        $ultimoHr = $hrProv
        if ($hrProv -in @('0x80073D06', '0x80073CFB')) {
            $provisionado = $true
            Write-LogEstruturado -Nivel 'WARN' -Fase 'CORE' -Etapa $NomePacote `
                -Mensagem "Provisioning skipped (equal or newer version already present)." -HResult $hrProv
        }
        else {
            Write-LogEstruturado -Nivel 'WARN' -Fase 'CORE' -Etapa $NomePacote `
                -Mensagem "Falha no provisionamento de ${NomePacote}: $($_.Exception.Message)" -HResult $hrProv
        }
    }

    if ($ApenasProvisionar) {
        return [pscustomobject]@{
            Sucesso      = $provisionado
            CodigoSaida  = if ($provisionado) { 0 } else { 7 }
            HResult      = $ultimoHr
            Provisionado = $provisionado
            Registrado   = $false
            UsouForceAny = $usarForceAny
            Detalhes     = if ($provisionado) { 'Provisioned for new users (SYSTEM context).' } else { 'Failed to provision as SYSTEM.' }
        }
    }

    # 2. Register for current user with HRESULT-specific retry/backoff
    $backoffsD02 = @(5, 15, 30)
    $backoffsCF9 = @(10, 20)
    $tentativaD02 = 0
    $tentativaCF9 = 0

    while (-not $registrado) {
        try {
            & $prov.AddAppxPackage `
                -Path $CaminhoPacote `
                -DependencyPath $DependencyPaths `
                -ForceTargetApplicationShutdown `
                -ForceUpdateFromAnyVersion:$usarForceAny
            $registrado = $true
        }
        catch {
            $msg = $_.Exception.Message
            $hr = Get-HResultDeErro -Erro $_
            $ultimoHr = $hr

            if ($hr -in @('0x80073D06', '0x80073CFB')) {
                $atual = @(& $prov.GetAppxUsuarioAtual -Nome $NomePacote)
                if ($atual.Count -eq 0) {
                    try {
                        & $prov.AddAppxPackage -RegisterByFamilyName -MainPackage $PackageFamilyName -ForceTargetApplicationShutdown
                        $registrado = $true
                    }
                    catch {
                        $ultimoHr = Get-HResultDeErro -Erro $_
                        return [pscustomobject]@{
                            Sucesso      = $false
                            CodigoSaida  = 7
                            HResult      = $ultimoHr
                            Provisionado = $provisionado
                            Registrado   = $false
                            UsouForceAny = $usarForceAny
                            Detalhes     = "Newer version already present, but RegisterByFamilyName ($PackageFamilyName) failed: $($_.Exception.Message)"
                        }
                    }
                }
                else {
                    $registrado = $true
                }
            }
            elseif ($hr -eq '0x80073D02') {
                if ($tentativaD02 -ge 3) {
                    return [pscustomobject]@{
                        Sucesso      = $false
                        CodigoSaida  = 7
                        HResult      = $hr
                        Provisionado = $provisionado
                        Registrado   = $false
                        UsouForceAny = $usarForceAny
                        Detalhes     = "Package $NomePacote remained in use after 3 attempts (0x80073D02)."
                    }
                }
                $nomeProc = ($NomePacote -split '\.')[-1]
                $procs = @(& $prov.GetProcessosPorNome -Nomes @($nomeProc))
                foreach ($p in $procs) {
                    try {
                        & $prov.StopProcesso -Id ([int]$p.Id) -Nome ([string]$p.Name)
                    }
                    catch {
                        Write-Verbose "Unable to stop target process $($p.Name): $($_.Exception.Message)"
                    }
                }
                if (-not $SemSleep -and (& $prov.TestPlataformaWindows)) {
                    Start-Sleep -Seconds $backoffsD02[$tentativaD02]
                }
                $tentativaD02++
            }
            elseif ($hr -eq '0x80073CF9') {
                if ($msg -match '0x80070005' -and $SessionId -eq 0) {
                    return [pscustomobject]@{
                        Sucesso      = $false
                        CodigoSaida  = 7
                        HResult      = $hr
                        Provisionado = $provisionado
                        Registrado   = $false
                        UsouForceAny = $usarForceAny
                        Detalhes     = "AppX registration denied in Session 0 (0x80070005). Run in an elevated desktop session or as SYSTEM."
                    }
                }
                if ($msg -match '0x80070070') {
                    return [pscustomobject]@{
                        Sucesso      = $false
                        CodigoSaida  = 7
                        HResult      = $hr
                        Provisionado = $provisionado
                        Registrado   = $false
                        UsouForceAny = $usarForceAny
                        Detalhes     = "Insufficient disk space during AppX registration (0x80070070)."
                    }
                }
                if ($msg -match '0x800B0109|0x80073CF0') {
                    return [pscustomobject]@{
                        Sucesso      = $false
                        CodigoSaida  = 5
                        HResult      = $hr
                        Provisionado = $provisionado
                        Registrado   = $false
                        UsouForceAny = $usarForceAny
                        Detalhes     = "Invalid signature or manifest during AppX registration: $msg"
                    }
                }

                $aguardado = Wait-RegistroUsuarioAppX -NomePacote $NomePacote -TimeoutSegundos 20
                if ($aguardado) {
                    $registrado = $true
                    Write-LogEstruturado -Nivel 'WARN' -Fase 'CORE' -Etapa $NomePacote `
                        -Mensagem "Windows completed registration of $NomePacote in parallel after 0x80073CF9." -HResult $hr
                    break
                }

                if ($msg -match '0x80070020' -and $tentativaCF9 -lt 2) {
                    if (-not $SemSleep -and (& $prov.TestPlataformaWindows)) {
                        Start-Sleep -Seconds $backoffsCF9[$tentativaCF9]
                    }
                    $tentativaCF9++
                    continue
                }

                return [pscustomobject]@{
                    Sucesso      = $false
                    CodigoSaida  = 7
                    HResult      = $hr
                    Provisionado = $provisionado
                    Registrado   = $false
                    UsouForceAny = $usarForceAny
                    Detalhes     = "Falha de registro AppX (0x80073CF9): $msg"
                }
            }
            else {
                return [pscustomobject]@{
                    Sucesso      = $false
                    CodigoSaida  = 7
                    HResult      = $hr
                    Provisionado = $provisionado
                    Registrado   = $false
                    UsouForceAny = $usarForceAny
                    Detalhes     = "Falha ao registrar ${NomePacote}: $msg"
                }
            }
        }
    }

    $statusOk = ($registrado -and $provisionado)
    return [pscustomobject]@{
        Sucesso      = $registrado
        CodigoSaida  = if ($statusOk) { 0 } elseif ($registrado) { 10 } else { 7 }
        HResult      = $ultimoHr
        Provisionado = $provisionado
        Registrado   = $registrado
        UsouForceAny = $usarForceAny
        Detalhes     = if ($statusOk) {
            'Pacote provisionado e registrado com sucesso.'
        }
        else {
            'Package registered for current user, but provisioning for new users failed.'
        }
    }
}

function Install-PacoteViaWingetMsStore {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProductId,

        [Parameter(Mandatory = $true)]
        [string]$NomePacote
    )

    $prov = Get-ProvedorSistema
    $res = & $prov.InvokeComandoExterno -Arquivo 'winget.exe' -Argumentos @(
        'install', '--id', $ProductId, '--source', 'msstore',
        '--accept-package-agreements', '--accept-source-agreements', '--silent'
    ) -TimeoutSegundos 600

    $hr = Get-HResultDeErro -Erro ($res.StdErr + ' ' + $res.StdOut)
    if ($res.ExitCode -eq 0) {
        Write-LogEstruturado -Nivel 'WARN' -Fase 'CORE' -Etapa $NomePacote `
            -Mensagem "winget msstore fallback succeeded ($ProductId); Provisioned=false." `
            -Dados @{ UpstreamExitCode = [int]$res.ExitCode }
        return [pscustomobject]@{
            Sucesso          = $true
            CodigoSaida      = 10
            UpstreamExitCode = [int]$res.ExitCode
            HResult          = $hr
            Provisionado     = $false
            Registrado       = $true
            Detalhes         = "Installed via winget msstore fallback ($ProductId). Warning: Provisioned=false (current user only)."
        }
    }

    return [pscustomobject]@{
        Sucesso          = $false
        CodigoSaida      = 7
        UpstreamExitCode = [int]$res.ExitCode
        HResult          = $hr
        Provisionado     = $false
        Registrado       = $false
        Detalhes         = "Fallback winget msstore falhou para $NomePacote ($ProductId), UpstreamExitCode=$($res.ExitCode): $($res.StdErr) $($res.StdOut)".Trim()
    }
}

function Install-PacoteUwpOrquestrado {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Pacote,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$InfoSistema,

        [Parameter(Mandatory = $true)]
        [pscustomobject]$Manifesto,

        [Parameter(Mandatory = $false)]
        [switch]$Offline,

        [Parameter(Mandatory = $false)]
        [string]$Source = '',

        [Parameter(Mandatory = $false)]
        [string]$DiretorioCache = '',

        [Parameter(Mandatory = $false)]
        [switch]$PermitirFallbackWinget = $true,

        [Parameter(Mandatory = $false)]
        [pscustomobject]$Estado = $null,

        [Parameter(Mandatory = $false)]
        [switch]$SemSleep
    )

    $prov = Get-ProvedorSistema
    $apenasProv = [bool]$InfoSistema.EhSystem
    $permiteForceAny = ($Pacote.PSObject.Properties['allowForceUpdateFromAnyVersion'] -and [bool]$Pacote.allowForceUpdateFromAnyVersion)
    $legacyMajor = if ($Pacote.PSObject.Properties['legacyMajorVersion']) { [int]$Pacote.legacyMajorVersion } else { 2017 }
    $modernMajor = if ($Pacote.PSObject.Properties['modernMajorVersion']) { [int]$Pacote.modernMajorVersion } else { 12 }

    if ($Offline) {
        $dirStore = [System.IO.Path]::Combine($Source, 'store')
        $arquivos = @(& $prov.GetArquivosDiretorio -Path $dirStore | Where-Object { $_.Name -like "$($Pacote.name)_*" -and $_.Name -match '\.(msixbundle|appxbundle|msix|appx)$' })
        if ($arquivos.Count -eq 0) {
            return [pscustomobject]@{
                Sucesso      = $false
                CodigoSaida  = 4
                HResult      = ''
                Provisionado = $false
                Registrado   = $false
                Detalhes     = "Offline package not found in $dirStore for $($Pacote.name)."
            }
        }

        $caminhoLic = ''
        if ($Pacote.requiresLicenseXml) {
            $cand1 = [System.IO.Path]::Combine($dirStore, "$($Pacote.packageFamilyName).xml")
            $cand2 = [System.IO.Path]::Combine($dirStore, [string]$Manifesto.wingetRelease.licenseFileName)
            if (& $prov.TestArquivoExiste -Path $cand1) { $caminhoLic = $cand1 }
            elseif (& $prov.TestArquivoExiste -Path $cand2) { $caminhoLic = $cand2 }
        }

        $depsOffline = @(& $prov.GetArquivosDiretorio -Path $dirStore | Where-Object {
            $_.Name -match '\.(appx|msix)$' -and
            $_.Name -match '^Microsoft\.(VCLibs|UI\.Xaml|NET\.Native|WindowsAppRuntime)' -and
            ($_.Name -match "_$($InfoSistema.Arquitetura)_" -or $_.Name -match '_neutral_')
        } | ForEach-Object { $_.FullName })

        return Install-PacoteUwpComTratamento `
            -NomePacote ([string]$Pacote.name) `
            -PackageFamilyName ([string]$Pacote.packageFamilyName) `
            -CaminhoPacote $arquivos[0].FullName `
            -CaminhoLicenca $caminhoLic `
            -DependencyPaths @(Select-DependenciasUsadas -CaminhoPacote $arquivos[0].FullName -DependencyPaths $depsOffline -Arquitetura $InfoSistema.Arquitetura) `
            -AllowForceUpdateFromAnyVersion:$permiteForceAny `
            -LegacyMajorVersion $legacyMajor `
            -ModernMajorVersion $modernMajor `
            -ApenasProvisionar:$apenasProv `
            -RequerLicenca:([bool]$Pacote.requiresLicenseXml) `
            -SessionId $InfoSistema.SessionId `
            -SemSleep:$SemSleep
    }

    if ([string]::IsNullOrWhiteSpace($DiretorioCache)) {
        $tmpBase = & $prov.GetTempPath
        $DiretorioCache = [System.IO.Path]::Combine($tmpBase, 'WPI-Cache-FE3')
    }

    try {
        $cat = Resolve-CatalogoDisplayCatalog -Pacote $Pacote -Manifesto $Manifesto
        $listaFe3 = @(Get-PacotesFe3PorCategoria -CategoryId $cat.WuCategoryId -InfoSistema $InfoSistema -Manifesto $Manifesto)
        $apps = @($listaFe3 | Where-Object { -not $_.IsFramework -and $_.Nome -eq $Pacote.name })
        if ($apps.Count -gt 0) {
            $depsBaixadas = @()
            $fws = @($listaFe3 | Where-Object { $_.IsFramework -and ($_.Architecture -eq $InfoSistema.Arquitetura -or $_.Architecture -eq 'neutral') })
            $fwsPorNome = $fws | Group-Object -Property Nome
            foreach ($grupo in $fwsPorNome) {
                $maisNovo = $grupo.Group | Sort-Object -Property Version -Descending | Select-Object -First 1
                $urlFw = Get-Fe3UrlDownload -PacoteFe3 $maisNovo -Manifesto $Manifesto
                $destFw = [System.IO.Path]::Combine($DiretorioCache, $maisNovo.FileName)
                $dlFw = Invoke-DownloadVerificado -Uri $urlFw -Destino $destFw -HashEsperado $maisNovo.Sha256 -SignaturePolicy 'authenticode-microsoft-and-sha256' -ExigirAuthenticode $true -Estado $Estado -AllowHttpMicrosoftCdn
                if (-not $dlFw.Sucesso) {
                    throw "Falha ao baixar framework $($maisNovo.Nome): $($dlFw.Motivo)"
                }
                $depsBaixadas += $dlFw.Caminho
            }

            $caminhoLic = ''
            if ($Pacote.requiresLicenseXml) {
                $destLic = [System.IO.Path]::Combine($DiretorioCache, "$($Pacote.packageFamilyName).xml")
                $dlLic = Invoke-DownloadVerificado `
                    -Uri ([string]$Manifesto.wingetRelease.licenseUrl) `
                    -Destino $destLic `
                    -HashEsperado ([string]$Manifesto.wingetRelease.licenseSha256) `
                    -SignaturePolicy ([string]$Manifesto.wingetRelease.licenseSignaturePolicy) `
                    -ExigirAuthenticode $false `
                    -PinnedHost ([string]$Manifesto.wingetRelease.pinnedHost) `
                    -AllowedHosts @($Manifesto.wingetRelease.allowedHosts) `
                    -Estado $Estado
                if (-not $dlLic.Sucesso) {
                    return [pscustomobject]@{
                        Sucesso      = $false
                        CodigoSaida  = $dlLic.CodigoSaida
                        HResult      = $dlLic.HResult
                        Provisionado = $false
                        Registrado   = $false
                        Detalhes     = "Failed to download winget-cli license XML: $($dlLic.Motivo)"
                    }
                }
                $caminhoLic = $dlLic.Caminho
            }

            $ultimoResultado = $null
            foreach ($appAlvo in $apps) {
                $urlApp = Get-Fe3UrlDownload -PacoteFe3 $appAlvo -Manifesto $Manifesto
                $destApp = [System.IO.Path]::Combine($DiretorioCache, $appAlvo.FileName)
                $dlApp = Invoke-DownloadVerificado -Uri $urlApp -Destino $destApp -HashEsperado $appAlvo.Sha256 -SignaturePolicy 'authenticode-microsoft-and-sha256' -ExigirAuthenticode $true -Estado $Estado -AllowHttpMicrosoftCdn
                if (-not $dlApp.Sucesso) {
                    $ultimoResultado = [pscustomobject]@{
                        Sucesso      = $false
                        CodigoSaida  = $dlApp.CodigoSaida
                        HResult      = $dlApp.HResult
                        Provisionado = $false
                        Registrado   = $false
                        Detalhes     = $dlApp.Motivo
                    }
                    continue
                }

                $compat = Test-PacoteCompativelComSistema -CaminhoPacote $dlApp.Caminho -CurrentBuild ([int]$InfoSistema.CurrentBuild) -Arquitetura $InfoSistema.Arquitetura
                if (-not $compat.Compativel) {
                    Write-LogEstruturado -Nivel 'WARN' -Fase 'CORE' -Etapa ([string]$Pacote.name) `
                        -Mensagem "Skipping incompatible FE3 candidate $($appAlvo.FileName): $($compat.Motivo)"
                    $ultimoResultado = [pscustomobject]@{
                        Sucesso      = $false
                        CodigoSaida  = 7
                        HResult      = '0x80073CFD'
                        Provisionado = $false
                        Registrado   = $false
                        Detalhes     = "Skipped $($appAlvo.FileName): $($compat.Motivo)"
                    }
                    continue
                }

                $resInstall = Install-PacoteUwpComTratamento `
                    -NomePacote ([string]$Pacote.name) `
                    -PackageFamilyName ([string]$Pacote.packageFamilyName) `
                    -CaminhoPacote $dlApp.Caminho `
                    -VersaoAlvo ([string]$appAlvo.Version) `
                    -CaminhoLicenca $caminhoLic `
                    -DependencyPaths @(Select-DependenciasUsadas -CaminhoPacote $dlApp.Caminho -DependencyPaths $depsBaixadas -Arquitetura $InfoSistema.Arquitetura) `
                    -AllowForceUpdateFromAnyVersion:$permiteForceAny `
                    -LegacyMajorVersion $legacyMajor `
                    -ModernMajorVersion $modernMajor `
                    -ApenasProvisionar:$apenasProv `
                    -RequerLicenca:([bool]$Pacote.requiresLicenseXml) `
                    -SessionId $InfoSistema.SessionId `
                    -SemSleep:$SemSleep

                if ($resInstall.Sucesso) {
                    return $resInstall
                }
                $ultimoResultado = $resInstall
                if ($resInstall.HResult -in @('0x80073CFD', '0x80080204')) {
                    Write-LogEstruturado -Nivel 'WARN' -Fase 'CORE' -Etapa ([string]$Pacote.name) `
                        -Mensagem "FE3 candidate $($appAlvo.FileName) failed with $($resInstall.HResult); trying next candidate if available." `
                        -HResult $resInstall.HResult
                    continue
                }
                return $resInstall
            }

            if ($null -ne $ultimoResultado) {
                return $ultimoResultado
            }
        }
    }
    catch {
        Write-LogEstruturado -Nivel 'WARN' -Fase 'CORE' -Etapa ([string]$Pacote.name) `
            -Mensagem "FE3 download unavailable for $($Pacote.name): $($_.Exception.Message)" `
            -HResult (Get-HResultDeErro -Erro $_)
    }

    if ($PermitirFallbackWinget -and [bool]$Pacote.wingetMsstoreAvailable -and -not $apenasProv) {
        return Install-PacoteViaWingetMsStore -ProductId ([string]$Pacote.productId) -NomePacote ([string]$Pacote.name)
    }

    return [pscustomobject]@{
        Sucesso      = $false
        CodigoSaida  = 4
        HResult      = ''
        Provisionado = $false
        Registrado   = $false
        Detalhes     = "Unable to obtain $($Pacote.name) via FE3 CDN or winget fallback."
    }
}
