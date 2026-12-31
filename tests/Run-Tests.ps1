#Requires -Version 5.1
<#
.SYNOPSIS
    Suíte de testes isolados (T1 estático/guardrails, T2 contratos Core, T3 matriz Seção 10 + emendas C1-C4/A1-A3).
.DESCRIPTION
    Zero dependências externas. Executa integralmente em PowerShell 7 (Linux/Windows) e Windows PowerShell 5.1.
#>

$ErrorActionPreference = 'Stop'

$RaizRepo = Split-Path -Parent $PSScriptRoot
$script:TotalPassou = 0
$script:TotalFalhou = 0
$script:ListaFalhas = New-Object 'System.Collections.Generic.List[string]'

function Assert-Verdadeiro {
    param([bool]$Condicao, [string]$Nome, [string]$Detalhe = '')
    if ($Condicao) {
        $script:TotalPassou++
        Write-Host "  [OK] $Nome" -ForegroundColor Green
    }
    else {
        $script:TotalFalhou++
        $msg = if ($Detalhe) { "$Nome :: $Detalhe" } else { $Nome }
        $script:ListaFalhas.Add($msg)
        Write-Host "  [FALHA] $msg" -ForegroundColor Red
    }
}

function Assert-Igual {
    param($Esperado, $Obtido, [string]$Nome)
    $ok = ($Esperado -eq $Obtido)
    Assert-Verdadeiro -Condicao $ok -Nome $Nome -Detalhe "esperado='$Esperado', obtido='$Obtido'"
}

# ==============================================================================
# T1 — Integridade estática, compatibilidade PS 5.1, BOM, manifesto e guardrails
# ==============================================================================
Write-Host "`n=== T1: Integridade estática, PS 5.1, UTF-8 BOM, manifesto e guardrails ===" -ForegroundColor Cyan

$todosPs1 = @(Get-ChildItem -LiteralPath $RaizRepo -Filter '*.ps1' -Recurse -File | Sort-Object FullName)
Assert-Verdadeiro ($todosPs1.Count -ge 18) 'Quantidade mínima de arquivos .ps1 encontrada' "encontrados=$($todosPs1.Count)"

$errosAst = @()
$semBom = @()
$errosPs7 = @()

foreach ($arq in $todosPs1) {
    $tokens = $null
    $parseErrs = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($arq.FullName, [ref]$tokens, [ref]$parseErrs)
    if ($parseErrs -and $parseErrs.Count -gt 0) {
        $errosAst += "$($arq.Name): $($parseErrs[0].Message)"
    }

    $bytes = [System.IO.File]::ReadAllBytes($arq.FullName)
    if ($bytes.Length -lt 3 -or $bytes[0] -ne 0xEF -or $bytes[1] -ne 0xBB -or $bytes[2] -ne 0xBF) {
        $semBom += $arq.FullName.Substring($RaizRepo.Length + 1)
    }

    # Checagem estática de sintaxe exclusiva de PowerShell 7+ (somente fora de strings/comentários via tokens)
    foreach ($tok in $tokens) {
        if ($tok.Kind -in @('QuestionQuestion', 'QuestionQuestionEquals', 'AndAnd', 'OrOr')) {
            $errosPs7 += "$($arq.Name) L$($tok.Extent.StartLineNumber): operador PS7 '$($tok.Text)'"
        }
        if ($tok.Kind -eq 'Parameter' -and $tok.Text -in @('-AsHashtable', '-AsByteStream', '-Parallel')) {
            $errosPs7 += "$($arq.Name) L$($tok.Extent.StartLineNumber): parâmetro PS7 '$($tok.Text)'"
        }
    }

    $txt = [System.IO.File]::ReadAllText($arq.FullName, [System.Text.Encoding]::UTF8)
    # Verifica Join-Path com 3 ou mais argumentos posicionais (não suportado no PS 5.1)
    if ($txt -match 'Join-Path\s+[^|\r\n;]+?\s+[^|\r\n;]+?\s+[^|\r\n;-]') {
        # Filtro mais preciso via regex de linhas com 2+ strings separadas após Join-Path -Path
        foreach ($linha in ($txt -split "\r?\n")) {
            $trim = $linha.Trim()
            if ($trim.StartsWith('#')) { continue }
            if ($trim -match '\bJoin-Path\s+(?:-Path\s+)?["''][^"'']+["'']\s+(?:-ChildPath\s+)?["''][^"'']+["'']\s+["''][^"'']+["'']') {
                $errosPs7 += "$($arq.Name): Join-Path com 3+ argumentos posicionais"
            }
        }
    }
}

Assert-Verdadeiro ($errosAst.Count -eq 0) 'Parse AST sem erros em 100% dos .ps1' ($errosAst -join '; ')
Assert-Verdadeiro ($semBom.Count -eq 0) 'UTF-8 com BOM presente em 100% dos .ps1' ($semBom -join ', ')
Assert-Verdadeiro ($errosPs7.Count -eq 0) 'Zero sintaxe exclusiva de PowerShell 7+' ($errosPs7 -join '; ')

# Validação de manifest/manifest.json
$manifestPath = [System.IO.Path]::Combine($RaizRepo, 'manifest', 'manifest.json')
$manifesto = ([System.IO.File]::ReadAllText($manifestPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json

Assert-Igual '1.0' $manifesto.schemaVersion 'manifest.json schemaVersion == 1.0'
Assert-Igual 10 (@($manifesto.services).Count) 'manifest.json monitora 10 serviços (9 originais + Schedule C2)'
Assert-Verdadeiro ((@($manifesto.services | Where-Object { $_.name -eq 'Schedule' -and $_.resumeDependency -eq $true }).Count) -eq 1) 'C2: Schedule presente com resumeDependency=true'
Assert-Igual 16 (@($manifesto.uwpPackages).Count) 'manifest.json possui 16 pacotes UWP Store/OEM'
Assert-Igual 2 (@($manifesto.inboxSystemApps).Count) 'manifest.json possui 2 SystemApps inbox (_cw5n1h2txyewy)'

$comForceAny = @($manifesto.uwpPackages | Where-Object { [bool]$_.allowForceUpdateFromAnyVersion })
Assert-Igual 1 $comForceAny.Count 'C3: exatamente 1 pacote possui allowForceUpdateFromAnyVersion=true'
Assert-Igual 'Microsoft.XboxIdentityProvider' ([string]$comForceAny[0].name) 'C3: somente Microsoft.XboxIdentityProvider permite ForceUpdateFromAnyVersion'

Assert-Igual 'sha256-only' ([string]$manifesto.runtimes.vcredist.signaturePolicy) 'Resposta #3: VC++ AIO com signaturePolicy=sha256-only'
Assert-Igual 'github.com' ([string]$manifesto.runtimes.vcredist.pinnedHost) 'Resposta #3: VC++ AIO com host pinado github.com'
Assert-Igual 'v0.107.0' ([string]$manifesto.runtimes.vcredist.pinnedTag) 'Resposta #3: VC++ AIO com tag pinada v0.107.0'
Assert-Igual 'roadmap' ([string]$manifesto.runtimes.vcredist.signedOnlyAlternatives.status) 'Slot roadmap -SignedOnly reservado no manifesto'
Assert-Igual '-SignedOnly' ([string]$manifesto.runtimes.vcredist.signedOnlyAlternatives.flag) 'Flag -SignedOnly registrada no slot roadmap'
Assert-Igual 'authenticode-microsoft-and-sha256' ([string]$manifesto.runtimes.directxJun2010.signaturePolicy) 'DirectX exige Authenticode Microsoft + SHA-256'
Assert-Igual 'monthly-manifest-bump-only' ([string]$manifesto.runtimes.dotnetDesktop10.rotationPolicy) 'A3: .NET 10 com política monthly-manifest-bump-only'
Assert-Igual $false ([bool]$manifesto.runtimes.dotnetDesktop10.allowDynamicVersionResolution) 'A3: resolução dinâmica proibida em .NET 10'
Assert-Verdadeiro ($null -ne $manifesto.offlineLimits.winget -and $null -ne $manifesto.offlineLimits.storeAndPurchaseApp -and $null -ne $manifesto.offlineLimits.xboxLoginAndGamePass) 'A2: offlineLimits presente no manifesto'
Assert-Verdadeiro (@($manifesto.excludedPackages) -contains 'Microsoft.XboxApp') 'Microsoft.XboxApp listado exclusivamente em excludedPackages'

# Validação de formato SHA-256 (64 chars hex) em todos os hashes fixos do manifesto
$hashesParaValidar = @(
    $manifesto.storeLtscBase.sha256,
    $manifesto.wingetRelease.licenseSha256,
    $manifesto.wingetRelease.bundleSha256,
    $manifesto.wingetRelease.dependenciesZipSha256,
    $manifesto.runtimes.vcredist.artifacts.x64.sha256,
    $manifesto.runtimes.vcredist.artifacts.arm64.sha256,
    $manifesto.runtimes.directxJun2010.sha256,
    $manifesto.runtimes.dotnetDesktop10.artifacts.x64.sha256,
    $manifesto.runtimes.dotnetDesktop10.artifacts.arm64.sha256,
    $manifesto.optionalCodecFallbacks[0].sha256,
    $manifesto.optionalCodecFallbacks[1].sha256
)
$hashesInvalidos = @($hashesParaValidar | Where-Object { $_ -notmatch '^[0-9a-fA-F]{64}$' })
Assert-Verdadeiro ($hashesInvalidos.Count -eq 0) 'Todos os hashes SHA-256 do manifesto possuem 64 chars hex' ($hashesInvalidos -join ', ')

# Validação de manifest/module-hashes.json (C1)
$modHashesPath = [System.IO.Path]::Combine($RaizRepo, 'manifest', 'module-hashes.json')
Assert-Verdadeiro (Test-Path -LiteralPath $modHashesPath) 'C1: manifest/module-hashes.json existe'
if (Test-Path -LiteralPath $modHashesPath) {
    $modHashes = ([System.IO.File]::ReadAllText($modHashesPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
    $divergenciasHash = @()
    foreach ($prop in $modHashes.files.PSObject.Properties) {
        $abs = [System.IO.Path]::Combine($RaizRepo, ($prop.Name -replace '/', [System.IO.Path]::DirectorySeparatorChar))
        if (-not (Test-Path -LiteralPath $abs)) {
            $divergenciasHash += "ausente:$($prop.Name)"
            continue
        }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $stream = [System.IO.File]::OpenRead($abs)
        try {
            $obtido = ([System.BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '').ToLowerInvariant()
            if ($obtido -ne ([string]$prop.Value).ToLowerInvariant()) {
                $divergenciasHash += "divergente:$($prop.Name)"
            }
        }
        finally {
            $stream.Dispose()
            $sha.Dispose()
        }
    }
    Assert-Verdadeiro ($divergenciasHash.Count -eq 0) 'C1: todos os SHA-256 de module-hashes.json conferem com os arquivos reais' ($divergenciasHash -join ', ')
}

# Varredura negativa de guardrails em código de produção e manifesto (exclui tests/)
$arquivosProducao = @(
    Get-Item -LiteralPath ([System.IO.Path]::Combine($RaizRepo, 'Bootstrap-LTSC.ps1'))
    Get-ChildItem -LiteralPath ([System.IO.Path]::Combine($RaizRepo, 'src')) -Filter '*.ps1' -Recurse -File
    Get-ChildItem -LiteralPath ([System.IO.Path]::Combine($RaizRepo, 'tools')) -Filter '*.ps1' -Recurse -File
    Get-Item -LiteralPath $manifestPath
)
$proibidos = @(
    'Microsoft\.Windows\.GamingOverlay',
    '\bGamingSvc\b',
    'xact64enginedll',
    'Microsoft Windows Authentication',
    'Add-MpPreference',
    'Set-MpPreference',
    'ExclusionPath',
    '-ExecutionPolicy\s+Bypass',
    '\bslmgr\b'
)
$violacoes = @()
foreach ($ap in $arquivosProducao) {
    $conteudo = [System.IO.File]::ReadAllText($ap.FullName, [System.Text.Encoding]::UTF8)
    foreach ($padrao in $proibidos) {
        if ($conteudo -match $padrao) {
            $violacoes += "$($ap.Name) contém padrão proibido '$padrao'"
        }
    }
    if ($ap.FullName -notlike '*manifest.json' -and $conteudo -match 'Microsoft\.XboxApp') {
        $violacoes += "$($ap.Name) referencia Microsoft.XboxApp fora do manifesto"
    }
    if ($ap.Extension -eq '.ps1' -and $conteudo -match 'Win32_OperatingSystem.*Caption|WindowsProductName') {
        $violacoes += "$($ap.Name) usa nome comercial/Caption para detecção"
    }
}
Assert-Verdadeiro ($violacoes.Count -eq 0) 'Guardrails negativos (nomes proibidos, Defender, Bypass, slmgr, Caption)' ($violacoes -join '; ')

# ==============================================================================
# Carregar módulos Core e Phases para T2 e T3 (com ProvedorSistema mockável)
# ==============================================================================
foreach ($m in @('Localization.ps1', 'ExitCodes.ps1', 'SystemProvider.ps1', 'Logging.ps1', 'StepContract.ps1', 'SystemDetection.ps1', 'StateMachine.ps1', 'DownloadVerification.ps1', 'SystemElevation.ps1', 'StoreCdnClient.ps1', 'StoreLtscAdapter.ps1')) {
    . ([System.IO.Path]::Combine($RaizRepo, 'src', 'Core', $m))
}
foreach ($f in @('F0-Preflight.ps1', 'F1-UwpBase.ps1', 'F2-Runtimes.ps1', 'F3-Xbox.ps1', 'F4-Codecs.ps1', 'F5-Validation.ps1')) {
    . ([System.IO.Path]::Combine($RaizRepo, 'src', 'Phases', $f))
}

# ==============================================================================
# Helper de Mock completo de SO (em memória)
# ==============================================================================
function New-MockAmbiente {
    param(
        [string]$EditionID = 'EnterpriseS',
        [int]$Build = 19044,
        [int]$UBR = 5000,
        [string]$DisplayVersion = '21H2',
        [string]$Arquitetura = 'x64',
        [bool]$EhAdmin = $true,
        [bool]$EhSystem = $false,
        [int]$SessionId = 1,
        [string]$UsuarioAtual = 'DESKTOP\AdminOperador',
        [bool]$ComRede = $true,
        [bool]$StoreInicial = $false,
        [bool]$StoreEmDisco = $false,
        [bool]$SistemasProntos = $false,
        [string]$AppXSvcStart = 'Manual',
        [string]$ScheduleStart = 'Automatic',
        [bool]$ScmRecusaAppXSvc = $false,
        [bool]$UseWUServer = $false,
        [bool]$RemoveWindowsStore = $false,
        [bool]$SystemRestoreDesativado = $false,
        [bool]$GamingServicesQuebrado = $false,
        [bool]$XboxIdLegado2017 = $false,
        [bool]$SfxVcDiverge = $false,
        [bool]$HevcOemDisponivel = $true,
        [bool]$HashDivergente = $false,
        [string]$ProgramDataFake = '/tmp/wpi-fake-pd'
    )

    $manifestoLocal = $manifesto
    $est = @{
        Mutacoes              = 0
        Registro              = @{}
        Appx                  = @{}
        Provisioned           = @{}
        Servicos              = @{}
        Features              = @{ NetFx3 = if ($SistemasProntos) { 'Enabled' } else { 'Disabled' } }
        Capabilities          = @{ 'Media.MediaFeaturePack~~~~0.0.1.0' = if ($SistemasProntos) { 'Installed' } else { 'NotPresent' } }
        DllsDx                = @{}
        Arquivos              = @{}
        Diretorios            = @{}
        MotwRemovidos         = @()
        AclAplicada           = @()
        TarefaRegistrada      = $null
        TarefaUsuario         = $null
        TarefaXml             = ''
        RunOnce               = @{}
        ReiniciosSolicitados  = 0
        LimpezaSystemChamada  = 0
        ComandosExternos      = @()
        AddAppxChamadas       = @()
        Downloads             = @()
        WingetInstallChamadas = @()
        UsuarioAtual          = $UsuarioAtual
        ComRede               = $ComRede
        HashDivergente        = $HashDivergente
        SfxVcDiverge          = $SfxVcDiverge
        HevcOemDisponivel     = $HevcOemDisponivel
        SystemRestoreDesativado = $SystemRestoreDesativado
        ScmRecusaAppXSvc      = $ScmRecusaAppXSvc
    }

    # Chaves base do Windows CurrentVersion
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $est.Registro["$cv|EditionID"] = @{ Valor = $EditionID; Tipo = 'String' }
    $est.Registro["$cv|CurrentBuild"] = @{ Valor = [string]$Build; Tipo = 'String' }
    $est.Registro["$cv|UBR"] = @{ Valor = $UBR; Tipo = 'DWord' }
    $est.Registro["$cv|DisplayVersion"] = @{ Valor = $DisplayVersion; Tipo = 'String' }
    $est.Registro["$cv|InstallationType"] = @{ Valor = 'Client'; Tipo = 'String' }
    $est.Registro['HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full|Release'] = @{ Valor = 533320; Tipo = 'DWord' }

    if ($SistemasProntos) {
        $chaveV14 = if ($Arquitetura -eq 'arm64') { 'HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\arm64' } else { 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\x64' }
        $est.Registro["$chaveV14|Version"] = @{ Valor = 'v14.52.37029.0'; Tipo = 'String' }
    }

    if ($UseWUServer) {
        $est.Registro['HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU|UseWUServer'] = @{ Valor = 1; Tipo = 'DWord' }
    }
    if ($RemoveWindowsStore) {
        $est.Registro['HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore|RemoveWindowsStore'] = @{ Valor = 1; Tipo = 'DWord' }
    }

    # Serviços iniciais
    foreach ($svcName in @('AppXSvc', 'StateRepository', 'wuauserv', 'InstallService', 'ClipSVC', 'LicenseManager', 'DoSvc', 'TokenBroker', 'wlidsvc', 'Schedule')) {
        $stTipo = 'Manual'
        $stVal = 3
        if ($svcName -eq 'AppXSvc' -and $AppXSvcStart -eq 'Disabled') { $stTipo = 'Disabled'; $stVal = 4 }
        if ($svcName -eq 'Schedule') {
            if ($ScheduleStart -eq 'Disabled') { $stTipo = 'Disabled'; $stVal = 4 }
            else { $stTipo = 'Automatic'; $stVal = 2 }
        }
        $est.Servicos[$svcName] = @{ Existe = $true; Status = if ($stVal -eq 4) { 'Stopped' } else { 'Running' }; StartType = $stTipo; StartValue = $stVal }
    }

    # SystemApps inbox (_cw5n1h2txyewy)
    foreach ($inb in @($manifesto.inboxSystemApps)) {
        $est.Appx[$inb.name] = [pscustomobject]@{
            Name              = [string]$inb.name
            PackageFullName   = "$($inb.name)_10.0.$Build.0_neutral__cw5n1h2txyewy"
            PackageFamilyName = [string]$inb.packageFamilyName
            Version           = "10.0.$Build.0"
            Architecture      = 'neutral'
            Status            = 'Ok'
            InstallLocation   = "C:\Windows\SystemApps\$($inb.packageFamilyName)"
            PublisherId       = 'cw5n1h2txyewy'
        }
    }

    if ($StoreInicial -or $SistemasProntos) {
        foreach ($p in @($manifesto.uwpPackages)) {
            if ($p.phase -eq 'F1' -or $SistemasProntos) {
                if ($p.optional -and $p.name -eq 'Microsoft.XboxSpeechToTextOverlay' -and -not $SistemasProntos) { continue }
                $ver = if ($p.name -eq 'Microsoft.XboxIdentityProvider' -and $XboxIdLegado2017) { '2017.605.1240.0' } elseif ($p.name -eq 'Microsoft.XboxIdentityProvider') { '12.115.1001.0' } else { '22501.1401.1.0' }
                $est.Appx[$p.name] = [pscustomobject]@{
                    Name              = [string]$p.name
                    PackageFullName   = "$($p.name)_${ver}_neutral__8wekyb3d8bbwe"
                    PackageFamilyName = [string]$p.packageFamilyName
                    Version           = $ver
                    Architecture      = 'neutral'
                    Status            = 'Ok'
                    InstallLocation   = "C:\Program Files\WindowsApps\$($p.name)_${ver}_neutral__8wekyb3d8bbwe"
                    PublisherId       = '8wekyb3d8bbwe'
                }
                $est.Provisioned[$p.name] = [pscustomobject]@{
                    DisplayName = [string]$p.name
                    PackageName = "$($p.name)_${ver}_neutral_~_8wekyb3d8bbwe"
                    Version     = $ver
                }
            }
        }
        if ($SistemasProntos) {
            $est.Servicos['GamingServices'] = @{ Existe = $true; Status = 'Running'; StartType = 'Automatic'; StartValue = 2 }
            $est.Servicos['GamingServicesNet'] = @{ Existe = $true; Status = 'Running'; StartType = 'Automatic'; StartValue = 2 }
        }
    }
    elseif ($StoreEmDisco) {
        # Store presente em disco mas não provisionada / NeedsRemediation
        $est.Appx['Microsoft.WindowsStore'] = [pscustomobject]@{
            Name              = 'Microsoft.WindowsStore'
            PackageFullName   = 'Microsoft.WindowsStore_22409.1401.5.0_neutral__8wekyb3d8bbwe'
            PackageFamilyName = 'Microsoft.WindowsStore_8wekyb3d8bbwe'
            Version           = '22409.1401.5.0'
            Architecture      = 'neutral'
            Status            = 'NeedsRemediation'
            InstallLocation   = 'C:\Program Files\WindowsApps\Microsoft.WindowsStore_22409.1401.5.0_neutral__8wekyb3d8bbwe'
            PublisherId       = '8wekyb3d8bbwe'
        }
    }
    elseif ($XboxIdLegado2017) {
        $est.Appx['Microsoft.XboxIdentityProvider'] = [pscustomobject]@{
            Name              = 'Microsoft.XboxIdentityProvider'
            PackageFullName   = 'Microsoft.XboxIdentityProvider_2017.605.1240.0_neutral__8wekyb3d8bbwe'
            PackageFamilyName = 'Microsoft.XboxIdentityProvider_8wekyb3d8bbwe'
            Version           = '2017.605.1240.0'
            Architecture      = 'neutral'
            Status            = 'Ok'
            InstallLocation   = 'C:\Program Files\WindowsApps\Microsoft.XboxIdentityProvider_2017.605.1240.0_neutral__8wekyb3d8bbwe'
            PublisherId       = '8wekyb3d8bbwe'
        }
    }

    if ($GamingServicesQuebrado) {
        $est.Appx['Microsoft.GamingServices'] = [pscustomobject]@{
            Name              = 'Microsoft.GamingServices'
            PackageFullName   = 'Microsoft.GamingServices_19.90.0.0_x64__8wekyb3d8bbwe'
            PackageFamilyName = 'Microsoft.GamingServices_8wekyb3d8bbwe'
            Version           = '19.90.0.0'
            Architecture      = 'x64'
            Status            = 'NeedsRemediation'
            InstallLocation   = 'C:\Program Files\WindowsApps\Microsoft.GamingServices_19.90.0.0_x64__8wekyb3d8bbwe'
            PublisherId       = '8wekyb3d8bbwe'
        }
        $est.Servicos['GamingServices'] = @{ Existe = $true; Status = 'Stopped'; StartType = 'Disabled'; StartValue = 4 }
        $est.Servicos['GamingServicesNet'] = @{ Existe = $true; Status = 'Stopped'; StartType = 'Disabled'; StartValue = 4 }
        $est.Registro['HKLM:\SYSTEM\CurrentControlSet\Services\GamingServices|_aclLocked'] = @{ Valor = 1; Tipo = 'DWord' }
    }

    if ($SistemasProntos) {
        foreach ($dll in @($manifesto.runtimes.directxJun2010.verifyDlls)) {
            $est.DllsDx[$dll] = $true
        }
    }

    $mapaHashEsperado = @{
        'VisualCppRedist_AIO_x86_x64.exe'                  = [string]$manifesto.runtimes.vcredist.artifacts.x64.sha256
        'VisualCppRedist_AIO-arm64.exe'                    = [string]$manifesto.runtimes.vcredist.artifacts.arm64.sha256
        'directx_Jun2010_redist.exe'                       = [string]$manifesto.runtimes.directxJun2010.sha256
        'windowsdesktop-runtime-10.0.16-win-x64.exe'       = [string]$manifesto.runtimes.dotnetDesktop10.artifacts.x64.sha256
        'windowsdesktop-runtime-10.0.16-win-arm64.exe'     = [string]$manifesto.runtimes.dotnetDesktop10.artifacts.arm64.sha256
        'Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.xml'  = [string]$manifesto.wingetRelease.licenseSha256
        'e53e159d00e04f729cc2180cffd1c02e_License1.xml'    = [string]$manifesto.wingetRelease.licenseSha256
        'LAVFilters-0.83-Installer.exe'                    = [string]$manifesto.optionalCodecFallbacks[0].sha256
        'Icaros_v3.3.6.exe'                                = [string]$manifesto.optionalCodecFallbacks[1].sha256
        'install.ps1'                                      = [string]$manifesto.storeLtscBase.sha256
    }

    $provMock = @{
        TestPlataformaWindows = { return $false }
        GetProgramDataPath    = { return $ProgramDataFake }
        GetTempPath           = { return '/tmp/wpi-fake-temp' }
        GetWindowsDir         = { return 'C:\Windows' }
        GetSystemDrive        = { return 'C:\' }
        GetAmbienteTimeUtc    = { return [System.DateTime]::UtcNow }
        GetArquiteturaSO      = { return $Arquitetura }
        TestAdmin             = { return $EhAdmin }
        TestSystem            = { return $EhSystem }
        GetSessionId          = { return $SessionId }
        GetUsuarioAtual       = { return $est.UsuarioAtual }
        TestDominio           = { return $false }

        SetAclDiretorioPipeline = {
            param([string]$Caminho)
            $est.Mutacoes++
            $est.AclAplicada += $Caminho
            $est.Diretorios[$Caminho] = $true
        }

        RemoveMotwArquivo = {
            param([string]$Path)
            $est.MotwRemovidos += $Path
        }

        GetRegistroValor = {
            param([string]$Caminho, [string]$Nome)
            $chave = "$Caminho|$Nome"
            if ($est.Registro.ContainsKey($chave)) {
                return [pscustomobject]@{ Existe = $true; Valor = $est.Registro[$chave].Valor; Tipo = $est.Registro[$chave].Tipo }
            }
            return $null
        }

        TestRegistroChaveExiste = {
            param([string]$Caminho)
            foreach ($k in $est.Registro.Keys) {
                if ($k.StartsWith("$Caminho|")) { return $true }
            }
            return $false
        }

        SetRegistroValor = {
            param([string]$Caminho, [string]$Nome, $Valor, [string]$Tipo = 'DWord')
            $est.Mutacoes++
            $est.Registro["$Caminho|$Nome"] = @{ Valor = $Valor; Tipo = $Tipo }
        }

        RemoveRegistroChave = {
            param([string]$Caminho)
            if ($est.Registro.ContainsKey("$Caminho|_aclLocked")) {
                throw 'Access is denied (0x80070005): chave pertence a TrustedInstaller.'
            }
            $est.Mutacoes++
            $remover = @($est.Registro.Keys | Where-Object { $_.StartsWith("$Caminho|") })
            foreach ($rk in $remover) { $est.Registro.Remove($rk) }
        }

        GetServicoStatus = {
            param([string]$Nome)
            if ($est.Servicos.ContainsKey($Nome)) {
                $s = $est.Servicos[$Nome]
                return [pscustomobject]@{ Nome = $Nome; Existe = $s.Existe; Status = $s.Status; StartType = $s.StartType; StartValue = $s.StartValue }
            }
            return [pscustomobject]@{ Nome = $Nome; Existe = $false; Status = 'Missing'; StartType = 'Missing'; StartValue = $null }
        }

        SetServicoManual = {
            param([string]$Nome)
            $est.Mutacoes++
            if ($est.ScmRecusaAppXSvc -and $Nome -eq 'AppXSvc') {
                $est.Servicos[$Nome].StartType = 'Manual'
                $est.Servicos[$Nome].StartValue = 3
                return [pscustomobject]@{ AplicavelAgora = $false; ViaRegistro = $true; Mensagem = 'SCM recusou; Start=3 gravado no registro.' }
            }
            if ($est.Servicos.ContainsKey($Nome)) {
                $est.Servicos[$Nome].StartType = 'Manual'
                $est.Servicos[$Nome].StartValue = 3
            }
            return [pscustomobject]@{ AplicavelAgora = $true; ViaRegistro = $false; Mensagem = 'Configurado para Manual.' }
        }

        StartServico = {
            param([string]$Nome)
            $est.Mutacoes++
            if ($est.Servicos.ContainsKey($Nome)) { $est.Servicos[$Nome].Status = 'Running' }
        }

        StopServico = {
            param([string]$Nome)
            $est.Mutacoes++
            if ($est.Servicos.ContainsKey($Nome)) { $est.Servicos[$Nome].Status = 'Stopped' }
        }

        GetProcessosPorNome = { param([string[]]$Nomes) return @() }
        StopProcesso = { param([int]$Id, [string]$Nome) $est.Mutacoes++ }

        GetAppxAllUsers = {
            param([string]$Nome)
            if ($est.Appx.ContainsKey($Nome)) { return @($est.Appx[$Nome]) }
            return @()
        }

        GetAppxUsuarioAtual = {
            param([string]$Nome)
            if ($est.Appx.ContainsKey($Nome)) { return @($est.Appx[$Nome]) }
            return @()
        }

        GetAppxProvisioned = {
            return @($est.Provisioned.Values)
        }

        AddAppxPackage = {
            param([string]$Path, [switch]$Register, [switch]$RegisterByFamilyName, [string]$MainPackage, [switch]$ForceTargetApplicationShutdown, [switch]$ForceUpdateFromAnyVersion, [switch]$DisableDevelopmentMode, [string[]]$DependencyPath)
            $est.Mutacoes++
            $est.AddAppxChamadas += [pscustomobject]@{
                Path                          = $Path
                MainPackage                   = $MainPackage
                RegisterByFamilyName          = [bool]$RegisterByFamilyName
                ForceTargetApplicationShutdown = [bool]$ForceTargetApplicationShutdown
                ForceUpdateFromAnyVersion     = [bool]$ForceUpdateFromAnyVersion
            }
            if ($MainPackage) {
                $nome = ($MainPackage -split '_')[0]
                if ($est.Appx.ContainsKey($nome)) { $est.Appx[$nome].Status = 'Ok' }
            }
            elseif ($Path) {
                $fn = [System.IO.Path]::GetFileName($Path)
                $nome = ($fn -split '_')[0]
                $ver = if ($fn -match '_(\d+\.\d+\.\d+\.\d+)_') { $Matches[1] } else { '22501.1401.1.0' }
                $est.Appx[$nome] = [pscustomobject]@{
                    Name = $nome; PackageFullName = "${nome}_${ver}_neutral__8wekyb3d8bbwe"; PackageFamilyName = "${nome}_8wekyb3d8bbwe"
                    Version = $ver; Architecture = 'neutral'; Status = 'Ok'; InstallLocation = "C:\Program Files\WindowsApps\${nome}_${ver}"; PublisherId = '8wekyb3d8bbwe'
                }
            }
        }

        AddAppxProvisioned = {
            param([string]$PackagePath, [string]$LicensePath, [switch]$SkipLicense, [string]$Regions, [string[]]$DependencyPackagePath)
            $est.Mutacoes++
            $fn = [System.IO.Path]::GetFileName($PackagePath)
            $nome = ($fn -split '_')[0]
            $ver = if ($fn -match '_(\d+\.\d+\.\d+\.\d+)_') { $Matches[1] } else { '22501.1401.1.0' }
            $est.Provisioned[$nome] = [pscustomobject]@{ DisplayName = $nome; PackageName = "${nome}_${ver}_neutral_~_8wekyb3d8bbwe"; Version = $ver }
            if ($nome -eq 'Microsoft.GamingServices') {
                $est.Servicos['GamingServices'] = @{ Existe = $true; Status = 'Running'; StartType = 'Automatic'; StartValue = 2 }
                $est.Servicos['GamingServicesNet'] = @{ Existe = $true; Status = 'Running'; StartType = 'Automatic'; StartValue = 2 }
            }
        }

        RemoveAppxPackage = {
            param([string]$PackageFullName, [switch]$AllUsers)
            $est.Mutacoes++
            $nome = ($PackageFullName -split '_')[0]
            $est.Appx.Remove($nome)
        }

        RemoveAppxProvisioned = {
            param([string]$PackageName)
            $est.Mutacoes++
            $nome = ($PackageName -split '_')[0]
            $est.Provisioned.Remove($nome)
        }

        GetEspacoLivreBytes = { param([string]$Caminho) return [long]50GB }
        GetCabecalhoDateHttp = { param([string]$Uri) if ($est.ComRede) { return [System.DateTime]::UtcNow } else { throw 'Sem rede' } }
        TestEndpointHttp = {
            param([string]$Uri)
            if ($est.ComRede) { return [pscustomobject]@{ Alcancavel = $true; StatusCode = 200; Erro = $null } }
            return [pscustomobject]@{ Alcancavel = $false; StatusCode = 0; Erro = 'Host inacessível' }
        }
        ResyncRelogio = { $est.Mutacoes++; return [pscustomobject]@{ ExitCode = 0; StdOut = 'OK'; StdErr = '' } }

        NewPontoRestauracao = {
            param([string]$Descricao)
            if ($est.SystemRestoreDesativado) {
                throw 'System Protection is disabled (0x80070422).'
            }
            $est.Mutacoes++
        }

        GetOptionalFeature = { param([string]$FeatureName) return [pscustomobject]@{ Name = $FeatureName; State = $est.Features[$FeatureName] } }
        EnableOptionalFeature = {
            param([string]$FeatureName, [string]$Source, [switch]$LimitAccess)
            $est.Mutacoes++
            $est.Features[$FeatureName] = 'Enabled'
            return [pscustomobject]@{ ExitCode = 0; HResult = '0x00000000'; RestartNeeded = $false; Mensagem = 'OK' }
        }

        GetCapability = { param([string]$Name) return [pscustomobject]@{ Name = $Name; State = $est.Capabilities[$Name] } }
        AddCapability = {
            param([string]$Name, [string]$Source, [switch]$LimitAccess)
            $est.Mutacoes++
            $est.Capabilities[$Name] = 'Installed'
            return [pscustomobject]@{ ExitCode = 3010; HResult = '0x00000BC2'; RestartNeeded = $true; Mensagem = 'Reinício requerido (3010).' }
        }

        GetAssinaturaAuthenticode = {
            param([string]$Path)
            return [pscustomobject]@{ Status = 'Valid'; Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=WA, C=US' }
        }

        GetHashArquivoSha256 = {
            param([string]$Path)
            if ($est.HashDivergente) { return ('0' * 64) }
            $norm = $Path -replace '\\', '/'
            $nome = [System.IO.Path]::GetFileName($Path)
            if ($mapaHashEsperado.ContainsKey($nome)) { return $mapaHashEsperado[$nome] }
            if ($est.Arquivos.ContainsKey($norm)) {
                $b = [System.Text.Encoding]::UTF8.GetBytes([string]$est.Arquivos[$norm])
                $sha = [System.Security.Cryptography.SHA256]::Create()
                try { return ([System.BitConverter]::ToString($sha.ComputeHash($b)) -replace '-', '').ToLowerInvariant() } finally { $sha.Dispose() }
            }
            return ('a' * 64)
        }

        TestArquivoExiste = { param([string]$Path) return $est.Arquivos.ContainsKey(($Path -replace '\\', '/')) }
        TestDiretorioExiste = { param([string]$Path) return $est.Diretorios.ContainsKey(($Path -replace '\\', '/')) }
        GetArquivosDiretorio = {
            param([string]$Path, [string]$Filter = '*', [switch]$Recurse)
            $normPath = $Path -replace '\\', '/'
            $lista = @()
            foreach ($k in $est.Arquivos.Keys) {
                if ($k.StartsWith($normPath)) {
                    $nm = [System.IO.Path]::GetFileName($k)
                    if ($nm -like $Filter) {
                        $lista += [pscustomobject]@{ Name = $nm; FullName = $k }
                    }
                }
            }
            return $lista
        }
        CopyArquivo = {
            param([string]$Origem, [string]$Destino)
            $est.Mutacoes++
            $oNorm = $Origem -replace '\\', '/'
            $dNorm = $Destino -replace '\\', '/'
            $est.Arquivos[$dNorm] = if ($est.Arquivos.ContainsKey($oNorm)) { $est.Arquivos[$oNorm] } else { 'copied' }
        }
        RemoveArquivo = { param([string]$Path) $est.Arquivos.Remove(($Path -replace '\\', '/')) }
        WriteArquivoTexto = { param([string]$Path, [string]$Conteudo, [switch]$ComBom) $est.Mutacoes++; $est.Arquivos[($Path -replace '\\', '/')] = $Conteudo }
        ReadArquivoTexto = { param([string]$Path) return [string]$est.Arquivos[($Path -replace '\\', '/')] }

        InvokeDownloadArquivo = {
            param([string]$Uri, [string]$Destino, [int]$TimeoutSegundos = 300)
            if (-not $est.ComRede) { throw 'Sem conectividade de rede.' }
            $est.Downloads += $Uri
            $nome = [System.IO.Path]::GetFileName($Destino)
            $est.Arquivos[($Destino -replace '\\', '/')] = if ($nome -like '*.xml') {
                '<License xmlns="urn:schemas-microsoft-com:windows:store:licensing:ls"><Id>Microsoft.DesktopAppInstaller_8wekyb3d8bbwe</Id></License>'
            } else { 'conteudo-binario-simulado' }
        }

        InvokeHttpGet = {
            param([string]$Uri, [int]$TimeoutSegundos = 60)
            if ($est.ForcarFallbackWinget) { throw 'FE3 indisponível (teste fallback winget)' }
            foreach ($p in @($manifestoLocal.uwpPackages)) {
                if ($null -eq $p) { continue }
                if ($Uri -match [regex]::Escape([string]$p.packageFamilyName)) {
                    $wu = [string]$p.wuCategoryId
                    $pidCat = [string]$p.productId
                    return ('{"Products":[{"ProductId":"' + $pidCat + '","DisplaySkuAvailabilities":[{"Sku":{"Properties":{"FulfillmentData":"{\"WuCategoryId\":\"' + $wu + '\"}"}}}]}]}')
                }
            }
            return '{"Products":[]}'
        }

        InvokeHttpPost = {
            param([string]$Uri, [string]$Body, [string]$ContentType, [int]$TimeoutSegundos = 120)
            if ($est.ForcarFallbackWinget) { throw 'FE3 indisponível (teste fallback winget)' }
            $ns = [string]$manifestoLocal.endpoints.wuNamespace
            if ($Body -match '<GetCookie') {
                return "<Envelope><Body><GetCookieResponse xmlns=`"$ns`"><GetCookieResult><EncryptedData>COOKIE_MOCK</EncryptedData></GetCookieResult></GetCookieResponse></Body></Envelope>"
            }
            if ($Body -match '<SyncUpdates') {
                $catId = if ($Body -match '<FilterAppCategoryIds><CategoryIdentifier><Id>([^<]+)</Id>') { $Matches[1] } else { '' }
                $pkg = @($manifestoLocal.uwpPackages | Where-Object { $_.wuCategoryId -eq $catId } | Select-Object -First 1)
                if ($pkg.Count -eq 0) {
                    return "<Envelope><Body><SyncUpdatesResponse xmlns=`"$ns`"><SyncUpdatesResult><NewUpdates/><ExtendedUpdateInfo><Updates/></ExtendedUpdateInfo></SyncUpdatesResult></SyncUpdatesResponse></Body></Envelope>"
                }
                $nm = [string]$pkg[0].name
                $ver = if ($nm -eq 'Microsoft.XboxIdentityProvider') { '12.115.1001.0' } else { '22501.1401.1.0' }
                $mon = "${nm}_${ver}_neutral_~_8wekyb3d8bbwe"
                $extn = '.msixbundle'
                $shaObj = [System.Security.Cryptography.SHA256]::Create()
                try {
                    $sha256Bytes = $shaObj.ComputeHash([System.Text.Encoding]::UTF8.GetBytes('conteudo-binario-simulado'))
                }
                finally {
                    $shaObj.Dispose()
                }
                $sha256B64 = [Convert]::ToBase64String([byte[]]$sha256Bytes)
                $sha1B64 = 'FAKE_SHA1_DIGEST=='
                $updXml = [System.Security.SecurityElement]::Escape("<UpdateIdentity UpdateID=`"11111111-1111-1111-1111-111111111111`" RevisionNumber=`"1`"/><Properties IsAppxFramework=`"false`" PackageRank=`"100`"><SecuredFragment/></Properties><ApplicabilityRules><Metadata><AppxPackageMetadata><AppxMetadata PackageMoniker=`"$mon`"/></AppxPackageMetadata></Metadata></ApplicabilityRules>")
                $extXml = [System.Security.SecurityElement]::Escape("<Files><File FileName=`"$mon$extn`" Size=`"1024`" Digest=`"$sha1B64`" InstallerSpecificIdentifier=`"$mon`"><AdditionalDigest Algorithm=`"SHA256`">$sha256B64</AdditionalDigest></File></Files>")
                return "<Envelope xmlns:w=`"$ns`"><Body><SyncUpdatesResponse xmlns=`"$ns`"><SyncUpdatesResult><NewUpdates><UpdateInfo><ID>1</ID><Xml>$updXml</Xml></UpdateInfo></NewUpdates><ExtendedUpdateInfo><Updates><Update><ID>1</ID><Xml>$extXml</Xml></Update></Updates></ExtendedUpdateInfo></SyncUpdatesResult></SyncUpdatesResponse></Body></Envelope>"
            }
            if ($Body -match '<GetExtendedUpdateInfo2') {
                return "<Envelope><Body><GetExtendedUpdateInfo2Response xmlns=`"$ns`"><GetExtendedUpdateInfo2Result><FileLocations><FileLocation><FileDigest>FAKE_SHA1_DIGEST==</FileDigest><Url>https://tlu.dl.delivery.mp.microsoft.com/mock/pkg.msixbundle</Url></FileLocation></FileLocations></GetExtendedUpdateInfo2Result></GetExtendedUpdateInfo2Response></Body></Envelope>"
            }
            return '<Envelope/>'
        }

        InvokeComandoExterno = {
            param([string]$Arquivo, [string[]]$Argumentos, [int]$TimeoutSegundos = 600)
            $est.ComandosExternos += [pscustomobject]@{ Arquivo = $Arquivo; Argumentos = ($Argumentos -join ' ') }
            if ($Arquivo -eq 'winget.exe' -and $Argumentos -contains '--version') {
                return [pscustomobject]@{ ExitCode = 0; StdOut = 'v1.30.320'; StdErr = '' }
            }
            if ($Arquivo -eq 'winget.exe' -and $Argumentos -contains 'install') {
                $idIdx = [array]::IndexOf($Argumentos, '--id')
                $pidAlvo = if ($idIdx -ge 0 -and ($idIdx + 1) -lt $Argumentos.Count) { $Argumentos[$idIdx + 1] } else { '' }
                $est.WingetInstallChamadas += $pidAlvo
                $pkgMatch = @($manifestoLocal.uwpPackages | Where-Object { $_.productId -eq $pidAlvo } | Select-Object -First 1)
                if ($pkgMatch.Count -gt 0) {
                    $nm = [string]$pkgMatch[0].name
                    $ver = if ($nm -eq 'Microsoft.XboxIdentityProvider') { '12.115.1001.0' } else { '22501.1401.1.0' }
                    $est.Appx[$nm] = [pscustomobject]@{
                        Name = $nm; PackageFullName = "${nm}_${ver}_neutral__8wekyb3d8bbwe"; PackageFamilyName = [string]$pkgMatch[0].packageFamilyName
                        Version = $ver; Architecture = 'neutral'; Status = 'Ok'; InstallLocation = "C:\Program Files\WindowsApps\${nm}_${ver}"; PublisherId = '8wekyb3d8bbwe'
                    }
                    $est.Provisioned[$nm] = [pscustomobject]@{ DisplayName = $nm; PackageName = "${nm}_${ver}_neutral_~_8wekyb3d8bbwe"; Version = $ver }
                    if ($nm -eq 'Microsoft.GamingServices') {
                        $est.Servicos['GamingServices'] = @{ Existe = $true; Status = 'Running'; StartType = 'Automatic'; StartValue = 2 }
                        $est.Servicos['GamingServicesNet'] = @{ Existe = $true; Status = 'Running'; StartType = 'Automatic'; StartValue = 2 }
                    }
                }
                return [pscustomobject]@{ ExitCode = 0; StdOut = 'Successfully installed'; StdErr = '' }
            }
            if ($Arquivo -like '*VisualCppRedist_AIO*') {
                $est.Mutacoes++
                if (-not $est.SfxVcDiverge) {
                    $chaveV14 = if ($Arquitetura -eq 'arm64') { 'HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\arm64' } else { 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\x64' }
                    $est.Registro["$chaveV14|Version"] = @{ Valor = 'v14.52.37029.0'; Tipo = 'String' }
                }
                return [pscustomobject]@{ ExitCode = 0; StdOut = 'OK'; StdErr = '' }
            }
            if ($Arquivo -like '*DXSETUP.exe') {
                $est.Mutacoes++
                foreach ($dll in @($manifestoLocal.runtimes.directxJun2010.verifyDlls)) {
                    if ($null -ne $dll) { $est.DllsDx[$dll] = $true }
                }
                return [pscustomobject]@{ ExitCode = 0; StdOut = 'OK'; StdErr = '' }
            }
            if ($Arquivo -like '*LAVFilters*' -or $Arquivo -like '*Icaros*') {
                $est.Mutacoes++
                $nomeFb = if ($Arquivo -like '*LAVFilters*') { 'LAVFilters' } else { 'Icaros' }
                $est.Registro["HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\${nomeFb}_is1|DisplayName"] = @{ Valor = $nomeFb; Tipo = 'String' }
                return [pscustomobject]@{ ExitCode = 0; StdOut = 'OK'; StdErr = '' }
            }
            return [pscustomobject]@{ ExitCode = 0; StdOut = ''; StdErr = '' }
        }

        GetEventosAppX = { param([int]$Horas = 24) return @() }

        RegisterTarefaRetomada = {
            param([string]$NomeTarefa, [string]$Comando, [string]$Argumentos, [string]$UsuarioAlvo = '')
            $est.Mutacoes++
            $est.TarefaRegistrada = "$NomeTarefa => $Comando $Argumentos"
            $est.TarefaUsuario = $UsuarioAlvo
            $est.TarefaXml = "<Task><Principals><Principal><UserId>$UsuarioAlvo</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Actions><Exec><Command>$Comando</Command><Arguments>$Argumentos</Arguments></Exec></Actions></Task>"
            return $est.TarefaXml
        }
        GetTarefaRetomadaXml = { param([string]$NomeTarefa) return $est.TarefaXml }
        UnregisterTarefaRetomada = { param([string]$NomeTarefa) $est.TarefaRegistrada = $null; $est.TarefaXml = '' }
        TestTarefaRetomadaExiste = { param([string]$NomeTarefa) return ($null -ne $est.TarefaRegistrada) }
        SetRunOnceRetomada = { param([string]$NomeValor, [string]$Comando) $est.Mutacoes++; $est.RunOnce[$NomeValor] = $Comando }
        RemoveRunOnceRetomada = { param([string]$NomeValor) $est.RunOnce.Remove($NomeValor) }
        InvokeReinicioSistema = { param([int]$AtrasoSegundos = 15, [string]$Motivo = '') $est.ReiniciosSolicitados++ }
        TestDllSistemaExiste = { param([string]$NomeDll) return ($est.DllsDx.ContainsKey($NomeDll) -and $est.DllsDx[$NomeDll]) }

        InvokeLimpezaSystemGamingServices = {
            param([string[]]$Chaves, [int]$TimeoutSegundos = 120)
            $est.LimpezaSystemChamada++
            $est.Mutacoes++
            foreach ($c in $Chaves) {
                $remover = @($est.Registro.Keys | Where-Object { $_.StartsWith("$c|") })
                foreach ($rk in $remover) { $est.Registro.Remove($rk) }
            }
            return [pscustomobject]@{ Sucesso = $true; ExitCode = 0; HResult = ''; ReinicioNecessario = $false; Detalhes = 'Chaves removidas sob SYSTEM.' }
        }
    }

    $provFechado = @{}
    foreach ($chaveProv in @($provMock.Keys)) {
        $provFechado[$chaveProv] = $provMock[$chaveProv].GetNewClosure()
    }

    return [pscustomobject]@{ Provedor = $provFechado; Estado = $est }
}

# ==============================================================================
# T2 — Contratos Core (Store-LTSC mapping, C4, HRESULT, Invoke-Etapa, MOTW, Host pinado)
# ==============================================================================
Write-Host "`n=== T2: Contratos Core ===" -ForegroundColor Cyan

# Localization (en-US only) and Run-Bootstrap.cmd
$cmdPath = [System.IO.Path]::Combine($RaizRepo, 'Run-Bootstrap.cmd')
Assert-Verdadeiro (Test-Path -LiteralPath $cmdPath) 'Run-Bootstrap.cmd exists'
if (Test-Path -LiteralPath $cmdPath) {
    $cmdBytes = [System.IO.File]::ReadAllBytes($cmdPath)
    $cmdHasBom = ($cmdBytes.Length -ge 3 -and $cmdBytes[0] -eq 0xEF -and $cmdBytes[1] -eq 0xBB -or $false)
    if ($cmdBytes.Length -ge 3) { $cmdHasBom = ($cmdBytes[0] -eq 0xEF -and $cmdBytes[1] -eq 0xBB -and $cmdBytes[2] -eq 0xBF) }
    $cmdText = [System.Text.Encoding]::UTF8.GetString($cmdBytes)
    Assert-Verdadeiro (-not $cmdHasBom) 'Run-Bootstrap.cmd has no UTF-8 BOM'
    Assert-Verdadeiro ($cmdText -match 'RemoteSigned') 'Run-Bootstrap.cmd uses RemoteSigned'
    Assert-Verdadeiro ($cmdText -match 'RunAs') 'Run-Bootstrap.cmd requests UAC elevation'
    Assert-Verdadeiro ($cmdText -notmatch '-ExecutionPolicy\s+Bypass') 'Run-Bootstrap.cmd does not use Bypass'
}

$offlineCmdPath = [System.IO.Path]::Combine($RaizRepo, 'tools', 'Build-OfflineBundle.cmd')
Assert-Verdadeiro (Test-Path -LiteralPath $offlineCmdPath) 'tools/Build-OfflineBundle.cmd exists'
if (Test-Path -LiteralPath $offlineCmdPath) {
    $offBytes = [System.IO.File]::ReadAllBytes($offlineCmdPath)
    $offHasBom = ($offBytes.Length -ge 3 -and $offBytes[0] -eq 0xEF -and $offBytes[1] -eq 0xBB -and $offBytes[2] -eq 0xBF)
    $offText = [System.Text.Encoding]::UTF8.GetString($offBytes)
    Assert-Verdadeiro (-not $offHasBom) 'tools/Build-OfflineBundle.cmd has no UTF-8 BOM'
    Assert-Verdadeiro ($offText -match 'RemoteSigned') 'tools/Build-OfflineBundle.cmd uses RemoteSigned'
    Assert-Verdadeiro ($offText -match 'RunAs') 'tools/Build-OfflineBundle.cmd requests UAC elevation'
    Assert-Verdadeiro ($offText -notmatch '-ExecutionPolicy\s+Bypass') 'tools/Build-OfflineBundle.cmd does not use Bypass'
}

$offlineInstallCmdPath = [System.IO.Path]::Combine($RaizRepo, 'tools', 'Run-OfflineInstall.cmd')
Assert-Verdadeiro (Test-Path -LiteralPath $offlineInstallCmdPath) 'tools/Run-OfflineInstall.cmd exists'
if (Test-Path -LiteralPath $offlineInstallCmdPath) {
    $oiBytes = [System.IO.File]::ReadAllBytes($offlineInstallCmdPath)
    $oiHasBom = ($oiBytes.Length -ge 3 -and $oiBytes[0] -eq 0xEF -and $oiBytes[1] -eq 0xBB -and $oiBytes[2] -eq 0xBF)
    $oiText = [System.Text.Encoding]::UTF8.GetString($oiBytes)
    Assert-Verdadeiro (-not $oiHasBom) 'tools/Run-OfflineInstall.cmd has no UTF-8 BOM'
    Assert-Verdadeiro ($oiText -match 'RemoteSigned') 'tools/Run-OfflineInstall.cmd uses RemoteSigned'
    Assert-Verdadeiro ($oiText -match 'RunAs') 'tools/Run-OfflineInstall.cmd requests UAC elevation'
    Assert-Verdadeiro ($oiText -match '-Offline -Source') 'tools/Run-OfflineInstall.cmd passes -Offline -Source'
    Assert-Verdadeiro ($oiText -notmatch '-ExecutionPolicy\s+Bypass') 'tools/Run-OfflineInstall.cmd does not use Bypass'
}

$toolsHashesPath = [System.IO.Path]::Combine($RaizRepo, 'manifest', 'tools-hashes.json')
Assert-Verdadeiro (Test-Path -LiteralPath $toolsHashesPath) 'manifest/tools-hashes.json exists'
if (Test-Path -LiteralPath $toolsHashesPath) {
    $th = ([System.IO.File]::ReadAllText($toolsHashesPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
    $thMismatch = @()
    $shaTh = [System.Security.Cryptography.SHA256]::Create()
    try {
        foreach ($prop in $th.files.PSObject.Properties) {
            $fullTh = [System.IO.Path]::Combine($RaizRepo, ($prop.Name -replace '/', [System.IO.Path]::DirectorySeparatorChar))
            if (-not (Test-Path -LiteralPath $fullTh)) { $thMismatch += "MISSING:$($prop.Name)"; continue }
            $fsTh = [System.IO.File]::OpenRead($fullTh)
            try { $gotTh = ([System.BitConverter]::ToString($shaTh.ComputeHash($fsTh)) -replace '-', '').ToLowerInvariant() } finally { $fsTh.Dispose() }
            if ($gotTh -ne ([string]$prop.Value).ToLowerInvariant()) { $thMismatch += $prop.Name }
        }
    } finally { $shaTh.Dispose() }
    Assert-Verdadeiro ($thMismatch.Count -eq 0) 'All SHA-256 entries in manifest/tools-hashes.json match files' ($thMismatch -join ', ')
}

$buildOfflinePath = [System.IO.Path]::Combine($RaizRepo, 'tools', 'Build-OfflineBundle.ps1')
$buildOfflineText = [System.IO.File]::ReadAllText($buildOfflinePath, [System.Text.Encoding]::UTF8)
Assert-Verdadeiro ($buildOfflineText.Length -gt 10000) 'tools/Build-OfflineBundle.ps1 is non-empty'
Assert-Verdadeiro ($buildOfflineText -match 'Run-OfflineInstall\.cmd') 'tools/Build-OfflineBundle.ps1 bundles Run-OfflineInstall.cmd'

Assert-Igual 'en-US' (Get-OperatorLanguage) 'Default operator language is en-US'
Assert-Igual 'AppX install/registration failure or fatal error with context' (Get-ExitCodeDescription -Code 7) 'C4: updated exit 7 label (en-US)'
Assert-Igual 'en-US' (Select-OperatorLanguage -ExplicitLanguage 'pt-BR') 'Select-OperatorLanguage enforces en-US only'
Assert-Igual 'en-US' (Select-OperatorLanguage -SavedLanguage 'pt-BR') 'Select-OperatorLanguage enforces en-US even with saved pt-BR'
Assert-Igual 'en-US' (Select-OperatorLanguage -NonInteractive) 'Non-interactive mode returns en-US'
Set-OperatorLanguage -Language 'en-US'

Assert-Verdadeiro (-not (Test-HostPinado -Uri 'http://tlu.dl.delivery.mp.microsoft.com/x').Valido) 'HTTP rejected by default'
Assert-Verdadeiro (Test-HostPinado -Uri 'http://tlu.dl.delivery.mp.microsoft.com/x' -AllowHttpMicrosoftCdn).Valido 'HTTP allowed only for Microsoft delivery CDN with explicit switch'
Assert-Verdadeiro (-not (Test-HostPinado -Uri 'http://evil.example/x' -AllowHttpMicrosoftCdn).Valido) 'HTTP rejected for other hosts even with switch'
$depTestDir = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), 'wpi-deptest-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $depTestDir -Force | Out-Null
try {
    Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    $fakeAppx = [System.IO.Path]::Combine($depTestDir, 'TestApp_1.0.0.0_x64.msix')
    $fs = [System.IO.File]::Create($fakeAppx)
    $za = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
    $entry = $za.CreateEntry('AppxManifest.xml')
    $sw = New-Object System.IO.StreamWriter($entry.Open())
    $sw.Write('<Package><Dependencies><PackageDependency Name="Microsoft.VCLibs.140.00" /><PackageDependency Name="Microsoft.UI.Xaml.2.8" /></Dependencies></Package>')
    $sw.Dispose(); $za.Dispose(); $fs.Dispose()
    $depsIn = @(
        'C:\cache\Microsoft.VCLibs.140.00_14.0.33519.0_x64__8wekyb3d8bbwe.appx',
        'C:\cache\Microsoft.NET.Native.Framework.2.2_2.2.29512.0_x64__8wekyb3d8bbwe.appx',
        'C:\cache\Microsoft.UI.Xaml.2.8_8.2501.31001.0_x64__8wekyb3d8bbwe.appx'
    )
    $depsOut = @(Select-DependenciasUsadas -CaminhoPacote $fakeAppx -DependencyPaths $depsIn -Arquitetura 'x64')
    Assert-Igual 2 $depsOut.Count 'Select-DependenciasUsadas drops unused FE3 frameworks (0x80073CF3 guard)'
    Assert-Verdadeiro ($depsOut -notcontains $depsIn[1]) 'Select-DependenciasUsadas removes undeclared NET.Native.Framework.2.2'
}
finally {
    Remove-Item -LiteralPath $depTestDir -Recurse -Force -ErrorAction SilentlyContinue
}
$compatTestDir = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), 'wpi-compat-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $compatTestDir -Force | Out-Null
try {
    Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    $mkPkg = {
        param([string]$file, [string]$xml)
        $path = [System.IO.Path]::Combine($compatTestDir, $file)
        $fs = [System.IO.File]::Create($path)
        $za = New-Object System.IO.Compression.ZipArchive($fs, [System.IO.Compression.ZipArchiveMode]::Create)
        $entry = $za.CreateEntry('AppxManifest.xml')
        $sw = New-Object System.IO.StreamWriter($entry.Open())
        $sw.Write($xml)
        $sw.Dispose(); $za.Dispose(); $fs.Dispose()
        return $path
    }
    $xboxPkg = & $mkPkg 'xbox.msix' '<Package><Dependencies><TargetDeviceFamily Name="Windows.Xbox" MinVersion="10.0.19041.0" /></Dependencies></Package>'
    $win11Pkg = & $mkPkg 'win11.msix' '<Package><Dependencies><TargetDeviceFamily Name="Windows.Universal" MinVersion="10.0.22621.0" /></Dependencies></Package>'
    $win10Pkg = & $mkPkg 'win10.msix' '<Package><Dependencies><TargetDeviceFamily Name="Windows.Universal" MinVersion="10.0.19041.0" /></Dependencies></Package>'
    Assert-Verdadeiro (-not (Test-PacoteCompativelComSistema -CaminhoPacote $xboxPkg -CurrentBuild 19044 -Arquitetura 'x64').Compativel) 'Test-PacoteCompativelComSistema rejects Windows.Xbox-only packages'
    Assert-Verdadeiro (-not (Test-PacoteCompativelComSistema -CaminhoPacote $win11Pkg -CurrentBuild 19044 -Arquitetura 'x64').Compativel) 'Test-PacoteCompativelComSistema rejects Win11 MinVersion 22621 on build 19044'
    Assert-Verdadeiro (Test-PacoteCompativelComSistema -CaminhoPacote $win10Pkg -CurrentBuild 19044 -Arquitetura 'x64').Compativel 'Test-PacoteCompativelComSistema accepts MinVersion 19041 on build 19044'
}
finally {
    Remove-Item -LiteralPath $compatTestDir -Recurse -Force -ErrorAction SilentlyContinue
}
$map0 = ConvertFrom-StoreLtscExitCode -CodigoStoreLtsc 0
Assert-Igual 0 $map0.CodigoSaida 'Store-LTSC 0 -> 0'
Assert-Igual 0 $map0.UpstreamExitCode 'C4: UpstreamExitCode preservado (0)'
Assert-Igual 3 (ConvertFrom-StoreLtscExitCode -CodigoStoreLtsc 1).CodigoSaida 'Store-LTSC 1 -> 3'
Assert-Igual 2 (ConvertFrom-StoreLtscExitCode -CodigoStoreLtsc 2).CodigoSaida 'Store-LTSC 2 -> 2'
Assert-Igual 6 (ConvertFrom-StoreLtscExitCode -CodigoStoreLtsc 3).CodigoSaida 'Store-LTSC 3 -> 6'
Assert-Igual 7 (ConvertFrom-StoreLtscExitCode -CodigoStoreLtsc 4).CodigoSaida 'Store-LTSC 4 -> 7'
Assert-Igual 5 (ConvertFrom-StoreLtscExitCode -CodigoStoreLtsc 4 -Contexto @{ ErroIntegridade = $true }).CodigoSaida 'Store-LTSC 4 (integridade) -> 5'
Assert-Igual 10 (ConvertFrom-StoreLtscExitCode -CodigoStoreLtsc 5).CodigoSaida 'Store-LTSC 5 -> 10'
Assert-Igual 7 (ConvertFrom-StoreLtscExitCode -CodigoStoreLtsc 6).CodigoSaida 'Store-LTSC 6 -> 7'
Assert-Igual 7 (ConvertFrom-StoreLtscExitCode -CodigoStoreLtsc 7).CodigoSaida 'Store-LTSC 7 -> 7'
Assert-Igual 4 (ConvertFrom-StoreLtscExitCode -CodigoStoreLtsc 8).CodigoSaida 'Store-LTSC 8 -> 4'
Assert-Igual 5 (ConvertFrom-StoreLtscExitCode -CodigoStoreLtsc 8 -Contexto @{ ErroIntegridade = $true }).CodigoSaida 'Store-LTSC 8 (integridade) -> 5'
Assert-Igual 6 (ConvertFrom-StoreLtscExitCode -CodigoStoreLtsc 9).CodigoSaida 'Store-LTSC 9 -> 6'
Assert-Igual 9 (ConvertFrom-StoreLtscExitCode -CodigoStoreLtsc 9 -Contexto @{ ReinicioPendente = $true }).CodigoSaida 'Store-LTSC 9 (reboot) -> 9'

# Parser HRESULT multilíngue
Assert-Igual '0x80073CF9' (Get-HResultDeErro -Erro 'Falha na implantação. HRESULT: 0x80073cf9, erro interno.') 'HRESULT pt-BR 0x80073CF9'
Assert-Igual '0x80073D02' (Get-HResultDeErro -Erro 'Deployment failed with HRESULT: 0x80073D02, resources in use.') 'HRESULT en-US 0x80073D02'
Assert-Igual '0x80073D06' (Get-HResultDeErro -Erro 'Fehler bei Bereitstellung. HRESULT: 0x80073D06.') 'HRESULT de-DE 0x80073D06'
Assert-Igual '0x80073CFB' (Get-HResultDeErro -Erro 'HRESULT: 0x80073CFB') 'HRESULT 0x80073CFB'
Assert-Igual '0x800F0954' (Get-HResultDeErro -Erro 'DISM Error: 0x800f0954') 'HRESULT DISM 0x800F0954'
Assert-Igual '0x800F081F' (Get-HResultDeErro -Erro 'DISM Error: 0x800f081f') 'HRESULT DISM 0x800F081F'
Assert-Igual '0x800F0906' (Get-HResultDeErro -Erro 'DISM Error: 0x800f0906') 'HRESULT DISM 0x800F0906'

# Host pinado e MOTW
$mockHost = New-MockAmbiente
Set-ProvedorSistema -Provedor $mockHost.Provedor
$resHostRuim = Invoke-DownloadVerificado -Uri 'https://evil.example.com/payload.exe' -Destino '/tmp/x/VisualCppRedist_AIO_x86_x64.exe' `
    -HashEsperado $manifesto.runtimes.vcredist.artifacts.x64.sha256 -SignaturePolicy 'sha256-only' -ExigirAuthenticode $false `
    -PinnedHost 'github.com' -AllowedHosts @('github.com')
Assert-Igual 5 $resHostRuim.CodigoSaida 'Host não pinado rejeitado com exit 5'
Assert-Igual 0 $mockHost.Estado.Downloads.Count 'Host não pinado bloqueado antes do download'

$mockMotwFail = New-MockAmbiente -HashDivergente $true
Set-ProvedorSistema -Provedor $mockMotwFail.Provedor
$resHashFail = Invoke-DownloadVerificado -Uri $manifesto.runtimes.directxJun2010.url -Destino '/tmp/x/directx_Jun2010_redist.exe' `
    -HashEsperado $manifesto.runtimes.directxJun2010.sha256 -SignaturePolicy 'authenticode-microsoft-and-sha256' -ExigirAuthenticode $true `
    -PinnedHost 'download.microsoft.com' -AllowedHosts @('download.microsoft.com')
Assert-Igual 5 $resHashFail.CodigoSaida 'Hash divergente aborta com exit 5'
Assert-Igual 0 $mockMotwFail.Estado.MotwRemovidos.Count 'MOTW NÃO é removido quando SHA-256 falha'

$mockMotwOk = New-MockAmbiente -HashDivergente $false
Set-ProvedorSistema -Provedor $mockMotwOk.Provedor
$estTmp = New-EstadoInicial -RunId 'motw1'
$resHashOk = Invoke-DownloadVerificado -Uri $manifesto.runtimes.directxJun2010.url -Destino '/tmp/x/directx_Jun2010_redist.exe' `
    -HashEsperado $manifesto.runtimes.directxJun2010.sha256 -SignaturePolicy 'authenticode-microsoft-and-sha256' -ExigirAuthenticode $true `
    -PinnedHost 'download.microsoft.com' -AllowedHosts @('download.microsoft.com') -Estado $estTmp
Assert-Igual 0 $resHashOk.CodigoSaida 'Download válido retorna exit 0'
Assert-Igual 1 $mockMotwOk.Estado.MotwRemovidos.Count 'MOTW removido SOMENTE após SHA-256 validado'
Assert-Igual 1 (@($estTmp.ArquivosMotwRemovido).Count) 'Remoção de MOTW registrada no estado para F5'

# Invoke-Etapa: isolamento de exceção, DryRun e idempotência
$null = Initialize-LogBootstrap -RunId 't2' -DryRun
$rExc = Invoke-Etapa -Fase 'T2' -Etapa 'TesteExcecao' -Detectar { @{ Satisfeito = $false } } -Agir { throw 'Boom 0x80073CF9' } -Verificar { @{ Satisfeito = $true } }
Assert-Igual 'Falha' $rExc.Status 'Invoke-Etapa isola exceção sem propagar'
Assert-Igual '0x80073CF9' $rExc.HResult 'Invoke-Etapa captura HRESULT na exceção'

# ==============================================================================
# T3 — Matriz Seção 10 + Emendas C1-C4 e A1-A3
# ==============================================================================
Write-Host "`n=== T3: Matriz Seção 10 e Emendas C1-C4 / A1-A3 ===" -ForegroundColor Cyan

function Invoke-PipelineMockado {
    param(
        [pscustomobject]$Mock,
        [hashtable]$OpcoesExtras = @{},
        [string[]]$Fases = @('F0', 'F1', 'F2', 'F3', 'F4', 'F5'),
        [pscustomobject]$EstadoExistente = $null
    )
    Set-ProvedorSistema -Provedor $Mock.Provedor
    $opcoes = @{
        DryRun                = $false
        Offline               = $false
        Source                = ''
        DownloadOnly          = $false
        NoReboot              = $true
        FixServices           = $false
        AllowPolicyOverride   = $false
        ResumeMode            = 'ScheduledTask'
        F1Backend             = 'NativeFE3'
        IncludeOptional       = $false
        IncludeLegacyRuntimes = $false
        InstallDotNetDesktop  = $false
        EnableCodecFallback   = $false
        SemSleep              = $true
    }
    foreach ($k in $OpcoesExtras.Keys) { $opcoes[$k] = $OpcoesExtras[$k] }
    $null = Initialize-LogBootstrap -RunId 'teste' -DryRun:$true
    $est = if ($EstadoExistente) { $EstadoExistente } else { New-EstadoInicial -RunId 'teste' -ResumeMode $opcoes.ResumeMode }

    $todos = New-Object 'System.Collections.Generic.List[object]'
    $f0 = Invoke-FaseF0Preflight -Manifesto $manifesto -Estado $est -Opcoes $opcoes -FasesAtivas $Fases
    foreach ($r in $f0.Resultados) { $todos.Add($r) }
    $abort = [bool]$f0.Abortar

    if (-not $abort -and $Fases -contains 'F1') {
        $f1 = Invoke-FaseF1UwpBase -Manifesto $manifesto -InfoSistema $f0.InfoSistema -Estado $est -Opcoes $opcoes
        foreach ($r in $f1.Resultados) { $todos.Add($r) }
        if ($f1.Abortar) { $abort = $true }
    }
    if (-not $abort -and $Fases -contains 'F2') {
        $f2 = Invoke-FaseF2Runtimes -Manifesto $manifesto -InfoSistema $f0.InfoSistema -Estado $est -Opcoes $opcoes
        foreach ($r in $f2.Resultados) { $todos.Add($r) }
        if ($f2.Abortar) { $abort = $true }
    }
    if (-not $abort -and $Fases -contains 'F3') {
        $f3 = Invoke-FaseF3Xbox -Manifesto $manifesto -InfoSistema $f0.InfoSistema -Estado $est -Opcoes $opcoes
        foreach ($r in $f3.Resultados) { $todos.Add($r) }
        if ($f3.Abortar) { $abort = $true }
    }
    if (-not $abort -and $Fases -contains 'F4') {
        $f4 = Invoke-FaseF4Codecs -Manifesto $manifesto -InfoSistema $f0.InfoSistema -Estado $est -Opcoes $opcoes
        foreach ($r in $f4.Resultados) { $todos.Add($r) }
    }

    $cod = Select-CodigoSaidaAgregado -Resultados $todos.ToArray()
    $rel = $null
    if ($f0.InfoSistema -and $cod -ne 9 -and $Fases -contains 'F5') {
        $f5 = Invoke-FaseF5Validacao -Manifesto $manifesto -InfoSistema $f0.InfoSistema -Estado $est -ResultadosAnteriores $todos.ToArray() -Opcoes $opcoes
        $rel = $f5.Relatorio
    }
    return [pscustomobject]@{ CodigoSaida = $cod; Resultados = $todos.ToArray(); Estado = $est; Relatorio = $rel }
}

# Cenário 1: 19044 LTSC limpo -> exit 0; 2ª execução -> exit 1 (idempotência)
$m19044 = New-MockAmbiente -EditionID 'EnterpriseS' -Build 19044 -DisplayVersion '21H2'
$r19044 = Invoke-PipelineMockado -Mock $m19044
Assert-Igual 0 $r19044.CodigoSaida '19044 LTSC limpo -> exit 0'
Assert-Verdadeiro ((@($r19044.Relatorio.ExcecoesAssinatura | Where-Object { $_.Artefato -like 'VisualCppRedist_AIO*' }).Count) -eq 1) 'Resposta #3: F5 destaca exceção sha256-only do VC++ AIO'
Assert-Verdadeiro ($null -ne $r19044.Relatorio.LimitesDeployOffline.winget) 'A2: F5 inclui LimitesDeployOffline'
Assert-Verdadeiro ((@($m19044.Estado.ComandosExternos | Where-Object { $_.Arquivo -like '*VisualCppRedist_AIO*' -and $_.Argumentos -eq '/aiV /gm2' }).Count) -eq 1) 'Resposta #2: VC++ usa /aiV /gm2 por padrão'

$mutAntes = $m19044.Estado.Mutacoes
$r19044Idemp = Invoke-PipelineMockado -Mock $m19044
Assert-Igual 1 $r19044Idemp.CodigoSaida '19044 2ª execução -> exit 1 (idempotência)'
Assert-Igual $mutAntes $m19044.Estado.Mutacoes '19044 2ª execução não executa nenhuma mutação'

# Resposta #2: -IncludeLegacyRuntimes usa /ai /gm2 e divergência reprova etapa
$mLeg = New-MockAmbiente -EditionID 'EnterpriseS' -Build 19044 -SfxVcDiverge $true
$rLeg = Invoke-PipelineMockado -Mock $mLeg -OpcoesExtras @{ IncludeLegacyRuntimes = $true } -Fases @('F0', 'F2')
Assert-Igual 7 $rLeg.CodigoSaida 'Resposta #2: divergência pós-instalação do SFX VC++ reprova etapa (exit 7)'
Assert-Verdadeiro ((@($mLeg.Estado.ComandosExternos | Where-Object { $_.Arquivo -like '*VisualCppRedist_AIO*' -and $_.Argumentos -eq '/ai /gm2' }).Count) -eq 1) 'Resposta #2: -IncludeLegacyRuntimes envia /ai /gm2'

# Cenário 2: 26100 IoT LTSC limpo -> exit 0
$m26100 = New-MockAmbiente -EditionID 'IoTEnterpriseS' -Build 26100 -DisplayVersion '24H2'
$r26100 = Invoke-PipelineMockado -Mock $m26100
Assert-Igual 0 $r26100.CodigoSaida '26100 IoT LTSC limpo -> exit 0'

# Cenário 3: 26100 EnterpriseSN (edição N) -> MediaFeaturePack -> gate de reinício exit 9 + C1
$mN = New-MockAmbiente -EditionID 'EnterpriseSN' -Build 26100 -DisplayVersion '24H2' -UsuarioAtual 'DOM\OperadorA'
$rN = Invoke-PipelineMockado -Mock $mN
Assert-Igual 9 $rN.CodigoSaida '26100 EnterpriseSN (N) -> gate de reinício exit 9'
Assert-Verdadeiro ((@($rN.Resultados | Where-Object { $_.Fase -eq 'F3' }).Count) -eq 0) 'Edição N: gate de reinício ocorre antes de F3'

# C1: caminho proibido em %TEMP% ou C:\Users\ é rejeitado
$rejeitouTemp = $false
try {
    $null = Register-RetomadaPosReinicio -Estado $rN.Estado -CaminhoEstado '/tmp/wpi-fake-pd/WindowsPostInstaller/state.json' -CaminhoBootstrap 'C:\Users\OperadorA\AppData\Local\Temp\Bootstrap-LTSC.ps1' -Motivo 'Teste' -ResumeMode 'ScheduledTask'
}
catch {
    $rejeitouTemp = ($_.Exception.Message -match 'C1')
}
Assert-Verdadeiro $rejeitouTemp 'C1: caminho em %TEMP%/Users rejeitado explicitamente na tarefa'

# C1: registro em caminho imutável, vínculo à conta iniciadora, fingerprint XML, ACL
$null = Initialize-DiretorioPipelineSeguro
$resArm = Register-RetomadaPosReinicio -Estado $rN.Estado -CaminhoEstado '/tmp/wpi-fake-pd/WindowsPostInstaller/state.json' `
    -CaminhoBootstrap '/tmp/wpi-fake-pd/WindowsPostInstaller/runtime/Bootstrap-LTSC.ps1' -Motivo 'MFP N' -ResumeMode 'ScheduledTask' -NoReboot
Assert-Verdadeiro $resArm.Armado 'C1: tarefa agendada armada em caminho imutável'
Assert-Igual 'DOM\OperadorA' $mN.Estado.TarefaUsuario 'C1: tarefa vinculada à conta iniciadora'
Assert-Verdadeiro ($rN.Estado.TaskXmlFingerprintSha256 -match '^[0-9a-f]{64}$') 'C1: fingerprint SHA-256 do XML da tarefa salvo em state.json'
Assert-Verdadeiro ($mN.Estado.AclAplicada.Count -ge 1) 'C1: ACL segura aplicada ao diretório do pipeline'

# C1: logon com conta distinta -> aguarda sem falhar e preserva tarefa/estado
$mN.Estado.UsuarioAtual = 'DOM\OutroUsuario'
$chkOutraConta = Test-RetomadaUsuarioEFingerprint -Estado $rN.Estado
Assert-Verdadeiro $chkOutraConta.AguardarContaIniciadora 'C1: logon de outra conta aguarda conta iniciadora'
Assert-Verdadeiro ($null -ne $mN.Estado.TarefaRegistrada) 'C1: tarefa preservada quando outra conta loga'

# C1: logon da conta iniciadora -> permitido e fingerprint OK
$mN.Estado.UsuarioAtual = 'DOM\OperadorA'
$chkMesmaConta = Test-RetomadaUsuarioEFingerprint -Estado $rN.Estado
Assert-Verdadeiro $chkMesmaConta.Permitido 'C1: conta iniciadora autorizada no resume'

# C1: adulteração do XML da tarefa -> exit 5
$mN.Estado.TarefaXml = '<Task><Tampered>true</Tampered></Task>'
$chkXmlAdulterado = Test-RetomadaUsuarioEFingerprint -Estado $rN.Estado
Assert-Igual 5 $chkXmlAdulterado.CodigoSaida 'C1: XML adulterado aborta com exit 5'

# C1: adulteração de módulo no resume -> exit 5
$dirTempMod = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), 'wpi-modtest-' + [guid]::NewGuid().ToString('N'))
try {
    $null = New-Item -ItemType Directory -Path ([System.IO.Path]::Combine($dirTempMod, 'manifest')) -Force
    [System.IO.File]::WriteAllText([System.IO.Path]::Combine($dirTempMod, 'Bootstrap-LTSC.ps1'), 'adulterado')
    [System.IO.File]::WriteAllText([System.IO.Path]::Combine($dirTempMod, 'manifest', 'module-hashes.json'), '{"files":{"Bootstrap-LTSC.ps1":"' + ('f' * 64) + '"}}')
    Reset-ProvedorSistema
    $chkMod = Test-IntegridadeModulosResume -RaizPipeline $dirTempMod -Manifesto $manifesto
    Assert-Igual 5 $chkMod.CodigoSaida 'C1: divergência SHA-256 de módulo no resume aborta com exit 5'
}
finally {
    if (Test-Path -LiteralPath $dirTempMod) { Remove-Item -LiteralPath $dirTempMod -Recurse -Force }
}

# Anti-loop de reinício (RebootCount == 3)
$mLoop = New-MockAmbiente -EditionID 'EnterpriseSN' -Build 26100
Set-ProvedorSistema -Provedor $mLoop.Provedor
$estLoop = New-EstadoInicial -RunId 'loop1' -MaxReboots 3
$estLoop.RebootCount = 3
$resLoop = Register-RetomadaPosReinicio -Estado $estLoop -CaminhoEstado '/tmp/wpi-fake-pd/WindowsPostInstaller/state.json' `
    -CaminhoBootstrap '/tmp/wpi-fake-pd/WindowsPostInstaller/runtime/Bootstrap-LTSC.ps1' -Motivo 'Loop' -ResumeMode 'ScheduledTask'
Assert-Verdadeiro $resLoop.LoopDetectado 'Anti-loop: RebootCount==MaxReboots impede novo reinício'
Assert-Verdadeiro (-not $resLoop.Armado) 'Anti-loop: tarefa não é rearmada'

# C2: Schedule desativado sem -FixServices -> fallback RunOnce + WARN + DegradacaoRetomada em F5
$mC2 = New-MockAmbiente -EditionID 'EnterpriseS' -Build 26100 -ScheduleStart 'Disabled'
$rC2 = Invoke-PipelineMockado -Mock $mC2
Assert-Igual 0 $rC2.CodigoSaida 'C2: Schedule desativado sem -FixServices ainda conclui via fallback'
Assert-Igual 'RunOnce' ([string]$rC2.Estado.DegradacaoRetomada.ModoEfetivo) 'C2: DegradacaoRetomada registrada para RunOnce'
Assert-Igual 'RunOnce' ([string]$rC2.Relatorio.DegradacaoRetomada.ModoEfetivo) 'C2: relatório F5 expõe DegradacaoRetomada'

# C3 dois caminhos: (a) Microsoft.XboxIdentityProvider 2017.* -> 12.* usa ForceUpdateFromAnyVersion + WARN
$mC3a = New-MockAmbiente -EditionID 'EnterpriseS' -Build 19044 -XboxIdLegado2017 $true
Set-ProvedorSistema -Provedor $mC3a.Provedor
$resC3a = Install-PacoteUwpComTratamento -NomePacote 'Microsoft.XboxIdentityProvider' -PackageFamilyName 'Microsoft.XboxIdentityProvider_8wekyb3d8bbwe' `
    -CaminhoPacote 'Microsoft.XboxIdentityProvider_12.115.1001.0_neutral_~_8wekyb3d8bbwe.appxbundle' -VersaoAlvo '12.115.1001.0' `
    -AllowForceUpdateFromAnyVersion -LegacyMajorVersion 2017 -ModernMajorVersion 12 -SemSleep
Assert-Verdadeiro $resC3a.UsouForceAny 'C3 caminho 1: XboxIdentityProvider 2017.* -> 12.* acionou -ForceUpdateFromAnyVersion'

# C3 caminho 2: já em 12.115.1001.0 -> sem force, sem downgrade (exit 1); Store em versão superior -> sem force, sem downgrade
$mC3b = New-MockAmbiente -EditionID 'EnterpriseS' -Build 19044 -SistemasProntos $true
Set-ProvedorSistema -Provedor $mC3b.Provedor
$resC3b = Install-PacoteUwpComTratamento -NomePacote 'Microsoft.XboxIdentityProvider' -PackageFamilyName 'Microsoft.XboxIdentityProvider_8wekyb3d8bbwe' `
    -CaminhoPacote 'Microsoft.XboxIdentityProvider_12.100.0.0_neutral_~_8wekyb3d8bbwe.appxbundle' -VersaoAlvo '12.100.0.0' `
    -AllowForceUpdateFromAnyVersion -LegacyMajorVersion 2017 -ModernMajorVersion 12 -SemSleep
Assert-Igual 1 $resC3b.CodigoSaida 'C3 caminho 2a: XboxIdentityProvider 12.* já atual retorna 1 (sem downgrade)'
Assert-Verdadeiro (-not $resC3b.UsouForceAny) 'C3 caminho 2a: não usa ForceUpdateFromAnyVersion em esquema 12.*'

$resC3c = Install-PacoteUwpComTratamento -NomePacote 'Microsoft.WindowsStore' -PackageFamilyName 'Microsoft.WindowsStore_8wekyb3d8bbwe' `
    -CaminhoPacote 'Microsoft.WindowsStore_22400.0.0.0_neutral_~_8wekyb3d8bbwe.msixbundle' -VersaoAlvo '22400.0.0.0' -SemSleep
Assert-Igual 1 $resC3c.CodigoSaida 'C3 caminho 2b: Microsoft.WindowsStore nunca sofre downgrade (exit 1)'
Assert-Verdadeiro (-not $resC3c.UsouForceAny) 'C3 caminho 2b: Microsoft.WindowsStore nunca usa ForceUpdateFromAnyVersion'

# Cenário 4 e 5: 19045 Pro pós-debloat e regional "Inglês (Mundo)" (en-001)
$mPro = New-MockAmbiente -EditionID 'Professional' -Build 19045 -DisplayVersion '22H2' -StoreEmDisco $true
$rPro = Invoke-PipelineMockado -Mock $mPro
Assert-Igual 0 $rPro.CodigoSaida '19045 Pro com Store removida por debloat -> ramo reparo -> exit 0'

$mEn001 = New-MockAmbiente -EditionID 'Core' -Build 22631 -DisplayVersion '23H2' -StoreInicial $false
$rEn001 = Invoke-PipelineMockado -Mock $mEn001
Assert-Igual 0 $rEn001.CodigoSaida 'Regional Inglês (Mundo) sem Store -> detectada e corrigida -> exit 0'

# Cenário 6: AppXSvc desativado -> exit 6; com -FixServices (SCM recusando) -> exit 9
$mAppX = New-MockAmbiente -EditionID 'EnterpriseS' -Build 19044 -AppXSvcStart 'Disabled'
$rAppX = Invoke-PipelineMockado -Mock $mAppX
Assert-Igual 6 $rAppX.CodigoSaida 'AppXSvc desativado sem -FixServices -> exit 6'

$mAppXFix = New-MockAmbiente -EditionID 'EnterpriseS' -Build 19044 -AppXSvcStart 'Disabled' -ScmRecusaAppXSvc $true
$rAppXFix = Invoke-PipelineMockado -Mock $mAppXFix -OpcoesExtras @{ FixServices = $true }
Assert-Igual 9 $rAppXFix.CodigoSaida 'AppXSvc desativado com -FixServices (SCM recusando) -> exit 9'

# Cenário 7: 17763 LTSC 2019 -> exit 2
$m17763 = New-MockAmbiente -EditionID 'EnterpriseS' -Build 17763 -DisplayVersion '1809'
$r17763 = Invoke-PipelineMockado -Mock $m17763
Assert-Igual 2 $r17763.CodigoSaida '17763 LTSC 2019 -> abort limpo exit 2'

# Sem privilégio administrativo -> exit 3
$mNoAdmin = New-MockAmbiente -EditionID 'EnterpriseS' -Build 19044 -EhAdmin $false
$rNoAdmin = Invoke-PipelineMockado -Mock $mNoAdmin
Assert-Igual 3 $rNoAdmin.CodigoSaida 'Sem privilégio administrativo -> exit 3'

# Cenário 8: sem rede sem -Offline -> exit 4, zero mutações
$mNoNet = New-MockAmbiente -EditionID 'EnterpriseS' -Build 19044 -ComRede $false
$rNoNet = Invoke-PipelineMockado -Mock $mNoNet
Assert-Igual 4 $rNoNet.CodigoSaida 'Sem rede sem -Offline -> exit 4'
Assert-Igual 0 $mNoNet.Estado.Mutacoes 'Sem rede: zero mutações no sistema'

# -Offline com hash divergente -> exit 5, zero mutações
$mOffBad = New-MockAmbiente -EditionID 'EnterpriseS' -Build 19044 -ComRede $false -HashDivergente $true
$mOffBad.Estado.Diretorios['/tmp/off'] = $true
$mOffBad.Estado.Diretorios['/tmp/off/sxs'] = $true
$mOffBad.Estado.Arquivos['/tmp/off/manifest.json'] = '{}'
$mOffBad.Estado.Arquivos['/tmp/off/store/store-packages.json'] = '{"OsArch":"x64","Files":[]}'
$mOffBad.Estado.Arquivos['/tmp/off/store/Microsoft.DesktopAppInstaller_8wekyb3d8bbwe.xml'] = '<License/>'
$mOffBad.Estado.Arquivos['/tmp/off/runtimes/VisualCppRedist_AIO_x86_x64.exe'] = 'bad'
$mOffBad.Estado.Arquivos['/tmp/off/runtimes/directx_Jun2010_redist.exe'] = 'bad'
$rOffBad = Invoke-PipelineMockado -Mock $mOffBad -OpcoesExtras @{ Offline = $true; Source = '/tmp/off' }
Assert-Igual 5 $rOffBad.CodigoSaida '-Offline com SHA-256 divergente -> exit 5'
Assert-Igual 0 $mOffBad.Estado.Mutacoes '-Offline com SHA-256 divergente: zero mutações'

# -DryRun -> zero mutações
$mDry = New-MockAmbiente -EditionID 'EnterpriseS' -Build 19044
$rDry = Invoke-PipelineMockado -Mock $mDry -OpcoesExtras @{ DryRun = $true }
Assert-Igual 0 $rDry.CodigoSaida '-DryRun fluxo completo retorna exit 0'
Assert-Igual 0 $mDry.Estado.Mutacoes '-DryRun realiza ZERO mutações'

# A1: Proteção do Sistema desativada -> WARN e segue (exit 0)
$mA1 = New-MockAmbiente -EditionID 'EnterpriseS' -Build 19044 -SystemRestoreDesativado $true
$rA1 = Invoke-PipelineMockado -Mock $mA1
Assert-Igual 0 $rA1.CodigoSaida 'A1: Proteção do Sistema desativada reporta WARN e segue (exit 0)'
Assert-Verdadeiro ((@($rA1.Estado.AvisosPendentes | Where-Object { $_ -match 'A1:' }).Count) -eq 1) 'A1: aviso registrado em AvisosPendentes'

# Reparo condicional GamingServices sob SYSTEM (7.3)
$mGs = New-MockAmbiente -EditionID 'EnterpriseS' -Build 19044 -StoreInicial $true -GamingServicesQuebrado $true
$rGs = Invoke-PipelineMockado -Mock $mGs -Fases @('F0', 'F3')
Assert-Igual 1 $mGs.Estado.LimpezaSystemChamada '7.3: reparo GamingServices escalou para contexto SYSTEM ao encontrar chave bloqueada'
Assert-Igual 0 $rGs.CodigoSaida '7.3: GamingServices reparado e verificado -> exit 0'

# Políticas: sem flag -> exit 6; com -AllowPolicyOverride -> aplica e restaura
$mPol = New-MockAmbiente -EditionID 'EnterpriseS' -Build 19044 -UseWUServer $true
$rPol = Invoke-PipelineMockado -Mock $mPol
Assert-Igual 6 $rPol.CodigoSaida 'UseWUServer=1 sem -AllowPolicyOverride -> exit 6'
Assert-Igual 1 $mPol.Estado.Registro['HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU|UseWUServer'].Valor 'Política não alterada sem flag'

$mPolOv = New-MockAmbiente -EditionID 'EnterpriseS' -Build 19044 -UseWUServer $true
$rPolOv = Invoke-PipelineMockado -Mock $mPolOv -OpcoesExtras @{ AllowPolicyOverride = $true }
Assert-Igual 0 $rPolOv.CodigoSaida 'UseWUServer=1 com -AllowPolicyOverride -> exit 0'
$null = Restore-PoliticasBackup -Estado $rPolOv.Estado
Assert-Igual 1 $mPolOv.Estado.Registro['HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU|UseWUServer'].Valor 'Restore-PoliticasBackup restaurou UseWUServer=1'

# HEVC: nunca automatiza compra de 9NMZLZ57R3T7; fallback opt-in instala LAVFilters + Icaros
$mCodec = New-MockAmbiente -EditionID 'EnterpriseS' -Build 19044 -SistemasProntos $true
$rCodec = Invoke-PipelineMockado -Mock $mCodec -OpcoesExtras @{ EnableCodecFallback = $true } -Fases @('F0', 'F4')
Assert-Verdadeiro ($mCodec.Estado.WingetInstallChamadas -notcontains '9NMZLZ57R3T7') 'HEVC pago (9NMZLZ57R3T7) nunca é comprado/instalado'
Assert-Verdadeiro ($mCodec.Estado.Registro.ContainsKey('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\LAVFilters_is1|DisplayName')) '-EnableCodecFallback instala LAVFilters'
Assert-Verdadeiro ($mCodec.Estado.Registro.ContainsKey('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Icaros_is1|DisplayName')) '-EnableCodecFallback instala Icaros'

# Fallback winget msstore (quando FE3 falha) retorna exit 10 (ParcialAviso / Provisioned=false)
$mWg = New-MockAmbiente -EditionID 'EnterpriseS' -Build 19044 -SistemasProntos $false
$mWg.Estado.ForcarFallbackWinget = $true
$rWg = Invoke-PipelineMockado -Mock $mWg -Fases @('F0', 'F1', 'F5')
Assert-Igual 10 $rWg.CodigoSaida 'Fallback winget msstore (Provisioned=false) retorna exit 10'

# Pré-requisito F1 falhando impede F2-F5
$mF1Fail = New-MockAmbiente -EditionID 'EnterpriseS' -Build 19044
$mF1Fail.Estado.ForcarFallbackWinget = $true
$mF1Fail.Provedor.InvokeComandoExterno = {
    param([string]$Arquivo, [string[]]$Argumentos, [int]$TimeoutSegundos = 600)
    if ($Arquivo -eq 'winget.exe') { return [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = 'Falha simulada F1 0x80073CF9' } }
    return [pscustomobject]@{ ExitCode = 0; StdOut = ''; StdErr = '' }
}
$rF1Fail = Invoke-PipelineMockado -Mock $mF1Fail
Assert-Igual 7 $rF1Fail.CodigoSaida 'Falha em F1 retorna exit 7'
Assert-Verdadeiro ((@($rF1Fail.Resultados | Where-Object { $_.Fase -in @('F2', 'F3', 'F4') }).Count) -eq 0) 'Falha em F1 impede execução de F2-F4'

# ==============================================================================
# Resumo Final
# ==============================================================================
Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "PASSOU: $script:TotalPassou | FALHAS: $script:TotalFalhou" -ForegroundColor $(if ($script:TotalFalhou -eq 0) { 'Green' } else { 'Red' })
if ($script:TotalFalhou -gt 0) {
    Write-Host "Detalhes das falhas:" -ForegroundColor Red
    foreach ($fl in $script:ListaFalhas) {
        Write-Host "  - $fl" -ForegroundColor Red
    }
    exit 1
}
exit 0
