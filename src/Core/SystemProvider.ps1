#Requires -Version 5.1
<#
.SYNOPSIS
    Windows OS operations provider (injectable for isolated unit tests).
.DESCRIPTION
    Isolates all calls to Registry, AppX, DISM, Services, Scheduled Tasks, Event Log,
    Authenticode, and network to enable cross-platform unit tests while keeping
    nativa em Windows PowerShell 5.1.
#>

function Split-CaminhoRegistro {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Caminho
    )

    $limpo = $Caminho -replace '^Registry::', ''
    if ($limpo -match '^(HKLM|HKEY_LOCAL_MACHINE):?\\(.*)$') {
        return [pscustomobject]@{
            Hive   = [Microsoft.Win32.Registry]::LocalMachine
            SubKey = $Matches[2]
        }
    }
    if ($limpo -match '^(HKCU|HKEY_CURRENT_USER):?\\(.*)$') {
        return [pscustomobject]@{
            Hive   = [Microsoft.Win32.Registry]::CurrentUser
            SubKey = $Matches[2]
        }
    }
    throw "Unsupported registry hive: $Caminho"
}

function Convert-VersaoSegura {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [string]$Texto
    )

    if ([string]::IsNullOrWhiteSpace($Texto)) {
        return $null
    }
    $v = $null
    if ([System.Version]::TryParse($Texto.Trim(), [ref]$v)) {
        return $v
    }
    return $null
}

function Enable-TlsSeguro {
    try {
        # Bitwise OR with TLS 1.2 (3072) and safe attempt for TLS 1.3 (12288) on supported builds
        $protocolo = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072
        if ([Enum]::IsDefined([System.Net.SecurityProtocolType], 12288)) {
            $protocolo = $protocolo -bor 12288
        }
        [System.Net.ServicePointManager]::SecurityProtocol = $protocolo
    }
    catch {
        Write-Verbose "Unable to adjust TLS SecurityProtocol: $($_.Exception.Message)"
    }
}

function New-ProvedorSistemaPadrao {
    [CmdletBinding()]
    param()

    return @{
        TestPlataformaWindows = {
            if ($PSVersionTable.PSVersion.Major -le 5) {
                return $true
            }
            return ($env:OS -eq 'Windows_NT')
        }

        GetProgramDataPath = {
            if ($env:ProgramData) {
                return $env:ProgramData
            }
            return [System.IO.Path]::GetTempPath()
        }

        GetTempPath = {
            return [System.IO.Path]::GetTempPath()
        }

        GetWindowsDir = {
            if ($env:SystemRoot) {
                return $env:SystemRoot
            }
            if ($env:windir) {
                return $env:windir
            }
            return 'C:\Windows'
        }

        GetSystemDrive = {
            if ($env:SystemDrive) {
                return ($env:SystemDrive.TrimEnd('\') + '\')
            }
            return 'C:\'
        }

        GetAmbienteTimeUtc = {
            return [System.DateTime]::UtcNow
        }

        GetArquiteturaSO = {
            $arch = $env:PROCESSOR_ARCHITEW6432
            if ([string]::IsNullOrWhiteSpace($arch)) {
                $arch = $env:PROCESSOR_ARCHITECTURE
            }
            if ([string]::IsNullOrWhiteSpace($arch)) {
                return 'x64'
            }
            switch ($arch.ToUpperInvariant()) {
                'ARM64' { return 'arm64' }
                'AMD64' { return 'x64' }
                'X86'   { return 'x86' }
                default { return $arch.ToLowerInvariant() }
            }
        }

        TestAdmin = {
            $identidade = [System.Security.Principal.WindowsIdentity]::GetCurrent()
            $principal = New-Object System.Security.Principal.WindowsPrincipal($identidade)
            return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        }

        TestSystem = {
            $identidade = [System.Security.Principal.WindowsIdentity]::GetCurrent()
            return ($identidade.User.Value -eq 'S-1-5-18')
        }

        GetSessionId = {
            return [System.Diagnostics.Process]::GetCurrentProcess().SessionId
        }

        GetUsuarioAtual = {
            try {
                if ($PSVersionTable.PSVersion.Major -le 5 -or $env:OS -eq 'Windows_NT') {
                    return [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
                }
            }
            catch {
                Write-Verbose "Falling back to environment variables in GetUsuarioAtual: $($_.Exception.Message)"
            }
            $dom = if ($env:USERDOMAIN) { $env:USERDOMAIN } else { 'LOCAL' }
            $usr = if ($env:USERNAME) { $env:USERNAME } elseif ($env:USER) { $env:USER } else { 'unknown' }
            return "$dom\$usr"
        }

        SetAclDiretorioPipeline = {
            param([string]$Caminho)
            if (-not (Test-Path -LiteralPath $Caminho)) {
                $null = New-Item -ItemType Directory -Path $Caminho -Force
            }
            $acl = New-Object System.Security.AccessControl.DirectorySecurity
            $acl.SetAccessRuleProtection($true, $false)
            $sidSystem = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
            $sidAdmins = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
            $sidUsers  = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidSystem, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidAdmins, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sidUsers, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
            Set-Acl -LiteralPath $Caminho -AclObject $acl -ErrorAction Stop
        }

        RemoveMotwArquivo = {
            param([string]$Path)
            if ($PSVersionTable.PSVersion.Major -le 5 -or $env:OS -eq 'Windows_NT') {
                Unblock-File -LiteralPath $Path -ErrorAction Stop
            }
        }

        TestDominio = {
            try {
                $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
                return [bool]$cs.PartOfDomain
            }
            catch {
                Write-Verbose "Unable to query domain membership: $($_.Exception.Message)"
                return $false
            }
        }

        GetRegistroValor = {
            param([string]$Caminho, [string]$Nome)
            $partes = Split-CaminhoRegistro -Caminho $Caminho
            $chave = $partes.Hive.OpenSubKey($partes.SubKey, $false)
            if (-not $chave) {
                return $null
            }
            try {
                $existeNome = $false
                foreach ($vn in $chave.GetValueNames()) {
                    if ($vn -eq $Nome) {
                        $existeNome = $true
                        break
                    }
                }
                if (-not $existeNome) {
                    return $null
                }
                return [pscustomobject]@{
                    Existe = $true
                    Valor  = $chave.GetValue($Nome, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    Tipo   = [string]$chave.GetValueKind($Nome)
                }
            }
            finally {
                $chave.Dispose()
            }
        }

        TestRegistroChaveExiste = {
            param([string]$Caminho)
            $partes = Split-CaminhoRegistro -Caminho $Caminho
            $chave = $partes.Hive.OpenSubKey($partes.SubKey, $false)
            if (-not $chave) {
                return $false
            }
            $chave.Dispose()
            return $true
        }

        SetRegistroValor = {
            param([string]$Caminho, [string]$Nome, $Valor, [string]$Tipo = 'DWord')
            $partes = Split-CaminhoRegistro -Caminho $Caminho
            $chave = $partes.Hive.CreateSubKey($partes.SubKey, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree)
            if (-not $chave) {
                throw "Unable to open or create registry key: $Caminho"
            }
            try {
                $kind = [Microsoft.Win32.RegistryValueKind]::$Tipo
                $chave.SetValue($Nome, $Valor, $kind)
            }
            finally {
                $chave.Dispose()
            }
        }

        RemoveRegistroChave = {
            param([string]$Caminho)
            $partes = Split-CaminhoRegistro -Caminho $Caminho
            $partes.Hive.DeleteSubKeyTree($partes.SubKey, $false)
        }

        GetServicoStatus = {
            param([string]$Nome)
            # Read Start directly from the registry because protected services (e.g., ClipSVC) may not appear in Get-Service
            $startVal = $null
            $partes = Split-CaminhoRegistro -Caminho "HKLM:\SYSTEM\CurrentControlSet\Services\$Nome"
            $chave = $partes.Hive.OpenSubKey($partes.SubKey, $false)
            if ($chave) {
                try {
                    $raw = $chave.GetValue('Start')
                    if ($null -ne $raw) {
                        $startVal = [int]$raw
                    }
                }
                finally {
                    $chave.Dispose()
                }
            }

            $svc = Get-Service -Name $Nome -ErrorAction SilentlyContinue
            if ($null -eq $startVal -and $null -eq $svc) {
                return [pscustomobject]@{
                    Nome       = $Nome
                    Existe     = $false
                    Status     = 'Missing'
                    StartType  = 'Missing'
                    StartValue = $null
                }
            }

            $startTipoTexto = switch ($startVal) {
                2 { 'Automatic' }
                3 { 'Manual' }
                4 { 'Disabled' }
                default {
                    if ($svc) { [string]$svc.StartType } else { 'Unknown' }
                }
            }

            $statusTexto = if ($svc) { [string]$svc.Status } else { 'Unknown' }
            return [pscustomobject]@{
                Nome       = $Nome
                Existe     = $true
                Status     = $statusTexto
                StartType  = $startTipoTexto
                StartValue = $startVal
            }
        }

        SetServicoManual = {
            param([string]$Nome)
            try {
                Set-Service -Name $Nome -StartupType Manual -ErrorAction Stop
                return [pscustomobject]@{
                    AplicavelAgora = $true
                    ViaRegistro    = $false
                    Mensagem       = "Service $Nome configured to Manual via SCM."
                }
            }
            catch {
                # AppXSvc, ClipSVC, and DoSvc refuse SCM changes even for Administrators;
                # write Start=3 in the registry so it takes effect after reboot.
                $chave = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SYSTEM\CurrentControlSet\Services\$Nome", $true)
                if (-not $chave) {
                    throw
                }
                try {
                    $chave.SetValue('Start', 3, [Microsoft.Win32.RegistryValueKind]::DWord)
                }
                finally {
                    $chave.Dispose()
                }
                return [pscustomobject]@{
                    AplicavelAgora = $false
                    ViaRegistro    = $true
                    Mensagem       = "SCM denied change to $Nome; Start=3 written to registry (effective after reboot)."
                }
            }
        }

        StartServico = {
            param([string]$Nome)
            Start-Service -Name $Nome -ErrorAction Stop
        }

        StopServico = {
            param([string]$Nome)
            Stop-Service -Name $Nome -Force -ErrorAction Stop
        }

        GetProcessosPorNome = {
            param([string[]]$Nomes)
            $resultado = @()
            foreach ($n in $Nomes) {
                $procs = Get-Process -Name $n -ErrorAction SilentlyContinue
                if ($procs) {
                    $resultado += @($procs)
                }
            }
            return $resultado
        }

        StopProcesso = {
            param([int]$Id, [string]$Nome)
            if ($Id -gt 0) {
                Stop-Process -Id $Id -Force -ErrorAction Stop
            }
            elseif ($Nome) {
                Stop-Process -Name $Nome -Force -ErrorAction Stop
            }
        }

        GetAppxAllUsers = {
            param([string]$Nome)
            $itens = @(Get-AppxPackage -AllUsers -Name $Nome -ErrorAction Stop)
            return @($itens | ForEach-Object {
                [pscustomobject]@{
                    Name              = $_.Name
                    PackageFullName   = $_.PackageFullName
                    PackageFamilyName = $_.PackageFamilyName
                    Version           = [string]$_.Version
                    Architecture      = [string]$_.Architecture
                    Status            = [string]$_.Status
                    InstallLocation   = [string]$_.InstallLocation
                    PublisherId       = [string]$_.PublisherId
                }
            })
        }

        GetAppxUsuarioAtual = {
            param([string]$Nome)
            $itens = @(Get-AppxPackage -Name $Nome -ErrorAction Stop)
            return @($itens | ForEach-Object {
                [pscustomobject]@{
                    Name              = $_.Name
                    PackageFullName   = $_.PackageFullName
                    PackageFamilyName = $_.PackageFamilyName
                    Version           = [string]$_.Version
                    Architecture      = [string]$_.Architecture
                    Status            = [string]$_.Status
                    InstallLocation   = [string]$_.InstallLocation
                    PublisherId       = [string]$_.PublisherId
                }
            })
        }

        GetAppxProvisioned = {
            $itens = @(Get-AppxProvisionedPackage -Online -ErrorAction Stop)
            return @($itens | ForEach-Object {
                [pscustomobject]@{
                    DisplayName = $_.DisplayName
                    PackageName = $_.PackageName
                    Version     = [string]$_.Version
                }
            })
        }

        AddAppxPackage = {
            param(
                [string]$Path,
                [switch]$Register,
                [switch]$RegisterByFamilyName,
                [string]$MainPackage,
                [switch]$ForceTargetApplicationShutdown,
                [switch]$ForceUpdateFromAnyVersion,
                [switch]$DisableDevelopmentMode,
                [string[]]$DependencyPath
            )
            $params = @{}
            if ($RegisterByFamilyName) {
                $params['RegisterByFamilyName'] = $true
                $params['MainPackage'] = $MainPackage
            }
            else {
                $params['Path'] = $Path
                if ($Register) { $params['Register'] = $true }
                if ($DisableDevelopmentMode) { $params['DisableDevelopmentMode'] = $true }
                if ($DependencyPath -and $DependencyPath.Count -gt 0) {
                    $params['DependencyPath'] = $DependencyPath
                }
            }
            if ($ForceTargetApplicationShutdown) { $params['ForceTargetApplicationShutdown'] = $true }
            if ($ForceUpdateFromAnyVersion) { $params['ForceUpdateFromAnyVersion'] = $true }
            $params['ErrorAction'] = 'Stop'
            Add-AppxPackage @params
        }

        AddAppxProvisioned = {
            param(
                [string]$PackagePath,
                [string]$LicensePath,
                [switch]$SkipLicense,
                [string]$Regions,
                [string[]]$DependencyPackagePath
            )
            $params = @{
                Online      = $true
                PackagePath = $PackagePath
                ErrorAction = 'Stop'
            }
            if ($LicensePath) {
                $params['LicensePath'] = $LicensePath
                if ($Regions) {
                    $params['Regions'] = $Regions
                }
                else {
                    $params['Regions'] = 'all'
                }
            }
            elseif ($SkipLicense) {
                $params['SkipLicense'] = $true
            }
            if ($DependencyPackagePath -and $DependencyPackagePath.Count -gt 0) {
                $params['DependencyPackagePath'] = $DependencyPackagePath
            }
            Add-AppxProvisionedPackage @params | Out-Null
        }

        RemoveAppxPackage = {
            param([string]$PackageFullName, [switch]$AllUsers)
            if ($AllUsers) {
                Remove-AppxPackage -Package $PackageFullName -AllUsers -ErrorAction Stop
            }
            else {
                Remove-AppxPackage -Package $PackageFullName -ErrorAction Stop
            }
        }

        RemoveAppxProvisioned = {
            param([string]$PackageName)
            Remove-AppxProvisionedPackage -Online -PackageName $PackageName -ErrorAction Stop | Out-Null
        }

        GetEspacoLivreBytes = {
            param([string]$Caminho)
            $raiz = [System.IO.Path]::GetPathRoot($Caminho)
            if ([string]::IsNullOrWhiteSpace($raiz)) {
                $raiz = $Caminho
            }
            $driveInfo = New-Object System.IO.DriveInfo($raiz)
            return [long]$driveInfo.AvailableFreeSpace
        }

        GetCabecalhoDateHttp = {
            param([string]$Uri)
            Enable-TlsSeguro
            $resp = $null
            try {
                $req = [System.Net.HttpWebRequest][System.Net.WebRequest]::Create($Uri)
                $req.Method = 'HEAD'
                $req.Timeout = 15000
                $req.AllowAutoRedirect = $false
                try {
                    $resp = $req.GetResponse()
                }
                catch {
                    $webEx = $_.Exception
                    while ($webEx -and $webEx -isnot [System.Net.WebException]) {
                        $webEx = $webEx.InnerException
                    }
                    if (-not $webEx -or -not $webEx.Response) {
                        throw
                    }
                    $resp = $webEx.Response
                }
                $dateHeader = $resp.Headers['Date']
                if (-not $dateHeader) {
                    return $null
                }
                return [System.DateTime]::Parse(
                    $dateHeader,
                    [System.Globalization.CultureInfo]::InvariantCulture,
                    [System.Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal'
                )
            }
            finally {
                if ($resp) { $resp.Close() }
            }
        }

        TestEndpointHttp = {
            param([string]$Uri)
            Enable-TlsSeguro
            $resp = $null
            try {
                $req = [System.Net.HttpWebRequest][System.Net.WebRequest]::Create($Uri)
                $req.Method = 'HEAD'
                $req.Timeout = 15000
                $req.AllowAutoRedirect = $false
                try {
                    $resp = $req.GetResponse()
                }
                catch {
                    $webEx = $_.Exception
                    while ($webEx -and $webEx -isnot [System.Net.WebException]) {
                        $webEx = $webEx.InnerException
                    }
                    if (-not $webEx -or -not $webEx.Response) {
                        throw
                    }
                    $resp = $webEx.Response
                }
                $statusCode = [int]$resp.StatusCode
                if ($statusCode -eq 407) {
                    return [pscustomobject]@{ Alcancavel = $false; StatusCode = 407; Erro = 'Proxy requires authentication (HTTP 407).' }
                }
                return [pscustomobject]@{ Alcancavel = $true; StatusCode = $statusCode; Erro = $null }
            }
            catch {
                return [pscustomobject]@{ Alcancavel = $false; StatusCode = 0; Erro = $_.Exception.Message }
            }
            finally {
                if ($resp) { $resp.Close() }
            }
        }

        ResyncRelogio = {
            $res = Invoke-ComandoInterno -Arquivo 'w32tm.exe' -Argumentos @('/resync', '/force') -TimeoutSegundos 30
            return $res
        }

        NewPontoRestauracao = {
            param([string]$Descricao)
            Checkpoint-Computer -Description $Descricao -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop
        }

        GetOptionalFeature = {
            param([string]$FeatureName)
            $feat = Get-WindowsOptionalFeature -Online -FeatureName $FeatureName -ErrorAction Stop
            if (-not $feat) {
                return [pscustomobject]@{ Name = $FeatureName; State = 'Unknown' }
            }
            return [pscustomobject]@{ Name = $feat.FeatureName; State = [string]$feat.State }
        }

        EnableOptionalFeature = {
            param([string]$FeatureName, [string]$Source, [switch]$LimitAccess)
            $params = @{
                Online      = $true
                FeatureName = $FeatureName
                All         = $true
                NoRestart   = $true
                ErrorAction = 'Stop'
            }
            if ($Source) { $params['Source'] = $Source }
            if ($LimitAccess) { $params['LimitAccess'] = $true }
            $res = Enable-WindowsOptionalFeature @params
            $restart = [bool]($res -and $res.RestartNeeded)
            return [pscustomobject]@{
                ExitCode      = if ($restart) { 3010 } else { 0 }
                HResult       = if ($restart) { '0x00000BC2' } else { '0x00000000' }
                RestartNeeded = $restart
                Mensagem      = if ($restart) { 'Feature enabled; reboot required (3010).' } else { 'Feature enabled successfully.' }
            }
        }

        GetCapability = {
            param([string]$Name)
            $cap = Get-WindowsCapability -Online -Name $Name -ErrorAction Stop
            if (-not $cap) {
                return [pscustomobject]@{ Name = $Name; State = 'Unknown' }
            }
            return [pscustomobject]@{ Name = $cap.Name; State = [string]$cap.State }
        }

        AddCapability = {
            param([string]$Name, [string]$Source, [switch]$LimitAccess)
            $params = @{
                Online      = $true
                Name        = $Name
                ErrorAction = 'Stop'
            }
            if ($Source) { $params['Source'] = $Source }
            if ($LimitAccess) { $params['LimitAccess'] = $true }
            $res = Add-WindowsCapability @params
            $restart = [bool]($res -and $res.RestartNeeded)
            return [pscustomobject]@{
                ExitCode      = if ($restart) { 3010 } else { 0 }
                HResult       = if ($restart) { '0x00000BC2' } else { '0x00000000' }
                RestartNeeded = $restart
                Mensagem      = if ($restart) { 'Capability added; reboot required (3010).' } else { 'Capability added successfully.' }
            }
        }

        GetAssinaturaAuthenticode = {
            param([string]$Path)
            $sig = Get-AuthenticodeSignature -FilePath $Path -ErrorAction Stop
            $subject = ''
            if ($sig.SignerCertificate) {
                $subject = [string]$sig.SignerCertificate.Subject
            }
            return [pscustomobject]@{
                Status  = [string]$sig.Status
                Subject = $subject
            }
        }

        GetHashArquivoSha256 = {
            param([string]$Path)
            $stream = [System.IO.File]::OpenRead($Path)
            try {
                $sha = [System.Security.Cryptography.SHA256]::Create()
                try {
                    $bytes = $sha.ComputeHash($stream)
                    return ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
                }
                finally {
                    $sha.Dispose()
                }
            }
            finally {
                $stream.Dispose()
            }
        }

        TestArquivoExiste = {
            param([string]$Path)
            return (Test-Path -LiteralPath $Path -PathType Leaf)
        }

        TestDiretorioExiste = {
            param([string]$Path)
            return (Test-Path -LiteralPath $Path -PathType Container)
        }

        GetArquivosDiretorio = {
            param([string]$Path, [string]$Filter = '*', [switch]$Recurse)
            if ($Recurse) {
                return @(Get-ChildItem -LiteralPath $Path -File -Filter $Filter -Recurse -ErrorAction SilentlyContinue)
            }
            return @(Get-ChildItem -LiteralPath $Path -File -Filter $Filter -ErrorAction SilentlyContinue)
        }

        CopyArquivo = {
            param([string]$Origem, [string]$Destino)
            $dir = [System.IO.Path]::GetDirectoryName($Destino)
            if ($dir -and -not (Test-Path -LiteralPath $dir)) {
                $null = New-Item -ItemType Directory -Path $dir -Force
            }
            Copy-Item -LiteralPath $Origem -Destination $Destino -Force -ErrorAction Stop
        }

        RemoveArquivo = {
            param([string]$Path)
            if (Test-Path -LiteralPath $Path) {
                Remove-Item -LiteralPath $Path -Force -Recurse -ErrorAction Stop
            }
        }

        WriteArquivoTexto = {
            param([string]$Path, [string]$Conteudo, [switch]$ComBom)
            $dir = [System.IO.Path]::GetDirectoryName($Path)
            if ($dir -and -not (Test-Path -LiteralPath $dir)) {
                $null = New-Item -ItemType Directory -Path $dir -Force
            }
            $enc = New-Object System.Text.UTF8Encoding([bool]$ComBom)
            [System.IO.File]::WriteAllText($Path, $Conteudo, $enc)
        }

        ReadArquivoTexto = {
            param([string]$Path)
            return [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
        }

        InvokeDownloadArquivo = {
            param([string]$Uri, [string]$Destino, [int]$TimeoutSegundos = 300)
            Enable-TlsSeguro
            $dir = [System.IO.Path]::GetDirectoryName($Destino)
            if ($dir -and -not (Test-Path -LiteralPath $dir)) {
                $null = New-Item -ItemType Directory -Path $dir -Force
            }
            Invoke-WebRequest -Uri $Uri -OutFile $Destino -UseBasicParsing -TimeoutSec $TimeoutSegundos -ErrorAction Stop
        }

        InvokeHttpGet = {
            param([string]$Uri, [int]$TimeoutSegundos = 60)
            Enable-TlsSeguro
            $resp = Invoke-WebRequest -Uri $Uri -Method Get -UseBasicParsing -TimeoutSec $TimeoutSegundos -ErrorAction Stop
            return [string]$resp.Content
        }

        InvokeHttpPost = {
            param([string]$Uri, [string]$Body, [string]$ContentType, [int]$TimeoutSegundos = 120)
            Enable-TlsSeguro
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
            $resp = Invoke-WebRequest -Uri $Uri -Method Post -Body $bytes -ContentType $ContentType -UseBasicParsing -TimeoutSec $TimeoutSegundos -ErrorAction Stop
            return [string]$resp.Content
        }

        InvokeComandoExterno = {
            param([string]$Arquivo, [string[]]$Argumentos, [int]$TimeoutSegundos = 600)
            return Invoke-ComandoInterno -Arquivo $Arquivo -Argumentos $Argumentos -TimeoutSegundos $TimeoutSegundos
        }

        GetEventosAppX = {
            param([int]$Horas = 24)
            $inicio = (Get-Date).AddHours(-1 * $Horas)
            try {
                $filtro = @{
                    LogName   = 'Microsoft-Windows-AppXDeploymentServer/Operational'
                    Level     = @(1, 2, 3)
                    StartTime = $inicio
                }
                $evts = @(Get-WinEvent -FilterHashtable $filtro -MaxEvents 200 -ErrorAction Stop)
                return @($evts | ForEach-Object {
                    [pscustomobject]@{
                        TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o')
                        Id          = $_.Id
                        Level       = $_.LevelDisplayName
                        Message     = [string]$_.Message
                    }
                })
            }
            catch {
                # When no matching events exist in the window, Get-WinEvent throws "No events were found"
                if ($_.Exception.Message -match 'No events were found|Nenhum evento') {
                    return @()
                }
                throw
            }
        }

        RegisterTarefaRetomada = {
            param([string]$NomeTarefa, [string]$Comando, [string]$Argumentos, [string]$UsuarioAlvo = '')
            $acao = New-ScheduledTaskAction -Execute $Comando -Argument $Argumentos
            if ([string]::IsNullOrWhiteSpace($UsuarioAlvo)) {
                $UsuarioAlvo = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
            }
            $gatilho = New-ScheduledTaskTrigger -AtLogOn -User $UsuarioAlvo
            $principal = New-ScheduledTaskPrincipal -UserId $UsuarioAlvo -LogonType Interactive -RunLevel Highest
            $config = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
            Register-ScheduledTask -TaskName $NomeTarefa -Action $acao -Trigger $gatilho -Principal $principal -Settings $config -Force -ErrorAction Stop | Out-Null
            return [string](Export-ScheduledTask -TaskName $NomeTarefa -ErrorAction Stop)
        }

        GetTarefaRetomadaXml = {
            param([string]$NomeTarefa)
            $existe = Get-ScheduledTask -TaskName $NomeTarefa -ErrorAction SilentlyContinue
            if (-not $existe) {
                return ''
            }
            return [string](Export-ScheduledTask -TaskName $NomeTarefa -ErrorAction SilentlyContinue)
        }

        UnregisterTarefaRetomada = {
            param([string]$NomeTarefa)
            $existe = Get-ScheduledTask -TaskName $NomeTarefa -ErrorAction SilentlyContinue
            if ($existe) {
                Unregister-ScheduledTask -TaskName $NomeTarefa -Confirm:$false -ErrorAction Stop
            }
        }

        TestTarefaRetomadaExiste = {
            param([string]$NomeTarefa)
            $existe = Get-ScheduledTask -TaskName $NomeTarefa -ErrorAction SilentlyContinue
            return ($null -ne $existe)
        }

        SetRunOnceRetomada = {
            param([string]$NomeValor, [string]$Comando)
            $chave = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', $true)
            try {
                $chave.SetValue($NomeValor, $Comando, [Microsoft.Win32.RegistryValueKind]::String)
            }
            finally {
                $chave.Dispose()
            }
        }

        RemoveRunOnceRetomada = {
            param([string]$NomeValor)
            $chave = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', $true)
            if (-not $chave) {
                return
            }
            try {
                $chave.DeleteValue($NomeValor, $false)
            }
            finally {
                $chave.Dispose()
            }
        }

        InvokeReinicioSistema = {
            param([int]$AtrasoSegundos = 15, [string]$Motivo = 'LTSC Bootstrap: scheduled reboot gate.')
            $null = Invoke-ComandoInterno -Arquivo 'shutdown.exe' -Argumentos @('/r', '/t', [string]$AtrasoSegundos, '/c', $Motivo) -TimeoutSegundos 30
        }

        TestDllSistemaExiste = {
            param([string]$NomeDll)
            $winDir = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
            $sys32 = [System.IO.Path]::Combine($winDir, 'System32', $NomeDll)
            $wow64 = [System.IO.Path]::Combine($winDir, 'SysWOW64', $NomeDll)
            $temSys32 = Test-Path -LiteralPath $sys32 -PathType Leaf
            $temWow64 = if (Test-Path -LiteralPath ([System.IO.Path]::Combine($winDir, 'SysWOW64'))) {
                Test-Path -LiteralPath $wow64 -PathType Leaf
            }
            else {
                $true
            }
            return ($temSys32 -and $temWow64)
        }

        InvokeLimpezaSystemGamingServices = {
            param([string[]]$Chaves, [int]$TimeoutSegundos = 120)
            return Invoke-LimpezaChavesComoSystemReal -Chaves $Chaves -TimeoutSegundos $TimeoutSegundos
        }
    }
}

function Invoke-ComandoInterno {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Arquivo,

        [Parameter(Mandatory = $false)]
        [string[]]$Argumentos = @(),

        [Parameter(Mandatory = $false)]
        [int]$TimeoutSegundos = 600
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Arquivo
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    if ($Argumentos -and $Argumentos.Count -gt 0) {
        $escapados = @()
        foreach ($arg in $Argumentos) {
            if ($arg -match '[\s"]') {
                $escapados += ('"' + ($arg -replace '"', '\"') + '"')
            }
            else {
                $escapados += $arg
            }
        }
        $psi.Arguments = ($escapados -join ' ')
    }

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        $null = $proc.Start()
    }
    catch {
        # Executable missing (e.g. winget.exe on a clean LTSC image): report instead of throwing.
        return [pscustomobject]@{
            ExitCode = -2
            StdOut   = ''
            StdErr   = "Unable to start '$Arquivo': $($_.Exception.Message)"
        }
    }

    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()

    $finalizou = $proc.WaitForExit($TimeoutSegundos * 1000)
    if (-not $finalizou) {
        try {
            $proc.Kill()
        }
        catch {
            Write-Verbose "Failed to terminate process after timeout: $($_.Exception.Message)"
        }
        return [pscustomobject]@{
            ExitCode = -1
            StdOut   = ''
            StdErr   = "Timeout after ${TimeoutSegundos}s executing $Arquivo."
        }
    }

    $proc.WaitForExit()
    return [pscustomobject]@{
        ExitCode = $proc.ExitCode
        StdOut   = [string]$stdoutTask.Result
        StdErr   = [string]$stderrTask.Result
    }
}

$script:ProvedorSistema = New-ProvedorSistemaPadrao

function Get-ProvedorSistema {
    [CmdletBinding()]
    param()
    return $script:ProvedorSistema
}

function Set-ProvedorSistema {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Provedor
    )
    $script:ProvedorSistema = $Provedor
}

function Reset-ProvedorSistema {
    [CmdletBinding()]
    param()
    $script:ProvedorSistema = New-ProvedorSistemaPadrao
}
