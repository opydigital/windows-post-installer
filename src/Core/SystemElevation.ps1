#Requires -Version 5.1
<#
.SYNOPSIS
    Verificação de privilégios e elevação efêmera para NT AUTHORITY\SYSTEM (lacuna 7.3).
.DESCRIPTION
    As chaves HKLM:\SYSTEM\CurrentControlSet\Services\GamingServices e GamingServicesNet
    frequentemente pertencem a SYSTEM ou TrustedInstaller. Este módulo tenta primeiro a
    remoção limpa e, se bloqueado por ACL, executa um script temporário protegido via ACL
    em Tarefa Agendada efêmera sob NT AUTHORITY\SYSTEM (sem binários de terceiros).
#>

function Test-PrivilegioAdmin {
    [CmdletBinding()]
    param()
    $prov = Get-ProvedorSistema
    return [bool](& $prov.TestAdmin)
}

function Test-ContaSystem {
    [CmdletBinding()]
    param()
    $prov = Get-ProvedorSistema
    return [bool](& $prov.TestSystem)
}

function Test-SessaoZero {
    [CmdletBinding()]
    param()
    $prov = Get-ProvedorSistema
    return ([int](& $prov.GetSessionId) -eq 0)
}

function Invoke-LimpezaChavesComoSystemReal {
    <#
    .SYNOPSIS
        Executa a limpeza das chaves de serviço GamingServices sob NT AUTHORITY\SYSTEM.
    .DESCRIPTION
        Cria uma tarefa agendada efêmera com ACL restrita (SYSTEM + Administrators), habilita
        SeTakeOwnershipPrivilege/SeRestorePrivilege via advapi32.dll se necessário para
        chaves de propriedade de TrustedInstaller, executa sc.exe delete + remoção de chave e
        remove tanto a tarefa quanto os arquivos temporários no bloco finally.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Chaves,

        [Parameter(Mandatory = $false)]
        [int]$TimeoutSegundos = 120
    )

    $id = [guid]::NewGuid().ToString('N')
    $nomeTarefa = "WPI_CleanGamingServices_$id"
    $progData = if ($env:ProgramData) { $env:ProgramData } else { [System.IO.Path]::GetTempPath() }
    $pastaTemp = [System.IO.Path]::Combine($progData, 'WindowsPostInstaller', "tmp-sys-$id")
    $scriptPath = [System.IO.Path]::Combine($pastaTemp, 'limpar-chaves.ps1')
    $logPath = [System.IO.Path]::Combine($pastaTemp, 'resultado.json')

    $null = New-Item -ItemType Directory -Path $pastaTemp -Force

    try {
        # Restringe ACL do diretório temporário apenas a SYSTEM e BUILTIN\Administrators
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        $regraSystem = New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')),
            'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'
        )
        $regraAdmins = New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')),
            'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'
        )
        $acl.AddAccessRule($regraSystem)
        $acl.AddAccessRule($regraAdmins)
        Set-Acl -LiteralPath $pastaTemp -AclObject $acl -ErrorAction Stop

        $chavesLiteral = ($Chaves | ForEach-Object { "'" + ($_ -replace "'", "''") + "'" }) -join ', '
        $logLiteral = $logPath -replace "'", "''"

        $conteudoScript = @"
`$ErrorActionPreference = 'Stop'
`$chavesAlvo = @($chavesLiteral)
`$logAlvo = '$logLiteral'
`$reinicioNecessario = `$false
`$erros = @()
`$removidas = @()

function Enable-PrivilegioWin32([string]`$Nome) {
    `$def = @'
using System;
using System.Runtime.InteropServices;
public class TokenPrivHelper {
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    public static extern bool AdjustTokenPrivileges(IntPtr htok, bool disall, ref TokPriv1Luid newst, int len, IntPtr prev, IntPtr relen);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    public static extern bool OpenProcessToken(IntPtr h, int acc, ref IntPtr phtok);
    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool LookupPrivilegeValue(string host, string name, ref long pluid);
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    public struct TokPriv1Luid { public int Count; public long Luid; public int Attr; }
    public static bool Enable(string privilege) {
        IntPtr hproc = System.Diagnostics.Process.GetCurrentProcess().Handle;
        IntPtr htok = IntPtr.Zero;
        if (!OpenProcessToken(hproc, 0x0028, ref htok)) return false;
        TokPriv1Luid tp = new TokPriv1Luid();
        tp.Count = 1;
        tp.Luid = 0;
        tp.Attr = 0x00000002;
        if (!LookupPrivilegeValue(null, privilege, ref tp.Luid)) return false;
        return AdjustTokenPrivileges(htok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
    }
}
'@
    if (-not ('TokenPrivHelper' -as [type])) {
        Add-Type -TypeDefinition `$def -Language CSharp
    }
    return [TokenPrivHelper]::Enable(`$Nome)
}

`$null = Enable-PrivilegioWin32 'SeTakeOwnershipPrivilege'
`$null = Enable-PrivilegioWin32 'SeRestorePrivilege'

foreach (`$subChave in `$chavesAlvo) {
    `$nomeSvc = Split-Path -Path `$subChave -Leaf
    `$scOut = & sc.exe delete `$nomeSvc 2>&1
    if (`$LASTEXITCODE -eq 1072) {
        `$reinicioNecessario = `$true
        `$erros += "Serviço `$nomeSvc marcado para exclusão (Win32 1072); reinício obrigatório."
    }

    `$caminhoReg = `$subChave -replace '^HKLM:\\\\', ''
    `$existe = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(`$caminhoReg, `$false)
    if (-not `$existe) {
        `$removidas += `$subChave
        continue
    }
    `$existe.Dispose()

    try {
        [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree(`$caminhoReg, `$false)
        `$removidas += `$subChave
    }
    catch {
        try {
            # Toma posse da chave (ex.: quando pertence a NT SERVICE\TrustedInstaller)
            `$keyOwner = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
                `$caminhoReg,
                [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
                [System.Security.AccessControl.RegistryRights]::TakeOwnership
            )
            if (`$keyOwner) {
                `$sec = New-Object System.Security.AccessControl.RegistrySecurity
                `$sidSystem = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
                `$sec.SetOwner(`$sidSystem)
                `$keyOwner.SetAccessControl(`$sec)
                `$keyOwner.Dispose()
            }
            `$keyAcl = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
                `$caminhoReg,
                [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
                [System.Security.AccessControl.RegistryRights]::ChangePermissions
            )
            if (`$keyAcl) {
                `$sec = `$keyAcl.GetAccessControl()
                `$regra = New-Object System.Security.AccessControl.RegistryAccessRule(
                    (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')),
                    'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'
                )
                `$sec.SetAccessRule(`$regra)
                `$keyAcl.SetAccessControl(`$sec)
                `$keyAcl.Dispose()
            }
            [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKeyTree(`$caminhoReg, `$false)
            `$removidas += `$subChave
        }
        catch {
            `$erros += "Falha ao remover `$subChave mesmo como SYSTEM: `$(`$_.Exception.Message)"
        }
    }
}

`$res = @{
    Sucesso            = (`$erros.Count -eq 0)
    ReinicioNecessario = `$reinicioNecessario
    Removidas          = `$removidas
    Erros              = `$erros
}
[System.IO.File]::WriteAllText(`$logAlvo, (`$res | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding(`$false)))
"@

        $encBom = New-Object System.Text.UTF8Encoding($true)
        [System.IO.File]::WriteAllText($scriptPath, $conteudoScript, $encBom)

        $trCmd = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$scriptPath`""
        $resCreate = Invoke-ComandoInterno -Arquivo 'schtasks.exe' -Argumentos @('/Create', '/F', '/TN', $nomeTarefa, '/SC', 'ONCE', '/ST', '00:00', '/RU', 'SYSTEM', '/RL', 'HIGHEST', '/TR', $trCmd) -TimeoutSegundos 30
        if ($resCreate.ExitCode -ne 0) {
            return [pscustomobject]@{
                Sucesso            = $false
                ExitCode           = $resCreate.ExitCode
                HResult            = '0x80070005'
                ReinicioNecessario = $false
                Detalhes           = "Falha ao criar tarefa agendada SYSTEM: $($resCreate.StdErr) $($resCreate.StdOut)".Trim()
            }
        }

        $resRun = Invoke-ComandoInterno -Arquivo 'schtasks.exe' -Argumentos @('/Run', '/TN', $nomeTarefa) -TimeoutSegundos 30
        if ($resRun.ExitCode -ne 0) {
            return [pscustomobject]@{
                Sucesso            = $false
                ExitCode           = $resRun.ExitCode
                HResult            = ''
                ReinicioNecessario = $false
                Detalhes           = "Falha ao disparar tarefa agendada SYSTEM: $($resRun.StdErr) $($resRun.StdOut)".Trim()
            }
        }

        $limite = (Get-Date).AddSeconds($TimeoutSegundos)
        while ((Get-Date) -lt $limite) {
            if (Test-Path -LiteralPath $logPath -PathType Leaf) {
                break
            }
            Start-Sleep -Milliseconds 500
        }

        if (-not (Test-Path -LiteralPath $logPath -PathType Leaf)) {
            return [pscustomobject]@{
                Sucesso            = $false
                ExitCode           = -1
                HResult            = ''
                ReinicioNecessario = $false
                Detalhes           = "Timeout (${TimeoutSegundos}s) aguardando resultado da limpeza SYSTEM."
            }
        }

        $resultado = ([System.IO.File]::ReadAllText($logPath, [System.Text.Encoding]::UTF8)) | ConvertFrom-Json
        $det = if ($resultado.Erros -and @($resultado.Erros).Count -gt 0) {
            (@($resultado.Erros) -join '; ')
        }
        else {
            "Chaves processadas como SYSTEM: $(@($resultado.Removidas) -join ', ')"
        }

        return [pscustomobject]@{
            Sucesso            = [bool]$resultado.Sucesso
            ExitCode           = if ($resultado.Sucesso) { 0 } else { 7 }
            HResult            = if ($resultado.ReinicioNecessario) { '0x80070430' } else { '' }
            ReinicioNecessario = [bool]$resultado.ReinicioNecessario
            Detalhes           = $det
        }
    }
    finally {
        try {
            $null = Invoke-ComandoInterno -Arquivo 'schtasks.exe' -Argumentos @('/Delete', '/F', '/TN', $nomeTarefa) -TimeoutSegundos 20
        }
        catch {
            Write-Verbose "Falha ao excluir tarefa efêmera ${nomeTarefa}: $($_.Exception.Message)"
        }
        if (Test-Path -LiteralPath $pastaTemp) {
            try {
                Remove-Item -LiteralPath $pastaTemp -Recurse -Force -ErrorAction Stop
            }
            catch {
                Write-Verbose "Falha ao limpar diretório temporário ${pastaTemp}: $($_.Exception.Message)"
            }
        }
    }
}

function Invoke-LimpezaChavesGamingServicesComoSystem {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string[]]$Chaves = @(
            'HKLM:\SYSTEM\CurrentControlSet\Services\GamingServices',
            'HKLM:\SYSTEM\CurrentControlSet\Services\GamingServicesNet'
        ),

        [Parameter(Mandatory = $false)]
        [int]$TimeoutSegundos = 120
    )

    $prov = Get-ProvedorSistema
    # 1. Tentativa direta primeiro (evita elevação SYSTEM quando a ACL já permite)
    $chavesRestantes = @()
    foreach ($chave in $Chaves) {
        if (-not (& $prov.TestRegistroChaveExiste -Caminho $chave)) {
            continue
        }
        try {
            & $prov.RemoveRegistroChave -Caminho $chave
        }
        catch {
            $chavesRestantes += $chave
            Write-LogEstruturado -Nivel 'WARN' -Fase 'F3' -Etapa 'ReparoGamingServices' `
                -Mensagem "Remoção direta de $chave bloqueada ($($_.Exception.Message)); escalando para contexto SYSTEM." `
                -HResult (Get-HResultDeErro -Erro $_)
        }
    }

    if ($chavesRestantes.Count -eq 0) {
        return [pscustomobject]@{
            Sucesso            = $true
            ExitCode           = 0
            HResult            = ''
            ReinicioNecessario = $false
            Detalhes           = 'Chaves GamingServices removidas diretamente ou já ausentes.'
        }
    }

    # 2. Escalonamento para NT AUTHORITY\SYSTEM via tarefa efêmera (lacuna 7.3)
    return (& $prov.InvokeLimpezaSystemGamingServices -Chaves $chavesRestantes -TimeoutSegundos $TimeoutSegundos)
}
