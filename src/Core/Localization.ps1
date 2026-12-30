#Requires -Version 5.1
<#
.SYNOPSIS
    Runtime localization (en-US / pt-BR) and interactive operator language selection.
.DESCRIPTION
    All source code, identifiers, comments, and default log entries follow en-US.
    When started interactively without -Language, the operator chooses:
      [1] en-US (English)
      [2] pt-BR (Português)
#>

$script:CurrentLanguage = 'en-US'

$script:LocalizedStrings = @{
    'en-US' = @{
        'PromptHeader'           = 'Select language / Selecione o idioma:'
        'PromptOption1'          = '  [1] en-US (English)'
        'PromptOption2'          = '  [2] pt-BR (Português)'
        'PromptAsk'              = 'Choice [1-2] (default 1)'
        'PromptInvalid'          = 'Invalid option. Enter 1 for en-US or 2 for pt-BR.'
        'LanguageSelected'       = 'Selected language: {0}'
        'ExitCode_0'             = 'Completed'
        'ExitCode_1'             = 'Nothing to do (desired state already satisfied)'
        'ExitCode_2'             = 'Unsupported build or edition'
        'ExitCode_3'             = 'Missing administrator privileges'
        'ExitCode_4'             = 'Network or download failure'
        'ExitCode_5'             = 'Hash or signature mismatch'
        'ExitCode_6'             = 'Blocking service or policy'
        'ExitCode_7'             = 'AppX install/registration failure or fatal error with context'
        'ExitCode_8'             = 'DISM failure'
        'ExitCode_9'             = 'Reboot required; resume armed'
        'ExitCode_10'            = 'Partially completed; repair pending'
        'ExitCode_Unknown'       = 'Unknown exit code ({0})'
        'ErrFullLanguage'        = 'ERROR: PowerShell FullLanguage mode is required (policy/WDAC/AppLocker restriction detected).'
        'ErrResumeIntegrity'     = 'ERROR [C1]: Module integrity check failed during resume: {0}'
        'ErrResumeUserXml'       = 'ERROR [C1]: Resume validation failed: {0}'
        'WarnResumeWaitUser'     = 'WARNING [C1]: {0}'
        'BannerSummary'          = 'Windows LTSC Bootstrap finished | ExitCode={0} ({1}) | RunId={2}'
        'LabelLogPath'           = 'Log'
        'LabelStatePath'         = 'State'
        'LabelReportPath'        = 'Report'
        'LabelRebootArmed'       = 'A system reboot is required. Resume is armed for the initiating administrator account.'
        'LabelOfflineNote'       = 'Offline limits (A2): winget works offline via XML license; Store/Purchase App acquire licenses on first online access; Xbox sign-in and Game Pass require network access.'
        'LabelSigningHint'       = 'If a GPO (AllSigned) blocks unsigned scripts, sign all modules using tools\Sign-Modules.ps1.'
    }
    'pt-BR' = @{
        'PromptHeader'           = 'Select language / Selecione o idioma:'
        'PromptOption1'          = '  [1] en-US (English)'
        'PromptOption2'          = '  [2] pt-BR (Português)'
        'PromptAsk'              = 'Opção [1-2] (padrão 1)'
        'PromptInvalid'          = 'Opção inválida. Digite 1 para en-US ou 2 para pt-BR.'
        'LanguageSelected'       = 'Idioma selecionado: {0}'
        'ExitCode_0'             = 'Concluído'
        'ExitCode_1'             = 'Nada a fazer (estado já satisfeito)'
        'ExitCode_2'             = 'Build ou edição sem suporte'
        'ExitCode_3'             = 'Sem privilégio administrativo'
        'ExitCode_4'             = 'Falha de rede ou download'
        'ExitCode_5'             = 'Hash ou assinatura divergente'
        'ExitCode_6'             = 'Serviço ou política bloqueando'
        'ExitCode_7'             = 'Falha de instalação/registro AppX ou erro fatal com contexto'
        'ExitCode_8'             = 'Falha no DISM'
        'ExitCode_9'             = 'Reinício necessário; retomada armada'
        'ExitCode_10'            = 'Concluído parcialmente; reparo pendente'
        'ExitCode_Unknown'       = 'Código de saída desconhecido ({0})'
        'ErrFullLanguage'        = 'ERRO: o modo FullLanguage do PowerShell é obrigatório (restrição de política/WDAC/AppLocker detectada).'
        'ErrResumeIntegrity'     = 'ERRO [C1]: falha na verificação de integridade dos módulos na retomada: {0}'
        'ErrResumeUserXml'       = 'ERRO [C1]: falha na validação de retomada: {0}'
        'WarnResumeWaitUser'     = 'AVISO [C1]: {0}'
        'BannerSummary'          = 'Bootstrap Windows LTSC concluído | ExitCode={0} ({1}) | RunId={2}'
        'LabelLogPath'           = 'Log'
        'LabelStatePath'         = 'Estado'
        'LabelReportPath'        = 'Relatório'
        'LabelRebootArmed'       = 'Reinicialização necessária. A retomada está armada para a conta administradora iniciadora.'
        'LabelOfflineNote'       = 'Limites offline (A2): winget funciona offline via licença XML; Store/Purchase App adquirem licença no primeiro acesso online; login Xbox e Game Pass exigem rede.'
        'LabelSigningHint'       = 'Se uma GPO (AllSigned) bloquear scripts sem assinatura, assine os módulos com tools\Sign-Modules.ps1.'
    }
}

function Set-OperatorLanguage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('en-US', 'pt-BR')]
        [string]$Language
    )

    $script:CurrentLanguage = $Language
}

function Get-OperatorLanguage {
    [CmdletBinding()]
    param()

    return $script:CurrentLanguage
}

function Get-LocalizedText {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Key,

        [Parameter(Mandatory = $false)]
        [object[]]$Args = @(),

        [Parameter(Mandatory = $false)]
        [string]$Language = ''
    )

    $lang = if (-not [string]::IsNullOrWhiteSpace($Language) -and $script:LocalizedStrings.ContainsKey($Language)) {
        $Language
    }
    elseif ($script:LocalizedStrings.ContainsKey($script:CurrentLanguage)) {
        $script:CurrentLanguage
    }
    else {
        'en-US'
    }

    $table = $script:LocalizedStrings[$lang]
    $template = if ($table.ContainsKey($Key)) {
        [string]$table[$Key]
    }
    elseif ($script:LocalizedStrings['en-US'].ContainsKey($Key)) {
        [string]$script:LocalizedStrings['en-US'][$Key]
    }
    else {
        $Key
    }

    if ($Args -and $Args.Count -gt 0) {
        return ($template -f $Args)
    }
    return $template
}

function Select-OperatorLanguage {
    <#
    .SYNOPSIS
        Resolves the operator language (en-US or pt-BR) using explicit parameter,
        saved resume state, or an interactive [1]/[2] prompt.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [string]$ExplicitLanguage = '',

        [Parameter(Mandatory = $false)]
        [string]$SavedLanguage = '',

        [Parameter(Mandatory = $false)]
        [switch]$NonInteractive,

        [Parameter(Mandatory = $false)]
        [scriptblock]$ReadInput = $null
    )

    if ($ExplicitLanguage -in @('en-US', 'pt-BR')) {
        Set-OperatorLanguage -Language $ExplicitLanguage
        return $ExplicitLanguage
    }

    if ($SavedLanguage -in @('en-US', 'pt-BR')) {
        Set-OperatorLanguage -Language $SavedLanguage
        return $SavedLanguage
    }

    if ($NonInteractive) {
        Set-OperatorLanguage -Language 'en-US'
        return 'en-US'
    }

    # Check if running in a real interactive console when no mock ReadInput is supplied
    if ($null -eq $ReadInput) {
        try {
            if (-not [Environment]::UserInteractive -or [Console]::IsInputRedirected) {
                Set-OperatorLanguage -Language 'en-US'
                return 'en-US'
            }
        }
        catch {
            Set-OperatorLanguage -Language 'en-US'
            return 'en-US'
        }
    }

    Write-Host ''
    Write-Host (Get-LocalizedText -Key 'PromptHeader' -Language 'en-US') -ForegroundColor Cyan
    Write-Host (Get-LocalizedText -Key 'PromptOption1' -Language 'en-US')
    Write-Host (Get-LocalizedText -Key 'PromptOption2' -Language 'en-US')

    for ($attempt = 0; $attempt -lt 3; $attempt++) {
        $promptLabel = (Get-LocalizedText -Key 'PromptAsk' -Language 'en-US')
        $raw = if ($null -ne $ReadInput) {
            & $ReadInput $promptLabel
        }
        else {
            Read-Host -Prompt $promptLabel
        }

        if ($null -eq $raw) {
            Set-OperatorLanguage -Language 'en-US'
            return 'en-US'
        }

        $choice = ([string]$raw).Trim()
        if ($choice -eq '' -or $choice -eq '1' -or $choice -ieq 'en-us' -or $choice -ieq 'en') {
            Set-OperatorLanguage -Language 'en-US'
            Write-Host (Get-LocalizedText -Key 'LanguageSelected' -Args @('en-US') -Language 'en-US') -ForegroundColor Green
            return 'en-US'
        }
        if ($choice -eq '2' -or $choice -ieq 'pt-br' -or $choice -ieq 'pt') {
            Set-OperatorLanguage -Language 'pt-BR'
            Write-Host (Get-LocalizedText -Key 'LanguageSelected' -Args @('pt-BR') -Language 'pt-BR') -ForegroundColor Green
            return 'pt-BR'
        }

        Write-Host (Get-LocalizedText -Key 'PromptInvalid' -Language 'en-US') -ForegroundColor Yellow
    }

    Set-OperatorLanguage -Language 'en-US'
    return 'en-US'
}
