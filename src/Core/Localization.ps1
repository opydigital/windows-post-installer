#Requires -Version 5.1
<#
.SYNOPSIS
    Runtime localization (en-US only).
.DESCRIPTION
    All source code, identifiers, comments, logs, and runtime messages follow en-US.
#>

$script:CurrentLanguage = 'en-US'

$script:LocalizedStrings = @{
    'en-US' = @{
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
}

function Set-OperatorLanguage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [ValidateSet('en-US')]
        [string]$Language = 'en-US'
    )

    $script:CurrentLanguage = 'en-US'
}

function Get-OperatorLanguage {
    [CmdletBinding()]
    param()

    return 'en-US'
}

function Get-LocalizedText {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Key,

        [Parameter(Mandatory = $false)]
        [object[]]$Args = @(),

        [Parameter(Mandatory = $false)]
        [string]$Language = 'en-US'
    )

    $table = $script:LocalizedStrings['en-US']
    $template = if ($table.ContainsKey($Key)) {
        [string]$table[$Key]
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
        Always sets and returns en-US (language selection prompt removed).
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

    Set-OperatorLanguage -Language 'en-US'
    return 'en-US'
}
