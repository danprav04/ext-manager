#Requires -Version 5.1
<#
.SYNOPSIS
  Installs or uninstalls the ExtManager Chrome Native Messaging companion (v2) on Windows.

.DESCRIPTION
  Copies the companion package into $env:ProgramFiles\ExtManager (admin-only write ACL),
  generates config.json (with pinned Ed25519 signing_keys, optional R2 host and API base URL),
  ext_manager_host.bat, and com.extmanager.host.json, and registers both HKLM (machine-wide)
  and HKCU (invoking user) NativeMessagingHosts registry keys.

  Note on UAC self-elevation: if elevation runs under a different Administrator account,
  HKCU refers to that administrator's hive. Registering HKLM ensures the original user's
  Chrome still discovers com.extmanager.host.
#>
[CmdletBinding(DefaultParameterSetName = 'Install')]
param(
    [Parameter(ParameterSetName = 'Install', Mandatory = $true)]
    [ValidatePattern('^[a-p]{32}$')]
    [string]$ExtensionId,

    [Parameter(ParameterSetName = 'Install', Mandatory = $false)]
    [ValidatePattern('^[A-Za-z0-9_.-]{1,64}:[A-Za-z0-9+/_-]+=*$')]
    [string[]]$SigningPubkey = @(),

    [Parameter(ParameterSetName = 'Install', Mandatory = $false)]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9-]{0,38}$')]
    [string[]]$GithubOwner = @(),

    [Parameter(ParameterSetName = 'Install', Mandatory = $false)]
    [string]$R2Host = '',

    [Parameter(ParameterSetName = 'Install', Mandatory = $false)]
    [string]$ApiBaseUrl = '',

    [Parameter(ParameterSetName = 'Install', Mandatory = $false)]
    [string]$ManagerUpdateUrl = '',

    [Parameter(ParameterSetName = 'Install', Mandatory = $false)]
    [string]$CbcmEnrollmentToken = '',

    [Parameter(ParameterSetName = 'Uninstall', Mandatory = $true)]
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$HostName = 'com.extmanager.host'
$InstallDir = Join-Path $env:ProgramFiles 'ExtManager'
$HkcuKeyPath = "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$HostName"
$HklmKeyPath = "HKLM:\Software\Google\Chrome\NativeMessagingHosts\$HostName"
$HkcuProtoKeyPath = 'HKCU:\Software\Classes\extmanager'
$HklmProtoKeyPath = 'HKLM:\Software\Classes\extmanager'

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Quote-PsSingleLiteral {
    param([Parameter(Mandatory = $true)][string]$Value)
    if ($Value -match '[\r\n\0]') {
        throw 'Invalid control character in argument'
    }
    return "'" + ($Value -replace "'", "''") + "'"
}

function Write-Utf8NoBom {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Content
    )
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function ConvertFrom-Base64Any {
    param([Parameter(Mandatory = $true)][string]$Text)
    $norm = $Text.Trim().Replace('-', '+').Replace('_', '/')
    $pad = (4 - ($norm.Length % 4)) % 4
    if ($pad -eq 3) { throw 'Invalid base64 length' }
    return [Convert]::FromBase64String($norm + ('=' * $pad))
}

function Find-Python38Plus {
    $candidates = New-Object System.Collections.Generic.List[object]

    $pyCmd = Get-Command 'py.exe' -ErrorAction SilentlyContinue
    if ($null -ne $pyCmd -and $pyCmd.Source -notlike '*\Microsoft\WindowsApps\*') {
        $candidates.Add(@{ Exe = $pyCmd.Source; PrefixArgs = @('-3') })
    }

    foreach ($name in @('python.exe', 'python3.exe')) {
        $cmds = @(Get-Command $name -All -ErrorAction SilentlyContinue)
        foreach ($cmd in $cmds) {
            if ($null -eq $cmd -or [string]::IsNullOrWhiteSpace($cmd.Source)) { continue }
            if ($cmd.Source -like '*\Microsoft\WindowsApps\*') { continue }
            $candidates.Add(@{ Exe = $cmd.Source; PrefixArgs = @() })
        }
    }

    $probe = 'import sys; print(sys.executable); raise SystemExit(0 if sys.version_info >= (3, 8) else 1)'
    foreach ($cand in $candidates) {
        try {
            $allArgs = @($cand.PrefixArgs) + @('-c', $probe)
            $output = & $cand.Exe @allArgs 2>$null
            if ($LASTEXITCODE -eq 0 -and $output) {
                $resolved = ($output | Select-Object -First 1).ToString().Trim()
                if ($resolved -and (Test-Path -LiteralPath $resolved) -and ($resolved -notlike '*\Microsoft\WindowsApps\*')) {
                    return $resolved
                }
            }
        } catch {
            continue
        }
    }

    throw 'Python 3.8+ was not found (Microsoft Store stub is rejected). Install Python from https://www.python.org/.'
}

# Self-elevate if not running as Administrator.
if (-not (Test-IsAdministrator)) {
    $scriptLiteral = Quote-PsSingleLiteral $PSCommandPath
    $cmdParts = New-Object System.Collections.Generic.List[string]
    $cmdParts.Add("& $scriptLiteral")

    if ($Uninstall) {
        $cmdParts.Add('-Uninstall')
    } else {
        $cmdParts.Add("-ExtensionId $(Quote-PsSingleLiteral $ExtensionId)")
        if ($SigningPubkey.Count -gt 0) {
            $keyLiterals = @($SigningPubkey | ForEach-Object { Quote-PsSingleLiteral $_ })
            $cmdParts.Add("-SigningPubkey @($($keyLiterals -join ','))")
        }
        if ($GithubOwner.Count -gt 0) {
            $ownerLiterals = @($GithubOwner | ForEach-Object { Quote-PsSingleLiteral $_ })
            $cmdParts.Add("-GithubOwner @($($ownerLiterals -join ','))")
        }
        if ($R2Host) {
            $cmdParts.Add("-R2Host $(Quote-PsSingleLiteral $R2Host)")
        }
        if ($ApiBaseUrl) {
            $cmdParts.Add("-ApiBaseUrl $(Quote-PsSingleLiteral $ApiBaseUrl)")
        }
        if ($ManagerUpdateUrl) {
            $cmdParts.Add("-ManagerUpdateUrl $(Quote-PsSingleLiteral $ManagerUpdateUrl)")
        }
        if ($CbcmEnrollmentToken) {
            $cmdParts.Add("-CbcmEnrollmentToken $(Quote-PsSingleLiteral $CbcmEnrollmentToken)")
        }
    }

    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes(($cmdParts -join ' ')))
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $encoded)
    $proc = Start-Process -FilePath 'powershell.exe' -ArgumentList $argList -Verb RunAs -Wait -PassThru
    exit $proc.ExitCode
}

if ($Uninstall) {
    foreach ($key in @($HkcuKeyPath, $HklmKeyPath, $HkcuProtoKeyPath, $HklmProtoKeyPath)) {
        if (Test-Path -LiteralPath $key) {
            Remove-Item -LiteralPath $key -Recurse -Force
            Write-Output "Removed registry key: $key"
        }
    }
    if (Test-Path -LiteralPath $InstallDir) {
        Remove-Item -LiteralPath $InstallDir -Recurse -Force
        Write-Output "Removed directory: $InstallDir"
    }
    Write-Output 'Uninstall complete. HKLM\Software\Policies\Google\Chrome\ExtensionInstallForcelist was left untouched.'
    exit 0
}

# Validate and normalize signing keys (must decode to 32 raw Ed25519 bytes).
$SigningKeysMap = [ordered]@{}
foreach ($pair in $SigningPubkey) {
    $idx = $pair.IndexOf(':')
    if ($idx -le 0) { throw "Invalid -SigningPubkey entry: $pair" }
    $kid = $pair.Substring(0, $idx)
    $b64 = $pair.Substring($idx + 1).Trim()
    $bytes = ConvertFrom-Base64Any -Text $b64
    if ($bytes.Length -ne 32) {
        throw "Signing public key '$kid' must decode to exactly 32 bytes (got $($bytes.Length))."
    }
    $SigningKeysMap[$kid] = $b64
}

# Validate optional R2 host and API base URL.
$NormalizedR2 = $null
if ($R2Host) {
    $lowerR2 = $R2Host.Trim().ToLowerInvariant()
    if ($lowerR2 -notmatch '^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$') {
        throw "Invalid -R2Host hostname: $R2Host"
    }
    $NormalizedR2 = $lowerR2
}

$NormalizedApi = $null
if ($ApiBaseUrl) {
    $uri = [Uri]$ApiBaseUrl.Trim()
    if ($uri.Scheme -ne 'https' -or $uri.UserInfo -or ($uri.AbsolutePath -ne '/') -or $uri.Query -or $uri.Fragment) {
        throw "Invalid -ApiBaseUrl (must be an HTTPS origin with no path/query/fragment): $ApiBaseUrl"
    }
    $NormalizedApi = $ApiBaseUrl.Trim().TrimEnd('/')
}

$NormalizedOwners = New-Object System.Collections.Generic.List[string]
foreach ($entry in $GithubOwner) {
    $trimmed = $entry.Trim().ToLowerInvariant()
    if (-not $trimmed) { continue }
    if (-not $NormalizedOwners.Contains($trimmed)) {
        $NormalizedOwners.Add($trimmed)
    }
}

$NormalizedManagerUpdateUrl = $null
if ($ManagerUpdateUrl) {
    $trimmedMgr = $ManagerUpdateUrl.Trim()
    if ($trimmedMgr -match '[\u0000-\u0020\u007f-\u009f;\\#]' -or $trimmedMgr -match '(?i)(?:^|[/])(?:\.\.|%2e%2e|%2e\.|\.%2e)(?:[/]|$)') {
        throw "Invalid -ManagerUpdateUrl (forbidden characters or path traversal): $ManagerUpdateUrl"
    }
    $mgrUri = [Uri]$trimmedMgr
    if ($mgrUri.Scheme -ne 'https' -or $mgrUri.UserInfo -or ($mgrUri.Port -ne -1 -and $mgrUri.Port -ne 443)) {
        throw "Invalid -ManagerUpdateUrl (must be plain HTTPS on port 443): $ManagerUpdateUrl"
    }
    $mgrHost = $mgrUri.DnsSafeHost.ToLowerInvariant()
    $allowedHosts = @('github.com', 'raw.githubusercontent.com', 'objects.githubusercontent.com', 'release-assets.githubusercontent.com')
    $isCws = ($mgrHost -eq 'clients2.google.com' -and $mgrUri.AbsolutePath -eq '/service/update2/crx')
    $isGhPages = ($mgrHost -match '^[a-z0-9](?:[a-z0-9-]{0,38})\.github\.io$')
    $isR2 = ($null -ne $NormalizedR2 -and $mgrHost -eq $NormalizedR2)
    $isAllowedHost = $allowedHosts.Contains($mgrHost) -or $isCws -or $isGhPages -or $isR2
    if (-not $isAllowedHost) {
        throw "Invalid -ManagerUpdateUrl host: $mgrHost"
    }
    if ($NormalizedOwners.Count -gt 0 -and ($mgrHost -eq 'github.com' -or $mgrHost -eq 'raw.githubusercontent.com')) {
        $firstSeg = ($mgrUri.AbsolutePath.TrimStart('/') -split '/')[0].ToLowerInvariant()
        if (-not $NormalizedOwners.Contains($firstSeg)) {
            throw "ManagerUpdateUrl GitHub owner '$firstSeg' is not in -GithubOwner allowlist"
        }
    }
    if ($NormalizedOwners.Count -gt 0 -and $isGhPages) {
        $pagesOwner = ($mgrHost -split '\.')[0].ToLowerInvariant()
        if (-not $NormalizedOwners.Contains($pagesOwner)) {
            throw "ManagerUpdateUrl GitHub Pages owner '$pagesOwner' is not in -GithubOwner allowlist"
        }
    }
    $NormalizedManagerUpdateUrl = $trimmedMgr
}

$PythonExe = Find-Python38Plus
if ($PythonExe -match '["\r\n\0%!&|^<>]' -or $InstallDir -match '["\r\n\0%!&|^<>]') {
    throw 'Python or install path contains unsupported batch metacharacters.'
}

$SourceDir = Split-Path -Parent $PSCommandPath
$SourcePkg = Join-Path $SourceDir 'extmanager'
$SourceHost = Join-Path $SourceDir 'ext_manager_host.py'

if (-not (Test-Path -LiteralPath $SourcePkg)) { throw "Missing package directory: $SourcePkg" }
if (-not (Test-Path -LiteralPath $SourceHost)) { throw "Missing host entrypoint: $SourceHost" }

$DestPkg = Join-Path $InstallDir 'extmanager'
New-Item -ItemType Directory -Path $DestPkg -Force | Out-Null

Get-ChildItem -LiteralPath $SourcePkg -Filter '*.py' -File | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $DestPkg $_.Name) -Force
}
Copy-Item -LiteralPath $SourceHost -Destination (Join-Path $InstallDir 'ext_manager_host.py') -Force

$HelperLauncher = @'
"""Admin-owned launcher for ExtManager privileged policy helper."""
import os
import sys

_INSTALL_DIR = os.path.dirname(os.path.abspath(__file__))
if _INSTALL_DIR not in sys.path:
    sys.path.insert(0, _INSTALL_DIR)

from extmanager.policy_helper import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
'@
Write-Utf8NoBom -Path (Join-Path $InstallDir 'policy_helper.py') -Content ($HelperLauncher + "`r`n")

$ConfigObj = [ordered]@{
    allowed_github_owners = @($NormalizedOwners.ToArray())
    signing_keys          = $SigningKeysMap
    r2_public_host        = $NormalizedR2
    api_base_url          = $NormalizedApi
    browser               = 'chrome'
    helper_path           = (Join-Path $InstallDir 'policy_helper.py')
    manager_extension_id  = $ExtensionId
    manager_update_url    = $NormalizedManagerUpdateUrl
}
$ConfigJson = ConvertTo-Json -InputObject $ConfigObj -Depth 4
Write-Utf8NoBom -Path (Join-Path $InstallDir 'config.json') -Content ($ConfigJson + "`r`n")

$HostBatPath = Join-Path $InstallDir 'ext_manager_host.bat'
$HostPyPath = Join-Path $InstallDir 'ext_manager_host.py'
$BatContent = "@echo off`r`n`"$PythonExe`" -I `"$HostPyPath`" %*`r`n"
Write-Utf8NoBom -Path $HostBatPath -Content $BatContent

$ManifestObj = [ordered]@{
    name            = $HostName
    description     = 'ExtManager native messaging host for Chrome extension and utility app management'
    path            = $HostBatPath
    type            = 'stdio'
    allowed_origins = @("chrome-extension://$ExtensionId/")
}
$ManifestPath = Join-Path $InstallDir "$HostName.json"
$ManifestJson = ConvertTo-Json -InputObject $ManifestObj -Depth 4
Write-Utf8NoBom -Path $ManifestPath -Content ($ManifestJson + "`r`n")

foreach ($key in @($HklmKeyPath, $HkcuKeyPath)) {
    New-Item -Path $key -Force | Out-Null
    Set-ItemProperty -Path $key -Name '(Default)' -Value $ManifestPath
}

# Register fixed-target extmanager:// URL protocol handler (invokes pythonw/python directly, NEVER cmd.exe/.bat).
$PythonGuiExe = Join-Path (Split-Path -Parent $PythonExe) 'pythonw.exe'
$ProtoPython = if (Test-Path -LiteralPath $PythonGuiExe) { $PythonGuiExe } else { $PythonExe }
$ProtoCommand = "`"$ProtoPython`" -I `"$HostPyPath`" --handle-uri `"%1`""
foreach ($protoKey in @($HklmProtoKeyPath, $HkcuProtoKeyPath)) {
    New-Item -Path $protoKey -Force | Out-Null
    Set-ItemProperty -Path $protoKey -Name '(Default)' -Value 'URL:ExtManager Companion Protocol'
    Set-ItemProperty -Path $protoKey -Name 'URL Protocol' -Value ''
    $cmdKey = Join-Path $protoKey 'shell\open\command'
    New-Item -Path $cmdKey -Force | Out-Null
    Set-ItemProperty -Path $cmdKey -Name '(Default)' -Value $ProtoCommand
}

# Optionally enroll Windows Chrome into Chrome Enterprise Core (CBCM) so off-store policies are honored.
$NormalizedCbcmToken = $CbcmEnrollmentToken.Trim()
if ($NormalizedCbcmToken) {
    if ($NormalizedCbcmToken -notmatch '^[A-Za-z0-9._-]{8,256}$') {
        throw 'Invalid -CbcmEnrollmentToken format (expected 8-256 characters of A-Za-z0-9._-).'
    }
    $PolicyKeyPath = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
    $ExistingCbcm = $null
    if (Test-Path -LiteralPath $PolicyKeyPath) {
        $prop = Get-ItemProperty -LiteralPath $PolicyKeyPath -Name 'CloudManagementEnrollmentToken' -ErrorAction SilentlyContinue
        if ($null -ne $prop -and $null -ne $prop.CloudManagementEnrollmentToken) {
            $ExistingCbcm = ([string]$prop.CloudManagementEnrollmentToken).Trim()
        }
    }
    if ($ExistingCbcm -and -not $ExistingCbcm.Equals($NormalizedCbcmToken, [System.StringComparison]::OrdinalIgnoreCase)) {
        Write-Warning 'Chrome on this computer is already enrolled in another organization (CloudManagementEnrollmentToken is already set). Skipping CBCM enrollment to avoid breaking existing IT policy.'
    } else {
        New-Item -Path $PolicyKeyPath -Force | Out-Null
        Set-ItemProperty -Path $PolicyKeyPath -Name 'CloudManagementEnrollmentToken' -Value $NormalizedCbcmToken -Type String
        Write-Output "Configured HKLM:\SOFTWARE\Policies\Google\Chrome\CloudManagementEnrollmentToken (length=$($NormalizedCbcmToken.Length))"
    }
}

Write-Output "Installed ExtManager companion v2 to $InstallDir"
Write-Output "Using Python: $PythonExe"
Write-Output "Registered $HklmKeyPath and $HkcuKeyPath -> $ManifestPath"
Write-Output "Registered extmanager:// protocol handler -> $ProtoCommand"
Write-Output 'Fully close and reopen Chrome once (or reload chrome://policy) after installing an extension.'
Write-Output 'NOTE: On Windows, Chrome only honours non-Web-Store ExtensionInstallForcelist entries on domain-joined, Azure AD-joined, or CBCM-enrolled devices (CWS unlisted URLs work everywhere).'
