#Requires -Version 5.1
<#
.SYNOPSIS
  Builds a single-file Inno Setup installer (.exe) for ExtManager Companion on Windows,
  bundling SHA-256 verified embeddable Python 3.12.10 (no separate Python install needed).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$')]
    [string]$Version,

    [Parameter(Mandatory = $true)]
    [ValidateSet('win-x64', 'win-arm64')]
    [string]$Arch,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-p]{32}$')]
    [string]$ExtensionId,

    [Parameter(Mandatory = $true)]
    [string]$ManagerUpdateUrl,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9_.-]{1,64}:[A-Za-z0-9+/_-]+=*$')]
    [string]$SigningPubkey,

    [Parameter(Mandatory = $true)]
    [string]$ApiBaseUrl,

    [Parameter(Mandatory = $true)]
    [string]$OutputDir,

    [Parameter(Mandatory = $false)]
    [string]$CbcmEnrollmentToken = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Pinned Python 3.12.10 Windows embeddable distributions (official python.org SHA-256 hashes).
$PythonVersion = '3.12.10'
$PythonSpecs = @{
    'win-x64' = @{
        Url    = "https://www.python.org/ftp/python/$PythonVersion/python-$PythonVersion-embed-amd64.zip"
        Sha256 = '4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3'
    }
    'win-arm64' = @{
        Url    = "https://www.python.org/ftp/python/$PythonVersion/python-$PythonVersion-embed-arm64.zip"
        Sha256 = '3065efc3d382d1cda66757ac71ade11904fa6e350f5a97eb74811acd71ba5532'
    }
}

function Find-Iscc {
    $cmd = Get-Command 'ISCC.exe' -ErrorAction SilentlyContinue
    if ($null -ne $cmd) { return $cmd.Source }
    foreach ($candidate in @(
        "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
        "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
    )) {
        if ($candidate -and (Test-Path -LiteralPath $candidate)) { return $candidate }
    }
    throw 'ISCC.exe (Inno Setup 6) not found.'
}

$ScriptDir = Split-Path -Parent $PSCommandPath
$CompanionDir = Resolve-Path (Join-Path $ScriptDir '..\..')
$IssPath = Join-Path $ScriptDir 'ExtManagerCompanion.iss'
$AbsOut = [System.IO.Path]::GetFullPath($OutputDir)
New-Item -ItemType Directory -Path $AbsOut -Force | Out-Null

$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("extmgr-inno-$Arch-" + [Guid]::NewGuid().ToString('N'))
$StageDir = Join-Path $WorkDir 'stage'
$PyZip = Join-Path $WorkDir "python-$Arch.zip"
$PyDest = Join-Path $StageDir 'python'

try {
    New-Item -ItemType Directory -Path $StageDir -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $StageDir 'extmanager') -Force | Out-Null
    New-Item -ItemType Directory -Path $PyDest -Force | Out-Null

    $spec = $PythonSpecs[$Arch]
    Write-Output "Downloading Python $PythonVersion embeddable for $Arch..."
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri $spec.Url -OutFile $PyZip -UseBasicParsing

    $actualHash = (Get-FileHash -LiteralPath $PyZip -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $spec.Sha256) {
        throw "SHA-256 mismatch for $Arch Python embeddable! Expected $($spec.Sha256), got $actualHash"
    }
    Write-Output "Verified Python SHA-256: $actualHash"
    Expand-Archive -LiteralPath $PyZip -DestinationPath $PyDest -Force

    # Copy companion Python package & launchers.
    Get-ChildItem -LiteralPath (Join-Path $CompanionDir 'extmanager') -Filter '*.py' -File | ForEach-Object {
        Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $StageDir "extmanager\$($_.Name)") -Force
    }
    Copy-Item -LiteralPath (Join-Path $CompanionDir 'ext_manager_host.py') -Destination (Join-Path $StageDir 'ext_manager_host.py') -Force
    Copy-Item -LiteralPath (Join-Path $ScriptDir 'configure_windows.py') -Destination (Join-Path $StageDir 'configure_windows.py') -Force
    Copy-Item -LiteralPath (Join-Path $CompanionDir 'README.md') -Destination (Join-Path $StageDir 'README.md') -Force

    $NormalizedCbcmToken = $CbcmEnrollmentToken.Trim()
    if ($NormalizedCbcmToken) {
        if ($NormalizedCbcmToken -notmatch '^[A-Za-z0-9._-]{8,256}$') {
            throw 'Invalid -CbcmEnrollmentToken format (expected 8-256 characters of A-Za-z0-9._-).'
        }
        Write-Output "CBCM enrollment token configured (length=$($NormalizedCbcmToken.Length))."
    } else {
        Write-Output 'CBCM enrollment token not configured; building without Chrome Enterprise Core enrollment.'
    }

    $Iscc = Find-Iscc
    Write-Output "Compiling Inno Setup installer for $Arch with $Iscc..."
    $isccArgs = @(
        "/DMyAppVersion=$Version",
        "/DTargetArch=$Arch",
        "/DStageDir=$StageDir",
        "/DOutputDir=$AbsOut",
        "/DExtensionId=$ExtensionId",
        "/DManagerUpdateUrl=$ManagerUpdateUrl",
        "/DSigningPubkey=$SigningPubkey",
        "/DApiBaseUrl=$ApiBaseUrl",
        $IssPath
    )
    $hadPrevCbcm = Test-Path Env:EXTMGR_CBCM_TOKEN
    $prevCbcm = if ($hadPrevCbcm) { $env:EXTMGR_CBCM_TOKEN } else { $null }
    try {
        if ($NormalizedCbcmToken) {
            $env:EXTMGR_CBCM_TOKEN = $NormalizedCbcmToken
        } else {
            Remove-Item Env:EXTMGR_CBCM_TOKEN -ErrorAction SilentlyContinue
        }
        & $Iscc @isccArgs
        if ($LASTEXITCODE -ne 0) {
            throw "ISCC.exe failed with exit code $LASTEXITCODE"
        }
    } finally {
        if ($hadPrevCbcm) {
            $env:EXTMGR_CBCM_TOKEN = $prevCbcm
        } else {
            Remove-Item Env:EXTMGR_CBCM_TOKEN -ErrorAction SilentlyContinue
        }
    }
    Write-Output "Built $AbsOut\ExtManager-Companion-Setup-$Version-$Arch.exe"
} finally {
    if (Test-Path -LiteralPath $WorkDir) {
        Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
