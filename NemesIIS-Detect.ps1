<#
.SYNOPSIS
    NemesIIS (CVE-2026-142748) - DETECTION ONLY for Windows 11 endpoints.

.DESCRIPTION
    Read-only. This script changes nothing on the device.

    It checks:
      1. Windows version and full build number
      2. Whether IIS is installed / running and whether ASP.NET is enabled
      3. Whether the December 2026 .NET Framework fix is installed
         (by KB number AND by System.Web.dll file version)
      4. Whether a restart is still pending

    Screening tool only. A "NOT EXPOSED" result is not proof a device
    cannot be attacked. Test in your own environment first.

.HOW TO USE
    Manually : Open PowerShell as Administrator and run .\NemesIIS-Detect.ps1
    Intune   : Devices > Scripts and remediations > Remediations > Create
               - Detection script : this file
               - Run as SYSTEM    : Yes (default, "Run this script using the logged-on credentials" = No)
               - 64-bit PowerShell: Yes
               The last output line shows in the Intune "Pre-remediation detection output" column.

.EXIT CODES
    0 = Compliant      (fix installed and active, or IIS not installed)
    1 = Action needed  (unpatched with IIS, restart pending, unknown version, or error)

.LOG
    C:\Temp\NemesIIS\NemesIIS-Detect.log
#>

# =============================================================================
# REMEDIATION GUIDANCE (what to do if this script reports a problem)
# -----------------------------------------------------------------------------
# POTENTIALLY EXPOSED / NOT PATCHED
#   - Install the December 2026 .NET Framework cumulative update for your
#     Windows version (Windows 11 24H2/25H2: KB5137282).
#   - Intune: check your Windows Update ring / quality update policy is not
#     deferring it. You can expedite it with a "Quality updates" policy.
#   - WSUS / ConfigMgr: approve and deploy the KB.
#   - Manual: Settings > Windows Update > Check for updates,
#     or download it from the Microsoft Update Catalog.
#
# EXPOSED UNTIL RESTART
#   - The fix is installed but NOT active until the device restarts.
#     Restart the device, then run this script again.
#
# IIS INSTALLED BUT NOT NEEDED
#   - Remove it. On most endpoints IIS should not be there at all.
#     Run as Administrator:
#       Disable-WindowsOptionalFeature -Online -FeatureName IIS-WebServerRole -NoRestart
#     Or temporarily stop and disable the web service:
#       Stop-Service W3SVC -Force; Set-Service W3SVC -StartupType Disabled
#   - Still patch the device. Patching is the fix; disabling IIS reduces exposure.
#
# UNKNOWN VERSION
#   - Look up the correct KB for that Windows version in Microsoft's
#     advisory for CVE-2026-142748 and add it to $PatchMap below.
#
# PATCHED BUT IIS WAS INTERNET-FACING BEFORE PATCHING
#   - Patching does not remove an attacker who is already in.
#     Review IIS logs and look for unexpected files in web folders
#     (e.g. new .aspx files) and unusual child processes of w3wp.exe.
# =============================================================================

$ErrorActionPreference = 'Stop'

$LogFolder = 'C:\Temp\NemesIIS'
$LogFile   = Join-Path $LogFolder 'NemesIIS-Detect.log'

# Fix per Windows version. Verify against Microsoft's CVE-2026-142748 advisory
# before adding new versions. A wrong KB here gives a wrong result.
$PatchMap = @{
    '24H2' = @{ KB = 'KB5137282'; FixedSystemWeb = [version]'4.8.9366.0' }
    '25H2' = @{ KB = 'KB5137282'; FixedSystemWeb = [version]'4.8.9366.0' }
    # '26H1' = @{ KB = 'KBxxxxxxx'; FixedSystemWeb = $null }   # confirm first
    # '26H2' = @{ KB = 'KBxxxxxxx'; FixedSystemWeb = $null }   # confirm first
}

New-Item -Path $LogFolder -ItemType Directory -Force | Out-Null

function Write-Log {
    param([string]$Message)
    $line = '{0} | {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
    Add-Content -Path $LogFile -Value $line
    Write-Output $line
}

function Test-RestartPending {
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )
    foreach ($k in $keys) { if (Test-Path $k) { return $true } }
    return $false
}

function Get-SystemWebVersion {
    # Get-HotFix can miss .NET updates, so also check the patched file itself.
    $path = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\System.Web.dll'
    if (-not (Test-Path $path)) { return $null }
    $v = (Get-Item $path).VersionInfo
    return [version]('{0}.{1}.{2}.{3}' -f $v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart)
}

try {
    Write-Log '========== NemesIIS DETECTION STARTED =========='

    # ---- 1. Windows version ----
    $cv      = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $version = $cv.DisplayVersion
    $build   = '{0}.{1}' -f $cv.CurrentBuild, $cv.UBR
    Write-Log "Product:            $($cv.ProductName)"
    Write-Log "Version:            $version"
    Write-Log "Build:              $build"

    # ---- 2. IIS and ASP.NET ----
    $iisFeature   = Get-WindowsOptionalFeature -Online -FeatureName IIS-WebServer -ErrorAction SilentlyContinue
    $iisInstalled = [bool]($iisFeature -and $iisFeature.State -eq 'Enabled')

    $w3svc      = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
    $iisStatus  = if ($w3svc) { "$($w3svc.Status) (startup: $($w3svc.StartType))" } else { 'Not present' }

    $aspNet = [bool](Get-WindowsOptionalFeature -Online |
        Where-Object { $_.FeatureName -match '^IIS-ASPNET' -and $_.State -eq 'Enabled' })

    Write-Log "IIS installed:      $iisInstalled"
    Write-Log "IIS service:        $iisStatus"
    Write-Log "ASP.NET enabled:    $aspNet"

    # ---- 3. Patch status ----
    $entry     = $PatchMap[$version]
    $kbFound   = $false
    $fileFixed = $false

    if ($entry) {
        $kbFound = [bool](Get-HotFix -Id $entry.KB -ErrorAction SilentlyContinue)
        $swVer   = Get-SystemWebVersion
        if ($swVer -and $entry.FixedSystemWeb) { $fileFixed = $swVer -ge $entry.FixedSystemWeb }
        Write-Log "Required update:    $($entry.KB)"
        Write-Log "KB detected:        $kbFound"
        Write-Log "System.Web.dll:     $swVer (fixed: $($entry.FixedSystemWeb))"
    }
    else {
        Write-Log "Required update:    UNKNOWN for version '$version'"
    }

    $patched = $kbFound -or $fileFixed

    # ---- 4. Restart pending ----
    $restartPending = Test-RestartPending
    Write-Log "Patched:            $patched"
    Write-Log "Restart pending:    $restartPending"

    # ---- Result ----
    if ($patched -and -not $restartPending) {
        Write-Log 'RESULT: NOT EXPOSED - fix installed and active'
        exit 0
    }
    if ($patched -and $restartPending) {
        Write-Log 'RESULT: EXPOSED UNTIL RESTART - restart the device'
        exit 1
    }
    if (-not $iisInstalled) {
        Write-Log 'RESULT: LOW RISK - IIS not installed, but patch still recommended'
        exit 0
    }
    if (-not $entry) {
        Write-Log 'RESULT: UNKNOWN - IIS installed, Windows version not in patch map'
        exit 1
    }
    if ($aspNet) {
        Write-Log 'RESULT: POTENTIALLY EXPOSED - IIS + ASP.NET enabled, fix missing'
        exit 1
    }
    Write-Log 'RESULT: REVIEW - IIS installed, ASP.NET not detected, fix missing'
    exit 1
}
catch {
    Write-Log "RESULT: ERROR - $($_.Exception.Message)"
    exit 1
}
