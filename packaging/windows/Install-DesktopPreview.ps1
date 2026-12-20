[CmdletBinding()]
param(
    [string]$HostName = '',

    [string]$SshKey = '',

    [string]$RemoteAgent = '',

    [ValidateSet('h264', 'snapshot-only', 'raw-rect-experimental')]
    [string]$Hybrid = 'h264',

    [ValidateSet('ssh','tls')]
    [string]$Transport = 'tls',

    [string]$InstallRoot = (Join-Path $env:LOCALAPPDATA 'Programs\LanPilot'),
    [string]$ConfigRoot = (Join-Path $env:LOCALAPPDATA 'LanPilot'),
    [switch]$ForceConfig,
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')]
    [string]$ProductVersion = '0.3.2'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-AbsoluteWindowsPath([string]$Path) {
    return $Path -match '^(?:[A-Za-z]:[\\/]|\\\\[^\\]+\\[^\\]+[\\/])'
}

$InstallRoot = [IO.Path]::GetFullPath($InstallRoot)
$ConfigRoot = [IO.Path]::GetFullPath($ConfigRoot)
$allowedInstallParent = [IO.Path]::GetFullPath(
    (Join-Path $env:LOCALAPPDATA 'Programs'))
if (-not $InstallRoot.Equals((Join-Path $allowedInstallParent 'LanPilot'),
        [StringComparison]::OrdinalIgnoreCase)) {
    throw 'LanPilot has one canonical installation under LocalAppData\Programs\LanPilot.'
}
if ($HostName -or $SshKey -or $RemoteAgent) {
    if ($HostName -notmatch '^[A-Za-z0-9._-]+@[A-Za-z0-9._-]+$') {
        throw 'HostName must use user@host form.'
    }
    if (-not (Test-AbsoluteWindowsPath $SshKey) -or
        -not (Test-Path -LiteralPath $SshKey -PathType Leaf)) {
        throw 'SshKey must be an existing absolute file.'
    }
    if (-not $RemoteAgent) {
        $RemoteAgent = '/Users/' + $HostName.Split('@')[0] + '/.local/libexec/remoteworkspacenode/rwn-desktop-agent'
    }
    if ($RemoteAgent -notmatch '^/[A-Za-z0-9/_.-]+$' -or $RemoteAgent.Contains('..')) {
        throw 'RemoteAgent must be an absolute canonical POSIX path.'
    }
}

Import-Module (Join-Path $PSScriptRoot 'ProductInstall.psm1') -Force
$configPath = Join-Path $ConfigRoot 'desktop.json'
# Activation runs in a child scope inside the transaction module. Keep the
# shortcut path in the caller's scope too: the final receipt uses it afterward.
$shortcutPath = Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'LanPilot.lnk'
$update=Invoke-LanPilotProgramUpdate -SourceDirectory $PSScriptRoot -InstallRoot $InstallRoot -DataRoot $ConfigRoot -Activate {
    param($activeRoot)
    New-Item -ItemType Directory -Path $ConfigRoot -Force | Out-Null
    foreach ($name in @('connections','identity','logs','maintenance')) {
        New-Item -ItemType Directory -Path (Join-Path $ConfigRoot $name) -Force | Out-Null
    }
    if ($ForceConfig -or -not (Test-Path -LiteralPath $configPath)) {
        $configJson = [ordered]@{
            schema = 1
            host = $HostName
            sshKey = if ($SshKey) { [IO.Path]::GetFullPath($SshKey) } else { '' }
            remoteAgent = $RemoteAgent
            hybrid = $Hybrid
            control = if ($HostName) { 'interactive' } else { 'view' }
        } | ConvertTo-Json
        [IO.File]::WriteAllText(
            $configPath, $configJson, (New-Object Text.UTF8Encoding($false)))
    }

    # One entry point: the desktop shortcut and the single Start menu entry
    # open LanPilot.exe; sign-in starts it in the tray (HKCU Run only).
    Set-LanPilotEntryPoints -InstallRoot $InstallRoot -DataRoot $ConfigRoot -Connection $Transport `
        -DesktopDirectory ([Environment]::GetFolderPath('DesktopDirectory')) `
        -StartMenuDirectory ([Environment]::GetFolderPath('Programs')) `
        -RunKey 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'

    # One per-user Apps entry. Updating replaces these values, not the user's state.
    $registration='HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\LanPilot'
    $null=New-Item -Path $registration -Force
    $uninstaller=Join-Path $InstallRoot 'bootstrap\Uninstall-DesktopPreview.ps1'
    $hostPath=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $values=@{DisplayName='LanPilot';DisplayVersion=$ProductVersion;Publisher='LanPilot Project';InstallLocation=$InstallRoot;
        DisplayIcon=(Join-Path $InstallRoot 'LanPilot.exe');
        UninstallString=('"'+$hostPath+'" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "'+$uninstaller+'" -InstallRoot "'+$InstallRoot+'" -ConfigRoot "'+$ConfigRoot+'" -Interactive')}
    foreach($value in $values.GetEnumerator()){$null=New-ItemProperty -Path $registration -Name $value.Key -Value $value.Value -PropertyType String -Force}
    foreach($name in @('NoModify','NoRepair')){$null=New-ItemProperty -Path $registration -Name $name -Value 1 -PropertyType DWord -Force}
    $null=& (Join-Path $activeRoot 'Register-LanPilotMaintenance.ps1') -DataRoot $ConfigRoot
}

# R6.3: an upgrade from a preview build retires that build's windows_host
# settings slot (only what its own records name). Mac pairings, connections
# and trust renewal stay. Not fatal: on failure the slot (its records) stays.
try {
    $retired = Remove-LanPilotPreviewHost -DataRoot $ConfigRoot -Viewer (Join-Path $InstallRoot 'runtime\rwn-viewer.exe')
    if ($retired -ceq 'removed') { Write-Host 'Preview host settings of this computer were removed.' }
} catch {
    Write-Warning 'Preview host settings could not be fully removed; their records were kept, so the next update tries again.'
}

Write-Host "Installed: $InstallRoot"
Write-Host "Program transaction: $($update.Status); identity/settings replacement: false"
Write-Host "Configuration: $configPath"
Write-Host "Shortcut: $shortcutPath"
Write-Host 'LanPilot.lnk is placed on the desktop and as the only Start menu entry; LanPilot starts in the tray at sign-in. Settings, identity metadata, logs and maintenance state remain under LocalAppData\LanPilot.'
Write-Host 'The default mode is h264 until Hybrid promotion evidence passes.'
if ($Transport -eq 'tls') {
    Write-Host 'TLS mode selected. Existing paired identities and profiles are retained and loaded by the unified launcher.'
    Write-Host 'A fresh installation still requires the secure first-time pairing flow; installation never fabricates trust.'
}
