[CmdletBinding()]
param(
    [string]$InstallRoot = (Join-Path $env:LOCALAPPDATA 'Programs\LanPilot'),
    [string]$ConfigRoot = (Join-Path $env:LOCALAPPDATA 'LanPilot'),
    [switch]$RemoveConfiguration,[switch]$CheckOnly,
    # Final fix wave I1: the Apps entry runs this hidden (-WindowStyle
    # Hidden), so a refusal is shown in a message box, never left silent.
    [switch]$Interactive
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
try {
    $InstallRoot=[IO.Path]::GetFullPath($InstallRoot)
    $expectedRoot=[IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'Programs\LanPilot'))
    if(-not $InstallRoot.Equals($expectedRoot,[StringComparison]::OrdinalIgnoreCase)){
        throw 'Refusing unexpected program removal root.'
    }
    Import-Module (Join-Path $PSScriptRoot 'ProductInstall.psm1') -Force
    Import-Module (Join-Path $PSScriptRoot 'TrustMaintenance.psm1')
    $ConfigRoot=Assert-LanPilotMaintenancePath $ConfigRoot
    if($RemoveConfiguration -and -not $ConfigRoot.Equals(
        [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'LanPilot')),[StringComparison]::OrdinalIgnoreCase)){
        throw 'Refusing unexpected configuration removal.'
    }
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    # R6.4: this product's bindings only. The host service (when present) is
    # removed first, through one administrator prompt for the installed agent's
    # --uninstall-service (which also removes its firewall rules); declining it
    # leaves LanPilot installed. A running app is asked to quit first (I1).
    $locations=@{
        Desktop=[Environment]::GetFolderPath('DesktopDirectory')
        StartMenu=[Environment]::GetFolderPath('Programs')
        RunKey='HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
        Registration='HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\LanPilot'
        TaskName=('LanPilot-TrustMaintenance-'+$sid)
    }
    $result=Invoke-LanPilotUninstall -InstallRoot $InstallRoot -ConfigRoot $ConfigRoot -Locations $locations `
        -RemoveConfiguration:$RemoveConfiguration -CheckOnly:$CheckOnly
    if($CheckOnly){Write-Output 'uninstall_preflight=passed removed=0 configuration_changed=0';return}
    Write-Host ('LanPilot programs removed; host_service_removed='+$result.ServiceRemoved.ToString().ToLowerInvariant()+
        '; configuration_removed='+$result.ConfigurationRemoved.ToString().ToLowerInvariant()+
        '; cleanup_pending='+$result.CleanupPending.ToString().ToLowerInvariant()+'.')
    Write-Host 'Native identity-store keys and SSH keys were not deleted. Pairing/settings remain unless configuration removal was explicitly requested.'
} catch {
    if(-not $Interactive){throw}
    # The refusal in the user's language (the module's copy of strings.hpp);
    # the English reason stays under it. A module that cannot load still
    # leaves the English text.
    $reason=[string]$_.Exception.Message
    $title='Uninstall LanPilot'
    $text='LanPilot was not uninstalled. Reason:'+[Environment]::NewLine+$reason
    try {
        $chinese=Test-LanPilotTraditionalChinese
        $title=Get-LanPilotUninstallText 'uninstall_title' $chinese
        $text=if($reason -ceq (Get-LanPilotUninstallText 'uninstall_app_running' $false)){
            Get-LanPilotUninstallText 'uninstall_app_running' $chinese
        }else{
            (Get-LanPilotUninstallText 'uninstall_failed' $chinese)+[Environment]::NewLine+$reason
        }
    } catch {}
    Add-Type -AssemblyName System.Windows.Forms
    [Windows.Forms.MessageBox]::Show($text,$title,[Windows.Forms.MessageBoxButtons]::OK,
        [Windows.Forms.MessageBoxIcon]::Error)|Out-Null
    exit 1
}
