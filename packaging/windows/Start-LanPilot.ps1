[CmdletBinding()]
param([ValidateSet('tls','ssh','configure')][string]$Connection='configure',
      [switch]$CheckLayout,
      [string]$DataRoot='',
      [switch]$MigrateOnly,
      # Final fix wave M9: the app's Mac row 診斷: the TLS form with its
      # Diagnostics, without connecting (nothing is renewed or trusted).
      [switch]$Diagnostics)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($Diagnostics -and ($Connection -ne 'tls' -or $CheckLayout -or $MigrateOnly)){throw 'Diagnostics need -Connection tls.'}

function Assert-LocalDataRoot([string]$Path) {
    if($Path -notmatch '^[A-Za-z]:[\\/]' -or $Path.Substring(2).Contains(':')){
        throw 'LanPilot data root must be an absolute local path.'
    }
    $cursor=[IO.Path]::GetFullPath($Path)
    while($cursor){
        if(Test-Path -LiteralPath $cursor){
            if((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){
                throw 'Linked LanPilot data root rejected.'
            }
        }
        $cursor=[IO.Path]::GetDirectoryName($cursor)
    }
}

function Initialize-LanPilotProductLayout([string]$Root) {
    Assert-LocalDataRoot $Root
    $connections=Join-Path $Root 'connections'
    $maintenance=Join-Path $Root 'maintenance'
    $profile=Join-Path $connections 'default.json'
    $legacy=Join-Path $Root 'tls-desktop.json'
    if(Test-Path -LiteralPath $profile -PathType Leaf){return [pscustomobject]@{Profile=$profile;Status='existing'}}
    if(-not (Test-Path -LiteralPath $legacy -PathType Leaf)){return [pscustomobject]@{Profile=$profile;Status='absent'}}

    $null=New-Item -ItemType Directory -Path $connections -Force
    $null=New-Item -ItemType Directory -Path $maintenance -Force
    $archive=Join-Path $maintenance ('legacy-profile-'+[DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')+'-'+[Guid]::NewGuid().ToString('N').Substring(0,8))
    $null=New-Item -ItemType Directory -Path $archive
    $profileTemporary=$profile+'.'+[Guid]::NewGuid().ToString('N')+'.tmp'
    $recoveryTemporary=$profile+'.recovery.'+[Guid]::NewGuid().ToString('N')+'.tmp'
    try {
        Copy-Item -LiteralPath $legacy -Destination (Join-Path $archive 'tls-desktop.json')
        Copy-Item -LiteralPath $legacy -Destination $profileTemporary
        $hasRecovery=Test-Path -LiteralPath ($legacy+'.recovery') -PathType Leaf
        if($hasRecovery){
            Copy-Item -LiteralPath ($legacy+'.recovery') -Destination (Join-Path $archive 'tls-desktop.json.recovery')
            Copy-Item -LiteralPath ($legacy+'.recovery') -Destination $recoveryTemporary
        }
        [IO.File]::Move($profileTemporary,$profile)
        if($hasRecovery){[IO.File]::Move($recoveryTemporary,$profile+'.recovery')}
    } finally {
        foreach($temporary in @($profileTemporary,$recoveryTemporary)){
            if(Test-Path -LiteralPath $temporary){Remove-Item -LiteralPath $temporary -Force}
        }
    }
    return [pscustomobject]@{Profile=$profile;Status='migrated'}
}

if(-not $DataRoot){$DataRoot=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'LanPilot'}
$DataRoot=[IO.Path]::GetFullPath($DataRoot)
try {
    $layout=Initialize-LanPilotProductLayout $DataRoot
    if($MigrateOnly){
        Write-Output "lanpilot_product_layout=PASS status=$($layout.Status) profile=$($layout.Profile) desktop_artifacts=0"
        return
    }
    if($Connection -eq 'configure' -and -not $CheckLayout){
        # Plan 2 Task 6: configure opens the unified app (one entry point).
        # The WinForms connection window and its Diagnostics are reachable
        # only through -Connection tls, which the app's Mac row uses.
        $arguments='--app'
        $default=[IO.Path]::GetFullPath((Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'LanPilot'))
        $root=$DataRoot.TrimEnd([char[]]@('\','/'))
        if(-not $root.Equals($default.TrimEnd([char[]]@('\','/')),[StringComparison]::OrdinalIgnoreCase)){
            if($root.Contains('"')){throw 'LanPilot data root must be an absolute local path.'}
            $arguments+=' --data-root "'+$root+'"'
        }
        $start=[Diagnostics.ProcessStartInfo]::new((Join-Path $PSScriptRoot 'rwn-viewer.exe'))
        $start.UseShellExecute=$false;$start.Arguments=$arguments;$start.WorkingDirectory=$PSScriptRoot
        $app=[Diagnostics.Process]::Start($start)
        if($app){$app.Dispose()}
        return
    }
    Add-Type -AssemblyName System.Windows.Forms
    [Windows.Forms.Application]::EnableVisualStyles()
    if($Connection -eq 'ssh' -and -not $CheckLayout) {
        & (Join-Path $PSScriptRoot 'Start-DesktopPreview.ps1') -ConfigPath (Join-Path $DataRoot 'desktop.json')
    } else {
        $immediate=$Connection -eq 'tls' -and -not $CheckLayout -and -not $Diagnostics
        $tlsProfilePath=$layout.Profile
        if(-not (Test-Path -LiteralPath $tlsProfilePath -PathType Leaf)){$immediate=$false}
        $renewalProfile=Join-Path $DataRoot 'maintenance\trust-renewal.json'
        $macMaintenanceRoot=''
        $renewalFailed=$false
        if(Test-Path -LiteralPath $renewalProfile -PathType Leaf){
            if($immediate){
                $maintenanceScript=Join-Path $PSScriptRoot 'Invoke-LanPilotTrustMaintenance.ps1'
                if(-not (Test-Path -LiteralPath $maintenanceScript -PathType Leaf)){
                    throw 'Trust maintenance component is missing. Reinstall the verified LanPilot package.'
                }
                try {$null=& $maintenanceScript -DataRoot $DataRoot -RequireReady}
                catch {
                    # A failed renewal opens the connection window with its
                    # Diagnostics instead of connecting; the exit code still
                    # tells the app's Mac row the connect did not happen.
                    $immediate=$false;$renewalFailed=$true
                }
            }
            if(-not $immediate){$macMaintenanceRoot=$DataRoot}
        }
        & (Join-Path $PSScriptRoot 'Start-LanPilotTls.ps1') -ConfigPath $tlsProfilePath -ViewerPath (Join-Path $PSScriptRoot 'rwn-viewer.exe') -ConnectImmediately:$immediate -CheckLayout:$CheckLayout -MacMaintenanceRoot $macMaintenanceRoot
        if($renewalFailed){exit 1}
    }
} catch {
    if($MigrateOnly){throw}
    Add-Type -AssemblyName System.Windows.Forms
    [Windows.Forms.MessageBox]::Show($_.Exception.Message,'LanPilot - Connection failed',
        [Windows.Forms.MessageBoxButtons]::OK,[Windows.Forms.MessageBoxIcon]::Error) | Out-Null
    exit 1
}
