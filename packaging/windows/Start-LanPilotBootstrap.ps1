#requires -Version 5.1
[CmdletBinding()]
param([string]$DataRoot='',
      [ValidateSet('configure','ssh','tls')][string]$Connection='configure',
      [switch]$CheckOnly,[switch]$Maintenance,
      # The app's Mac row 診斷 (LanPilot.exe --connection tls --diagnostics):
      # the form with its Diagnostics, without connecting. tls only.
      [switch]$Diagnostics)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$runtime=$null
try {
    if($Diagnostics -and ($Connection -ne 'tls' -or $CheckOnly -or $Maintenance)){throw 'Diagnostics need -Connection tls.'}
    if(-not $DataRoot){$DataRoot=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'LanPilot'}
    $root=Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $PSScriptRoot 'ProductInstall.psm1') -Force
    $runtime=Open-LanPilotInstalledRuntime $root $DataRoot
    if($CheckOnly){
        [IO.File]::WriteAllText((Join-Path $DataRoot 'maintenance\startup-status.json'),
            ('{"ready":true,"recovered":'+$runtime.Recovered.ToString().ToLowerInvariant()+'}'),[Text.UTF8Encoding]::new($false))
    } elseif($Maintenance){
        & (Join-Path $runtime.Directory 'Invoke-LanPilotTrustMaintenance.ps1') -DataRoot $DataRoot
    } else {
        $global:LASTEXITCODE=0
        $start=@{DataRoot=$DataRoot;Connection=$Connection}
        if($Diagnostics){$start.Diagnostics=$true}  # passed only when asked
        & (Join-Path $runtime.Directory 'Start-LanPilot.ps1') @start
        # The app's Mac row (LanPilot.exe --connection tls) shows a failed
        # connect (e.g. trust renewal) as its error state: pass the code on.
        if($Connection -eq 'tls' -and $LASTEXITCODE){exit $LASTEXITCODE}
    }
} catch {
    if($CheckOnly){
        # LanPilot.exe names the reason in its message (product_launcher.cpp).
        # Incomplete installation: no committed runtime (ProductInstall's own
        # message) or no runtime directory at all. Anything else failed a check.
        $incomplete=($_.Exception.Message -like 'No committed LanPilot runtime*') -or
            -not (Test-Path -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'runtime') -PathType Container)
        $reason=if($incomplete){'runtime_missing'}else{'check_failed'}
        try {
            [IO.File]::WriteAllText((Join-Path $DataRoot 'maintenance\startup-status.json'),
                ('{"ready":false,"reason":"'+$reason+'"}'),[Text.UTF8Encoding]::new($false))
        } catch {}
    }
    if(-not $CheckOnly -and -not $Maintenance){
        Add-Type -AssemblyName System.Windows.Forms
        [Windows.Forms.MessageBox]::Show(('LanPilot could not start: '+$_.Exception.Message),'LanPilot',[Windows.Forms.MessageBoxButtons]::OK,[Windows.Forms.MessageBoxIcon]::Error)|Out-Null
    }
    exit 1
} finally {if($runtime){$runtime.Lease.Dispose()}}
