param([Parameter(Mandatory)][string]$Launcher,
      [Parameter(Mandatory)][string]$ViewerFixture,
      [string]$PackagingDirectory=(Join-Path $PSScriptRoot '..\packaging\windows'))
# LanPilot.exe's default action opens the app: it runs the unchanged startup
# check (bootstrap -CheckOnly: recovery and integrity) and then starts only
# <install>\runtime\rwn-viewer.exe with a fixed argument (--app, or --tray).
# --connection still reaches the PowerShell bootstrap.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$PackagingDirectory=[IO.Path]::GetFullPath($PackagingDirectory)
Import-Module (Join-Path $PackagingDirectory 'ProductInstall.psm1') -Force
Import-Module (Join-Path $PackagingDirectory 'TrustMaintenance.psm1')
$temp=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$root=Join-Path $temp ('lanpilot-app-route-'+[Guid]::NewGuid().ToString('N'))
$source=Join-Path $root 'package with spaces'
$install=Join-Path $root 'Programs with spaces\LanPilot'
$data=Join-Path $root 'state with spaces'
$receipt=Join-Path $root 'viewer-receipt.txt'
$previousReceipt=$env:LANPILOT_LAUNCHER_FIXTURE_RECEIPT
function Check([bool]$Value,[string]$Reason){if(-not $Value){throw $Reason}}
function Launch([string[]]$Arguments,[bool]$Success,[string]$ViewerArgument){
    if(Test-Path -LiteralPath $receipt){Remove-Item -LiteralPath $receipt}
    $result=Invoke-LanPilotBoundedProcess (Join-Path $install 'LanPilot.exe') $Arguments 30
    Check (($result.ExitCode -eq 0) -eq $Success) ('Launch '+($Arguments -join ' ')+' exit '+$result.ExitCode+' '+$result.Error)
    if($ViewerArgument){
        $deadline=[Diagnostics.Stopwatch]::StartNew()
        while(-not (Test-Path -LiteralPath $receipt) -and $deadline.Elapsed.TotalSeconds -lt 10){Start-Sleep -Milliseconds 20}
        Check (Test-Path -LiteralPath $receipt) ('Viewer not started by '+($Arguments -join ' '))
        Start-Sleep -Milliseconds 100
        $lines=@([IO.File]::ReadAllText($receipt).Split([char]10)|Where-Object{$_ -ne ''})
        Check ($lines.Count -eq 2) ('Viewer received unexpected arguments: '+($lines -join ' | '))
        Check ($lines[0] -ieq (Join-Path $install 'runtime\rwn-viewer.exe')) ('Viewer started from outside runtime: '+$lines[0])
        Check ($lines[1] -ceq $ViewerArgument) ('Viewer argument '+$lines[1]+' instead of '+$ViewerArgument)
    } else {
        Start-Sleep -Milliseconds 500
        Check (-not (Test-Path -LiteralPath $receipt)) ('Viewer started by rejected launch '+($Arguments -join ' '))
    }
}
try {
    $null=New-Item -ItemType Directory -Path $source
    foreach($name in Get-LanPilotProgramFiles){[IO.File]::WriteAllText((Join-Path $source $name),('fixture:'+$name))}
    foreach($name in @('ProductInstall.psm1','TrustMaintenance.psm1','Start-LanPilotBootstrap.ps1')){
        Copy-Item -LiteralPath (Join-Path $PackagingDirectory $name) -Destination (Join-Path $source $name) -Force
    }
    Copy-Item -LiteralPath $ViewerFixture -Destination (Join-Path $source 'rwn-viewer.exe') -Force
    Copy-Item -LiteralPath $Launcher -Destination (Join-Path $source 'LanPilot.exe')
    [IO.File]::WriteAllText((Join-Path $source 'Start-LanPilot.ps1'),@'
param([string]$DataRoot,[string]$Connection)
$ErrorActionPreference='Stop'
[IO.File]::WriteAllText((Join-Path $DataRoot 'maintenance\normal-launch.json'),(@{connection=$Connection}|ConvertTo-Json))
'@)
    Check ((Invoke-LanPilotProgramUpdate $source $install $data).Status -eq 'updated') 'Fixture install failed'
    $env:LANPILOT_LAUNCHER_FIXTURE_RECEIPT=$receipt
    $status=Join-Path $data 'maintenance\startup-status.json'
    $normal=Join-Path $data 'maintenance\normal-launch.json'

    # Default: the startup check runs first, then the app.
    Launch @('--data-root',$data) $true '--app'
    Check ((Get-Content -Raw -LiteralPath $status|ConvertFrom-Json).ready) 'Default launch skipped the startup check'
    Check (-not (Test-Path -LiteralPath $normal)) 'Default launch still opened the PowerShell window'
    Remove-Item -LiteralPath $status
    # Sign-in (Run key): the same, hidden in the tray.
    Launch @('--tray','--data-root',$data) $true '--tray'
    Check (Test-Path -LiteralPath $status) 'Tray launch skipped the startup check'
    # An explicit connection keeps the PowerShell bootstrap.
    Launch @('--connection','configure','--data-root',$data) $true ''
    Check ((Get-Content -Raw -LiteralPath $normal|ConvertFrom-Json).connection -eq 'configure') 'Explicit connection lost the bootstrap'
    # Fixed arguments only: nothing else reaches the viewer.
    foreach($arguments in @(@('--tray','--tray','--data-root',$data),@('--tray','--maintenance','--data-root',$data),
                            @('--tray','--check-startup','--data-root',$data),@('--tray','--connection','ssh','--data-root',$data),
                            @('--app','--data-root',$data),@('--tray','--data-root','relative'),
                            @('--tray','--data-root',$data,'--connect-host','x'))){
        Launch $arguments $false ''
    }
    # A failed startup check (tampered bootstrap) starts nothing, and the
    # hidden sign-in launch shows no dialog.
    $bootstrapScript=Join-Path $install 'bootstrap\Start-LanPilotBootstrap.ps1'
    $original=[IO.File]::ReadAllText($bootstrapScript)
    [IO.File]::AppendAllText($bootstrapScript,"# integrity mutation")
    Launch @('--tray','--data-root',$data) $false ''
    [IO.File]::WriteAllText($bootstrapScript,$original)
    Launch @('--tray','--data-root',$data) $true '--tray'
    # The launcher runs only from a directory named LanPilot.
    $elsewhere=Join-Path $root 'Other'
    $null=New-Item -ItemType Directory -Path $elsewhere
    Copy-Item -LiteralPath (Join-Path $install 'LanPilot.exe') -Destination (Join-Path $elsewhere 'LanPilot.exe')
    $result=Invoke-LanPilotBoundedProcess (Join-Path $elsewhere 'LanPilot.exe') @('--tray','--data-root',$data) 20
    Check ($result.ExitCode -ne 0) 'Launcher accepted a directory not named LanPilot'
    Write-Output 'launcher_app_route=PASS'
} finally {
    $env:LANPILOT_LAUNCHER_FIXTURE_RECEIPT=$previousReceipt
    if(Test-Path -LiteralPath $root){Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue}
}
