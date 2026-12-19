param([Parameter(Mandatory)][string]$Launcher,
      [Parameter(Mandatory)][string]$ViewerFixture,
      [string]$PackagingDirectory=(Join-Path $PSScriptRoot '..\packaging\windows'))
# LanPilot.exe's default action opens the app: it runs the unchanged startup
# check (bootstrap -CheckOnly: recovery and integrity) and then starts only
# <install>\runtime\rwn-viewer.exe with fixed arguments (--app or --tray, plus
# the launcher-validated --data-root when one was given). --connection still
# reaches the PowerShell bootstrap.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$PackagingDirectory=[IO.Path]::GetFullPath($PackagingDirectory)
Import-Module (Join-Path $PackagingDirectory 'ProductInstall.psm1') -Force
Import-Module (Join-Path $PackagingDirectory 'TrustMaintenance.psm1')
$temp=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$root=Join-Path $temp ('lanpilot-app-route-'+[Guid]::NewGuid().ToString('N'))
$source=Join-Path $root 'package with spaces'
$install=Join-Path $root 'Programs with spaces\LanPilot'
$runtime=Join-Path $install 'runtime'
$data=Join-Path $root 'state with spaces'
$receipt=Join-Path $root 'viewer-receipt.txt'
$decoyMarker=Join-Path $root 'decoy-ran.txt'
$previousReceipt=$env:LANPILOT_LAUNCHER_FIXTURE_RECEIPT
# The launcher's exit codes for a failed default launch (product_launcher.cpp).
$bootstrapMissing=2;$checkFailed=1603;$runtimeMissing=1614
function Check([bool]$Value,[string]$Reason){if(-not $Value){throw $Reason}}
function Launch([string[]]$Arguments,[int]$ExitCode,[string[]]$ViewerArguments){
    if(Test-Path -LiteralPath $receipt){Remove-Item -LiteralPath $receipt}
    $result=Invoke-LanPilotBoundedProcess (Join-Path $install 'LanPilot.exe') $Arguments 30
    Check ($result.ExitCode -eq $ExitCode) ('Launch '+($Arguments -join ' ')+' exit '+$result.ExitCode+' (expected '+$ExitCode+') '+$result.Error)
    if($ViewerArguments){
        $deadline=[Diagnostics.Stopwatch]::StartNew()
        while(-not (Test-Path -LiteralPath $receipt) -and $deadline.Elapsed.TotalSeconds -lt 10){Start-Sleep -Milliseconds 20}
        Check (Test-Path -LiteralPath $receipt) ('Viewer not started by '+($Arguments -join ' '))
        Start-Sleep -Milliseconds 100
        $lines=@([IO.File]::ReadAllText($receipt).Split([char]10)|Where-Object{$_ -ne ''})
        Check ($lines[0] -ieq (Join-Path $runtime 'rwn-viewer.exe')) ('Viewer started from outside runtime: '+$lines[0])
        Check ($lines[1] -match '^startup_flags=(\d+)$' -and ([int]$Matches[1] -band 1) -eq 0) ('Viewer started with STARTF_USESHOWWINDOW: '+$lines[1])
        $received=@($lines|Select-Object -Skip 2)
        Check (($received -join [char]10) -ceq ($ViewerArguments -join [char]10)) ('Viewer received '+($received -join ' | ')+' instead of '+($ViewerArguments -join ' | '))
    } else {
        Start-Sleep -Milliseconds 500
        Check (-not (Test-Path -LiteralPath $receipt)) ('Viewer started by rejected launch '+($Arguments -join ' '))
    }
}
function Status(){Get-Content -Raw -LiteralPath (Join-Path $data 'maintenance\startup-status.json')|ConvertFrom-Json}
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
    $viewerHash=Get-LanPilotInstallFileHash (Join-Path $runtime 'rwn-viewer.exe')
    $env:LANPILOT_LAUNCHER_FIXTURE_RECEIPT=$receipt
    $status=Join-Path $data 'maintenance\startup-status.json'
    $normal=Join-Path $data 'maintenance\normal-launch.json'

    # Default: the startup check runs first, then the app, which gets the
    # same validated data root.
    Launch @('--data-root',$data) 0 @('--app','--data-root',$data)
    Check ((Status).ready -and -not (Status).recovered) 'Default launch skipped the startup check'
    Check (-not (Test-Path -LiteralPath $normal)) 'Default launch still opened the PowerShell window'
    Remove-Item -LiteralPath $status
    # Sign-in (Run key): the same, hidden in the tray.
    Launch @('--tray','--data-root',$data) 0 @('--tray','--data-root',$data)
    Check (Test-Path -LiteralPath $status) 'Tray launch skipped the startup check'
    # An explicit connection keeps the PowerShell bootstrap.
    Launch @('--connection','configure','--data-root',$data) 0 @()
    Check ((Get-Content -Raw -LiteralPath $normal|ConvertFrom-Json).connection -eq 'configure') 'Explicit connection lost the bootstrap'
    # Fixed arguments only: nothing else reaches the viewer.
    foreach($arguments in @(@('--tray','--tray','--data-root',$data),@('--tray','--maintenance','--data-root',$data),
                            @('--tray','--check-startup','--data-root',$data),@('--tray','--connection','ssh','--data-root',$data),
                            @('--app','--data-root',$data),@('--tray','--data-root','relative'),
                            @('--tray','--data-root',($data+'" --connect-host x')),
                            @('--tray','--data-root',$data,'--data-root',$data),
                            @('--tray','--data-root',$data,'--connect-host','x'))){
        Launch $arguments 87 @()
    }

    # Interrupted update (as product_install_workflow.ps1): the 'activated'
    # phase left a decoy runtime. The default launch must roll back first and
    # start the restored viewer; the decoy never runs.
    $inventory=Get-LanPilotProgramHashes $runtime
    $id=[Guid]::NewGuid().ToString('N');$previous=Join-Path $data ('maintenance\program-previous-'+$id)
    $stage=Join-Path $install ('.LanPilot-stage-'+$id)
    [IO.Directory]::Move($runtime,$previous);$null=New-Item -ItemType Directory -Path $stage
    $null=New-Item -ItemType Directory -Path $runtime
    [IO.File]::WriteAllText((Join-Path $runtime 'rwn-viewer.exe'),'MUST NOT EXECUTE')
    [IO.File]::WriteAllText((Join-Path $runtime 'Start-LanPilot.ps1'),("[IO.File]::WriteAllText('"+$decoyMarker+"','ran');throw 'MUST NOT EXECUTE'"))
    $journal=[ordered]@{schema=2;phase='activated';installRoot=$install;stage=$stage;previous=$previous;beforeHashes=$inventory;afterHashes=(Get-LanPilotProgramHashes $source)}
    [IO.File]::WriteAllText((Join-Path $data 'maintenance\program-transaction.json'),($journal|ConvertTo-Json -Depth 6))
    Launch @('--data-root',$data) 0 @('--app','--data-root',$data)
    Check ((Status).ready -and (Status).recovered) 'Default launch did not record startup recovery'
    Check ((Get-LanPilotInstallFileHash (Join-Path $runtime 'rwn-viewer.exe')) -ceq $viewerHash) 'Default launch did not restore the runtime'
    Check (-not (Test-Path -LiteralPath $stage)) 'Interrupted stage remained active'
    Check (-not (Test-Path -LiteralPath $decoyMarker)) 'Decoy runtime ran'

    # A failed startup check starts nothing; the hidden sign-in launch shows
    # no dialog, and the exit code (and, visibly, the message) names why.
    $bootstrapScript=Join-Path $install 'bootstrap\Start-LanPilotBootstrap.ps1'
    $original=[IO.File]::ReadAllText($bootstrapScript)
    [IO.File]::AppendAllText($bootstrapScript,"# integrity mutation")
    Launch @('--tray','--data-root',$data) $checkFailed @()
    Check ((Status).reason -eq 'check_failed' -and -not (Status).ready) 'Failed check not reported by the startup check'
    [IO.File]::WriteAllText($bootstrapScript,$original)
    $away=Join-Path $install 'runtime-away'
    [IO.Directory]::Move($runtime,$away)
    Launch @('--tray','--data-root',$data) $runtimeMissing @()
    Check ((Status).reason -eq 'runtime_missing' -and -not (Status).ready) 'Missing runtime not reported by the startup check'
    [IO.Directory]::Move($away,$runtime)
    [IO.File]::Move($bootstrapScript,($bootstrapScript+'.omitted'))
    Launch @('--tray','--data-root',$data) $bootstrapMissing @()
    [IO.File]::Move(($bootstrapScript+'.omitted'),$bootstrapScript)
    Launch @('--tray','--data-root',$data) 0 @('--tray','--data-root',$data)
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
