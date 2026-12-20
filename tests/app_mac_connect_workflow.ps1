param([Parameter(Mandatory)][string]$Launcher,
      [Parameter(Mandatory)][string]$Viewer,
      [string]$PackagingDirectory=(Join-Path $PSScriptRoot '..\packaging\windows'))
# The app's Mac row (Plan 2 Task 3, R3.5 and Review Focus 4): 連線 runs
# today's Mac connect, LanPilot.exe --connection tls (bootstrap, then
# Start-LanPilot.ps1 -Connection tls), with the app's data root; a failure of
# that script shows the error state on the row; ⋯ 診斷 (always on the Mac row)
# opens the existing form with its Diagnostics WITHOUT connecting
# (--connection tls --diagnostics, final fix wave M9). Start-LanPilot.ps1 is a fake that records
# how it was started and exits with a chosen code.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$PackagingDirectory=[IO.Path]::GetFullPath($PackagingDirectory)
Import-Module (Join-Path $PackagingDirectory 'ProductInstall.psm1') -Force
Import-Module (Join-Path $PackagingDirectory 'TrustMaintenance.psm1')
$temp=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$root=Join-Path $temp ('lanpilot-app-mac-'+[Guid]::NewGuid().ToString('N'))
$source=Join-Path $root 'package with spaces'
$install=Join-Path $root 'Programs with spaces\LanPilot'
$data=Join-Path $root 'state with spaces'
$launches=Join-Path $data 'maintenance\mac-launches.txt'
$exitFile=Join-Path $data 'maintenance\fake-exit.txt'
function Check([bool]$Value,[string]$Reason){if(-not $Value){throw $Reason}}
function Probe([int]$ExitCode){
    [IO.File]::WriteAllText($exitFile,[string]$ExitCode)
    if(Test-Path -LiteralPath $launches){Remove-Item -LiteralPath $launches}
    $result=Invoke-LanPilotBoundedProcess $Viewer @('--check-app-mac-connect',(Join-Path $install 'LanPilot.exe'),$data) 120
    $text=$result.Output+$result.Error
    Check ($result.ExitCode -eq 0) ('Probe exit '+$result.ExitCode+': '+$text)
    $recorded=@(if(Test-Path -LiteralPath $launches){[IO.File]::ReadAllLines($launches)})
    return [pscustomobject]@{Text=$text;Launches=$recorded}
}
try {
    $null=New-Item -ItemType Directory -Path $source
    foreach($name in Get-LanPilotProgramFiles){[IO.File]::WriteAllText((Join-Path $source $name),('fixture:'+$name))}
    foreach($name in @('ProductInstall.psm1','TrustMaintenance.psm1','Start-LanPilotBootstrap.ps1')){
        Copy-Item -LiteralPath (Join-Path $PackagingDirectory $name) -Destination (Join-Path $source $name) -Force
    }
    Copy-Item -LiteralPath $Launcher -Destination (Join-Path $source 'LanPilot.exe')
    [IO.File]::WriteAllText((Join-Path $source 'Start-LanPilot.ps1'),@'
param([string]$DataRoot,[string]$Connection,[switch]$Diagnostics)
$ErrorActionPreference='Stop'
$line='connection='+$Connection+' root='+$DataRoot
if($Diagnostics){$line+=' diagnostics'}
[IO.File]::AppendAllText((Join-Path $DataRoot 'maintenance\mac-launches.txt'),($line+[Environment]::NewLine))
exit ([int][IO.File]::ReadAllText((Join-Path $DataRoot 'maintenance\fake-exit.txt')))
'@)
    Check ((Invoke-LanPilotProgramUpdate $source $install $data).Status -eq 'updated') 'Fixture install failed'
    # The Mac profile the row is listed for (its content is the scripts' business).
    $null=New-Item -ItemType Directory -Path (Join-Path $data 'connections') -Force
    [IO.File]::WriteAllText((Join-Path $data 'connections\default.json'),'{}')

    # Trust renewal (or anything in Start-LanPilot.ps1) fails: the row shows the error state.
    $failed=Probe 7
    Check ($failed.Text -match 'app_mac_connect started=1 finished=1 row=error') ('Failed Mac connect not shown as an error: '+$failed.Text)
    Check ($failed.Launches.Count -eq 2) ('Expected a connect and a diagnostics launch: '+($failed.Launches -join ' | '))
    Check ($failed.Launches[0] -ceq ('connection=tls root='+$data)) ('Mac connect did not run Start-LanPilot.ps1 -Connection tls with the data root: '+$failed.Launches[0])
    # ⋯ 診斷: the existing form with its Diagnostics.
    Check ($failed.Text -match 'app_mac_connect diagnostics=1 more_button=1') ('Diagnostics not reachable: '+$failed.Text)
    # M9: through -Connection tls, with -Diagnostics (the form opens without connecting).
    Check ($failed.Launches[1] -ceq ('connection=tls root='+$data+' diagnostics')) ('Diagnostics did not open the form without connecting: '+$failed.Launches[1])

    # The connect succeeds: the row stays paired.
    $ok=Probe 0
    Check ($ok.Text -match 'app_mac_connect started=1 finished=1 row=paired') ('Successful Mac connect shown as an error: '+$ok.Text)
    Check ($ok.Launches.Count -ge 1 -and $ok.Launches[0] -ceq ('connection=tls root='+$data)) ('Mac connect arguments changed: '+($ok.Launches -join ' | '))

    # The launcher still refuses anything but configure, ssh and tls.
    $bad=Invoke-LanPilotBoundedProcess (Join-Path $install 'LanPilot.exe') @('--connection','tls2','--data-root',$data) 30
    Check ($bad.ExitCode -eq 87) ('Launcher accepted an unknown connection: '+$bad.ExitCode)
    # M9: --diagnostics only with --connection tls, once; nothing starts otherwise.
    foreach($arguments in @(@('--diagnostics','--data-root',$data),@('--connection','ssh','--diagnostics','--data-root',$data),
                            @('--connection','configure','--diagnostics','--data-root',$data),
                            @('--connection','tls','--diagnostics','--diagnostics','--data-root',$data),
                            @('--tray','--diagnostics','--data-root',$data))){
        if(Test-Path -LiteralPath $launches){Remove-Item -LiteralPath $launches}
        $refused=Invoke-LanPilotBoundedProcess (Join-Path $install 'LanPilot.exe') $arguments 30
        Check ($refused.ExitCode -eq 87 -and -not (Test-Path -LiteralPath $launches)) ('Launcher accepted '+($arguments -join ' ')+': '+$refused.ExitCode)
    }
    # The real Start-LanPilot.ps1 refuses -Diagnostics without tls before anything opens.
    $real=Join-Path $PackagingDirectory 'Start-LanPilot.ps1'
    $powershell=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $wrong=Invoke-LanPilotBoundedProcess $powershell @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$real,'-Connection','ssh','-Diagnostics','-DataRoot',$data) 60
    Check ($wrong.ExitCode -ne 0 -and ($wrong.Output+$wrong.Error) -match 'Diagnostics need -Connection tls') ('Start-LanPilot accepted -Diagnostics without tls: '+$wrong.ExitCode+' '+$wrong.Error)
    Write-Output 'app_mac_connect=PASS'
} finally {
    if(Test-Path -LiteralPath $root){Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue}
}
