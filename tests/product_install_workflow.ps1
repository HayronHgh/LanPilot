param([Parameter(Mandatory)][string]$Launcher,
      [Parameter(Mandatory)][string]$Viewer,
      # Final fix wave I1: stands in for the running app (--fake-app).
      [Parameter(Mandatory)][string]$AppFixture,
      [string]$PackagingDirectory=(Join-Path $PSScriptRoot '..\packaging\windows'))
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$PackagingDirectory=[IO.Path]::GetFullPath($PackagingDirectory)
# The built rwn-viewer.exe (Task 6 cleanup). The body later reuses $viewer
# (PowerShell names ignore case) for the installed fixture runtime.
$nativeViewer=[IO.Path]::GetFullPath($Viewer)
Import-Module (Join-Path $PackagingDirectory 'ProductInstall.psm1') -Force
Import-Module (Join-Path $PackagingDirectory 'TrustMaintenance.psm1')
$temp=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$root=Join-Path $temp ('lanpilot-install-'+[Guid]::NewGuid().ToString('N'))
$source=Join-Path $root 'package with spaces'
$install=Join-Path $root 'Programs with spaces\LanPilot'
$runtime=Join-Path $install 'runtime'
$data=Join-Path $root 'state with spaces'
$child=$null
$cleanupKeys=[Collections.Generic.List[string]]::new()
function Check([bool]$Value,[string]$Reason){if(-not $Value){throw $Reason}}
function Reject([scriptblock]$Operation){$rejected=$false;try{& $Operation|Out-Null}catch{$rejected=$true};Check $rejected 'Unsafe update was accepted'}
# Reject, returning the refusal's message.
function Refusal([scriptblock]$Operation){$message=$null;try{& $Operation|Out-Null}catch{$message=[string]$_.Exception.Message};Check ($null -ne $message) 'Unsafe update was accepted';return $message}
function Same-Hash([string]$Path,[string]$Expected){Check ((Get-LanPilotInstallFileHash $Path) -ceq $Expected) ('Unexpected file change: '+$Path)}
function Launch([string[]]$Arguments,[bool]$Success=$true){
    $result=Invoke-LanPilotBoundedProcess (Join-Path $install 'LanPilot.exe') $Arguments 20
    Check (($result.ExitCode -eq 0) -eq $Success) ('Native launch result: '+$result.ExitCode+' '+$result.Error)
}
function Journal($State){[IO.File]::WriteAllText((Join-Path $data 'maintenance\program-transaction.json'),($State|ConvertTo-Json -Depth 6))}
try {
    $start=[IO.File]::ReadAllText((Join-Path $PackagingDirectory 'Start-LanPilot.ps1'))
    # Task 6: configure opens the unified app; the WinForms window is reachable
    # only through -Connection tls (lanpilot_product_layout_workflow.ps1 runs it).
    Check ($start.Contains("'--app'")) 'configure does not hand over to the unified app'
    $installer=[IO.File]::ReadAllText((Join-Path $PackagingDirectory 'Install-DesktopPreview.ps1'))
    Check ($installer.Contains('$Transport = ''tls''')) 'New installation defaults to legacy SSH'
    Check ($installer.Contains('Set-LanPilotEntryPoints') -and $installer.Contains("GetFolderPath('Programs')")) 'Installer does not set the Start menu, desktop and Run entry points'
    Check ($installer.Contains('Remove-LanPilotPreviewHost')) 'Installer skips the preview host cleanup'
    # R6.1: the per-user install never elevates (only setup's opt-in step does).
    Check (-not ($installer -match 'RunAs|--install-service')) 'Per-user installer elevates'
    $null=New-Item -ItemType Directory -Path $source
    $null=New-Item -ItemType Directory -Path (Join-Path $data 'connections'),(Join-Path $data 'identity')
    $profile=Join-Path $data 'connections\default.json';$identity=Join-Path $data 'identity\opaque-protected-identity'
    [IO.File]::WriteAllText($profile,'{"paired":"preserve","control":"view-only"}')
    [IO.File]::WriteAllBytes($identity,[byte[]]@(1,3,5,7))
    $profileHash=Get-LanPilotInstallFileHash $profile;$identityHash=Get-LanPilotInstallFileHash $identity
    foreach($name in Get-LanPilotProgramFiles){[IO.File]::WriteAllText((Join-Path $source $name),('version-one:'+ $name))}
    foreach($name in @('ProductInstall.psm1','TrustMaintenance.psm1','Start-LanPilotBootstrap.ps1')){
        Copy-Item -LiteralPath (Join-Path $PackagingDirectory $name) -Destination (Join-Path $source $name) -Force
    }
    Copy-Item -LiteralPath $Launcher -Destination (Join-Path $source 'LanPilot.exe')
    $bytes=[IO.File]::ReadAllBytes($Launcher);$pe=[BitConverter]::ToInt32($bytes,0x3c)
    Check ([BitConverter]::ToUInt16($bytes,$pe+24+68) -eq 2) 'Product launcher must use the GUI subsystem'
    # These runtime fixtures never use UI, network, tasks, registry, keys or clipboard.
    [IO.File]::WriteAllText((Join-Path $source 'Start-LanPilot.ps1'),@'
param([string]$DataRoot,[string]$Connection)
$ErrorActionPreference='Stop'
Add-Type -TypeDefinition 'using System;using System.Runtime.InteropServices;public static class FixtureConsole{[DllImport("kernel32.dll")]public static extern IntPtr GetConsoleWindow();}'
Add-Type -TypeDefinition 'using System;using System.Runtime.InteropServices;public static class FixtureStartup{[StructLayout(LayoutKind.Sequential)]public struct Info{public uint cb;public IntPtr reserved,desktop,title;public uint x,y,width,height,charsX,charsY,fill,flags;public ushort show,reservedSize;public IntPtr reservedBytes,input,output,error;}[DllImport("kernel32.dll",EntryPoint="GetStartupInfoW")]public static extern void GetStartupInfo(out Info info);}'
$startup=[FixtureStartup+Info]::new();[FixtureStartup]::GetStartupInfo([ref]$startup)
$receipt=@{version=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'rwn-viewer.exe'));connection=$Connection;console=[FixtureConsole]::GetConsoleWindow().ToInt64();startupFlags=$startup.flags}
[IO.File]::WriteAllText((Join-Path $DataRoot 'maintenance\normal-launch.json'),($receipt|ConvertTo-Json))
'@)
    [IO.File]::WriteAllText((Join-Path $source 'Invoke-LanPilotTrustMaintenance.ps1'),@'
param([string]$DataRoot)
Add-Type -TypeDefinition 'using System;using System.Runtime.InteropServices;public static class FixtureConsole{[DllImport("kernel32.dll")]public static extern IntPtr GetConsoleWindow();}'
if(Test-Path -LiteralPath (Join-Path $DataRoot 'maintenance\hold')){
    $info=[Diagnostics.ProcessStartInfo]::new((Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'))
    $info.Arguments='-NoProfile -NonInteractive -Command Start-Sleep -Seconds 30'
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true
    $nested=[Diagnostics.Process]::Start($info)
    [IO.File]::WriteAllText((Join-Path $DataRoot 'maintenance\child-pids'),([string]$PID+','+[string]$nested.Id))
    Start-Sleep -Seconds 30
}
[IO.File]::WriteAllText((Join-Path $DataRoot 'maintenance\maintenance-launch.json'),('{"console":'+[FixtureConsole]::GetConsoleWindow().ToInt64()+'}'))
'@)
    $result=Invoke-LanPilotProgramUpdate $source $install $data
    Check ($result.Status -eq 'updated' -and $result.ProgramFiles -eq 14 -and -not $result.StateReplaced) 'First install failed'
    $viewer=Join-Path $runtime 'rwn-viewer.exe';$firstHash=Get-LanPilotInstallFileHash $viewer
    $owner=& (Get-Module ProductInstall) {
        param($program,$state)
        Open-LanPilotUpdateLock (Get-LanPilotInstallPaths $program $state)
    } $install $data
    try {
        # One program installation must not be concurrently mutated through
        # another settings root (including a same-thread nested operation).
        Reject {Invoke-LanPilotProgramUpdate $source $install (Join-Path $root 'alternate state')}
        $owner.ReleaseDataLock()
        Reject {Invoke-LanPilotProgramUpdate $source $install (Join-Path $root 'alternate state')}
    } finally {$owner.Dispose()}
    $anchor=Get-LanPilotInstallFileHash (Join-Path $install 'LanPilot.exe')
    $bootstrap=Get-LanPilotInstallFileHash (Join-Path $install 'bootstrap\ProductInstall.psm1')
    $firstTime=(Get-Item -LiteralPath $viewer).LastWriteTimeUtc
    Check ((Invoke-LanPilotProgramUpdate $source $install $data).Status -eq 'unchanged' -and (Get-Item -LiteralPath $viewer).LastWriteTimeUtc -eq $firstTime) 'Identical package rewrote installation'
    $binding=Join-Path $data 'maintenance\activation-binding'
    $result=Invoke-LanPilotProgramUpdate $source $install $data -Activate {
        param($active)
        Import-Module (Join-Path $active 'TrustMaintenance.psm1') -Force
        [IO.File]::WriteAllText($binding,$active)
    }
    Check ((Test-Path -LiteralPath $binding) -and [IO.File]::ReadAllText($binding) -eq $runtime) 'Identical package skipped activation/binding repair'
    Check ((Get-Item -LiteralPath $viewer).LastWriteTimeUtc -eq $firstTime) 'Binding repair rewrote runtime'
    Reject {Invoke-LanPilotProgramUpdate $source $install $data -Activate {throw 'Synthetic binding repair failure'}}
    Check ((Get-Item -LiteralPath $viewer).LastWriteTimeUtc -eq $firstTime) 'Failed binding repair rewrote runtime'
    Same-Hash $profile $profileHash;Same-Hash $identity $identityHash
    # Task 7 (Task 6 re-review minor 1): anything in runtime\ the inventory does
    # not list (a planted DLL, a folder) makes it "not the same programs", so
    # running setup again swaps the whole runtime folder. Otherwise the stray
    # entry survives, setup reports setup_host_unverified ("run setup again")
    # and uninstall refuses, and running setup again changes nothing.
    foreach($plant in @('version.dll','nested')){
        $planted=Join-Path $runtime $plant
        if($plant -eq 'nested'){$null=New-Item -ItemType Directory -Path $planted}else{[IO.File]::WriteAllText($planted,'planted')}
        $swapped=Invoke-LanPilotProgramUpdate $source $install $data
        Check ($swapped.Status -eq 'updated') ('A runtime holding an unlisted '+$plant+' was reported as '+$swapped.Status)
        Check (-not (Test-Path -LiteralPath $planted)) ('The unlisted '+$plant+' survived the reinstall')
        $listed=@(Get-ChildItem -LiteralPath $runtime -Force|ForEach-Object Name)
        Check (-not @(Compare-Object @(Get-LanPilotProgramFiles) $listed).Count) ('The reinstalled runtime holds other entries: '+($listed -join ','))
        Same-Hash $viewer $firstHash
        Check ((Invoke-LanPilotProgramUpdate $source $install $data).Status -eq 'unchanged') ('A clean runtime was swapped again after '+$plant)
    }
    Same-Hash $profile $profileHash;Same-Hash $identity $identityHash
    # The default action now opens the app (launcher_app_route_workflow.ps1); the
    # bootstrap's normal launch and startup recovery stay reachable through --connection.
    Launch @('--connection','configure','--data-root',$data)
    $receipt=Get-Content -Raw -LiteralPath (Join-Path $data 'maintenance\normal-launch.json')|ConvertFrom-Json
    Check ($receipt.version -eq 'version-one:rwn-viewer.exe' -and $receipt.console -eq 0 -and $receipt.connection -eq 'configure') 'Ordinary native launch failed or opened console'
    Check (($receipt.startupFlags -band 1) -eq 0) 'Ordinary GUI launch inherits STARTF_USESHOWWINDOW and hides its first window'
    Launch @('--maintenance','--data-root',$data)
    $receipt=Get-Content -Raw -LiteralPath (Join-Path $data 'maintenance\maintenance-launch.json')|ConvertFrom-Json
    Check ($receipt.console -eq 0) 'Maintenance opened console'
    [IO.File]::WriteAllText((Join-Path $data 'maintenance\hold'),'1')
    $info=[Diagnostics.ProcessStartInfo]::new((Join-Path $install 'LanPilot.exe'))
    $info.Arguments='--maintenance --data-root "'+$data+'"'
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true
    $child=[Diagnostics.Process]::Start($info)
    $pidsFile=Join-Path $data 'maintenance\child-pids';$deadline=[Diagnostics.Stopwatch]::StartNew()
    while(-not (Test-Path -LiteralPath $pidsFile) -and -not $child.HasExited -and $deadline.Elapsed.TotalSeconds -lt 10){Start-Sleep -Milliseconds 20}
    Check (Test-Path -LiteralPath $pidsFile) 'Maintenance cleanup fixture did not start'
    $children=@((Get-Content -Raw -LiteralPath $pidsFile).Split(',')|ForEach-Object{[Diagnostics.Process]::GetProcessById([int]$_)})
    try {
        $child.Kill();$child.WaitForExit()
        foreach($process in $children){Check ($process.WaitForExit(3000)) 'Product maintenance termination orphaned a process'}
    } finally {foreach($process in $children){$process.Dispose()}}
    $child.Dispose();$child=$null
    Remove-Item -LiteralPath (Join-Path $data 'maintenance\hold')
    [IO.File]::WriteAllText((Join-Path $source 'rwn-viewer.exe'),'version-two')
    Reject {Invoke-LanPilotProgramUpdate $source $install $data -Activate {throw 'Synthetic activation failure'}}
    Same-Hash $viewer $firstHash
    $journal=Join-Path $data 'maintenance\program-transaction.json'
    Check ((Get-Content -Raw -LiteralPath $journal|ConvertFrom-Json).phase -eq 'rolled_back') 'Rollback not recorded'
    Check ((Invoke-LanPilotProgramUpdate $source $install $data).Status -eq 'updated') 'Upgrade failed'
    $currentHash=Get-LanPilotInstallFileHash $viewer;$inventory=Get-LanPilotProgramHashes $runtime
    $lease=Open-LanPilotInstalledRuntime $install $data
    try {
        Check ((Invoke-LanPilotProgramUpdate $source $install $data).Status -eq 'unchanged') 'Identical package failed while leased'
        [IO.File]::WriteAllText((Join-Path $source 'rwn-viewer.exe'),'version-three')
        Reject {Invoke-LanPilotProgramUpdate $source $install $data}
    } finally {$lease.Lease.Dispose()}
    $required=Join-Path $source 'TrustMaintenance.psm1';Remove-Item -LiteralPath $required
    Reject {Invoke-LanPilotProgramUpdate $source $install $data};Same-Hash $viewer $currentHash
    Copy-Item -LiteralPath (Join-Path $PackagingDirectory 'TrustMaintenance.psm1') -Destination $required
    Reject {Invoke-LanPilotProgramUpdate $source (Join-Path $root 'Programs\AnotherCopy') $data}
    Reject {Invoke-LanPilotProgramUpdate $source $install (Join-Path $install 'identity')}
    $lock=[IO.File]::Open((Join-Path $data 'maintenance\program-update.lock'),[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    try {Reject {Invoke-LanPilotProgramUpdate $source $install $data}}finally{$lock.Dispose()}
    # Kill our isolated updater after activation. Recover using ORDINARY startup.
    $killScript=Join-Path $root 'interrupt-update.ps1'
    [IO.File]::WriteAllText($killScript,@'
param([string]$Package,[string]$Install,[string]$Data)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $Package 'ProductInstall.psm1') -Force
Invoke-LanPilotProgramUpdate $Package $Install $Data -Activate {
    [IO.File]::WriteAllText((Join-Path $Data 'maintenance\interrupt-ready'),'ready')
    Start-Sleep -Seconds 30
}
'@)
    $info=[Diagnostics.ProcessStartInfo]::new()
    $info.FileName=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $info.Arguments='-NoProfile -ExecutionPolicy Bypass -File "'+$killScript+'" -Package "'+$source+'" -Install "'+$install+'" -Data "'+$data+'"'
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $child=[Diagnostics.Process]::Start($info)
    $ready=Join-Path $data 'maintenance\interrupt-ready';$deadline=[Diagnostics.Stopwatch]::StartNew()
    while(-not (Test-Path -LiteralPath $ready) -and -not $child.HasExited -and $deadline.Elapsed.TotalSeconds -lt 15){Start-Sleep -Milliseconds 20}
    if(-not (Test-Path -LiteralPath $ready)){
        if(-not $child.HasExited){$child.Kill();$child.WaitForExit()}
        throw ('Updater did not reach interruption point: '+$child.StandardError.ReadToEnd())
    }
    $child.Kill();$child.WaitForExit();$child.Dispose();$child=$null
    Check ([IO.File]::ReadAllText($viewer) -eq 'version-three') 'Interruption was not after activation'
    Launch @('--connection','configure','--data-root',$data)
    $receipt=Get-Content -Raw -LiteralPath (Join-Path $data 'maintenance\normal-launch.json')|ConvertFrom-Json
    Check ($receipt.version -eq 'version-two' -and $receipt.console -eq 0) 'Normal launch failed to restore and launch prior runtime'
    Same-Hash $viewer $currentHash
    Check ((Get-Content -Raw -LiteralPath $journal|ConvertFrom-Json).phase -eq 'rolled_back') 'Startup recovery not recorded'
    foreach($phase in @('prepared','activated')){
        $id=[Guid]::NewGuid().ToString('N');$previous=Join-Path $data ('maintenance\program-previous-'+$id)
        $stage=Join-Path $install ('.LanPilot-stage-'+$id)
        [IO.Directory]::Move($runtime,$previous);$null=New-Item -ItemType Directory -Path $stage
        if($phase -eq 'activated'){
            $null=New-Item -ItemType Directory -Path $runtime
            [IO.File]::WriteAllText((Join-Path $runtime 'Start-LanPilot.ps1'),"throw 'MUST NOT EXECUTE'")
        }
        Journal ([ordered]@{schema=2;phase=$phase;installRoot=$install;stage=$stage;previous=$previous;beforeHashes=$inventory;afterHashes=(Get-LanPilotProgramHashes $source)})
        Launch @('--connection','configure','--data-root',$data);Same-Hash $viewer $currentHash
        Check (-not (Test-Path -LiteralPath $stage)) 'Interrupted stage remained active'
    }
    Same-Hash (Join-Path $install 'LanPilot.exe') $anchor
    Same-Hash (Join-Path $install 'bootstrap\ProductInstall.psm1') $bootstrap
    Same-Hash $profile $profileHash;Same-Hash $identity $identityHash
    $freshInstall=Join-Path $root 'freshPrograms\LanPilot';$freshData=Join-Path $root 'freshState'
    Reject {Invoke-LanPilotProgramUpdate $source $freshInstall $freshData -Activate {throw 'Synthetic first-install failure'}}
    Check ((Test-Path -LiteralPath (Join-Path $freshInstall 'LanPilot.exe')) -and -not (Test-Path -LiteralPath (Join-Path $freshInstall 'runtime'))) 'Failed first install left active payload or lost bootstrap'
    $null=New-Item -ItemType Directory -Path (Join-Path $freshInstall 'runtime')
    Reject {$opened=Open-LanPilotInstalledRuntime $freshInstall $freshData;$opened.Lease.Dispose()}
    [IO.Directory]::Delete((Join-Path $freshInstall 'runtime'))
    Check ((Invoke-LanPilotProgramUpdate $source $freshInstall $freshData).Status -eq 'updated') 'First-install retry failed'
    $good=[IO.File]::ReadAllText($journal)
    $bad=$good|ConvertFrom-Json;$bad.stage=$root;Journal $bad
    Launch @('--check-startup','--data-root',$data) $false
    Reject {Invoke-LanPilotProgramUpdate $source $install $data};[IO.File]::WriteAllText($journal,$good)
    $bad=$good|ConvertFrom-Json;$bad.beforeHashes.'rwn-viewer.exe'='not-a-hash';Journal $bad
    Launch @('--check-startup','--data-root',$data) $false;[IO.File]::WriteAllText($journal,$good)
    $bootstrapScript=Join-Path $install 'bootstrap\Start-LanPilotBootstrap.ps1'
    [IO.File]::AppendAllText($bootstrapScript,"# integrity mutation")
    Launch @('--check-startup','--data-root',$data) $false
    Copy-Item -LiteralPath (Join-Path $source 'Start-LanPilotBootstrap.ps1') -Destination $bootstrapScript -Force
    [IO.File]::Move($bootstrapScript,($bootstrapScript+'.omitted'))
    Launch @('--check-startup','--data-root',$data) $false
    [IO.File]::Move(($bootstrapScript+'.omitted'),$bootstrapScript)
    Launch @('--check-startup','--data-root',$data)
    Launch @('--check-startup','--data-root','relative') $false
    Launch @('--check-startup','--maintenance','--data-root',$data) $false
    Launch @('--check-startup','--script','unexpected','--data-root',$data) $false
    Same-Hash $viewer $currentHash;Same-Hash $profile $profileHash;Same-Hash $identity $identityHash
    $bindings=Join-Path $data 'maintenance\fixture-bindings'
    [IO.File]::WriteAllText($bindings,'registered')
    $prepared=@{Calls=0}
    $result=Invoke-LanPilotProgramRemoval $install $data -CheckOnly -PrepareBindings {$prepared.Calls++} -Deactivate {throw 'Read-only removal probe invoked deletion'}
    Check ($result.Status -eq 'checked' -and $prepared.Calls -eq 1) 'Removal preflight skipped binding validation'
    Same-Hash $viewer $currentHash
    $outside=Join-Path $root 'unrelated fixture data'
    $null=New-Item -ItemType Directory -Path $outside
    [IO.File]::WriteAllText((Join-Path $outside 'preserve'),'keep')
    foreach($parent in @($install,$data)){
        $junction=Join-Path $parent 'foreign-link'
        $null=New-Item -ItemType Junction -Path $junction -Target $outside
        try {Reject {Invoke-LanPilotProgramRemoval $install $data -RemoveConfiguration}}
        finally {[IO.Directory]::Delete($junction)}
        Check ([IO.File]::ReadAllText((Join-Path $outside 'preserve')) -eq 'keep') 'Removal followed a linked directory'
        Same-Hash $viewer $currentHash
    }
    $owner=& (Get-Module ProductInstall) {
        param($program,$state)
        Open-LanPilotUpdateLock (Get-LanPilotInstallPaths $program $state)
    } $install $data
    try {Reject {Invoke-LanPilotProgramRemoval $install $data -Deactivate {[IO.File]::WriteAllText($bindings,'removed')}}}
    finally {$owner.Dispose()}
    Check ([IO.File]::ReadAllText($bindings) -eq 'registered') 'Busy removal touched registration bindings'
    $lease=Open-LanPilotInstalledRuntime $install $data
    try {Reject {Invoke-LanPilotProgramRemoval $install $data}}finally{$lease.Lease.Dispose()}
    Same-Hash $viewer $currentHash
    Reject {Invoke-LanPilotProgramRemoval $install $data -Deactivate {
        [IO.File]::WriteAllText($bindings,'removed');throw 'Synthetic binding removal failure'
    } -RestoreBindings {[IO.File]::WriteAllText($bindings,'registered')}}
    Check ([IO.File]::ReadAllText($bindings) -eq 'registered') 'Failed removal did not restore bindings'
    Same-Hash $viewer $currentHash;Same-Hash $profile $profileHash;Same-Hash $identity $identityHash
    $removal=Join-Path $data 'maintenance\program-removal.json'
    $goodRemoval=[IO.File]::ReadAllText($removal)
    $badRemoval=$goodRemoval|ConvertFrom-Json;$badRemoval.retired=$root
    [IO.File]::WriteAllText($removal,($badRemoval|ConvertTo-Json))
    Reject {Invoke-LanPilotProgramRemoval $install $data}
    [IO.File]::WriteAllText($removal,$goodRemoval)
    Same-Hash $viewer $currentHash
    $result=Invoke-LanPilotProgramRemoval $install $data -Deactivate {[IO.File]::WriteAllText($bindings,'removed')}
    Check ($result.Status -eq 'removed' -and -not $result.ConfigurationRemoved -and -not (Test-Path -LiteralPath $install)) 'Default removal left active programs'
    Same-Hash $profile $profileHash;Same-Hash $identity $identityHash
    Check (-not (Test-Path -LiteralPath $journal)) 'Uninstall left an active runtime journal'
    Check ((Invoke-LanPilotProgramUpdate $source $install $data).Status -eq 'updated') 'Reinstall with retained identity failed'
    Launch @('--check-startup','--data-root',$data)
    Same-Hash $profile $profileHash;Same-Hash $identity $identityHash
    $result=Invoke-LanPilotProgramRemoval $install $data -RemoveConfiguration
    Check ($result.ConfigurationRemoved -and -not (Test-Path -LiteralPath $data) -and -not (Test-Path -LiteralPath $install)) 'Explicit fixture state removal failed'
    # Terminate a remover after program retirement but before binding commit.
    # The next verified installer must recover programs/journal before compare.
    $removeScript=Join-Path $root 'interrupt-removal.ps1'
    [IO.File]::WriteAllText($removeScript,@'
param([string]$Package,[string]$Install,[string]$Data)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $Package 'ProductInstall.psm1') -Force
Invoke-LanPilotProgramRemoval $Install $Data -Deactivate {
    [IO.File]::WriteAllText((Join-Path $Data 'maintenance\removal-ready'),'ready')
    Start-Sleep -Seconds 30
}
'@)
    $info=[Diagnostics.ProcessStartInfo]::new()
    $info.FileName=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $info.Arguments='-NoProfile -ExecutionPolicy Bypass -File "'+$removeScript+'" -Package "'+$source+'" -Install "'+$freshInstall+'" -Data "'+$freshData+'"'
    $info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
    $child=[Diagnostics.Process]::Start($info)
    $ready=Join-Path $freshData 'maintenance\removal-ready';$deadline=[Diagnostics.Stopwatch]::StartNew()
    while(-not (Test-Path -LiteralPath $ready) -and -not $child.HasExited -and $deadline.Elapsed.TotalSeconds -lt 15){Start-Sleep -Milliseconds 20}
    if(-not (Test-Path -LiteralPath $ready)){
        if(-not $child.HasExited){$child.Kill();$child.WaitForExit()}
        throw ('Remover did not reach interruption point: '+$child.StandardError.ReadToEnd())
    }
    Reject {Invoke-LanPilotProgramUpdate $source $freshInstall (Join-Path $root 'competing state')}
    $child.Kill();$child.WaitForExit();$child.Dispose();$child=$null
    Check (-not (Test-Path -LiteralPath $freshInstall)) 'Removal interruption was not after retirement'
    Reject {Invoke-LanPilotProgramRemoval $freshInstall $freshData -CheckOnly}
    Check (-not (Test-Path -LiteralPath $freshInstall)) 'Read-only preflight repaired pending removal'
    Check ((Invoke-LanPilotProgramUpdate $source $freshInstall $freshData).Status -eq 'unchanged') 'Interrupted removal did not recover known programs'
    $recovered=Get-Content -Raw -LiteralPath (Join-Path $freshData 'maintenance\program-removal.json')|ConvertFrom-Json
    Check ($recovered.phase -eq 'rolled_back') 'Interrupted removal recovery was not recorded'

    # ---- Task 6 -----------------------------------------------------------
    $shell=New-Object -ComObject WScript.Shell
    $testKey='HKCU:\Software\LanPilot-WorkflowTest-'+[Guid]::NewGuid().ToString('N')
    $cleanupKeys.Add($testKey)
    function Lnk-Count([string]$Directory,[string]$Program){
        return @(Get-ChildItem -LiteralPath $Directory -Filter '*.lnk' -Force|Where-Object {
            $shell.CreateShortcut($_.FullName).TargetPath -ieq (Join-Path $Program 'LanPilot.exe')}).Count
    }

    # An older installation: an earlier stable bootstrap and a runtime (and
    # journal) without rwn-desktop-agent.exe. Its launch still passes, and a
    # new package upgrades the bootstrap and adds the agent.
    $legacyInstall=Join-Path $root 'legacyPrograms\LanPilot';$legacyData=Join-Path $root 'legacy state'
    Check ((Invoke-LanPilotProgramUpdate $source $legacyInstall $legacyData).Status -eq 'updated') 'Legacy fixture install failed'
    $legacyJournal=Join-Path $legacyData 'maintenance\program-transaction.json'
    $state=Get-Content -Raw -LiteralPath $legacyJournal|ConvertFrom-Json
    $state.afterHashes.PSObject.Properties.Remove('rwn-desktop-agent.exe')
    [IO.File]::WriteAllText($legacyJournal,($state|ConvertTo-Json -Depth 6))
    Remove-Item -LiteralPath (Join-Path $legacyInstall 'runtime\rwn-desktop-agent.exe')
    $oldBootstrap=Join-Path $legacyInstall 'bootstrap\Start-LanPilotBootstrap.ps1'
    [IO.File]::AppendAllText($oldBootstrap,"`r`n# an earlier stable bootstrap")
    $marker=Join-Path $legacyInstall 'bootstrap\bootstrap-state.json'
    $bootstrapState=Get-Content -Raw -LiteralPath $marker|ConvertFrom-Json
    $bootstrapState.files.'Start-LanPilotBootstrap.ps1'=Get-LanPilotInstallFileHash $oldBootstrap
    [IO.File]::WriteAllText($marker,($bootstrapState|ConvertTo-Json -Depth 4))
    $check=Invoke-LanPilotBoundedProcess (Join-Path $legacyInstall 'LanPilot.exe') @('--check-startup','--data-root',$legacyData) 30
    Check ($check.ExitCode -eq 0) ('A runtime without the host agent no longer starts: '+$check.ExitCode)
    Check ((Invoke-LanPilotProgramUpdate $source $legacyInstall $legacyData).Status -eq 'updated') 'Legacy installation was not upgraded'
    Same-Hash $oldBootstrap (Get-LanPilotInstallFileHash (Join-Path $source 'Start-LanPilotBootstrap.ps1'))
    Check (Test-Path -LiteralPath (Join-Path $legacyInstall 'runtime\rwn-desktop-agent.exe') -PathType Leaf) 'Upgrade did not add the host agent'
    Check (@((Get-Content -Raw -LiteralPath $legacyJournal|ConvertFrom-Json).afterHashes.PSObject.Properties.Name) -contains 'rwn-desktop-agent.exe') 'Upgrade inventory misses the host agent'
    $check=Invoke-LanPilotBoundedProcess (Join-Path $legacyInstall 'LanPilot.exe') @('--check-startup','--data-root',$legacyData) 30
    Check ($check.ExitCode -eq 0) ('Upgraded installation does not start: '+$check.ExitCode)
    # A changed (not merely older) bootstrap is still refused.
    [IO.File]::AppendAllText($oldBootstrap,'# tampered')
    Reject {Invoke-LanPilotProgramUpdate $source $legacyInstall $legacyData}
    Copy-Item -LiteralPath (Join-Path $source 'Start-LanPilotBootstrap.ps1') -Destination $oldBootstrap -Force
    # Task 6 fix I1: a bootstrap upgrade interrupted after its marker was
    # rewritten (the journal and the previous file still there, a staged
    # file left over) recovers at the next install: the previous files and
    # their marker come back, the stale staging goes, and the upgrade runs again.
    $bootstrapDir=Join-Path $legacyInstall 'bootstrap'
    $interrupted=[Guid]::NewGuid().ToString('N')
    $previousBootstrap=$oldBootstrap+'.old-'+$interrupted
    [IO.File]::WriteAllText($previousBootstrap,([IO.File]::ReadAllText($oldBootstrap)+"`r`n# the bootstrap before the interrupted upgrade"))
    $current=(Get-Content -Raw -LiteralPath $marker|ConvertFrom-Json).files
    $from=[ordered]@{}
    foreach($name in @('LanPilot.exe','Start-LanPilotBootstrap.ps1','ProductInstall.psm1','TrustMaintenance.psm1','Uninstall-DesktopPreview.ps1')){$from[$name]=[string]$current.$name}
    $from['Start-LanPilotBootstrap.ps1']=Get-LanPilotInstallFileHash $previousBootstrap
    [IO.File]::WriteAllText((Join-Path $bootstrapDir 'bootstrap-upgrade.json'),([ordered]@{schema=1;id=$interrupted;from=$from}|ConvertTo-Json -Depth 4))
    $staleStaging=$oldBootstrap+'.'+$interrupted+'.new'
    [IO.File]::WriteAllText($staleStaging,'staged by the interrupted upgrade')
    $recovered=Invoke-LanPilotProgramUpdate $source $legacyInstall $legacyData
    Check ($recovered.Status -cin @('updated','unchanged')) ('Interrupted bootstrap upgrade did not recover: '+$recovered.Status)
    Same-Hash $oldBootstrap (Get-LanPilotInstallFileHash (Join-Path $source 'Start-LanPilotBootstrap.ps1'))
    Check (-not (Test-Path -LiteralPath (Join-Path $bootstrapDir 'bootstrap-upgrade.json'))) 'The bootstrap upgrade journal was left'
    Check (-not (Test-Path -LiteralPath $staleStaging) -and -not (Test-Path -LiteralPath $previousBootstrap)) 'Interrupted bootstrap upgrade files were left'
    $check=Invoke-LanPilotBoundedProcess (Join-Path $legacyInstall 'LanPilot.exe') @('--check-startup','--data-root',$legacyData) 30
    Check ($check.ExitCode -eq 0) ('Recovered installation does not start: '+$check.ExitCode)

    # R6.5 and the Run key: temporary folders and a temporary HKCU key, never
    # the real desktop, Start menu or Run key.
    $desk=Join-Path $root 'desktop';$menu=Join-Path $root 'start menu programs'
    $null=New-Item -ItemType Directory -Path $desk,$menu
    $runKey=$testKey+'\Run'
    # Task 6 fix M6: only shortcuts this installation owns (the uninstall's
    # rule) are replaced or removed: an earlier preview entry of this install
    # goes; another installation's LanPilot.lnk and a user's own link to a
    # file inside this install stay untouched.
    $systemPowerShell=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $previewLink=$shell.CreateShortcut((Join-Path $menu 'LanPilot (TLS).lnk'))
    $previewLink.TargetPath=$systemPowerShell
    $previewLink.Arguments='-NoProfile -File "'+(Join-Path $legacyInstall 'Start-LanPilotTls.ps1')+'"'
    $previewLink.Save()
    $userLink=$shell.CreateShortcut((Join-Path $menu 'Viewer helper.lnk'))
    $userLink.TargetPath=Join-Path $legacyInstall 'runtime\rwn-viewer.exe'
    $userLink.Save()
    $otherInstall=Join-Path $root 'other install\LanPilot'
    $foreign=$shell.CreateShortcut((Join-Path $desk 'LanPilot.lnk'))
    $foreign.TargetPath=Join-Path $otherInstall 'LanPilot.exe'
    $foreign.Save()
    $foreignBytes=[Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $desk 'LanPilot.lnk')))
    Set-LanPilotEntryPoints -InstallRoot $legacyInstall -DataRoot $legacyData -DesktopDirectory $desk -StartMenuDirectory $menu -RunKey $runKey -WarningAction SilentlyContinue
    Check (-not (Test-Path -LiteralPath (Join-Path $menu 'LanPilot (TLS).lnk'))) 'An earlier entry of this installation was kept'
    Check (Test-Path -LiteralPath (Join-Path $menu 'Viewer helper.lnk')) 'A shortcut this installation does not own was removed'
    Check ([Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $desk 'LanPilot.lnk'))) -ceq $foreignBytes) 'Another installation''s shortcut was overwritten'
    Remove-Item -LiteralPath (Join-Path $menu 'Viewer helper.lnk'),(Join-Path $desk 'LanPilot.lnk')
    foreach($pass in 1,2){
        Set-LanPilotEntryPoints -InstallRoot $legacyInstall -DataRoot $legacyData -DesktopDirectory $desk -StartMenuDirectory $menu -RunKey $runKey
    }
    Check ((Lnk-Count $menu $legacyInstall) -eq 1 -and @(Get-ChildItem -LiteralPath $menu -Force).Count -eq 1 -and
           (Test-Path -LiteralPath (Join-Path $menu 'LanPilot.lnk'))) 'The Start menu must hold exactly one LanPilot entry'
    Check ((Lnk-Count $desk $legacyInstall) -eq 1 -and (Test-Path -LiteralPath (Join-Path $desk 'LanPilot.lnk'))) 'Desktop shortcut missing'
    $link=$shell.CreateShortcut((Join-Path $menu 'LanPilot.lnk'))
    Check ($link.Arguments -ceq ('--data-root "'+$legacyData+'"') -and $link.WorkingDirectory -ieq $legacyInstall) ('Start menu entry arguments: '+$link.Arguments)
    # The fixture data root is not the default one, so sign-in starts the tray
    # with it (as the app's own Run value does).
    $run=(Get-ItemProperty -LiteralPath $runKey -Name 'LanPilot').LanPilot
    Check ($run -ceq ('"'+(Join-Path $legacyInstall 'LanPilot.exe')+'" --tray --data-root "'+$legacyData+'"')) ('Run value: '+$run)

    # R6.3: the upgrade cleanup removes only the preview windows_host slot,
    # through the real native command and the slot's own records.
    $cData=Join-Path $root 'cleanup state'
    $kept=[ordered]@{}
    foreach($relative in @('connections\default.json','maintenance\trust-renewal.json','enrollment\enrollment.pending',
                           'identity\enrolled-v1\mac-pairing.bin','windows-lan-client\connection.json','desktop.json')){
        $file=Join-Path $cData $relative
        $null=New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($file)) -Force
        [IO.File]::WriteAllText($file,('keep:'+$relative))
        $kept[$file]=Get-LanPilotInstallFileHash $file
    }
    Check ((Remove-LanPilotPreviewHost -DataRoot $cData -Viewer $nativeViewer) -ceq 'absent') 'Absent preview slot was not reported absent'
    $slot=Join-Path $cData 'windows-lan-host'
    $null=New-Item -ItemType Directory -Path $slot
    $me=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $system=[Security.Principal.SecurityIdentifier]::new([Security.Principal.WellKnownSidType]::LocalSystemSid,$null)
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($me);$acl.SetAccessRuleProtection($true,$false)
    foreach($sid in @($me,$system)){
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    }
    # .NET rather than Set-Acl: under a pwsh-started ctest, Windows PowerShell
    # inherits a PSModulePath whose Microsoft.PowerShell.Security it cannot load.
    ([IO.DirectoryInfo]::new($slot)).SetAccessControl($acl)
    [IO.File]::WriteAllText((Join-Path $slot 'host.json'),'{"preview":"windows_host"}')
    $outside=Join-Path $root 'outside the slot'
    $null=New-Item -ItemType Directory -Path $outside
    [IO.File]::WriteAllText((Join-Path $outside 'preserve'),'keep')
    $junction=Join-Path $slot 'linked'
    $null=New-Item -ItemType Junction -Path $junction -Target $outside
    try {Reject {Remove-LanPilotPreviewHost -DataRoot $cData -Viewer $nativeViewer}}
    finally {[IO.Directory]::Delete($junction)}
    Check ([IO.File]::ReadAllText((Join-Path $outside 'preserve')) -eq 'keep' -and (Test-Path -LiteralPath $slot)) 'A linked preview slot was followed'
    $removed=Remove-LanPilotPreviewHost -DataRoot $cData -Viewer $nativeViewer
    Check ($removed -ceq 'removed' -and -not (Test-Path -LiteralPath $slot)) ('Preview slot not removed: '+$removed)
    foreach($entry in $kept.GetEnumerator()){Same-Hash $entry.Key $entry.Value}
    Check ((Remove-LanPilotPreviewHost -DataRoot $cData -Viewer $nativeViewer) -ceq 'absent') 'Second cleanup was not a no-op'

    # R6.4: uninstall removes the service (one elevated --uninstall-service of
    # the hash-verified, pinned runtime agent, only when the service exists),
    # the shortcuts, the Run value and the Apps entry; it keeps user data.
    $registration=$testKey+'\Uninstall\LanPilot'
    $null=New-Item -Path $registration -Force
    $null=New-ItemProperty -Path $registration -Name 'InstallLocation' -Value $legacyInstall -PropertyType String -Force
    $locations=@{Desktop=$desk;StartMenu=$menu;RunKey=$runKey;Registration=$registration;
                 TaskName=('LanPilot-WorkflowTest-'+[Guid]::NewGuid().ToString('N'))}
    $agent=Join-Path $legacyInstall 'runtime\rwn-desktop-agent.exe'
    $elevations=[Collections.Generic.List[string]]::new()
    $accept={param($Program,$Arguments)
        $elevations.Add($Arguments)
        Check ($Program -ieq $agent) ('Elevated another program: '+$Program)
        $pinned=$false
        try {[IO.File]::Open($Program,'Open','ReadWrite','ReadWrite').Dispose()} catch {$pinned=$true}
        Check $pinned 'The agent was not pinned while elevated'
        return 0}
    $legacyProfile=Join-Path $legacyData 'connections\default.json'
    $null=New-Item -ItemType Directory -Path ([IO.Path]::GetDirectoryName($legacyProfile)) -Force
    [IO.File]::WriteAllText($legacyProfile,'{"paired":"keep"}');$legacyProfileHash=Get-LanPilotInstallFileHash $legacyProfile
    # Declined administrator prompt: nothing is removed.
    Reject {Invoke-LanPilotUninstall -InstallRoot $legacyInstall -ConfigRoot $legacyData -Locations $locations -ServiceExists {$true} -Elevate {
        param($Program,$Arguments) $elevations.Add($Arguments);throw [ComponentModel.Win32Exception]::new(1223)}}
    Check ($elevations.Count -eq 1 -and (Test-Path -LiteralPath $legacyInstall) -and (Lnk-Count $menu $legacyInstall) -eq 1) 'Declined service removal removed the installation'
    # A changed agent is never elevated.
    $agentBytes=[IO.File]::ReadAllBytes($agent)
    [IO.File]::WriteAllText($agent,'tampered agent')
    $refusal=Refusal {Invoke-LanPilotUninstall -InstallRoot $legacyInstall -ConfigRoot $legacyData -Locations $locations -ServiceExists {$true} -Elevate $accept}
    Check ($elevations.Count -eq 1) 'A changed agent was elevated'
    # Task 7: the refusal names its remedy (setup swaps a changed runtime).
    Check ($refusal.Contains('Run LanPilot setup again')) ('A changed agent''s refusal gives no remedy: '+$refusal)
    [IO.File]::WriteAllBytes($agent,$agentBytes)
    # Task 6 fix I2(c): nor is one whose runtime folder holds a file the
    # inventory does not list (a DLL it would load beside itself).
    $planted=Join-Path $legacyInstall 'runtime\version.dll'
    [IO.File]::WriteAllText($planted,'planted')
    $refusal=Refusal {Invoke-LanPilotUninstall -InstallRoot $legacyInstall -ConfigRoot $legacyData -Locations $locations -ServiceExists {$true} -Elevate $accept}
    Check ($elevations.Count -eq 1 -and (Test-Path -LiteralPath $legacyInstall)) 'A runtime with an unlisted file was elevated'
    # Task 7: ... and says what to do: setup now swaps such a runtime folder.
    Check ($refusal.Contains('Run LanPilot setup again') -and -not $refusal.Contains($legacyInstall)) ('An unlisted file''s refusal gives no remedy: '+$refusal)
    Remove-Item -LiteralPath $planted
    # Final fix wave M10: the journal is read as strictly as the app's
    # runtime_inventory_hash reads it: a schema that is not the number 2 or an
    # installRoot that is not a string is untrusted, and nothing is elevated.
    $legacyJournal=Join-Path $legacyData 'maintenance\program-transaction.json'
    $journalText=[IO.File]::ReadAllText($legacyJournal)
    foreach($case in @(@{Name='schema';Value=$true},@{Name='schema';Value='2'},@{Name='installRoot';Value=@($legacyInstall)})){
        $loose=$journalText|ConvertFrom-Json
        $loose.($case.Name)=$case.Value
        [IO.File]::WriteAllText($legacyJournal,($loose|ConvertTo-Json -Depth 6))
        $refusal=Refusal {Invoke-LanPilotUninstall -InstallRoot $legacyInstall -ConfigRoot $legacyData -Locations $locations -ServiceExists {$true} -Elevate $accept}
        Check ($elevations.Count -eq 1 -and (Test-Path -LiteralPath $legacyInstall)) ('A loosely typed journal was trusted: '+$case.Name)
    }
    [IO.File]::WriteAllText($legacyJournal,$journalText)
    # Task 6 fix M4: the pinned file is the one asked for: a handle whose final
    # path is another (here through a junction) is refused.
    $pinReal=Join-Path $root 'pin target';$null=New-Item -ItemType Directory -Path $pinReal
    [IO.File]::WriteAllText((Join-Path $pinReal 'agent.bin'),'pinned')
    $pinLinked=Join-Path $root 'pin linked'
    $null=New-Item -ItemType Junction -Path $pinLinked -Target $pinReal
    $productModule=Get-Module ProductInstall
    try {
        $opened=& $productModule {param($Path) Open-LanPilotPinnedFile $Path} (Join-Path $pinReal 'agent.bin')
        try {
            $denied=$false
            try {[IO.File]::Open((Join-Path $pinReal 'agent.bin'),'Open','ReadWrite','ReadWrite').Dispose()} catch {$denied=$true}
            Check $denied 'The pinned file can still be written'
        } finally {$opened.Dispose()}
        Reject {(& $productModule {param($Path) Open-LanPilotPinnedFile $Path} (Join-Path $pinLinked 'agent.bin')).Dispose()}
    } finally {[IO.Directory]::Delete($pinLinked)}
    # Follow-up: antivirus or the indexer briefly holds a freshly written
    # file; the program-folder move retries a bounded number of times.
    Add-Type -TypeDefinition @'
public static class LanPilotTestHolder {
    public static void HoldFor(string path, int milliseconds) {
        var file = System.IO.File.Open(path, System.IO.FileMode.Open, System.IO.FileAccess.Read, System.IO.FileShare.None);
        new System.Threading.Thread(() => { System.Threading.Thread.Sleep(milliseconds); file.Dispose(); }).Start();
    }
}
'@
    $moveFrom=Join-Path $root 'move source';$null=New-Item -ItemType Directory -Path $moveFrom
    [IO.File]::WriteAllText((Join-Path $moveFrom 'held.bin'),'held')
    $moveTo=Join-Path $root 'move target'
    [LanPilotTestHolder]::HoldFor((Join-Path $moveFrom 'held.bin'),450)
    & $productModule {param($From,$To) Move-LanPilotDirectory $From $To} $moveFrom $moveTo
    Check ((Test-Path -LiteralPath (Join-Path $moveTo 'held.bin')) -and -not (Test-Path -LiteralPath $moveFrom)) 'A briefly held folder was not moved'
    [LanPilotTestHolder]::HoldFor((Join-Path $moveTo 'held.bin'),4000)
    $started=[DateTime]::UtcNow
    Reject {& $productModule {param($From,$To) Move-LanPilotDirectory $From $To} $moveTo $moveFrom}
    $waited=([DateTime]::UtcNow-$started).TotalMilliseconds
    Check ($waited -ge 600 -and $waited -lt 3000 -and (Test-Path -LiteralPath (Join-Path $moveTo 'held.bin'))) ('A held folder''s move is not bounded: '+$waited+' ms')
    Start-Sleep -Milliseconds 3500
    $elevations.Clear()
    $result=Invoke-LanPilotUninstall -InstallRoot $legacyInstall -ConfigRoot $legacyData -Locations $locations -ServiceExists {$true} -Elevate $accept
    Check ($elevations.Count -eq 1 -and $elevations[0] -ceq '--uninstall-service') ('Service removal elevations: '+($elevations -join ','))
    Check ($result.Status -eq 'removed' -and -not $result.ConfigurationRemoved -and -not (Test-Path -LiteralPath $legacyInstall)) 'Uninstall left the programs'
    Check (-not (Test-Path -LiteralPath (Join-Path $menu 'LanPilot.lnk')) -and -not (Test-Path -LiteralPath (Join-Path $desk 'LanPilot.lnk'))) 'Uninstall left a shortcut'
    Check (-not (@((Get-Item -LiteralPath $runKey).GetValueNames()) -contains 'LanPilot')) 'Uninstall left the Run value'
    Check (-not (Test-Path -LiteralPath $registration)) 'Uninstall left the Apps entry'
    Same-Hash $legacyProfile $legacyProfileHash
    # No service: no administrator prompt at all; the remove-data option removes user data.
    Check ((Invoke-LanPilotProgramUpdate $source $legacyInstall $legacyData).Status -eq 'updated') 'Reinstall failed'
    Set-LanPilotEntryPoints -InstallRoot $legacyInstall -DataRoot $legacyData -DesktopDirectory $desk -StartMenuDirectory $menu -RunKey $runKey
    $elevations.Clear()
    # Final fix wave I1: the app runs (it starts at sign-in) and holds the
    # runtime lease. The uninstall asks it to quit first; one that stays is
    # named in the refusal, and nothing is removed.
    $fakeViewer=Join-Path $legacyInstall 'runtime\rwn-viewer.exe'
    Copy-Item -LiteralPath $AppFixture -Destination $fakeViewer -Force
    $lease=Join-Path $legacyData 'maintenance\runtime-in-use.lock'
    function Start-FakeApp([string[]]$Extra){
        $process=Start-Process -FilePath $fakeViewer -ArgumentList (@('--fake-app',('"'+$lease+'"'))+$Extra) -PassThru
        $deadline=[DateTime]::UtcNow.AddSeconds(15)
        while([DateTime]::UtcNow -lt $deadline){
            if(Test-Path -LiteralPath $lease){try {[IO.File]::Open($lease,'Open','Read','Read').Dispose()} catch {return $process}}
            Check (-not $process.HasExited) ('The fake app ended: '+$process.ExitCode)
            Start-Sleep -Milliseconds 50
        }
        throw 'The fake app never held the runtime lease'
    }
    $stubborn=Start-FakeApp @('--stubborn')
    try {
        $refusal=Refusal {Invoke-LanPilotUninstall -InstallRoot $legacyInstall -ConfigRoot $legacyData -Locations $locations -ServiceExists {$false} -Elevate $accept -RemoveConfiguration -QuitSeconds 2}
        Check ($refusal -ceq (Get-LanPilotUninstallText 'uninstall_app_running' $false)) ('An app that stays running is not named: '+$refusal)
        Check ((Test-Path -LiteralPath $fakeViewer) -and (Test-Path -LiteralPath $legacyProfile) -and (Lnk-Count $menu $legacyInstall) -eq 1) 'A refused uninstall removed something'
    } finally {if(-not $stubborn.HasExited){$stubborn.Kill();$stubborn.WaitForExit()};$stubborn.Dispose()}
    # Follow-up: an uninstall that asked the app to quit and then stopped (the
    # administrator prompt declined) starts it again in the notification
    # area, so its consent client comes back. A recorder stands in for the
    # start; nothing here starts the real app.
    $relaunches=[Collections.Generic.List[string]]::new()
    $record={param($Launcher) $relaunches.Add($Launcher)}
    $decline={param($Program,$Arguments) $elevations.Add($Arguments);throw [ComponentModel.Win32Exception]::new(1223)}
    $app=Start-FakeApp @()
    try {
        Reject {Invoke-LanPilotUninstall -InstallRoot $legacyInstall -ConfigRoot $legacyData -Locations $locations -ServiceExists {$true} -Elevate $decline -Relaunch $record}
        Check ($app.WaitForExit(5000) -and $app.ExitCode -eq 0) 'The declined uninstall did not ask the app to quit'
    } finally {if(-not $app.HasExited){$app.Kill();$app.WaitForExit()};$app.Dispose()}
    Check ($relaunches.Count -eq 1 -and $relaunches[0] -ieq (Join-Path $legacyInstall 'LanPilot.exe') -and
           (Lnk-Count $menu $legacyInstall) -eq 1) ('A declined uninstall did not start the app it closed again: '+($relaunches -join ','))
    # No app was running: nothing is started.
    $relaunches.Clear()
    Reject {Invoke-LanPilotUninstall -InstallRoot $legacyInstall -ConfigRoot $legacyData -Locations $locations -ServiceExists {$true} -Elevate $decline -Relaunch $record}
    Check ($relaunches.Count -eq 0) 'A declined uninstall started an app that was not running'
    # A changed installation (setup must run again) never starts it.
    [IO.File]::WriteAllText($agent,'tampered agent')
    $app=Start-FakeApp @()
    try {
        $refusal=Refusal {Invoke-LanPilotUninstall -InstallRoot $legacyInstall -ConfigRoot $legacyData -Locations $locations -ServiceExists {$true} -Elevate $accept -Relaunch $record}
        Check ($app.WaitForExit(5000) -and $refusal.Contains('Run LanPilot setup again')) ('A changed agent''s uninstall: '+$refusal)
    } finally {if(-not $app.HasExited){$app.Kill();$app.WaitForExit()};$app.Dispose()}
    Check ($relaunches.Count -eq 0) 'A changed installation started the app again'
    [IO.File]::WriteAllBytes($agent,$agentBytes)
    $elevations.Clear()
    $app=Start-FakeApp @()
    try {
        $result=Invoke-LanPilotUninstall -InstallRoot $legacyInstall -ConfigRoot $legacyData -Locations $locations -ServiceExists {$false} -Elevate $accept -RemoveConfiguration
        Check ($app.WaitForExit(5000) -and $app.ExitCode -eq 0) 'The running app was not asked to quit'
    } finally {if(-not $app.HasExited){$app.Kill();$app.WaitForExit()};$app.Dispose()}
    # The refusal the user sees is strings.hpp's, in both languages, and the
    # Apps entry runs the uninstaller in its interactive (message box) mode.
    $stringsFile=[IO.Path]::GetFullPath((Join-Path $PackagingDirectory '..\..\viewer\ui\strings.hpp'))
    $stringsText=[IO.File]::ReadAllText($stringsFile,[Text.Encoding]::UTF8)
    foreach($key in @('uninstall_title','uninstall_app_running','uninstall_failed','uninstall_declined','uninstall_run_setup')){
        $entry=[regex]::Match($stringsText,'\{Str::'+$key+',\s*L"((?:[^"\\]|\\.)*)",\s*L"((?:[^"\\]|\\.)*)"\}')
        Check $entry.Success ('strings.hpp has no '+$key)
        Check ((Get-LanPilotUninstallText $key $true) -ceq [regex]::Unescape($entry.Groups[1].Value) -and
               (Get-LanPilotUninstallText $key $false) -ceq [regex]::Unescape($entry.Groups[2].Value)) ('The uninstaller''s '+$key+' differs from strings.hpp')
    }
    Check ($installer.Contains('+$ConfigRoot+''" -Interactive'')')) 'The Apps entry runs the uninstaller without its message box'
    $uninstallScript=[IO.File]::ReadAllText((Join-Path $PackagingDirectory 'Uninstall-DesktopPreview.ps1'))
    Check ($uninstallScript.Contains('[Windows.Forms.MessageBox]::Show(') -and $uninstallScript.Contains('if(-not $Interactive){throw}')) 'The uninstaller''s refusals are silent'
    # Follow-up (G4): the message box shows a fixed text for each kind of
    # failure, never the exception's own text (an I/O error names a path
    # inside the user's profile).
    $private='C:\Users\private-user\AppData\Local\Programs\LanPilot\runtime\rwn-viewer.exe'
    foreach($chinese in @($true,$false)){
        $shown=Get-LanPilotUninstallMessage ("Access to the path '"+$private+"' is denied.") $chinese
        Check ($shown -ceq (Get-LanPilotUninstallText 'uninstall_failed' $chinese) -and -not $shown.Contains('private-user') -and
               -not $shown.Contains(':\')) ('A failure with a path is shown with it: '+$shown)
        Check ((Get-LanPilotUninstallMessage 'The host service was not removed (administrator approval was not given). LanPilot was not uninstalled.' $chinese) -ceq
               (Get-LanPilotUninstallText 'uninstall_declined' $chinese)) 'A declined administrator prompt is not named'
        Check ((Get-LanPilotUninstallMessage 'The installed host agent changed. The host service and LanPilot were not removed. Run LanPilot setup again (it replaces the programs and keeps your settings and keys), then uninstall.' $chinese) -ceq
               (Get-LanPilotUninstallText 'uninstall_run_setup' $chinese)) 'A changed installation does not say to run setup again'
        Check ((Get-LanPilotUninstallMessage (Get-LanPilotUninstallText 'uninstall_app_running' $false) $chinese) -ceq
               (Get-LanPilotUninstallText 'uninstall_app_running' $chinese)) 'The running app refusal is not shown'
    }
    Check ($uninstallScript.Contains('Get-LanPilotUninstallMessage') -and $uninstallScript -notmatch '\+\s*\$reason' -and
           $uninstallScript -notmatch 'Exception\.Message\s*\+') 'The uninstaller still shows exception text'
    Check ($elevations.Count -eq 0 -and $result.ConfigurationRemoved -and -not (Test-Path -LiteralPath $legacyData)) 'Uninstall without a service elevated or kept requested data'
    Check ((Lnk-Count $menu $legacyInstall) -eq 0 -and (Lnk-Count $desk $legacyInstall) -eq 0) 'Uninstall without a service left a shortcut'
    Write-Output 'product_install_workflow=PASS first_install=1 identical_noop=1 upgrade=1 activation_rollback=1 killed_updater_normal_startup_recovery=1 damaged_candidate_recovery=1 first_install_quarantine=1 stable_bootstrap=1 runtime_lease=1 windowless_startup=1 windowless_maintenance=1 orphaned_maintenance_children=0 journal_path_guard=1 installation_owner=1 removal_serialized=1 removal_rollback=1 removal_recovery=1 default_state_preserved=1 retained_state_reinstall=1 explicit_fixture_state_removal=1 legacy_upgrade=1 one_start_menu_entry=1 run_key=1 preview_host_cleanup=1 uninstall_service=1 actual_install=0'
} finally {
    if($child){if(-not $child.HasExited){$child.Kill();$child.WaitForExit()};$child.Dispose()}
    foreach($key in $cleanupKeys){
        # Only the temporary test key this run created under HKCU:\Software.
        if($key -match '^HKCU:\\Software\\LanPilot-WorkflowTest-[0-9a-f]{32}$' -and (Test-Path -LiteralPath $key)){Remove-Item -LiteralPath $key -Recurse -Force}
    }
    $resolved=[IO.Path]::GetFullPath($root)
    if(-not $resolved.StartsWith($temp,[StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($resolved) -notmatch '^lanpilot-install-[0-9a-f]{32}$'){throw 'Refusing unexpected fixture cleanup target.'}
    if(Test-Path -LiteralPath $resolved){Remove-Item -LiteralPath $resolved -Recurse -Force}
}
