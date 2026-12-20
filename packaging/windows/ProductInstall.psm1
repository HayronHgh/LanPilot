Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'TrustMaintenance.psm1') -Force

function Get-LanPilotInstallFileHash([string]$Path) {
    $file=Assert-LanPilotMaintenancePath $Path
    $stream=[IO.File]::OpenRead($file)
    try {
        $sha=[Security.Cryptography.SHA256]::Create()
        try{return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','').ToLowerInvariant()}
        finally{$sha.Dispose()}
    } finally{$stream.Dispose()}
}

function Get-LanPilotLegacyProgramFiles {
    # A runtime installed before the host agent joined the package. Its
    # inventory stays valid (it launches); the next package adds the agent.
    return @('rwn-viewer.exe','rwn-maintenance-launcher.exe',
        'Start-DesktopPreview.ps1','Start-LanPilot.ps1','Start-LanPilotTls.ps1',
        'TlsConnectionSettings.psm1','TrustMaintenance.psm1','ProductInstall.psm1',
        'Maintain-LanPilotTrust.ps1','Invoke-LanPilotTrustMaintenance.ps1',
        'Register-LanPilotMaintenance.ps1','Update-LanPilotTrustBundle.ps1',
        'Uninstall-DesktopPreview.ps1')
}

function Get-LanPilotProgramFiles {
    # Program files only. No settings, certificates, private keys or logs.
    # rwn-desktop-agent.exe: the per-user copy setup and the app elevate,
    # after a hash check against this inventory, to install the host service.
    return @(Get-LanPilotLegacyProgramFiles)+@('rwn-desktop-agent.exe')
}

function Get-LanPilotProgramHashes([string]$Directory,[string[]]$Names=@(Get-LanPilotProgramFiles)) {
    $root=Assert-LanPilotMaintenancePath $Directory
    $hashes=[ordered]@{}
    foreach($name in $Names){
        $path=Assert-LanPilotMaintenancePath (Join-Path $root $name)
        $file=Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if($file.PSIsContainer -or $file.Length -lt 1 -or $file.Length -gt 268435456){
            throw ('Invalid program package member: '+$name)
        }
        if($file.Extension -in @('.ps1','.psm1') -and $file.Length -gt 1048576){throw 'Program script exceeds package bound.'}
        $hashes[$name]=Get-LanPilotInstallFileHash $path
    }
    return $hashes
}

function Get-LanPilotRuntimeHashes([string]$Directory) {
    # An installed runtime: the current inventory, or the legacy one when it
    # predates the host agent. A package is always hashed in full.
    $root=Assert-LanPilotMaintenancePath $Directory
    if(Test-Path -LiteralPath (Join-Path $root 'rwn-desktop-agent.exe')){return Get-LanPilotProgramHashes $root}
    return Get-LanPilotProgramHashes $root @(Get-LanPilotLegacyProgramFiles)
}

function Get-LanPilotMapNames($Map) {
    if($Map -is [Collections.IDictionary]){return @($Map.Keys)}
    return @($Map.PSObject.Properties.Name)
}

function Test-LanPilotSamePrograms($Left,$Right) {
    if($null -eq $Left -or $null -eq $Right){return $false}
    $names=@(Get-LanPilotMapNames $Left)
    if(@(Compare-Object $names @(Get-LanPilotMapNames $Right)).Count){return $false}
    foreach($name in $names){
        $leftHash=if($Left -is [Collections.IDictionary]){$Left[$name]}else{$Left.$name}
        $rightHash=if($Right -is [Collections.IDictionary]){$Right[$name]}else{$Right.$name}
        if($leftHash -cne $rightHash){return $false}
    }
    return $true
}

function Test-LanPilotOnlyListed([string]$Directory,[string[]]$Names) {
    # Task 7: a runtime folder holding anything its inventory does not list (a
    # folder, or a file such as a DLL a program would load beside itself) is
    # not "the same programs", whatever the listed files hash to: the install
    # then swaps the whole folder. Elevation and uninstall refuse such a
    # folder (Task 6 fix I2(c)) and tell the user to run setup again.
    $root=Assert-LanPilotMaintenancePath $Directory
    foreach($entry in @(Get-ChildItem -LiteralPath $root -Force -ErrorAction Stop)){
        if($entry.PSIsContainer -or $Names -notcontains $entry.Name){return $false}
    }
    return $true
}

function Assert-LanPilotTransactionPath([string]$Path,[string]$Parent,[string]$Prefix) {
    $full=Assert-LanPilotMaintenancePath $Path
    if(-not [IO.Path]::GetDirectoryName($full).Equals($Parent,[StringComparison]::OrdinalIgnoreCase) -or
        [IO.Path]::GetFileName($full) -notmatch ('^'+[regex]::Escape($Prefix)+'[0-9a-f]{32}$')){
        throw 'Untrusted program transaction path.'
    }
    return $full
}

function Move-LanPilotFailedStage([string]$Stage,[string]$Maintenance) {
    if(Test-Path -LiteralPath $Stage){
        $destination=Join-Path $Maintenance ('program-quarantine-'+[Guid]::NewGuid().ToString('N'))
        [IO.Directory]::Move($Stage,$destination)
    }
}

function Repair-LanPilotProgramTransaction([string]$Journal,[string]$InstallRoot,[string]$Maintenance) {
    if(-not (Test-Path -LiteralPath $Journal -PathType Leaf)){return}
    if((Get-Item -LiteralPath $Journal).Length -gt 8192){throw 'Program transaction journal exceeds bound.'}
    $state=Get-Content -LiteralPath $Journal -Raw -Encoding UTF8|ConvertFrom-Json
    if(@(Compare-Object @('schema','phase','installRoot','stage','previous') @($state.PSObject.Properties.Name)).Count -or
       $state.schema -ne 1 -or $state.phase -cnotin @('prepared','activated','committed','rolled_back') -or
       -not ([string]$state.installRoot).Equals($InstallRoot,[StringComparison]::OrdinalIgnoreCase)){
        throw 'Untrusted program transaction journal.'
    }
    $parent=[IO.Path]::GetDirectoryName($InstallRoot)
    $stage=Assert-LanPilotTransactionPath $state.stage $parent '.LanPilot-stage-'
    $previous=Assert-LanPilotTransactionPath $state.previous $Maintenance 'program-previous-'
    if($state.phase -in @('committed','rolled_back')){return}
    if(Test-Path -LiteralPath $previous -PathType Container){
        if(Test-Path -LiteralPath $InstallRoot){
            $failed=Join-Path $parent ('.LanPilot-stage-'+[Guid]::NewGuid().ToString('N'))
            [IO.Directory]::Move($InstallRoot,$failed)
            Move-LanPilotFailedStage $failed $Maintenance
        }
        [IO.Directory]::Move($previous,$InstallRoot)
    } elseif($state.phase -eq 'activated') {
        # An interrupted first install is not a proven activation. Quarantine it.
        if(Test-Path -LiteralPath $InstallRoot){
            $failed=Join-Path $parent ('.LanPilot-stage-'+[Guid]::NewGuid().ToString('N'))
            [IO.Directory]::Move($InstallRoot,$failed)
            Move-LanPilotFailedStage $failed $Maintenance
        }
    }
    Move-LanPilotFailedStage $stage $Maintenance
    $state.phase='rolled_back';Save-LanPilotMaintenanceState $Journal $state
}

function Get-LanPilotInstallPaths([string]$InstallRoot,[string]$DataRoot) {
    $install=Assert-LanPilotMaintenancePath $InstallRoot
    $data=Assert-LanPilotMaintenancePath $DataRoot
    if($data.Length -le 3){throw 'Persistent state may not use a drive root.'}
    $data=$data.TrimEnd([char[]]@('\','/'))
    if([IO.Path]::GetFileName($install) -cne 'LanPilot' -or
       $data.Equals($install,[StringComparison]::OrdinalIgnoreCase) -or
       $data.StartsWith($install+'\',[StringComparison]::OrdinalIgnoreCase) -or
       $install.StartsWith($data+'\',[StringComparison]::OrdinalIgnoreCase) -or
       -not [IO.Path]::GetPathRoot($install).Equals([IO.Path]::GetPathRoot($data),[StringComparison]::OrdinalIgnoreCase)){
        throw 'Program and persistent state require separate canonical roots on the same volume.'
    }
    return [pscustomobject]@{Install=$install;Data=$data;
        Runtime=(Assert-LanPilotMaintenancePath (Join-Path $install 'runtime'));
        Maintenance=(Assert-LanPilotMaintenancePath (Join-Path $data 'maintenance'))}
}

function Open-LanPilotUpdateLock($Paths) {
    # Kernel ownership survives deletion/recreation of the state directory and
    # cannot be bypassed by selecting another DataRoot for the same program.
    if(-not ('LanPilotInstallOperationLease' -as [type])){
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Threading;
using System.Collections.Generic;
public sealed class LanPilotInstallOperationLease : IDisposable {
 private static readonly object gate = new object();
 private static readonly HashSet<string> held = new HashSet<string>(StringComparer.Ordinal);
 private readonly string name;
 private Mutex mutex;
 private FileStream dataLock;
 private bool owned, disposed;
 private LanPilotInstallOperationLease(string value) { name = value; }
 public static LanPilotInstallOperationLease Acquire(string name) {
  lock(gate) { if(!held.Add(name)) throw new InvalidOperationException("LanPilot installation is busy."); }
  var lease = new LanPilotInstallOperationLease(name);
  try {
   lease.mutex = new Mutex(false, name);
   try { lease.owned = lease.mutex.WaitOne(0); }
   catch(AbandonedMutexException) { lease.owned = true; }
   if(!lease.owned) throw new InvalidOperationException("LanPilot installation is busy.");
   return lease;
  } catch { lease.Dispose(); throw; }
 }
 public void AttachDataLock(FileStream value) { dataLock = value; }
 public void ReleaseDataLock() { if(dataLock != null) { dataLock.Dispose(); dataLock = null; } }
 public void Dispose() {
  if(disposed) return;
  disposed = true;
  try { ReleaseDataLock(); }
  finally {
   try { if(owned) mutex.ReleaseMutex(); }
   finally {
    if(mutex != null) mutex.Dispose();
    lock(gate) { held.Remove(name); }
   }
  }
 }
}
'@
    }
    $sha=[Security.Cryptography.SHA256]::Create()
    try {$rootHash=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Paths.Install.ToUpperInvariant())))).Replace('-','')}
    finally {$sha.Dispose()}
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $operation=[LanPilotInstallOperationLease]::Acquire(('Global\LanPilot.Install.'+$sid+'.'+$rootHash))
    $lock=$null
    try {
    $maintenance=$Paths.Maintenance
    $null=New-Item -ItemType Directory -Path $maintenance -Force
    try {$lock=[IO.File]::Open((Join-Path $maintenance 'program-update.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)}
    catch {throw 'LanPilot is updating. Wait for the active operation to finish; no lock file was removed.'}
    try {
        # An unpackaged child may still inherit development-host MSIX storage
        # redirection. Validate the actual open handle before program mutation.
        Initialize-LanPilotFinalPath
        $physical=[Text.StringBuilder]::new(32768)
        $length=[LanPilotProgramInstallContext]::GetFinalPathNameByHandle($lock.SafeFileHandle,$physical,32768,0)
        if(-not $length -or $length -ge 32768 -or
           -not $physical.ToString().Equals(('\\?\'+(Join-Path $maintenance 'program-update.lock')),[StringComparison]::OrdinalIgnoreCase)){
            throw 'Install state is redirected. Run the installer from Windows Explorer. Programs were not changed.'
        }
        $operation.AttachDataLock($lock)
        return $operation
    } catch {$lock.Dispose();throw}
    } catch {if($lock){$lock.Dispose()};$operation.Dispose();throw}
}

function Initialize-LanPilotFinalPath {
    if(-not ('LanPilotProgramInstallContext' -as [type])){
        Add-Type -TypeDefinition @'
using System.Text;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class LanPilotProgramInstallContext {
 [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
 public static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder path, uint count, uint flags);
}
'@
    }
}

function Open-LanPilotPinnedFile([string]$Path) {
    # Task 6 fix M4: $Path opened for reading, sharing read only (nobody can
    # write, delete or rename it, or a folder above it, while it is open),
    # and only when the handle's final path is $Path itself: a link or a
    # redirection swapped in after the caller's checks is refused.
    Initialize-LanPilotFinalPath
    $full=[IO.Path]::GetFullPath($Path)
    $pin=[IO.File]::Open($full,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $physical=[Text.StringBuilder]::new(32768)
        $length=[LanPilotProgramInstallContext]::GetFinalPathNameByHandle($pin.SafeFileHandle,$physical,32768,0)
        if(-not $length -or $length -ge 32768 -or
           -not $physical.ToString().Equals(('\\?\'+$full),[StringComparison]::OrdinalIgnoreCase)){
            throw 'The file is not the one LanPilot installed.'
        }
        return $pin
    } catch {$pin.Dispose();throw}
}

function Get-LanPilotBootstrapFiles {
    return @('LanPilot.exe','Start-LanPilotBootstrap.ps1','ProductInstall.psm1','TrustMaintenance.psm1','Uninstall-DesktopPreview.ps1')
}

function Assert-LanPilotHashMap($Map) {
    if($null -eq $Map){throw 'Runtime hash inventory is missing.'}
    $names=@(Get-LanPilotMapNames $Map)
    # The current inventory, or one from before the host agent joined it.
    $expected=@(Get-LanPilotProgramFiles)
    if(@(Compare-Object $expected $names).Count){
        $expected=@(Get-LanPilotLegacyProgramFiles)
        if(@(Compare-Object $expected $names).Count){throw 'Unexpected runtime hash inventory.'}
    }
    foreach($name in $expected){
        $hash=if($Map -is [Collections.IDictionary]){$Map[$name]}else{$Map.$name}
        if($hash -isnot [string] -or $hash -cnotmatch '^[0-9a-f]{64}$'){throw 'Invalid runtime hash.'}
    }
}

function Get-LanPilotBootstrapTarget([string]$Name,$Paths) {
    if($Name -eq 'LanPilot.exe'){return (Join-Path $Paths.Install $Name)}
    return (Join-Path (Join-Path $Paths.Install 'bootstrap') $Name)
}

function Repair-LanPilotBootstrapUpgrade($Paths) {
    # An upgrade interrupted between its renames, or after it rewrote the
    # marker (Task 6 fix I1): put the verified previous files back (each was
    # kept as <name>.old-<id>), then the marker that names them (the journal's
    # `from` hashes), then forget the upgrade. Rolling back, never forward:
    # the next install upgrades again from a known state. Staged copies an
    # interrupted upgrade (or first install) left behind go too.
    $directory=Assert-LanPilotMaintenancePath (Join-Path $Paths.Install 'bootstrap')
    foreach($name in Get-LanPilotBootstrapFiles){
        $target=Get-LanPilotBootstrapTarget $name $Paths
        $folder=[IO.Path]::GetDirectoryName($target)
        if(-not (Test-Path -LiteralPath $folder -PathType Container)){continue}
        $pattern='^'+[regex]::Escape([IO.Path]::GetFileName($target))+'\.[0-9a-f]{32}\.new$'
        foreach($stale in @(Get-ChildItem -LiteralPath $folder -File -Force -ErrorAction Stop|Where-Object {$_.Name -cmatch $pattern})){
            Remove-Item -LiteralPath (Assert-LanPilotMaintenancePath $stale.FullName) -Force
        }
    }
    $journal=Join-Path $directory 'bootstrap-upgrade.json'
    if(-not (Test-Path -LiteralPath $journal -PathType Leaf)){return}
    if((Get-Item -LiteralPath $journal).Length -gt 8192){throw 'Bootstrap upgrade journal exceeds bound.'}
    $state=Get-Content -LiteralPath $journal -Raw -Encoding UTF8|ConvertFrom-Json
    if(@(Compare-Object @('schema','id','from') @($state.PSObject.Properties.Name)).Count -or $state.schema -ne 1 -or
       [string]$state.id -cnotmatch '^[0-9a-f]{32}$' -or
       @(Compare-Object @(Get-LanPilotBootstrapFiles) @($state.from.PSObject.Properties.Name)).Count){
        throw 'Untrusted bootstrap upgrade journal.'
    }
    $from=[ordered]@{}
    foreach($name in Get-LanPilotBootstrapFiles){
        $hash=[string]$state.from.$name
        if($hash -cnotmatch '^[0-9a-f]{64}$'){throw 'Untrusted bootstrap upgrade journal.'}
        $from[$name]=$hash
    }
    foreach($name in Get-LanPilotBootstrapFiles){
        $file=Assert-LanPilotMaintenancePath (Get-LanPilotBootstrapTarget $name $Paths)
        $old=$file+'.old-'+$state.id
        $hash=$from[$name]
        if(Test-Path -LiteralPath $old -PathType Leaf){
            if((Get-LanPilotInstallFileHash $old) -cne $hash){throw 'Stable bootstrap integrity check failed.'}
            if(Test-Path -LiteralPath $file){
                $aside=$file+'.failed-'+[Guid]::NewGuid().ToString('N')
                [IO.File]::Move($file,$aside)
                try {Remove-Item -LiteralPath $aside -Force -ErrorAction Stop} catch {}
            }
            [IO.File]::Move($old,$file)
        }
    }
    # The marker may already name the new files; it names the restored ones.
    $marker=Join-Path $directory 'bootstrap-state.json'
    if(Test-Path -LiteralPath $marker -PathType Leaf){
        Save-LanPilotMaintenanceState $marker ([ordered]@{schema=1;runtimeSchema=2;files=$from})
    }
    Remove-Item -LiteralPath $journal -Force
}

function Update-LanPilotBootstrap([string]$Source,$Paths) {
    # Plan 2 Task 6: an installed bootstrap that passes its own integrity check
    # but came from an earlier package is replaced by this package's. A
    # changed (tampered) bootstrap was refused by Test-LanPilotBootstrap.
    $directory=Assert-LanPilotMaintenancePath (Join-Path $Paths.Install 'bootstrap')
    $marker=Join-Path $directory 'bootstrap-state.json'
    $state=Get-Content -LiteralPath $marker -Raw -Encoding UTF8|ConvertFrom-Json
    $wanted=[ordered]@{};$changed=$false
    foreach($name in Get-LanPilotBootstrapFiles){
        $wanted[$name]=Get-LanPilotInstallFileHash (Assert-LanPilotMaintenancePath (Join-Path $Source $name))
        if($wanted[$name] -cne [string]$state.files.$name){$changed=$true}
    }
    if(-not $changed){return}
    $id=[Guid]::NewGuid().ToString('N')
    $staged=@{}
    try {
        foreach($name in Get-LanPilotBootstrapFiles){
            if($wanted[$name] -ceq [string]$state.files.$name){continue}
            $to=Get-LanPilotBootstrapTarget $name $Paths
            $temporary=$to+'.'+$id+'.new'
            Copy-Item -LiteralPath (Join-Path $Source $name) -Destination $temporary
            $staged[$name]=$temporary
            if((Get-LanPilotInstallFileHash $temporary) -cne $wanted[$name]){throw 'Bootstrap staging hash mismatch.'}
        }
        $from=[ordered]@{};foreach($name in Get-LanPilotBootstrapFiles){$from[$name]=[string]$state.files.$name}
        $journal=Join-Path $directory 'bootstrap-upgrade.json'
        Save-LanPilotMaintenanceState $journal ([ordered]@{schema=1;id=$id;from=$from})
        try {
            foreach($name in Get-LanPilotBootstrapFiles){
                if(-not $staged.ContainsKey($name)){continue}
                $to=Get-LanPilotBootstrapTarget $name $Paths
                # A running LanPilot.exe can be renamed, not overwritten.
                [IO.File]::Move($to,($to+'.old-'+$id))
                [IO.File]::Move($staged[$name],$to);$staged.Remove($name)
            }
            Save-LanPilotMaintenanceState $marker ([ordered]@{schema=1;runtimeSchema=2;files=$wanted})
        } catch {Repair-LanPilotBootstrapUpgrade $Paths;throw}
        Remove-Item -LiteralPath $journal -Force
        foreach($name in Get-LanPilotBootstrapFiles){
            $old=(Get-LanPilotBootstrapTarget $name $Paths)+'.old-'+$id
            # A file still in use (the running LanPilot.exe) is left for later.
            if(Test-Path -LiteralPath $old){try {Remove-Item -LiteralPath $old -Force -ErrorAction Stop} catch {}}
        }
    } finally {
        foreach($temporary in @($staged.Values)){if(Test-Path -LiteralPath $temporary){Remove-Item -LiteralPath $temporary -Force}}
    }
}

function Initialize-LanPilotBootstrap([string]$Source,$Paths) {
    $directory=Assert-LanPilotMaintenancePath (Join-Path $Paths.Install 'bootstrap')
    $marker=Join-Path $directory 'bootstrap-state.json'
    if(Test-Path -LiteralPath $marker){
        Repair-LanPilotBootstrapUpgrade $Paths
        Test-LanPilotBootstrap $Paths
        Update-LanPilotBootstrap $Source $Paths
        return
    }
    $null=New-Item -ItemType Directory -Path $directory -Force
    $hashes=[ordered]@{}
    foreach($name in Get-LanPilotBootstrapFiles){
        $from=Assert-LanPilotMaintenancePath (Join-Path $Source $name)
        $to=if($name -eq 'LanPilot.exe'){Join-Path $Paths.Install $name}else{Join-Path $directory $name}
        $hash=Get-LanPilotInstallFileHash $from
        if(Test-Path -LiteralPath $to){
            if((Get-LanPilotInstallFileHash $to) -cne $hash){throw 'Incomplete bootstrap is from another package. Explicit bootstrap repair is required.'}
        } else {
            $temporary=$to+'.'+[Guid]::NewGuid().ToString('N')+'.new'
            Copy-Item -LiteralPath $from -Destination $temporary
            if((Get-LanPilotInstallFileHash $temporary) -cne $hash){throw 'Bootstrap staging hash mismatch.'}
            [IO.File]::Move($temporary,$to)
        }
        $hashes[$name]=$hash
    }
    Save-LanPilotMaintenanceState $marker ([ordered]@{schema=1;runtimeSchema=2;files=$hashes})
}

function Test-LanPilotBootstrap($Paths) {
    $directory=Assert-LanPilotMaintenancePath (Join-Path $Paths.Install 'bootstrap')
    $marker=Assert-LanPilotMaintenancePath (Join-Path $directory 'bootstrap-state.json')
    if((Get-Item -LiteralPath $marker).Length -gt 8192){throw 'Bootstrap marker exceeds bound.'}
    $state=Get-Content -LiteralPath $marker -Raw -Encoding UTF8|ConvertFrom-Json
    if($state.schema -ne 1 -or $state.runtimeSchema -ne 2 -or
       @(Compare-Object @(Get-LanPilotBootstrapFiles) @($state.files.PSObject.Properties.Name)).Count){throw 'Bootstrap contract is unsupported.'}
    foreach($name in Get-LanPilotBootstrapFiles){
        $file=if($name -eq 'LanPilot.exe'){Join-Path $Paths.Install $name}else{Join-Path $directory $name}
        $hash=$state.files.$name
        if($hash -isnot [string] -or $hash -cnotmatch '^[0-9a-f]{64}$' -or (Get-LanPilotInstallFileHash $file) -cne $hash){throw 'Stable bootstrap integrity check failed.'}
    }
}

function Read-LanPilotRuntimeJournal($Paths) {
    $journal=Assert-LanPilotMaintenancePath (Join-Path $Paths.Maintenance 'program-transaction.json')
    if(-not (Test-Path -LiteralPath $journal -PathType Leaf)){throw 'LanPilot runtime has not completed installation.'}
    if((Get-Item -LiteralPath $journal).Length -gt 8192){throw 'Runtime journal exceeds bound.'}
    $state=Get-Content -LiteralPath $journal -Raw -Encoding UTF8|ConvertFrom-Json
    # Final fix wave M10: as strict as the app's runtime_inventory_hash: the
    # schema is the integer 2 (not "2" or true, which -ne would let through),
    # the phase and installRoot are strings.
    if($state -isnot [Management.Automation.PSCustomObject] -or
       @(Compare-Object @('schema','phase','installRoot','stage','previous','beforeHashes','afterHashes') @($state.PSObject.Properties.Name)).Count -or
       ($state.schema -isnot [int] -and $state.schema -isnot [long]) -or $state.schema -ne 2 -or
       $state.phase -isnot [string] -or $state.phase -cnotin @('prepared','activated','committed','rolled_back') -or
       $state.installRoot -isnot [string] -or
       -not $state.installRoot.Equals($Paths.Install,[StringComparison]::OrdinalIgnoreCase)){
        throw 'Untrusted runtime journal.'
    }
    $null=Assert-LanPilotTransactionPath $state.stage $Paths.Install '.LanPilot-stage-'
    $null=Assert-LanPilotTransactionPath $state.previous $Paths.Maintenance 'program-previous-'
    if($null -ne $state.beforeHashes){Assert-LanPilotHashMap $state.beforeHashes}
    Assert-LanPilotHashMap $state.afterHashes
    return $state
}

function Assert-LanPilotRuntimeHashes([string]$Directory,$Hashes) {
    # Over the inventory's own names: a legacy runtime has no host agent.
    if($null -eq $Hashes -or
       -not (Test-LanPilotSamePrograms (Get-LanPilotProgramHashes $Directory @(Get-LanPilotMapNames $Hashes)) $Hashes)){
        throw 'Runtime integrity check failed. No unverified program was launched.'
    }
}

function Repair-LanPilotRuntimeTransaction($Paths) {
    $state=Read-LanPilotRuntimeJournal $Paths
    if($state.phase -eq 'committed'){Assert-LanPilotRuntimeHashes $Paths.Runtime $state.afterHashes;return $state}
    if($state.phase -eq 'rolled_back'){
        if($null -ne $state.beforeHashes){Assert-LanPilotRuntimeHashes $Paths.Runtime $state.beforeHashes}
        return $state
    }
    if(Test-Path -LiteralPath $state.previous -PathType Container){
        Assert-LanPilotRuntimeHashes $state.previous $state.beforeHashes
        if(Test-Path -LiteralPath $Paths.Runtime){Move-LanPilotFailedStage $Paths.Runtime $Paths.Maintenance}
        [IO.Directory]::Move($state.previous,$Paths.Runtime)
    } elseif($null -ne $state.beforeHashes){
        Assert-LanPilotRuntimeHashes $Paths.Runtime $state.beforeHashes
    } elseif(Test-Path -LiteralPath $Paths.Runtime){
        Move-LanPilotFailedStage $Paths.Runtime $Paths.Maintenance
    }
    Move-LanPilotFailedStage $state.stage $Paths.Maintenance
    $state.phase='rolled_back'
    Save-LanPilotMaintenanceState (Join-Path $Paths.Maintenance 'program-transaction.json') $state
    return $state
}

function Open-LanPilotInstalledRuntime([string]$InstallRoot,[string]$DataRoot) {
    $paths=Get-LanPilotInstallPaths $InstallRoot $DataRoot
    $lock=Open-LanPilotUpdateLock $paths
    try {
        Repair-LanPilotRemovalTransaction $paths
        Test-LanPilotBootstrap $paths
        $state=Repair-LanPilotRuntimeTransaction $paths
        if($state.phase -eq 'rolled_back' -and $null -eq $state.beforeHashes){throw 'No committed LanPilot runtime is available. Complete installation before launching.'}
        if(-not (Test-Path -LiteralPath $paths.Runtime -PathType Container)){throw 'No committed LanPilot runtime is available.'}
        $lease=[IO.File]::Open((Join-Path $paths.Maintenance 'runtime-in-use.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite)
        return [pscustomobject]@{Directory=$paths.Runtime;Lease=$lease;Recovered=($state.phase -eq 'rolled_back')}
    } finally {$lock.Dispose()}
}

function Assert-LanPilotRemovalTree([string]$Directory) {
    $root=Assert-LanPilotMaintenancePath $Directory
    if(-not (Test-Path -LiteralPath $root)){return}
    if(-not (Test-Path -LiteralPath $root -PathType Container)){throw 'Expected an owned removal directory.'}
    $pending=[Collections.Generic.Queue[string]]::new();$pending.Enqueue($root)
    $count=0
    while($pending.Count){
        foreach($entry in Get-ChildItem -LiteralPath $pending.Dequeue() -Force -ErrorAction Stop){
            if(++$count -gt 20000 -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)){
                throw 'Removal tree requires explicit review; no files were removed.'
            }
            if($entry.PSIsContainer){$pending.Enqueue($entry.FullName)}
        }
    }
}

function Read-LanPilotRemovalTransaction($Paths) {
    $file=Assert-LanPilotMaintenancePath (Join-Path $Paths.Maintenance 'program-removal.json')
    if(-not (Test-Path -LiteralPath $file -PathType Leaf)){return $null}
    if((Get-Item -LiteralPath $file).Length -gt 4096){throw 'Removal journal exceeds bound.'}
    $state=Get-Content -LiteralPath $file -Raw -Encoding UTF8|ConvertFrom-Json
    if(@(Compare-Object @('schema','phase','installRoot','retired','hadInstall') @($state.PSObject.Properties.Name)).Count -or
       ($state.schema -isnot [int] -and $state.schema -isnot [long]) -or $state.schema -ne 1 -or
       $state.hadInstall -isnot [bool] -or $state.phase -cnotin @('prepared','removed','rolled_back') -or
       -not ([string]$state.installRoot).Equals($Paths.Install,[StringComparison]::OrdinalIgnoreCase)){
        throw 'Untrusted removal journal.'
    }
    $null=Assert-LanPilotTransactionPath $state.retired $Paths.Maintenance 'program-removed-'
    return $state
}

function Get-LanPilotRemovedJournal($Paths,$State) {
    $id=[IO.Path]::GetFileName([string]$State.retired).Substring('program-removed-'.Length)
    return (Assert-LanPilotMaintenancePath (Join-Path $Paths.Maintenance ('program-transaction-uninstalled-'+$id+'.json')))
}

function Repair-LanPilotRemovalTransaction($Paths) {
    $state=Read-LanPilotRemovalTransaction $Paths
    if($null -eq $state -or $state.phase -ne 'prepared'){return}
    $retired=Test-Path -LiteralPath $state.retired -PathType Container
    $installed=Test-Path -LiteralPath $Paths.Install -PathType Container
    if($retired){
        if($installed){throw 'Removal recovery found conflicting program directories.'}
        Assert-LanPilotRemovalTree $state.retired
        [IO.Directory]::Move($state.retired,$Paths.Install)
    } elseif(-not $installed -and $state.hadInstall){throw 'Removal recovery cannot find the previous programs.'}
    $archived=Get-LanPilotRemovedJournal $Paths $state
    $journal=Join-Path $Paths.Maintenance 'program-transaction.json'
    if(Test-Path -LiteralPath $archived -PathType Leaf){
        if(Test-Path -LiteralPath $journal){throw 'Removal recovery found conflicting runtime journals.'}
        [IO.File]::Move($archived,$journal)
    }
    $state.phase='rolled_back'
    Save-LanPilotMaintenanceState (Join-Path $Paths.Maintenance 'program-removal.json') $state
}

function Invoke-LanPilotProgramRemoval {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$InstallRoot,
          [Parameter(Mandatory)][string]$DataRoot,
          [scriptblock]$PrepareBindings={},[scriptblock]$Deactivate={},[scriptblock]$RestoreBindings={},
          [switch]$RemoveConfiguration,[switch]$CheckOnly)
    $paths=Get-LanPilotInstallPaths $InstallRoot $DataRoot
    $lock=Open-LanPilotUpdateLock $paths
    $lease=$null
    try {
        if($CheckOnly){
            $pending=Read-LanPilotRemovalTransaction $paths
            if($null -ne $pending -and $pending.phase -eq 'prepared'){throw 'Removal is pending; run a verified installer to repair it.'}
        }else{Repair-LanPilotRemovalTransaction $paths}
        try {$lease=[IO.File]::Open((Join-Path $paths.Maintenance 'runtime-in-use.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)}
        catch {throw 'Close LanPilot before removing it. Its active launch was not stopped.'}
        foreach($process in @(Get-Process -Name 'LanPilot','rwn-viewer','rwn-maintenance-launcher' -ErrorAction SilentlyContinue)){
            if(-not $process.Path -or $process.Path.StartsWith($paths.Install+'\',[StringComparison]::OrdinalIgnoreCase)){
                throw 'Close LanPilot before removing it. Its running process was not stopped.'
            }
        }
        Assert-LanPilotRemovalTree $paths.Install
        if($RemoveConfiguration){Assert-LanPilotRemovalTree $paths.Data}
        & $PrepareBindings
        if($CheckOnly){return [pscustomobject]@{Status='checked';ConfigurationRemoved=$false;CleanupPending=$false}}
        $id=[Guid]::NewGuid().ToString('N')
        $retired=Assert-LanPilotTransactionPath (Join-Path $paths.Maintenance ('program-removed-'+$id)) $paths.Maintenance 'program-removed-'
        $marker=Join-Path $paths.Maintenance 'program-removal.json'
        $state=[ordered]@{schema=1;phase='prepared';installRoot=$paths.Install;retired=$retired;
            hadInstall=[bool](Test-Path -LiteralPath $paths.Install -PathType Container)}
        Save-LanPilotMaintenanceState $marker $state
        $bindingsStarted=$false
        try {
            if(Test-Path -LiteralPath $paths.Install){Move-LanPilotDirectory $paths.Install $retired}
            $bindingsStarted=$true
            & $Deactivate
            $journal=Assert-LanPilotMaintenancePath (Join-Path $paths.Maintenance 'program-transaction.json')
            if(Test-Path -LiteralPath $journal -PathType Leaf){[IO.File]::Move($journal,(Get-LanPilotRemovedJournal $paths $state))}
            $state.phase='removed';Save-LanPilotMaintenanceState $marker $state
        } catch {
            # Only fixed, validated local paths are recovered. A subsequent
            # installer also repairs pending removal before touching programs.
            Repair-LanPilotRemovalTransaction $paths
            if($bindingsStarted){& $RestoreBindings}
            throw
        }
        $cleanupPending=$false
        if(Test-Path -LiteralPath $retired){
            Assert-LanPilotRemovalTree $retired
            try {Remove-Item -LiteralPath $retired -Recurse -Force -ErrorAction Stop}
            catch {$cleanupPending=$true}
        }
        if($RemoveConfiguration){
            # The per-installation mutex stays owned while state-file handles
            # close. Another launch/install cannot recreate this directory
            # during deletion, even with a different DataRoot.
            $lease.Dispose();$lease=$null;$lock.ReleaseDataLock()
            Assert-LanPilotRemovalTree $paths.Data
            Remove-Item -LiteralPath $paths.Data -Recurse -Force -ErrorAction Stop
        }
        return [pscustomobject]@{Status='removed';ConfigurationRemoved=[bool]$RemoveConfiguration;CleanupPending=$cleanupPending}
    } finally {if($lease){$lease.Dispose()};$lock.Dispose()}
}

function Invoke-LanPilotProgramUpdate {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$SourceDirectory,
          [Parameter(Mandatory)][string]$InstallRoot,
          [Parameter(Mandatory)][string]$DataRoot,
          [scriptblock]$Activate={})
    $source=Assert-LanPilotMaintenancePath $SourceDirectory
    $paths=Get-LanPilotInstallPaths $InstallRoot $DataRoot
    if($source.Equals($paths.Install,[StringComparison]::OrdinalIgnoreCase) -or
       $source.StartsWith($paths.Install+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Update package must be outside the active installation.'}
    $expected=Get-LanPilotProgramHashes $source
    foreach($name in Get-LanPilotBootstrapFiles){
        $file=Get-Item -LiteralPath (Assert-LanPilotMaintenancePath (Join-Path $source $name)) -ErrorAction Stop
        if($file.PSIsContainer -or $file.Length -lt 1 -or $file.Length -gt 16777216){throw 'Incomplete bootstrap package.'}
    }
    $lock=Open-LanPilotUpdateLock $paths
    $lease=$null
    try {
        Repair-LanPilotRemovalTransaction $paths
        $journal=Join-Path $paths.Maintenance 'program-transaction.json'
        $marker=Join-Path $paths.Install 'bootstrap\bootstrap-state.json'
        if((Test-Path -LiteralPath $journal) -and -not (Test-Path -LiteralPath $marker)){
            if((Get-Item -LiteralPath $journal).Length -gt 8192){throw 'Program transaction journal exceeds bound.'}
            $legacy=Get-Content -Raw -LiteralPath $journal|ConvertFrom-Json
            if($legacy.schema -eq 1){
                Repair-LanPilotProgramTransaction $journal $paths.Install $paths.Maintenance
                [IO.File]::Move($journal,(Join-Path $paths.Maintenance ('program-transaction-v1-'+[Guid]::NewGuid().ToString('N')+'.json')))
            }
        }
        $null=New-Item -ItemType Directory -Path $paths.Install -Force
        Initialize-LanPilotBootstrap $source $paths
        if(Test-Path -LiteralPath $journal){$null=Repair-LanPilotRuntimeTransaction $paths}
        if(Test-Path -LiteralPath $paths.Runtime -PathType Container){
            if((Test-LanPilotOnlyListed $paths.Runtime @(Get-LanPilotMapNames $expected)) -and
               (Test-LanPilotSamePrograms $expected (Get-LanPilotRuntimeHashes $paths.Runtime))){
                # Program bytes stay unchanged, but a repeated installation must
                # still reconcile the stable launch/maintenance bindings.
                & $Activate $paths.Runtime
                return [pscustomobject]@{Status='unchanged';ProgramFiles=$expected.Count;StateReplaced=$false;Runtime=$paths.Runtime}
            }
        }
        try {$lease=[IO.File]::Open((Join-Path $paths.Maintenance 'runtime-in-use.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)}
        catch {throw 'Close LanPilot before updating. Its active launch was not stopped.'}
        foreach($process in @(Get-Process -Name 'rwn-viewer' -ErrorAction SilentlyContinue)){
            if(-not $process.Path -or $process.Path.Equals((Join-Path $paths.Runtime 'rwn-viewer.exe'),[StringComparison]::OrdinalIgnoreCase) -or
                $process.Path.Equals((Join-Path $paths.Install 'rwn-viewer.exe'),[StringComparison]::OrdinalIgnoreCase)){
                throw 'Close LanPilot before updating. Its running connection was not stopped.'
            }
        }
        $before=if(Test-Path -LiteralPath $paths.Runtime){Get-LanPilotRuntimeHashes $paths.Runtime}else{$null}
        $id=[Guid]::NewGuid().ToString('N')
        $stage=Join-Path $paths.Install ('.LanPilot-stage-'+$id)
        $previous=Join-Path $paths.Maintenance ('program-previous-'+$id)
        $null=New-Item -ItemType Directory -Path $stage
        try {
            foreach($name in Get-LanPilotProgramFiles){Copy-Item -LiteralPath (Join-Path $source $name) -Destination (Join-Path $stage $name)}
            Assert-LanPilotRuntimeHashes $stage $expected
        } catch {Move-LanPilotFailedStage $stage $paths.Maintenance;throw}
        $state=[ordered]@{schema=2;phase='prepared';installRoot=$paths.Install;stage=$stage;previous=$previous;beforeHashes=$before;afterHashes=$expected}
        Save-LanPilotMaintenanceState $journal $state
        try {
            if(Test-Path -LiteralPath $paths.Runtime){[IO.Directory]::Move($paths.Runtime,$previous)}
            $state.phase='activated';Save-LanPilotMaintenanceState $journal $state
            [IO.Directory]::Move($stage,$paths.Runtime)
            Assert-LanPilotRuntimeHashes $paths.Runtime $expected
            & $Activate $paths.Runtime
            $state.phase='committed';Save-LanPilotMaintenanceState $journal $state
            return [pscustomobject]@{Status='updated';ProgramFiles=$expected.Count;StateReplaced=$false;Runtime=$paths.Runtime}
        } catch {$null=Repair-LanPilotRuntimeTransaction $paths;throw}
    } finally {if($lease){$lease.Dispose()};$lock.Dispose()}
}

function Get-LanPilotEntryArguments([string]$InstallRoot,[string]$DataRoot,[string]$Connection) {
    $arguments=''
    $data=([IO.Path]::GetFullPath($DataRoot)).TrimEnd([char[]]@('\','/'))
    $default=[IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'LanPilot'))
    if(-not $data.Equals($default,[StringComparison]::OrdinalIgnoreCase)){$arguments='--data-root "'+$data+'"'}
    if($Connection -eq 'ssh'){$arguments=($arguments+' --connection ssh').Trim()}
    return $arguments
}

function Test-LanPilotOwnedShortcut([string]$Path,[string]$Install) {
    # A shortcut this installation made: it starts <install>\LanPilot.exe, or
    # (an earlier preview) the system PowerShell with one of its start scripts.
    # The uninstall and Set-LanPilotEntryPoints remove or replace only these.
    if((Get-Item -LiteralPath $Path -Force).Length -gt 65536){return $false}
    $link=(New-Object -ComObject WScript.Shell).CreateShortcut($Path)
    if($link.TargetPath -ieq (Join-Path $Install 'LanPilot.exe')){return $true}
    $systemHost=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if($link.TargetPath -ieq $systemHost){
        foreach($name in @('Start-LanPilot.ps1','Start-LanPilotTls.ps1','Start-DesktopPreview.ps1')){
            if($link.Arguments.Contains(('"'+(Join-Path $Install $name)+'"'))){return $true}
        }
    }
    return $false
}

function Set-LanPilotEntryPoints {
    # One entry point (Plan 2 Global Constraint): the desktop shortcut and the
    # single Start menu entry open <install>\LanPilot.exe; sign-in starts it
    # in the tray (Run value "<install>\LanPilot.exe" --tray, plus
    # --data-root "<root>" for a data root other than the default, as the app
    # itself writes it). Only shortcuts this installation owns are replaced
    # or removed (Task 6 fix M6): another installation's LanPilot.lnk stays,
    # with a warning. The callers pass the real folders and key; the workflow
    # test passes temporary ones.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$InstallRoot,
          [Parameter(Mandatory)][string]$DataRoot,
          [Parameter(Mandatory)][string]$DesktopDirectory,
          [Parameter(Mandatory)][string]$StartMenuDirectory,
          [Parameter(Mandatory)][string]$RunKey,
          [ValidateSet('','tls','ssh')][string]$Connection='')
    $install=Assert-LanPilotMaintenancePath $InstallRoot
    $launcher=Join-Path $install 'LanPilot.exe'
    if($launcher.Contains('"')){throw 'Unexpected launcher path.'}
    $arguments=Get-LanPilotEntryArguments $install $DataRoot $Connection
    $shell=New-Object -ComObject WScript.Shell
    foreach($folder in @($DesktopDirectory,$StartMenuDirectory)){
        $directory=Assert-LanPilotMaintenancePath $folder
        $null=New-Item -ItemType Directory -Path $directory -Force
        # Exactly one entry: earlier entries of this installation go.
        foreach($link in @(Get-ChildItem -LiteralPath $directory -Filter '*.lnk' -File -Force -ErrorAction SilentlyContinue)){
            if($link.Name -ieq 'LanPilot.lnk'){continue}
            if(Test-LanPilotOwnedShortcut $link.FullName $install){Remove-Item -LiteralPath $link.FullName -Force}
        }
        $path=Join-Path $directory 'LanPilot.lnk'
        if((Test-Path -LiteralPath $path) -and -not (Test-LanPilotOwnedShortcut $path $install)){
            Write-Warning 'A LanPilot shortcut of another installation was left in place.'
            continue
        }
        $shortcut=$shell.CreateShortcut($path)
        $shortcut.TargetPath=$launcher
        $shortcut.Arguments=$arguments
        $shortcut.WorkingDirectory=$install
        $shortcut.Description='LanPilot'
        $shortcut.IconLocation=$launcher
        $shortcut.Save()
    }
    $tray=('"'+$launcher+'" --tray '+(Get-LanPilotEntryArguments $install $DataRoot '')).TrimEnd()
    $null=New-Item -Path $RunKey -Force
    $null=New-ItemProperty -Path $RunKey -Name 'LanPilot' -Value $tray -PropertyType String -Force
}

function Remove-LanPilotPreviewHost {
    # R6.3: the preview builds' windows_host slot (<data>\windows-lan-host)
    # is retired by the native command, which removes only what the slot's
    # own journal records name (its certificates and keys) and the slot.
    # Mac pairings, connections, trust renewal and every other slot stay.
    # Nothing here reads, prints or logs a key, path inside the slot or secret.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$DataRoot,[Parameter(Mandatory)][string]$Viewer)
    $data=(Assert-LanPilotMaintenancePath $DataRoot).TrimEnd([char[]]@('\','/'))
    $slot=Join-Path $data 'windows-lan-host'
    if(-not (Test-Path -LiteralPath $slot)){return 'absent'}
    Assert-LanPilotRemovalTree $slot
    $viewerPath=Assert-LanPilotMaintenancePath $Viewer
    $result=Invoke-LanPilotBoundedProcess $viewerPath @('--retire-preview-host','--data-root',$data) 60
    $status=[regex]::Match([string]$result.Output,'(?m)^preview_host=(absent|removed|incomplete|refused)\r?$')
    if($result.ExitCode -eq 0 -and $status.Success -and $status.Groups[1].Value -cin @('absent','removed')){
        return $status.Groups[1].Value
    }
    throw 'The preview host settings could not be fully removed. Their records were kept, so a later update can try again.'
}

function Test-LanPilotHostService {
    $service=Get-Service -Name 'LanPilotHost' -ErrorAction SilentlyContinue
    return [bool]$service
}

function Invoke-LanPilotElevatedAgent([string]$Program,[string]$Arguments) {
    # The one administrator prompt; declining it throws (ERROR_CANCELLED).
    $process=Start-Process -FilePath $Program -ArgumentList $Arguments -Verb RunAs -WindowStyle Hidden -Wait -PassThru
    try {return $process.ExitCode} finally {$process.Dispose()}
}

function Get-LanPilotUninstallText([string]$Key,[bool]$Chinese) {
    # Final fix wave I1: the uninstaller's own words, the same as
    # viewer/ui/strings.hpp (product_install_workflow.ps1 compares them).
    # zh-TW as \u escapes: Windows PowerShell reads a BOM-less module as ANSI.
    $texts=@{
        uninstall_title=@('\u89e3\u9664\u5b89\u88dd LanPilot','Uninstall LanPilot')
        uninstall_app_running=@('LanPilot \u4ecd\u5728\u57f7\u884c\uff0c\u6240\u4ee5\u6c92\u6709\u89e3\u9664\u5b89\u88dd\u3002\u8acb\u5728\u901a\u77e5\u5340\u57df\u7684 LanPilot \u5716\u793a\u4e0a\u9078\u300c\u7d50\u675f LanPilot\u300d\uff0c\u7136\u5f8c\u518d\u89e3\u9664\u5b89\u88dd\u4e00\u6b21\u3002',
            'LanPilot is still running, so it was not uninstalled. Choose Quit LanPilot from its icon in the notification area, then uninstall again.')
        uninstall_failed=@('LanPilot \u6c92\u6709\u5b8c\u6210\u89e3\u9664\u5b89\u88dd\u3002\u8acb\u95dc\u9589\u6b63\u5728\u4f7f\u7528 LanPilot \u6a94\u6848\u7684\u7a0b\u5f0f\uff0c\u7136\u5f8c\u518d\u89e3\u9664\u5b89\u88dd\u4e00\u6b21\u3002',
            "LanPilot was not uninstalled. Close any program that is using LanPilot's files, then uninstall again.")
        uninstall_declined=@('\u6c92\u6709\u53d6\u5f97\u7cfb\u7d71\u7ba1\u7406\u54e1\u540c\u610f\uff0c\u6240\u4ee5\u4e3b\u6a5f\u670d\u52d9\u548c LanPilot \u90fd\u6c92\u6709\u79fb\u9664\u3002',
            'Administrator approval was not given, so the host service and LanPilot were not removed.')
        uninstall_run_setup=@('LanPilot \u7684\u7a0b\u5f0f\u6a94\u6848\u548c\u5b89\u88dd\u6642\u4e0d\u540c\uff0c\u6240\u4ee5\u6c92\u6709\u89e3\u9664\u5b89\u88dd\u3002\u8acb\u91cd\u65b0\u57f7\u884c LanPilot \u5b89\u88dd\u7a0b\u5f0f\uff08\u6703\u4fdd\u7559\u4f60\u7684\u8a2d\u5b9a\u8207\u91d1\u9470\uff09\uff0c\u7136\u5f8c\u518d\u89e3\u9664\u5b89\u88dd\u3002',
            "LanPilot's program files differ from what was installed, so it was not uninstalled. Run LanPilot setup again (it keeps your settings and keys), then uninstall.")
    }
    if(-not $texts.ContainsKey($Key)){throw 'Unknown uninstall text.'}
    if($Chinese){return [regex]::Unescape($texts[$Key][0])}
    return $texts[$Key][1]
}

function Get-LanPilotUninstallMessage([string]$Reason,[bool]$Chinese) {
    # Follow-up (G4): the message box text for a failed uninstall. Each known
    # refusal maps to its fixed text; anything else (an I/O error names a
    # path inside the user's profile) is the fixed uninstall_failed text.
    # The exception's own text is never shown.
    if($Reason -ceq (Get-LanPilotUninstallText 'uninstall_app_running' $false)){$key='uninstall_app_running'}
    elseif($Reason -clike '*(administrator approval was not given)*'){$key='uninstall_declined'}
    elseif($Reason -clike '*Run LanPilot setup again*'){$key='uninstall_run_setup'}
    else{$key='uninstall_failed'}
    return (Get-LanPilotUninstallText $key $Chinese)
}

function Test-LanPilotTraditionalChinese {
    # The app's rule (strings.hpp is_traditional_chinese): zh-TW, zh-HK,
    # zh-MO and zh-Hant read Traditional Chinese, everything else English.
    $id=[Globalization.CultureInfo]::CurrentUICulture.LCID
    return $id -in @(0x0404,0x0C04,0x1404,0x7C04)
}

function Request-LanPilotAppQuit([string]$Image,[int]$Seconds=10) {
    # Final fix wave I1: as setup's request_app_quit (installed_runtime.cpp):
    # posts LanPilot.App.Quit.v1 to every top-level LanPilot.App.v1 window
    # whose process runs exactly $Image, then waits up to $Seconds for those
    # windows to go and their processes to end. The app's own quit ends a
    # controlled session first (its Disconnect). none | quit | still_running.
    if(-not ('LanPilotAppQuit' -as [type])){
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class LanPilotAppQuit {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindowExW(IntPtr parent, IntPtr after, string type, string title);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern uint RegisterWindowMessageW(string name);
    [DllImport("user32.dll")] static extern bool PostMessageW(IntPtr window, uint message, IntPtr wparam, IntPtr lparam);
    [DllImport("user32.dll")] static extern bool IsWindow(IntPtr window);
    [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint access, bool inherit, uint id);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, StringBuilder name, ref uint size);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    public static string Request(string image, int milliseconds) {
        uint quit = RegisterWindowMessageW("LanPilot.App.Quit.v1");
        if (quit == 0) return "still_running";
        var windows = new List<IntPtr>();
        var processes = new List<IntPtr>();
        for (IntPtr window = FindWindowExW(IntPtr.Zero, IntPtr.Zero, "LanPilot.App.v1", null); window != IntPtr.Zero;
             window = FindWindowExW(IntPtr.Zero, window, "LanPilot.App.v1", null)) {
            uint id;
            GetWindowThreadProcessId(window, out id);
            IntPtr process = OpenProcess(0x1000 | 0x00100000, false, id);
            if (process == IntPtr.Zero) continue;
            var name = new StringBuilder(32768);
            uint size = (uint)name.Capacity;
            if (!QueryFullProcessImageNameW(process, 0, name, ref size) ||
                !string.Equals(name.ToString(), image, StringComparison.OrdinalIgnoreCase)) {
                CloseHandle(process);
                continue;
            }
            windows.Add(window);
            processes.Add(process);
        }
        if (windows.Count == 0) return "none";
        foreach (var window in windows) PostMessageW(window, quit, IntPtr.Zero, IntPtr.Zero);
        var deadline = DateTime.UtcNow.AddMilliseconds(milliseconds);
        bool gone = false;
        for (;;) {
            gone = true;
            for (int i = 0; i < windows.Count; ++i)
                if (IsWindow(windows[i]) || WaitForSingleObject(processes[i], 0) != 0) gone = false;
            if (gone || DateTime.UtcNow >= deadline) break;
            System.Threading.Thread.Sleep(50);
        }
        foreach (var process in processes) CloseHandle(process);
        return gone ? "quit" : "still_running";
    }
}
'@
    }
    return [LanPilotAppQuit]::Request([IO.Path]::GetFullPath($Image),[Math]::Max(0,$Seconds)*1000)
}

function Move-LanPilotDirectory([string]$From,[string]$To,[int]$Attempts=5,[int]$DelayMilliseconds=200) {
    # Follow-up: antivirus and the indexer briefly hold freshly written files,
    # so moving the program folder is retried a bounded number of times
    # (5 x 200 ms) on access denied or a sharing violation; then it fails as
    # before (and the caller rolls back).
    for($attempt=1;;$attempt++){
        try {[IO.Directory]::Move($From,$To);return}
        catch [UnauthorizedAccessException],[IO.IOException] {
            if($_.Exception -is [IO.DirectoryNotFoundException] -or $attempt -ge $Attempts){throw}
            Start-Sleep -Milliseconds $DelayMilliseconds
        }
    }
}

function Invoke-LanPilotUninstall {
    # R6.4: removes the host service (when present, through ONE elevated
    # --uninstall-service of the installed, hash-verified and pinned agent),
    # the programs, the shortcuts, the Run value, the maintenance task and the
    # Apps entry. User data stays unless -RemoveConfiguration.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$InstallRoot,
          [Parameter(Mandatory)][string]$ConfigRoot,
          [Parameter(Mandatory)][hashtable]$Locations,
          [scriptblock]$ServiceExists={Test-LanPilotHostService},
          [scriptblock]$Elevate={param($Program,$Arguments) Invoke-LanPilotElevatedAgent $Program $Arguments},
          [int]$QuitSeconds=10,
          # Follow-up: starts the app again after a failed uninstall that had
          # asked it to quit (tests pass a recorder).
          [scriptblock]$Relaunch={param($Launcher) Start-Process -FilePath $Launcher -ArgumentList '--tray' -WorkingDirectory ([IO.Path]::GetDirectoryName($Launcher))},
          [switch]$RemoveConfiguration,[switch]$CheckOnly)
    foreach($name in @('Desktop','StartMenu','RunKey','Registration','TaskName')){
        if(-not $Locations.ContainsKey($name) -or -not [string]$Locations[$name]){throw 'Incomplete uninstall locations.'}
    }
    $install=Assert-LanPilotMaintenancePath $InstallRoot
    $config=(Assert-LanPilotMaintenancePath $ConfigRoot).TrimEnd([char[]]@('\','/'))
    # Final fix wave I1: the app starts at sign-in and holds the runtime lease
    # while it runs, so the uninstall first asks it to quit (as an update
    # does; the app ends a controlled session first) and says so plainly if
    # it is still running. A check only asks nothing of the app.
    if(-not $CheckOnly){
        $quit=Request-LanPilotAppQuit (Join-Path $install 'runtime\rwn-viewer.exe') $QuitSeconds
        if($quit -ceq 'still_running'){throw (Get-LanPilotUninstallText 'uninstall_app_running' $false)}
    }
    try {
        return (Invoke-LanPilotUninstallSteps -Install $install -Config $config -Locations $Locations -ServiceExists $ServiceExists `
            -Elevate $Elevate -RemoveConfiguration:$RemoveConfiguration -CheckOnly:$CheckOnly)
    } catch {
        # Follow-up: the app was asked to quit and the uninstall then stopped
        # (declined, refused or failed; the programs stay): start it again in
        # the notification area, as sign-in would, so its consent client comes
        # back. Not for a changed installation (setup must run first), and
        # never when the app was not running. A failed start changes nothing.
        $failure=[string]$_.Exception.Message
        $launcher=Join-Path $install 'LanPilot.exe'
        if(-not $CheckOnly -and $quit -ceq 'quit' -and $failure -cnotlike '*Run LanPilot setup again*' -and
           (Test-Path -LiteralPath $launcher -PathType Leaf)){
            try {$null=& $Relaunch $launcher} catch {}
        }
        throw
    }
}

function Invoke-LanPilotUninstallSteps {
    param([string]$Install,[string]$Config,[hashtable]$Locations,[scriptblock]$ServiceExists,[scriptblock]$Elevate,
          [switch]$RemoveConfiguration,[switch]$CheckOnly)
    $install=$Install
    $config=$Config
    $launcher=Join-Path $install 'LanPilot.exe'
    $taskName=[string]$Locations.TaskName
    $registration=[string]$Locations.Registration
    $runKey=[string]$Locations.RunKey
    $links=@((Join-Path $Locations.Desktop 'LanPilot.lnk'),(Join-Path $Locations.StartMenu 'LanPilot.lnk'))
    $bindings=@{Shortcuts=@{};Task=$null;TaskXml=$null;TaskDisabled=$false;HadRegistration=$false;Registry=@();Run=$null}
    $prepare={
        # Snapshot ONLY this product's bindings, after installation ownership
        # and runtime leases have been acquired. No native key or trust operations.
        $bindings.Shortcuts=@{}
        foreach($shortcutPath in $links){
            if(-not (Test-Path -LiteralPath $shortcutPath)){continue}
            $null=Assert-LanPilotMaintenancePath $shortcutPath
            if((Get-Item -LiteralPath $shortcutPath).Length -gt 65536){throw 'Shortcut exceeds removal bound.'}
            if(-not (Test-LanPilotOwnedShortcut $shortcutPath $install)){throw 'LanPilot shortcut points to another installation; no bindings were removed.'}
            $bindings.Shortcuts[$shortcutPath]=[IO.File]::ReadAllBytes($shortcutPath)
        }
        $bindings.Task=Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        if($bindings.Task){
            $task=$bindings.Task
            $expectedArguments='--data-root "'+$config+'"'
            $native=$task.Actions.Count -eq 1 -and $task.Actions[0].Execute -ieq $launcher -and
                $task.Actions[0].Arguments -ceq ('--maintenance '+$expectedArguments)
            $legacy=$task.Actions.Count -eq 1 -and $task.Actions[0].Execute -ieq (Join-Path $install 'rwn-maintenance-launcher.exe') -and
                $task.Actions[0].Arguments -ceq $expectedArguments
            if(-not ($native -or $legacy)){throw 'Maintenance task points to another installation; no bindings were removed.'}
            $bindings.TaskXml=Export-ScheduledTask -TaskName $taskName
            if($bindings.TaskXml.Length -gt 65536){throw 'Task definition exceeds removal bound.'}
            $bindings.TaskDisabled=$task.State -eq 'Disabled'
        }
        $bindings.HadRegistration=Test-Path -LiteralPath $registration
        $bindings.Registry=@()
        if($bindings.HadRegistration){
            $record=Get-ItemProperty -LiteralPath $registration
            if(-not ([string]$record.InstallLocation).Equals($install,[StringComparison]::OrdinalIgnoreCase)){
                throw 'Apps registration refers to another installation.'
            }
            $key=Get-Item -LiteralPath $registration
            foreach($name in $key.GetValueNames()){
                $bindings.Registry+=@{Name=$name;Value=$key.GetValue($name,$null,
                    [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames);Kind=$key.GetValueKind($name)}
            }
        }
        # The Run value only when it starts this installation.
        $bindings.Run=$null
        if(Test-Path -LiteralPath $runKey){
            $value=(Get-Item -LiteralPath $runKey).GetValue('LanPilot',$null)
            if($value -is [string] -and $value.StartsWith('"'+$launcher+'"',[StringComparison]::OrdinalIgnoreCase)){$bindings.Run=$value}
        }
    }
    $deactivate={
        if($bindings.Task){Stop-ScheduledTask -TaskName $taskName;Unregister-ScheduledTask -TaskName $taskName -Confirm:$false}
        foreach($shortcutPath in @($bindings.Shortcuts.Keys)){Remove-Item -LiteralPath $shortcutPath -Force -ErrorAction Stop}
        if($null -ne $bindings.Run){Remove-ItemProperty -LiteralPath $runKey -Name 'LanPilot' -ErrorAction Stop}
        if($bindings.HadRegistration){Remove-Item -LiteralPath $registration -Recurse -Force -ErrorAction Stop}
    }
    $restore={
        # The engine restores the program directory before this callback.
        if($bindings.TaskXml){
            $null=Register-ScheduledTask -TaskName $taskName -Xml $bindings.TaskXml -Force
            if($bindings.TaskDisabled){$null=Disable-ScheduledTask -TaskName $taskName}
        }
        foreach($entry in $bindings.Shortcuts.GetEnumerator()){[IO.File]::WriteAllBytes($entry.Key,$entry.Value)}
        if($null -ne $bindings.Run){
            $null=New-Item -Path $runKey -Force
            $null=New-ItemProperty -LiteralPath $runKey -Name 'LanPilot' -Value $bindings.Run -PropertyType String -Force
        }
        if($bindings.HadRegistration){
            $null=New-Item -Path $registration -Force
            foreach($value in $bindings.Registry){
                $null=New-ItemProperty -LiteralPath $registration -Name $value.Name -Value $value.Value -PropertyType ([string]$value.Kind) -Force
            }
        }
    }
    # A read-only preflight first: nothing (the service included) is removed
    # unless the programs and bindings can be.
    $null=Invoke-LanPilotProgramRemoval -InstallRoot $install -DataRoot $config -RemoveConfiguration:$RemoveConfiguration -CheckOnly -PrepareBindings $prepare
    if($CheckOnly){return [pscustomobject]@{Status='checked';ConfigurationRemoved=$false;CleanupPending=$false;ServiceRemoved=$false}}
    $serviceRemoved=$false
    if(& $ServiceExists){
        $paths=Get-LanPilotInstallPaths $install $config
        $state=Read-LanPilotRuntimeJournal $paths
        $inventory=if($state.phase -eq 'committed'){$state.afterHashes}elseif($state.phase -eq 'rolled_back'){$state.beforeHashes}else{$null}
        $expected=if($null -ne $inventory){[string]$inventory.'rwn-desktop-agent.exe'}else{''}
        if($expected -cnotmatch '^[0-9a-f]{64}$'){throw 'The installed host agent cannot be verified. The host service and LanPilot were not removed.'}
        $agent=Assert-LanPilotMaintenancePath (Join-Path $paths.Runtime 'rwn-desktop-agent.exe')
        # Share-read only, and the file asked for (fix M4): the verified bytes
        # are the ones that run elevated.
        try {$pin=Open-LanPilotPinnedFile $agent}
        catch {throw 'The installed host agent cannot be verified. The host service and LanPilot were not removed.'}
        try {
            # Fix I2(c): the runtime folder holds only what the inventory lists,
            # so nothing else (a DLL it would load beside itself) runs elevated.
            $listed=@($inventory.PSObject.Properties.Name)
            foreach($entry in @(Get-ChildItem -LiteralPath $paths.Runtime -Force -ErrorAction Stop)){
                if($entry.PSIsContainer -or $listed -notcontains $entry.Name){
                    throw 'The installed runtime holds files LanPilot did not install. The host service and LanPilot were not removed. Run LanPilot setup again (it replaces the programs and keeps your settings and keys), then uninstall.'
                }
            }
            $sha=[Security.Cryptography.SHA256]::Create()
            try {$actual=([BitConverter]::ToString($sha.ComputeHash($pin))).Replace('-','').ToLowerInvariant()}
            finally {$sha.Dispose()}
            if($actual -cne $expected){throw 'The installed host agent changed. The host service and LanPilot were not removed. Run LanPilot setup again (it replaces the programs and keeps your settings and keys), then uninstall.'}
            try {$code=& $Elevate $agent '--uninstall-service'}
            catch {throw 'The host service was not removed (administrator approval was not given). LanPilot was not uninstalled.'}
            if($code -ne 0){throw 'The host service could not be removed. LanPilot was not uninstalled.'}
            $serviceRemoved=$true
        } finally {$pin.Dispose()}
    }
    $result=Invoke-LanPilotProgramRemoval -InstallRoot $install -DataRoot $config -RemoveConfiguration:$RemoveConfiguration `
        -PrepareBindings $prepare -Deactivate $deactivate -RestoreBindings $restore
    return [pscustomobject]@{Status=$result.Status;ConfigurationRemoved=$result.ConfigurationRemoved;
        CleanupPending=$result.CleanupPending;ServiceRemoved=$serviceRemoved}
}

Export-ModuleMember -Function Get-LanPilotProgramFiles,Get-LanPilotProgramHashes,Get-LanPilotInstallFileHash,Invoke-LanPilotProgramUpdate,Open-LanPilotInstalledRuntime,Invoke-LanPilotProgramRemoval,
    Set-LanPilotEntryPoints,Remove-LanPilotPreviewHost,Invoke-LanPilotUninstall,Request-LanPilotAppQuit,
    Get-LanPilotUninstallText,Get-LanPilotUninstallMessage,Test-LanPilotTraditionalChinese
