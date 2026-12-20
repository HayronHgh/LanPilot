param([Parameter(Mandatory)][string]$Setup,[Parameter(Mandatory)][string]$PackagingDirectory)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PackagingDirectory 'TrustMaintenance.psm1') -Force
function Check([bool]$Value,[string]$Reason){if(-not $Value){throw $Reason}}
$hostExe=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
foreach($flag in @('--check-ui','--check-package')){
    $result=Invoke-LanPilotBoundedProcess $Setup @($flag) 100
    Check ($result.ExitCode -eq 0) ('Setup probe failed: '+$flag+' '+$result.Error)
    # R6.1: the hidden install probe runs with the host option at its default (off): no elevation.
    # Final fix wave M8: an app the update closed is started again with --tray.
    if($flag -ceq '--check-ui'){Check ($result.Output.Contains('setup_ui=PASS host_option=0 elevations=0 app_relaunch=tray')) ('Setup UI probe: '+$result.Output)}
}
$result=Invoke-LanPilotBoundedProcess $Setup @('--script','untrusted.ps1') 10
Check ($result.ExitCode -ne 0) 'Setup accepts arbitrary script paths'
$bytes=[IO.File]::ReadAllBytes($Setup);$pe=[BitConverter]::ToInt32($bytes,0x3c)
Check ([BitConverter]::ToUInt16($bytes,$pe+24+68) -eq 2) 'Setup must use GUI subsystem'
Add-Type -AssemblyName System.IO.Compression
$root=Join-Path ([IO.Path]::GetTempPath()) ('lanpilot-setup-test-'+[Guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $root
$body=[IO.File]::ReadAllText((Join-Path $PackagingDirectory 'Setup-Driver.ps1'))
$content=[Text.Encoding]::UTF8.GetBytes('exact fixture bytes')
$sha=[Security.Cryptography.SHA256]::Create()
try{$hash=([BitConverter]::ToString($sha.ComputeHash($content))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
try {
    $layoutPath=Join-Path $root 'layout.bmp'
    $result=Invoke-LanPilotBoundedProcess $Setup @('--check-layout',$layoutPath) 15
    Check ($result.ExitCode -eq 0) 'Hidden setup layout could not render'
    $layoutBytes=[IO.File]::ReadAllBytes($layoutPath)
    Check ($layoutBytes.Length -gt 54 -and $layoutBytes[0] -eq 66 -and $layoutBytes[1] -eq 77) 'Invalid layout bitmap'
    Check ([BitConverter]::ToInt32($layoutBytes,18) -ge 600 -and [BitConverter]::ToInt32($layoutBytes,22) -le -530) 'Setup layout is clipped'
    $layoutBefore=[Convert]::ToBase64String($layoutBytes)
    $result=Invoke-LanPilotBoundedProcess $Setup @('--check-layout',$layoutPath) 15
    Check ($result.ExitCode -ne 0 -and [Convert]::ToBase64String([IO.File]::ReadAllBytes($layoutPath)) -ceq $layoutBefore) 'Layout overwrote an existing file'
    $result=Invoke-LanPilotBoundedProcess $Setup @('--check-layout','relative-layout.bmp') 15
    Check ($result.ExitCode -ne 0) 'Layout accepted a relative output path'
    # G3: the restyled setup at 100/150/200 % in zh-TW and en, every text in its box.
    $result=Invoke-LanPilotBoundedProcess $Setup @('--check-setup-layout') 60
    Check ($result.ExitCode -eq 0 -and $result.Output.Contains('setup_layout=PASS')) ('Setup layout probe failed: '+$result.Output+$result.Error)
    # R6.1 / R6.2: the host option after a (fixture) installation, with a fake
    # elevation that only records. Nothing here elevates, installs a service
    # or touches the real installation.
    $hostRoot=Join-Path $root 'host option'
    $hostInstall=Join-Path $hostRoot 'Programs\LanPilot';$hostData=Join-Path $hostRoot 'state'
    $null=New-Item -ItemType Directory -Path (Join-Path $hostInstall 'runtime'),(Join-Path $hostData 'maintenance') -Force
    [IO.File]::WriteAllText((Join-Path $hostInstall 'LanPilot.exe'),'fixture launcher')
    $hashes=[ordered]@{}
    foreach($name in @('rwn-viewer.exe','rwn-desktop-agent.exe','rwn-maintenance-launcher.exe','Start-DesktopPreview.ps1',
        'Start-LanPilot.ps1','Start-LanPilotTls.ps1','TlsConnectionSettings.psm1','TrustMaintenance.psm1','ProductInstall.psm1',
        'Maintain-LanPilotTrust.ps1','Invoke-LanPilotTrustMaintenance.ps1','Register-LanPilotMaintenance.ps1',
        'Update-LanPilotTrustBundle.ps1','Uninstall-DesktopPreview.ps1')){
        $file=Join-Path $hostInstall ('runtime\'+$name)
        [IO.File]::WriteAllText($file,('fixture:'+$name))
        $stream=[IO.File]::OpenRead($file);$sha=[Security.Cryptography.SHA256]::Create()
        try{$hashes[$name]=([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose();$stream.Dispose()}
    }
    $journalPath=Join-Path $hostData 'maintenance\program-transaction.json'
    function Write-HostJournal([string]$Phase){
        $state=[ordered]@{schema=2;phase=$Phase;installRoot=$hostInstall;stage=(Join-Path $hostInstall ('.LanPilot-stage-'+('0'*32)));
            previous=(Join-Path $hostData ('maintenance\program-previous-'+('0'*32)));beforeHashes=$null;afterHashes=$hashes}
        [IO.File]::WriteAllText($journalPath,($state|ConvertTo-Json -Depth 6))
    }
    function Host-Option([string]$Choice,[string]$Answer){
        $run=Invoke-LanPilotBoundedProcess $Setup @('--check-host-option',$hostRoot,$Choice,$Answer) 60
        Check ($run.ExitCode -eq 0) ('Host option probe failed: '+$run.ExitCode+' '+$run.Output+$run.Error)
        return $run.Output.Trim()
    }
    Write-HostJournal 'committed'
    $agentFile=(Join-Path $hostInstall 'runtime\rwn-desktop-agent.exe')
    $off=Host-Option 'off' 'installed'
    Check ($off -ceq 'setup_host_option=off installed=1 elevations=0') ('Unticked host option: '+$off)
    $on=Host-Option 'on' 'installed'
    Check ($on -ceq 'setup_host_option=installed installed=1 elevations=1 file=runtime-agent parameters=--install-service pinned=1') ('Ticked host option: '+$on)
    $declined=Host-Option 'on' 'declined'
    Check ($declined -ceq 'setup_host_option=declined installed=1 elevations=1 file=runtime-agent parameters=--install-service pinned=1') ('Declined administrator prompt: '+$declined)
    $failed=Host-Option 'on' 'failed'
    Check ($failed -ceq 'setup_host_option=failed installed=1 elevations=1 file=runtime-agent parameters=--install-service pinned=1') ('Failed service install: '+$failed)
    [IO.File]::WriteAllText($agentFile,'changed after installation')
    $changed=Host-Option 'on' 'installed'
    Check ($changed -ceq 'setup_host_option=unverified installed=1 elevations=0') ('A changed agent was elevated: '+$changed)
    [IO.File]::WriteAllText($agentFile,'fixture:rwn-desktop-agent.exe')
    # Task 6 fix I2(c): a runtime folder holding anything the inventory does not
    # list (a DLL the agent would load, a folder) is never elevated.
    foreach($plant in @('version.dll','nested')){
        $planted=Join-Path $hostInstall ('runtime\'+$plant)
        if($plant -eq 'nested'){$null=New-Item -ItemType Directory -Path $planted}else{[IO.File]::WriteAllText($planted,'planted')}
        $extra=Host-Option 'on' 'installed'
        Check ($extra -ceq 'setup_host_option=unverified installed=1 elevations=0') ('A runtime with an unlisted '+$plant+' was elevated: '+$extra)
        Remove-Item -LiteralPath $planted -Recurse -Force
    }
    $clean=Host-Option 'on' 'installed'
    Check ($clean -ceq 'setup_host_option=installed installed=1 elevations=1 file=runtime-agent parameters=--install-service pinned=1') ('Clean runtime: '+$clean)
    # Task 6 fix M7: an installed LanPilotHost (faked here) pre-ticks the option.
    foreach($case in @(@('present','setup_host_default=1'),@('absent','setup_host_default=0'))){
        $default=Invoke-LanPilotBoundedProcess $Setup @('--check-host-default',$case[0]) 30
        Check ($default.ExitCode -eq 0 -and $default.Output.Trim() -ceq $case[1]) ('Host option default ('+$case[0]+'): '+$default.Output)
    }
    Write-HostJournal 'prepared'
    $pending=Host-Option 'on' 'installed'
    Check ($pending -ceq 'setup_host_option=unverified installed=1 elevations=0') ('An uncommitted runtime was elevated: '+$pending)
    # Extract only the local preflight function; never run the production driver
    # or access the user's profile/key store in this isolated fixture.
    $tokens=$null;$parseErrors=$null
    $ast=[Management.Automation.Language.Parser]::ParseInput($body,[ref]$tokens,[ref]$parseErrors)
    $fn=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-LanPilotPersonalPair'},$true)
    Check ($null -ne $fn -and $parseErrors.Count -eq 0) 'Missing personal preflight'
    . ([scriptblock]::Create($fn.Extent.Text))
    function Read-LanPilotTlsSettings([string]$Path){return @{fixture=$true}}
    function Test-LanPilotTlsReadiness($Settings){return @{LocalIdentityReady=$script:fixtureIdentityReady}}
    $fixtureProfile=Join-Path $root 'profile.json'
    $script:fixtureIdentityReady=$true
    $rejected=$false;try{Assert-LanPilotPersonalPair $fixtureProfile}catch{$rejected=$true}
    Check $rejected 'Missing pairing was accepted'
    [IO.File]::WriteAllText($fixtureProfile,'fixture')
    $script:fixtureIdentityReady=$false
    $rejected=$false;try{Assert-LanPilotPersonalPair $fixtureProfile}catch{$rejected=$true}
    Check $rejected 'Unready existing identity was accepted'
    $script:fixtureIdentityReady=$true;Assert-LanPilotPersonalPair $fixtureProfile
    foreach($scenario in @('valid','tamper','missing','duplicate','traversal','unexpected','truncated')){
        $dir=Join-Path $root $scenario;$null=New-Item -ItemType Directory -Path $dir
        [IO.File]::WriteAllText((Join-Path $dir 'driver.ps1'),("`$expected=@{'fixture.txt'='$hash'}`r`n`$productVersion='0.1.0'`r`n"+$body),[Text.UTF8Encoding]::new($true))
        $file=[IO.File]::Create((Join-Path $dir 'payload.zip'))
        $zip=[IO.Compression.ZipArchive]::new($file,[IO.Compression.ZipArchiveMode]::Create,$true)
        try {
            if($scenario -ne 'missing'){
                $names=@('fixture.txt')
                if($scenario -eq 'duplicate'){$names+=@('fixture.txt')}
                if($scenario -eq 'traversal'){$names=@('../escape.txt')}
                if($scenario -eq 'unexpected'){$names+=@('unknown.txt')}
                foreach($name in $names){
                    $entry=$zip.CreateEntry($name);$stream=$entry.Open()
                    try{
                        $data=if($scenario -eq 'tamper'){[byte[]]@(0,1,2)}else{$content}
                        $stream.Write($data,0,$data.Length)
                    }finally{$stream.Dispose()}
                }
            }
        }finally{$zip.Dispose();$file.Dispose()}
        if($scenario -eq 'truncated'){[IO.File]::WriteAllBytes((Join-Path $dir 'payload.zip'),[byte[]]@(0,1,2))}
        $result=Invoke-LanPilotBoundedProcess $hostExe @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $dir 'driver.ps1'),'verify') 20
        Check (($result.ExitCode -eq 0) -eq ($scenario -eq 'valid')) ('Wrong package validation: '+$scenario)
        Check (-not (Test-Path -LiteralPath (Join-Path $dir 'escape.txt'))) 'Archive path escaped payload'
        # Task 6 fix M3: a damaged package is reported as an integrity failure.
        if($scenario -eq 'tamper'){Check ($result.Output -match '(?m)^setup_reason=integrity\r?$') ('Tampered package reason: '+$result.Output)}
    }
    # Exercise the real fixed driver's invocation with an inert installer fixture.
    # This does not run the production installer or touch Apps/tasks/desktop/state.
    $dir=Join-Path $root 'install-dispatch';$null=New-Item -ItemType Directory -Path $dir
    $fixture=[Text.Encoding]::UTF8.GetBytes('param([string]$ProductVersion) [IO.File]::WriteAllText((Join-Path $PSScriptRoot "called.txt"),$ProductVersion)')
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$hash=([BitConverter]::ToString($sha.ComputeHash($fixture))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
    [IO.File]::WriteAllText((Join-Path $dir 'driver.ps1'),("`$expected=@{'Install-DesktopPreview.ps1'='$hash'}`r`n`$productVersion='0.1.0'`r`n"+$body),[Text.UTF8Encoding]::new($true))
    $file=[IO.File]::Create((Join-Path $dir 'payload.zip'))
    $zip=[IO.Compression.ZipArchive]::new($file,[IO.Compression.ZipArchiveMode]::Create,$true)
    try{$stream=$zip.CreateEntry('Install-DesktopPreview.ps1').Open();try{$stream.Write($fixture,0,$fixture.Length)}finally{$stream.Dispose()}}
    finally{$zip.Dispose();$file.Dispose()}
    $result=Invoke-LanPilotBoundedProcess $hostExe @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $dir 'driver.ps1'),'install') 20
    Check ($result.ExitCode -eq 0) ('Fixed installer dispatch failed: '+$result.Error)
    Check ([IO.File]::ReadAllText((Join-Path $dir 'payload\called.txt')) -ceq '0.1.0') 'Package version not passed to installer'
    # Task 6 fix M3: the driver names why an install failed with a path-free
    # reason code setup reads (app still running, integrity, other). Task 7:
    # integrity means the setup package itself failed its check, before
    # anything was changed; damaged means installed or staged files did (after
    # changes, possibly rolled back), where retrying the same setup won't help.
    foreach($case in @(@('running','Close LanPilot before updating. Its running connection was not stopped.','app_running'),
                       @('package','Setup package integrity check failed.','integrity'),
                       @('member','Unexpected setup package member.','integrity'),
                       @('stable','Stable bootstrap integrity check failed.','damaged'),
                       @('staging','Bootstrap staging hash mismatch.','damaged'),
                       @('runtime','Runtime integrity check failed. No unverified program was launched.','damaged'),
                       @('foreign','Incomplete bootstrap is from another package. Explicit bootstrap repair is required.','damaged'),
                       @('journal','Untrusted runtime journal.','damaged'),
                       @('other','Some other failure.','other'))){
        $failDir=Join-Path $root ('install-fails-'+$case[0]);$null=New-Item -ItemType Directory -Path $failDir
        $failing=[Text.Encoding]::UTF8.GetBytes(('param([string]$ProductVersion) throw '''+$case[1]+''''))
        $sha=[Security.Cryptography.SHA256]::Create()
        try{$failHash=([BitConverter]::ToString($sha.ComputeHash($failing))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
        [IO.File]::WriteAllText((Join-Path $failDir 'driver.ps1'),("`$expected=@{'Install-DesktopPreview.ps1'='$failHash'}`r`n`$productVersion='0.1.0'`r`n"+$body),[Text.UTF8Encoding]::new($true))
        $file=[IO.File]::Create((Join-Path $failDir 'payload.zip'))
        $zip=[IO.Compression.ZipArchive]::new($file,[IO.Compression.ZipArchiveMode]::Create,$true)
        try{$stream=$zip.CreateEntry('Install-DesktopPreview.ps1').Open();try{$stream.Write($failing,0,$failing.Length)}finally{$stream.Dispose()}}
        finally{$zip.Dispose();$file.Dispose()}
        $result=Invoke-LanPilotBoundedProcess $hostExe @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $failDir 'driver.ps1'),'install') 20
        Check ($result.ExitCode -ne 0 -and $result.Output -match ('(?m)^setup_reason='+$case[2]+'\r?$')) ('Failure reason '+$case[0]+': '+$result.Output)
    }
    # ... and setup shows each with its own words; an integrity failure never
    # offers to try again.
    $result=Invoke-LanPilotBoundedProcess $Setup @('--check-failure-reasons') 30
    Check ($result.ExitCode -eq 0 -and $result.Output.Contains('setup_failure=PASS reasons=4 relaunch_after_failure=1')) ('Setup failure texts: '+$result.Output)
    # Run the actual installer script across its transaction callback boundary.
    # The inert module performs no activation, file install, key access or UI.
    # Under StrictMode the receipt must not depend on callback-local variables.
    $receiptDir=Join-Path $root 'install-receipt';$null=New-Item -ItemType Directory -Path $receiptDir
    Copy-Item -LiteralPath (Join-Path $PackagingDirectory 'Install-DesktopPreview.ps1') -Destination $receiptDir
    [IO.File]::WriteAllText((Join-Path $receiptDir 'ProductInstall.psm1'),@'
function Invoke-LanPilotProgramUpdate {
    param($SourceDirectory,$InstallRoot,$DataRoot,[scriptblock]$Activate)
    return @{Status='fixture'}
}
Export-ModuleMember Invoke-LanPilotProgramUpdate
'@)
    $result=Invoke-LanPilotBoundedProcess $hostExe @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',
        (Join-Path $receiptDir 'Install-DesktopPreview.ps1'),'-ConfigRoot',(Join-Path $receiptDir 'state')) 20
    Check ($result.ExitCode -eq 0) ('Installer receipt scope failed: '+$result.Error)
    Check ($result.Output.Contains('Shortcut: ') -and $result.Output.Contains('LanPilot.lnk')) 'Missing shortcut receipt'
    Check (-not (Test-Path -LiteralPath (Join-Path $receiptDir 'state'))) 'Receipt fixture performed activation'
    # Real WinForms failure callback, inert child exit, no UI/network/key store.
    $rootDer=Join-Path $root 'root.der';$crlDer=Join-Path $root 'crl.der'
    [IO.File]::WriteAllBytes($rootDer,[byte[]]@(1,2,3));[IO.File]::WriteAllBytes($crlDer,[byte[]]@(4,5,6))
    $profile=Join-Path $root 'connection.json'
    $settings=@{schema=1;transport='tls';host='127.0.0.1';port=45443;clientCertificate=('1'*40);serverFingerprint=('2'*64);rootDer=$rootDer;crlDer=$crlDer;control='view-only';visual='exact-only'}
    [IO.File]::WriteAllText($profile,($settings|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
    $result=Invoke-LanPilotBoundedProcess $hostExe @('-NoProfile','-STA','-NonInteractive','-ExecutionPolicy','Bypass','-File',
        (Join-Path $PackagingDirectory 'Start-LanPilotTls.ps1'),'-ConfigPath',$profile,'-CheckLayout','-CheckViewerFailure') 15
    Check ($result.ExitCode -eq 0 -and $result.Output.Contains('retry_enabled=1 endpoint_shown=1')) ('Viewer failure recovery failed: '+$result.Error)
    Write-Output 'setup_workflow=PASS hidden_ui=1 setup_layout=1 host_option_off=1 host_option_on=1 embedded_package=1 negative_archives=6 fixed_dispatch=1 receipt_scope=1 real_install_not_invoked=1'
}finally{
    $resolved=[IO.Path]::GetFullPath($root)
    $parent=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
    if([IO.Path]::GetDirectoryName($resolved) -ceq $parent -and [IO.Path]::GetFileName($resolved) -match '^lanpilot-setup-test-[0-9a-f]{32}$'){
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
