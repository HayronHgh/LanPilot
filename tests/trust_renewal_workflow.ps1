param([string]$PackagingDirectory=(Join-Path $PSScriptRoot '..\packaging\windows'))
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

$script=Join-Path ([IO.Path]::GetFullPath($PackagingDirectory)) 'Maintain-LanPilotTrust.ps1'
$hostPath=Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$testRoot=Join-Path ([IO.Path]::GetTempPath()) ('lanpilot-trust-renewal-'+[Guid]::NewGuid().ToString('N'))
$maintenance=Join-Path $testRoot 'maintenance'
$profile=Join-Path $maintenance 'trust-renewal.json'

function Write-Profile([bool]$Enabled,[datetime]$Refresh,[datetime]$Expires) {
    $value=[ordered]@{
        schema=1
        enabled=$Enabled
        nextRefreshUtc=$Refresh.ToUniversalTime().ToString('o')
        expiresUtc=$Expires.ToUniversalTime().ToString('o')
    } | ConvertTo-Json
    [IO.File]::WriteAllText($profile,$value,[Text.UTF8Encoding]::new($false))
}

function Invoke-Evaluation([datetime]$Now) {
    $start=[Diagnostics.ProcessStartInfo]::new($hostPath)
    $start.UseShellExecute=$false; $start.CreateNoWindow=$true
    $start.RedirectStandardOutput=$true; $start.RedirectStandardError=$true
    $start.Arguments='-NoProfile -ExecutionPolicy Bypass -File "'+$script+'" -DataRoot "'+$testRoot+
        '" -ConfigPath "'+$profile+'" -EvaluateOnly -NowUtc "'+$Now.ToString('o')+'"'
    $process=[Diagnostics.Process]::Start($start)
    try {
        $output=$process.StandardOutput.ReadToEnd(); $errorText=$process.StandardError.ReadToEnd()
        $process.WaitForExit()
        if($process.ExitCode){throw $errorText}
        return $output
    } finally {$process.Dispose()}
}

try {
    $null=New-Item -ItemType Directory -Path $maintenance
    $now=[datetime]'2030-01-02T03:04:05Z'
    Write-Profile $true $now.AddHours(4) $now.AddDays(7)
    if((Invoke-Evaluation $now) -notmatch 'trust_renewal=current'){throw 'Future refresh window was not treated as current.'}

    Write-Profile $true $now.AddMinutes(-1) $now.AddDays(1)
    if((Invoke-Evaluation $now) -notmatch 'trust_renewal=due'){throw 'Elapsed refresh window was not treated as due.'}

    Write-Profile $false $now.AddMinutes(-1) $now.AddDays(1)
    if((Invoke-Evaluation $now) -notmatch 'trust_renewal=disabled'){throw 'Disabled renewal profile was not honored.'}

    Write-Profile $true $now.AddDays(2) $now.AddDays(1)
    $rejected=$false
    try {$null=Invoke-Evaluation $now} catch {$rejected=$true}
    if(-not $rejected){throw 'Invalid validity window was accepted.'}

    # Only a window that shows (or connects to) a computer holds a renewal up.
    # The app itself runs as rwn-viewer.exe too, all day long.
    Import-Module (Join-Path ([IO.Path]::GetFullPath($PackagingDirectory)) 'TrustMaintenance.psm1') -Force
    foreach($case in @(
        @('"C:\Program Files\LanPilot\runtime\rwn-viewer.exe" --app',$false),
        @('"C:\Program Files\LanPilot\runtime\rwn-viewer.exe" --app --connection D:\a.json',$false),
        @('C:\LanPilot\rwn-viewer.exe --tray',$false),
        @('"C:\a b\rwn-viewer.exe" "--tray"',$false),
        @('"C:\a b\rwn-viewer.exe" --connect-host mac',$true),
        @('"C:\a b\rwn-viewer.exe" --tls 192.168.1.2 --app',$true),
        @('"C:\a --app b\rwn-viewer.exe" --windows-lan',$true),
        @('"C:\a b\rwn-viewer.exe" --application',$true),
        @('"C:\a b\rwn-viewer.exe"',$true),
        @('',$true))){
        if((Test-LanPilotSessionViewer $case[0]) -ne $case[1]){throw ('Wrong kind of Viewer process: '+$case[0])}
    }

    # Somebody is looking at another computer from this one right now.
    if(Get-LanPilotSessionViewerCount){
        Write-Output '[SKIP] trust_renewal_workflow: a Viewer is showing another computer'
        exit 77
    }
    # The whole check, with a running program of that name and an "ssh" that
    # only fails: where it stops tells whether the program held it up.
    $system=Join-Path $env:SystemRoot 'System32'
    $fixture=Join-Path $testRoot 'rwn-viewer.exe'
    Copy-Item -LiteralPath (Join-Path $system 'cmd.exe') -Destination $fixture
    $inputs=@{identity='authority';connections=''}
    foreach($name in $inputs.Keys){$null=New-Item -ItemType Directory -Path (Join-Path (Join-Path $testRoot $name) $inputs[$name]) -Force}
    foreach($name in @('root.der','revocation.der')){[IO.File]::WriteAllText((Join-Path $testRoot ('connections\'+$name)),'fixture')}
    [IO.File]::WriteAllText((Join-Path $testRoot 'key'),'fixture')
    $value=[ordered]@{schema=1;enabled=$true;nextRefreshUtc=[DateTime]::UtcNow.AddMinutes(-1).ToString('o')
        expiresUtc=[DateTime]::UtcNow.AddDays(1).ToString('o');authorityDirectory=(Join-Path $testRoot 'identity\authority')
        localRootDer=(Join-Path $testRoot 'connections\root.der');localCrlDer=(Join-Path $testRoot 'connections\revocation.der')
        openSslPath=(Join-Path $system 'where.exe');sshPath=(Join-Path $system 'where.exe');scpPath=(Join-Path $system 'where.exe')
        sshKey=(Join-Path $testRoot 'key');sshTarget='nobody@mac.invalid';remoteOcspPath='/tmp/lanpilot-fixture/client-ocsp.der'
        remoteMaintenanceDirectory='/tmp/lanpilot-fixture';launchAgentDomain='gui/501';launchAgentLabel='fixture';tlsPort=45443}
    [IO.File]::WriteAllText($profile,($value|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
    foreach($case in @(@('--app','stage=ssh-connect'),@('--connect-host mac','stage=active-session'))){
        # cmd.exe under the Viewer's name waits on its input until it is closed.
        $start=[Diagnostics.ProcessStartInfo]::new($fixture)
        $start.UseShellExecute=$false; $start.CreateNoWindow=$true; $start.Arguments=$case[0]
        $start.RedirectStandardInput=$true; $start.RedirectStandardOutput=$true
        $running=[Diagnostics.Process]::Start($start)
        try {
            $renewal=Invoke-LanPilotBoundedProcess $hostPath @('-NoProfile','-ExecutionPolicy','Bypass','-File',$script,
                '-DataRoot',$testRoot,'-ConfigPath',$profile,'-ForceRefresh') 60
            if($running.HasExited){throw 'The fixture Viewer did not keep running.'}
            if($renewal.Output -notmatch [regex]::Escape($case[1])){
                throw ('With a Viewer started as "'+$case[0]+'" the renewal did not stop at '+$case[1]+': '+$renewal.Output)
            }
        } finally {
            $running.StandardInput.Close()
            if(-not $running.WaitForExit(5000)){$running.Kill();$null=$running.WaitForExit(5000)}
            $running.Dispose()
        }
    }

    Write-Output 'trust_renewal_workflow=PASS current=1 due=1 disabled=1 invalid_window_rejected=1 app_does_not_hold_up=1 session_holds_up=1 network=0 crypto=0'
} finally {
    if(Test-Path -LiteralPath $testRoot){Remove-Item -LiteralPath $testRoot -Recurse -Force}
}
