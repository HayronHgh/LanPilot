# Task 6 fix I2(b): the programs that run elevated (rwn-desktop-agent.exe) or
# start the elevated step (rwn-viewer.exe and, Task 7, LanPilot-Setup.exe)
# load their imported DLLs from System32 only, never from beside themselves
# (a user-writable runtime folder, a downloads folder). The PE load
# configuration directory carries DependentLoadFlags
# LOAD_LIBRARY_SEARCH_SYSTEM32 (0x800); this reads it from each image file.
param([Parameter(Mandatory)][string]$Images,[string]$Viewer)
$Image=@($Images -split '\|')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Check([bool]$Value,[string]$Reason){if(-not $Value){throw $Reason}}
function Get-DependentLoadFlags([string]$Path){
    $bytes=[IO.File]::ReadAllBytes($Path)
    Check ($bytes.Length -gt 0x40 -and $bytes[0] -eq 0x4d -and $bytes[1] -eq 0x5a) 'Not a PE image'
    $pe=[BitConverter]::ToInt32($bytes,0x3c)
    Check ([BitConverter]::ToUInt32($bytes,$pe) -eq 0x4550) 'Missing PE signature'
    $sections=[BitConverter]::ToUInt16($bytes,$pe+6)
    $optionalSize=[BitConverter]::ToUInt16($bytes,$pe+20)
    $optional=$pe+24
    Check ([BitConverter]::ToUInt16($bytes,$optional) -eq 0x20b) 'Expected a PE32+ image'
    # Data directory 10 (load configuration) of PE32+.
    $directory=$optional+112+10*8
    $rva=[BitConverter]::ToUInt32($bytes,$directory)
    $size=[BitConverter]::ToUInt32($bytes,$directory+4)
    if($rva -eq 0 -or $size -eq 0){return $null}
    $table=$optional+$optionalSize
    for($i=0;$i -lt $sections;$i++){
        $section=$table+40*$i
        $virtualSize=[BitConverter]::ToUInt32($bytes,$section+8)
        $virtual=[BitConverter]::ToUInt32($bytes,$section+12)
        $raw=[BitConverter]::ToUInt32($bytes,$section+20)
        if($rva -ge $virtual -and $rva -lt $virtual+[Math]::Max($virtualSize,1)){
            $offset=$raw+($rva-$virtual)
            $length=[BitConverter]::ToUInt32($bytes,$offset)
            # IMAGE_LOAD_CONFIG_DIRECTORY64.DependentLoadFlags is the WORD at 78.
            if($length -lt 80){return $null}
            return [BitConverter]::ToUInt16($bytes,$offset+78)
        }
    }
    throw 'Load configuration outside every section'
}
$checked=0
foreach($path in $Image){
    $full=[IO.Path]::GetFullPath($path)
    $flags=Get-DependentLoadFlags $full
    Check ($null -ne $flags) ('No load configuration DependentLoadFlags: '+[IO.Path]::GetFileName($full))
    Check ($flags -eq 0x800) ('DependentLoadFlags is not LOAD_LIBRARY_SEARCH_SYSTEM32: '+[IO.Path]::GetFileName($full)+' 0x'+$flags.ToString('x'))
    $checked++
}
# And in effect: a copy of the viewer beside a planted (invalid) DLL it
# imports still runs its UI kit probe, loading the System32 DLL instead.
$planted=0
if($Viewer){
    $root=Join-Path ([IO.Path]::GetTempPath()) ('lanpilot-dll-planting-'+[Guid]::NewGuid().ToString('N'))
    $null=New-Item -ItemType Directory -Path $root
    try {
        $copy=Join-Path $root 'rwn-viewer.exe'
        Copy-Item -LiteralPath ([IO.Path]::GetFullPath($Viewer)) -Destination $copy
        foreach($name in @('dxgi.dll','tbs.dll','DNSAPI.dll','IPHLPAPI.DLL')){
            [IO.File]::WriteAllBytes((Join-Path $root $name),[byte[]](0x4d,0x5a,0,0,1,2,3,4))
        }
        $process=Start-Process -FilePath $copy -ArgumentList '--check-ui-kit' -WindowStyle Hidden -PassThru
        try {
            # A loaded invalid DLL stops the start (and may wait on a loader error
            # box): bounded, then ended.
            if(-not $process.WaitForExit(20000)){$process.Kill();$process.WaitForExit();throw 'A planted DLL beside the viewer was loaded: it did not start'}
            Check ($process.ExitCode -eq 0) ('A planted DLL beside the viewer was loaded: exit 0x'+$process.ExitCode.ToString('x'))
        } finally {$process.Dispose()}
        $planted=1
    } finally {
        $resolved=[IO.Path]::GetFullPath($root)
        if([IO.Path]::GetFileName($resolved) -match '^lanpilot-dll-planting-[0-9a-f]{32}$'){Remove-Item -LiteralPath $resolved -Recurse -Force}
    }
}
Write-Output ('dependent_load_flags=PASS images='+$checked+' planted_dll_ignored='+$planted)
