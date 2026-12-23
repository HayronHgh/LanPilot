# The programs that run elevated (rwn-desktop-agent.exe) or start the elevated
# step (rwn-viewer.exe and LanPilot-Setup.exe) take no DLL from the folder
# they run from: a runtime folder its user can write to, or a downloads folder
# beside whatever else was downloaded. Windows looks there first for every DLL
# it does not keep for itself, and so do the DLLs a program uses for the ones
# they need in turn. Checked here for each image file:
#   1. DependentLoadFlags is LOAD_LIBRARY_SEARCH_SYSTEM32 (0x800): what the
#      program itself imports comes from System32;
#   2. what is loaded before its first line runs is only what every Windows
#      keeps for itself. The rest is loaded late, once the program has told
#      Windows to look in System32 only;
#   3. in effect: a copy beside planted (invalid) DLLs starts all the same.
# 2 holds for every installed program: one that needs a DLL Windows does not
# bring, such as the Visual C++ runtime, does not start on a new computer.
param([Parameter(Mandatory)][string]$Images,[string]$Others)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Check([bool]$Value,[string]$Reason){if(-not $Value){throw $Reason}}
# Known to every Windows LanPilot runs on. API sets (api-ms-win-*) are not
# files: Windows itself says which of its DLLs answers for one.
$kept=@('advapi32.dll','combase.dll','comdlg32.dll','gdi32.dll','imm32.dll','kernel32.dll','msvcrt.dll','ole32.dll',
    'oleaut32.dll','rpcrt4.dll','sechost.dll','setupapi.dll','shcore.dll','shell32.dll','shlwapi.dll','user32.dll','ws2_32.dll')
function Read-Image([string]$Path){
    $bytes=[IO.File]::ReadAllBytes($Path)
    Check ($bytes.Length -gt 0x40 -and $bytes[0] -eq 0x4d -and $bytes[1] -eq 0x5a) 'Not a PE image'
    $pe=[BitConverter]::ToInt32($bytes,0x3c)
    Check ([BitConverter]::ToUInt32($bytes,$pe) -eq 0x4550) 'Missing PE signature'
    $sections=[BitConverter]::ToUInt16($bytes,$pe+6)
    $optionalSize=[BitConverter]::ToUInt16($bytes,$pe+20)
    $optional=$pe+24
    Check ([BitConverter]::ToUInt16($bytes,$optional) -eq 0x20b) 'Expected a PE32+ image'
    $table=$optional+$optionalSize
    $at={param([uint32]$Rva)
        for($i=0;$i -lt $sections;$i++){
            $section=$table+40*$i
            $virtual=[BitConverter]::ToUInt32($bytes,$section+12)
            $size=[Math]::Max([BitConverter]::ToUInt32($bytes,$section+8),[BitConverter]::ToUInt32($bytes,$section+16))
            if($Rva -ge $virtual -and $Rva -lt $virtual+$size){return [int]($Rva-$virtual+[BitConverter]::ToUInt32($bytes,$section+20))}
        }
        throw 'An address outside every section'
    }
    $name={param([uint32]$Rva)
        $from=& $at $Rva;$to=[Array]::IndexOf($bytes,[byte]0,$from)
        [Text.Encoding]::ASCII.GetString($bytes,$from,$to-$from).ToLowerInvariant()
    }
    # Data directories of PE32+: 1 imports, 10 load configuration, 13 delayed imports.
    $directory={param([int]$Index) [BitConverter]::ToUInt32($bytes,$optional+112+8*$Index)}
    $flags=$null
    $rva=& $directory 10
    if($rva){
        $offset=& $at $rva
        # IMAGE_LOAD_CONFIG_DIRECTORY64.DependentLoadFlags is the WORD at 78.
        if([BitConverter]::ToUInt32($bytes,$offset) -ge 80){$flags=[BitConverter]::ToUInt16($bytes,$offset+78)}
    }
    $first=@();$late=@()
    $rva=& $directory 1
    if($rva){for($offset=& $at $rva;($dll=[BitConverter]::ToUInt32($bytes,$offset+12)) -ne 0;$offset+=20){$first+=& $name $dll}}
    $rva=& $directory 13
    if($rva){for($offset=& $at $rva;($dll=[BitConverter]::ToUInt32($bytes,$offset+4)) -ne 0;$offset+=32){$late+=& $name $dll}}
    [pscustomobject]@{Flags=$flags;First=$first;Late=$late}
}
function Check-First([string]$Program,$Image){
    $strange=@($Image.First | Where-Object {$_ -notin $kept -and $_ -notlike 'api-ms-win-*'} | Sort-Object -Unique)
    Check ($strange.Count -eq 0) ($Program+' loads DLLs before its first line that Windows does not keep for itself: '+($strange -join ', '))
}
$Image=@($Images -split '\|')
$checked=0
foreach($path in $Image){
    $program=[IO.Path]::GetFileName($path)
    $read=Read-Image ([IO.Path]::GetFullPath($path))
    Check ($null -ne $read.Flags) ('No load configuration DependentLoadFlags: '+$program)
    Check ($read.Flags -eq 0x800) ('DependentLoadFlags is not LOAD_LIBRARY_SEARCH_SYSTEM32: '+$program+' 0x'+$read.Flags.ToString('x'))
    Check-First $program $read
    Check ($read.Late.Count -gt 0) ($program+' loads nothing late: did its build lose the delayed imports?')
    $checked++
}
$complete=0
if($Others){foreach($path in ($Others -split '\|')){
    Check-First ([IO.Path]::GetFileName($path)) (Read-Image ([IO.Path]::GetFullPath($path)))
    $complete++
}}
# And in effect. Every name is one these programs, or a DLL they use, load.
$planted=@('bcrypt','crypt32','cryptbase','cryptsp','d3d11','dnsapi','dsparse','dwmapi','dxcore','dxgi','iphlpapi','mfplat','msasn1',
    'mswsock','ncrypt','ntasn1','powrprof','profapi','propsys','rtworkq','secur32','sspicli','tbs','umpdc','userenv','uxtheme',
    'version','windowscodecs','winhttp','winnsi','wldp','wtsapi32')
# What each does at once and by itself, and how it ends.
$harmless=@{'rwn-viewer.exe'=@('--check-ui-kit',0);'rwn-desktop-agent.exe'=@('--no-such-option',64);'LanPilot-Setup.exe'=@('--check-failure-reasons',0)}
# A planted DLL that is loaded ends the start; without this Windows would put
# up a message and wait for someone to close it.
Add-Type -Namespace LanPilotTest -Name ErrorMode -MemberDefinition '[DllImport("kernel32.dll")] public static extern uint SetErrorMode(uint mode);'
$null=[LanPilotTest.ErrorMode]::SetErrorMode(0x8003)
$ignored=0
$root=Join-Path ([IO.Path]::GetTempPath()) ('lanpilot-dll-planting-'+[Guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $root
$running=@()
try {
    foreach($name in $planted){[IO.File]::WriteAllBytes((Join-Path $root ($name+'.dll')),[byte[]](0x4d,0x5a,0,0,1,2,3,4))}
    foreach($path in $Image){
        $program=[IO.Path]::GetFileName($path)
        Check ($harmless.ContainsKey($program)) ('No harmless start is known for '+$program)
        Copy-Item -LiteralPath ([IO.Path]::GetFullPath($path)) -Destination (Join-Path $root $program)
        # Windows loads several DLLs at the same time, so one that wins a race
        # does not show in a single start.
        foreach($again in 1..4){
            $start=New-Object Diagnostics.ProcessStartInfo (Join-Path $root $program),$harmless[$program][0]
            $start.UseShellExecute=$false;$start.CreateNoWindow=$true;$start.WorkingDirectory=$root
            $start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
            $process=[Diagnostics.Process]::Start($start)
            $process.BeginOutputReadLine();$process.BeginErrorReadLine()
            $running+=[pscustomobject]@{Program=$program;Process=$process;Expected=$harmless[$program][1]}
        }
    }
    foreach($one in $running){
        Check ($one.Process.WaitForExit(60000)) ($one.Program+' beside planted DLLs did not end')
        Check ($one.Process.ExitCode -eq $one.Expected) ('A planted DLL beside '+$one.Program+' was loaded: exit 0x'+$one.Process.ExitCode.ToString('x'))
    }
    $ignored=$Image.Count
} finally {
    foreach($one in $running){if(-not $one.Process.HasExited){$one.Process.Kill();$one.Process.WaitForExit()};$one.Process.Dispose()}
    $resolved=[IO.Path]::GetFullPath($root)
    if([IO.Path]::GetFileName($resolved) -match '^lanpilot-dll-planting-[0-9a-f]{32}$'){Remove-Item -LiteralPath $resolved -Recurse -Force}
}
Write-Output ('dependent_load_flags=PASS images='+$checked+' others='+$complete+' planted_dll_ignored='+$ignored)
