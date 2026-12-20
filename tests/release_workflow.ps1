# Review focus 5 without GitHub: the release workflow's tag gate
# (packaging/Assert-ReleaseTag.ps1) refuses every tag but "v" + PROJECT_VERSION,
# and .github/workflows/release.yml runs that gate before it builds or
# publishes anything, pins its only (first-party) action by commit, asks
# for contents: write alone and never puts workflow expressions (the tag)
# into a command. Only GitHub runs the workflow itself.
param(
    [Parameter(Mandatory)][string]$Script,
    [Parameter(Mandatory)][string]$Workflow,
    [Parameter(Mandatory)][string]$CMakeCache,
    [Parameter(Mandatory)][string]$Version
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$failures = 0
function Check([bool]$Condition, [string]$What) {
    if (-not $Condition) { $script:failures++; Write-Output "release_workflow failure=$What" }
}
$powershell = Join-Path $PSHOME 'powershell.exe'
if (-not (Test-Path -LiteralPath $powershell)) { $powershell = (Get-Process -Id $PID).Path }
function Invoke-Gate([string]$Cache, [string]$Tag) {
    # The gate's refusal is on its stderr; Windows PowerShell would turn that into an error here.
    $ErrorActionPreference = 'Continue'
    $output = & $powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Script -CMakeCache $Cache -Tag $Tag 2>$null
    [pscustomobject]@{ Code = $LASTEXITCODE; Output = (@($output) -join "`n") }
}

$root = Join-Path ([IO.Path]::GetTempPath()) ('lanpilot-release-workflow-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
try {
    $cache = Join-Path $root 'CMakeCache.txt'
    [IO.File]::WriteAllText($cache, "# fake`nCMAKE_PROJECT_VERSION:STATIC=0.3.0`nCMAKE_PROJECT_VERSION_MAJOR:STATIC=0`n")
    $good = Invoke-Gate $cache 'v0.3.0'
    Check ($good.Code -eq 0 -and $good.Output -ceq '0.3.0') 'the matching tag passes and names the version'
    foreach ($tag in @('v0.3.1', 'v0.2.9', 'v1.3.0', '0.3.0', 'V0.3.0', 'v0.3.0-beta', 'v00.3.0', 'v0.3.0.0', 'v0.3',
                       'refs/tags/v0.3.0', 'vv0.3.0', 'v0.3.0x', 'x')) {
        $result = Invoke-Gate $cache $tag
        Check ($result.Code -ne 0 -and $result.Output -cne '0.3.0') "a tag other than v+PROJECT_VERSION is refused: $tag"
    }
    foreach ($bad in @("CMAKE_PROJECT_VERSION:STATIC=0.3`n", "CMAKE_PROJECT_VERSION:STATIC=00.3.0`n",
                       "CMAKE_PROJECT_VERSION:STATIC=0.3.0-beta`n", "CMAKE_PROJECT_VERSION:STATIC=1234567890.0.0`n",
                       "CMAKE_PROJECT_VERSION:STATIC=0.3.0`nCMAKE_PROJECT_VERSION:STATIC=0.3.0`n", "# nothing`n")) {
        [IO.File]::WriteAllText($cache, $bad)
        $result = Invoke-Gate $cache 'v0.3.0'
        Check ($result.Code -ne 0) 'a cache without exactly one MAJOR.MINOR.PATCH version is refused'
    }
    $real = Invoke-Gate $CMakeCache "v$Version"
    Check ($real.Code -eq 0 -and $real.Output -ceq $Version) 'this build''s own PROJECT_VERSION passes as its v tag'

    $lines = @(Get-Content -LiteralPath $Workflow -Encoding UTF8)
    $text = $lines -join "`n"
    Check ($text -cmatch "(?m)^on:\n  push:\n    tags:\n      - 'v\*'\n") 'it runs on pushed v* tags only'
    Check ($text -cmatch '(?m)^    runs-on: windows-latest$') 'it runs on windows-latest'
    Check ($text -cmatch '(?m)^permissions: \{\}$') 'the workflow grants nothing by default'
    $writes = @([regex]::Matches($text, '(?m)^\s+[a-z-]+: write\b'))
    Check ($writes.Count -eq 1 -and $writes[0].Value.Trim() -ceq 'contents: write') 'the job asks for contents: write and nothing else'
    $uses = @($lines | Where-Object { $_ -cmatch '^\s*(-\s+)?uses:' })
    Check ($uses.Count -eq 1) 'one action is used'
    foreach ($line in $uses) {
        Check ($line -cmatch '^\s*-\s+uses: actions/checkout@[0-9a-f]{40}(\s+#.*)?$') 'actions are first-party and pinned by full commit SHA'
    }
    # No ${{ }} inside a run: block (the tag arrives only through env).
    $inRun = $false; $runIndent = 0; $expressionInRun = $false; $runs = 0
    foreach ($line in $lines) {
        $indent = $line.Length - $line.TrimStart().Length
        if ($inRun -and $line.Trim().Length -gt 0 -and $indent -le $runIndent) { $inRun = $false }
        if ($line -cmatch '^(\s*)(-\s+)?run:\s*(.*)$') {
            $runs++
            $runIndent = $Matches[1].Length + $(if ($Matches[2]) { $Matches[2].Length } else { 0 })
            if ($Matches[3] -cmatch '\$\{\{') { $expressionInRun = $true }
            $inRun = $Matches[3] -ceq '|' -or $Matches[3] -ceq '>'
            continue
        }
        if ($inRun -and $line -cmatch '\$\{\{') { $expressionInRun = $true }
    }
    Check ($runs -ge 4 -and -not $expressionInRun) 'no workflow expression is interpolated into a run command'
    Check ($text -cmatch 'RELEASE_TAG: \$\{\{ github\.ref_name \}\}' -and $text -cmatch '-Tag \$env:RELEASE_TAG') 'the tag reaches the gate through env'
    $gate = $text.IndexOf('./packaging/Assert-ReleaseTag.ps1', [StringComparison]::Ordinal)
    $configure = $text.IndexOf('cmake -S . -B build -DRWN_BUILD_TESTS=OFF', [StringComparison]::Ordinal)
    $build = $text.IndexOf('--target LanPilot-Setup', [StringComparison]::Ordinal)
    $publish = $text.IndexOf('gh release create $env:RELEASE_TAG', [StringComparison]::Ordinal)
    Check ($configure -ge 0 -and $gate -gt $configure -and $build -gt $gate -and $publish -gt $build) 'configure, then the tag gate, then build, then publish'
    Check ($text -cmatch 'LanPilot-Setup-\$env:LANPILOT_VERSION\.exe' -and $text -cmatch 'SHA256SUMS\.txt') 'both assets are published'
    Check ($text -cnotmatch '--draft' -and $text -cnotmatch '--prerelease') 'the release is neither a draft nor a prerelease'
    Check ($text -cmatch 'GH_TOKEN: \$\{\{ github\.token \}\}' -and $text -cmatch 'persist-credentials: false') 'gh uses the job token; checkout keeps none'
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Output ('release_workflow=' + $(if ($failures -eq 0) { 'PASS' } else { 'FAIL' }) + " failures=$failures")
if ($failures -ne 0) { exit 1 }
