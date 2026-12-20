# The release workflow's first gate (.github/workflows/release.yml), run
# before anything is built or published: the pushed tag must be exactly
# "v" + PROJECT_VERSION as CMake configured it (CMakeCache.txt), and that
# version must be MAJOR.MINOR.PATCH as the app's update check reads tags.
# Prints the version on success; throws (exit code 1) otherwise. The tag is
# only compared, never run or put into a command line.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$CMakeCache,
    [Parameter(Mandatory)][AllowEmptyString()][string]$Tag
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$prefix = 'CMAKE_PROJECT_VERSION:STATIC='
$lines = @(Get-Content -LiteralPath $CMakeCache -Encoding UTF8 | Where-Object { $_.StartsWith($prefix, [StringComparison]::Ordinal) })
if ($lines.Count -ne 1) { throw 'CMakeCache.txt does not name exactly one PROJECT_VERSION.' }
$version = $lines[0].Substring($prefix.Length)
$component = '(0|[1-9][0-9]{0,8})'
if ($version -cnotmatch "\A$component\.$component\.$component\z") { throw 'PROJECT_VERSION is not MAJOR.MINOR.PATCH.' }
if (-not [string]::Equals($Tag, "v$version", [StringComparison]::Ordinal)) {
    throw 'The tag is not "v" + PROJECT_VERSION; nothing was built or released.'
}
$version
