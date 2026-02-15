$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$BuildDir = Join-Path $ProjectRoot "build"

$cmakePaths = @(
    "cmake",
    "C:\Program Files\CMake\bin\cmake.exe",
    "C:\Program Files (x86)\CMake\bin\cmake.exe"
)
$cmakeExe = $null
foreach ($p in $cmakePaths) {
    if ($p -eq "cmake") {
        $v = Get-Command cmake -ErrorAction SilentlyContinue
        if ($v) { $cmakeExe = "cmake"; break }
    } else {
        if (Test-Path $p) { $cmakeExe = $p; break }
    }
}
if (-not $cmakeExe) {
    Write-Host "cmake not found in PATH or standard locations"
    exit 1
}

$compiler = "unknown"
$gpp = Get-Command g++ -ErrorAction SilentlyContinue
$cl = Get-Command cl -ErrorAction SilentlyContinue
if ($gpp) { $compiler = "g++" }
elseif ($cl) { $compiler = "msvc" }

if (-not (Test-Path $BuildDir)) { New-Item -ItemType Directory -Path $BuildDir | Out-Null }
Set-Location $BuildDir

& $cmakeExe $ProjectRoot -DCMAKE_BUILD_TYPE=Release -DASSERT_ZERO_ALLOC_HOTPATH=ON
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $cmakeExe --build . --config Release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$statusPath = Join-Path $BuildDir "BUILD_STATUS.md"
if (Test-Path $statusPath) {
    Copy-Item $statusPath (Join-Path $ProjectRoot "BUILD_STATUS.md") -Force
}
exit 0
