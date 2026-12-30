# Build one YeeBox board profile with an isolated SDKCONFIG and build dir.
# Usage (after activating ESP-IDF v5.5.4):
#   .\tools\build.ps1 -Board s3-n16r8
#   .\tools\build.ps1 -Board esp32-4m -Version 2.0.1
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("s3-n16r8", "esp32-4m")]
    [string]$Board,
    [string]$Version = "",
    [string]$Action = "build",
    [switch]$Clean
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if ($Version -ne "") {
    $env:PROJECT_VER = $Version
} else {
    Remove-Item Env:PROJECT_VER -ErrorAction SilentlyContinue
}
$target = if ($Board -eq "s3-n16r8") { "esp32s3" } else { "esp32" }
$env:IDF_TARGET = $target
$buildDir = Join-Path $root "build-$Board"
$sdkconfig = Join-Path $root "sdkconfig.$Board"

if ($Clean) {
    if (Test-Path $buildDir) { Remove-Item -Recurse -Force $buildDir }
    if (Test-Path $sdkconfig) { Remove-Item -Force $sdkconfig }
}

$idfPy = Get-Command idf.py -ErrorAction SilentlyContinue
if (-not $idfPy) { throw "idf.py not found. Activate ESP-IDF first." }

& idf.py -B $buildDir -D "SDKCONFIG=$sdkconfig" -D "YB_BOARD=$Board" -D "YB_VERSION=$Version" $Action
exit $LASTEXITCODE
