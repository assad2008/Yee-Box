# Generate development-only signing keys for both board profiles.
# Production builds must use offline-held keys and never commit them.
param(
    [switch]$Force
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$keyDir = Join-Path $root "keys"
New-Item -ItemType Directory -Force -Path $keyDir | Out-Null
$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) { throw "Activate ESP-IDF first (python not found in PATH)." }
$espsecure = Join-Path $env:IDF_PATH "components\esptool_py\esptool\espsecure.py"
if (-not (Test-Path $espsecure)) { throw "IDF_PATH not set; activate ESP-IDF first." }

$keys = @(
    @{ Name = "s3-n16r8-signing-key.pem"; Scheme = "rsa3072" },
    @{ Name = "esp32-4m-signing-key.pem"; Scheme = "rsa3072" }
)
foreach ($k in $keys) {
    $path = Join-Path $keyDir $k.Name
    if ((Test-Path $path) -and -not $Force) {
        Write-Host "exists: $path"
        continue
    }
    & python $espsecure generate_signing_key --version 2 --scheme $k.Scheme $path
    if ($LASTEXITCODE -ne 0) { throw "Failed to generate $path" }
}
