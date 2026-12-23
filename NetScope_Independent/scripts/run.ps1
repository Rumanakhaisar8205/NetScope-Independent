param([int]$Port = 8001)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
if (-not (Test-Path ".venv\Scripts\python.exe")) { throw "Run scripts/setup.ps1 first." }
if (-not (Test-Path "build\dpi_engine.exe")) { throw "Engine missing. Run setup.ps1 first." }
$gpp = Get-Command g++ -ErrorAction Stop
$env:Path = "$(Split-Path -Parent $gpp.Source);$env:Path"
$env:NETSCOPE_ENGINE = (Resolve-Path "build\dpi_engine.exe").Path
$env:NETSCOPE_SAMPLE = (Resolve-Path "test_dpi.pcap").Path
$env:NETSCOPE_LOCAL_UPLOADS = "1"
$env:NETSCOPE_DATA = (Join-Path (Get-Location) ".netscope-data")
if (Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue) {
    throw "Port $Port is in use. Stop the old server or use -Port 8002."
}
Write-Host "Open http://127.0.0.1:$Port (Ctrl+C to stop)" -ForegroundColor Cyan
& .\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port $Port
