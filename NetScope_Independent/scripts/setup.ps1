$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
$gpp = Get-Command g++ -ErrorAction Stop
$env:Path = "$(Split-Path -Parent $gpp.Source);$env:Path"
New-Item -ItemType Directory -Force build | Out-Null
Write-Host "Building independent C++ engine..." -ForegroundColor Cyan
& $gpp.Source -std=c++17 -O2 -pthread -Wall -Wextra -Wpedantic src/netscope.cpp -o build/dpi_engine.exe
if ($LASTEXITCODE -ne 0) { throw "C++ compilation failed." }
python tools/generate_capture.py
if ($LASTEXITCODE -ne 0) { throw "Capture generation failed." }
python -m venv .venv
if ($LASTEXITCODE -ne 0) { throw "Virtual environment creation failed." }
& .\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
if ($LASTEXITCODE -ne 0) { throw "Python dependencies failed." }
Push-Location frontend
try {
    npm.cmd ci --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) { throw "npm installation failed." }
    npm.cmd run build
    if ($LASTEXITCODE -ne 0) { throw "Frontend build failed." }
} finally { Pop-Location }
$env:NETSCOPE_ENGINE = (Resolve-Path build/dpi_engine.exe).Path
$env:NETSCOPE_SAMPLE = (Resolve-Path test_dpi.pcap).Path
& .\.venv\Scripts\python.exe -m unittest discover -s tests -v
if ($LASTEXITCODE -ne 0) { throw "Integration tests failed; see above." }
Write-Host "Setup and integration tests passed. Run scripts/run.ps1 next." -ForegroundColor Green
