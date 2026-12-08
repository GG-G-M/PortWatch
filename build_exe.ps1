# Rebuild PortWatch.exe from source.
#
# Run from this folder:   powershell -ExecutionPolicy Bypass -File .\build_exe.ps1
#
# What it does:
#   1. makes sure PyInstaller is installed (build-only; not a runtime dependency),
#   2. stops any running PortWatch.exe so the old file is not locked,
#   3. rebuilds the icon and web logo from PortWatch.png (build_icon.py),
#   4. builds with PortWatch.spec (templates, static files and schema.sql are bundled),
#   5. copies the result to this folder as PortWatch.exe.
#
# The .exe must sit next to instance\ and tools\ - it keeps its database and finds
# the portable Nmap relative to its own location, not inside the bundle.

$ErrorActionPreference = 'Stop'
Set-Location -Path $PSScriptRoot

Write-Host "[build] Checking PyInstaller..."
python -m PyInstaller --version *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[build] Installing PyInstaller..."
    python -m pip install --quiet pyinstaller
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller install failed." }
}

Write-Host "[build] Stopping any running PortWatch.exe..."
Get-Process PortWatch -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 800

Write-Host "[build] Refreshing icon from PortWatch.png..."
python build_icon.py
if ($LASTEXITCODE -ne 0) { Write-Host "[build] Icon refresh skipped (install Pillow to enable: python -m pip install pillow)." }

Write-Host "[build] Building..."
python -m PyInstaller PortWatch.spec --noconfirm
if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed - see the output above." }

Copy-Item -Path (Join-Path $PSScriptRoot 'dist\PortWatch.exe') -Destination (Join-Path $PSScriptRoot 'PortWatch.exe') -Force

$size = [math]::Round((Get-Item (Join-Path $PSScriptRoot 'PortWatch.exe')).Length / 1MB, 1)
Write-Host "[build] Done: PortWatch.exe ($size MB) is ready to double-click."