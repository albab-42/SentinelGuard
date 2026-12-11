# SentinelGuard one-command setup (Windows PowerShell).
#   Run from the project folder:   powershell -ExecutionPolicy Bypass -File .\setup.ps1
# Creates the Python virtual environment, installs the pinned packages and creates flask\.env.
# Safe to run again: existing settings in flask\.env are kept.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

# 1. Python 3.10+ ---------------------------------------------------------------
$python = $null
foreach ($candidate in @('python', 'python3', 'py')) {
    if (Get-Command $candidate -ErrorAction SilentlyContinue) {
        $version = & $candidate -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
        if ($version -and [version]$version -ge [version]'3.10') { $python = $candidate; break }
    }
}
if (-not $python) {
    Write-Host 'Python 3.10 or newer is required: https://www.python.org/downloads/ (tick "Add python.exe to PATH").' -ForegroundColor Red
    exit 1
}
Write-Host "Using $python ($version)"

# 2. Virtual environment + packages ----------------------------------------------
if (-not (Test-Path "$root\venv\Scripts\python.exe")) {
    Write-Host 'Creating virtual environment in venv\ ...'
    & $python -m venv "$root\venv"
}
$venvPython = "$root\venv\Scripts\python.exe"
Write-Host 'Installing packages (first run downloads ~150 MB) ...'
& $venvPython -m pip install --disable-pip-version-check -q --upgrade pip
& $venvPython -m pip install --disable-pip-version-check -q -r "$root\requirements.txt"
if ($LASTEXITCODE -ne 0) { Write-Host 'Package installation failed.' -ForegroundColor Red; exit 1 }

# 3. flask\.env --------------------------------------------------------------------
& $venvPython "$root\flask\setup_env.py"
if ($LASTEXITCODE -ne 0) { exit 1 }

Write-Host ''
Write-Host 'Setup complete.' -ForegroundColor Green
Write-Host 'Start SentinelGuard with:   .\start.ps1'
Write-Host 'Optional next steps (see README.md): VirusTotal key, Gmail/Outlook connection, browser extension.'
