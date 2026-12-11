# Start SentinelGuard and open the dashboard.   .\start.ps1
# Stop it with Ctrl+C in this window.
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$venvPython = "$root\venv\Scripts\python.exe"
if (-not (Test-Path $venvPython)) {
    Write-Host 'Run .\setup.ps1 first.' -ForegroundColor Red
    exit 1
}
# "localhost" (not 127.0.0.1): Microsoft only accepts sign-in redirects to localhost.
Start-Job -ScriptBlock { Start-Sleep -Seconds 3; Start-Process 'http://localhost:5000/login' } | Out-Null
Set-Location "$root\flask"
& $venvPython app.py
