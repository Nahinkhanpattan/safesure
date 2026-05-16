# start-safesure.ps1
# Launch SafeSure monitor and Streamlit dashboard in separate PowerShell windows.

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$venvDir = Join-Path $scriptDir '.venv'
$pythonExe = Join-Path $venvDir 'Scripts\python.exe'
$activateScript = Join-Path $venvDir 'Scripts\Activate.ps1'

if (-not (Test-Path $pythonExe)) {
    Write-Host 'Virtual environment not found. Creating .venv...' -ForegroundColor Yellow
    python -m venv $venvDir
}

Write-Host 'Installing dependencies if needed...' -ForegroundColor Cyan
& $pythonExe -m pip install --upgrade pip
& $pythonExe -m pip install -r (Join-Path $scriptDir 'requirements.txt')

$mongoUri = Read-Host 'Enter your MongoDB Atlas connection URI'

$monitorCommand = "cd '$scriptDir'; & '$pythonExe' -m safesure_firewall.monitor --pcap '$scriptDir\sample.pcap' --mongo-uri '$mongoUri' --mongo-db safesure"
$dashboardCommand = "cd '$scriptDir'; & '$activateScript'; streamlit run dashboard/app.py"

Write-Host 'Starting monitor in a new PowerShell window...' -ForegroundColor Green
Start-Process powershell -ArgumentList '-NoExit', '-Command', $monitorCommand

Write-Host 'Starting dashboard in a new PowerShell window...' -ForegroundColor Green
Start-Process powershell -ArgumentList '-NoExit', '-Command', $dashboardCommand

Write-Host 'Done. Two windows should now be open: monitor and dashboard.' -ForegroundColor Magenta
