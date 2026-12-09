$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$BackendDir = Join-Path $Root "backend"
$WebDir = Join-Path $Root "web-app"
$PythonExe = Join-Path $BackendDir "venv\Scripts\python.exe"

if (-not (Test-Path $PythonExe)) {
    Write-Error "Virtual environment not found at $PythonExe. Run setup first."
}

Write-Host "Starting PolicyGuard AI Backend on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
Start-Process -FilePath $PythonExe -ArgumentList "-m", "uvicorn", "app.main:app", "--reload", "--port", "8000" -WorkingDirectory $BackendDir

Write-Host "Starting PolicyGuard AI Web Dashboard on http://127.0.0.1:5500 ..." -ForegroundColor Green
Start-Process -FilePath $PythonExe -ArgumentList "-m", "http.server", "5500" -WorkingDirectory $WebDir

Write-Host "Open http://127.0.0.1:5500 in your browser (API Docs: http://127.0.0.1:8000/docs)" -ForegroundColor Yellow
