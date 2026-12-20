$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Write-Host "Starting AEGIS AI (FastAPI + Built-in SOC Console on http://127.0.0.1:8000)..." -ForegroundColor Cyan
Start-Process powershell -ArgumentList "-NoExit", "-Command", "Set-Location '$root\backend'; .\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000"
Start-Sleep -Seconds 2
Start-Process "http://127.0.0.1:8000"
Write-Host "AEGIS AI is running at http://127.0.0.1:8000 (API docs: /docs)" -ForegroundColor Green
