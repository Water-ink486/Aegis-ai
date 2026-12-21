$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Write-Host "=== AEGIS AI Setup ===" -ForegroundColor Cyan
Write-Host "是否要在 Windows 開機時自動在系統匣啟動 AEGIS AI？(不開終端機視窗)" -ForegroundColor Yellow
$ans = Read-Host "輸入 y 同意並寫入啟動項，或直接按 Enter 略過 [y/N]"

if ($ans -match "^(y|yes)$") {
    $trayScript = Join-Path $root "tray.ps1"
    $cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$trayScript`""
    Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "AEGIS_AI" -Value $cmd
    Write-Host "✓ 已取得您的同意並加入系統匣開機啟動項。" -ForegroundColor Green
} else {
    Write-Host "已略過開機啟動設定（之後可隨時在控制台右上角 ⚙ 設定中開啟）。" -ForegroundColor Gray
}

Write-Host "正在系統匣啟動 AEGIS AI..." -ForegroundColor Cyan
Start-Process powershell -WindowStyle Hidden -ArgumentList "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$(Join-Path $root 'tray.ps1')`""
Start-Sleep -Seconds 2
Start-Process "http://127.0.0.1:8000"
