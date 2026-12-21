Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$backendDir = Join-Path $root "backend"
$pythonExe = Join-Path $backendDir ".venv\Scripts\python.exe"
if (-not (Test-Path $pythonExe)) {
    $pythonExe = "py"
}

# Start FastAPI hidden in the background (no terminal window)
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $pythonExe
$psi.Arguments = "-m uvicorn app.main:app --host 127.0.0.1 --port 8000"
$psi.WorkingDirectory = $backendDir
$psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden
$psi.CreateNoWindow = $true
$psi.UseShellExecute = $false
$proc = [System.Diagnostics.Process]::Start($psi)

$tray = New-Object System.Windows.Forms.NotifyIcon
$tray.Icon = [System.Drawing.SystemIcons]::Shield
$tray.Text = "AEGIS AI — Guardian Active (127.0.0.1:8000)"
$tray.Visible = $true

$menu = New-Object System.Windows.Forms.ContextMenuStrip

$openItem = $menu.Items.Add("開啟 AEGIS 控制台")
$openItem.Add_Click({ Start-Process "http://127.0.0.1:8000" })

$checkItem = $menu.Items.Add("立即一鍵體檢")
$checkItem.Add_Click({
    try {
        $res = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/dashboard/quick-scan" -TimeoutSec 10
        $tray.ShowBalloonTip(4000, "AEGIS AI 快速體檢完成", "已掃描 $($res.scanned_files) 個最新檔案，發現 $($res.threats_found) 個可疑項目。", [System.Windows.Forms.ToolTipIcon]::Info)
    } catch {
        $tray.ShowBalloonTip(3000, "AEGIS AI", "後端啟動中，請稍候再試。", [System.Windows.Forms.ToolTipIcon]::Warning)
    }
})

$menu.Items.Add("-") | Out-Null

$exitItem = $menu.Items.Add("結束 AEGIS AI")
$exitItem.Add_Click({
    $tray.Visible = $false
    $tray.Dispose()
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
    [System.Windows.Forms.Application]::Exit()
})

$tray.ContextMenuStrip = $menu
$tray.Add_DoubleClick({ Start-Process "http://127.0.0.1:8000" })
$tray.ShowBalloonTip(3500, "AEGIS AI 已在系統匣啟動", "雙擊圖示可開啟安全控制台。", [System.Windows.Forms.ToolTipIcon]::Info)

[System.Windows.Forms.Application]::Run()
