$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Windows.Forms
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class DemoInput {
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extra);
  public static void Click(int x, int y) {
    SetCursorPos(x, y); System.Threading.Thread.Sleep(150);
    mouse_event(0x0002, 0, 0, 0, UIntPtr.Zero);
    mouse_event(0x0004, 0, 0, 0, UIntPtr.Zero);
  }
}
"@

New-Item -ItemType Directory -Force -Path "marketing-artifacts" | Out-Null
# Pre-accept the authorized-use notice in this disposable CI profile.
# Avoid blind Enter keystrokes that can trigger unrelated UI actions.
$profile = [Environment]::GetFolderPath("UserProfile")
$termsDir = Join-Path $profile ".oposite"
New-Item -ItemType Directory -Force -Path $termsDir | Out-Null
Set-Content -Path (Join-Path $termsDir "accepted_terms") -Value "accepted" -Encoding ascii
$exe = (Resolve-Path "dist\OPOSITE\OPOSITE.exe").Path
$app = Start-Process -FilePath $exe -PassThru
$shell = New-Object -ComObject WScript.Shell
Start-Sleep -Seconds 5
$null = $shell.AppActivate($app.Id)
Start-Sleep -Seconds 2
$app.Refresh()
if ($app.HasExited -or $app.MainWindowTitle -ne "OPOSITE") { throw "OPOSITE did not stay open for the demo." }

# Record only the desktop app demonstration. No target is added, no tool
# is installed, and no scan or network operation is started.
$ffmpeg = (Get-Command ffmpeg -ErrorAction Stop).Source
$record = Start-Process -FilePath $ffmpeg -ArgumentList @(
  "-y", "-f", "gdigrab", "-framerate", "20",  "-draw_mouse", "1", "-video_size", "1024x720",
  "-i", "desktop", "-t", "28", "-c:v", "libx264", "-preset", "ultrafast",
  "-pix_fmt", "yuv420p", "-movflags", "+faststart",
  "marketing-artifacts\OPOSITE-product-demo.mp4"
) -PassThru -WindowStyle Hidden

Start-Sleep -Seconds 3
$null = $shell.AppActivate($app.Id)
# Show the natural-language help path without running a security tool.
[DemoInput]::Click(470, 665)
Start-Sleep -Milliseconds 400
$shell.SendKeys("help me get started")
$shell.SendKeys("{ENTER}")
Start-Sleep -Seconds 5

# Show the real catalogue and its search field.
[DemoInput]::Click(685, 60)
Start-Sleep -Seconds 3
[DemoInput]::Click(430, 185)
$shell.SendKeys("password")
Start-Sleep -Seconds 4
$shell.SendKeys("{ESC}")
Start-Sleep -Seconds 2

# Return to the main workspace for a clean closing shot. The dashboard is
# a separate utility window, so it is intentionally left out of this
# product-flow recording rather than covering the main desktop interface.
$null = $shell.AppActivate($app.Id)
Start-Sleep -Seconds 4
Wait-Process -Id $record.Id -Timeout 40
if ($record.ExitCode -ne 0) { throw "FFmpeg failed to create the product demo video." }
if (-not (Test-Path "marketing-artifacts\OPOSITE-product-demo.mp4")) { throw "The demo video was not created." }
$video = Get-Item "marketing-artifacts\OPOSITE-product-demo.mp4"
if ($video.Length -lt 100000) { throw "The demo video is unexpectedly small." }
Write-Host "Captured OPOSITE product demo: $($video.Length) bytes"
Stop-Process -Id $app.Id -Force
