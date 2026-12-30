$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Windows.Forms
Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class DemoInput {
  [StructLayout(LayoutKind.Sequential)]
  public struct RECT { public int Left; public int Top; public int Right; public int Bottom; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extra);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int command);
  [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr hWnd, IntPtr insertAfter, int x, int y, int cx, int cy, uint flags);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hWnd, uint message, IntPtr wParam, IntPtr lParam);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr hWnd, StringBuilder text, int count);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hWnd);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
  [DllImport("user32.dll")] static extern bool EnumWindows(EnumWindowsProc callback, IntPtr extraData);
  public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
  public static IntPtr Find(int pid, string expectedTitle) {
    IntPtr found = IntPtr.Zero;
    EnumWindows((hWnd, extra) => {
      uint owner;
      GetWindowThreadProcessId(hWnd, out owner);
      if (owner == (uint)pid && IsWindowVisible(hWnd)) {
        StringBuilder title = new StringBuilder(512);
        GetWindowText(hWnd, title, title.Capacity);
        if (String.Equals(title.ToString(), expectedTitle, StringComparison.OrdinalIgnoreCase)) {
          found = hWnd;
          return false;
        }
      }
      return true;
    }, IntPtr.Zero);
    return found;
  }
  public static void Raise(IntPtr hWnd) {
    SetWindowPos(hWnd, new IntPtr(-1), 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0040);
    ShowWindow(hWnd, 9);
    SetForegroundWindow(hWnd);
  }
  public static bool FitToBounds(IntPtr hWnd, int x, int y, int width, int height) {
    bool moved = SetWindowPos(hWnd, new IntPtr(-1), x, y, width, height, 0x0040);
    ShowWindow(hWnd, 9);
    SetForegroundWindow(hWnd);
    return moved;
  }
  public static void Click(int x, int y) {
    SetCursorPos(x, y);
    System.Threading.Thread.Sleep(120);
    mouse_event(0x0002, 0, 0, 0, UIntPtr.Zero);
    mouse_event(0x0004, 0, 0, 0, UIntPtr.Zero);
  }
}
"@

New-Item -ItemType Directory -Force -Path "marketing-artifacts" | Out-Null

# Pre-accept the authorized-use notice only in this disposable CI profile.
$profile = [Environment]::GetFolderPath("UserProfile")
$termsDir = Join-Path $profile ".oposite"
New-Item -ItemType Directory -Force -Path $termsDir | Out-Null
Set-Content -Path (Join-Path $termsDir "accepted_terms") -Value "accepted" -Encoding ascii

$exe = (Resolve-Path "dist\OPOSITE\OPOSITE.exe").Path
$app = Start-Process -FilePath $exe -PassThru
Start-Sleep -Seconds 8
$app.Refresh()
if ($app.HasExited) { throw "OPOSITE exited before the demo could start." }

$main = [DemoInput]::Find($app.Id, "OPOSITE")
if ($main -eq [IntPtr]::Zero) { throw "The OPOSITE main window was not found." }
[DemoInput]::Raise($main)
$bounds = New-Object DemoInput+RECT
if (-not [DemoInput]::GetWindowRect($main, [ref]$bounds)) {
  throw "Could not read the OPOSITE main-window bounds."
}
$width = $bounds.Right - $bounds.Left
$height = $bounds.Bottom - $bounds.Top
if ($width -lt 700 -or $height -lt 450) {
  throw "The OPOSITE window is too small to record ($width x $height)."
}

# Capture only the OPOSITE window rectangle. The GitHub runner's own console
# must never cover the product footage or appear in the MP4.
$ffmpeg = (Get-Command ffmpeg -ErrorAction Stop).Source
# H.264 yuv420p requires even frame dimensions. The Windows title bar
# can make the measured window height odd, so trim one pixel when needed.
$width = $width - ($width % 2)
$height = $height - ($height % 2)
$size = "${width}x${height}"
$videoPath = "marketing-artifacts\OPOSITE-product-demo.mp4"
$ffmpegLog = "marketing-artifacts\ffmpeg.stderr.log"
$record = Start-Process -FilePath $ffmpeg -ArgumentList @(
  "-y", "-hide_banner", "-loglevel", "warning",
  "-f", "gdigrab", "-framerate", "20", "-draw_mouse", "1",
  "-offset_x", [string]$bounds.Left, "-offset_y", [string]$bounds.Top,
  "-video_size", $size, "-i", "desktop", "-t", "28",
  "-c:v", "libx264", "-preset", "ultrafast", "-pix_fmt", "yuv420p",
  "-movflags", "+faststart", $videoPath
) -PassThru -WindowStyle Hidden -RedirectStandardError $ffmpegLog

Start-Sleep -Seconds 3
[DemoInput]::Raise($main)

# Type a real plain-English help request. It resolves documentation only;
# it does not authorize, install, or execute a security tool.
[DemoInput]::Click(
  ($bounds.Left + [int]($width * 0.60)),
  ($bounds.Bottom - 46)
)
[System.Windows.Forms.SendKeys]::SendWait("help me with sql injection")
[System.Windows.Forms.SendKeys]::SendWait("{ENTER}")
Start-Sleep -Seconds 5

# Open the actual Tools catalogue and search it, without running anything.
[DemoInput]::Raise($main)
[DemoInput]::Click(
  ($bounds.Left + [int]($width * 0.625)),
  ($bounds.Top + 52)
)
$tools = [IntPtr]::Zero
for ($attempt = 0; $attempt -lt 20 -and $tools -eq [IntPtr]::Zero; $attempt++) {
  Start-Sleep -Milliseconds 250
  $tools = [DemoInput]::Find($app.Id, "OPOSITE - Tools")
}
if ($tools -eq [IntPtr]::Zero) {
  throw "The Tools catalogue did not open during the product demo."
}
# Size the catalogue to the app window for a clean product shot. This changes
# only the disposable demo window, not the user's normal Tools-panel geometry.
if (-not [DemoInput]::FitToBounds($tools, $bounds.Left, $bounds.Top, $bounds.Right - $bounds.Left, $bounds.Bottom - $bounds.Top)) {
  throw "Could not size the Tools catalogue to the OPOSITE window."
}
[DemoInput]::Raise($tools)
Start-Sleep -Seconds 2
[System.Windows.Forms.SendKeys]::SendWait("password")
Start-Sleep -Seconds 4
[DemoInput]::PostMessage($tools, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null
Start-Sleep -Milliseconds 700
[DemoInput]::Raise($main)

# Leave the main workspace visible for the closing shot.
Start-Sleep -Seconds 4
if (-not $record.WaitForExit(40000)) {
  Stop-Process -Id $record.Id -Force -ErrorAction SilentlyContinue
  throw "FFmpeg did not finish the product demo within 40 seconds."
}
$record.Refresh()
if ($record.ExitCode -ne 0) {
  $ffmpegDetails = if (Test-Path $ffmpegLog) { Get-Content $ffmpegLog -Raw } else { "No FFmpeg diagnostic log was written." }
  throw "FFmpeg exited with code $($record.ExitCode): $ffmpegDetails"
}
if (-not (Test-Path $videoPath)) { throw "The demo video was not created." }
$video = Get-Item $videoPath
if ($video.Length -lt 100000) {
  $ffmpegDetails = if (Test-Path $ffmpegLog) { Get-Content $ffmpegLog -Raw } else { "No FFmpeg diagnostic log was written." }
  throw "The demo video is unexpectedly small ($($video.Length) bytes): $ffmpegDetails"
}
Write-Host "Captured OPOSITE-only product demo: $($video.Length) bytes"
Stop-Process -Id $app.Id -Force
