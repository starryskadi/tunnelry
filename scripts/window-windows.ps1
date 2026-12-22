# For CI: opens Tunnelry from the package and keeps a picture in dist/window-windows.png
$ErrorActionPreference = 'Stop'
$env:TUNNEL_APP_DIR = Join-Path $env:TEMP 'tunnelry-window'
$app = Start-Process dist/windows/Tunnelry/Tunnelry.exe -PassThru
Start-Sleep 10
if ($app.HasExited) { throw "Tunnelry stopped with code $($app.ExitCode)" }
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$p = New-Object System.Drawing.Bitmap $b.Width, $b.Height
[System.Drawing.Graphics]::FromImage($p).CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
$p.Save("$PWD/dist/window-windows.png")
$app.Refresh(); "window: '$($app.MainWindowTitle)'"
if ($app.MainWindowTitle -ne 'Tunnelry') { throw 'no window' }
Stop-Process $app.Id
