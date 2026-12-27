# Turns starting Aegis at Windows sign-in on or off, for this user only. It is one shortcut in the
# user's Startup folder, so it also shows under Startup apps in Task Manager. No admin rights needed.
param([switch]$On, [switch]$Off, [string]$Folder = [Environment]::GetFolderPath("Startup"))
$ErrorActionPreference = "Stop"
$link = Join-Path $Folder "Aegis.lnk"
if ($On -eq $Off) { Write-Host "Use -On or -Off."; exit 2 }
if ($Off) {
  if (Test-Path $link) { Remove-Item $link }
  Write-Host "Aegis will not start by itself any more. It keeps running until you use STOP.cmd."
  exit 0
}
$shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($link)
$shortcut.TargetPath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$shortcut.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSScriptRoot\start.ps1`" -AtSignIn"
$shortcut.WorkingDirectory = $PSScriptRoot
$shortcut.WindowStyle = 7
$shortcut.Description = "Starts Aegis when you sign in"
$shortcut.Save()
Write-Host "Aegis will start by itself each time you sign in to Windows."
