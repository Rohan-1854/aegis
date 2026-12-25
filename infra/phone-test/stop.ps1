# Closes the private address and stops only the programs start.ps1 started. Test data is kept.
param(
  [string]$Tailscale = "$env:ProgramFiles\Tailscale\tailscale.exe",
  [string]$Data = "$env:LOCALAPPDATA\Aegis-phone-test"
)
$closed = $true
if (Test-Path $Tailscale) {
  $serve = (& $Tailscale serve status --json) -join "`n"
  if ($serve -match "127\.0\.0\.1:3000") { & $Tailscale serve --https=443 off; $closed = $LASTEXITCODE -eq 0 }
}
$running = "$Data\running.txt"
if (Test-Path $running) {
  foreach ($line in Get-Content $running) {
    $id, $ticks = $line -split " "
    $p = Get-Process -Id $id -ErrorAction SilentlyContinue
    # Windows reuses process numbers, so the start time must match too.
    if ($p -and "$($p.StartTime.Ticks)" -eq $ticks) { taskkill.exe /PID $id /T /F | Out-Null }
  }
  Remove-Item $running
}
if ($closed) { Write-Host "Aegis is stopped. Your test accounts are kept for next time." }
else { Write-Host "Aegis is stopped, but Tailscale did not confirm that the address is closed." -ForegroundColor Yellow }
