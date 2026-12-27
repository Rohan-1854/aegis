# Runs Aegis on this computer and opens it, over real HTTPS, to the owner's own phones only.
# Guide: readme/phone-test.md. Everything listens on 127.0.0.1; Tailscale Serve is the only way in.
param(
  [string]$Tailscale = "$env:ProgramFiles\Tailscale\tailscale.exe",
  [string]$Data = "$env:LOCALAPPDATA\Aegis-phone-test",
  [switch]$AtSignIn  # started by Windows (autostart.ps1): nobody is watching, so never ask for anything
)
$ErrorActionPreference = "Stop"
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$python = "$root\backend\.venv\Scripts\python.exe"
$deviceName = "aegis-test"  # certificate names are listed publicly, so never the computer's own name

function Stop-WithMessage($text) { Write-Host "`n$text" -ForegroundColor Red; exit 1 }
function Invoke-Step($what, [scriptblock]$step) {
  Write-Host $what
  & $step
  if ($LASTEXITCODE -ne 0) { Stop-WithMessage "That step failed. The lines above say why." }
}
function Get-Tailnet { (& $Tailscale status --json) -join "`n" | ConvertFrom-Json }

if ($AtSignIn) {
  New-Item -ItemType Directory -Force "$Data\logs" | Out-Null
  Start-Transcript "$Data\logs\autostart.log" | Out-Null
}
if (-not (Test-Path $Tailscale)) { Stop-WithMessage "Tailscale is not installed. Get it from https://tailscale.com/download" }
foreach ($port in 3000, 8000, 8100) {
  if (Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue) {
    Stop-WithMessage "Port $port is already in use. If Aegis is already running, double-click STOP.cmd first."
  }
}

# --- Tailscale: signed in, neutral name, nothing public
if ($AtSignIn) {
  # Just after sign-in Tailscale is often still connecting.
  foreach ($try in 1..60) {
    $state = try { (Get-Tailnet).BackendState } catch { "" }
    if ($state -eq "Running") { break }
    Start-Sleep 2
  }
  if ($state -ne "Running") { Stop-WithMessage "Tailscale is not connected. Open Tailscale, then double-click START.cmd." }
}
if ((Get-Tailnet).BackendState -ne "Running") {
  Invoke-Step "Sign in to Tailscale in the browser page that opens (or open the link below)." { & $Tailscale up "--hostname=$deviceName" }
}
if ((Get-Tailnet).Self.HostName -ne $deviceName) {
  Invoke-Step "Naming this computer '$deviceName' in Tailscale." { & $Tailscale set "--hostname=$deviceName" }
}
$name = ""
foreach ($try in 1..20) {
  $name = "$((Get-Tailnet).Self.DNSName)".TrimEnd(".")
  if ($name -like "$deviceName*.ts.net") { break }
  Start-Sleep -Milliseconds 500
}
if ($name -notlike "$deviceName*.ts.net") { Stop-WithMessage "Tailscale gave no usable address (got '$name'). Turn on MagicDNS at https://login.tailscale.com/admin/dns" }
$url = "https://$name"

New-Item -ItemType Directory -Force "$Data\storage", "$Data\outbox", "$Data\logs" | Out-Null
$nameFile = "$Data\address.txt"
if ((Test-Path $nameFile) -and (Get-Content $nameFile) -ne $name) {
  Write-Host "The address changed, so passkeys made at the old address will not work here." -ForegroundColor Yellow
}
Set-Content $nameFile $name -Encoding ascii

# --- First run, or the code changed: install and build
if (-not (Test-Path $python)) {
  Invoke-Step "First run: preparing Python." { py -3 -m venv "$root\backend\.venv" }
}
$commit = "$(git -C $root rev-parse HEAD)"
$builtFile = "$root\apps\web\.next\phone-test-commit"
if (-not (Test-Path $builtFile) -or (Get-Content $builtFile) -ne $commit) {
  Invoke-Step "Installing the server's parts (a few minutes the first time)." { & $python -m pip install -q --disable-pip-version-check --require-hashes -r "$root\backend\requirements.txt" }
  Push-Location "$root\apps\web"
  try {
    if (-not (Test-Path node_modules)) { Invoke-Step "Installing the website's parts." { npm.cmd ci --no-fund --no-audit } }
    Invoke-Step "Building the website." { npm.cmd run build }
  } finally { Pop-Location }
  Set-Content $builtFile $commit -Encoding ascii
}

# --- A copy of the data before anything runs; the newest 7 are kept
if (Test-Path "$Data\aegis.db") {
  New-Item -ItemType Directory -Force "$Data\backups" | Out-Null
  Compress-Archive "$Data\aegis.db", "$Data\storage" "$Data\backups\aegis-$(Get-Date -Format yyyyMMdd-HHmmss).zip" -Force
  Get-ChildItem "$Data\backups" -Filter "aegis-*.zip" | Sort-Object Name -Descending | Select-Object -Skip 7 | Remove-Item
}

# --- The three programs, reachable from this computer only
$db = $Data.Replace("\", "/")
$env:AEGIS_ENV = "development"
$env:AEGIS_DATABASE_URL = "sqlite:///$db/aegis.db"
$env:AEGIS_STORAGE_DIR = "$Data\storage"
$env:AEGIS_OUTBOX_DIR = "$Data\outbox"
$env:AEGIS_RP_ID = $name
$env:AEGIS_ALLOWED_ORIGINS = "[`"$url`"]"
$env:AEGIS_APP_URL = $url
$env:AEGIS_API_URL = "http://127.0.0.1:8000"
$started = @()
function Start-Part($label, $exe, $folder, $arguments) {
  $p = Start-Process $exe -ArgumentList $arguments -WorkingDirectory $folder -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput "$Data\logs\$label.log" -RedirectStandardError "$Data\logs\$label-errors.log"
  $script:started += "$($p.Id) $($p.StartTime.Ticks)"
  Set-Content "$Data\running.txt" $script:started -Encoding ascii
}
Start-Part "scanner" $python "$root\backend" "-m uvicorn scanner.main:app --host 127.0.0.1 --port 8100"
Start-Part "api" $python "$root\backend" "-m uvicorn app.main:app --host 127.0.0.1 --port 8000"
Start-Part "web" (Get-Command node.exe).Source "$root\apps\web" "node_modules/next/dist/bin/next start -H 127.0.0.1 -p 3000"

function Test-Page($address) {
  try { (Invoke-WebRequest $address -UseBasicParsing -TimeoutSec 15).StatusCode -eq 200 } catch { $false }
}
Write-Host "Starting Aegis."
$ready = $false
foreach ($try in 1..60) {
  if ((Test-Page "http://127.0.0.1:3000/api/health") -and (Test-Page "http://127.0.0.1:8100/health")) { $ready = $true; break }
  Start-Sleep -Milliseconds 500
}
if (-not $ready) { & "$PSScriptRoot\stop.ps1" -Tailscale $Tailscale -Data $Data; Stop-WithMessage "Aegis did not start. Logs: $Data\logs" }

# --- Private HTTPS address (Serve, never Funnel)
Invoke-Step "Opening the private address. If a link appears, open it and choose Enable HTTPS." { & $Tailscale serve --bg 3000 }
$serve = (& $Tailscale serve status --json) -join "`n" | ConvertFrom-Json
if ($serve.AllowFunnel -and ($serve.AllowFunnel.PSObject.Properties | Where-Object { $_.Value })) {
  & "$PSScriptRoot\stop.ps1" -Tailscale $Tailscale -Data $Data
  Stop-WithMessage "Tailscale Funnel is on, which would make Aegis public. Aegis was stopped. Turn Funnel off, then start again."
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$reachable = $false
foreach ($try in 1..8) { if (Test-Page "$url/api/health") { $reachable = $true; break }; Start-Sleep 2 }

Write-Host "`nAegis is running. On a phone signed in to the same Tailscale account, open:`n" -ForegroundColor Green
Write-Host "    $url`n" -ForegroundColor Cyan
if (-not $reachable) { Write-Host "This computer could not open that address yet. The first certificate can take a minute; then try again." -ForegroundColor Yellow }
Write-Host "Keep this computer awake and online. Use made-up data only. Double-click STOP.cmd when you finish."
