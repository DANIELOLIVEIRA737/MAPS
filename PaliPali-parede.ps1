# PaliPali na parede de monitores (PC -> Blustream -> 4 monitores em 2x2)
# Abre o mapa em ecra inteiro, ajusta a escala a resolucao da parede, impede o ecra de adormecer
# e volta a abrir o browser ou o servidor se algum deles fechar.
# Para parar: "Parar PaliPali.bat".

# ------------------------------------------------------------------ configuracao
# Endereco do mapa. Com o servidor neste PC fica como esta.
# Com o site publico (GitHub Pages), troque por exemplo por:
#   $URL = 'https://O-SEU-UTILIZADOR.github.io/mapa-ciberataques/#parede'
$URL = 'http://127.0.0.1:8787/#parede'

# Saida de video ligada ao Blustream: 0 = escolher sozinho (o ecra com mais pixels),
# 1, 2, 3... = o numero do ecra em Definicoes > Sistema > Ecra.
$ECRA = 0

# Largura de referencia do desenho. A 3840 (4K) a pagina e ampliada 2x, a 1920 fica 1x.
$LARGURA_BASE = 1920

# ------------------------------------------------------------------ preparacao
$ErrorActionPreference = 'Continue'
$pasta = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $pasta
$perfil = Join-Path $env:LOCALAPPDATA 'PaliPali\edge'
New-Item -ItemType Directory -Force $perfil | Out-Null
$log = Join-Path $env:LOCALAPPDATA 'PaliPali\parede.log'
function Write-Log($t) { "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $t" | Out-File -Append -Encoding utf8 $log; Write-Host $t }

Add-Type -AssemblyName System.Windows.Forms
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class PaliWin {
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint f);
}
'@
[void][PaliWin]::SetProcessDPIAware()   # para ler a resolucao real (pixels fisicos)

function Get-Ecra {
  $todos = [System.Windows.Forms.Screen]::AllScreens
  if ($ECRA -ge 1 -and $ECRA -le $todos.Count) { return $todos[$ECRA - 1] }
  return $todos | Sort-Object { $_.Bounds.Width * $_.Bounds.Height } -Descending | Select-Object -First 1
}

function Get-Edge {
  foreach ($p in @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe")) {
    if (Test-Path $p) { return $p }
  }
  return 'msedge.exe'
}

$local = $URL -match '^https?://(127\.0\.0\.1|localhost)'
$base = ($URL -replace '#.*$', '').TrimEnd('/')
$servidor = $null

function Start-Servidor {
  Write-Log 'A arrancar o servidor local (server.py)...'
  $script:servidor = Start-Process -FilePath 'python' -ArgumentList '-u', 'server.py' -WorkingDirectory $pasta -WindowStyle Hidden -PassThru
}

function Wait-Dados {
  # A pagina so mostra dados reais se ja houver uma recolha feita: espera ate 5 minutos.
  for ($i = 0; $i -lt 60; $i++) {
    try { $r = Invoke-WebRequest "$base/data/events.json" -UseBasicParsing -TimeoutSec 5; if ($r.StatusCode -eq 200) { return $true } } catch {}
    Start-Sleep -Seconds 5
  }
  return $false
}

function Get-EdgeParede {
  Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like "*PaliPali\edge*" }
}

function Start-Edge {
  $e = Get-Ecra
  $escala = [Math]::Round([Math]::Max(1, $e.Bounds.Width / $LARGURA_BASE), 2)
  Write-Log "A abrir o mapa no ecra $($e.DeviceName) ($($e.Bounds.Width)x$($e.Bounds.Height)), escala $escala"
  $edgeArgs = @(
    "--kiosk", $URL, "--edge-kiosk-type=fullscreen",
    "--user-data-dir=`"$perfil`"", "--no-first-run", "--no-default-browser-check",
    "--window-position=$($e.Bounds.X),$($e.Bounds.Y)",
    "--force-device-scale-factor=$escala",
    "--disable-features=Translate", "--disable-pinch", "--overscroll-history-navigation=0"
  )
  Start-Process -FilePath (Get-Edge) -ArgumentList $edgeArgs | Out-Null
}

# ------------------------------------------------------------------ arranque
Write-Log "PaliPali parede: $URL"
if ($local) {
  try { Invoke-WebRequest "$base/" -UseBasicParsing -TimeoutSec 3 | Out-Null; Write-Log 'Servidor ja estava a correr.' } catch { Start-Servidor }
}
if (-not (Wait-Dados)) { Write-Log 'Ainda sem dados ao fim de 5 minutos; abre na mesma (a pagina volta a tentar sozinha).' }
Start-Edge

# ------------------------------------------------------------------ vigilancia
# ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED: ecra e PC acordados enquanto isto corre.
[void][PaliWin]::SetThreadExecutionState([uint32]'0x80000003')
while ($true) {
  Start-Sleep -Seconds 30
  if ($local -and $servidor -and $servidor.HasExited) { Write-Log 'O servidor parou; a reiniciar.'; Start-Servidor }
  if (-not (Get-EdgeParede)) { Write-Log 'O browser fechou; a reabrir.'; Start-Sleep -Seconds 3; Start-Edge }
}
