# Laboratorio: estropea a propósito el Windows de pruebas de GitHub para comprobar que AuditorIA lo detecta.
# SOLO para la máquina desechable de CI. Nunca ejecutar en un equipo real.
$ErrorActionPreference = "Continue"
if (-not $env:GITHUB_ACTIONS) { throw "Este script solo se ejecuta en GitHub Actions." }

# 1. SMBv1 en el servidor de archivos (RED-07). Las imágenes recientes de GitHub ya no traen SMBv1:
#    si no se puede activar, el laboratorio lo anota y solo compara con lo que diga Windows.
try { Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force -Confirm:$false -ErrorAction Stop }
catch { Write-Host "SMBv1 no disponible en esta imagen: $($_.Exception.Message)" }
# 2. Cortafuegos apagado en todos los perfiles (PRO-02)
Set-NetFirewallProfile -All -Enabled False
# 3. Un administrador local de más (PRO-05)
$clave = ConvertTo-SecureString "Lab-$(Get-Random)-Aa1!" -AsPlainText -Force
New-LocalUser -Name labadmin -Password $clave -PasswordNeverExpires | Out-Null
Add-LocalGroupMember -SID "S-1-5-32-544" -Member labadmin
# 4. Escritorio remoto activo y sin autenticación previa (RED-06)
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -Name fDenyTSConnections -Value 0
Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" -Name UserAuthentication -Value 0
# 5. Control de cuentas de usuario desactivado (PRO-08); se lee del registro, no hace falta reiniciar
Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name EnableLUA -Value 0
# 6. Carpeta compartida con control total para Todos (DAT-04)
New-Item -ItemType Directory -Force C:\Publica | Out-Null
New-SmbShare -Name Publica -Path C:\Publica -FullAccess "*S-1-1-0" -ErrorAction SilentlyContinue | Out-Null
if (-not (Get-SmbShare -Name Publica -ErrorAction SilentlyContinue)) { New-SmbShare -Name Publica -Path C:\Publica -FullAccess Everyone | Out-Null }
# 7. Programa antiguo con fallos conocidos (PAR-05: 7-Zip anterior a 24.09)
choco install 7zip.install --version 19.0 --allow-downgrade --force -y --no-progress | Out-Null
Write-Host "Equipo estropeado a propósito."
