<#
.SYNOPSIS
    Recolector de AuditorIA para Windows. Solo lectura: no cambia nada ni instala nada.

.DESCRIPTION
    Lee la configuración de seguridad de este equipo y la guarda en un fichero JSON para la auditoría.
    No copia documentos, correos ni contraseñas.

    -Red      Además, descubre los dispositivos de la red local (/24 de este equipo) y prueba si
              responden en una lista corta de puertos. Solo con autorización escrita del cliente.
    -Rangos   Con -Red, más subredes o rangos de la oficina (otras VLAN o plantas), separados por comas:
              10.0.2.0/24, 192.168.5.10-192.168.5.60. De /20 a /30, como mucho 4096 direcciones por rango.
    -Dominio  Si el equipo está unido a un dominio de Windows, lee la política de contraseñas, las
              cuentas y los equipos del Directorio Activo (solo lectura, sin herramientas adicionales).
    -ComunidadSnmp / -SinSnmpPublico
              Con -Red, a cada aparato se le pregunta por SNMP (solo lectura: descripción, modelo y nombre) con la
              comunidad del cliente, si la da, y con la de fábrica "public" salvo -SinSnmpPublico. Nunca se cambia
              nada ni se prueban otras comunidades. La comunidad del cliente no se guarda en el resultado.
    -Internet Pruebas de salida a internet desde este equipo: si el DNS bloquea dominios de prueba de malware
              y phishing (de Cloudflare y Cisco, creados para esto) y qué puertos de salida deja abiertos el
              router (contra portquiz.net). No se descarga ni se envía nada más. Con -Red se hacen siempre,
              salvo -SinInternet.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File recolector.ps1
    powershell -ExecutionPolicy Bypass -File recolector.ps1 -Red -Dominio -Salida C:\auditoria
#>
[CmdletBinding()]
param(
    [switch]$Red,
    [string[]]$Rangos = @(),   # con -Red: más subredes o rangos (10.0.2.0/24, 192.168.5.10-192.168.5.60)
    [switch]$Dominio,
    [switch]$Internet,         # pruebas de salida a internet: filtrado DNS y puertos de salida (van solas con -Red)
    [switch]$SinInternet,      # con -Red, no hacer las pruebas de salida a internet
    [string]$ComunidadSnmp,    # con -Red: comunidad SNMP de solo lectura que dé el cliente (no se guarda)
    [switch]$SinSnmpPublico,   # con -Red: no comprobar si los aparatos responden a la comunidad de fábrica "public"
    [string]$Salida = ".",
    [switch]$SinConfirmar       # no preguntar antes de entregar (lo usa la sonda, que pregunta ella al final)
)

$ErrorActionPreference = "Stop"
$VERSION_FORMATO = 1
$errores = [ordered]@{}

# --- De dónde viene este script: firma digital (si la tiene) y huella, para que el cliente lo pueda comprobar ---
$scriptPropio = [ordered]@{ firmado = $false; firmante = $null; sha256 = $null }
try {
    $scriptPropio.sha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
    $firmaPropia = Get-AuthenticodeSignature -LiteralPath $PSCommandPath
    if ($firmaPropia.Status -eq "Valid") {
        $scriptPropio.firmado = $true
        $scriptPropio.firmante = $firmaPropia.SignerCertificate.Subject
        Write-Host "Recolector de AuditorIA firmado digitalmente por: $($scriptPropio.firmante)"
    } else {
        Write-Host "Recolector de AuditorIA sin firma digital. Huella SHA-256 (compárala con la que publica tu consultor):"
        Write-Host "  $($scriptPropio.sha256)"
    }
} catch { }

function Intentar([string]$seccion, [scriptblock]$bloque) {
    # Si el bloque no devuelve nada, null de verdad: el «vacío» de PowerShell sale en el JSON como {} (un objeto).
    try { $r = & $bloque; if ($null -eq $r) { return $null }; return $r }
    catch { $errores[$seccion] = $_.Exception.Message; return $null }
}

function LeerRegistro([string]$ruta, [string]$nombre) {
    try {
        $v = Get-ItemProperty -Path $ruta -Name $nombre -ErrorAction Stop
        return $v.$nombre
    } catch { return $null }
}

function FechaIso($fecha) {
    if ($null -eq $fecha) { return $null }
    return ([datetime]$fecha).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
}

$esAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# --- Equipo y sistema ---------------------------------------------------------------------------------
$cs = Intentar "equipo" { Get-CimInstance Win32_ComputerSystem }
$os = Intentar "sistema" { Get-CimInstance Win32_OperatingSystem }
$chasis = Intentar "chasis" { (Get-CimInstance Win32_SystemEnclosure).ChassisTypes }
$tipo = "sobremesa"
if ($os -and $os.ProductType -ne 1) { $tipo = "servidor" }
elseif ($cs -and $cs.PCSystemType -eq 2) { $tipo = "portatil" }
elseif ($chasis -and ($chasis | Where-Object { $_ -in 8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32 })) { $tipo = "portatil" }
if ($cs -and $cs.Model -match "Virtual|VMware|KVM|HVM") { $tipo = "virtual" }

$equipo = [ordered]@{
    nombre           = $env:COMPUTERNAME
    tipo             = $tipo
    fabricante       = if ($cs) { $cs.Manufacturer } else { $null }
    modelo           = if ($cs) { $cs.Model } else { $null }
    unido_a_dominio  = if ($cs) { [bool]$cs.PartOfDomain } else { $null }
    dominio          = if ($cs -and $cs.PartOfDomain) { $cs.Domain } else { $null }
    ejecutado_como_administrador = $esAdmin
}

$compilacion = $null
$ubr = LeerRegistro "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" "UBR"
if ($os) { $compilacion = [int]$os.BuildNumber }
$sistema = [ordered]@{
    nombre          = if ($os) { $os.Caption } else { $null }
    version         = if ($os) { $os.Version } else { $null }
    compilacion     = $compilacion
    revision        = $ubr
    version_visible = LeerRegistro "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" "DisplayVersion"
    edicion         = LeerRegistro "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" "EditionID"
    instalado       = if ($os) { FechaIso $os.InstallDate } else { $null }
    ultimo_arranque = if ($os) { FechaIso $os.LastBootUpTime } else { $null }
}

# --- Actualizaciones ----------------------------------------------------------------------------------
$parches = Intentar "parches" {
    $hist = $null
    try {
        $sesion = New-Object -ComObject Microsoft.Update.Session
        $buscador = $sesion.CreateUpdateSearcher()
        $total = $buscador.GetTotalHistoryCount()
        if ($total -gt 0) {
            $hist = $buscador.QueryHistory(0, [Math]::Min($total, 200)) |
                Where-Object { $_.ResultCode -eq 2 -and $_.Operation -eq 1 } |
                Sort-Object Date -Descending | Select-Object -First 1
        }
    } catch { }
    $ultimo = $null
    if ($hist) { $ultimo = $hist.Date }
    else {
        $hf = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
        if ($hf) { $ultimo = $hf.InstalledOn }
    }
    $au = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
    [ordered]@{
        ultima_instalacion   = FechaIso $ultimo
        dias_desde_ultima    = if ($ultimo) { [int]((Get-Date) - [datetime]$ultimo).TotalDays } else { $null }
        directiva_no_auto    = LeerRegistro $au "NoAutoUpdate"
        directiva_au_options = LeerRegistro $au "AUOptions"
        servicio_wuauserv    = (Get-Service wuauserv -ErrorAction SilentlyContinue).StartType.ToString()
    }
}

# --- Antivirus ----------------------------------------------------------------------------------------
$antivirus = Intentar "antivirus" {
    $productos = @()
    if ($os -and $os.ProductType -eq 1) {
        foreach ($p in (Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue)) {
            # productState: byte central 0x10 = activo; byte bajo 0x00 = firmas al día.
            $estado = [int]$p.productState
            $productos += [ordered]@{
                nombre = $p.displayName
                activo = (($estado -shr 8) -band 0x10) -eq 0x10
                al_dia = ($estado -band 0xFF) -eq 0
            }
        }
    }
    $defender = $null
    try {
        $mp = Get-MpComputerStatus
        $defender = [ordered]@{
            tiempo_real        = [bool]$mp.RealTimeProtectionEnabled
            antimalware        = [bool]$mp.AntivirusEnabled
            dias_firmas        = [int]$mp.AntivirusSignatureAge
            modo               = "$($mp.AMRunningMode)"
            proteccion_manip   = [bool]$mp.IsTamperProtected
        }
    } catch { }
    [ordered]@{ productos = $productos; defender = $defender }
}

# --- Cortafuegos --------------------------------------------------------------------------------------
$cortafuegos = Intentar "cortafuegos" {
    $r = [ordered]@{}
    foreach ($perfil in Get-NetFirewallProfile) { $r[$perfil.Name] = [bool]($perfil.Enabled -eq $true -or "$($perfil.Enabled)" -eq "True") }
    $r
}

# --- Cifrado ------------------------------------------------------------------------------------------
$cifrado = Intentar "cifrado" {
    if (-not $esAdmin) { throw "Hace falta ejecutar como administrador para leer BitLocker." }
    $vols = @()
    foreach ($v in Get-BitLockerVolume) {
        $vols += [ordered]@{
            unidad      = $v.MountPoint
            tipo        = "$($v.VolumeType)"
            proteccion  = "$($v.ProtectionStatus)"
            porcentaje  = [int]$v.EncryptionPercentage
            metodo      = "$($v.EncryptionMethod)"
            clave_recuperacion = [bool]($v.KeyProtector | Where-Object { "$($_.KeyProtectorType)" -eq "RecoveryPassword" })
        }
    }
    $vols
}

# --- Administradores locales --------------------------------------------------------------------------
$administradores = Intentar "administradores" {
    $lista = @()
    try {
        foreach ($m in Get-LocalGroupMember -SID "S-1-5-32-544") {
            $lista += [ordered]@{ nombre = $m.Name; tipo = "$($m.ObjectClass)"; origen = "$($m.PrincipalSource)"; sid = "$($m.SID)" }
        }
    } catch {
        # Get-LocalGroupMember falla con miembros huérfanos: se usa ADSI.
        $grupo = [ADSI]"WinNT://./$((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[1]),group"
        foreach ($m in @($grupo.Invoke("Members"))) {
            $ruta = $m.GetType().InvokeMember("ADsPath", "GetProperty", $null, $m, $null)
            $lista += [ordered]@{ nombre = ($ruta -replace "^WinNT://", "" -replace "/", "\"); tipo = "desconocido"; origen = "desconocido"; sid = $null }
        }
    }
    $lista
}
$usuarioActual = [ordered]@{
    nombre = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    es_administrador = $esAdmin
}
$uac = LeerRegistro "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "EnableLUA"

# Valor de un ajuste del plan de energía activo para corriente (ac) y batería (dc). No depende del idioma:
# los dos últimos números 0x... de «powercfg /qh» son siempre el valor actual en corriente y en batería.
function AjusteEnergia([string]$grupo, [string]$ajuste) {
    $texto = (powercfg /qh SCHEME_CURRENT $grupo $ajuste 2>$null | Out-String)
    $numeros = @([regex]::Matches($texto, '0x([0-9a-fA-F]{8})') | ForEach-Object { [Convert]::ToInt64($_.Groups[1].Value, 16) })
    if ($numeros.Count -lt 2) { return $null }
    [ordered]@{ ac = $numeros[$numeros.Count - 2]; dc = $numeros[$numeros.Count - 1] }
}

# --- Bloqueo de sesión --------------------------------------------------------------------------------
$bloqueo = [ordered]@{
    inactividad_segundos     = LeerRegistro "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "InactivityTimeoutSecs"
    salvapantallas_segundos  = LeerRegistro "HKCU:\Control Panel\Desktop" "ScreenSaveTimeOut"
    salvapantallas_activo    = LeerRegistro "HKCU:\Control Panel\Desktop" "ScreenSaveActive"
    salvapantallas_con_clave = LeerRegistro "HKCU:\Control Panel\Desktop" "ScreenSaverIsSecure"
    directiva_segundos       = LeerRegistro "HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop" "ScreenSaveTimeOut"
    directiva_con_clave      = LeerRegistro "HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop" "ScreenSaverIsSecure"
    # Lo habitual en Windows 10/11: el equipo se suspende solo y pide la contraseña al volver.
    suspension_segundos      = Intentar "suspension" { AjusteEnergia "SUB_SLEEP" "STANDBYIDLE" }
    clave_al_volver          = Intentar "clave_al_volver" { AjusteEnergia "SUB_NONE" "CONSOLELOCK" }
}

# --- Macros de Office ---------------------------------------------------------------------------------
$macros = [ordered]@{}
foreach ($app in "word", "excel", "powerpoint") {
    $valores = [ordered]@{}
    foreach ($raiz in "HKCU:\Software\Policies\Microsoft\Office\16.0", "HKLM:\SOFTWARE\Policies\Microsoft\Office\16.0") {
        $base = "$raiz\$app\security"
        $bloquearInternet = LeerRegistro $base "blockcontentexecutionfrominternet"
        $vba = LeerRegistro $base "vbawarnings"
        if ($null -ne $bloquearInternet) { $valores["bloquear_internet"] = $bloquearInternet }
        if ($null -ne $vba) { $valores["avisos_vba"] = $vba }
    }
    $macros[$app] = $valores
}

# --- USB y reproducción automática --------------------------------------------------------------------
$usb = [ordered]@{
    usbstor_inicio      = LeerRegistro "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR" "Start"
    denegar_todo        = LeerRegistro "HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices" "Deny_All"
    denegar_escritura   = LeerRegistro "HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}" "Deny_Write"
    autorun_tipos       = LeerRegistro "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" "NoDriveTypeAutoRun"
    autoplay_desactivado = LeerRegistro "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers" "DisableAutoplay"
}

# --- Servicios de acceso ------------------------------------------------------------------------------
$servicios = Intentar "servicios" {
    $denegarRdp = LeerRegistro "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" "fDenyTSConnections"
    $smb1 = $null
    try { $smb1 = [bool](Get-SmbServerConfiguration).EnableSMB1Protocol } catch { }
    [ordered]@{
        escritorio_remoto = ($denegarRdp -eq 0)
        rdp_nla           = (LeerRegistro "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" "UserAuthentication") -eq 1
        smb1_servidor     = $smb1
        puertos_escucha   = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
                                Where-Object { $_.LocalAddress -notin "127.0.0.1", "::1" } |
                                Select-Object -ExpandProperty LocalPort -Unique | Sort-Object)
    }
}

# --- Software instalado -------------------------------------------------------------------------------
$software = Intentar "software" {
    $claves = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
              "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
              "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
    $vistos = @{}
    $lista = @()
    foreach ($c in Get-ItemProperty $claves -ErrorAction SilentlyContinue) {
        if (-not $c.DisplayName -or $c.SystemComponent -eq 1) { continue }
        $clave = "$($c.DisplayName)|$($c.DisplayVersion)"
        if ($vistos.ContainsKey($clave)) { continue }
        $vistos[$clave] = $true
        $lista += [ordered]@{ nombre = $c.DisplayName; version = $c.DisplayVersion; editor = $c.Publisher }
    }
    $lista | Sort-Object { $_.nombre }
}

# --- Extensiones del navegador -----------------------------------------------------------------------
# Chrome, Edge y Brave de todos los usuarios del equipo: nombre, versión y si pueden leer todas las webs.
# Solo se lee el manifest.json de cada extensión (ni historial, ni contraseñas, ni datos de navegación).
$extensiones = Intentar "extensiones" {
    $navegadores = [ordered]@{
        "Chrome" = "Google\Chrome\User Data"; "Edge" = "Microsoft\Edge\User Data"; "Brave" = "BraveSoftware\Brave-Browser\User Data"
    }
    $todasWebs = "<all_urls>", "*://*/*", "http://*/*", "https://*/*"
    $vistas = [ordered]@{}
    $carpetasUsuario = @(Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notin "Public", "Default", "Default User", "All Users" })
    foreach ($u in $carpetasUsuario) {
        foreach ($nav in $navegadores.Keys) {
            $raizNav = Join-Path $u.FullName ("AppData\Local\" + $navegadores[$nav])
            if (-not (Test-Path -LiteralPath $raizNav)) { continue }
            $perfilesNav = @(Get-ChildItem -LiteralPath $raizNav -Directory -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -eq "Default" -or $_.Name -like "Profile *" })
            foreach ($perfil in $perfilesNav) {
                foreach ($ext in Get-ChildItem -LiteralPath (Join-Path $perfil.FullName "Extensions") -Directory -ErrorAction SilentlyContinue) {
                    $ver = Get-ChildItem -LiteralPath $ext.FullName -Directory -ErrorAction SilentlyContinue |
                        Sort-Object Name -Descending | Select-Object -First 1
                    if (-not $ver) { continue }
                    $manifiesto = Join-Path $ver.FullName "manifest.json"
                    if (-not (Test-Path -LiteralPath $manifiesto)) { continue }
                    try { $m = [IO.File]::ReadAllText($manifiesto) | ConvertFrom-Json } catch { continue }
                    $nombreExt = "$($m.name)"
                    if ($nombreExt -match "^__MSG_(.+)__$") {
                        $claveMsg = $Matches[1]
                        $idioma = if ($m.default_locale) { "$($m.default_locale)" } else { "en" }
                        $mensajes = Join-Path $ver.FullName "_locales\$idioma\messages.json"
                        if (Test-Path -LiteralPath $mensajes) {
                            try {
                                $textos = [IO.File]::ReadAllText($mensajes) | ConvertFrom-Json
                                $prop = $textos.PSObject.Properties | Where-Object { $_.Name -ieq $claveMsg } | Select-Object -First 1
                                if ($prop) { $nombreExt = "$($prop.Value.message)" }
                            } catch { }
                        }
                    }
                    $patrones = @($m.permissions) + @($m.host_permissions) + @($m.content_scripts | ForEach-Object { $_.matches })
                    $todas = [bool](@($patrones | Where-Object { "$_" -in $todasWebs }).Count)
                    $delicados = @(@($m.permissions) | Where-Object { "$_" -in "cookies", "debugger", "nativeMessaging", "proxy", "webRequestBlocking", "management", "desktopCapture" } | ForEach-Object { "$_" })
                    $tienda = "$($m.update_url)" -match "clients2\.google\.com|edge\.microsoft\.com|brave"
                    $claveExt = "$nav|$($ext.Name)"
                    if ($vistas.Contains($claveExt)) {
                        $vistas[$claveExt]["perfiles"] = $vistas[$claveExt]["perfiles"] + 1
                    } else {
                        $vistas[$claveExt] = [ordered]@{ navegador = $nav; id = $ext.Name; nombre = $nombreExt;
                            version = "$($m.version)"; todas_las_webs = $todas; perfiles = 1
                            permisos_delicados = $delicados; de_la_tienda = $tienda }
                    }
                }
            }
        }
    }
    , @($vistas.Values)
}

# --- Copias de seguridad ------------------------------------------------------------------------------
$copias = Intentar "copias" {
    # Programas de copia (no de particiones, recuperación de datos ni sincronización).
    $patron = "Veeam|Acronis|Cobian|Backblaze|Carbonite|Macrium|EaseUS Todo Backup|Duplicati|Active Backup|Arcserve|Iperius|Datto|Nakivo|AOMEI Backupper|Paragon Backup|Bacula|IDrive|Altaro|Code42|Druva|CrashPlan|Ahsay|Uranium Backup|SyncBack|Kopia|Restic|Arq Backup|MSP360|CloudBerry|Cove Data Protection|Backup Exec|UrBackup|Cyber Protect"
    $nombres = @()
    if ($software) {
        $nombres = @($software | Where-Object { $_.nombre -match $patron -and $_.nombre -notmatch "Partition|Data Recovery|Drive Client|Disk Manager" } |
            ForEach-Object { $_.nombre })
    }
    # Tareas de copia con su última ejecución y resultado (0 = correcta): que exista no basta, tiene que funcionar.
    $tareas = @()
    try {
        $tareas = @(Get-ScheduledTask -ErrorAction SilentlyContinue |
            Where-Object { $_.TaskPath -notlike "\Microsoft\*" -and ($_.TaskName -match "backup|copia|respaldo" -or $_.TaskPath -match "Backup") } |
            ForEach-Object {
                $info = $_ | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
                $ultima = if ($info -and $info.LastRunTime -and $info.LastRunTime.Year -gt 2000) { $info.LastRunTime.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } else { $null }
                [ordered]@{ nombre = $_.TaskName; ruta = $_.TaskPath; estado = "$($_.State)"; ultima = $ultima
                            resultado = if ($info) { [int64]$info.LastTaskResult } else { $null } }
            })
    } catch { }
    # Copia de seguridad de Windows (wbadmin): última copia correcta según su registro de eventos.
    $copiaWindows = $null
    try {
        $evento = Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Backup"; Id = 4 } -MaxEvents 1 -ErrorAction Stop
        if ($evento) { $copiaWindows = $evento.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }
    } catch { }
    # Documentos y Escritorio dentro de OneDrive (copia de seguridad de carpetas de OneDrive): sincronización con
    # versiones y papelera, no una copia independiente.
    $enOneDrive = $false
    try {
        $raicesOd = @($env:OneDrive, $env:OneDriveCommercial, $env:OneDriveConsumer) | Where-Object { $_ }
        foreach ($carpeta in [Environment]::GetFolderPath("MyDocuments"), [Environment]::GetFolderPath("Desktop")) {
            foreach ($od in $raicesOd) { if ($carpeta -and $carpeta.StartsWith($od, [StringComparison]::OrdinalIgnoreCase)) { $enOneDrive = $true } }
        }
    } catch { }
    [ordered]@{
        software             = $nombres
        tareas_programadas   = $tareas
        copia_windows_ultima = $copiaWindows
        historial_archivos   = Test-Path "$env:LOCALAPPDATA\Microsoft\Windows\FileHistory\Configuration\Config1.xml"
        onedrive_carpetas    = $enOneDrive -or [bool](LeerRegistro "HKCU:\Software\Microsoft\OneDrive\Accounts\Business1" "KfmFoldersProtectedNow")
    }
}

# --- Wifi ---------------------------------------------------------------------------------------------
# Redes guardadas y su seguridad, exportadas sin la clave (netsh no incluye la clave sin key=clear).
$wifi = Intentar "wifi" {
    $adaptador = $false
    try {
        $adaptador = [bool](Get-NetAdapter -Physical -ErrorAction Stop |
            Where-Object { $_.PhysicalMediaType -match "802\.11|Wireless" -or $_.NdisPhysicalMedium -eq 9 })
    } catch { }
    $perfiles = @()
    $temporal = Join-Path $env:TEMP ("auditoria-wifi-" + [guid]::NewGuid().ToString("N"))
    $null = New-Item -ItemType Directory -Force -Path $temporal
    try {
        $null = & netsh.exe wlan export profile "folder=$temporal" 2>&1
        foreach ($f in Get-ChildItem -Path $temporal -Filter *.xml -ErrorAction SilentlyContinue) {
            [xml]$x = Get-Content -Path $f.FullName -Raw -Encoding UTF8
            $p = $x.WLANProfile
            $ssid = "$($p.SSIDConfig.SSID.name)"
            if (-not $ssid) { $ssid = "$($p.name)" }
            $perfiles += [ordered]@{
                red           = $ssid
                autenticacion = "$($p.MSM.security.authEncryption.authentication)"
                cifrado       = "$($p.MSM.security.authEncryption.encryption)"
                automatica    = ("$($p.connectionMode)" -eq "auto")
            }
        }
    } finally { Remove-Item -Path $temporal -Recurse -Force -ErrorAction SilentlyContinue }
    $conectada = $null
    foreach ($l in (& netsh.exe wlan show interfaces 2>$null)) {
        if ($l -match "^\s*SSID\s*:\s*(.+)$") { $conectada = $Matches[1].Trim(); break }
    }
    # Redes al alcance (lo que anuncia cada punto de acceso). Solo se guardan las que el equipo tiene guardadas
    # y las que emite el mismo router (p. ej. su red de invitados); las de los vecinos no se guardan.
    $cercanas = $null
    if ($adaptador) {
        $vistas = @(); $actual = $null
        foreach ($l in (& netsh.exe wlan show networks mode=bssid 2>$null)) {
            if ($l -match "^SSID \d+\s*:\s*(.*)$") {
                $actual = @{ red = $Matches[1].Trim(); valores = @(); bssids = @() }; $vistas += $actual; continue
            }
            if (-not $actual) { continue }
            if ($l -match "^\s+BSSID \d+\s*:\s*(([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2})") { $actual.bssids += $Matches[1].ToLower(); continue }
            if ($actual.bssids.Count -eq 0 -and $l -match "^\s+[^:]+?\s*:\s*(.+)$") { $actual.valores += $Matches[1].Trim() }
        }
        if ($vistas.Count) {
            $propias = @($perfiles | ForEach-Object { $_.red }) + @($conectada) | Where-Object { $_ }
            # Mismo router: coinciden los octetos 2 a 5 de la dirección (el 1.º y el último cambian entre sus redes).
            $routers = @($vistas | Where-Object { $_.red -in $propias } | ForEach-Object { $_.bssids } |
                ForEach-Object { $_.Substring(3, 11) })
            $cercanas = @(foreach ($v in $vistas) {
                $mismo = [bool](@($v.bssids | Where-Object { $_.Substring(3, 11) -in $routers }).Count)
                if ($v.red -notin $propias -and -not $mismo) { continue }
                [ordered]@{
                    red = $v.red; guardada = ($v.red -in $propias); mismo_router = $mismo
                    autenticacion = if ($v.valores.Count -gt 1) { $v.valores[1] } else { $null }
                    cifrado = if ($v.valores.Count -gt 2) { $v.valores[2] } else { $null }
                }
            })
        }
    }
    # Última wifi usada según Windows (lista de redes del sistema). Sirve aunque el equipo vaya ahora por cable y
    # aunque Windows 11 no deje ver las redes al alcance sin permiso de ubicación.
    $ultima = $null
    try {
        $mejor = $null
        foreach ($k in Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles" -ErrorAction Stop) {
            $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
            if (-not $p -or $p.NameType -ne 71 -or -not $p.DateLastConnected) { continue }
            $b = [byte[]]$p.DateLastConnected
            if ($b.Length -lt 14) { continue }
            $fecha = New-Object DateTime ([BitConverter]::ToUInt16($b, 0)), ([BitConverter]::ToUInt16($b, 2)),
                ([BitConverter]::ToUInt16($b, 6)), ([BitConverter]::ToUInt16($b, 8)), ([BitConverter]::ToUInt16($b, 10)),
                ([BitConverter]::ToUInt16($b, 12))
            if (-not $mejor -or $fecha -gt $mejor.fecha) { $mejor = @{ red = "$($p.ProfileName)"; fecha = $fecha } }
        }
        if ($mejor) { $ultima = [ordered]@{ red = $mejor.red; fecha = $mejor.fecha.ToString("yyyy-MM-ddTHH:mm:ss") } }
    } catch { }
    [ordered]@{ adaptador = $adaptador; conectada = $conectada; perfiles = $perfiles; cercanas = $cercanas; ultima = $ultima }
}

# --- Red local (opcional) -----------------------------------------------------------------------------

# Identificación de servicios (solo lectura): cabecera Server y título de la web, saludo de SSH, FTP y RTSP.
# Sirve para saber marca, modelo y versión de routers, NAS, cámaras e impresoras. No se envía ninguna contraseña.
# Lo que enseña una página web del dispositivo y que sirve para saber marca y modelo (sin enviar contraseñas).
function PistasWeb([string]$texto, $info) {
    if ($texto -match "(?im)^HTTP/\S+\s+(\d{3})") { $info.estado = [int]$Matches[1] }
    if (-not $info.server -and $texto -match "(?im)^Server:\s*(.+?)\s*$") { $info.server = $Matches[1] }
    if (-not $info.realm -and $texto -match '(?im)^WWW-Authenticate:.*realm="([^"]*)"') { $info.realm = $Matches[1] }
    if (-not $info.titulo -and $texto -match "(?is)<title[^>]*>\s*(.*?)\s*</title>") {
        $t = $Matches[1] -replace "\s+", " "; if ($t) { $info.titulo = $t.Substring(0, [math]::Min(120, $t.Length)) }
    }
    if (-not $info.modelo -and $texto -match "(?i)(?:model(?:o|name|_name|Name)?|product(?:Name)?|device_?name)\W{1,4}[""']([\w\-./ ]{3,40})[""']") {
        $info.modelo = $Matches[1].Trim()
    }
    if (-not $info.texto) {
        $visible = $texto -replace "(?is)^.*?\r?\n\r?\n", "" -replace "(?is)<(script|style)[^>]*>.*?</\1>", " " -replace "(?s)<[^>]+>", " " -replace "&nbsp;", " " -replace "\s+", " "
        $visible = $visible.Trim()
        if ($visible) { $info.texto = $visible.Substring(0, [math]::Min(300, $visible.Length)) }
    }
}

function LeerPagina([string]$ip, [int]$puerto, [string]$ruta) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $t = $c.ConnectAsync([string]$ip, [int]$puerto)
        if (-not $t.Wait(1500) -or -not $c.Connected) { return $null }
        $flujo = $c.GetStream()
        $flujo.ReadTimeout = 2500; $flujo.WriteTimeout = 2500
        if ($puerto -in 443, 8443) {
            $ssl = New-Object System.Net.Security.SslStream($flujo, $false, ({ $true } -as [Net.Security.RemoteCertificateValidationCallback]))
            $ssl.ReadTimeout = 2500; $ssl.WriteTimeout = 2500
            $ssl.AuthenticateAsClient($ip)
            $flujo = $ssl
        }
        $b = [Text.Encoding]::ASCII.GetBytes("GET $ruta HTTP/1.0`r`nHost: $ip`r`nUser-Agent: AuditorIA-recolector`r`nConnection: close`r`n`r`n")
        $flujo.Write($b, 0, $b.Length); $flujo.Flush()
        $lector = New-Object System.IO.StreamReader($flujo, [Text.Encoding]::GetEncoding("ISO-8859-1"))
        $buffer = New-Object char[] 16384
        $leidos = 0
        try { while ($leidos -lt 16384) { $n = $lector.Read($buffer, $leidos, 16384 - $leidos); if ($n -le 0) { break }; $leidos += $n } } catch { }
        return (New-Object string($buffer, 0, $leidos))
    } catch { return $null } finally { $c.Close() }
}

function LeerServicio([string]$ip, [int]$puerto) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $t = $c.ConnectAsync([string]$ip, [int]$puerto)
        if (-not $t.Wait(1500) -or -not $c.Connected) { return $null }
        $flujo = $c.GetStream()
        $flujo.ReadTimeout = 2500; $flujo.WriteTimeout = 2500
        if ($puerto -in 443, 8443) {
            $ssl = New-Object System.Net.Security.SslStream($flujo, $false, ({ $true } -as [Net.Security.RemoteCertificateValidationCallback]))
            $ssl.ReadTimeout = 2500; $ssl.WriteTimeout = 2500
            $ssl.AuthenticateAsClient($ip)
            $certificado = $null
            if ($ssl.RemoteCertificate) { $certificado = $ssl.RemoteCertificate.Subject }
            $flujo = $ssl
        }
        $lector = New-Object System.IO.StreamReader($flujo, [Text.Encoding]::GetEncoding("ISO-8859-1"))
        $escribir = { param($texto) $b = [Text.Encoding]::ASCII.GetBytes($texto); $flujo.Write($b, 0, $b.Length); $flujo.Flush() }
        $info = [ordered]@{}
        if ($puerto -in 80, 8080, 443, 8443) {
            & $escribir "GET / HTTP/1.0`r`nHost: $ip`r`nUser-Agent: AuditorIA-recolector`r`nConnection: close`r`n`r`n"
            $buffer = New-Object char[] 16384
            $leidos = 0
            try { while ($leidos -lt 16384) { $n = $lector.Read($buffer, $leidos, 16384 - $leidos); if ($n -le 0) { break }; $leidos += $n } } catch { }
            $texto = New-Object string($buffer, 0, $leidos)
            PistasWeb $texto $info
            if ($certificado) { $info.certificado = $certificado }
            # Muchos routers redirigen a su página de acceso: se sigue una vez, solo dentro del mismo dispositivo.
            $siguiente = $null
            if ($texto -match "(?im)^Location:\s*(\S+)") { $siguiente = $Matches[1] }
            elseif ($texto -match "(?i)http-equiv=[""']?refresh[""']?[^>]*url=([^""'>\s]+)") { $siguiente = $Matches[1] }
            elseif ($texto -match "(?i)(?:window\.|document\.)?location(?:\.href)?\s*=\s*[""']([^""']+)[""']") { $siguiente = $Matches[1] }
            if ($siguiente -and $siguiente -match "^(https?://([^/:]+)(:\d+)?)?(/[^\s]*)?$") {
                $hostDestino = $Matches[2]; $ruta = $Matches[4]
                if ((-not $hostDestino -or $hostDestino -eq $ip) -and $ruta -and $ruta -ne "/") {
                    $info.redirige = $ruta.Substring(0, [math]::Min(120, $ruta.Length))
                    $segunda = LeerPagina $ip $puerto $ruta
                    if ($segunda) { PistasWeb $segunda $info }
                }
            }
        } elseif ($puerto -eq 554) {
            & $escribir "OPTIONS rtsp://${ip}/ RTSP/1.0`r`nCSeq: 1`r`nUser-Agent: AuditorIA-recolector`r`n`r`n"
            $lineas = @()
            try { for ($i = 0; $i -lt 12; $i++) { $l = $lector.ReadLine(); if ($null -eq $l -or $l -eq "") { break }; $lineas += $l } } catch { }
            foreach ($l in $lineas) { if ($l -match "^Server:\s*(.+)$") { $info.server = $Matches[1].Trim() } }
        } else {
            # SSH y FTP saludan nada más conectar.
            try { $l = $lector.ReadLine(); if ($l) { $info.banner = $l.Trim().Substring(0, [math]::Min(200, $l.Trim().Length)) } } catch { }
        }
        if ($info.Count) { return $info }
        return $null
    } catch { return $null } finally { $c.Close() }
}
# Solo redes privadas (RFC 1918): nunca se escanean direcciones de internet, aunque se escriban por error.
function BloquePrivado([string]$ip) {
    $b = ([Net.IPAddress]::Parse($ip)).GetAddressBytes()
    if ($b[0] -eq 10) { return "10" }
    if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return "172" }
    if ($b[0] -eq 192 -and $b[1] -eq 168) { return "192" }
    return $null
}
function ExigirPrivadas([string[]]$lista, [string]$origen) {
    if (-not $lista.Count) { return }
    $primero = BloquePrivado $lista[0]
    if (-not $primero -or $primero -ne (BloquePrivado $lista[-1])) {
        throw "$origen no es una red privada (10.x, 172.16-31.x o 192.168.x): solo se revisan redes internas del cliente."
    }
}
# Direcciones de un rango "a.b.c.d/nn" (nn de 20 a 30) o "a.b.c.d-a.b.c.e" (como mucho 4096), solo privadas.
function ExpandirRango([string]$texto) {
    $lista = @(ExpandirRangoSinComprobar $texto)
    ExigirPrivadas $lista "El rango $texto"
    return $lista
}
function ExpandirRangoSinComprobar([string]$texto) {
    $texto = $texto.Trim()
    function ANumero([string]$ip) { $b = ([Net.IPAddress]::Parse($ip)).GetAddressBytes(); return ([uint32]$b[0] -shl 24) + ([uint32]$b[1] -shl 16) + ([uint32]$b[2] -shl 8) + [uint32]$b[3] }
    function AIp([uint32]$n) { return "{0}.{1}.{2}.{3}" -f (($n -shr 24) -band 255), (($n -shr 16) -band 255), (($n -shr 8) -band 255), ($n -band 255) }
    if ($texto -match '^(\d+\.\d+\.\d+\.\d+)/(\d+)$') {
        $bits = [int]$Matches[2]
        if ($bits -lt 20 -or $bits -gt 30) { throw "Rango $texto fuera de lo permitido (de /20 a /30)." }
        $tam = [uint32][math]::Pow(2, 32 - $bits)
        $inicio = (ANumero $Matches[1]) -band (-bnot ($tam - 1))
        return @(for ($i = 1; $i -lt $tam - 1; $i++) { AIp ($inicio + $i) })
    }
    if ($texto -match '^(\d+\.\d+\.\d+\.\d+)\s*-\s*(\d+\.\d+\.\d+\.\d+)$') {
        $a = ANumero $Matches[1]; $b = ANumero $Matches[2]
        if ($b -lt $a -or ($b - $a) -ge 4096) { throw "Rango $texto no válido (como mucho 4096 direcciones)." }
        return @(for ($n = $a; $n -le $b; $n++) { AIp $n })
    }
    throw "No entiendo el rango '$texto' (usa 10.0.2.0/24 o 10.0.2.10-10.0.2.60)."
}

# SNMP v2c de solo lectura (GetRequest) de sysDescr, sysObjectID y sysName, sin herramientas externas.
function ConsultaSnmp([string]$ip, [string]$comunidad, [int]$ms = 800) {
    function Tlv([int]$tipo, [byte[]]$valor) {
        $l = New-Object System.Collections.Generic.List[byte]
        $l.Add([byte]$tipo); $l.Add([byte]$valor.Length); $l.AddRange($valor)
        return ,$l.ToArray()
    }
    function Unir([object[]]$partes) {
        $l = New-Object System.Collections.Generic.List[byte]
        foreach ($x in $partes) { $l.AddRange([byte[]]$x) }
        return ,$l.ToArray()
    }
    if ($comunidad.Length -gt 40) { return $null }
    $oids = @([byte[]](0x2B, 6, 1, 2, 1, 1, 1, 0), [byte[]](0x2B, 6, 1, 2, 1, 1, 2, 0), [byte[]](0x2B, 6, 1, 2, 1, 1, 5, 0))
    $pares = Unir @(foreach ($o in $oids) { , (Tlv 0x30 (Unir @((Tlv 0x06 $o), [byte[]](0x05, 0x00)))) })
    $id = Get-Random -Minimum 1 -Maximum 120
    $pdu = Tlv 0xA0 (Unir @((Tlv 0x02 ([byte[]]@($id))), (Tlv 0x02 ([byte[]]@(0))), (Tlv 0x02 ([byte[]]@(0))), (Tlv 0x30 $pares)))
    $mensaje = Tlv 0x30 (Unir @((Tlv 0x02 ([byte[]]@(1))), (Tlv 0x04 ([Text.Encoding]::ASCII.GetBytes($comunidad))), $pdu))
    $udp = New-Object System.Net.Sockets.UdpClient
    try {
        $udp.Client.ReceiveTimeout = $ms
        $udp.Connect($ip, 161)
        $null = $udp.Send($mensaje, $mensaje.Length)
        $origen = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        $b = $udp.Receive([ref]$origen)
    } catch { return $null } finally { $udp.Close() }
    # Hojas de la respuesta en orden (versión, comunidad, id, error, índice y pares OID-valor).
    $hojas = New-Object System.Collections.ArrayList
    function Recorrer([byte[]]$b, [int]$i, [int]$fin) {
        while ($i -lt $fin) {
            $tipo = $b[$i]; $largo = [int]$b[$i + 1]; $i += 2
            if ($largo -band 0x80) {
                $n = $largo -band 0x7F; $largo = 0
                for ($k = 0; $k -lt $n; $k++) { $largo = ($largo -shl 8) + $b[$i + $k] }
                $i += $n
            }
            if ($tipo -in 0x30, 0xA2) { Recorrer $b $i ($i + $largo) }
            elseif ($largo -gt 0) { $null = $hojas.Add(@($tipo, [byte[]]$b[$i..($i + $largo - 1)])) }
            else { $null = $hojas.Add(@($tipo, [byte[]]@())) }
            $i += $largo
        }
    }
    try { Recorrer $b 0 $b.Length } catch { return $null }
    if ($hojas.Count -lt 5) { return $null }
    $r = [ordered]@{ responde = $true; banner = $null; objeto = $null; nombre = $null }
    for ($k = 5; $k + 1 -lt $hojas.Count; $k += 2) {
        $oid = $hojas[$k][1]; $tipo = $hojas[$k + 1][0]; $valor = $hojas[$k + 1][1]
        if ($oid.Length -lt 8) { continue }
        $campo = switch ($oid[6]) { 1 { "banner" } 2 { "objeto" } 5 { "nombre" } default { $null } }
        if (-not $campo) { continue }
        if ($tipo -eq 0x04) { $r[$campo] = ([Text.Encoding]::UTF8.GetString($valor) -replace "[\x00-\x1F]+", " ").Trim() }
        elseif ($tipo -eq 0x06 -and $valor.Count -gt 1) {
            $partes = @([math]::Floor($valor[0] / 40), ($valor[0] % 40)); $acc = 0
            foreach ($x in $valor[1..($valor.Count - 1)]) { $acc = ($acc -shl 7) + ($x -band 0x7F); if (-not ($x -band 0x80)) { $partes += $acc; $acc = 0 } }
            $r[$campo] = ($partes -join ".")
        }
    }
    if ($r.banner -and $r.banner.Length -gt 300) { $r.banner = $r.banner.Substring(0, 300) }
    return $r
}

# UPnP (SSDP): la misma búsqueda que hace Windows para mostrar los aparatos de la red. Solo se lee la descripción
# pública que cada aparato anuncia (marca, modelo, versión) y si el router deja abrir puertos por UPnP. El nombre
# que le haya puesto el usuario (friendlyName) no se guarda: puede llevar nombres de personas.
function DescubrirUpnp([hashtable]$redes) {
    $hallados = @{}
    $udp = New-Object System.Net.Sockets.UdpClient
    try {
        $udp.Client.ReceiveTimeout = 700
        $msg = [Text.Encoding]::ASCII.GetBytes("M-SEARCH * HTTP/1.1`r`nHOST: 239.255.255.250:1900`r`nMAN: `"ssdp:discover`"`r`nMX: 2`r`nST: ssdp:all`r`n`r`n")
        $null = $udp.Send($msg, $msg.Length, "239.255.255.250", 1900)
        $fin = (Get-Date).AddSeconds(3)
        while ((Get-Date) -lt $fin) {
            $remoto = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
            try { $datos = $udp.Receive([ref]$remoto) } catch { continue }
            $ipR = $remoto.Address.ToString()
            if (-not $redes.ContainsKey($ipR)) { continue }
            $texto = [Text.Encoding]::ASCII.GetString($datos)
            if (-not $hallados.ContainsKey($ipR)) { $hallados[$ipR] = [ordered]@{ server = $null; location = $null; igd = $false } }
            if ($texto -match "(?im)^SERVER:\s*(.+)$") { $hallados[$ipR].server = $Matches[1].Trim() }
            if ($texto -match "(?im)^LOCATION:\s*(\S+)" -and -not $hallados[$ipR].location) { $hallados[$ipR].location = $Matches[1].Trim() }
            if ($texto -match "InternetGatewayDevice|WANIPConnection|WANPPPConnection") { $hallados[$ipR].igd = $true }
        }
    } catch { } finally { $udp.Close() }
    foreach ($ipR in @($hallados.Keys)) {
        $u = $hallados[$ipR]
        $descripcion = $null
        try {
            $uri = [Uri]$u.location
            if ($uri.Scheme -eq "http" -and $uri.Host -eq $ipR) {
                $pet = [Net.HttpWebRequest]::Create($uri)
                $pet.Timeout = 2000; $pet.ReadWriteTimeout = 2000
                $resp = $pet.GetResponse()
                try {
                    $lector = New-Object IO.StreamReader($resp.GetResponseStream())
                    $buffer = New-Object char[] 65536
                    $n = $lector.Read($buffer, 0, $buffer.Length)
                    $descripcion = New-Object string($buffer, 0, [math]::Max($n, 0))
                } finally { $resp.Close() }
            }
        } catch { }
        $campos = [ordered]@{}
        foreach ($c in "manufacturer", "modelName", "modelNumber", "firmwareVersion", "softwareVersion") {
            if ($descripcion -and $descripcion -match "<$c>\s*([^<]{1,80})\s*</$c>") { $campos[$c] = $Matches[1].Trim() }
        }
        if ($descripcion -match "InternetGatewayDevice") { $u.igd = $true }
        $hallados[$ipR] = [ordered]@{
            server     = $u.server
            fabricante = $campos["manufacturer"]
            modelo     = (@($campos["modelName"], $campos["modelNumber"]) | Where-Object { $_ } | Select-Object -Unique) -join " "
            firmware   = if ($campos["firmwareVersion"]) { $campos["firmwareVersion"] } else { $campos["softwareVersion"] }
            igd        = $u.igd
        }
    }
    return $hallados
}

$redLocal = $null
if ($Red) {
    $redLocal = Intentar "red" {
        $PUERTOS = 21, 22, 23, 80, 135, 139, 443, 445, 554, 3389, 5900, 8080, 8443, 9100
        # La red de la oficina es la de la tarjeta que lleva a internet (ruta por defecto). Así no se escoge
        # una tarjeta virtual de WSL, Hyper-V, Docker, VirtualBox o una VPN.
        $virtuales = "vEthernet|WSL|Hyper-V|VirtualBox|VMware|Docker|VPN|TAP|WireGuard|Tailscale|ZeroTier|Loopback"
        $rutas = @(Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
            Where-Object { $_.NextHop -and $_.NextHop -ne "0.0.0.0" } |
            Sort-Object { $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).InterfaceMetric })
        $ruta = $rutas | Where-Object { $_.InterfaceAlias -notmatch $virtuales } | Select-Object -First 1
        if (-not $ruta) { $ruta = $rutas | Select-Object -First 1 }
        $candidatas = Get-NetIPAddress -AddressFamily IPv4 |
            Where-Object { $_.IPAddress -notmatch "^(127\.|169\.254\.)" -and $_.PrefixOrigin -ne "WellKnown" }
        $ip = $null
        if ($ruta) { $ip = $candidatas | Where-Object { $_.InterfaceIndex -eq $ruta.InterfaceIndex } | Select-Object -First 1 }
        if (-not $ip) {
            $ip = $candidatas | Where-Object { $_.InterfaceAlias -notmatch $virtuales } |
                Sort-Object InterfaceMetric | Select-Object -First 1
        }
        if (-not $ip) { throw "No hay dirección IPv4 de red local." }
        if (-not (BloquePrivado $ip.IPAddress)) { throw "La dirección de este equipo ($($ip.IPAddress)) no es de una red privada: no se escanea, para no tocar direcciones de internet." }
        $partes = $ip.IPAddress.Split(".")
        $prefijo = "$($partes[0]).$($partes[1]).$($partes[2])"
        $puerta = if ($ruta) { $ruta.NextHop } else { $null }
        # La red propia entera si es de /20 a /24 (empresas medianas); si es más grande, su /24 y aviso.
        $bitsPropios = [int]$ip.PrefixLength
        $segmentoPropio = "$prefijo.0/24"
        $avisoRed = $null
        if ($bitsPropios -ge 20 -and $bitsPropios -lt 24) {
            $propias = @(ExpandirRango "$($ip.IPAddress)/$bitsPropios")
            $segmentoPropio = "$($propias[0] -replace '\.\d+$', '').$([int]($propias[0].Split('.')[3]) - 1)/$bitsPropios"
        } else {
            $propias = @(foreach ($i in 1..254) { "$prefijo.$i" })
            if ($bitsPropios -lt 20) { $avisoRed = "La red de este equipo es /${bitsPropios}: solo se ha revisado su /24. Indica los demás rangos con -Rangos." }
        }
        $segmentoDe = @{}
        foreach ($x in $propias) { $segmentoDe[$x] = $segmentoPropio }
        $direcciones = @($propias)
        $segmentos = @($segmentoPropio)
        foreach ($r in @($Rangos | ForEach-Object { $_ -split "," } | Where-Object { $_.Trim() })) {
            $nuevas = @(ExpandirRango $r)
            foreach ($x in $nuevas) { if (-not $segmentoDe.ContainsKey($x)) { $segmentoDe[$x] = $r.Trim() } }
            $direcciones += $nuevas
            $segmentos += $r.Trim()
        }
        $direcciones = @($direcciones | Select-Object -Unique)
        if ($direcciones.Count -gt 16384) { throw "Demasiadas direcciones ($($direcciones.Count)); como mucho 16384 en total." }
        $ping = @{}
        # Ping en tandas de 256 para no agotar los recursos del equipo con rangos grandes.
        for ($inicioTanda = 0; $inicioTanda -lt $direcciones.Count; $inicioTanda += 256) {
            $tareas = @{}
            foreach ($destino in $direcciones[$inicioTanda..([math]::Min($inicioTanda + 255, $direcciones.Count - 1))]) {
                $tareas[$destino] = (New-Object System.Net.NetworkInformation.Ping).SendPingAsync($destino, 600)
            }
            try { [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($tareas.Values)) } catch { }
            foreach ($d in $tareas.Keys) {
                $t = $tareas[$d]
                if ($t.Status -eq "RanToCompletion" -and $t.Result.Status -eq "Success") { $ping[$d] = $true }
            }
        }
        $vecinos = @{}
        foreach ($n in Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue) {
            if ($segmentoDe.ContainsKey($n.IPAddress) -and $n.State -notin "Unreachable", "Incomplete" -and $n.LinkLayerAddress) {
                $vecinos[$n.IPAddress] = $n.LinkLayerAddress
            }
        }
        $todos = @($ping.Keys) + @($vecinos.Keys) | Sort-Object -Unique
        # Puertos en tandas de 32 dispositivos a la vez (redes medianas con cientos de aparatos).
        $abiertosDe = @{}
        for ($inicioTanda = 0; $inicioTanda -lt $todos.Count; $inicioTanda += 32) {
            $conexiones = @{}
            foreach ($d in $todos[$inicioTanda..([math]::Min($inicioTanda + 31, $todos.Count - 1))]) {
                foreach ($p in $PUERTOS) {
                    $c = New-Object System.Net.Sockets.TcpClient
                    $conexiones["$d|$p"] = @($c, $c.ConnectAsync([string]$d, [int]$p), $d, $p)
                }
            }
            Start-Sleep -Milliseconds 900
            foreach ($k in $conexiones.Keys) {
                $c, $t, $d, $p = $conexiones[$k]
                if (-not $abiertosDe.ContainsKey($d)) { $abiertosDe[$d] = @() }
                if ($t.Status -eq "RanToCompletion" -and $c.Connected) { $abiertosDe[$d] += $p }
                $c.Close()
            }
        }
        $upnp = @{}
        try { $upnp = DescubrirUpnp $segmentoDe } catch { }
        foreach ($x in $upnp.Keys) { if ($x -notin $todos) { $todos = @($todos) + $x } }
        $dispositivos = @()
        foreach ($d in $todos) {
            $abiertos = @($abiertosDe[$d] | Sort-Object)
            $serviciosRed = [ordered]@{}
            foreach ($p in $abiertos) {
                if ($p -in 21, 22, 80, 443, 554, 8080, 8443) {
                    $svc = LeerServicio $d $p
                    if ($svc) { $serviciosRed["$p"] = $svc }
                }
            }
            $snmp = $null
            $esOrdenador = [bool]($abiertos | Where-Object { $_ -in 135, 3389 })
            if ($esOrdenador) { }  # los ordenadores casi nunca tienen SNMP: se ahorra la espera
            elseif (-not $SinSnmpPublico) {
                $resp = ConsultaSnmp $d "public"
                if ($resp) { $resp["comunidad"] = "public"; $snmp = $resp }
            }
            if (-not $snmp -and $ComunidadSnmp -and -not $esOrdenador) {
                $resp = ConsultaSnmp $d $ComunidadSnmp
                if ($resp) { $resp["comunidad"] = "del_cliente"; $snmp = $resp }
            }
            if ($snmp) { $serviciosRed["snmp"] = $snmp }
            if ($upnp.ContainsKey($d)) { $serviciosRed["upnp"] = $upnp[$d] }
            $nombre = $null
            try { $nombre = [System.Net.Dns]::GetHostEntry($d).HostName } catch { }
            $mac = $vecinos[$d]
            $dispositivos += [ordered]@{
                ip      = $d
                nombre  = $nombre
                fabricante_mac = if ($mac) { ($mac -replace "[-:]", "").Substring(0, 6).ToUpper() } else { $null }
                responde_ping = [bool]$ping[$d]
                puertos = $abiertos
                servicios = $serviciosRed
                es_este_equipo = ($d -eq $ip.IPAddress)
                es_puerta_enlace = ($d -eq $puerta)
                segmento = $segmentoDe[$d]
            }
        }
        [ordered]@{
            segmento      = $segmentoPropio
            segmentos     = $segmentos
            aviso         = $avisoRed
            tarjeta       = "$($ip.InterfaceAlias)"
            prefijo_real  = $ip.PrefixLength
            puerta_enlace = $puerta
            dns           = @((Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceIndex $ip.InterfaceIndex).ServerAddresses)
            puertos_probados = $PUERTOS
            snmp_publico_probado = -not $SinSnmpPublico
            snmp_cliente_probado = [bool]$ComunidadSnmp
            dispositivos  = $dispositivos
        }
    }
}

# --- Salida a internet (opcional) ---------------------------------------------------------------------
# Filtrado DNS: se preguntan dominios de prueba que Cloudflare y Cisco Umbrella publican para comprobar filtros
# (no alojan malware). Se comparan con la respuesta de un DNS público sin filtro (8.8.8.8). Puertos de salida:
# conexión TCP a portquiz.net, que escucha en todos los puertos. No se envía ningún dato.
$salidaInternet = $null
$probarInternet = $Internet -or ($Red -and -not $SinInternet)
if ($probarInternet) {
    $salidaInternet = Intentar "internet" {
        $SUMIDEROS = '^(0\.0\.0\.0|127\.|::$|162\.159\.36\.12$|162\.159\.46\.12$|146\.112\.61\.)'
        function Resolver([string]$nombre, [string]$servidor) {
            try {
                $p = @{ Name = $nombre; Type = "A"; DnsOnly = $true; QuickTimeout = $true; ErrorAction = "Stop" }
                if ($servidor) { $p.Server = $servidor }
                $ips = @(Resolve-DnsName @p | Where-Object { $_.Type -eq "A" } | ForEach-Object { $_.IPAddress })
                if (-not $ips.Count) { return [ordered]@{ estado = "sin_respuesta"; ips = @() } }
                $sumidero = @($ips | Where-Object { $_ -match $SUMIDEROS }).Count -gt 0
                return [ordered]@{ estado = $(if ($sumidero) { "bloqueado" } else { "resuelve" }); ips = $ips }
            } catch { return [ordered]@{ estado = "error"; ips = @(); motivo = $_.Exception.Message } }
        }
        $dominios = "malware.testcategory.com", "phishing.testcategory.com", "examplemalwaredomain.com", "www.internetbadguys.com"
        $dns = @()
        foreach ($d in $dominios) {
            $dns += [ordered]@{ dominio = $d; local = (Resolver $d $null); referencia = (Resolver $d "8.8.8.8") }
        }
        $PUERTOS_SALIDA = 21, 22, 23, 25, 445, 1433, 3389, 4444, 6667, 8080
        $puertosSalida = [ordered]@{}
        foreach ($p in @(80) + $PUERTOS_SALIDA) {
            $c = New-Object System.Net.Sockets.TcpClient
            try { $t = $c.ConnectAsync("portquiz.net", [int]$p); $puertosSalida["$p"] = [bool]($t.Wait(2500) -and $c.Connected) }
            catch { $puertosSalida["$p"] = $false } finally { $c.Close() }
        }
        [ordered]@{
            control_dns  = (Resolver "example.com" $null).estado
            dns_publico  = (Resolver "example.com" "8.8.8.8").estado   # si responde, se puede saltar el filtro
            dns          = $dns
            puertos      = $puertosSalida
        }
    }
}

# --- Directorio Activo (opcional) ---------------------------------------------------------------------
$directorio = $null
if ($Dominio) {
    $directorio = Intentar "directorio" {
        if (-not ($cs -and $cs.PartOfDomain)) { throw "Este equipo no está unido a un dominio." }
        $raiz = [ADSI]"LDAP://RootDSE"
        $base = [ADSI]("LDAP://" + $raiz.defaultNamingContext)
        function Buscar([string]$filtro, [string[]]$props) {
            $s = New-Object DirectoryServices.DirectorySearcher($base, $filtro, $props)
            $s.PageSize = 500
            $s.SizeLimit = 5000
            return $s.FindAll()
        }
        function Valor($r, [string]$p) { if ($r.Properties[$p].Count) { return $r.Properties[$p][0] } return $null }
        function DesdeFileTime($v) { if ($v -and [int64]$v -gt 0 -and [int64]$v -lt [int64]::MaxValue) { return FechaIso ([datetime]::FromFileTimeUtc([int64]$v)) } return $null }
        function Duracion($v) { if ($null -eq $v -or [int64]$v -eq [int64]::MinValue) { return $null } return [int]([math]::Abs([int64]$v) / 864000000000) }

        $d = (Buscar "(objectClass=domainDNS)" @("minPwdLength", "maxPwdAge", "lockoutThreshold", "pwdHistoryLength", "pwdProperties"))[0]
        $politica = [ordered]@{
            longitud_minima   = Valor $d "minpwdlength"
            caducidad_dias    = Duracion (Valor $d "maxpwdage")
            bloqueo_intentos  = Valor $d "lockoutthreshold"
            historial         = Valor $d "pwdhistorylength"
            complejidad       = (([int](Valor $d "pwdproperties")) -band 1) -eq 1
        }
        $usuarios = @()
        foreach ($u in Buscar "(&(objectCategory=person)(objectClass=user))" @("sAMAccountName", "userAccountControl", "lastLogonTimestamp", "pwdLastSet", "adminCount", "whenCreated")) {
            $ctl = [int](Valor $u "useraccountcontrol")
            $usuarios += [ordered]@{
                cuenta          = Valor $u "samaccountname"
                activa          = -not ($ctl -band 2)
                clave_no_caduca = [bool]($ctl -band 0x10000)
                sin_clave       = [bool]($ctl -band 0x20)
                privilegiada    = (Valor $u "admincount") -eq 1
                ultimo_inicio   = DesdeFileTime (Valor $u "lastlogontimestamp")
                clave_cambiada  = DesdeFileTime (Valor $u "pwdlastset")
                creada          = FechaIso (Valor $u "whencreated")
            }
        }
        $equipos = @()
        foreach ($e in Buscar "(objectCategory=computer)" @("name", "operatingSystem", "operatingSystemVersion", "lastLogonTimestamp", "userAccountControl")) {
            $equipos += [ordered]@{
                nombre        = Valor $e "name"
                sistema       = Valor $e "operatingsystem"
                version       = Valor $e "operatingsystemversion"
                activo        = -not (([int](Valor $e "useraccountcontrol")) -band 2)
                ultimo_inicio = DesdeFileTime (Valor $e "lastlogontimestamp")
            }
        }
        $admins = @()
        $sidDominio = (New-Object Security.Principal.SecurityIdentifier($base.objectSid[0], 0)).Value
        foreach ($rid in 512, 519, 544) {
            $sid = if ($rid -eq 544) { "S-1-5-32-544" } else { "$sidDominio-$rid" }
            $g = Buscar "(objectSid=$sid)" @("member", "name")
            foreach ($r in $g) { foreach ($m in $r.Properties["member"]) { $admins += [ordered]@{ grupo = Valor $r "name"; miembro = ($m -split ",")[0] -replace "^CN=", "" } } }
        }
        # Revisión a fondo (como PingCastle o Purple Knight, solo lectura de LDAP y SYSVOL). Cada parte por separado:
        # si una falla (permisos, dominio antiguo), las demás siguen.
        $fondo = [ordered]@{ errores = [ordered]@{} }
        function Parte([string]$nombre, [scriptblock]$bloque) {
            try { $fondo[$nombre] = & $bloque } catch { $fondo.errores[$nombre] = $_.Exception.Message }
        }
        Parte "niveles" {
            [ordered]@{ dominio = [int]("" + $raiz.domainFunctionality); bosque = [int]("" + $raiz.forestFunctionality)
                        cuota_unir_equipos = Valor (Buscar "(objectClass=domainDNS)" @("ms-DS-MachineAccountQuota"))[0] "ms-ds-machineaccountquota" }
        }
        Parte "krbtgt" {
            $k = (Buscar "(&(objectCategory=person)(objectClass=user)(sAMAccountName=krbtgt))" @("pwdLastSet"))[0]
            [ordered]@{ clave_cambiada = DesdeFileTime (Valor $k "pwdlastset") }
        }
        Parte "cuentas_riesgo" {
            # UAC: 0x80 clave reversible, 0x80000 delegación sin restricciones, 0x200000 solo DES,
            # 0x400000 sin preautenticación Kerberos; SPN en una cuenta de usuario = cuenta de servicio.
            $lista = @()
            foreach ($u in Buscar "(&(objectCategory=person)(objectClass=user)(|(servicePrincipalName=*)(userAccountControl:1.2.840.113556.1.4.804:=6815872)))" @("sAMAccountName", "userAccountControl", "servicePrincipalName", "pwdLastSet", "adminCount")) {
                $ctl = [int](Valor $u "useraccountcontrol")
                if ((Valor $u "samaccountname") -eq "krbtgt") { continue }
                $lista += [ordered]@{
                    cuenta             = Valor $u "samaccountname"
                    activa             = -not ($ctl -band 2)
                    con_spn            = [bool]$u.Properties["serviceprincipalname"].Count
                    sin_preautenticacion = [bool]($ctl -band 0x400000)
                    delegacion_total   = [bool]($ctl -band 0x80000)
                    clave_reversible   = [bool]($ctl -band 0x80)
                    solo_des           = [bool]($ctl -band 0x200000)
                    privilegiada       = (Valor $u "admincount") -eq 1
                    clave_cambiada     = DesdeFileTime (Valor $u "pwdlastset")
                }
            }
            , $lista
        }
        Parte "equipos_delegacion" {
            # Equipos con delegación sin restricciones que no son controladores de dominio (0x2000).
            , @(foreach ($e in Buscar "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=524288))" @("name", "userAccountControl")) {
                if (-not (([int](Valor $e "useraccountcontrol")) -band 0x2000)) { Valor $e "name" } })
        }
        Parte "controladores" {
            , @(foreach ($e in Buscar "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))" @("name", "operatingSystem", "operatingSystemVersion")) {
                [ordered]@{ nombre = Valor $e "name"; sistema = Valor $e "operatingsystem"; version = Valor $e "operatingsystemversion" } })
        }
        Parte "grupos_privilegiados" {
            # Grupos con poder sobre el dominio que deberían estar vacíos o casi.
            $grupos = [ordered]@{}
            foreach ($par in @(@("S-1-5-32-548", "Operadores de cuentas"), @("S-1-5-32-549", "Operadores de servidores"),
                               @("S-1-5-32-550", "Operadores de impresión"), @("S-1-5-32-551", "Operadores de copia de seguridad"),
                               @("$sidDominio-518", "Administradores de esquema"), @("$sidDominio-520", "Propietarios del creador de directivas de grupo"))) {
                $g = (Buscar "(objectSid=$($par[0]))" @("member"))
                if ($g.Count) { $grupos[$par[1]] = @($g[0].Properties["member"] | ForEach-Object { ($_ -split ",")[0] -replace "^CN=", "" }) }
            }
            $dns = Buscar "(&(objectCategory=group)(sAMAccountName=DnsAdmins))" @("member")
            if ($dns.Count) { $grupos["DnsAdmins"] = @($dns[0].Properties["member"] | ForEach-Object { ($_ -split ",")[0] -replace "^CN=", "" }) }
            $pre = Buscar "(objectSid=S-1-5-32-554)" @("member")
            $anonimo = $false
            if ($pre.Count) { $anonimo = [bool](@($pre[0].Properties["member"]) -match "S-1-5-7|S-1-1-0|^CN=(Anonymous|ANONYMOUS LOGON|Everyone|Todos|INICIO DE SESI)") }
            [ordered]@{ grupos = $grupos; pre2000_anonimo = $anonimo }
        }
        Parte "laps_en_directorio" {
            # Solo si existe el atributo de caducidad de LAPS (nunca se lee la contraseña).
            $conLaps = @(Buscar "(&(objectCategory=computer)(|(ms-Mcs-AdmPwdExpirationTime=*)(msLAPS-PasswordExpirationTime=*)))" @("name")).Count
            [ordered]@{ equipos_con_laps = $conLaps; equipos = $equipos.Count }
        }
        Parte "plantillas_certificado" {
            # AD CS: plantillas publicadas en que quien pide el certificado elige a nombre de quién (ESC1).
            $config = "LDAP://CN=Public Key Services,CN=Services," + $raiz.configurationNamingContext
            $pki = [ADSI]$config
            $s1 = New-Object DirectoryServices.DirectorySearcher($pki, "(objectClass=pKIEnrollmentService)", @("name", "certificateTemplates"))
            $publicadas = @{}
            foreach ($ca in $s1.FindAll()) { foreach ($t in $ca.Properties["certificatetemplates"]) { $publicadas["$t"] = $true } }
            function Numero($r, [string]$p) { if ($r.Properties[$p].Count) { return [int64]$r.Properties[$p][0] } return [int64]0 }
            $lista = @()
            if ($publicadas.Count) {
                $s2 = New-Object DirectoryServices.DirectorySearcher($pki, "(objectClass=pKICertificateTemplate)",
                    @("name", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag", "msPKI-RA-Signature", "pKIExtendedKeyUsage"))
                foreach ($t in $s2.FindAll()) {
                    $nombre = "" + $t.Properties["name"][0]
                    if (-not $publicadas.ContainsKey($nombre)) { continue }
                    $eku = @($t.Properties["pkiextendedkeyusage"] | ForEach-Object { "$_" })
                    $autentica = (-not $eku.Count) -or [bool]($eku | Where-Object { $_ -in "1.3.6.1.5.5.7.3.2", "1.3.6.1.4.1.311.20.2.2", "1.3.6.1.5.2.3.4", "2.5.29.37.0" })
                    $eligeNombre = ((Numero $t "mspki-certificate-name-flag") -band 1) -eq 1
                    $aprobacion = ((Numero $t "mspki-enrollment-flag") -band 2) -eq 2
                    $firmas = Numero $t "mspki-ra-signature"
                    if (-not ($autentica -and $eligeNombre -and -not $aprobacion -and $firmas -eq 0)) { continue }
                    # ¿Puede pedirlo cualquiera? Derecho «Enroll» para Usuarios del dominio, Usuarios autenticados o Todos.
                    $abierta = $null
                    try {
                        $reglas = $t.GetDirectoryEntry().ObjectSecurity.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
                        $abierta = [bool]($reglas | Where-Object { $_.AccessControlType -eq "Allow" -and
                            ("" + $_.ObjectType) -in "0e10c968-78fb-11d2-90d4-00c04f79dc55", "00000000-0000-0000-0000-000000000000" -and
                            ($_.IdentityReference.Value -in "S-1-1-0", "S-1-5-11", "$sidDominio-513", "$sidDominio-515") })
                    } catch { }
                    $lista += [ordered]@{ plantilla = $nombre; cualquiera_puede_pedirla = $abierta }
                }
            }
            [ordered]@{ hay_entidad_certificadora = [bool]$publicadas.Count; vulnerables = $lista }
        }
        Parte "contrasenas_gpo" {
            # Contraseñas en Preferencias de directiva de grupo (MS14-025): solo se anota en qué fichero hay
            # una; la contraseña no se lee ni se guarda.
            $sysvol = "\\$($cs.Domain)\SYSVOL\$($cs.Domain)\Policies"
            $hallados = @()
            foreach ($f in @(Get-ChildItem -Path $sysvol -Recurse -Include Groups.xml, Services.xml, ScheduledTasks.xml, DataSources.xml, Drives.xml, Printers.xml -ErrorAction SilentlyContinue | Select-Object -First 500)) {
                if (Select-String -LiteralPath $f.FullName -Pattern 'cpassword="[^"]+' -Quiet -ErrorAction SilentlyContinue) {
                    $hallados += ($f.FullName.Substring($sysvol.Length).TrimStart("\"))
                }
            }
            [ordered]@{ revisado = (Test-Path $sysvol); ficheros = $hallados }
        }
        Parte "gpo" { [ordered]@{ total = @(Buscar "(objectClass=groupPolicyContainer)" @("name")).Count } }

        [ordered]@{
            dominio       = $cs.Domain
            politica      = $politica
            usuarios      = $usuarios
            equipos       = $equipos
            administradores = $admins
            a_fondo       = $fondo
        }
    }
}

# --- Carpetas compartidas -----------------------------------------------------------------------------
# Solo los permisos de cada carpeta compartida (del recurso y de la carpeta); no se abre ningún fichero.
$compartidos = Intentar "compartidos" {
    function SidDe([string]$cuenta) {
        try { return (New-Object Security.Principal.NTAccount($cuenta)).Translate([Security.Principal.SecurityIdentifier]).Value }
        catch { return $null }
    }
    $lista = @()
    foreach ($s in @(Get-SmbShare -ErrorAction Stop | Where-Object { -not $_.Special -and $_.Name -notmatch '\$$' -and "$($_.ShareType)" -eq "FileSystemDirectory" })) {
        $permisos = @()
        foreach ($a in @(Get-SmbShareAccess -Name $s.Name -ErrorAction SilentlyContinue)) {
            $permisos += [ordered]@{ cuenta = $a.AccountName; sid = (SidDe $a.AccountName); derecho = "$($a.AccessRight)"; tipo = "$($a.AccessControlType)" }
        }
        $ntfs = $null
        try {
            $ntfs = @()
            foreach ($r in (Get-Acl -Path $s.Path -ErrorAction Stop).Access) {
                $sid = $null
                try { $sid = $r.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
                $ntfs += [ordered]@{ cuenta = "$($r.IdentityReference)"; sid = $sid; derechos = "$($r.FileSystemRights)"; tipo = "$($r.AccessControlType)" }
            }
        } catch { $ntfs = $null }
        $lista += [ordered]@{ nombre = $s.Name; ruta = $s.Path; permisos = $permisos; ntfs = $ntfs }
    }
    ,$lista   # sin carpetas compartidas, lista vacía (no null): así se sabe que se ha mirado
}

# --- Cuentas locales y LAPS ---------------------------------------------------------------------------
# Cuentas locales (nombre, si está activa y fechas) y si LAPS gestiona la contraseña del administrador local.
# No se lee ninguna contraseña.
$cuentasLocales = Intentar "cuentas_locales" {
    $lista = @()
    foreach ($u in @(Get-LocalUser -ErrorAction Stop)) {
        $lista += [ordered]@{ nombre = $u.Name; sid = "$($u.SID)"; activa = [bool]$u.Enabled
                              ultima_clave = (FechaIso $u.PasswordLastSet); ultimo_inicio = (FechaIso $u.LastLogon) }
    }
    $lista
}
$laps = [ordered]@{
    windows_csp     = LeerRegistro "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS" "BackupDirectory"
    windows_gpo     = LeerRegistro "HKLM:\SOFTWARE\Microsoft\Policies\LAPS" "BackupDirectory"
    windows_local   = LeerRegistro "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config" "BackupDirectory"
    heredado        = LeerRegistro "HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd" "AdmPwdEnabled"
    cuenta          = LeerRegistro "HKLM:\SOFTWARE\Microsoft\Policies\LAPS" "AdministratorAccountName"
}

# --- Actualización de los navegadores -----------------------------------------------------------------
$navegadores = [ordered]@{
    chrome_actualizar = LeerRegistro "HKLM:\SOFTWARE\Policies\Google\Update" "UpdateDefault"
    chrome_periodo    = LeerRegistro "HKLM:\SOFTWARE\Policies\Google\Update" "AutoUpdateCheckPeriodMinutes"
    edge_actualizar   = LeerRegistro "HKLM:\SOFTWARE\Policies\Microsoft\EdgeUpdate" "UpdateDefault"
    firefox_bloqueado = LeerRegistro "HKLM:\SOFTWARE\Policies\Mozilla\Firefox" "DisableAppUpdate"
    # Navegación segura (Safe Browsing / SmartScreen) impuesta o quitada por directiva, y control de extensiones
    chrome_navegacion_segura = LeerRegistro "HKLM:\SOFTWARE\Policies\Google\Chrome" "SafeBrowsingProtectionLevel"
    edge_smartscreen  = LeerRegistro "HKLM:\SOFTWARE\Policies\Microsoft\Edge" "SmartScreenEnabled"
    chrome_extensiones_controladas = (Test-Path "HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallAllowlist") -or
        (Test-Path "HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallBlocklist")
    edge_extensiones_controladas = (Test-Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallAllowlist") -or
        (Test-Path "HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallBlocklist")
    perfiles_sin_navegacion_segura = $null
    perfiles_revisados = $null
}
# Navegación segura desactivada a mano en algún perfil: solo se busca ese ajuste en el fichero Preferences
# (no se lee ni se guarda nada más de él: ni historial, ni cuentas, ni contraseñas).
try {
    $sinSegura = 0; $revisadosNav = 0
    $raices = "Google\Chrome\User Data", "Microsoft\Edge\User Data", "BraveSoftware\Brave-Browser\User Data"
    foreach ($u in @(Get-ChildItem "$env:SystemDrive\Users" -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notin "Public", "Default", "Default User", "All Users" })) {
        foreach ($r in $raices) {
            $raizNav = Join-Path $u.FullName ("AppData\Local\" + $r)
            if (-not (Test-Path -LiteralPath $raizNav)) { continue }
            foreach ($perfil in @(Get-ChildItem -LiteralPath $raizNav -Directory -ErrorAction SilentlyContinue |
                    Where-Object { $_.Name -eq "Default" -or $_.Name -like "Profile *" })) {
                $pref = Join-Path $perfil.FullName "Preferences"
                if (-not (Test-Path -LiteralPath $pref)) { continue }
                $revisadosNav++
                $texto = [IO.File]::ReadAllText($pref)
                if ($texto -match '"safebrowsing"\s*:\s*\{[^{}]*"enabled"\s*:\s*false') { $sinSegura++ }
                $texto = $null
            }
        }
    }
    $navegadores["perfiles_revisados"] = $revisadosNav
    $navegadores["perfiles_sin_navegacion_segura"] = $sinSegura
} catch { }

# --- Inicios de sesión fallidos -----------------------------------------------------------------------
# Resumen de los últimos 7 días del registro de seguridad (evento 4625): cuántos por cuenta, por origen y por
# tipo de inicio. Solo con permisos de administrador. No se guarda cada evento.
$iniciosFallidos = $null
if ($esAdmin) {
    $iniciosFallidos = Intentar "inicios_fallidos" {
        $porCuenta = @{}; $porOrigen = @{}; $porTipo = @{}; $total = 0
        $eventos = @(Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4625; StartTime = (Get-Date).AddDays(-7) } -MaxEvents 20000 -ErrorAction SilentlyContinue)
        foreach ($e in $eventos) {
            $x = [xml]$e.ToXml()
            $campos = @{}
            foreach ($d in $x.Event.EventData.Data) { $campos[$d.Name] = $d.'#text' }
            $total++
            $c = "$($campos['TargetDomainName'])\$($campos['TargetUserName'])"
            $o = "$($campos['IpAddress'])"; if (-not $o -or $o -eq "-") { $o = "local" }
            $t = "$($campos['LogonType'])"
            $porCuenta[$c] = 1 + [int]$porCuenta[$c]; $porOrigen[$o] = 1 + [int]$porOrigen[$o]; $porTipo[$t] = 1 + [int]$porTipo[$t]
        }
        $bloqueos = @(Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4740; StartTime = (Get-Date).AddDays(-7) } -MaxEvents 1000 -ErrorAction SilentlyContinue).Count
        function Mayores($tabla) { ,@($tabla.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 15 | ForEach-Object { [ordered]@{ clave = $_.Key; veces = $_.Value } }) }
        [ordered]@{ dias = 7; total = $total; bloqueos = $bloqueos; por_cuenta = (Mayores $porCuenta)
                    por_origen = (Mayores $porOrigen); por_tipo = (Mayores $porTipo) }
    }
}

# --- Registros, vigilancia y EDR ----------------------------------------------------------------------
# Tamaño y antigüedad de los registros, directiva de auditoría (por GUID: no depende del idioma), registro de
# PowerShell y línea de comandos, reenvío de eventos, servicios de SIEM/EDR/Sysmon y origen de la hora.
# Solo se leen ajustes y nombres de servicio; ningún evento se copia.
$registros = Intentar "registros" {
    $diarios = @(foreach ($n in "Security", "System", "Application", "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-Sysmon/Operational") {
        $l = Get-WinEvent -ListLog $n -ErrorAction SilentlyContinue
        if ($l) { [ordered]@{ nombre = $n; activado = [bool]$l.IsEnabled; max_mb = [math]::Round($l.MaximumSizeInBytes / 1MB); modo = "$($l.LogMode)"; eventos = $l.RecordCount } }
    })
    $diasSeguridad = $null
    if ($esAdmin) {
        $primero = Get-WinEvent -LogName Security -Oldest -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($primero) { $diasSeguridad = [int]((Get-Date) - $primero.TimeCreated).TotalDays }
    }
    $auditoria = $null
    if ($esAdmin) {
        $copiaDirectiva = Join-Path $env:TEMP ("auditoria-directiva-" + [guid]::NewGuid().ToString("N") + ".csv")
        try {
            $null = & auditpol.exe /backup "/file:$copiaDirectiva"
            if (Test-Path -LiteralPath $copiaDirectiva) {
                $auditoria = [ordered]@{}
                foreach ($fila in @([IO.File]::ReadAllLines($copiaDirectiva) | Select-Object -Skip 1)) {  # copia propia de la directiva, no un fichero del usuario
                    # Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value
                    $campos = $fila -split ","
                    $guid = $campos | Where-Object { $_ -match "^\{[0-9A-Fa-f-]{36}\}$" } | Select-Object -First 1
                    if ($guid -and $campos[-1] -match "^\d+$") { $auditoria[$guid.ToUpper()] = [int]$campos[-1] }
                }
            }
        } finally { Remove-Item -LiteralPath $copiaDirectiva -Force -ErrorAction SilentlyContinue }
    }
    $patronVigilancia = "Sense|CrowdStrike|Falcon|SentinelOne|Sentinel Agent|Sophos|Cortex XDR|Traps|Carbon Black|CbDefense|Trend Micro|ESET|Bitdefender|Huntress|Cybereason|Elastic|WithSecure|F-Secure|Kaspersky|Malwarebytes|Cisco Secure Endpoint|AMP for Endpoints|Panda|WatchGuard|Harmony|Check Point|Sysmon|winlogbeat|nxlog|Splunk|Wazuh|OSSEC|Azure Monitor|HealthService|Microsoft Monitoring Agent|fluent-bit|Graylog|Datadog|Rapid7|Insight Agent|Snare|Qualys|Tenable|Nessus Agent|Arctic Wolf|Blackpoint|Todyl|Barracuda XDR|Perch"
    $vigilancia = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match $patronVigilancia -or $_.DisplayName -match $patronVigilancia } |
        ForEach-Object { [ordered]@{ nombre = $_.Name; mostrar = $_.DisplayName; estado = "$($_.State)"; inicio = "$($_.StartMode)" } })
    $horaOrigen = $null
    try { $horaOrigen = ((& w32tm.exe /query /source) -join " ").Trim() } catch { }
    [ordered]@{
        diarios              = $diarios
        dias_seguridad       = $diasSeguridad
        auditoria            = $auditoria
        linea_comandos       = LeerRegistro "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" "ProcessCreationIncludeCmdLine_Enabled"
        powershell_bloques   = LeerRegistro "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" "EnableScriptBlockLogging"
        reenvio_eventos      = [bool](Test-Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager")
        defender_endpoint    = LeerRegistro "HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status" "OnboardingState"
        servicios_vigilancia = $vigilancia
        hora_origen          = $horaOrigen
    }
}

# --- Resultado ----------------------------------------------------------------------------------------
$resultado = [ordered]@{
    formato           = "auditoria-recolector"
    version           = $VERSION_FORMATO
    sistema_operativo = "windows"
    recogido          = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    equipo            = $equipo
    sistema           = $sistema
    parches           = $parches
    antivirus         = $antivirus
    cortafuegos       = $cortafuegos
    cifrado           = $cifrado
    administradores   = $administradores
    usuario_actual    = $usuarioActual
    uac               = $uac
    bloqueo           = $bloqueo
    macros            = $macros
    usb               = $usb
    servicios         = $servicios
    wifi              = $wifi
    copias            = $copias
    software          = $software
    extensiones       = $extensiones
    navegadores       = $navegadores
    compartidos       = $compartidos
    cuentas_locales   = $cuentasLocales
    laps              = $laps
    inicios_fallidos  = $iniciosFallidos
    registros         = $registros
    red               = $redLocal
    internet          = $salidaInternet
    directorio        = $directorio
    errores           = $errores
    script            = $scriptPropio
}

$null = New-Item -ItemType Directory -Force -Path $Salida
$fichero = Join-Path (Resolve-Path $Salida) ("auditoria-{0}-{1}.json" -f $env:COMPUTERNAME, (Get-Date -Format "yyyyMMdd-HHmm"))
$json = $resultado | ConvertTo-Json -Depth 8
[IO.File]::WriteAllText($fichero, $json, (New-Object Text.UTF8Encoding($false)))
# --- Lo ve y lo acepta quien lo entrega -----------------------------------------------------------------
function PuedePreguntar {
    if ($SinConfirmar) { return $false }
    try { return [Environment]::UserInteractive -and -not [Console]::IsInputRedirected } catch { return $false }
}
function Contar($x) { if ($null -eq $x) { 0 } elseif ($x -is [Collections.IDictionary]) { $x.Count } else { @($x).Count } }
if (PuedePreguntar) {
    Write-Host ""
    Write-Host "Qué contiene el fichero (solo configuración; no hay documentos, correos, contraseñas ni historial):"
    Write-Host ("  - Este equipo: {0}, {1}" -f $env:COMPUTERNAME, $sistema.nombre)
    Write-Host ("  - Programas instalados: {0} (nombre y versión)" -f (Contar $resultado.software))
    Write-Host ("  - Cuentas de este equipo: {0} (nombre y si es administradora; se cambian por códigos al importar)" -f (Contar $resultado.cuentas_locales))
    if ($redLocal) { Write-Host ("  - Aparatos de la red: {0} (IP, fabricante, puertos abiertos)" -f (Contar $redLocal.dispositivos)) }
    Write-Host "  - Ajustes de seguridad: cifrado, antivirus, cortafuegos, actualizaciones, copias, wifi (sin claves)"
    while ($true) {
        $r = (Read-Host "¿Entregar este fichero? S = sí, V = verlo antes, N = no (se borra)").Trim().ToUpper()
        if ($r -eq "V") { Start-Process notepad.exe -ArgumentList "`"$fichero`"" -Wait; continue }
        if ($r -eq "N") {
            Remove-Item -LiteralPath $fichero -Force
            Write-Host "No se entrega nada: el fichero se ha borrado."
            exit 2
        }
        if ($r -eq "S") { break }
    }
    $resultado["consentimiento"] = [ordered]@{
        aceptado_por = "$env:USERDOMAIN\$env:USERNAME"
        fecha        = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        revisado     = $true
    }
    $json = $resultado | ConvertTo-Json -Depth 8
    [IO.File]::WriteAllText($fichero, $json, (New-Object Text.UTF8Encoding($false)))
}
Write-Host "Listo. Fichero para la auditoría: $fichero"
if (-not $esAdmin) { Write-Host "Aviso: sin permisos de administrador no se ha podido leer el cifrado del disco." }
if ($errores.Count) { Write-Host ("Secciones con avisos: " + ($errores.Keys -join ", ")) }
