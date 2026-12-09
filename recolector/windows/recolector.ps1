<#
.SYNOPSIS
    Recolector de AuditorIA para Windows. Solo lectura: no cambia nada ni instala nada.

.DESCRIPTION
    Lee la configuración de seguridad de este equipo y la guarda en un fichero JSON para la auditoría.
    No copia documentos, correos ni contraseñas.

    -Red      Además, descubre los dispositivos de la red local (/24 de este equipo) y prueba si
              responden en una lista corta de puertos. Solo con autorización escrita del cliente.
    -Dominio  Si el equipo está unido a un dominio de Windows, lee la política de contraseñas, las
              cuentas y los equipos del Directorio Activo (solo lectura, sin herramientas adicionales).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File recolector.ps1
    powershell -ExecutionPolicy Bypass -File recolector.ps1 -Red -Dominio -Salida C:\auditoria
#>
[CmdletBinding()]
param(
    [switch]$Red,
    [switch]$Dominio,
    [string]$Salida = "."
)

$ErrorActionPreference = "Stop"
$VERSION_FORMATO = 1
$errores = [ordered]@{}

function Intentar([string]$seccion, [scriptblock]$bloque) {
    try { return & $bloque }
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

# --- Bloqueo de sesión --------------------------------------------------------------------------------
$bloqueo = [ordered]@{
    inactividad_segundos     = LeerRegistro "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "InactivityTimeoutSecs"
    salvapantallas_segundos  = LeerRegistro "HKCU:\Control Panel\Desktop" "ScreenSaveTimeOut"
    salvapantallas_activo    = LeerRegistro "HKCU:\Control Panel\Desktop" "ScreenSaveActive"
    salvapantallas_con_clave = LeerRegistro "HKCU:\Control Panel\Desktop" "ScreenSaverIsSecure"
    directiva_segundos       = LeerRegistro "HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop" "ScreenSaveTimeOut"
    directiva_con_clave      = LeerRegistro "HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop" "ScreenSaverIsSecure"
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

# --- Copias de seguridad ------------------------------------------------------------------------------
$copias = Intentar "copias" {
    $patron = "Veeam|Acronis|Cobian|Backblaze|Carbonite|Macrium|EaseUS|Duplicati|Synology|Arcserve|Iperius|Datto|Nakivo|AOMEI|Paragon|Bacula|IDrive|Altaro|Code42|Druva|CrashPlan|Ahsay"
    $nombres = @()
    if ($software) { $nombres = @($software | Where-Object { $_.nombre -match $patron } | ForEach-Object { $_.nombre }) }
    $tareas = @()
    try {
        $tareas = @(Get-ScheduledTask -ErrorAction SilentlyContinue |
            Where-Object { $_.TaskPath -notlike "\Microsoft\*" -and ($_.TaskName -match "backup|copia|respaldo" -or $_.TaskPath -match "Backup") } |
            ForEach-Object { [ordered]@{ nombre = $_.TaskName; ruta = $_.TaskPath; estado = "$($_.State)" } })
    } catch { }
    [ordered]@{
        software             = $nombres
        tareas_programadas   = $tareas
        historial_archivos   = Test-Path "$env:LOCALAPPDATA\Microsoft\Windows\FileHistory\Configuration\Config1.xml"
        onedrive_carpetas    = [bool](LeerRegistro "HKCU:\Software\Microsoft\OneDrive\Accounts\Business1" "UserFolder")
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
    [ordered]@{ adaptador = $adaptador; conectada = $conectada; perfiles = $perfiles }
}

# --- Bases de datos -----------------------------------------------------------------------------------
# Solo configuración: no se entra en ninguna base de datos ni se leen sus datos, ni se prueban contraseñas.
$basesDatos = Intentar "bases_datos" {
    $encontradas = @()
    $servicios = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)
    $porNombre = @{}
    foreach ($s in $servicios) { $porNombre[$s.Name] = $s }

    # SQL Server: instancias del registro (versión, edición, inicio de sesión, cifrado, carpeta de copias)
    $raizSql = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server"
    $nombresSql = Get-ItemProperty "$raizSql\Instance Names\SQL" -ErrorAction SilentlyContinue
    if ($nombresSql) {
        foreach ($prop in ($nombresSql.PSObject.Properties | Where-Object { $_.Name -notlike "PS*" })) {
            $idSql = $prop.Value
            $motorSql = "$raizSql\$idSql\MSSQLServer"
            $libreria = "$motorSql\SuperSocketNetLib"
            $nombreServicio = if ($prop.Name -eq "MSSQLSERVER") { "MSSQLSERVER" } else { "MSSQL`$$($prop.Name)" }
            $carpetaCopias = LeerRegistro $motorSql "BackupDirectory"
            $ultimaCopia = $null
            if ($carpetaCopias -and (Test-Path -LiteralPath $carpetaCopias)) {
                $bak = Get-ChildItem -LiteralPath $carpetaCopias -Recurse -File -ErrorAction SilentlyContinue |
                    Where-Object { $_.Extension -in ".bak", ".trn" } | Sort-Object LastWriteTime -Descending | Select-Object -First 1
                if ($bak) { $ultimaCopia = FechaIso $bak.LastWriteTime }
            }
            $modo = LeerRegistro $motorSql "LoginMode"
            $encontradas += [ordered]@{
                motor           = "SQL Server"
                instancia       = $prop.Name
                servicio        = $nombreServicio
                version         = LeerRegistro "$raizSql\$idSql\Setup" "Version"
                edicion         = LeerRegistro "$raizSql\$idSql\Setup" "Edition"
                inicio_sesion   = $(if ($modo -eq 1) { "windows" } elseif ($modo -eq 2) { "mixto" } else { $null })
                tcp             = ((LeerRegistro "$libreria\Tcp" "Enabled") -eq 1)
                cifrado_forzado = ((LeerRegistro $libreria "ForceEncryption") -eq 1)
                ultima_copia    = $ultimaCopia
            }
        }
    }

    # Otros motores, por sus servicios de Windows
    $motores = [ordered]@{
        "MySQL" = "^mysql"; "MariaDB" = "^mariadb"; "PostgreSQL" = "^postgresql"; "MongoDB" = "^mongodb"
        "Redis" = "^redis"; "Firebird" = "^firebird"; "Oracle" = "^oracleservice"; "SQL Anywhere" = "^sql ?any"
        "Actian Zen / Pervasive" = "^(psql|actian|pervasive)"; "InterBase" = "^interbase"; "Elasticsearch" = "^elasticsearch"
    }
    foreach ($s in $servicios) {
        foreach ($m in $motores.Keys) {
            if ($s.Name -match $motores[$m] -or $s.DisplayName -match $motores[$m]) {
                $version = $null
                if ($s.PathName -match '^"?([^"]+?\.exe)') {
                    $exe = $Matches[1]
                    if (Test-Path -LiteralPath $exe) { $version = (Get-Item -LiteralPath $exe).VersionInfo.ProductVersion }
                }
                $encontradas += [ordered]@{ motor = $m; instancia = $s.Name; servicio = $s.Name; version = $version }
                break
            }
        }
    }

    # En marcha y a qué direcciones atiende (127.0.0.1 = solo este equipo; 0.0.0.0 = toda la red)
    $escuchas = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)
    foreach ($b in $encontradas) {
        $s = $porNombre[$b.servicio]
        $b.en_marcha = [bool]($s -and $s.State -eq "Running")
        $b.escucha = @()
        if ($s -and $s.ProcessId) {
            $b.escucha = @($escuchas | Where-Object { $_.OwningProcess -eq $s.ProcessId } |
                ForEach-Object { [ordered]@{ direccion = "$($_.LocalAddress)"; puerto = $_.LocalPort } } |
                Sort-Object { $_.puerto } -Unique)
        }
    }
    , $encontradas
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
        $t = $c.ConnectAsync($ip, $puerto)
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
        $t = $c.ConnectAsync($ip, $puerto)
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
$redLocal = $null
if ($Red) {
    $redLocal = Intentar "red" {
        $PUERTOS = 21, 22, 23, 80, 135, 139, 443, 445, 554, 1433, 3050, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9100, 9200, 27017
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
        $partes = $ip.IPAddress.Split(".")
        $prefijo = "$($partes[0]).$($partes[1]).$($partes[2])"
        $puerta = if ($ruta) { $ruta.NextHop } else { $null }
        $ping = @{}
        $tareas = @{}
        foreach ($i in 1..254) {
            $destino = "$prefijo.$i"
            $tareas[$destino] = (New-Object System.Net.NetworkInformation.Ping).SendPingAsync($destino, 600)
        }
        try { [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($tareas.Values)) } catch { }
        foreach ($d in $tareas.Keys) {
            $t = $tareas[$d]
            if ($t.Status -eq "RanToCompletion" -and $t.Result.Status -eq "Success") { $ping[$d] = $true }
        }
        $vecinos = @{}
        foreach ($n in Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue) {
            if ($n.IPAddress.StartsWith("$prefijo.") -and $n.State -notin "Unreachable", "Incomplete" -and $n.LinkLayerAddress) {
                $vecinos[$n.IPAddress] = $n.LinkLayerAddress
            }
        }
        $todos = @($ping.Keys) + @($vecinos.Keys) | Sort-Object -Unique
        $dispositivos = @()
        foreach ($d in $todos) {
            $abiertos = @()
            $conexiones = @{}
            foreach ($p in $PUERTOS) {
                $c = New-Object System.Net.Sockets.TcpClient
                $conexiones[$p] = @($c, $c.ConnectAsync($d, $p))
            }
            Start-Sleep -Milliseconds 700
            foreach ($p in $PUERTOS) {
                $c, $t = $conexiones[$p]
                if ($t.Status -eq "RanToCompletion" -and $c.Connected) { $abiertos += $p }
                $c.Close()
            }
            $serviciosRed = [ordered]@{}
            foreach ($p in $abiertos) {
                if ($p -in 21, 22, 80, 443, 554, 8080, 8443) {
                    $svc = LeerServicio $d $p
                    if ($svc) { $serviciosRed["$p"] = $svc }
                }
            }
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
            }
        }
        [ordered]@{
            segmento      = "$prefijo.0/24"
            tarjeta       = "$($ip.InterfaceAlias)"
            prefijo_real  = $ip.PrefixLength
            puerta_enlace = $puerta
            dns           = @((Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceIndex $ip.InterfaceIndex).ServerAddresses)
            puertos_probados = $PUERTOS
            dispositivos  = $dispositivos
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
        [ordered]@{
            dominio       = $cs.Domain
            politica      = $politica
            usuarios      = $usuarios
            equipos       = $equipos
            administradores = $admins
        }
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
    bases_datos       = $basesDatos
    copias            = $copias
    software          = $software
    red               = $redLocal
    directorio        = $directorio
    errores           = $errores
}

$null = New-Item -ItemType Directory -Force -Path $Salida
$fichero = Join-Path (Resolve-Path $Salida) ("auditoria-{0}-{1}.json" -f $env:COMPUTERNAME, (Get-Date -Format "yyyyMMdd-HHmm"))
$json = $resultado | ConvertTo-Json -Depth 8
[IO.File]::WriteAllText($fichero, $json, (New-Object Text.UTF8Encoding($false)))
Write-Host "Listo. Fichero para la auditoría: $fichero"
if (-not $esAdmin) { Write-Host "Aviso: sin permisos de administrador no se ha podido leer el cifrado del disco." }
if ($errores.Count) { Write-Host ("Secciones con avisos: " + ($errores.Keys -join ", ")) }
