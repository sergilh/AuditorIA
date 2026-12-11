<#
.SYNOPSIS
    Sonda de AuditorIA para Windows. Revisa la red y, con una cuenta de administrador, los demás Windows,
    sin pasar por cada equipo. No cambia la configuración de nada.

.DESCRIPTION
    Se lanza una vez en un PC de la oficina (mejor el servidor o un equipo fijo), por asistencia remota.

    1. Pasa el recolector en este equipo, con el descubrimiento de la red (-Red) y, si hay dominio, el
       Directorio Activo (-Dominio).
    2. Reúne la lista de ordenadores: los del Directorio Activo, los vistos en la red con puertos de Windows
       y los que se indiquen con -Equipos.
    3. Comprobación previa de cada uno: responde, puertos de administración (135 y 445), recurso Admin$ y WMI.
    4. En los accesibles copia el recolector a la carpeta temporal de Windows, lo ejecuta por WMI, recoge el
       resultado y borra lo copiado. El recolector solo lee.
    5. Servidores Linux y Mac indicados (-Ssh): les pasa por SSH el recolector de Linux o de macOS (solo lee;
       no se copia nada al servidor) con la cuenta que dé el cliente; ssh pide la contraseña de cada uno.
    6. Deja todo en un .zip para subirlo al panel, con la lista de equipos que no se han podido leer
       (en esos hay que pasar el recolector a mano en la misma sesión).
    7. Si junto a la sonda está clave-publica.xml (la crea `auditoria claves` en el equipo del consultor),
       cifra el .zip con ella (.zip.cifrado) y borra todo lo que no va cifrado. Solo el consultor lo abre.

    Solo con la autorización firmada del cliente, que incluya la revisión interna de equipos y red.

    Lo más sencillo es hacer doble clic en IniciarSonda.bat: pide permisos de administrador y pregunta paso a
    paso (autorización, cuenta, otras subredes, pruebas de salida a internet) antes de empezar.

.EXAMPLE
    IniciarSonda.bat
    powershell -ExecutionPolicy Bypass -File sonda.ps1
    powershell -ExecutionPolicy Bypass -File sonda.ps1 -Rangos 10.0.2.0/24 -Simultaneos 4
    powershell -ExecutionPolicy Bypass -File sonda.ps1 -Equipos PC-01,PC-02 -Salida C:\auditoria
    powershell -ExecutionPolicy Bypass -File sonda.ps1 -ComunidadSnmp comunidad-del-cliente
    powershell -ExecutionPolicy Bypass -File sonda.ps1 -Ssh 10.0.2.15,erp-linux -UsuarioSsh auditoria
#>
[CmdletBinding()]
param(
    [string[]]$Equipos = @(),
    [switch]$SinRed,
    [switch]$SinCredencial,   # usar la sesión actual (cuenta de administrador del dominio ya iniciada)
    [System.Management.Automation.PSCredential]$Credencial,
    [string]$Salida = ".",
    [int]$EsperaSegundos = 300,
    [switch]$IncluirEste,     # solo para pruebas: leer también este equipo como si fuera otro
    [string]$ClavePublica,    # por defecto, clave-publica.xml junto a la sonda
    [switch]$SinCifrar,       # dejar el .zip sin cifrar aunque haya clave (no recomendado)
    [string[]]$Rangos = @(),  # más subredes o rangos además de la red de este equipo (10.0.2.0/24, 10.0.3.10-10.0.3.80)
    [switch]$SinInternet,     # no hacer las pruebas de salida a internet (filtrado DNS y puertos de salida)
    [string]$ComunidadSnmp,   # comunidad SNMP de solo lectura que dé el cliente, para leer modelo y firmware (no se guarda)
    [switch]$SinSnmpPublico,  # no comprobar si los aparatos responden a la comunidad de fábrica "public"
    [int]$Simultaneos = 8,    # equipos que se leen a la vez
    [string[]]$Ssh = @(),     # servidores Linux o Mac que se leen por SSH (nombre o IP)
    [string]$UsuarioSsh,      # cuenta para SSH (mejor una con sudo sin contraseña para leer cortafuegos y SSH)
    [switch]$Asistente        # preguntas paso a paso (lo usa IniciarSonda.bat)
)

$ErrorActionPreference = "Stop"
$VERSION_FORMATO = 1
$comunidadCliente = $ComunidadSnmp
# Con "powershell -File", una lista separada por comas llega como un solo texto: se separa aquí.
$listaEquipos = @($Equipos | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$listaSsh = @($Ssh | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$usuarioRemoto = $UsuarioSsh
$listaRangos = @($Rangos | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$aqui = Split-Path -Parent $MyInvocation.MyCommand.Path
$recolector = Join-Path $aqui "recolector.ps1"
if (-not (Test-Path $recolector)) { throw "Falta recolector.ps1 junto a la sonda." }
$hashRecolector = (Get-FileHash $recolector).Hash
# Si la sonda va firmada, el recolector que reparte tiene que llevar la misma firma: si no, alguien lo ha cambiado.
$firmaSonda = Get-AuthenticodeSignature -LiteralPath $MyInvocation.MyCommand.Path
if ($firmaSonda.Status -eq "Valid") {
    $firmaRecolector = Get-AuthenticodeSignature -LiteralPath $recolector
    if ($firmaRecolector.Status -ne "Valid" -or
        $firmaRecolector.SignerCertificate.Thumbprint -ne $firmaSonda.SignerCertificate.Thumbprint) {
        throw "El recolector no lleva la misma firma digital que la sonda (puede haberse modificado): no se usa."
    }
    Write-Host "Sonda y recolector firmados por: $($firmaSonda.SignerCertificate.Subject)"
} else {
    Write-Host ("Sonda sin firma digital. Huellas SHA-256 - sonda: {0} · recolector: {1}" -f (Get-FileHash -LiteralPath $MyInvocation.MyCommand.Path).Hash, $hashRecolector)
}
$rutaClave = if ($ClavePublica) { $ClavePublica } else { Join-Path $aqui "clave-publica.xml" }
$xmlClave = $null
if (-not $SinCifrar -and (Test-Path -LiteralPath $rutaClave)) {
    $xmlClave = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $rutaClave).Path)
} elseif ($ClavePublica -and -not $SinCifrar) {
    throw "No existe la clave pública $ClavePublica."
}

# Cifrado híbrido: clave aleatoria de 64 bytes (AES-256-CBC + HMAC-SHA256) envuelta con la clave pública RSA
# del consultor (OAEP). Mismo formato que src/auditoria/recolector/paquete.py.
function CifrarPaquete([string]$origen, [string]$xmlPublica, [string]$destino) {
    $datos = [IO.File]::ReadAllBytes($origen)
    $secreto = New-Object byte[] 64
    $vector = New-Object byte[] 16
    $azar = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
    $azar.GetBytes($secreto); $azar.GetBytes($vector)
    $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
    $rsa.FromXmlString($xmlPublica)
    if ($rsa.KeySize -lt 2048) { throw "La clave pública es demasiado corta." }
    $envuelta = $rsa.Encrypt($secreto, $true)
    $aes = New-Object System.Security.Cryptography.AesCryptoServiceProvider
    $aes.KeySize = 256
    $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
    $aes.Key = [byte[]]$secreto[0..31]
    $aes.IV = $vector
    $cuerpo = $aes.CreateEncryptor().TransformFinalBlock($datos, 0, $datos.Length)
    $magia = [Text.Encoding]::ASCII.GetBytes("AUDITORIA-SONDA-1`n")
    $largo = [byte[]]@([byte](($envuelta.Length -shr 8) -band 0xFF), [byte]($envuelta.Length -band 0xFF))
    $flujo = New-Object IO.MemoryStream
    foreach ($trozo in @($magia, $largo, $envuelta, $vector, $cuerpo)) { $flujo.Write($trozo, 0, $trozo.Length) }
    $hmac = New-Object System.Security.Cryptography.HMACSHA256 -ArgumentList (, [byte[]]$secreto[32..63])
    $mac = $hmac.ComputeHash($flujo.ToArray())
    $flujo.Write($mac, 0, $mac.Length)
    [IO.File]::WriteAllBytes($destino, $flujo.ToArray())
    [Array]::Clear($secreto, 0, $secreto.Length)
    $aes.Dispose(); $hmac.Dispose(); $rsa.Dispose()
}


# --- Asistente --------------------------------------------------------------------------------------------
function Preguntar([string]$texto, [bool]$porDefecto = $true) {
    $opciones = if ($porDefecto) { "S/n" } else { "s/N" }
    $r = Read-Host "$texto ($opciones)"
    if (-not $r) { return $porDefecto }
    return $r.Trim().ToLower().StartsWith("s")
}

function ComprobarCredencial([System.Management.Automation.PSCredential]$cred, [bool]$enDominio) {
    # Se comprueba la contraseña contra el dominio, o contra este equipo si es una cuenta local con el mismo
    # nombre en todos los PC. No se guarda en ningún sitio.
    Add-Type -AssemblyName System.DirectoryServices.AccountManagement
    $usuario = $cred.UserName
    $partes = $usuario -split "\\", 2
    $corto = if ($partes.Count -eq 2) { $partes[1] } else { $usuario }
    $esLocal = $partes.Count -eq 2 -and ($partes[0] -in ".", $env:COMPUTERNAME)
    $tipo = if ($enDominio -and -not $esLocal) { "Domain" } else { "Machine" }
    try {
        $ctx = New-Object System.DirectoryServices.AccountManagement.PrincipalContext($tipo)
        $ok = $ctx.ValidateCredentials($corto, $cred.GetNetworkCredential().Password)
        $ctx.Dispose()
        if ($ok) { return "ok" }
        return "mal"
    } catch {
        return "no_se_puede"   # p. ej. una cuenta local que no existe en este equipo
    }
}

if ($Asistente) {
    Write-Host ""
    Write-Host "=== Sonda de AuditorIA ===" -ForegroundColor Cyan
    Write-Host "Revisa este equipo, la red y, con una cuenta de administrador, los demás ordenadores Windows."
    Write-Host "Solo lee: no instala nada, no cambia ninguna configuración y no prueba contraseñas de cuentas."
    Write-Host ""
    if (-not (Preguntar "¿Hay autorización firmada del cliente para revisar equipos y red?" $false)) {
        Write-Host "Sin autorización firmada no se puede ejecutar la sonda."; exit 1
    }
    $cs = Get-CimInstance Win32_ComputerSystem
    $enDominio = [bool]$cs.PartOfDomain
    if ($enDominio) {
        Write-Host "Este equipo está en el dominio $($cs.Domain): se leerán los equipos del Directorio Activo."
        $pista = "Cuenta de administrador del dominio ($($cs.Domain.Split('.')[0])\usuario)"
    } else {
        Write-Host "Este equipo no está en un dominio (grupo de trabajo): se buscarán los equipos en la red."
        Write-Host "Para leerlos hace falta una cuenta de administrador local con el mismo usuario y contraseña en todos."
        $pista = "Cuenta de administrador local común (.\usuario)"
    }
    if (Preguntar "¿Usar una cuenta de administrador para leer los demás ordenadores?") {
        for ($intento = 1; $intento -le 3 -and -not $Credencial; $intento++) {
            $c = Get-Credential -Message $pista
            if (-not $c) { break }
            switch (ComprobarCredencial $c $enDominio) {
                "ok" { Write-Host "Cuenta comprobada." -ForegroundColor Green; $Credencial = $c }
                "mal" { Write-Host "Usuario o contraseña incorrectos." -ForegroundColor Yellow }
                default { Write-Host "No se puede comprobar aquí (la cuenta no existe en este equipo); se usará igualmente."; $Credencial = $c }
            }
        }
    }
    $ip = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notmatch "^(127\.|169\.254\.)" -and $_.PrefixOrigin -ne "WellKnown" } | Select-Object -First 1
    if ($ip) { Write-Host ("Red de este equipo: {0}/{1}" -f $ip.IPAddress, $ip.PrefixLength) }
    $extra = Read-Host "¿Otras subredes, VLAN o sedes (servidores, otra oficina, invitados)? Sirve para ver si están separadas (Enter = ninguna; ej.: 10.0.2.0/24, 192.168.5.10-192.168.5.60)"
    if ($extra) { $listaRangos += @($extra -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    $mas = Read-Host "¿Algún ordenador más por nombre o IP? (Enter = ninguno; separados por comas)"
    if ($mas) { $listaEquipos += @($mas -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    if (-not (Preguntar "¿Hacer las pruebas de salida a internet (filtrado DNS y puertos de salida)?")) { $SinInternet = $true }
    Write-Host "Servidores Linux o Mac: se leen por SSH con una cuenta del cliente (ssh pedirá su contraseña en cada uno)."
    $servidores = Read-Host "¿Servidores Linux o Mac a revisar por SSH? (Enter = ninguno; nombres o IP separados por comas)"
    if ($servidores) {
        $listaSsh += @($servidores -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if (-not $usuarioRemoto) { $usuarioRemoto = Read-Host "Usuario para SSH (mejor uno con sudo)" }
    }
    Write-Host "Impresoras, routers y NAS: se comprueba si responden a SNMP con la comunidad de fábrica «public» (solo lectura)."
    $leida = Read-Host "¿Comunidad SNMP de solo lectura del cliente para leer modelo y firmware? (Enter = ninguna; no se guarda)"
    if ($leida) { $comunidadCliente = $leida.Trim() }
    Write-Host ""
    Write-Host "Resumen:"
    Write-Host ("  Cuenta: {0}" -f $(if ($Credencial) { $Credencial.UserName } else { "ninguna (solo este equipo y la red)" }))
    Write-Host ("  Redes: la de este equipo{0}" -f $(if ($listaRangos.Count) { " + " + ($listaRangos -join ", ") } else { "" }))
    Write-Host ("  Servidores por SSH: {0}" -f $(if ($listaSsh.Count) { ($listaSsh -join ", ") + " con $usuarioRemoto" } else { "ninguno" }))
    Write-Host ("  Pruebas de salida a internet: {0}" -f $(if ($SinInternet) { "no" } else { "sí" }))
    Write-Host ("  SNMP: {0}{1}" -f $(if ($SinSnmpPublico) { "sin comprobar «public»" } else { "comprobar «public»" }), $(if ($comunidadCliente) { " + comunidad del cliente" } else { "" }))
    Write-Host ("  Resultado: {0}" -f $(if ((-not $SinCifrar) -and (Test-Path -LiteralPath $rutaClave)) { "cifrado con la clave del consultor" } else { "SIN cifrar (falta clave-publica.xml)" }))
    if (-not (Preguntar "¿Empezar?")) { exit 0 }
}

$marca = Get-Date -Format "yyyyMMdd-HHmm"
$base = Join-Path (New-Item -ItemType Directory -Force -Path $Salida).FullName "sonda-$env:COMPUTERNAME-$marca"
$carpetaEquipos = Join-Path $base "equipos"
$null = New-Item -ItemType Directory -Force -Path $carpetaEquipos

function Puerto([string]$destino, [int]$puerto, [int]$ms = 800) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $t = $c.ConnectAsync([string]$destino, [int]$puerto)
        if ($t.Wait($ms) -and $c.Connected) { return $true }
        return $false
    } catch { return $false } finally { $c.Close() }
}

function EsLocal([string]$destino) {
    $corto = ($destino -split "\.")[0]
    if ($corto -ieq $env:COMPUTERNAME -or $destino -in "localhost", "127.0.0.1", ".") { return $true }
    $mias = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddress })
    return $destino -in $mias
}

# --- 1. Este equipo -------------------------------------------------------------------------------------
Write-Host "1/4 Revisando este equipo$(if (-not $SinRed) { ' y la red local (unos minutos)' })..."
$argumentos = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $recolector, "-Dominio", "-SinConfirmar", "-Salida", $carpetaEquipos)
if (-not $SinRed) { $argumentos += "-Red" }
if (-not $SinRed -and $listaRangos.Count) { $argumentos += @("-Rangos", ($listaRangos -join ",")) }
if (-not $SinInternet) { $argumentos += "-Internet" }
if (-not $SinRed -and $comunidadCliente) { $argumentos += @("-ComunidadSnmp", $comunidadCliente) }
if ($SinSnmpPublico) { $argumentos += "-SinSnmpPublico" }
& powershell.exe @argumentos | Out-Null
$local = Get-ChildItem $carpetaEquipos -Filter "auditoria-*.json" | Select-Object -First 1
if (-not $local) { throw "El recolector no ha generado su fichero en este equipo." }
$datosLocal = [IO.File]::ReadAllText($local.FullName) | ConvertFrom-Json
if ($datosLocal.red) {
    Write-Host ("    Red {0} (tarjeta {1}): {2} dispositivos encontrados." -f $datosLocal.red.segmento,
        $datosLocal.red.tarjeta, @($datosLocal.red.dispositivos).Count)
} elseif (-not $SinRed) {
    Write-Host ("    No se pudo revisar la red: {0}" -f $datosLocal.errores.red)
}

# --- 2. Lista de ordenadores ----------------------------------------------------------------------------
$objetivos = [ordered]@{}
function Anadir([string]$nombre, [string]$ip, [string]$origen) {
    if (-not $nombre -and -not $ip) { return }
    $clave = if ($nombre -and $nombre -notmatch "^\d+(\.\d+){3}$") { ($nombre -split "\.")[0].ToUpper() } elseif ($nombre) { $nombre } else { $ip }
    if (-not $objetivos.Contains($clave)) {
        $objetivos[$clave] = [ordered]@{ equipo = $clave; destino = $(if ($nombre) { $nombre } else { $ip });
                                         ip = $ip; origen = @(); estado = $null; motivo = $null; fichero = $null }
    }
    if ($ip -and -not $objetivos[$clave].ip) { $objetivos[$clave].ip = $ip }
    if ($origen -notin $objetivos[$clave].origen) { $objetivos[$clave].origen += $origen }
}
foreach ($e in $listaEquipos) { Anadir $e $null "manual" }
if ($datosLocal.directorio) {
    foreach ($e in @($datosLocal.directorio.equipos)) {
        if ($e.activo -and $e.sistema -match "Windows") { Anadir $e.nombre $null "directorio" }
    }
}
if ($datosLocal.red) {
    foreach ($d in @($datosLocal.red.dispositivos)) {
        $p = @($d.puertos)
        if (($p -contains 135 -or $p -contains 3389) -and -not $d.es_este_equipo) { Anadir $d.nombre $d.ip "red" }
    }
}
# Este equipo ya está revisado.
foreach ($clave in @($objetivos.Keys)) {
    if ((EsLocal $objetivos[$clave].destino) -and -not $IncluirEste) { $objetivos.Remove($clave) }
}
Write-Host ("2/4 Ordenadores encontrados además de este: {0}" -f $objetivos.Count)

if ($objetivos.Count -and -not $SinCredencial -and -not $Credencial) {
    $Credencial = Get-Credential -Message "Cuenta de administrador para leer los demás equipos (dominio\usuario o equipo\usuario). Cancelar = solo este equipo y la red."
}
$conCredencial = @{}
if ($Credencial) { $conCredencial = @{ Credential = $Credencial } }

# --- 3 y 4. Comprobación previa y lectura de cada ordenador (varios a la vez) -----------------------------
# Como el Push Deploy de Network Detective: el recolector se copia por Admin$ a cada equipo, se lanza por WMI y se
# leen hasta $Simultaneos equipos a la vez. Cada uno tiene $EsperaSegundos para terminar.

function Lanzar($o, [int]$n) {
    # Comprobación previa, copia y lanzamiento. Devuelve la lectura en curso o $null si el equipo se salta.
    $destino = $o.destino
    $unidad = "AuditoriaSonda$n"
    $lectura = [ordered]@{ o = $o; unidad = $unidad; remota = $null; pid = $null; limite = $null }
    try {
        if (-not ((Puerto $destino 445) -or (Puerto $destino 135))) {
            $o.estado = "sin_respuesta"; $o.motivo = "No responde en los puertos de Windows (apagado, fuera de la oficina o cortafuegos)."
            throw "saltar"
        }
        if (-not $Credencial -and -not $SinCredencial) {
            $o.estado = "sin_credencial"; $o.motivo = "No se dio cuenta de administrador."
            throw "saltar"
        }
        try {
            $so = Get-WmiObject Win32_OperatingSystem -ComputerName $destino @conCredencial -ErrorAction Stop
        } catch [System.UnauthorizedAccessException] {
            $o.estado = "sin_permiso"; $o.motivo = "La cuenta no es administradora de este equipo."; throw "saltar"
        } catch {
            $o.estado = "wmi_bloqueado"; $o.motivo = "WMI no accesible (cortafuegos de Windows o servicio): $($_.Exception.Message)"; throw "saltar"
        }
        $raiz = "\\$destino\ADMIN$"
        try {
            if ($Credencial) {
                $null = New-PSDrive -Name $unidad -PSProvider FileSystem -Root $raiz @conCredencial -Scope Script -ErrorAction Stop
                $raiz = "${unidad}:"
            } elseif (-not (Test-Path -LiteralPath "$raiz\Temp")) { throw "No se puede abrir $raiz" }
        } catch {
            $o.estado = "sin_admin_share"; $o.motivo = "El recurso Admin$ no es accesible: $($_.Exception.Message)"; throw "saltar"
        }
        # Carpeta de nombre aleatorio y nueva: un usuario del equipo no puede haberla preparado de antemano para
        # cambiar el script que se ejecutará con permisos de administrador.
        $carpetaRemota = "auditoria-sonda-" + [guid]::NewGuid().ToString("N")
        $lectura.remota = "$raiz\Temp\$carpetaRemota"
        $null = New-Item -ItemType Directory -Path $lectura.remota -ErrorAction Stop
        $null = New-Item -ItemType Directory -Path "$($lectura.remota)\salida" -ErrorAction Stop
        Copy-Item $recolector "$($lectura.remota)\recolector.ps1"
        if ((Get-FileHash "$($lectura.remota)\recolector.ps1").Hash -ne $hashRecolector) { $o.estado = "error"; $o.motivo = "La copia del recolector no coincide con el original."; throw "saltar" }
        $local_remota = Join-Path $so.WindowsDirectory "Temp\$carpetaRemota"
        $orden = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$local_remota\recolector.ps1`" -SinConfirmar -Salida `"$local_remota\salida`""
        $r = Invoke-WmiMethod -Class Win32_Process -Name Create -ArgumentList $orden -ComputerName $destino @conCredencial
        if ($r.ReturnValue -ne 0) { $o.estado = "error"; $o.motivo = "No se pudo lanzar el recolector (código $($r.ReturnValue))."; throw "saltar" }
        $lectura.pid = $r.ProcessId
        $lectura.limite = (Get-Date).AddSeconds($EsperaSegundos)
        return $lectura
    } catch {
        if ($_.Exception.Message -ne "saltar" -and -not $o.estado) { $o.estado = "error"; $o.motivo = $_.Exception.Message }
        Limpiar $lectura
        Write-Host ("    {0}: NO leído ({1})" -f $o.equipo, $o.motivo)
        return $null
    }
}

function Limpiar($lectura) {
    if ($lectura.remota) { Remove-Item -LiteralPath $lectura.remota -Recurse -Force -ErrorAction SilentlyContinue; $lectura.remota = $null }
    if (Get-PSDrive -Name $lectura.unidad -ErrorAction SilentlyContinue) { Remove-PSDrive -Name $lectura.unidad -Scope Script -ErrorAction SilentlyContinue }
}

function Terminado($lectura) {
    $vivo = Get-WmiObject Win32_Process -Filter "ProcessId=$($lectura.pid)" -ComputerName $lectura.o.destino @conCredencial -ErrorAction SilentlyContinue
    return (-not $vivo) -or ((Get-Date) -gt $lectura.limite)
}

function Recoger($lectura) {
    $o = $lectura.o
    try {
        $hecho = Get-ChildItem "$($lectura.remota)\salida" -Filter "auditoria-*.json" -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $hecho) { $o.estado = "error"; $o.motivo = "El recolector no terminó en $EsperaSegundos segundos." }
        else {
            $nombre = "auditoria-{0}-{1}.json" -f $o.equipo, $marca
            Copy-Item $hecho.FullName (Join-Path $carpetaEquipos $nombre) -Force
            $o.estado = "leido"; $o.fichero = $nombre
        }
    } catch { $o.estado = "error"; $o.motivo = $_.Exception.Message }
    finally { Limpiar $lectura }
    Write-Host ("    {0}: {1}" -f $o.equipo, $(if ($o.estado -eq "leido") { "leído" } else { "NO leído ($($o.motivo))" }))
}

$cola = New-Object System.Collections.Queue
foreach ($o in $objetivos.Values) { $cola.Enqueue($o) }
$enCurso = New-Object System.Collections.ArrayList
$n = 0
if ($objetivos.Count) { Write-Host ("3/4 Leyendo {0} ordenadores, hasta {1} a la vez..." -f $objetivos.Count, $Simultaneos) }
while ($cola.Count -or $enCurso.Count) {
    while ($cola.Count -and $enCurso.Count -lt [math]::Max(1, $Simultaneos)) {
        $n++
        $lectura = Lanzar $cola.Dequeue() $n
        if ($lectura) { $null = $enCurso.Add($lectura) }
    }
    if (-not $enCurso.Count) { continue }
    Start-Sleep -Seconds 3
    foreach ($lectura in @($enCurso)) {
        if (Terminado $lectura) { Recoger $lectura; $enCurso.Remove($lectura) }
    }
}

# --- Servidores Linux y Mac por SSH ---------------------------------------------------------------------
# Como la lectura de Mac y Linux de Network Detective: el recolector viaja por la propia conexión SSH (bash -s) y
# su resultado vuelve por ella; en el servidor no se copia ni se instala nada. Usa el cliente ssh de Windows.
function BuscarScript([string]$sistema) {
    foreach ($ruta in (Join-Path $aqui "recolector-$sistema.sh"), (Join-Path (Split-Path -Parent $aqui) "$sistema\recolector.sh")) {
        if (Test-Path -LiteralPath $ruta) { return [IO.File]::ReadAllText($ruta) }
    }
    return $null
}

function ScriptSsh([string]$linux, [string]$mac) {
    # Un solo envío: el propio servidor elige el recolector según su sistema. Saltos de línea de Unix siempre.
    # "read -d ''" y no "$(cat <<...)": el bash 3.2 de macOS se confunde con los "case" dentro de $( ).
    $l = ($linux -replace "`r`n", "`n").TrimEnd("`n")
    $m = ($mac -replace "`r`n", "`n").TrimEnd("`n")
    return "if [ `"`$(uname -s)`" = Darwin ]; then`n" +
           "IFS= read -r -d '' AUDITORIA_SCRIPT <<'AUDITORIA_FIN_MAC'`n$m`nAUDITORIA_FIN_MAC`n" +
           "else`n" +
           "IFS= read -r -d '' AUDITORIA_SCRIPT <<'AUDITORIA_FIN_LINUX'`n$l`nAUDITORIA_FIN_LINUX`n" +
           "fi`n" +
           "bash -c `"`$AUDITORIA_SCRIPT`" recolector -s - < /dev/null`n"
}

if ($listaSsh.Count) {
    $scriptLinux = BuscarScript "linux"
    $scriptMac = BuscarScript "macos"
    $clienteSsh = Get-Command ssh.exe -ErrorAction SilentlyContinue
    if (-not $usuarioRemoto) { $usuarioRemoto = Read-Host "Usuario para SSH" }
    Write-Host ("Servidores por SSH: {0} (ssh pedirá la contraseña de cada uno)" -f $listaSsh.Count)
    $codificacionAntes = [Console]::OutputEncoding
    $salidaAntes = $OutputEncoding
    foreach ($destinoSsh in $listaSsh) {
        $clave = ($destinoSsh -split "\.")[0].ToUpper()
        if ($destinoSsh -match "^\d+(\.\d+){3}$") { $clave = $destinoSsh }
        $o = [ordered]@{ equipo = $clave; destino = $destinoSsh; ip = $null; origen = @("ssh"); estado = $null; motivo = $null; fichero = $null }
        $objetivos["ssh:$clave"] = $o
        try {
            if (-not $clienteSsh) { $o.estado = "error"; $o.motivo = "Este Windows no tiene el cliente ssh (característica opcional OpenSSH Client)."; continue }
            if (-not $scriptLinux -or -not $scriptMac) { $o.estado = "error"; $o.motivo = "Faltan los recolectores de Linux y macOS junto a la sonda."; continue }
            if (-not (Puerto $destinoSsh 22 1500)) { $o.estado = "sin_respuesta"; $o.motivo = "No responde en el puerto 22 (SSH)."; continue }
            Write-Host ("    {0}: conectando como {1}..." -f $destinoSsh, $usuarioRemoto)
            $OutputEncoding = New-Object Text.UTF8Encoding($false)
            [Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)
            # Sin redirigir los errores de ssh: en PowerShell 5.1 con "Stop" cualquier aviso de ssh pararía la sonda.
            $preferenciaAntes = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            $lineas = ScriptSsh $scriptLinux $scriptMac | & $clienteSsh.Source -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new `
                -o NumberOfPasswordPrompts=2 -l $usuarioRemoto $destinoSsh "bash -s"
            $codigo = $LASTEXITCODE
            $ErrorActionPreference = $preferenciaAntes
            $texto = (@($lineas) -join "`n").Trim()
            if ($codigo -eq 255 -or -not $texto) { $o.estado = "sin_permiso"; $o.motivo = "SSH rechazó la conexión o la contraseña (código $codigo)."; continue }
            $datosSsh = $texto | ConvertFrom-Json
            if ($datosSsh.formato -ne "auditoria-recolector") { throw "respuesta inesperada" }
            $nombre = "auditoria-{0}-{1}.json" -f ($clave -replace "[^A-Za-z0-9_.-]", "-"), $marca
            [IO.File]::WriteAllText((Join-Path $carpetaEquipos $nombre), $texto, (New-Object Text.UTF8Encoding($false)))
            $o.estado = "leido"; $o.fichero = $nombre
        } catch {
            if (-not $o.estado) { $o.estado = "error"; $o.motivo = "El recolector no devolvió un resultado válido: $($_.Exception.Message)" }
        } finally {
            [Console]::OutputEncoding = $codificacionAntes
            $OutputEncoding = $salidaAntes
            Write-Host ("    {0}: {1}" -f $destinoSsh, $(if ($o.estado -eq "leido") { "leído por SSH" } else { "NO leído ($($o.motivo))" }))
        }
    }
}

# --- Resultado ----------------------------------------------------------------------------------------
$credencialTipo = if ($Credencial) { if ($Credencial.UserName -match "\\" -and ($Credencial.UserName -split "\\")[0] -ine $env:COMPUTERNAME) { "dominio" } else { "local" } } elseif ($SinCredencial) { "sesion_actual" } else { "ninguna" }
$manifiesto = [ordered]@{
    formato      = "auditoria-sonda"
    version      = $VERSION_FORMATO
    recogido     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    equipo_sonda = $env:COMPUTERNAME
    fichero_sonda = $local.Name
    credencial   = $credencialTipo
    red_revisada = -not $SinRed
    rangos       = @($listaRangos)
    internet     = -not $SinInternet
    snmp_publico = (-not $SinRed) -and (-not $SinSnmpPublico)
    ssh          = @($listaSsh)
    en_dominio   = [bool](Get-CimInstance Win32_ComputerSystem).PartOfDomain
    objetivos    = @($objetivos.Values)
}
[IO.File]::WriteAllText((Join-Path $carpetaEquipos "sonda.json"), ($manifiesto | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
# Quien entrega el resultado lo ve y lo acepta antes (en el asistente; sin él, como hasta ahora).
if ($Asistente) {
    $ficherosEquipos = @(Get-ChildItem -LiteralPath $carpetaEquipos -File)
    Write-Host ""
    Write-Host "Qué se entrega (solo configuración; no hay documentos, correos, contraseñas ni historial):"
    foreach ($f in $ficherosEquipos) { Write-Host ("  - {0} ({1:N0} KB)" -f $f.Name, [math]::Ceiling($f.Length / 1KB)) }
    while ($true) {
        $r = (Read-Host "¿Entregarlo? S = sí, V = ver la carpeta antes, N = no (se borra todo)").Trim().ToUpper()
        if ($r -eq "V") { Start-Process explorer.exe -ArgumentList "`"$carpetaEquipos`""; continue }
        if ($r -eq "N") {
            Remove-Item -LiteralPath $base -Recurse -Force
            Write-Host "No se entrega nada: se ha borrado todo lo recogido."
            exit 2
        }
        if ($r -eq "S") { break }
    }
    $manifiesto["consentimiento"] = [ordered]@{ aceptado_por = "$env:USERDOMAIN\$env:USERNAME"
        fecha = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"); revisado = $true }
    [IO.File]::WriteAllText((Join-Path $carpetaEquipos "sonda.json"), ($manifiesto | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
}
$zip = "$base.zip"
Compress-Archive -Path (Join-Path $carpetaEquipos "*") -DestinationPath $zip -Force
Remove-Item -LiteralPath $base -Recurse -Force   # los JSON sueltos ya están en el .zip
if ($xmlClave) {
    CifrarPaquete $zip $xmlClave "$zip.cifrado"
    Remove-Item -LiteralPath $zip -Force
    $zip = "$zip.cifrado"
} else {
    Write-Warning "Resultado SIN cifrar: falta clave-publica.xml junto a la sonda (créala con 'auditoria claves'). Bórralo de este equipo al terminar."
}

$leidos = @($objetivos.Values | Where-Object { $_.estado -eq "leido" })
$faltan = @($objetivos.Values | Where-Object { $_.estado -ne "leido" })
Write-Host ""
Write-Host ("4/4 Listo. Revisados: este equipo y {0} más. Fichero para el panel: {1}" -f $leidos.Count, $zip)
if ($faltan.Count) {
    Write-Host "Sin leer (pasa el recolector a mano en estos, o explica qué son):"
    foreach ($f in $faltan) { Write-Host ("  - {0}: {1}" -f $f.equipo, $f.motivo) }
}
