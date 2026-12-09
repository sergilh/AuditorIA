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
    5. Deja todo en un .zip para subirlo al panel, con la lista de equipos que no se han podido leer
       (en esos hay que pasar el recolector a mano en la misma sesión).
    6. Si junto a la sonda está clave-publica.xml (la crea `auditoria claves` en el equipo del consultor),
       cifra el .zip con ella (.zip.cifrado) y borra todo lo que no va cifrado. Solo el consultor lo abre.

    Solo con la autorización firmada del cliente, que incluya la revisión interna de equipos y red.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File sonda.ps1
    powershell -ExecutionPolicy Bypass -File sonda.ps1 -Equipos PC-01,PC-02 -Salida C:\auditoria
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
    [switch]$SinCifrar        # dejar el .zip sin cifrar aunque haya clave (no recomendado)
)

$ErrorActionPreference = "Stop"
$VERSION_FORMATO = 1
$aqui = Split-Path -Parent $MyInvocation.MyCommand.Path
$recolector = Join-Path $aqui "recolector.ps1"
if (-not (Test-Path $recolector)) { throw "Falta recolector.ps1 junto a la sonda." }
$hashRecolector = (Get-FileHash $recolector).Hash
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

$marca = Get-Date -Format "yyyyMMdd-HHmm"
$base = Join-Path (New-Item -ItemType Directory -Force -Path $Salida).FullName "sonda-$env:COMPUTERNAME-$marca"
$carpetaEquipos = Join-Path $base "equipos"
$null = New-Item -ItemType Directory -Force -Path $carpetaEquipos

function Puerto([string]$destino, [int]$puerto, [int]$ms = 800) {
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $t = $c.ConnectAsync($destino, $puerto)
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
$argumentos = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $recolector, "-Dominio", "-Salida", $carpetaEquipos)
if (-not $SinRed) { $argumentos += "-Red" }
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
foreach ($e in $Equipos) { Anadir $e $null "manual" }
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

# --- 3 y 4. Comprobación previa y lectura de cada ordenador ------------------------------------------------
$n = 0
foreach ($o in $objetivos.Values) {
    $n++
    $destino = $o.destino
    Write-Host ("3/4 [{0}/{1}] {2}: " -f $n, $objetivos.Count, $o.equipo) -NoNewline
    $unidad = "AuditoriaSonda$n"
    $remota = $null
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
        $windir = $so.WindowsDirectory
        $raiz = "\\$destino\ADMIN$"
        try {
            if ($Credencial) {
                $null = New-PSDrive -Name $unidad -PSProvider FileSystem -Root $raiz @conCredencial -ErrorAction Stop
                $raiz = "${unidad}:"
            } elseif (-not (Test-Path -LiteralPath "$raiz\Temp")) { throw "No se puede abrir $raiz" }
        } catch {
            $o.estado = "sin_admin_share"; $o.motivo = "El recurso Admin$ no es accesible: $($_.Exception.Message)"; throw "saltar"
        }
        # Carpeta de nombre aleatorio y nueva: un usuario del equipo no puede haberla preparado de antemano para
        # cambiar el script que se ejecutará con permisos de administrador.
        $carpetaRemota = "auditoria-sonda-" + [guid]::NewGuid().ToString("N")
        $remota = "$raiz\Temp\$carpetaRemota"
        $null = New-Item -ItemType Directory -Path $remota -ErrorAction Stop
        $null = New-Item -ItemType Directory -Path "$remota\salida" -ErrorAction Stop
        Copy-Item $recolector "$remota\recolector.ps1"
        if ((Get-FileHash "$remota\recolector.ps1").Hash -ne $hashRecolector) { $o.estado = "error"; $o.motivo = "La copia del recolector no coincide con el original."; throw "saltar" }
        $local_remota = Join-Path $windir "Temp\$carpetaRemota"
        $orden = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$local_remota\recolector.ps1`" -Salida `"$local_remota\salida`""
        $r = Invoke-WmiMethod -Class Win32_Process -Name Create -ArgumentList $orden -ComputerName $destino @conCredencial
        if ($r.ReturnValue -ne 0) { $o.estado = "error"; $o.motivo = "No se pudo lanzar el recolector (código $($r.ReturnValue))."; throw "saltar" }
        $limite = (Get-Date).AddSeconds($EsperaSegundos)
        do {
            Start-Sleep -Seconds 3
            $vivo = Get-WmiObject Win32_Process -Filter "ProcessId=$($r.ProcessId)" -ComputerName $destino @conCredencial -ErrorAction SilentlyContinue
        } while ($vivo -and (Get-Date) -lt $limite)
        $hecho = Get-ChildItem "$remota\salida" -Filter "auditoria-*.json" -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $hecho) { $o.estado = "error"; $o.motivo = "El recolector no terminó en $EsperaSegundos segundos."; throw "saltar" }
        $nombre = "auditoria-{0}-{1}.json" -f $o.equipo, $marca
        Copy-Item $hecho.FullName (Join-Path $carpetaEquipos $nombre) -Force
        $o.estado = "leido"; $o.fichero = $nombre
    } catch {
        if ($_.Exception.Message -ne "saltar" -and -not $o.estado) { $o.estado = "error"; $o.motivo = $_.Exception.Message }
    } finally {
        if ($remota) { Remove-Item -LiteralPath $remota -Recurse -Force -ErrorAction SilentlyContinue; $remota = $null }
        if (Get-PSDrive -Name $unidad -ErrorAction SilentlyContinue) { Remove-PSDrive -Name $unidad -ErrorAction SilentlyContinue }
    }
    Write-Host $(if ($o.estado -eq "leido") { "leído" } else { "NO leído ($($o.motivo))" })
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
    objetivos    = @($objetivos.Values)
}
[IO.File]::WriteAllText((Join-Path $carpetaEquipos "sonda.json"), ($manifiesto | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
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
