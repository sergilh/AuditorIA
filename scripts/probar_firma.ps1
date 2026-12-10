# Prueba en el Windows de GitHub (CI): firma con un certificado autofirmado de prueba, Windows la da por buena,
# el recolector firmado se ejecuta con la directiva AllSigned, y un cambio de un solo carácter se detecta.
$ErrorActionPreference = "Stop"
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=AuditorIA prueba CI" -CertStoreLocation Cert:\CurrentUser\My
foreach ($almacen in "Root", "TrustedPublisher") {
    $a = New-Object Security.Cryptography.X509Certificates.X509Store($almacen, "LocalMachine")
    $a.Open("ReadWrite"); $a.Add($cert); $a.Close()
}
powershell -ExecutionPolicy Bypass -File scripts\firmar_scripts.ps1 -Huella $cert.Thumbprint -Destino entrega-firmada -SinSello
if ($LASTEXITCODE) { throw "firmar_scripts falló" }
foreach ($f in "recolector.ps1", "sonda.ps1", "restauracion.ps1") {
    $estado = (Get-AuthenticodeSignature "entrega-firmada\$f").Status
    if ($estado -ne "Valid") { throw "$f no queda firmado: $estado" }
}
$huellas = Get-Content entrega-firmada\HUELLAS-SHA256.txt
if ($huellas.Count -lt 5) { throw "Faltan huellas: $huellas" }

# El recolector firmado funciona con AllSigned (sin -Red: no se escanea la red de GitHub).
powershell -ExecutionPolicy AllSigned -File entrega-firmada\recolector.ps1 -SinConfirmar -Salida salida-firmada
$json = Get-ChildItem salida-firmada\auditoria-*.json | Select-Object -First 1
$datos = Get-Content $json.FullName -Raw | ConvertFrom-Json
if (-not $datos.script.firmado) { throw "El recolector no se reconoce como firmado: $($datos.script | ConvertTo-Json)" }

# Un cambio mínimo rompe la firma y la sonda se niega a repartirlo.
$ruta = (Resolve-Path entrega-firmada\recolector.ps1).Path
$texto = [IO.File]::ReadAllText($ruta)
[IO.File]::WriteAllText($ruta, $texto.Replace("Solo lectura", "Solo  lectura"), (New-Object Text.UTF8Encoding($true)))
if ((Get-AuthenticodeSignature entrega-firmada\recolector.ps1).Status -ne "HashMismatch") { throw "No se detecta el cambio" }
# Se espera que la sonda falle: su error no debe parar esta prueba (en PowerShell 5.1, 2>&1 lo convierte en error).
$ErrorActionPreference = "Continue"
$salida = powershell -ExecutionPolicy Bypass -File entrega-firmada\sonda.ps1 -SinRed -SinInternet -SinCredencial -Salida salida-sonda-mala 2>&1 | Out-String
$ErrorActionPreference = "Stop"
if ($salida -notmatch "misma firma") { throw "La sonda no rechazó el recolector cambiado: $salida" }
Write-Host "Firma: bien (firmado, AllSigned, cambio detectado y rechazado por la sonda)"
