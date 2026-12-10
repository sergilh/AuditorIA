<#
.SYNOPSIS
    Firma con un certificado de firma de código los scripts que se entregan al cliente (recolector, sonda y
    prueba de restauración) y deja HUELLAS-SHA256.txt con la huella de cada fichero para publicarla.

.DESCRIPTION
    Con la firma, Windows comprueba solo que el script viene de Almaia y que nadie lo ha tocado (y se puede
    ejecutar con la directiva AllSigned). La sonda se niega a repartir un recolector que no lleve su misma firma.
    Los .sh de Mac y Linux no admiten firma Authenticode: su huella queda en HUELLAS-SHA256.txt.

    Hace falta un certificado de firma de código de una autoridad reconocida (OV o EV, con la clave en un token o
    en la nube) o Microsoft Artifact Signing. Para pruebas vale uno autofirmado (ver docs/seguridad.md).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\firmar_scripts.ps1 -Huella 0123ABCD... -Destino entrega
#>
param(
    [string]$Huella,                 # huella (thumbprint) del certificado en el almacén Cert:\CurrentUser\My
    [string]$Destino = "entrega",    # carpeta donde se dejan las copias firmadas (los originales no se tocan)
    [string]$Sello = "http://timestamp.digicert.com",  # servidor de sello de tiempo (la firma sigue valiendo al caducar el certificado)
    [switch]$SinSello                # sin sello de tiempo (solo para pruebas sin red)
)
$ErrorActionPreference = "Stop"
$raiz = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)

$certificados = @(Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert)
$certificado = if ($Huella) { $certificados | Where-Object { $_.Thumbprint -eq $Huella } | Select-Object -First 1 }
               elseif ($certificados.Count -eq 1) { $certificados[0] }
if (-not $certificado) {
    throw "No encuentro el certificado de firma de código. Indica -Huella (hay $($certificados.Count) en Cert:\CurrentUser\My)."
}
Write-Host "Firmando con: $($certificado.Subject) (caduca el $($certificado.NotAfter.ToString('yyyy-MM-dd')))"

$carpetaDestino = (New-Item -ItemType Directory -Force -Path $Destino).FullName
$ficheros = @(
    "recolector\windows\recolector.ps1", "recolector\windows\sonda.ps1", "recolector\windows\IniciarSonda.bat",
    "recolector\restauracion\restauracion.ps1", "recolector\macos\recolector.sh", "recolector\linux\recolector.sh"
)
$huellas = @()
foreach ($relativo in $ficheros) {
    $origen = Join-Path $raiz $relativo
    if (-not (Test-Path -LiteralPath $origen)) { continue }
    $copia = Join-Path $carpetaDestino (Split-Path -Leaf $relativo)
    if ($relativo -like "*\macos\*") { $copia = Join-Path $carpetaDestino "recolector-macos.sh" }
    if ($relativo -like "*\linux\*") { $copia = Join-Path $carpetaDestino "recolector-linux.sh" }
    Copy-Item -LiteralPath $origen -Destination $copia -Force
    if ($copia -like "*.ps1") {
        $opciones = @{ FilePath = $copia; Certificate = $certificado; HashAlgorithm = "SHA256" }
        if (-not $SinSello) { $opciones.TimestampServer = $Sello }
        $firma = Set-AuthenticodeSignature @opciones
        if ($firma.Status -ne "Valid") { throw "No se pudo firmar ${copia}: $($firma.Status) $($firma.StatusMessage)" }
    }
    $huellas += "{0}  {1}" -f (Get-FileHash -LiteralPath $copia -Algorithm SHA256).Hash.ToLower(), (Split-Path -Leaf $copia)
}
$fichHuellas = Join-Path $carpetaDestino "HUELLAS-SHA256.txt"
[IO.File]::WriteAllLines($fichHuellas, $huellas)
Write-Host "Copias firmadas y huellas en $carpetaDestino :"
$huellas | ForEach-Object { Write-Host "  $_" }
Write-Host "Publica HUELLAS-SHA256.txt (por ejemplo, en la web de Almaia) para que el cliente pueda comprobarlas."
