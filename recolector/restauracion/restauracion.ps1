<#
.SYNOPSIS
    Prueba de restauración de AuditorIA (solo lectura): comprueba que lo recuperado de una copia es idéntico.

.DESCRIPTION
    1. Con el programa de copias de la empresa, restaura una carpeta de trabajo (de la copia del día que se elija)
       en una carpeta NUEVA, sin sobrescribir la original.
    2. Ejecuta este script indicando las dos carpetas y la fecha de esa copia.
    Compara cada fichero que no ha cambiado desde la fecha de la copia: tiene que ser idéntico (SHA-256). Los que se
    modificaron después no cuentan. No cambia ni borra nada. No guarda nombres de carpetas ni de usuarios: solo
    cifras y, de los ficheros con problemas, su ruta relativa.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File restauracion.ps1 -Original "D:\Datos\Contabilidad" -Restaurado "D:\Prueba-restauracion" -FechaCopia 2026-12-07 -Sistema "Veeam" -Minutos 25
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Original,
    [Parameter(Mandatory = $true)][string]$Restaurado,
    [Parameter(Mandatory = $true)][datetime]$FechaCopia,
    [string]$Sistema = "",
    [int]$Minutos = -1,           # lo que tardó la restauración, si se midió
    [int]$MaxFicheros = 3000,
    [string]$Salida = "."
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path -LiteralPath $Original -PathType Container)) { throw "No existe la carpeta original: $Original" }
if (-not (Test-Path -LiteralPath $Restaurado -PathType Container)) { throw "No existe la carpeta restaurada: $Restaurado" }
$o = (Resolve-Path -LiteralPath $Original).ProviderPath.TrimEnd("\")
$r = (Resolve-Path -LiteralPath $Restaurado).ProviderPath.TrimEnd("\")
if ($o -ieq $r -or $r.StartsWith("$o\", [StringComparison]::OrdinalIgnoreCase)) {
    throw "La carpeta restaurada tiene que ser distinta de la original y no estar dentro de ella."
}
# La copia de ese día incluye lo que no se modificó después de ese día.
$limite = $FechaCopia.Date.AddDays(1)

$comparados = 0; $coinciden = 0; $distintos = @(); $faltan = @(); $nuevos = 0
foreach ($f in Get-ChildItem -LiteralPath $o -Recurse -File -Force -ErrorAction SilentlyContinue) {
    if ($comparados -ge $MaxFicheros) { break }
    if ($f.LastWriteTime -ge $limite) { $nuevos++; continue }
    $relativa = $f.FullName.Substring($o.Length).TrimStart("\")
    $copia = Join-Path $r $relativa
    $comparados++
    if (-not (Test-Path -LiteralPath $copia -PathType Leaf)) { $faltan += $relativa; continue }
    $a = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
    $b = (Get-FileHash -LiteralPath $copia -Algorithm SHA256).Hash
    if ($a -eq $b) { $coinciden++ } else { $distintos += $relativa }
}

$equipo = $env:COMPUTERNAME
$resultado = [ordered]@{
    formato      = "auditoria-restauracion"
    version      = 1
    equipo       = $equipo
    recogido     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    sistema      = $Sistema
    fecha_copia  = $FechaCopia.ToString("yyyy-MM-dd")
    minutos      = $(if ($Minutos -ge 0) { $Minutos } else { $null })
    comparados   = $comparados
    coinciden    = $coinciden
    distintos    = $distintos.Count
    faltan       = $faltan.Count
    posteriores  = $nuevos
    limite_alcanzado = ($comparados -ge $MaxFicheros)
    ejemplos     = @(($distintos | Select-Object -First 5 | ForEach-Object { "distinto: $_" }) + ($faltan | Select-Object -First 5 | ForEach-Object { "falta: $_" }))
}
$null = New-Item -ItemType Directory -Force -Path $Salida
$fichero = Join-Path (Resolve-Path $Salida) ("restauracion-{0}-{1}.json" -f $equipo, (Get-Date -Format "yyyyMMdd-HHmm"))
[IO.File]::WriteAllText($fichero, ($resultado | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))
Write-Host ("Comparados {0}: {1} idénticos, {2} distintos, {3} faltan ({4} modificados después de la copia, no cuentan)." -f $comparados, $coinciden, $distintos.Count, $faltan.Count, $nuevos)
Write-Host "Fichero para la auditoría: $fichero"
