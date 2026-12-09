# Prueba en Windows PowerShell 5.1, sin red: sintaxis de la sonda y del recolector y cálculo de rangos de red.
$ErrorActionPreference = "Stop"
foreach ($fichero in "recolector/windows/recolector.ps1", "recolector/windows/sonda.ps1") {
    $errores = @()
    $null = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $fichero), [ref]$null, [ref]$errores)
    if ($errores.Count) { throw "$fichero tiene errores de sintaxis: $errores" }
}
$errores = @()
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path "recolector/windows/recolector.ps1"), [ref]$null, [ref]$errores)
$ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq "ExpandirRango" }, $false) |
    ForEach-Object { Invoke-Expression $_.Extent.Text }

$r = @(ExpandirRango "10.0.2.0/24")
if ($r.Count -ne 254 -or $r[0] -ne "10.0.2.1" -or $r[-1] -ne "10.0.2.254") { throw "/24: $($r.Count) $($r[0]) $($r[-1])" }
$r = @(ExpandirRango "10.0.2.77/22")
if ($r.Count -ne 1022 -or $r[0] -ne "10.0.0.1" -or $r[-1] -ne "10.0.3.254") { throw "/22: $($r.Count) $($r[0]) $($r[-1])" }
$r = @(ExpandirRango " 192.168.5.250 - 192.168.6.2 ")
if ($r.Count -ne 9 -or $r[0] -ne "192.168.5.250" -or $r[-1] -ne "192.168.6.2") { throw "rango: $($r -join ',')" }
foreach ($malo in "10.0.0.0/16", "10.0.0.9-10.0.0.1", "10.0.0.1-10.0.9.1", "mi-red") {
    $fallo = $false
    try { $null = ExpandirRango $malo } catch { $fallo = $true }
    if (-not $fallo) { throw "Debería rechazar $malo" }
}
Write-Host "Sintaxis y rangos correctos."
