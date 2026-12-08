# Prueba en Windows PowerShell 5.1 las funciones que leen la página de un router (sin red: textos de ejemplo).
$ErrorActionPreference = "Stop"
$errores = @()
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path "recolector/windows/recolector.ps1"), [ref]$null, [ref]$errores)
if ($errores.Count) { throw "El recolector tiene errores de sintaxis: $errores" }
$ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq "PistasWeb" }, $true) |
    ForEach-Object { Invoke-Expression $_.Extent.Text }

$info = [ordered]@{}
PistasWeb "HTTP/1.1 200 OK`r`nServer: Boa/0.94.14rc21`r`n`r`n<html><head><title>  Livebox  Fibra </title><style>p{}</style></head><body><script>var modelName = 'Arcadyan PRV3399B';</script><p>Bienvenido&nbsp;a tu Livebox</p></body></html>" $info
if ($info.estado -ne 200) { throw "estado: $($info.estado)" }
if ($info.server -ne "Boa/0.94.14rc21") { throw "server: $($info.server)" }
if ($info.titulo -ne "Livebox Fibra") { throw "titulo: $($info.titulo)" }
if ($info.modelo -ne "Arcadyan PRV3399B") { throw "modelo: $($info.modelo)" }
if ($info.texto -notmatch "Bienvenido a tu Livebox" -or $info.texto -match "modelName|p\{\}") { throw "texto: $($info.texto)" }
Write-Host "PistasWeb correcta: $($info | ConvertTo-Json -Compress)"
