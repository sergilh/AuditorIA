# Escribe por la salida estándar lo que la sonda envía por SSH a un servidor Linux o Mac (función ScriptSsh de
# sonda.ps1 con los recolectores del repositorio). En CI se pasa a "bash -s" para probarlo sin SSH.
$ErrorActionPreference = "Stop"
$errores = @()
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path "recolector/windows/sonda.ps1"), [ref]$null, [ref]$errores)
$ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq "ScriptSsh" }, $false) |
    ForEach-Object { Invoke-Expression $_.Extent.Text }
$linux = [IO.File]::ReadAllText((Resolve-Path "recolector/linux/recolector.sh"))
$mac = [IO.File]::ReadAllText((Resolve-Path "recolector/macos/recolector.sh"))
$texto = ScriptSsh ($linux -replace "`n", "`r`n") $mac   # con CRLF, como en una copia de Windows
if ($texto.Contains("`r")) { throw "El script para SSH lleva saltos de línea de Windows." }
$bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($texto)
$salida = [Console]::OpenStandardOutput()
$salida.Write($bytes, 0, $bytes.Length)
$salida.Flush()
