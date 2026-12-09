# Prueba en Windows PowerShell 5.1, sin red: sintaxis de la sonda y del recolector, cálculo de rangos de red y
# consulta SNMP contra un agente falso en 127.0.0.1 (scripts/snmp_falso.py).
$ErrorActionPreference = "Stop"
foreach ($fichero in "recolector/windows/recolector.ps1", "recolector/windows/sonda.ps1") {
    $errores = @()
    $null = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $fichero), [ref]$null, [ref]$errores)
    if ($errores.Count) { throw "$fichero tiene errores de sintaxis: $errores" }
}
$errores = @()
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path "recolector/windows/recolector.ps1"), [ref]$null, [ref]$errores)
$ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in "ExpandirRango", "ExpandirRangoSinComprobar", "BloquePrivado", "ExigirPrivadas", "ConsultaSnmp" }, $false) |
    ForEach-Object { Invoke-Expression $_.Extent.Text }

$r = @(ExpandirRango "10.0.2.0/24")
if ($r.Count -ne 254 -or $r[0] -ne "10.0.2.1" -or $r[-1] -ne "10.0.2.254") { throw "/24: $($r.Count) $($r[0]) $($r[-1])" }
$r = @(ExpandirRango "10.0.2.77/22")
if ($r.Count -ne 1022 -or $r[0] -ne "10.0.0.1" -or $r[-1] -ne "10.0.3.254") { throw "/22: $($r.Count) $($r[0]) $($r[-1])" }
$r = @(ExpandirRango "172.16.5.9/20")
if ($r.Count -ne 4094 -or $r[0] -ne "172.16.0.1" -or $r[-1] -ne "172.16.15.254") { throw "/20: $($r.Count) $($r[0]) $($r[-1])" }
$r = @(ExpandirRango " 192.168.5.250 - 192.168.6.2 ")
if ($r.Count -ne 9 -or $r[0] -ne "192.168.5.250" -or $r[-1] -ne "192.168.6.2") { throw "rango: $($r -join ',')" }
# Direcciones de internet o rangos que se salen de la red privada: nunca se escanean.
foreach ($malo in "10.0.0.0/16", "10.0.0.9-10.0.0.1", "10.0.0.1-10.0.20.1", "10.0.0.0/19", "mi-red",
                  "8.8.8.0/24", "172.32.0.0/24", "192.167.255.250-192.168.0.5", "100.64.0.0/24") {
    $fallo = $false
    try { $null = ExpandirRango $malo } catch { $fallo = $true }
    if (-not $fallo) { throw "Debería rechazar $malo" }
}

$agente = Start-Process python -ArgumentList "scripts/snmp_falso.py", "161" -PassThru -NoNewWindow
try {
    Start-Sleep -Seconds 2
    $s = ConsultaSnmp "127.0.0.1" "public" 2000
    if (-not $s) { throw "SNMP: sin respuesta del agente falso con public" }
    if ($s.banner -notmatch "JETDIRECT" -or $s.nombre -ne "IMPRESORA-OFICINA" -or $s.objeto -ne "1.3.6.1.4.1.11.2.3.9.1") {
        throw "SNMP: respuesta mal leída: $($s | ConvertTo-Json -Compress)"
    }
    if (ConsultaSnmp "127.0.0.1" "otra" 1000) { throw "SNMP: con otra comunidad no debería haber respuesta" }
} finally { Stop-Process -Id $agente.Id -Force -ErrorAction SilentlyContinue }
Write-Host "Sintaxis, rangos y SNMP correctos."
