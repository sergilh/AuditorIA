# Lo que dice Windows por su cuenta, con sus comandos oficiales y sin usar el código de AuditorIA.
param([string]$Salida = "oraculo.json")
$siete = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -like "7-Zip*" } | Select-Object -First 1
$mp = $null; try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { }
$recursos = @()
foreach ($s in Get-SmbShare | Where-Object { -not $_.Special -and $_.Name -notmatch '\$$' }) {
    $todos = @(Get-SmbShareAccess -Name $s.Name | Where-Object { $_.AccountName -match "^(Everyone|Todos|Jeder|Tout le monde)$" -and "$($_.AccessControlType)" -eq "Allow" })
    $recursos += [ordered]@{ nombre = $s.Name; todos = ($todos.Count -gt 0) }
}
$o = [ordered]@{
    smb1 = [bool](Get-SmbServerConfiguration).EnableSMB1Protocol
    cortafuegos = @(Get-NetFirewallProfile | ForEach-Object { [bool]($_.Enabled -eq $true -or "$($_.Enabled)" -eq "True") })
    rdp_activo = ((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server").fDenyTSConnections -eq 0)
    rdp_nla = ((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp").UserAuthentication -eq 1)
    uac = ((Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System").EnableLUA -ne 0)
    administradores = @(Get-LocalGroupMember -SID "S-1-5-32-544" | ForEach-Object { ($_.Name -split '\\')[-1] })
    recursos = $recursos
    siete_zip = if ($siete) { "$($siete.DisplayVersion)" } else { $null }
    defender_tiempo_real = if ($mp) { [bool]$mp.RealTimeProtectionEnabled } else { $null }
}
$o | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 $Salida
Get-Content $Salida
