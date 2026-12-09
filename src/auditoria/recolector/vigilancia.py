"""Clasifica lo que vigila cada equipo: EDR, agentes de registros (SIEM) y Sysmon.

El recolector solo anota los servicios cuyo nombre encaja con productos conocidos; aquí se decide qué es cada uno,
para poder añadir productos sin cambiar los scripts que ya tienen los clientes.
"""

from __future__ import annotations

import re

# (patrón sobre nombre o nombre visible del servicio, producto). Solo productos con detección y respuesta (EDR/XDR);
# un antivirus clásico no cuenta.
EDR = [
    (r"CSFalcon|CrowdStrike|Falcon", "CrowdStrike Falcon"),
    (r"SentinelOne|Sentinel ?Agent|s1-agent", "SentinelOne"),
    (r"Sophos Endpoint Defense|SophosED|Sophos MCS", "Sophos Intercept X"),
    (r"Cortex XDR|cyserver|traps", "Palo Alto Cortex XDR"),
    (r"Carbon ?Black|CbDefense|RepMgr", "VMware Carbon Black"),
    (r"Trend Micro (Apex One|Vision One|Endpoint Basecamp|Deep Security)|ds_agent", "Trend Micro"),
    (r"ESET Inspect|EIAgent", "ESET Inspect"),
    (r"Huntress", "Huntress"),
    (r"Cybereason", "Cybereason"),
    (r"Elastic (Defend|Endpoint)", "Elastic Defend"),
    (r"WithSecure|F-Secure Elements", "WithSecure Elements"),
    (r"Kaspersky (Endpoint Agent|EDR)", "Kaspersky EDR"),
    (r"Malwarebytes Endpoint Agent", "Malwarebytes EDR"),
    (r"Cisco Secure Endpoint|AMP for Endpoints", "Cisco Secure Endpoint"),
    (r"Panda (Adaptive Defense|Endpoint Agent)|WatchGuard (EDR|EPDR|Endpoint)", "WatchGuard EDR (Panda)"),
    (r"Harmony Endpoint|Check Point Endpoint", "Check Point Harmony"),
    (r"Arctic Wolf|Blackpoint|Todyl|Barracuda XDR", "Servicio de vigilancia gestionado (MDR)"),
    (r"wdavdaemon", "Microsoft Defender for Endpoint"),
]
REGISTROS = [
    (r"winlogbeat|filebeat", "Elastic Beats"),
    (r"elastic-agent|Elastic Agent", "Elastic Agent"),
    (r"nxlog", "NXLog"),
    (r"Splunk", "Splunk Universal Forwarder"),
    (r"Wazuh|OSSEC", "Wazuh"),
    (r"Azure Monitor|AzureMonitorAgent", "Azure Monitor Agent (Sentinel)"),
    (r"(^|\s)HealthService(\s|$)|Microsoft Monitoring Agent", "Microsoft Monitoring Agent")  # no SecurityHealthService,
    (r"fluent-?bit|td-agent", "Fluent Bit"),
    (r"Graylog", "Graylog Sidecar"),
    (r"Datadog", "Datadog"),
    (r"Rapid7|Insight Agent|ir_agent", "Rapid7 InsightIDR"),
    (r"Snare", "Snare"),
    (r"Arctic Wolf|Blackpoint|Todyl|Barracuda XDR", "Servicio de vigilancia gestionado (MDR)"),
]


def _productos(textos: list[str], tabla) -> list[str]:
    salida = []
    for patron, producto in tabla:
        if any(re.search(patron, t, re.I) for t in textos) and producto not in salida:
            salida.append(producto)
    return salida


def de_windows(registros: dict | None) -> dict | None:
    """EDR, agentes de registros y Sysmon de un Windows; None si el recolector no leyó esta parte."""
    if not isinstance(registros, dict):
        return None
    servicios = registros.get("servicios_vigilancia") or []
    if isinstance(servicios, dict):  # PowerShell: lista de uno
        servicios = [servicios]
    activos = [s for s in servicios if str(s.get("estado") or "").lower() in ("running", "")]
    textos = [f"{s.get('nombre') or ''} {s.get('mostrar') or ''}" for s in activos]
    edr = _productos(textos, EDR)
    if str(registros.get("defender_endpoint")) == "1" and any(
            str(s.get("nombre") or "").lower() == "sense" for s in activos):
        edr.insert(0, "Microsoft Defender for Endpoint")
    agentes = _productos(textos, REGISTROS)
    if registros.get("reenvio_eventos"):
        agentes.append("Reenvío de eventos de Windows (WEF)")
    return {"edr": edr, "agentes_registros": agentes,
            "sysmon": any(re.search(r"sysmon", t, re.I) for t in textos)}


EDR_LINUX = r"CrowdStrike|SentinelOne|Defender for Endpoint|Cortex|Carbon Black|Huntress|Elastic Defend|Trend Micro|Sophos"


def de_linux(antivirus: list[str], registros: dict | None) -> dict:
    """Lo mismo para Linux, a partir de los productos que ve el recolector (procesos conocidos)."""
    edr = [a for a in antivirus if re.search(EDR_LINUX, a)]
    registros = registros if isinstance(registros, dict) else {}
    agentes = [str(a) for a in registros.get("agentes") or [] if a not in edr and not re.search(EDR_LINUX, str(a))]
    if registros.get("reenvio_syslog"):
        agentes.append("Reenvío de syslog")
    return {"edr": edr, "agentes_registros": agentes, "sysmon": False}
