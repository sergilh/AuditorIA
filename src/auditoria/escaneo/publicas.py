"""Comprobaciones con fuentes públicas: caducidad del dominio (RDAP), versiones que la web revela
y servicios expuestos según datos ya recogidos por terceros (Shodan InternetDB). Todo pasivo."""

from __future__ import annotations

import html
import re
from datetime import date, datetime, timezone

from auditoria.escaneo.contexto import Contexto, ErrorFuente
from auditoria.escaneo.correo_dns import Resultado
from auditoria.escaneo.resolutor import ErrorDNS
from auditoria.escaneo.web import _host_web
from auditoria.modelos import Estado

DIAS_AVISO_DOMINIO = 60
DIAS_CRITICO_DOMINIO = 15
MAX_HOSTS_EXPOSICION = 15

PUERTOS_DE_RIESGO = {
    21: "FTP", 23: "Telnet", 135: "RPC de Windows", 139: "NetBIOS", 445: "SMB (carpetas compartidas)",
    161: "SNMP", 1433: "SQL Server", 1521: "Oracle", 2375: "Docker sin TLS", 3306: "MySQL",
    3389: "Escritorio remoto (RDP)", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 6379: "Redis",
    8291: "MikroTik Winbox", 9200: "Elasticsearch", 10000: "Webmin", 11211: "Memcached", 27017: "MongoDB",
}

_CABECERAS_VERSION = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")
# Último día con parches de seguridad de cada rama de PHP (php.net/supported-versions).
_PHP_FIN_SOPORTE = {(8, 2): date(2026, 12, 31), (8, 3): date(2027, 12, 31), (8, 4): date(2028, 12, 31),
                    (8, 5): date(2029, 12, 31), (8, 6): date(2030, 12, 31)}
_PHP = re.compile(r"php/(\d+)\.(\d+)", re.I)
# Versiones sin soporte de seguridad a diciembre de 2026 (revisar cada año). PHP va aparte, por fechas.
_OBSOLETAS = [
    (re.compile(r"apache/2\.[0-2]\.", re.I), "Apache 2.2 o anterior"),
    (re.compile(r"microsoft-iis/[5-8]\.", re.I), "IIS 8.5 o anterior (Windows Server sin soporte)"),
    (re.compile(r"nginx/1\.(\d|1\d)\.", re.I), "nginx anterior a 1.20"),
    (re.compile(r"wordpress [1-5]\.", re.I), "WordPress 5 o anterior"),
    (re.compile(r"joomla!? [1-3]\.", re.I), "Joomla 3 o anterior"),
    (re.compile(r"drupal [1-9]\b(?!\d)", re.I), "Drupal 9 o anterior"),
]


_GENERADOR = re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']{1,80})", re.I)
_GENERADOR_INVERSO = re.compile(r"<meta[^>]+content=[\"']([^\"']{1,80})[\"'][^>]+name=[\"']generator[\"']", re.I)


def comprobar_caducidad(ctx: Contexto, dominio: str) -> Resultado:
    if ctx.rdap is None:
        raise ErrorFuente("No hay fuente RDAP configurada.")
    caduca = ctx.rdap.caducidad(dominio)
    if caduca is None:
        return Resultado(Estado.NO_EVALUADO, "El registro de este dominio no publica la fecha de caducidad por "
                         "RDAP; hay que comprobarla en el registrador.", [])
    dias = (caduca - datetime.now(timezone.utc)).days
    evidencia = {"caduca": caduca.date().isoformat(), "dias_restantes": dias}
    if dias < DIAS_CRITICO_DOMINIO:
        return Resultado(Estado.NO_CUMPLE, f"El dominio caduca en {dias} días ({caduca:%d/%m/%Y}).", [], evidencia)
    if dias < DIAS_AVISO_DOMINIO:
        return Resultado(Estado.PARCIAL, f"El dominio caduca en {dias} días ({caduca:%d/%m/%Y}); confirmar la "
                         "renovación automática.", [], evidencia)
    return Resultado(Estado.CUMPLE, f"El dominio caduca el {caduca:%d/%m/%Y} ({dias} días).", [], evidencia)


_BLOQUEO_TRANSFERENCIA = "client transfer prohibited"


def comprobar_bloqueo(ctx: Contexto, dominio: str) -> Resultado:
    """Bloqueo de transferencia del registrador (RFC 8056): evita que alguien se lleve el dominio a otro registrador."""
    if ctx.rdap is None or not hasattr(ctx.rdap, "estados"):
        raise ErrorFuente("No hay fuente RDAP configurada.")
    estados = ctx.rdap.estados(dominio)
    if estados is None:
        return Resultado(Estado.NO_EVALUADO, "El registro de este dominio no publica su estado por RDAP; hay que "
                         "comprobar el bloqueo en el panel del registrador.", [])
    evidencia = {"estados": estados}
    bloqueos = [s for s in estados if s.endswith("prohibited")]
    if _BLOQUEO_TRANSFERENCIA in estados:
        detalles = [f"Estados: {', '.join(estados)}."]
        if "server transfer prohibited" in estados or "server update prohibited" in estados:
            detalles.append("Además tiene bloqueo del registro (Registry Lock).")
        return Resultado(Estado.CUMPLE, "El dominio tiene el bloqueo de transferencia activado.", detalles, evidencia)
    if bloqueos:
        return Resultado(Estado.PARCIAL, "El dominio tiene algunos bloqueos, pero no el de transferencia.",
                         [f"Estados: {', '.join(estados)}."], evidencia)
    return Resultado(Estado.NO_CUMPLE, "El dominio no tiene el bloqueo de transferencia del registrador.",
                     [f"Estados: {', '.join(estados) or 'ninguno'}."], evidencia)


def _php_obsoleto(valor: str, hoy: date) -> str | None:
    m = _PHP.search(valor)
    if not m:
        return None
    rama = (int(m.group(1)), int(m.group(2)))
    con_soporte = [r for r, fin in _PHP_FIN_SOPORTE.items() if hoy <= fin]
    if not con_soporte or rama >= min(con_soporte):
        return None
    return "PHP sin soporte de seguridad (anterior a {}.{})".format(*min(con_soporte))


def comprobar_versiones(ctx: Contexto, dominio: str, hoy: date | None = None) -> Resultado:
    hoy = hoy or datetime.now(timezone.utc).date()
    host, resp = _host_web(ctx, dominio)
    reveladas = {}
    for nombre in _CABECERAS_VERSION:
        valor = resp.cabecera(nombre)
        if valor and re.search(r"\d", valor):
            reveladas[nombre] = valor
    # Gestor de contenidos que se anuncia en la propia página (<meta name="generator" content="WordPress 6.4.2">).
    m = _GENERADOR.search(resp.cuerpo or "") or _GENERADOR_INVERSO.search(resp.cuerpo or "")
    if m and re.search(r"\d", m.group(1)):
        reveladas["meta generator"] = html.unescape(m.group(1)).strip()
    obsoletas = [f"{texto} ({v})" for v in reveladas.values() for patron, texto in _OBSOLETAS if patron.search(v)]
    obsoletas += [f"{texto} ({v})" for v in reveladas.values() if (texto := _php_obsoleto(v, hoy))]
    detalles = [f"{k}: {v}" for k, v in reveladas.items()]
    evidencia = {"host": host, "cabeceras": reveladas}
    if obsoletas:
        return Resultado(Estado.NO_CUMPLE, "La web usa software sin soporte de seguridad: " + "; ".join(obsoletas),
                         detalles, evidencia)
    if reveladas:
        return Resultado(Estado.PARCIAL, "La web revela las versiones de su software, lo que facilita buscar "
                         "vulnerabilidades.", detalles, evidencia)
    return Resultado(Estado.CUMPLE, "La web no revela versiones de software en las cabeceras.", [], evidencia)


def _ips(ctx: Contexto, dominio: str) -> dict[str, str]:
    """IP -> nombre, del dominio, www y los subdominios conocidos (si ya se consultaron)."""
    nombres = [dominio, f"www.{dominio}"]
    try:
        # Servidores de correo propios (un Exchange en la oficina es de lo más atacado); los de Microsoft o
        # Google no se miran porque no son del cliente.
        for mx in ctx.resolutor.registros(dominio, "MX"):
            host = mx.split()[-1].rstrip(".").lower()
            if host == dominio or host.endswith("." + dominio):
                nombres.append(host)
    except ErrorDNS:
        pass
    try:
        if ctx.ct is not None:
            nombres += ctx.subdominios(dominio)
    except ErrorFuente:
        pass
    ips: dict[str, str] = {}
    for nombre in list(dict.fromkeys(nombres))[:MAX_HOSTS_EXPOSICION]:
        try:
            for ip in ctx.resolutor.registros(nombre, "A"):
                ips.setdefault(ip, nombre)
        except ErrorDNS:
            continue
    return ips


def comprobar_servicios(ctx: Contexto, dominio: str) -> Resultado:
    if ctx.exposicion is None:
        raise ErrorFuente("No hay fuente de exposición configurada.")
    ips = _ips(ctx, dominio)
    if not ips:
        return Resultado(Estado.NO_EVALUADO, "El dominio no resuelve a ninguna IP.", [])
    riesgos, cves, compartidas = [], set(), 0
    for ip, nombre in ips.items():
        datos = ctx.exposicion.host(ip)
        if not datos:
            continue
        if {"cdn", "cloud"} & set(datos.get("tags") or []):
            compartidas += 1
        for puerto in datos.get("ports") or []:
            if puerto in PUERTOS_DE_RIESGO:
                riesgos.append(f"{nombre} ({ip}): puerto {puerto}, {PUERTOS_DE_RIESGO[puerto]}")
        cves.update(datos.get("vulns") or [])
    detalles = riesgos[:15]
    if cves:
        detalles.append(f"Vulnerabilidades conocidas (CVE) asociadas: {', '.join(sorted(cves)[:15])}"
                        f"{' …' if len(cves) > 15 else ''}")
    detalles.append("Fuente: Shodan InternetDB (datos públicos de la última semana). En alojamiento compartido "
                    "o CDN los servicios pueden ser del proveedor: confirmarlo con el cliente.")
    evidencia = {"ips": list(ips), "puertos_de_riesgo": len(riesgos), "cves": len(cves), "ips_cdn_o_nube": compartidas}
    if riesgos:
        servicios = ("1 servicio delicado expuesto" if len(riesgos) == 1
                     else f"{len(riesgos)} servicios delicados expuestos")
        return Resultado(Estado.NO_CUMPLE, f"Hay {servicios} a internet.", detalles, evidencia)
    if cves:
        vulnerabilidades = ("consta 1 vulnerabilidad conocida" if len(cves) == 1
                            else f"constan {len(cves)} vulnerabilidades conocidas")
        return Resultado(Estado.PARCIAL, f"No hay servicios delicados, pero {vulnerabilidades} en las IP del dominio.",
                         detalles, evidencia)
    return Resultado(Estado.CUMPLE, f"Sin servicios delicados ni vulnerabilidades conocidas en {len(ips)} IP.",
                     detalles[-1:], evidencia)


COMPROBACIONES = {
    "caducidad": comprobar_caducidad,
    "bloqueo_dominio": comprobar_bloqueo,
    "versiones": comprobar_versiones,
    "servicios": comprobar_servicios,
}
