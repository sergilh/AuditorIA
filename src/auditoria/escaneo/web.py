"""Comprobaciones de la web pública: HTTPS, certificado y cabeceras de seguridad.

Hace lo mismo que un navegador al visitar la portada: una petición GET a / por
HTTP y por HTTPS, sin seguir enlaces ni probar rutas.
"""

from __future__ import annotations

import re

from auditoria.escaneo.contexto import Contexto, ErrorFuente, RespuestaHTTP
from auditoria.escaneo.correo_dns import Resultado
from auditoria.modelos import Estado

HSTS_MINIMO = 15_552_000  # 180 días, el mínimo habitual (OWASP)
DIAS_AVISO_CERTIFICADO = 15


def _web(ctx: Contexto):
    if ctx.web is None:
        raise ErrorFuente("No hay cliente web configurado.")
    return ctx.web


def _host_web(ctx: Contexto, dominio: str) -> tuple[str, RespuestaHTTP]:
    """Primer host que responde por HTTPS: el dominio raíz o www."""
    ultimo_error = None
    for host in (dominio, f"www.{dominio}"):
        try:
            return host, _web(ctx).obtener(f"https://{host}/")
        except ErrorFuente as exc:
            ultimo_error = exc
    raise ErrorFuente(f"La web no responde por HTTPS ni en {dominio} ni en www.{dominio}: {ultimo_error}")


def comprobar_https(ctx: Contexto, dominio: str) -> Resultado:
    _web(ctx)  # sin cliente web, el control queda sin evaluar
    try:
        host, _ = _host_web(ctx, dominio)
    except ErrorFuente as exc:
        try:
            _web(ctx).obtener(f"http://{dominio}/")
        except ErrorFuente:
            return Resultado(Estado.NO_APLICA, "El dominio no tiene web pública.", [str(exc)])
        return Resultado(Estado.NO_CUMPLE, "La web solo responde por HTTP, sin cifrar.")
    evidencia = {"host": host}
    try:
        http = _web(ctx).obtener(f"http://{host}/")
    except ErrorFuente:
        return Resultado(Estado.CUMPLE, f"La web responde por HTTPS en {host} y no acepta HTTP.", evidencia=evidencia)
    destino = http.cabecera("location") or ""
    evidencia.update({"http_estado": http.estado, "http_redirige_a": destino})
    if 300 <= http.estado < 400 and destino.lower().startswith("https://"):
        return Resultado(Estado.CUMPLE, f"HTTPS en {host} y HTTP redirige a HTTPS.", evidencia=evidencia)
    return Resultado(Estado.PARCIAL, f"HTTPS disponible en {host}, pero HTTP no redirige a HTTPS.", evidencia=evidencia)


def comprobar_certificado(ctx: Contexto, dominio: str) -> Resultado:
    _web(ctx)  # sin cliente web, el control queda sin evaluar
    try:
        host, _ = _host_web(ctx, dominio)
    except ErrorFuente as exc:
        return Resultado(Estado.NO_APLICA, "No hay web por HTTPS que comprobar.", [str(exc)])
    cert = _web(ctx).certificado(host)
    evidencia = {"host": host, "dias_restantes": cert.dias_restantes, "emisor": cert.emisor}
    if not cert.valido:
        return Resultado(Estado.NO_CUMPLE, f"El certificado de {host} no es válido.", [cert.error or ""], evidencia)
    if cert.dias_restantes is not None and cert.dias_restantes < DIAS_AVISO_CERTIFICADO:
        return Resultado(Estado.PARCIAL, f"El certificado de {host} caduca en {cert.dias_restantes} días.",
                         ["Conviene renovarlo de forma automática."], evidencia)
    return Resultado(Estado.CUMPLE, f"Certificado válido en {host} ({cert.dias_restantes} días restantes).",
                     evidencia=evidencia)


def comprobar_cabeceras(ctx: Contexto, dominio: str) -> Resultado:
    _web(ctx)  # sin cliente web, el control queda sin evaluar
    try:
        host, resp = _host_web(ctx, dominio)
    except ErrorFuente as exc:
        return Resultado(Estado.NO_APLICA, "No hay web por HTTPS que comprobar.", [str(exc)])
    presentes, faltan, detalles = [], [], []

    hsts = resp.cabecera("strict-transport-security") or ""
    m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
    if m and int(m.group(1)) >= HSTS_MINIMO:
        presentes.append("HSTS")
    else:
        faltan.append("HSTS (Strict-Transport-Security con max-age de al menos 180 días)")

    if (resp.cabecera("x-content-type-options") or "").strip().lower() == "nosniff":
        presentes.append("X-Content-Type-Options")
    else:
        faltan.append("X-Content-Type-Options: nosniff")

    csp = resp.cabecera("content-security-policy") or ""
    if "frame-ancestors" in csp.lower() or resp.cabecera("x-frame-options"):
        presentes.append("protección contra incrustación (frame-ancestors o X-Frame-Options)")
    else:
        faltan.append("Content-Security-Policy con frame-ancestors, o X-Frame-Options")

    if resp.cabecera("referrer-policy"):
        presentes.append("Referrer-Policy")
    else:
        faltan.append("Referrer-Policy")

    for nombre in ("server", "x-powered-by"):
        valor = resp.cabecera(nombre)
        if valor and re.search(r"\d", valor):
            detalles.append(f"La cabecera {nombre} revela versión: {valor!r}. Conviene ocultarla.")

    for galleta in (resp.cabecera("set-cookie") or "").split("\n"):
        nombre = galleta.split("=", 1)[0].strip()
        if nombre and re.search(r"sess|auth|token|login|^jsessionid|^asp\.net", nombre, re.I):
            sin = [f for f in ("Secure", "HttpOnly") if not re.search(rf";\s*{f}\b", galleta, re.I)]
            if sin:
                detalles.append(f"La cookie de sesión {nombre} no lleva {' ni '.join(sin)}.")
    evidencia = {"host": host, "presentes": presentes, "faltan": faltan}
    detalles = [f"Falta: {f}" for f in faltan] + detalles
    if not faltan:
        return Resultado(Estado.CUMPLE, "La web tiene las cabeceras de seguridad básicas.", detalles, evidencia)
    if "HSTS" in presentes or len(presentes) >= 2:
        return Resultado(Estado.PARCIAL, f"Faltan {len(faltan)} de 4 cabeceras de seguridad básicas.", detalles, evidencia)
    return Resultado(Estado.NO_CUMPLE, "La web no tiene casi ninguna cabecera de seguridad.", detalles, evidencia)


def comprobar_tls(ctx: Contexto, dominio: str) -> Resultado:
    _web(ctx)  # sin cliente web, el control queda sin evaluar
    try:
        host, _ = _host_web(ctx, dominio)
    except ErrorFuente as exc:
        return Resultado(Estado.NO_APLICA, "No hay web por HTTPS que comprobar.", [str(exc)])
    probar = getattr(_web(ctx), "protocolos_antiguos", None)
    antiguos = probar(host) if probar else None
    if antiguos is None:
        return Resultado(Estado.NO_EVALUADO, "No se han podido probar las versiones antiguas de TLS desde este "
                         "equipo.", ["Probarlo con una herramienta externa (por ejemplo, SSL Labs)."], {"host": host})
    evidencia = {"host": host, "acepta": antiguos}
    if antiguos:
        return Resultado(Estado.NO_CUMPLE, f"La web acepta {' y '.join(antiguos)}, versiones de cifrado retiradas "
                         "(RFC 8996).", ["Dejar solo TLS 1.2 y 1.3 en el servidor o en el panel del alojamiento."],
                         evidencia)
    return Resultado(Estado.CUMPLE, "La web no acepta TLS 1.0 ni 1.1.", [], evidencia)


COMPROBACIONES = {
    "https": comprobar_https,
    "certificado": comprobar_certificado,
    "cabeceras": comprobar_cabeceras,
    "tls": comprobar_tls,
}
