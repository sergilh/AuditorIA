"""Móviles con datos de empresa (PRO-12): lo comparten Microsoft 365 y Google Workspace."""

from __future__ import annotations

import re
from datetime import datetime

from auditoria.escaneo.correo_dns import Resultado
from auditoria.modelos import Estado

# Versión principal más antigua con actualizaciones de seguridad a diciembre de 2026. Revisar cada septiembre
# (nueva versión de iOS) y cada vez que Google deje de publicar parches para una versión de Android.
#   iOS/iPadOS: Apple publica parches para la versión actual y la anterior (iOS 27 y 26.7, 14-sep-2026,
#   macrumors.com/2026/09/14/ios-27-bug-fixes).
#   Android: Google dejó de publicar parches para Android 13 en marzo de 2026 (heise.de/-11262704).
SISTEMA_MINIMO = {"ios": 26, "ipados": 26, "android": 14}


def _major(version: str | None) -> int | None:
    m = re.search(r"(\d+)", str(version or ""))
    return int(m.group(1)) if m else None


def sin_soporte(sistema: str | None, version: str | None) -> bool | None:
    minimo = SISTEMA_MINIMO.get(str(sistema or "").lower())
    major = _major(version)
    if minimo is None or major is None:
        return None
    return major < minimo


def evaluar_moviles(moviles: list[dict], proteccion: list[str], plataforma: str, ahora: datetime,
                    nota: str | None = None) -> Resultado | None:
    """moviles: dicts con nombre, sistema, version, gestionado y, si se saben, con_codigo, cifrado, comprometido.
    proteccion: políticas que protegen los datos de empresa en el móvil (gestión o protección de apps)."""
    if not moviles and not proteccion:
        return None  # sin móviles visibles no se puede concluir: pueden usar el correo sin registrarse
    obsoletos, sin_codigo, sin_cifrar, comprometidos, sin_gestion = [], [], [], [], []
    for m in moviles:
        nombre = f"{m.get('nombre') or '?'} ({m.get('sistema')} {m.get('version') or ''})".replace(" )", ")")
        if sin_soporte(m.get("sistema"), m.get("version")):
            obsoletos.append(nombre)
        if m.get("con_codigo") is False:
            sin_codigo.append(nombre)
        if m.get("cifrado") is False:
            sin_cifrar.append(nombre)
        if m.get("comprometido"):
            comprometidos.append(nombre)
        if not m.get("gestionado"):
            sin_gestion.append(nombre)
    detalles = ([f"Marcado como comprometido (root o jailbreak): {x}" for x in comprometidos] +
                [f"Sistema sin actualizaciones de seguridad: {x}" for x in obsoletos] +
                [f"Sin código de bloqueo: {x}" for x in sin_codigo] +
                [f"Sin cifrar: {x}" for x in sin_cifrar])
    if proteccion:
        detalles.append("Protección de los datos de empresa en el móvil: " + ", ".join(proteccion))
    elif sin_gestion:
        detalles.append(f"Sin gestión ni protección de aplicaciones (no se pueden borrar los datos de empresa si se "
                        f"pierde): {', '.join(sin_gestion[:15])}")
    if nota:
        detalles.append(nota)
    evidencia = {"moviles": len(moviles), "sin_soporte": len(obsoletos), "sin_codigo": len(sin_codigo),
                 "sin_cifrar": len(sin_cifrar), "comprometidos": len(comprometidos),
                 "sin_gestion": len(sin_gestion), "proteccion": proteccion, "plataforma": plataforma}
    n = len(moviles)
    malos = len(set(obsoletos + sin_codigo + sin_cifrar + comprometidos))
    if malos:
        return Resultado(Estado.NO_CUMPLE, f"{malos} de {n} {'móvil' if n == 1 else 'móviles'} con datos de la "
                         "empresa sin código, sin cifrar, con un sistema sin soporte o comprometidos.",
                         detalles, evidencia)
    if sin_gestion and not proteccion:
        return Resultado(Estado.PARCIAL, f"{len(sin_gestion)} de {n} {'móvil' if n == 1 else 'móviles'} con datos "
                         "de la empresa sin gestión ni protección de aplicaciones.", detalles, evidencia)
    resumen = (f"{'El único móvil' if n == 1 else f'Los {n} móviles'} con datos de la empresa "
               f"{'está protegido' if n == 1 else 'están protegidos'}." if n else
               "Hay protección de los datos de empresa en los móviles.")
    return Resultado(Estado.CUMPLE, resumen, detalles, evidencia)
