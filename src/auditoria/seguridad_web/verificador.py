"""Verificador independiente: repite cada hallazgo con una petición nueva y descarta lo que no se repite.

Es la fase «demostrar» de los pentest con IA, pero sin explotar nada: se vuelve a pedir el mismo recurso (con
un parámetro para saltarse cachés) y se comprueba que sigue ahí. Lo que no se puede repetir automáticamente
queda sin confirmar y lo decide el consultor en la revisión humana.
"""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timezone

from auditoria.escaneo import web as web_base
from auditoria.escaneo.contexto import Contexto
from auditoria.seguridad_web.alcance import Parado
from auditoria.seguridad_web.comprobaciones import ContextoWeb
from auditoria.seguridad_web.modelos import EstadoRevision, HallazgoWeb, Revision

REVISOR = "verificador automático"


def _sin_cache(url: str) -> str:
    return url + ("&" if "?" in url else "?") + f"_v={secrets.token_hex(4)}"


def _repetir_prueba(ctx: ContextoWeb, h: HallazgoWeb) -> tuple[bool, str]:
    p = h.prueba
    resp = ctx.obtener(_sin_cache(p.url))
    if resp is None:
        return False, "La segunda petición no obtuvo respuesta."
    if resp.estado not in p.estados:
        return False, f"La segunda petición devolvió {resp.estado}."
    if p.binario:
        tipo = (resp.cabecera("content-type") or "").lower()
        if "html" in tipo:
            return False, "La segunda vez devolvió una página HTML, no el fichero."
        return True, f"Repetido: {resp.estado} {tipo}."
    texto = (resp.cabecera(p.cabecera) or "") if p.cabecera else (resp.cuerpo or "")
    if p.patron and not re.search(p.patron, texto):
        return False, "La segunda petición no muestra lo mismo."
    if not p.cabecera and not ctx.parece_real(resp):
        return False, "La web responde igual a cualquier dirección (falso positivo)."
    return True, f"Repetido con una petición independiente ({resp.estado})."


def _repetir_base(ctx: ContextoWeb, h: HallazgoWeb) -> tuple[bool, str]:
    nombre = h.evidencia.get("repetir")
    res = web_base.COMPROBACIONES[nombre](Contexto(resolutor=ctx.resolutor, web=ctx.cliente), ctx.dominio)
    if res.estado.value == h.evidencia.get("estado"):
        return True, "Repetida la comprobación con el mismo resultado."
    return False, f"La segunda comprobación dio {res.estado.value}."


def _repetir_control(ctx: ContextoWeb, h: HallazgoWeb) -> tuple[bool, str]:
    from auditoria.catalogo import cargar_catalogo
    from auditoria.seguridad_web.superficie import evaluar_control

    if ctx.escaneo is None:
        return True, "Comprobación de fuentes públicas."
    control = cargar_catalogo()[h.evidencia["repetir_control"]]
    res = evaluar_control(ctx.escaneo, ctx.dominio, control)
    if res is not None and res.estado.value == h.evidencia.get("estado"):
        return True, "Repetida la comprobación con el mismo resultado."
    return False, "La segunda comprobación no dio lo mismo."


def verificar(ctx: ContextoWeb, hallazgos: list[HallazgoWeb]) -> str:
    """Marca confirmado/no confirmado. Devuelve el motivo si se para a mitad."""
    ahora = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for h in hallazgos:
        if h.motor != "auditoria" or h.confirmado is not None:
            continue
        try:
            if h.prueba:
                ok, motivo = _repetir_prueba(ctx, h)
            elif h.evidencia.get("repetir"):
                ok, motivo = _repetir_base(ctx, h)
            elif h.evidencia.get("repetir_control"):
                ok, motivo = _repetir_control(ctx, h)
            else:
                continue  # sin forma automática de repetirlo: lo confirma el consultor
        except Parado as exc:
            return str(exc)
        h.confirmado, h.confirmacion = ok, motivo
        if not ok and h.revision.estado == EstadoRevision.PENDIENTE:
            h.revision = Revision(estado=EstadoRevision.DESCARTADO, revisor=REVISOR, fecha=ahora,
                                  nota=f"No se ha podido repetir: {motivo}")
    return ""
