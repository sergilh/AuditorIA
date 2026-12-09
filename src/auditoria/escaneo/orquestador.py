"""Ejecuta las comprobaciones automáticas del catálogo y las convierte en hallazgos."""

from __future__ import annotations

from collections.abc import Callable

from auditoria.escaneo import correo_dns, exposicion, legal_web, publicas, web
from auditoria.escaneo.contexto import Contexto, ErrorFuente
from auditoria.escaneo.correo_dns import Resultado, normalizar_dominio
from auditoria.escaneo.resolutor import ErrorDNS
from auditoria.modelos import Control, Estado, Hallazgo, Respaldo, Severidad

COMPROBACIONES: dict[str, Callable[[Contexto, str], Resultado]] = {
    **{k: (lambda ctx, d, f=f: f(ctx.resolutor, d)) for k, f in correo_dns.COMPROBACIONES.items()},
    **web.COMPROBACIONES,
    **legal_web.COMPROBACIONES,
    **exposicion.COMPROBACIONES,
    **publicas.COMPROBACIONES,
}

_BAJAR = {Severidad.CRITICA: Severidad.ALTA, Severidad.ALTA: Severidad.MEDIA,
          Severidad.MEDIA: Severidad.BAJA, Severidad.BAJA: Severidad.BAJA}


def severidad_para(control: Control, estado: Estado) -> Severidad:
    """Un incumplimiento hereda la severidad del control; un parcial, un nivel menos."""
    if estado == Estado.NO_CUMPLE:
        return control.severidad_si_falla
    if estado == Estado.PARCIAL:
        return _BAJAR[control.severidad_si_falla]
    return Severidad.BAJA


def escanear_dominio(dominio: str, ctx: Contexto, catalogo: dict[str, Control]) -> list[Hallazgo]:
    """Ejecuta todas las comprobaciones automáticas del catálogo contra el dominio."""
    dominio = normalizar_dominio(dominio)
    hallazgos = []
    for control in catalogo.values():
        if not control.comprobacion:
            continue
        funcion = COMPROBACIONES.get(control.comprobacion)
        if funcion is None:
            raise KeyError(f"{control.id}: comprobación desconocida {control.comprobacion!r}")
        try:
            res = funcion(ctx, dominio)
        except ErrorDNS as exc:
            res = Resultado(Estado.NO_EVALUADO, "No se pudo completar la consulta DNS.", [str(exc)])
        except ErrorFuente as exc:
            res = Resultado(Estado.NO_EVALUADO, "No se pudo consultar la fuente externa.", [str(exc)])
        hallazgos.append(Hallazgo(
            control_id=control.id,
            estado=res.estado,
            respaldo=Respaldo.VERIFICADO,
            severidad=severidad_para(control, res.estado),
            resumen=res.resumen,
            detalles=res.detalles,
            evidencia={"dominio": dominio, **res.evidencia},
        ))
    return hallazgos
