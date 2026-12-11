"""Superficie externa (lo que vigila Aikido fuera de la web) y obligaciones legales de la web.

Reutiliza las comprobaciones pasivas del diagnóstico: correo (SPF, DKIM, DMARC, MTA-STS), DNS (DNSSEC, CAA,
caducidad y bloqueo del dominio), subdominios huérfanos, servicios delicados abiertos (solo con fuente de
exposición de pago) y la parte legal de la web (aviso legal, privacidad y cookies: LSSI y RGPD). Las visitas a
la web pasan por el cliente prudente, así que respetan alcance, ritmo y parada.
"""

from __future__ import annotations

from auditoria.escaneo.contexto import Contexto, ErrorFuente
from auditoria.escaneo.orquestador import COMPROBACIONES, severidad_para
from auditoria.escaneo.resolutor import ErrorDNS
from auditoria.modelos import Control, Estado
from auditoria.seguridad_web.comprobaciones import ContextoWeb, hallazgo
from auditoria.seguridad_web.modelos import HallazgoWeb

CONTROLES = ("COR-01", "COR-02", "COR-03", "COR-04", "DNS-02", "DNS-03", "DNS-04", "DNS-05", "EXT-02", "EXT-03",
             "LEG-01", "LEG-02", "LEG-03", "WEB-04")


def _referencias(c: Control) -> list[str]:
    r = c.referencias
    return ([f"NIS2 {x}" for x in r.nis2] + [f"RGPD {x}" for x in r.rgpd] + [f"ENS {x}" for x in r.ens]
            + [x.upper() for x in r.leyes])[:6]


def evaluar_control(escaneo: Contexto, dominio: str, c: Control):
    try:
        return COMPROBACIONES[c.comprobacion](escaneo, dominio)
    except (ErrorDNS, ErrorFuente):
        return None


def superficie(ctx: ContextoWeb, catalogo: dict[str, Control], escaneo: Contexto) -> list[HallazgoWeb]:
    salida = []
    for cid in CONTROLES:
        c = catalogo.get(cid)
        if c is None or not c.comprobacion:
            continue
        if cid == "EXT-03" and escaneo.exposicion is None:
            continue
        res = evaluar_control(escaneo, ctx.dominio, c)
        if res is None or res.estado not in (Estado.NO_CUMPLE, Estado.PARCIAL):
            continue
        salida.append(hallazgo(
            f"control-{cid}", ctx.dominio, titulo=c.titulo + (" (a medias)" if res.estado == Estado.PARCIAL else ""),
            severidad=severidad_para(c, res.estado), url=ctx.base + "/" if c.area in ("legal", "web") else "",
            descripcion=res.resumen + (" " + " ".join(res.detalles[:3]) if res.detalles else ""),
            evidencia={**{k: v for k, v in res.evidencia.items() if not isinstance(v, (dict, list)) or len(str(v)) < 300},
                       "repetir_control": cid, "estado": res.estado.value},
            arreglo=c.recomendacion, referencias=_referencias(c)))
    return salida
