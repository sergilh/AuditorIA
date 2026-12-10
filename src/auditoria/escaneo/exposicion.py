"""Exposición externa: subdominios públicos y subdominios huérfanos.

Los subdominios se obtienen de los registros públicos de transparencia de
certificados (CT), así que solo aparecen los que alguna vez tuvieron un
certificado. No se prueban nombres por fuerza bruta.
"""

from __future__ import annotations

import re

from auditoria.escaneo.contexto import Contexto
from auditoria.escaneo.correo_dns import Resultado
from auditoria.escaneo.resolutor import ErrorDNS
from auditoria.modelos import Estado


def _n(n: int, uno: str, varios: str) -> str:
    return f"{n} {uno if n == 1 else varios}"

MAX_SUBDOMINIOS_REVISADOS = 100

# Nombres que suelen indicar servicios delicados o olvidados.
_NOMBRES_DELICADOS = re.compile(
    r"(^|[.-])(vpn|rdp|remote|remoto|citrix|owa|webmail|admin|panel|cpanel|plesk|phpmyadmin|"
    r"test|testing|dev|desarrollo|staging|pre|preprod|demo|old|antiguo|backup|copia|ftp|sftp|"
    r"intranet|nas|camara|camaras|cam|db|sql|jenkins|gitlab|git)([.-]|$)"
)

# Servicios en los que un CNAME que apunta a un recurso borrado puede ser
# reclamado por un tercero (lista basada en el proyecto can-i-take-over-xyz).
_SERVICIOS_RECLAMABLES = (
    "azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net",
    "blob.core.windows.net", "azureedge.net", "azure-api.net", "azurecontainer.io",
    "s3.amazonaws.com", "s3-website", "elasticbeanstalk.com",
    "herokuapp.com", "herokudns.com", "github.io", "netlify.app", "netlify.com",
    "ghost.io", "myshopify.com", "wordpress.com", "pantheonsite.io", "surge.sh",
    "bitbucket.io", "readme.io", "helpscoutdocs.com", "uservoice.com", "freshdesk.com",
    "zendesk.com", "webflow.io", "unbouncepages.com", "cargocollective.com",
)


def _existe(ctx: Contexto, nombre: str) -> bool:
    try:
        return any(ctx.resolutor.registros(nombre, tipo) for tipo in ("A", "AAAA", "CNAME"))
    except ErrorDNS:
        return True  # ante la duda, se cuenta


def comprobar_subdominios(ctx: Contexto, dominio: str) -> Resultado:
    subdominios = ctx.subdominios(dominio)
    etiqueta = lambda s: s[: -len(dominio) - 1]  # noqa: E731
    candidatos = [s for s in subdominios if _NOMBRES_DELICADOS.search(etiqueta(s))]
    # Los registros de certificados guardan nombres de hace años: solo preocupan los que siguen en el DNS.
    delicados = [s for s in candidatos[:MAX_SUBDOMINIOS_REVISADOS] if _existe(ctx, s)]
    retirados = [s for s in candidatos[:MAX_SUBDOMINIOS_REVISADOS] if s not in delicados]
    evidencia = {"total": len(subdominios), "subdominios": subdominios, "delicados": delicados,
                 "delicados_retirados": retirados}
    if not subdominios:
        return Resultado(Estado.CUMPLE, "No aparecen subdominios en los registros públicos de certificados.",
                         evidencia=evidencia)
    if delicados:
        return Resultado(
            Estado.PARCIAL,
            f"{_n(len(subdominios), 'subdominio público', 'subdominios públicos')}; {len(delicados)} con nombre de servicio delicado.",
            ["Revisar si siguen en uso y si deben estar en internet: " + ", ".join(delicados[:15])
             + (" y más" if len(delicados) > 15 else "")]
            + ([f"{len(retirados)} nombres delicados antiguos ya no están en el DNS."] if retirados else []),
            evidencia,
        )
    return Resultado(Estado.CUMPLE, f"{_n(len(subdominios), 'subdominio público', 'subdominios públicos')}, ninguno con nombre delicado.",
                     ["Confirmar con el cliente que todos están inventariados."], evidencia)


def _apunta_a_reclamable(cname: str) -> bool:
    c = cname.rstrip(".").lower()
    return any(c == s or c.endswith("." + s) or s in c for s in _SERVICIOS_RECLAMABLES)


def comprobar_huerfanos(ctx: Contexto, dominio: str) -> Resultado:
    subdominios = ctx.subdominios(dominio)
    revisados = subdominios[:MAX_SUBDOMINIOS_REVISADOS]
    huerfanos, detalles = [], []
    r = ctx.resolutor
    for sub in revisados:
        for cname in r.registros(sub, "CNAME"):
            destino = cname.rstrip(".").lower()
            if not _apunta_a_reclamable(destino):
                continue
            if not r.registros(destino, "A") and not r.registros(destino, "AAAA"):
                huerfanos.append({"subdominio": sub, "cname": destino})
                detalles.append(f"{sub} apunta a {destino}, que ya no existe.")
    evidencia = {"revisados": len(revisados), "huerfanos": huerfanos}
    if len(subdominios) > MAX_SUBDOMINIOS_REVISADOS:
        detalles.append(f"Solo se han revisado {MAX_SUBDOMINIOS_REVISADOS} de {len(subdominios)} subdominios.")
    detalles.append("Se detectan los CNAME a servicios borrados que ya no resuelven (Azure y similares). En "
                    "GitHub Pages, Heroku o Shopify el nombre puede seguir resolviendo: revisarlos a mano.")
    if huerfanos:
        return Resultado(Estado.NO_CUMPLE,
                         f"{len(huerfanos)} subdominio(s) apuntan a servicios dados de baja y podrían ser suplantados.",
                         detalles + ["Borrar esos registros DNS cuanto antes."], evidencia)
    return Resultado(Estado.CUMPLE, ("Revisado 1 subdominio: no está huérfano." if len(revisados) == 1 else f"Revisados {len(revisados)} subdominios: ninguno huérfano."), detalles, evidencia)


COMPROBACIONES = {
    "subdominios": comprobar_subdominios,
    "huerfanos": comprobar_huerfanos,
}
