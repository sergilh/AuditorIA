"""Lista blanca de destinos de red. Cada servicio solo puede hablar con los hosts que ATLAS le concede:
los dos proveedores de IA para los agentes, y los dominios autorizados del cliente para las pruebas."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

PROVEEDORES_IA = frozenset({"api.anthropic.com", "api.openai.com"})


class DestinoNoPermitido(PermissionError):
    pass


def _es_direccion_interna(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return host.lower() in ("localhost",) or host.lower().endswith((".local", ".internal"))
    return not ip.is_global


def comprobar(url: str, permitidos: frozenset[str]) -> str:
    partes = urlsplit(url)
    host = (partes.hostname or "").lower()
    if partes.scheme != "https" and host not in ("localhost",):
        raise DestinoNoPermitido("Solo se permite HTTPS.")
    if not host or _es_direccion_interna(host):
        raise DestinoNoPermitido(f"Destino interno o no válido: {host or '(vacío)'}.")
    if host not in permitidos:
        raise DestinoNoPermitido(f"El destino {host} no está en la lista de este servicio.")
    return host
