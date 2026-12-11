"""Zonas de datos y el único flujo permitido entre ellas.

Z0 pública: nada del cliente. Z1 entrada: datos brutos, cifrados. Z2 análisis: datos seudonimizados, los únicos
que pueden llegar a un modelo de IA. Z3 salida: hallazgos e informes aprobados por una persona.
Un dato solo sube de zona por un paso que lo transforma o lo aprueba. Ningún atajo.
"""

from __future__ import annotations

from enum import IntEnum


class Zona(IntEnum):
    PUBLICA = 0
    ENTRADA = 1
    ANALISIS = 2
    SALIDA = 3


# (origen, destino) → paso obligatorio
_PASOS: dict[tuple[Zona, Zona], str] = {
    (Zona.ENTRADA, Zona.ANALISIS): "seudonimizar",
    (Zona.ANALISIS, Zona.SALIDA): "aprobar",
    (Zona.PUBLICA, Zona.ENTRADA): "validar",
}


class FlujoNoPermitido(PermissionError):
    pass


def paso_para(origen: Zona, destino: Zona) -> str:
    """Devuelve el paso que hay que cumplir para pasar de una zona a otra, o lanza si no está permitido."""
    if origen == destino:
        return "ninguno"
    if (origen, destino) not in _PASOS:
        raise FlujoNoPermitido(f"Flujo no permitido de {origen.name} a {destino.name}.")
    return _PASOS[(origen, destino)]


def puede_llegar_a_modelo(zona: Zona, seudonimizado: bool) -> bool:
    """Solo Z2 (seudonimizado) puede salir hacia un proveedor de IA. Z1 nunca, aunque esté cifrado."""
    return zona == Zona.ANALISIS and seudonimizado
