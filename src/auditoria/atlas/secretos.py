"""Claves para los servicios. Cada servicio solo ve las claves que tiene declaradas, y cada entrega queda anotada.

Hoy se leen de variables de entorno del proceso. En producción, esta misma interfaz apunta a un gestor de
secretos de la UE: el código de los servicios no cambia.
"""

from __future__ import annotations

import os
from typing import Callable


class SecretoNoDeclarado(PermissionError):
    pass


class Secretos:
    def __init__(self, lector: Callable[[str], str | None] | None = None,
                 anotar: Callable[[str, str], None] | None = None):
        self._leer = lector or os.environ.get
        self._anotar = anotar or (lambda _servicio, _nombre: None)
        self._declarados: dict[str, frozenset[str]] = {}

    def declarar(self, servicio: str, nombres: frozenset[str]) -> None:
        self._declarados[servicio] = frozenset(nombres)

    def obtener(self, servicio: str, nombre: str) -> str:
        if nombre not in self._declarados.get(servicio, frozenset()):
            raise SecretoNoDeclarado(f"El servicio {servicio} no tiene declarada la clave {nombre}.")
        valor = self._leer(nombre)
        if not valor:
            raise KeyError(f"Falta la clave {nombre} en el gestor de secretos.")
        self._anotar(servicio, nombre)
        return valor

    def __repr__(self) -> str:  # nunca mostrar valores
        return f"Secretos({sorted(self._declarados)})"
