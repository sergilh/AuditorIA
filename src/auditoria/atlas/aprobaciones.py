"""Aprobación humana para acciones intrusivas. Una acción aprobada vale una vez y queda registrada."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone


class SinAprobacion(PermissionError):
    pass


@dataclass
class Aprobacion:
    paso: str
    revisor: str
    fecha: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    usada: bool = False


class Aprobaciones:
    def __init__(self) -> None:
        self._pendientes: dict[str, Aprobacion] = {}

    def conceder(self, paso: str, revisor: str) -> None:
        if not revisor.strip():
            raise ValueError("Hace falta el nombre de quien aprueba.")
        self._pendientes[paso] = Aprobacion(paso=paso, revisor=revisor.strip())

    def consumir(self, paso: str) -> Aprobacion:
        a = self._pendientes.get(paso)
        if a is None or a.usada:
            raise SinAprobacion(f"Falta la aprobación de «{paso}».")
        a.usada = True
        return a
