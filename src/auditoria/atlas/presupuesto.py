"""Tope de gasto en IA por ejecución. Al llegar al tope, se corta: no hay reintentos automáticos."""

from __future__ import annotations


class PresupuestoAgotado(RuntimeError):
    pass


class Presupuesto:
    def __init__(self, tope_usd: float):
        if tope_usd <= 0 or tope_usd > 50:
            raise ValueError("El tope tiene que estar entre 0 y 50 dólares por ejecución.")
        self.tope = tope_usd
        self.gastado = 0.0

    def cargar(self, usd: float) -> None:
        if usd < 0:
            raise ValueError("El gasto no puede ser negativo.")
        if self.gastado + usd > self.tope:
            raise PresupuestoAgotado(f"Se ha alcanzado el tope de {self.tope:.2f} $ para esta ejecución.")
        self.gastado += usd

    @property
    def restante(self) -> float:
        return max(0.0, self.tope - self.gastado)
