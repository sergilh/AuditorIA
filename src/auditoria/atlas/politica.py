"""Autorización del cliente y reglas por servicio. Sin autorización firmada no se toca nada real."""

from __future__ import annotations

from dataclasses import dataclass, field


class SinAutorizacion(PermissionError):
    pass


@dataclass(frozen=True)
class Autorizacion:
    cliente: str  # dominio o identificador del cliente
    firmante: str
    fecha: str  # AAAA-MM-DD
    alcance: tuple[str, ...]  # hosts permitidos
    metodos: frozenset[str] = frozenset({"lectura"})  # lectura, intrusivo, ...

    def valida(self) -> None:
        if not self.firmante.strip() or not self.fecha or not self.alcance:
            raise SinAutorizacion("La autorización no tiene firmante, fecha o alcance.")


@dataclass(frozen=True)
class ReglaServicio:
    nombre: str
    metodos_permitidos: frozenset[str]  # qué tipos de acción puede pedir el servicio
    necesita_autorizacion: bool = True
    tope_presupuesto_usd: float = 3.0
    hosts_permitidos: frozenset[str] = frozenset()  # destinos externos fijos (proveedores de IA, etc.)
    datos: frozenset[str] = field(default_factory=frozenset)  # claves que puede pedir


def comprobar_autorizacion(auth: Autorizacion | None, regla: ReglaServicio, cliente: str) -> None:
    if not regla.necesita_autorizacion:
        return
    if auth is None:
        raise SinAutorizacion(f"No hay autorización firmada de {cliente}.")
    auth.valida()
    if auth.cliente != cliente:
        raise SinAutorizacion("La autorización es de otro cliente.")


def comprobar_metodo(regla: ReglaServicio, metodo: str, auth: Autorizacion | None) -> None:
    if metodo not in regla.metodos_permitidos:
        raise PermissionError(f"El servicio {regla.nombre} no puede pedir «{metodo}».")
    if metodo != "lectura" and (auth is None or metodo not in auth.metodos):
        raise SinAutorizacion(f"La autorización no cubre «{metodo}».")
