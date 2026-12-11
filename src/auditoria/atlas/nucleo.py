"""ATLAS: el orquestador. Es el único punto por el que una orden llega a un servicio.

Orden de comprobaciones (cada una puede parar la ejecución):
1. El servicio existe y está registrado.
2. El cliente tiene autorización firmada que cubre el servicio y el método pedido.
3. El presupuesto tiene margen.
4. Cada paso intrusivo tiene una aprobación humana, y se consume.
5. Cada salida pasa el filtro de secretos y de otros clientes antes de guardarse.
Todo queda anotado en el registro de accesos (cadena sellada).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from auditoria import registro
from auditoria.atlas import politica, salida
from auditoria.atlas.aprobaciones import Aprobaciones
from auditoria.atlas.presupuesto import Presupuesto
from auditoria.atlas.red import comprobar as comprobar_destino
from auditoria.atlas.secretos import Secretos
from auditoria.atlas.zonas import Zona


class ServicioNoRegistrado(LookupError):
    pass


@dataclass
class Orden:
    servicio: str
    cliente: str
    metodo: str  # lectura, intrusivo...
    parametros: dict = field(default_factory=dict)


@dataclass
class Contexto:
    """Lo único que un servicio recibe de ATLAS. No tiene claves ni acceso a otros clientes."""

    cliente: str
    presupuesto: Presupuesto
    secretos: Secretos
    _servicio: str
    _destinos: frozenset[str]
    _aprobaciones: Aprobaciones
    _carpeta: Path

    def clave(self, nombre: str) -> str:
        return self.secretos.obtener(self._servicio, nombre)

    def destino(self, url: str) -> str:
        return comprobar_destino(url, self._destinos)

    def pedir_aprobacion(self, paso: str) -> None:
        """Consume la aprobación de una acción intrusiva. Lanza si una persona no la ha dado."""
        self._aprobaciones.consumir(paso)
        registro.registrar(self._carpeta, f"atlas: aprobado {paso}", self.cliente, self._servicio)

    def gastar(self, usd: float) -> None:
        self.presupuesto.cargar(usd)


class Servicio(Protocol):
    nombre: str
    regla: politica.ReglaServicio

    def ejecutar(self, orden: Orden, ctx: Contexto) -> dict: ...


@dataclass
class Atlas:
    carpeta: Path
    secretos: Secretos = field(default_factory=Secretos)
    _servicios: dict[str, Servicio] = field(default_factory=dict)
    _autorizaciones: dict[str, politica.Autorizacion] = field(default_factory=dict)
    _aprobaciones: Aprobaciones = field(default_factory=Aprobaciones)

    def registrar(self, servicio: Servicio) -> None:
        if servicio.nombre in self._servicios:
            raise ValueError(f"Ya hay un servicio llamado {servicio.nombre}.")
        self.secretos.declarar(servicio.nombre, servicio.regla.datos)
        self._servicios[servicio.nombre] = servicio

    def autorizar(self, auth: politica.Autorizacion) -> None:
        auth.valida()
        self._autorizaciones[auth.cliente] = auth

    def aprobar(self, paso: str, revisor: str) -> None:
        self._aprobaciones.conceder(paso, revisor)

    def ejecutar(self, orden: Orden) -> dict:
        servicio = self._servicios.get(orden.servicio)
        if servicio is None:
            raise ServicioNoRegistrado(f"No hay ningún servicio llamado «{orden.servicio}».")
        regla = servicio.regla
        auth = self._autorizaciones.get(orden.cliente)
        politica.comprobar_autorizacion(auth, regla, orden.cliente)
        politica.comprobar_metodo(regla, orden.metodo, auth)
        ctx = Contexto(cliente=orden.cliente, presupuesto=Presupuesto(regla.tope_presupuesto_usd),
                       secretos=self.secretos, _servicio=regla.nombre, _destinos=regla.hosts_permitidos,
                       _aprobaciones=self._aprobaciones, _carpeta=self.carpeta)
        registro.registrar(self.carpeta, f"atlas: inicio {regla.nombre} ({orden.metodo})", orden.cliente)
        try:
            resultado = servicio.ejecutar(orden, ctx)
        except Exception as exc:
            registro.registrar(self.carpeta, f"atlas: error en {regla.nombre}", orden.cliente,
                               type(exc).__name__)
            raise
        registro.registrar(self.carpeta, f"atlas: fin {regla.nombre}", orden.cliente,
                           f"gasto {ctx.presupuesto.gastado:.2f} $")
        return resultado

    def entregar(self, cliente: str, texto: str, otros_clientes=()) -> str:
        """Único camino para sacar texto al cliente: pasa el filtro de salida y queda anotado."""
        seguro = salida.exigir(texto, cliente, otros_clientes)
        registro.registrar(self.carpeta, "atlas: salida entregada", cliente)
        return seguro


__all__ = ["Atlas", "Orden", "Contexto", "Servicio", "ServicioNoRegistrado", "Zona"]
