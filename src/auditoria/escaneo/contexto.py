"""Fuentes de datos que usan las comprobaciones, agrupadas para poder sustituirlas en pruebas."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol

from auditoria.escaneo.resolutor import Resolutor


class ErrorFuente(RuntimeError):
    """Una fuente externa (web, registros de certificados) no respondió."""


@dataclass
class RespuestaHTTP:
    estado: int
    cabeceras: dict[str, str]  # nombres en minúsculas
    cuerpo: str = ""  # HTML de la página (recortado), para las comprobaciones legales de la web

    def cabecera(self, nombre: str) -> str | None:
        return self.cabeceras.get(nombre.lower())


@dataclass
class Certificado:
    valido: bool
    dias_restantes: int | None = None
    emisor: str | None = None
    error: str | None = None


class ClienteWeb(Protocol):
    def obtener(self, url: str) -> RespuestaHTTP:
        """GET sin seguir redirecciones. Lanza ErrorFuente si no hay conexión."""

    def certificado(self, host: str) -> Certificado:
        """Certificado TLS del puerto 443. Lanza ErrorFuente si no hay conexión."""

    def protocolos_antiguos(self, host: str) -> list[str] | None:
        """Versiones obsoletas de TLS (1.0, 1.1) que acepta el puerto 443; None si no se pueden probar desde aquí."""


class FuenteCT(Protocol):
    def nombres(self, dominio: str) -> list[str]:
        """Nombres de host vistos en los registros públicos de transparencia de certificados."""


class FuenteRDAP(Protocol):
    def caducidad(self, dominio: str) -> datetime | None:
        """Fecha de caducidad del registro del dominio, o None si el registro no la publica. Lanza ErrorFuente."""

    def estados(self, dominio: str) -> list[str] | None:
        """Estados EPP del dominio («client transfer prohibited»...), o None si el registro no publica RDAP."""


class FuenteExposicion(Protocol):
    def host(self, ip: str) -> dict | None:
        """Datos públicos ya recogidos por terceros sobre una IP (puertos, CPE, CVE), o None si no hay."""


@dataclass
class Contexto:
    resolutor: Resolutor
    web: ClienteWeb | None = None
    ct: FuenteCT | None = None
    rdap: FuenteRDAP | None = None
    exposicion: FuenteExposicion | None = None
    _subdominios: list[str] | None = field(default=None, repr=False)

    def subdominios(self, dominio: str) -> list[str]:
        """Subdominios del dominio según CT, sin comodines ni duplicados. Se consulta una sola vez."""
        if self._subdominios is None:
            if self.ct is None:
                raise ErrorFuente("No hay fuente de transparencia de certificados configurada.")
            encontrados = set()
            for nombre in self.ct.nombres(dominio):
                n = nombre.strip().lower().rstrip(".")
                if n.startswith("*."):
                    n = n[2:]
                if "@" in n or " " in n:
                    continue
                if n.endswith("." + dominio):
                    encontrados.add(n)
            self._subdominios = sorted(encontrados)
        return self._subdominios
