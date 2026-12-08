"""Fuentes de datos que usan las comprobaciones, agrupadas para poder sustituirlas en pruebas."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from auditoria.escaneo.resolutor import Resolutor


class ErrorFuente(RuntimeError):
    """Una fuente externa (web, registros de certificados) no respondió."""


@dataclass
class RespuestaHTTP:
    estado: int
    cabeceras: dict[str, str]  # nombres en minúsculas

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


class FuenteCT(Protocol):
    def nombres(self, dominio: str) -> list[str]:
        """Nombres de host vistos en los registros públicos de transparencia de certificados."""


@dataclass
class Contexto:
    resolutor: Resolutor
    web: ClienteWeb | None = None
    ct: FuenteCT | None = None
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
