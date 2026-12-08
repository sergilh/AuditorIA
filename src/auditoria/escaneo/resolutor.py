"""Acceso a DNS detrás de una interfaz pequeña, para poder probarlo sin red."""

from __future__ import annotations

from typing import Protocol

import dns.exception
import dns.resolver


class Resolutor(Protocol):
    def txt(self, nombre: str) -> list[str]:
        """Registros TXT del nombre, cada uno con sus fragmentos ya unidos. Lista vacía si no hay."""

    def registros(self, nombre: str, tipo: str) -> list[str]:
        """Registros de otro tipo (MX, DS, CAA...) en formato texto. Lista vacía si no hay."""


class ErrorDNS(RuntimeError):
    """Fallo de resolución que no significa "no existe" (tiempo agotado, servidor caído)."""


class ResolutorDNS:
    """Implementación real con dnspython."""

    def __init__(self, tiempo_limite: float = 5.0, servidores: list[str] | None = None):
        self._r = dns.resolver.Resolver()
        self._r.lifetime = tiempo_limite
        if servidores:
            self._r.nameservers = servidores

    def _consultar(self, nombre: str, tipo: str):
        try:
            return self._r.resolve(nombre, tipo)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except (dns.resolver.NoNameservers, dns.exception.Timeout) as exc:
            raise ErrorDNS(f"No se pudo consultar {tipo} {nombre}: {exc}") from exc

    def txt(self, nombre: str) -> list[str]:
        resultado = []
        for rr in self._consultar(nombre, "TXT"):
            resultado.append(b"".join(rr.strings).decode("utf-8", errors="replace"))
        return resultado

    def registros(self, nombre: str, tipo: str) -> list[str]:
        return [rr.to_text() for rr in self._consultar(nombre, tipo)]
