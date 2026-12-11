"""Salvaguardas de la revisión web, impuestas por el código y no por la IA.

- Alcance: solo el dominio autorizado, www y los subdominios que figuren en la autorización firmada.
- Verificación del dominio: un registro TXT en _auditoria.DOMINIO demuestra que quien firma controla el dominio.
- Ritmo y tope: pocas peticiones por segundo y un máximo por revisión, para no molestar a la web.
- Botón de parada: `seguridad-web parar DOMINIO` (desde otra ventana) o Ctrl+C detienen todo al momento.
- Solo GET, nunca formularios, y nunca direcciones internas (protección frente a SSRF y DNS rebinding).
- Cada petición queda anotada (método, URL, estado y hora; sin contenido) para enseñársela al cliente.
"""

from __future__ import annotations

import re
import secrets
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

from auditoria import __version__
from auditoria.escaneo.contexto import Certificado, ClienteWeb, ErrorFuente, RespuestaHTTP

AGENTE = f"AuditorIA/{__version__} (revision de seguridad web autorizada; Almaia)"
NOMBRE_TXT = "_auditoria"
PREFIJO_TXT = "auditoria-verificacion="
POR_SEGUNDO = 2.0
MAX_PETICIONES = 400
MAX_REGISTRO = 2000


class Parado(RuntimeError):
    """Se ha pulsado el botón de parada o se ha llegado al tope de peticiones."""


class Alcance:
    def __init__(self, dominio: str, extra: list[str] | None = None):
        self.dominio = dominio.lower().strip(".")
        hosts = {self.dominio, f"www.{self.dominio}"}
        for h in extra or []:
            h = h.lower().strip().strip(".")
            if not (h == self.dominio or h.endswith("." + self.dominio)):
                raise ValueError(f"{h} no es un subdominio de {self.dominio}: queda fuera del alcance.")
            hosts.add(h)
        self.hosts = sorted(hosts)

    def permite(self, url: str) -> bool:
        partes = urllib.parse.urlsplit(url)
        try:
            puerto = partes.port
        except ValueError:
            return False
        return (partes.scheme in ("http", "https") and (partes.hostname or "").lower() in self.hosts
                and puerto in (None, 80, 443))

    def permite_host(self, host: str) -> bool:
        return host.lower() in self.hosts


# --- Verificación del dominio por DNS -----------------------------------------------------------------------

def ruta_token(carpeta: Path, dominio: str) -> Path:
    return Path(carpeta) / "seguridad-web" / f"{dominio}.token"


def token(carpeta: Path, dominio: str) -> str:
    """Valor que el cliente pone en el TXT. Se crea una vez por cliente y se guarda (no es secreto)."""
    ruta = ruta_token(carpeta, dominio)
    if ruta.exists():
        valor = ruta.read_text(encoding="utf-8").strip()
        if re.fullmatch(r"[0-9a-f]{32}", valor):
            return valor
    ruta.parent.mkdir(parents=True, exist_ok=True)
    valor = secrets.token_hex(16)
    ruta.write_text(valor, encoding="utf-8")
    return valor


def registro_txt(carpeta: Path, dominio: str) -> tuple[str, str]:
    return f"{NOMBRE_TXT}.{dominio}", PREFIJO_TXT + token(carpeta, dominio)


def dominio_verificado(resolutor, carpeta: Path, dominio: str) -> bool:
    nombre, valor = registro_txt(carpeta, dominio)
    return any(t.strip() == valor for t in resolutor.txt(nombre))


# --- Cliente prudente ---------------------------------------------------------------------------------------

def ruta_parada(carpeta: Path, dominio: str) -> Path:
    return Path(carpeta) / "seguridad-web" / f"{dominio}.PARAR"


class ClientePrudente:
    """Envuelve el cliente web y aplica alcance, ritmo, tope, parada y registro a cada petición."""

    def __init__(self, base: ClienteWeb, alcance: Alcance, parada: Path | None = None,
                 por_segundo: float = POR_SEGUNDO, max_peticiones: int = MAX_PETICIONES,
                 dormir=time.sleep, reloj=time.monotonic):
        if por_segundo <= 0 or por_segundo > 5:
            raise ValueError("El ritmo tiene que estar entre 0,1 y 5 peticiones por segundo.")
        self.base = base
        self.alcance = alcance
        self.parada = parada
        self.intervalo = 1.0 / por_segundo
        self.max_peticiones = max_peticiones
        self.dormir = dormir
        self.reloj = reloj
        self.peticiones = 0
        self.registro: list[dict] = []
        self._ultima: float | None = None

    def _antes(self, descripcion: str) -> None:
        if self.parada is not None and self.parada.exists():
            raise Parado("Se ha pulsado el botón de parada.")
        if self.peticiones >= self.max_peticiones:
            raise Parado(f"Se ha llegado al tope de {self.max_peticiones} peticiones.")
        if self._ultima is not None:
            espera = self.intervalo - (self.reloj() - self._ultima)
            if espera > 0:
                self.dormir(espera)
        self.peticiones += 1
        self._ultima = self.reloj()

    def _anotar(self, metodo: str, url: str, estado) -> None:
        if len(self.registro) < MAX_REGISTRO:
            self.registro.append({"metodo": metodo, "url": url[:300], "estado": estado,
                                  "hora": datetime.now(timezone.utc).isoformat(timespec="seconds")})

    def obtener(self, url: str) -> RespuestaHTTP:
        if not self.alcance.permite(url):
            self._anotar("GET", url, "bloqueada: fuera de alcance")
            raise ErrorFuente(f"{url}: fuera del alcance autorizado, no se visita.")
        self._antes(url)
        try:
            resp = self.base.obtener(url)
        except ErrorFuente as exc:
            self._anotar("GET", url, f"error: {str(exc)[:80]}")
            raise
        self._anotar("GET", url, resp.estado)
        return resp

    def certificado(self, host: str) -> Certificado:
        if not self.alcance.permite_host(host):
            raise ErrorFuente(f"{host}: fuera del alcance autorizado.")
        self._antes(host)
        self._anotar("TLS", f"{host}:443", "certificado")
        return self.base.certificado(host)

    def protocolos_antiguos(self, host: str) -> list[str] | None:
        if not self.alcance.permite_host(host):
            raise ErrorFuente(f"{host}: fuera del alcance autorizado.")
        probar = getattr(self.base, "protocolos_antiguos", None)
        if probar is None:
            return None
        self._antes(host)
        self._anotar("TLS", f"{host}:443", "versiones antiguas")
        return probar(host)
