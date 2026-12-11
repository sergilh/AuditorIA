"""Cliente mínimo de las API de Google Workspace (solo lectura) con una cuenta de servicio.

El administrador del cliente autoriza una vez el id de la cuenta de servicio de AuditorIA con los
alcances de solo lectura (delegación en todo el dominio). Ver docs/google.md.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Protocol

from auditoria import __version__

ADMIN = "https://admin.googleapis.com/admin/directory/v1"
INFORMES = "https://admin.googleapis.com/admin/reports/v1"
GMAIL = "https://gmail.googleapis.com/gmail/v1"
MAX_PAGINAS = 50

# Solo lectura, salvo gmail.settings.basic: es el alcance más estrecho que permite leer el reenvío
# (la alternativa, gmail.readonly, daría acceso al contenido del correo). AuditorIA solo hace GET.
ALCANCES = [
    "https://www.googleapis.com/auth/admin.directory.user.readonly",  # usuarios, 2SV, último acceso
    "https://www.googleapis.com/auth/admin.directory.domain.readonly",  # dominios propios
    "https://www.googleapis.com/auth/gmail.settings.basic",  # reenvío automático y filtros (solo lectura)
    "https://www.googleapis.com/auth/admin.reports.audit.readonly",  # apps autorizadas (IA-07) e inicios (INC-04)
    "https://www.googleapis.com/auth/admin.directory.device.mobile.readonly",  # móviles con la cuenta (PRO-12)
]


ESTADOS_TEMPORALES = frozenset({429, 500, 502, 503, 504})
ESPERA_MAXIMA = 60.0


class ErrorGoogle(RuntimeError):
    def __init__(self, mensaje: str, estado: int | None = None):
        super().__init__(mensaje)
        self.estado = estado


class ClienteGoogle(Protocol):
    def obtener(self, url: str, usuario: str | None = None) -> dict:
        """GET como el administrador o, con usuario, en nombre de ese usuario. Lanza ErrorGoogle."""

    def listar(self, url: str, campo: str, usuario: str | None = None) -> list[dict]:
        """GET con paginación (nextPageToken); devuelve los elementos de 'campo'."""


class ClienteGoogleReal:
    def __init__(self, fichero_clave: str, admin: str, tiempo_limite: float = 30.0,
                 reintentos: int = 2, esperar=time.sleep):
        self.reintentos = reintentos
        self._esperar = esperar
        self.fichero_clave, self.admin, self.tiempo_limite = fichero_clave, admin, tiempo_limite
        self._tokens: dict[str, str] = {}

    def _token(self, sujeto: str) -> str:
        if sujeto not in self._tokens:
            try:
                from google.auth.transport.requests import Request
                from google.oauth2 import service_account
            except ImportError as exc:
                raise ErrorGoogle("Falta google-auth: python -m pip install -e \".[google]\"") from exc
            try:
                cred = service_account.Credentials.from_service_account_file(
                    self.fichero_clave, scopes=ALCANCES, subject=sujeto)
                cred.refresh(Request())
            except Exception as exc:  # noqa: BLE001 - google-auth lanza varios tipos
                raise ErrorGoogle(f"No se pudo obtener acceso como {sujeto}: {exc}", 403) from exc
            self._tokens[sujeto] = cred.token
        return self._tokens[sujeto]

    def obtener(self, url: str, usuario: str | None = None) -> dict:
        if not url.startswith((ADMIN, GMAIL)):
            raise ErrorGoogle(f"URL fuera de las API de Google Workspace: {url}")
        # Reintentos solo ante límites de uso, errores del servidor o cortes de red; los permisos no se repiten.
        for intento in range(self.reintentos + 1):
            try:
                return self._una_vez(url, usuario)
            except ErrorGoogle as exc:
                temporal = exc.estado is None or exc.estado in ESTADOS_TEMPORALES
                if not temporal or intento == self.reintentos:
                    raise
                self._esperar(min(2.0 ** intento, ESPERA_MAXIMA))
        raise AssertionError("inalcanzable")

    def _una_vez(self, url: str, usuario: str | None) -> dict:
        peticion = urllib.request.Request(url, headers={
            "Authorization": f"Bearer {self._token(usuario or self.admin)}",
            "User-Agent": f"AuditorIA/{__version__}"})
        try:
            with urllib.request.urlopen(peticion, timeout=self.tiempo_limite) as resp:  # noqa: S310
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                detalle = json.loads(exc.read().decode("utf-8"))["error"]["message"]
            except (ValueError, KeyError, TypeError):
                detalle = exc.reason
            raise ErrorGoogle(f"HTTP {exc.code}: {detalle}", exc.code) from exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise ErrorGoogle(f"No se pudo conectar con Google: {exc}") from exc

    def listar(self, url: str, campo: str, usuario: str | None = None) -> list[dict]:
        return listar_paginas(self, url, campo, usuario)


def listar_paginas(cliente: ClienteGoogle, url: str, campo: str, usuario: str | None = None) -> list[dict]:
    elementos, token = [], None
    for _ in range(MAX_PAGINAS):
        pagina_url = url if token is None else f"{url}{'&' if '?' in url else '?'}pageToken={urllib.parse.quote(token)}"
        pagina = cliente.obtener(pagina_url, usuario)
        elementos.extend(pagina.get(campo) or [])
        token = pagina.get("nextPageToken")
        if not token:
            break
    return elementos


def instrucciones_delegacion(client_id: str) -> str:
    """Lo que el administrador del cliente pega en la consola de Google (Seguridad > Controles de API)."""
    return (f"ID de cliente: {client_id}\nÁmbitos de OAuth (separados por comas):\n" + ",".join(ALCANCES))
