"""Cliente mínimo de Microsoft Graph con credenciales de aplicación (solo lectura).

El cliente da su consentimiento una vez desde su cuenta de administrador; después la aplicación
de AuditorIA lee sin instalar nada en sus equipos. Ver docs/m365.md.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Protocol

from auditoria import __version__

GRAPH = "https://graph.microsoft.com/v1.0"
DEFENDER = "https://api.security.microsoft.com"
LOGIN = "https://login.microsoftonline.com"
MAX_PAGINAS = 50

PERMISOS = [
    "User.Read.All",  # usuarios y cuentas
    "AuditLog.Read.All",  # registro de MFA y último inicio de sesión
    "Policy.Read.All",  # valores de seguridad predeterminados y acceso condicional
    "Directory.Read.All",  # roles de administrador y dominios
    "DeviceManagementManagedDevices.Read.All",  # equipos gestionados con Intune
    "MailboxSettings.Read",  # reglas de reenvío de los buzones
    "SecurityEvents.Read.All",  # Puntuación de seguridad de Microsoft (Secure Score)
    "SharePointTenantSettings.Read.All",  # con quién se puede compartir en SharePoint y OneDrive
    "Device.Read.All",  # móviles y equipos registrados en Entra ID
    "DeviceManagementApps.Read.All",  # protección de aplicaciones de Intune en los móviles
]

# API de Microsoft Defender (recurso "WindowsDefenderATP" en "API que usa mi organización"). Opcional:
# solo si el cliente tiene Defender for Business o Defender for Endpoint.
PERMISOS_DEFENDER = [
    "Machine.Read.All",  # equipos incorporados a Defender y su estado
    "Vulnerability.Read.All",  # vulnerabilidades de software por equipo
]


ESTADOS_TEMPORALES = frozenset({429, 500, 502, 503, 504})
ESPERA_MAXIMA = 60.0


def _segundos_retry_after(valor: str | None) -> float | None:
    try:
        return min(float(valor), ESPERA_MAXIMA) if valor is not None else None
    except ValueError:
        return None


def _temporal(exc: "ErrorGraph") -> bool:
    """Un fallo es temporal si el servidor lo dice (límite o error interno) o si no hubo respuesta."""
    return exc.estado is None or exc.estado in ESTADOS_TEMPORALES


def _espera(exc: "ErrorGraph", intento: int) -> float:
    if exc.espera is not None:
        return exc.espera
    return min(2.0 ** intento, ESPERA_MAXIMA)


class ErrorGraph(RuntimeError):
    def __init__(self, mensaje: str, estado: int | None = None, espera: float | None = None):
        super().__init__(mensaje)
        self.estado = estado
        self.espera = espera


class ClienteGraph(Protocol):
    def listar(self, ruta: str) -> list[dict]:
        """GET con paginación; devuelve todos los elementos de 'value'. Lanza ErrorGraph."""

    def obtener(self, ruta: str) -> dict:
        """GET de un recurso. Lanza ErrorGraph."""


class ClienteGraphReal:
    BASE = GRAPH
    ALCANCE = "https://graph.microsoft.com/.default"

    def __init__(self, tenant: str, client_id: str, secreto: str, tiempo_limite: float = 30.0,
                 reintentos: int = 2, esperar=time.sleep):
        self.tenant, self.client_id, self.secreto = tenant, client_id, secreto
        self.tiempo_limite = tiempo_limite
        self.reintentos = reintentos
        self._esperar = esperar
        self._token: str | None = None

    def _pedir(self, peticion: urllib.request.Request) -> dict:
        """Una petición a Graph. Los fallos temporales (límite de uso, errores del servidor, cortes de red)
        se reintentan con espera creciente; los de permisos o de no encontrado no se repiten."""
        for intento in range(self.reintentos + 1):
            try:
                return self._una_vez(peticion)
            except ErrorGraph as exc:
                if not _temporal(exc) or intento == self.reintentos:
                    raise
                self._esperar(_espera(exc, intento))
        raise AssertionError("inalcanzable")  # el bucle siempre devuelve o lanza

    def _una_vez(self, peticion: urllib.request.Request) -> dict:
        try:
            with urllib.request.urlopen(peticion, timeout=self.tiempo_limite) as resp:  # noqa: S310
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                cuerpo = json.loads(exc.read().decode("utf-8"))
                detalle = (cuerpo.get("error") or {}).get("message") if isinstance(cuerpo.get("error"), dict) \
                    else cuerpo.get("error_description") or cuerpo.get("error")
            except (ValueError, AttributeError):
                detalle = exc.reason
            espera = _segundos_retry_after(exc.headers.get("Retry-After") if exc.headers else None)
            raise ErrorGraph(f"HTTP {exc.code}: {detalle}", exc.code, espera) from exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise ErrorGraph(f"No se pudo conectar con Microsoft: {exc}", None) from exc

    def _token_acceso(self) -> str:
        if self._token is None:
            datos = urllib.parse.urlencode({
                "client_id": self.client_id, "client_secret": self.secreto,
                "scope": self.ALCANCE, "grant_type": "client_credentials",
            }).encode()
            url = f"{LOGIN}/{urllib.parse.quote(self.tenant)}/oauth2/v2.0/token"
            self._token = self._pedir(urllib.request.Request(url, data=datos, method="POST"))["access_token"]
        return self._token

    def obtener(self, ruta: str) -> dict:
        url = ruta if ruta.startswith("https://") else self.BASE + ruta
        if not url.startswith(self.BASE + "/"):
            raise ErrorGraph(f"URL fuera de {self.BASE}: {url}")
        peticion = urllib.request.Request(url, headers={
            "Authorization": f"Bearer {self._token_acceso()}",
            "User-Agent": f"AuditorIA/{__version__}",
            "ConsistencyLevel": "eventual",
        })
        return self._pedir(peticion)

    def listar(self, ruta: str) -> list[dict]:
        elementos, siguiente = [], ruta
        for _ in range(MAX_PAGINAS):
            pagina = self.obtener(siguiente)
            elementos.extend(pagina.get("value", []))
            siguiente = pagina.get("@odata.nextLink")
            if not siguiente:
                break
        return elementos


class ClienteDefenderReal(ClienteGraphReal):
    """API de Microsoft Defender con la misma aplicación de AuditorIA (permisos PERMISOS_DEFENDER)."""

    BASE = DEFENDER
    ALCANCE = "https://api.securitycenter.microsoft.com/.default"


def url_consentimiento(tenant: str, client_id: str, redirect_uri: str = "https://localhost") -> str:
    """Enlace que abre el administrador del cliente para conceder los permisos de solo lectura."""
    q = urllib.parse.urlencode({"client_id": client_id, "redirect_uri": redirect_uri})
    return f"{LOGIN}/{urllib.parse.quote(tenant)}/adminconsent?{q}"
