"""Tenant de Microsoft 365 simulado para probar el conector sin cuenta real.

Sirve respuestas con el formato exacto de Microsoft Graph v1.0 (incluida la paginación con
@odata.nextLink) desde demo_m365.json, a través del mismo código que usa el cliente real.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

from auditoria.conectores.graph import GRAPH, ClienteGraphReal, ErrorGraph

RUTA_DATOS = Path(__file__).with_name("demo_m365.json")
TENANT_DEMO = "talleresdemo.onmicrosoft.com"

# Lo que Graph responde cuando falta la licencia (Business Standard: sin Entra ID P1 ni Intune).
_SIN_PREMIUM = {
    "/reports/authenticationMethods/userRegistrationDetails":
        (403, "Tenant does not have a SKU required for this feature (Microsoft Entra ID P1 or P2)."),
    "/identity/conditionalAccess/policies": (403, "Tenant is not a B2C tenant and doesn't have premium license"),
    "/deviceManagement/managedDevices": (403, "Request not applicable to target tenant."),
    "signInActivity": (403, "Neither tenant is B2C or tenant doesn't have premium license"),
    "/auditLogs/signIns": (403, "Neither tenant is B2C or tenant doesn't have premium license"),
    "/deviceAppManagement/managedAppPolicies": (403, "Request not applicable to target tenant."),
}


class ClienteGraphDemo(ClienteGraphReal):
    """Mismo cliente que el real, pero las peticiones HTTP se resuelven con los datos de demostración."""

    def __init__(self, licencia: str = "premium", ahora: datetime | None = None):
        super().__init__(TENANT_DEMO, "demo", "demo")
        self.licencia = licencia
        ahora = ahora or datetime.now(timezone.utc)
        texto = RUTA_DATOS.read_text(encoding="utf-8")
        texto = re.sub(r"\{hace:(\d+)\}", lambda m: (ahora - timedelta(days=int(m.group(1)))).strftime(
            "%Y-%m-%dT%H:%M:%SZ"), texto)
        self.datos = json.loads(texto)
        self.peticiones: list[str] = []

    def obtener(self, ruta: str) -> dict:
        url = ruta if ruta.startswith("https://") else GRAPH + ruta
        if not url.startswith(GRAPH):
            raise ErrorGraph(f"URL fuera de Microsoft Graph: {url}")
        self.peticiones.append(url)
        partes = urllib.parse.urlsplit(url)
        camino = partes.path.removeprefix("/v1.0")
        consulta = urllib.parse.unquote(partes.query)
        if self.licencia != "premium":
            for clave, (estado, mensaje) in _SIN_PREMIUM.items():
                if camino == clave or (clave == "signInActivity" and clave in consulta):
                    raise ErrorGraph(f"HTTP {estado}: {mensaje}", estado)
        if camino not in self.datos:
            raise ErrorGraph("HTTP 404: Resource not found for the segment.", 404)
        respuesta = self.datos[camino]
        if isinstance(respuesta, dict) and "_error" in respuesta:
            raise ErrorGraph(f"HTTP {respuesta['_error']}: {respuesta['error']['message']}", respuesta["_error"])
        if isinstance(respuesta, list):  # páginas
            pagina = 1 if "$skiptoken" in consulta else 0
            respuesta = json.loads(json.dumps(respuesta[pagina]))
            if "signInActivity" not in consulta:  # la respuesta refleja el $select pedido, como en Graph
                for u in respuesta.get("value", []):
                    u.pop("signInActivity", None)
                if "@odata.nextLink" in respuesta:
                    respuesta["@odata.nextLink"] = respuesta["@odata.nextLink"].replace(",signInActivity", "")
        return respuesta


RUTA_DATOS_WORKSPACE = Path(__file__).with_name("demo_workspace.json")


class ClienteGoogleDemo:
    """Google Workspace simulado: mismas rutas, paginación (nextPageToken) y formatos que las API reales."""

    def __init__(self, ahora: datetime | None = None):
        ahora = ahora or datetime.now(timezone.utc)
        texto = RUTA_DATOS_WORKSPACE.read_text(encoding="utf-8")
        texto = re.sub(r"\{hace:(\d+)\}", lambda m: (ahora - timedelta(days=int(m.group(1)))).strftime(
            "%Y-%m-%dT%H:%M:%S.000Z"), texto)
        self.datos = json.loads(texto)
        self.peticiones: list[tuple[str, str | None]] = []

    def obtener(self, url: str, usuario: str | None = None) -> dict:
        from auditoria.conectores.google import ErrorGoogle

        self.peticiones.append((url, usuario))
        partes = urllib.parse.urlsplit(url)
        if partes.netloc not in ("admin.googleapis.com", "gmail.googleapis.com"):
            raise ErrorGoogle(f"URL fuera de las API de Google Workspace: {url}")
        respuesta = self.datos.get(partes.path)
        if respuesta is None:
            raise ErrorGoogle("HTTP 404: Not Found", 404)
        if isinstance(respuesta, list):  # páginas
            respuesta = respuesta[1 if "pageToken=" in partes.query else 0]
        return json.loads(json.dumps(respuesta))

    def listar(self, url: str, campo: str, usuario: str | None = None) -> list[dict]:
        from auditoria.conectores.google import listar_paginas

        return listar_paginas(self, url, campo, usuario)


RUTA_DATOS_DEFENDER = Path(__file__).with_name("demo_defender.json")


class ClienteDefenderDemo:
    """API de Microsoft Defender simulada para la empresa de demostración (mismo formato y paginación)."""

    def __init__(self, ahora: datetime | None = None):
        ahora = ahora or datetime.now(timezone.utc)
        texto = RUTA_DATOS_DEFENDER.read_text(encoding="utf-8")
        texto = re.sub(r"\{hace:(\d+)\}", lambda m: (ahora - timedelta(days=int(m.group(1)))).strftime(
            "%Y-%m-%dT%H:%M:%SZ"), texto)
        self.datos = json.loads(texto)

    def obtener(self, ruta: str) -> dict:
        from auditoria.conectores.graph import DEFENDER

        camino = urllib.parse.urlsplit(DEFENDER + ruta if ruta.startswith("/") else ruta).path
        if camino not in self.datos:
            raise ErrorGraph("HTTP 404: Not found", 404)
        return json.loads(json.dumps(self.datos[camino][0]))

    def listar(self, ruta: str) -> list[dict]:
        return self.obtener(ruta).get("value", [])


class ClienteAzureDemo:
    """Suscripción de Azure simulada con respuestas con el formato de Azure Resource Manager (demo_azure.json)."""

    def __init__(self, ahora: datetime | None = None):
        ahora = ahora or datetime.now(timezone.utc)
        texto = Path(__file__).with_name("demo_azure.json").read_text(encoding="utf-8")
        texto = re.sub(r"\{hace:(\d+)\}", lambda m: (ahora - timedelta(days=int(m.group(1)), hours=2)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"), texto)
        self.datos = json.loads(texto)
        self.peticiones: list[str] = []

    def obtener(self, ruta: str) -> dict:
        from auditoria.conectores.azure import ARM

        camino = urllib.parse.urlsplit(ruta).path if ruta.startswith("https://") else ruta.split("?", 1)[0]
        self.peticiones.append(camino)
        if ruta.startswith("https://") and not ruta.startswith(ARM + "/"):
            raise ErrorGraph(f"URL fuera de Azure Resource Manager: {ruta}")
        if camino not in self.datos:
            raise ErrorGraph("HTTP 404: The resource was not found.", 404)
        return self.datos[camino]

    def listar(self, ruta: str) -> list[dict]:
        return list(self.obtener(ruta).get("value", []))
