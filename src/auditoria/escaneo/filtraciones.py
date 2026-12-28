"""Cuentas de la empresa en filtraciones de datos (web oscura) con Have I Been Pwned (CON-07).

Have I Been Pwned (HIBP) solo deja buscar un dominio que el titular de la clave haya verificado (DNS, etiqueta en
la web o correo a admin@/security@...). Devuelve solo el alias (la parte antes de la @) y el nombre de cada
filtración; nunca contraseñas. La clave va en la variable AUDITORIA_HIBP_CLAVE, nunca en la línea de órdenes.
https://haveibeenpwned.com/API/v3
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Protocol

from auditoria import __version__
from auditoria.escaneo.correo_dns import Resultado
from auditoria.escaneo.orquestador import severidad_para
from auditoria.modelos import Control, Estado, Hallazgo, Respaldo

HIBP = "https://haveibeenpwned.com/api/v3"
ANIOS_RECIENTE = 3
DEMO = Path(__file__).with_name("demo_filtraciones.json")


class ErrorFiltraciones(RuntimeError):
    def __init__(self, mensaje: str, estado: int | None = None):
        super().__init__(mensaje)
        self.estado = estado


class ClienteHibp(Protocol):
    def dominio(self, dominio: str) -> dict[str, list[str]]:
        """Alias del dominio y las filtraciones en que aparece ({} si ninguna)."""

    def filtracion(self, nombre: str) -> dict:
        """Datos de una filtración (BreachDate, DataClasses, IsSpamList...)."""


class ClienteHibpReal:
    def __init__(self, clave: str, tiempo_limite: float = 30.0):
        self.clave, self.tiempo_limite = clave, tiempo_limite

    def _get(self, ruta: str, con_clave: bool = True):
        cabeceras = {"User-Agent": f"AuditorIA/{__version__} (diagnostico de ciberseguridad)"}
        if con_clave:
            cabeceras["hibp-api-key"] = self.clave
        peticion = urllib.request.Request(HIBP + ruta, headers=cabeceras)
        try:
            with urllib.request.urlopen(peticion, timeout=self.tiempo_limite) as r:  # noqa: S310
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            motivos = {401: "clave de HIBP no válida", 403: "el dominio no está verificado en la cuenta de HIBP "
                       "o supera el tamaño de la suscripción", 429: "demasiadas consultas: espera y repite"}
            raise ErrorFiltraciones(f"HIBP {exc.code}: {motivos.get(exc.code, exc.reason)}", exc.code) from exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise ErrorFiltraciones(f"No se pudo conectar con Have I Been Pwned: {exc}") from exc

    def dominio(self, dominio: str) -> dict[str, list[str]]:
        return self._get(f"/breacheddomain/{urllib.parse.quote(dominio)}") or {}

    def filtracion(self, nombre: str) -> dict:
        return self._get(f"/breach/{urllib.parse.quote(nombre)}", con_clave=False) or {}


class ClienteHibpDemo:
    """Respuestas con el formato de HIBP para una empresa ficticia."""

    def __init__(self):
        self.datos = json.loads(DEMO.read_text(encoding="utf-8"))

    def dominio(self, dominio: str) -> dict[str, list[str]]:
        return dict(self.datos["dominio"])

    def filtracion(self, nombre: str) -> dict:
        return self.datos["filtraciones"].get(nombre, {})


DATOS = {"Email addresses": "correo", "Passwords": "contraseña", "Names": "nombre", "Phone numbers": "teléfono",
         "Usernames": "usuario", "Geographic locations": "ubicación", "IP addresses": "IP",
         "Dates of birth": "fecha de nacimiento", "Physical addresses": "dirección postal",
         "Credit cards": "tarjeta", "Job titles": "cargo", "Employers": "empresa", "Genders": "sexo"}


def _fecha(texto: str | None) -> date | None:
    try:
        return date.fromisoformat(str(texto)[:10])
    except (TypeError, ValueError):
        return None


def evaluar(cliente: ClienteHibp, dominio: str, hoy: date | None = None) -> Resultado:
    hoy = hoy or datetime.now(timezone.utc).date()
    alias = cliente.dominio(dominio)
    if not alias:
        return Resultado(Estado.CUMPLE, f"Ninguna dirección de @{dominio} aparece en las filtraciones conocidas.",
                         [], {"cuentas": 0, "filtraciones": 0})
    fichas: dict[str, dict] = {}
    for nombres in alias.values():
        for n in nombres:
            if n not in fichas:
                fichas[n] = cliente.filtracion(n)
    def grave(n: str) -> bool:
        f = fichas.get(n) or {}
        fecha = _fecha(f.get("BreachDate"))
        reciente = fecha is not None and (hoy - fecha).days <= 365 * ANIOS_RECIENTE
        con_clave = "Passwords" in (f.get("DataClasses") or [])
        return reciente and con_clave and not f.get("IsSpamList") and not f.get("IsFabricated")
    graves = sorted(a for a, ns in alias.items() if any(grave(n) for n in ns))
    detalles = []
    for n, f in sorted(fichas.items(), key=lambda x: str((x[1] or {}).get("BreachDate")), reverse=True)[:15]:
        cuantas = sum(1 for ns in alias.values() if n in ns)
        datos = ", ".join(DATOS.get(x, x) for x in (f or {}).get("DataClasses", [])[:6])
        detalles.append(f"{(f or {}).get('Title') or n} ({str((f or {}).get('BreachDate') or '?')[:7]}): "
                        f"{cuantas} {'cuenta' if cuantas == 1 else 'cuentas'}; datos: {datos or 'sin detalle'}")
    if graves:
        detalles.insert(0, f"Con contraseña filtrada en los últimos {ANIOS_RECIENTE} años: "
                           + ", ".join(f"{a}@{dominio}" for a in graves[:30]))
    evidencia = {"cuentas": len(alias), "filtraciones": len(fichas), "con_contrasena_reciente": len(graves)}
    if graves:
        return Resultado(Estado.NO_CUMPLE, f"{len(graves)} {'cuenta' if len(graves) == 1 else 'cuentas'} de "
                         f"@{dominio} con la contraseña en filtraciones de los últimos {ANIOS_RECIENTE} años.",
                         detalles, evidencia)
    return Resultado(Estado.PARCIAL, f"{len(alias)} {'cuenta' if len(alias) == 1 else 'cuentas'} de @{dominio} "
                     "en filtraciones antiguas o sin contraseña.",
                     detalles, evidencia)


def hallazgo(cliente: ClienteHibp, dominio: str, catalogo: dict[str, Control], demostracion: bool = False) -> Hallazgo:
    r = evaluar(cliente, dominio)
    control = catalogo["CON-07"]
    return Hallazgo(control_id="CON-07", estado=r.estado, respaldo=Respaldo.VERIFICADO,
                    severidad=severidad_para(control, r.estado), resumen=r.resumen, detalles=r.detalles,
                    evidencia={"fuente": "Have I Been Pwned" + (" (demostración)" if demostracion else ""),
                               **r.evidencia})
