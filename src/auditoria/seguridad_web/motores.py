"""Motores de la revisión web.

El motor propio («auditoria») hace la revisión sin atacar. Los motores externos se enchufan aquí cuando haya
acceso: Daybreak Red Team (pentest web con agentes, necesita el acceso «Red» aprobado por OpenAI) y Codex
Security (revisa el código si el cliente da el repositorio). Hasta entonces, sus resultados se pueden importar
(SARIF 2.1.0, el formato estándar de los analizadores, o la lista JSON de esta herramienta).

Pase lo que pase, AuditorIA pone las reglas: alcance autorizado, registro y revisión humana. Lo importado entra
siempre como pendiente de revisar y lo que apunta fuera del alcance se rechaza.
"""

from __future__ import annotations

import json
import urllib.parse
from dataclasses import dataclass

from auditoria.modelos import Severidad
from auditoria.seguridad_web.alcance import Alcance
from auditoria.seguridad_web.modelos import HallazgoWeb, Revision, severidad_cvss


@dataclass(frozen=True)
class Motor:
    nombre: str
    descripcion: str
    tipo: str  # revision | pentest | codigo
    disponible: bool
    motivo: str = ""


MOTORES = {
    "auditoria": Motor("auditoria", "Revisión propia sin atacar (AuditorIA)", "revision", True),
    "daybreak": Motor("daybreak", "Daybreak Red Team (OpenAI): pentest web con agentes", "pentest", False,
                      "Pendiente del acceso «Red» aprobado por OpenAI. Mientras, importa su informe con "
                      "`seguridad-web importar DOMINIO FICHERO --motor daybreak`."),
    "codex-security": Motor("codex-security", "Codex Security / Daybreak Defense Factory (OpenAI): revisión del "
                            "código", "codigo", False,
                            "Solo si el cliente da acceso a su repositorio. Importa su resultado (SARIF) con "
                            "`seguridad-web importar DOMINIO FICHERO --motor codex-security`."),
}

_NIVEL_SARIF = {"error": Severidad.ALTA, "warning": Severidad.MEDIA, "note": Severidad.BAJA, "none": Severidad.BAJA}


def _sev(texto) -> Severidad | None:
    t = str(texto or "").strip().lower()
    mapa = {"critical": "critica", "crítica": "critica", "critica": "critica", "high": "alta", "alta": "alta",
            "medium": "media", "media": "media", "moderate": "media", "low": "baja", "baja": "baja", "info": "baja"}
    return Severidad(mapa[t]) if t in mapa else None


def _desde_sarif(datos: dict, motor: str) -> list[HallazgoWeb]:
    salida = []
    for run in datos.get("runs") or []:
        reglas = {r.get("id"): r for r in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []}
        for r in run.get("results") or []:
            regla = reglas.get(r.get("ruleId"), {})
            props = {**(regla.get("properties") or {}), **(r.get("properties") or {})}
            sev = _sev(props.get("severity") or props.get("problem.severity"))
            if sev is None and props.get("security-severity"):
                try:
                    sev = severidad_cvss(float(props["security-severity"]))
                except ValueError:
                    sev = None
            sev = sev or _NIVEL_SARIF.get(r.get("level") or regla.get("defaultConfiguration", {}).get("level"),
                                          Severidad.MEDIA)
            loc = ((r.get("locations") or [{}])[0].get("physicalLocation") or {})
            uri = (loc.get("artifactLocation") or {}).get("uri", "")
            linea = (loc.get("region") or {}).get("startLine")
            texto = (r.get("message") or {}).get("text", "")
            titulo = ((regla.get("shortDescription") or {}).get("text") or r.get("ruleId") or texto)[:150]
            salida.append(HallazgoWeb(
                id=HallazgoWeb.nuevo_id(f"{motor}", f"{r.get('ruleId')}|{uri}|{linea}|{texto[:80]}"),
                tipo=f"{motor}:{r.get('ruleId') or 'hallazgo'}", titulo=titulo, severidad=sev,
                descripcion=texto[:1500], url=uri if uri.startswith("http") else "",
                evidencia={"ubicacion": f"{uri}:{linea}" if linea else uri} if uri else {},
                arreglo=str((regla.get("help") or {}).get("text") or "")[:1500],
                referencias=[t for t in props.get("tags", []) if str(t).upper().startswith(("CWE", "CVE"))][:10],
                motor=motor))
    return salida


def _desde_json(datos: list, motor: str) -> list[HallazgoWeb]:
    salida = []
    for d in datos:
        h = HallazgoWeb.model_validate({**d, "motor": motor})
        h.revision = Revision()  # lo importado siempre lo revisa el consultor
        h.confirmado, h.prueba = None, None
        salida.append(h)
    return salida


def importar(texto: str, motor: str, alcance: Alcance) -> tuple[list[HallazgoWeb], list[str]]:
    """Devuelve (hallazgos dentro del alcance, avisos)."""
    if motor in ("auditoria", "revision") or not motor.replace("-", "").isalnum():
        motor = "externo"  # lo importado nunca pasa por propio ni por revisado
    datos = json.loads(texto)
    if isinstance(datos, dict) and "runs" in datos:
        hallazgos = _desde_sarif(datos, motor)
    elif isinstance(datos, list):
        hallazgos = _desde_json(datos, motor)
    else:
        raise ValueError("Formato no reconocido: se espera SARIF 2.1.0 o una lista JSON de hallazgos.")
    dentro, avisos = [], []
    for h in hallazgos:
        if h.url and not alcance.permite(h.url):
            avisos.append(f"Rechazado (fuera del alcance autorizado): {urllib.parse.urlsplit(h.url).netloc} · "
                          f"{h.titulo[:60]}")
            continue
        dentro.append(h)
    return dentro, avisos
