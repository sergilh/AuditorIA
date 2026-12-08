"""Revisión y firma del consultor, y comparación con el diagnóstico anterior.

La revisión se guarda en la sesión del cliente (clave "revision"):
  {"ajustes": {control_id: {estado, nota, consultor, fecha}}, "firma": {consultor, fecha, huella} | None}
Un ajuste es la última palabra sobre un control y confirma lo que la IA dejó pendiente.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from auditoria.catalogo import AREAS, ORDEN_AREAS
from auditoria.escaneo.orquestador import severidad_para
from auditoria.modelos import Control, Estado, Hallazgo

PENDIENTE_IA = "Pendiente de confirmar por el consultor."


def _ahora() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def revision_vacia() -> dict:
    return {"ajustes": {}, "firma": None}


def ajustar(revision: dict, control_id: str, estado: Estado, nota: str, consultor: str) -> None:
    """Fija el estado de un control. Cualquier cambio posterior anula la firma."""
    revision.setdefault("ajustes", {})[control_id] = {"estado": estado.value, "nota": nota.strip(),
                                                     "consultor": consultor.strip(), "fecha": _ahora()}
    revision["firma"] = None


def aplicar_revision(catalogo: dict[str, Control], hallazgos: dict[str, Hallazgo], revision: dict | None
                     ) -> dict[str, Hallazgo]:
    if not revision:
        return hallazgos
    resultado = dict(hallazgos)
    for cid, a in (revision.get("ajustes") or {}).items():
        if cid not in catalogo:
            continue
        estado = Estado(a["estado"])
        previo = hallazgos.get(cid)
        detalles = [d for d in (previo.detalles if previo else []) if d != PENDIENTE_IA]
        texto = f"Revisado por {a['consultor']} ({a['fecha'][:10]})"
        if previo and previo.estado != estado:
            texto += f": cambia de «{previo.estado.value}» a «{estado.value}»"
        detalles.append(texto + (f". {a['nota']}" if a.get("nota") else "."))
        base = previo.model_dump() if previo else {
            "control_id": cid, "respaldo": "declarado", "resumen": a.get("nota") or "Evaluado por el consultor."}
        resultado[cid] = Hallazgo.model_validate({**base, "estado": estado, "detalles": detalles,
                                                  "severidad": severidad_para(catalogo[cid], estado)})
    return resultado


def pendientes(hallazgos: dict[str, Hallazgo]) -> list[str]:
    """Controles con algo revisado por IA que el consultor aún no ha confirmado."""
    return sorted(cid for cid, h in hallazgos.items() if PENDIENTE_IA in h.detalles)


def huella(hallazgos: dict[str, Hallazgo]) -> str:
    datos = {cid: [h.estado.value, h.respaldo.value, h.resumen] for cid, h in sorted(hallazgos.items())}
    return hashlib.sha256(json.dumps(datos, ensure_ascii=False).encode()).hexdigest()


def firmar(revision: dict, hallazgos: dict[str, Hallazgo], consultor: str) -> dict:
    """Firma el estado actual. No se puede firmar con revisiones de IA sin confirmar."""
    faltan = pendientes(hallazgos)
    if faltan:
        raise ValueError("Antes de firmar, confirma o corrige lo revisado por IA en: " + ", ".join(faltan))
    if not consultor.strip():
        raise ValueError("Falta el nombre del consultor.")
    revision["firma"] = {"consultor": consultor.strip(), "fecha": _ahora(), "huella": huella(hallazgos)}
    return revision["firma"]


def firma_vigente(revision: dict | None, hallazgos: dict[str, Hallazgo]) -> dict | None:
    """La firma solo vale si los hallazgos no han cambiado desde que se firmó."""
    firma = (revision or {}).get("firma")
    if firma and firma.get("huella") == huella(hallazgos):
        return firma
    return None


# ---------- evolución entre diagnósticos

def instantanea(hallazgos: dict[str, Hallazgo], fecha: str | None = None) -> dict:
    return {"fecha": fecha or _ahora()[:10], "hallazgos": {cid: h.model_dump(mode="json")
                                                         for cid, h in hallazgos.items()}}


_ORDEN = {Estado.NO_CUMPLE: 0, Estado.PARCIAL: 1, Estado.CUMPLE: 2}


def comparar(catalogo: dict[str, Control], anterior: dict, actuales: dict[str, Hallazgo]) -> list[str]:
    """Sección de Markdown con la evolución por área y los controles que mejoran o empeoran."""
    from auditoria.informe import puntuacion, semaforo

    previos = {cid: Hallazgo.model_validate(h) for cid, h in anterior.get("hallazgos", {}).items()
               if cid in catalogo}
    s = [f"Comparación con el diagnóstico del {anterior.get('fecha', 'anterior')}. Los controles nuevos del "
         "catálogo no tienen valor anterior.", "", "| Área | Antes | Ahora |", "|---|---|---|"]
    for area in ORDEN_AREAS:
        del_area = [c for c in catalogo.values() if c.area == area]
        antes, _, _ = puntuacion(del_area, previos)
        ahora, _, _ = puntuacion(del_area, actuales)
        if antes is None and ahora is None:
            continue
        flecha = "" if antes is None or ahora is None else (" ▲" if ahora > antes else " ▼" if ahora < antes else "")
        s.append(f"| {AREAS[area]} | {semaforo(antes)}{f' ({antes} %)' if antes is not None else ''} | "
                 f"{semaforo(ahora)}{f' ({ahora} %)' if ahora is not None else ''}{flecha} |")
    mejoran, empeoran = [], []
    for cid, h in actuales.items():
        p = previos.get(cid)
        if not p or p.estado not in _ORDEN or h.estado not in _ORDEN or p.estado == h.estado:
            continue
        linea = f"{cid} {catalogo[cid].titulo}: {p.estado.value} → {h.estado.value}"
        (mejoran if _ORDEN[h.estado] > _ORDEN[p.estado] else empeoran).append(linea)
    s.append("")
    s.append(f"**Mejoran ({len(mejoran)}):** " + ("; ".join(sorted(mejoran)) if mejoran else "ninguno") + ".")
    s.append("")
    s.append(f"**Empeoran ({len(empeoran)}):** " + ("; ".join(sorted(empeoran)) if empeoran else "ninguno") + ".")
    return s
