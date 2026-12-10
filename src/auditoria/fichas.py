"""Hojas de identificación del consultor, como las «worksheets» de Network Detective.

La herramienta ve cuentas, equipos y carpetas, pero no sabe quién sigue en la empresa ni dónde están los datos
sensibles. Después de pasar la sonda, el consultor lo marca con el cliente (en la sesión remota o por teléfono):

- Usuarios: empleado, proveedor o externo, ya no trabaja aquí, cuenta de servicio.
- Equipos: guarda datos sensibles, normal, ya no se usa.
- Carpetas compartidas: con datos sensibles o no.

Lo marcado se guarda en DOMINIO.fichas.json con los nombres reales (solo en la carpeta del consultor) y entra en
la instantánea como evidencia `fichas_consultor`, ya con seudónimos, para las reglas y los agentes:
ACC-01 (cuentas activas de quien ya no está), ACC-02 (equipos retirados que siguen en el dominio), DAT-04
(carpetas con datos sensibles abiertas a todos) y PRO-03/PRO-10 (equipos con datos sensibles sin cifrar).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from auditoria import cifrado
from auditoria.instantanea import Evidencia, Instantanea

TIPOS_USUARIO = {
    "empleado": "Empleado",
    "proveedor": "Proveedor o externo",
    "antiguo": "Ya no trabaja aquí",
    "servicio": "Cuenta de servicio o genérica",
}
TIPOS_EQUIPO = {
    "normal": "Uso normal",
    "sensible": "Guarda o abre datos sensibles",
    "retirado": "Ya no se usa",
}
TIPOS_CARPETA = {
    "normal": "Sin datos sensibles",
    "sensible": "Con datos sensibles",
}
HOJAS = {"usuarios": TIPOS_USUARIO, "equipos": TIPOS_EQUIPO, "compartidos": TIPOS_CARPETA}

# Cuentas que trae Windows (Administrador, Invitado, DefaultAccount, WDAGUtilityAccount): no son de personas.
_SID_INTEGRADAS = ("-500", "-501", "-503", "-504")


def ruta(base: Path, dominio: str) -> Path:
    return Path(base) / f"{dominio}.fichas.json"


def vacia() -> dict:
    return {"usuarios": {}, "equipos": {}, "compartidos": {}, "consultor": None, "actualizado": None}


def cargar(fichero: Path) -> dict:
    fichero = Path(fichero)
    if not fichero.exists():
        return vacia()
    datos = json.loads(cifrado.leer_texto(fichero))
    return {**vacia(), **{k: v for k, v in datos.items() if k in vacia()}}


def guardar(fichero: Path, fichas: dict, consultor: str | None = None) -> Path:
    fichas = {**vacia(), **fichas}
    for hoja, tipos in HOJAS.items():
        fichas[hoja] = {str(k).lower(): v for k, v in (fichas[hoja] or {}).items() if v in tipos}
    fichas["consultor"] = consultor or fichas.get("consultor")
    fichas["actualizado"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    Path(fichero).parent.mkdir(parents=True, exist_ok=True)
    return cifrado.escribir_texto(Path(fichero), json.dumps(fichas, ensure_ascii=False, indent=2))


def _real(inst: Instantanea, valor: str) -> str:
    return inst.seudonimos.get(valor, valor) if isinstance(valor, str) else str(valor)


def candidatos(inst: Instantanea) -> dict[str, list[dict]]:
    """Lo que hay que identificar, con los nombres reales: usuarios, equipos y carpetas compartidas."""
    usuarios: dict[str, dict] = {}

    def usuario(alias: str, origen: str, activa, ultimo=None) -> None:
        nombre = _real(inst, alias)
        u = usuarios.setdefault(nombre.lower(), {"clave": nombre.lower(), "nombre": nombre, "origenes": [],
                                                 "activa": None, "ultimo_inicio": None})
        if origen not in u["origenes"]:
            u["origenes"].append(origen)
        if activa is not None:
            u["activa"] = bool(u["activa"]) or bool(activa)
        if ultimo and (not u["ultimo_inicio"] or ultimo > u["ultimo_inicio"]):
            u["ultimo_inicio"] = ultimo

    equipos: dict[str, dict] = {}

    def equipo(nombre: str, origen: str, activo=None, ultimo=None) -> None:
        e = equipos.setdefault(nombre.upper(), {"clave": nombre.lower(), "nombre": nombre, "origenes": [],
                                                "activo": None, "ultimo_inicio": None})
        if origen not in e["origenes"]:
            e["origenes"].append(origen)
        if activo is not None:
            e["activo"] = activo
        if ultimo:
            e["ultimo_inicio"] = ultimo

    for ev in inst.buscar(tipo="directorio_activo"):
        for u in ev.datos.get("usuarios") or []:
            if u.get("cuenta"):
                usuario(u["cuenta"], "Directorio Activo", u.get("activa"), u.get("ultimo_inicio"))
        for e in ev.datos.get("equipos") or []:
            if e.get("nombre"):
                equipo(e["nombre"], "Directorio Activo", e.get("activo"), e.get("ultimo_inicio"))
    for ev in inst.buscar(tipo="equipo_cuentas_locales"):
        for c in ev.datos.get("cuentas") or []:
            if c.get("nombre") and not str(c.get("sid") or "").endswith(_SID_INTEGRADAS):
                usuario(c["nombre"], f"local en {ev.sujeto}", c.get("activa"), c.get("ultimo_inicio"))
    for ev in inst.buscar(tipo="registro_mfa"):
        for u in ev.datos.get("usuarios") or []:
            if u.get("userPrincipalName"):
                usuario(u["userPrincipalName"], "Microsoft 365", True)
    for ev in inst.buscar(tipo="equipo_proteccion"):
        equipo(ev.sujeto, "revisado con el recolector")

    from auditoria.recolector.importar import es_sid_amplio

    compartidos = []
    for ev in inst.buscar(tipo="equipo_compartidos"):
        for c in ev.datos.get("compartidos") or []:
            if not isinstance(c, dict) or not c.get("nombre"):
                continue
            amplio = any(es_sid_amplio(p.get("sid")) for p in (c.get("permisos") or []) + (c.get("ntfs") or []))
            compartidos.append({"clave": f"{ev.sujeto}\\{c.get('nombre')}".lower(), "equipo": ev.sujeto,
                                "nombre": c.get("nombre"), "ruta": c.get("ruta"), "todos": amplio})
    return {"usuarios": sorted(usuarios.values(), key=lambda u: u["nombre"].lower()),
            "equipos": sorted(equipos.values(), key=lambda e: e["nombre"].lower()),
            "compartidos": sorted(compartidos, key=lambda c: c["clave"])}


def a_evidencia(inst: Instantanea, fichas: dict) -> Evidencia | None:
    """Añade lo marcado por el consultor a la instantánea, con seudónimos en los usuarios."""
    if not any(fichas.get(h) for h in HOJAS):
        return None
    datos = {"usuarios": {inst.seudonimo(k): v for k, v in (fichas.get("usuarios") or {}).items()},
             "equipos": {k.upper(): v for k, v in (fichas.get("equipos") or {}).items()},
             "compartidos": dict(fichas.get("compartidos") or {}),
             "actualizado": fichas.get("actualizado")}
    ev = Evidencia(id="consultor/fichas", fuente="declaracion", agente="gobierno", sujeto="empresa",
                   tipo="fichas_consultor", datos=datos)
    return inst.agregar(ev)


def de_instantanea(inst: Instantanea) -> dict | None:
    ev = next(iter(inst.buscar(tipo="fichas_consultor")), None)
    return ev.datos if ev else None


def pendientes(inst: Instantanea, fichas: dict) -> dict[str, int]:
    """Cuántos elementos de cada hoja quedan sin marcar."""
    cand = candidatos(inst)
    return {h: sum(1 for x in cand[h] if x["clave"] not in (fichas.get(h) or {})) for h in HOJAS}
