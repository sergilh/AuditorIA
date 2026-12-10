"""Borrado automático de los datos en bruto de un cliente cuando ya se le entregó el informe.

La entrega es la firma del consultor. Pasados los días de conservación (30 por defecto, o lo que diga
AUDITORIA_DIAS_CONSERVACION), se borran las evidencias en bruto (equipos, red, conectores, instantánea, pruebas
subidas, fichas con nombres reales...) y se queda solo lo entregado: el informe, el resumen, los documentos, la
sesión con la firma y la foto de los hallazgos finales para comparar el año siguiente.

Se ejecuta solo al abrir el panel o la orden guiada, y a mano con `auditoria conservacion`.
"""

from __future__ import annotations

import json
import os
import shutil
from datetime import date, datetime
from pathlib import Path

from auditoria import cifrado, registro

VARIABLE = "AUDITORIA_DIAS_CONSERVACION"
DIAS_POR_DEFECTO = 30
# Lo que se conserva tras la entrega (DOMINIO.<sufijo>). Todo lo demás del cliente se borra.
SE_CONSERVA = ("sesion.json", "md", "html", "resumen.html", "hallazgos.json", "agentes.json", "purgado.json",
               "plan.md", "plan.html", "acta.md", "acta.html", "normas-ia.md", "normas-ia.html")


def dias_conservacion() -> int:
    try:
        return max(0, int(os.environ.get(VARIABLE, DIAS_POR_DEFECTO)))
    except ValueError:
        return DIAS_POR_DEFECTO


def fecha_entrega(almacen, dominio: str) -> date | None:
    try:
        firma = (almacen.sesion(dominio).revision or {}).get("firma")
    except (OSError, ValueError, cifrado.ErrorCifrado):
        return None
    if not firma or not firma.get("fecha"):
        return None
    return datetime.fromisoformat(firma["fecha"]).date()


def purgado(carpeta: Path, dominio: str) -> bool:
    return (Path(carpeta) / f"{dominio}.purgado.json").exists()


def en_bruto(almacen, dominio: str) -> list[Path]:
    """Lo que se borraría de este cliente: todo menos lo entregado."""
    return [r for r in almacen.ficheros_de(dominio)
            if r.is_dir() or r.name.removeprefix(dominio + ".") not in SE_CONSERVA]


def caducados(almacen, hoy: date | None = None, dias: int | None = None) -> list[tuple[str, date, list[Path]]]:
    hoy = hoy or date.today()
    dias = dias_conservacion() if dias is None else dias
    salida = []
    for dominio in almacen.dominios():
        entrega = fecha_entrega(almacen, dominio)
        if entrega is None or (hoy - entrega).days < dias:
            continue
        rutas = en_bruto(almacen, dominio)
        if rutas:
            salida.append((dominio, entrega, rutas))
    return salida


def purgar(almacen, dominio: str, entrega: date, rutas: list[Path]) -> None:
    for r in rutas:
        shutil.rmtree(r) if r.is_dir() else r.unlink(missing_ok=True)
    marca = almacen.ruta(dominio, "purgado.json")
    cifrado.escribir_texto(marca, json.dumps({"entregado": entrega.isoformat(), "purgado": date.today().isoformat(),
                                              "borrado": [r.name for r in rutas]}, ensure_ascii=False, indent=2))
    registro.registrar(almacen.carpeta, "borrado automático de datos en bruto", dominio,
                       f"{len(rutas)} elementos, entregado el {entrega.isoformat()}")


def aplicar(carpeta: Path, mostrar=print, hoy: date | None = None) -> int:
    """Borra lo caducado de todos los clientes y lo cuenta. Devuelve cuántos clientes se han purgado."""
    from auditoria.web.almacen import AlmacenLocal

    almacen = AlmacenLocal(Path(carpeta))
    hechos = caducados(almacen, hoy)
    for dominio, entrega, rutas in hechos:
        purgar(almacen, dominio, entrega, rutas)
        mostrar(f"Conservación: {dominio} se entregó el {entrega.isoformat()}; borrados {len(rutas)} elementos en "
                f"bruto. Se conservan el informe, el resumen, los documentos y la firma.")
    return len(hechos)
