"""Bases de datos encontradas en los equipos: normalización y fin de soporte de cada versión.

El recolector solo lee configuración (registro, servicios, puertos en escucha y la fecha de la última copia en
la carpeta de copias de SQL Server). No entra en la base de datos ni prueba contraseñas.

Fechas de fin de soporte (último día con parches de seguridad gratuitos) según el ciclo de vida publicado por
cada fabricante. La revisión semanal de la herramienta debe actualizarlas cuando salgan versiones nuevas.
"""

from __future__ import annotations

import re
from datetime import date

# SQL Server: número de versión principal → (nombre comercial, fin del soporte extendido).
# https://learn.microsoft.com/lifecycle/products/?terms=sql%20server
SQL_SERVER = {
    "9": ("SQL Server 2005", date(2016, 4, 12)),
    "10.0": ("SQL Server 2008", date(2019, 7, 9)),
    "10.50": ("SQL Server 2008 R2", date(2019, 7, 9)),
    "11": ("SQL Server 2012", date(2022, 7, 12)),
    "12": ("SQL Server 2014", date(2024, 7, 9)),
    "13": ("SQL Server 2016", date(2026, 7, 14)),
    "14": ("SQL Server 2017", date(2027, 10, 12)),
    "15": ("SQL Server 2019", date(2030, 1, 8)),
    "16": ("SQL Server 2022", date(2033, 1, 11)),
}
# MySQL (https://www.mysql.com/support/eol-notice.html) y PostgreSQL (https://www.postgresql.org/support/versioning/)
MYSQL = {"5.5": date(2018, 12, 31), "5.6": date(2021, 2, 28), "5.7": date(2023, 10, 31), "8.0": date(2026, 4, 30),
         "8.4": date(2032, 4, 30)}
POSTGRESQL = {"9.6": date(2021, 11, 11), "10": date(2022, 11, 10), "11": date(2023, 11, 9), "12": date(2024, 11, 21),
              "13": date(2025, 11, 13), "14": date(2026, 11, 12), "15": date(2027, 11, 11), "16": date(2028, 11, 9),
              "17": date(2029, 11, 8)}

# Motores que, por defecto o muy a menudo, aceptan conexiones sin contraseña: abiertos a la red son un fallo grave.
SIN_CLAVE_POR_DEFECTO = {"Redis", "MongoDB", "Elasticsearch"}
# Puertos de bases de datos que la sonda busca en la red.
PUERTOS = {1433: "SQL Server", 3050: "Firebird", 3306: "MySQL/MariaDB", 5432: "PostgreSQL", 6379: "Redis",
           9200: "Elasticsearch", 27017: "MongoDB"}
PUERTOS_SIN_CLAVE = {6379, 9200, 27017}


def _version_sql(version: str) -> str | None:
    partes = (version or "").split(".")
    if not partes or not partes[0].isdigit():
        return None
    if partes[0] == "10" and len(partes) > 1:
        return "10.50" if partes[1].startswith("5") else "10.0"
    return partes[0]


def soporte(motor: str, version: str | None) -> tuple[str | None, date | None]:
    """(nombre legible de la versión, fin de soporte) o (None, None) si no se conoce."""
    version = str(version or "")
    if motor == "SQL Server":
        clave = _version_sql(version)
        if clave in SQL_SERVER:
            return SQL_SERVER[clave]
        return None, None
    m = re.match(r"(\d+)\.(\d+)", version)
    if not m:
        return None, None
    if motor == "MySQL":
        clave = f"{m.group(1)}.{m.group(2)}"
        return (f"MySQL {clave}", MYSQL[clave]) if clave in MYSQL else (None, None)
    if motor == "PostgreSQL":
        clave = m.group(1) if int(m.group(1)) >= 10 else f"{m.group(1)}.{m.group(2)}"
        return (f"PostgreSQL {clave}", POSTGRESQL[clave]) if clave in POSTGRESQL else (None, None)
    return None, None


def _local(direccion: str) -> bool:
    return direccion.startswith("127.") or direccion in ("::1", "localhost")


def normalizar(lista, fecha: date) -> list[dict]:
    """Bases de datos de un equipo, con lo que se usa en las comprobaciones."""
    salida = []
    for b in lista if isinstance(lista, list) else [lista] if isinstance(lista, dict) else []:
        if not isinstance(b, dict) or not b.get("motor"):
            continue
        motor = str(b["motor"])
        nombre, fin = soporte(motor, b.get("version"))
        escucha = [e for e in b.get("escucha") or [] if isinstance(e, dict)]
        salida.append({
            "motor": motor, "instancia": b.get("instancia"), "version": b.get("version"),
            "edicion": b.get("edicion"), "producto": nombre, "fin_soporte": fin.isoformat() if fin else None,
            "sin_soporte": (fin < fecha) if fin else None,
            "en_marcha": b.get("en_marcha"),
            "puertos": sorted({e.get("puerto") for e in escucha if e.get("puerto")}),
            "abierta_a_la_red": any(not _local(str(e.get("direccion") or "")) for e in escucha) if escucha else None,
            "inicio_sesion": b.get("inicio_sesion"), "tcp": b.get("tcp"), "cifrado_forzado": b.get("cifrado_forzado"),
            "ultima_copia": b.get("ultima_copia"),
        })
    return salida
