"""Registro de accesos a los datos de clientes: quién, cuándo, qué orden o página y de qué cliente.

Es un fichero de solo añadir (registro-accesos.jsonl en la carpeta de informes). Cada línea lleva el sello de la
anterior (cadena de sellos), así que cambiar, quitar o reordenar una línea se detecta con `auditoria registro
--verificar`. Con contraseña de datos, el sello es un HMAC con una clave derivada de ella: sin la contraseña no
se puede rehacer la cadena aunque se reescriba el fichero entero. Sin contraseña, el sello es un SHA-256 y solo
protege frente a cambios descuidados.

No guarda contenido de los clientes: solo el dominio, la acción y el fichero o la página. Con contraseña de
datos, cada línea además se guarda cifrada (como el resto de datos de clientes).
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import os
import platform
from datetime import datetime, timezone
from pathlib import Path

NOMBRE = "registro-accesos.jsonl"
_INICIO = "0" * 64
_CIFRADA = "C:"


def _a_linea(cuerpo: dict) -> str:
    from auditoria import cifrado

    texto = json.dumps(cuerpo, ensure_ascii=False)
    if cifrado.activo():
        import base64

        return _CIFRADA + base64.b64encode(cifrado.cifrar(texto.encode())).decode()
    return texto


def _de_linea(linea: str) -> dict:
    if linea.startswith(_CIFRADA):
        import base64

        from auditoria import cifrado

        return json.loads(cifrado.descifrar(base64.b64decode(linea[len(_CIFRADA):]), nombre="el registro de accesos"))
    return json.loads(linea)


def ruta(carpeta: Path) -> Path:
    return Path(carpeta) / NOMBRE


def _clave() -> bytes | None:
    from auditoria import cifrado

    try:
        contrasena = cifrado._contrasena()
    except cifrado.ErrorCifrado:
        return None
    return hashlib.sha256(b"AuditorIA registro de accesos\0" + contrasena.encode()).digest() if contrasena else None


def _sello(cuerpo: dict, clave: bytes | None) -> str:
    texto = json.dumps(cuerpo, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    if clave:
        return hmac.new(clave, texto, hashlib.sha256).hexdigest()
    return hashlib.sha256(texto).hexdigest()


def _ultima(fichero: Path) -> dict | None:
    if not fichero.exists() or fichero.stat().st_size == 0:
        return None
    with fichero.open("rb") as f:
        f.seek(0, os.SEEK_END)
        pos = f.tell()
        trozo = b""
        while pos > 0 and trozo.count(b"\n") < 2:
            salto = min(4096, pos)
            pos -= salto
            f.seek(pos)
            trozo = f.read(salto) + trozo
    lineas = [x for x in trozo.splitlines() if x.strip()]
    return _de_linea(lineas[-1].decode()) if lineas else None


def _usuario() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - sin usuario conocido, se registra igual
        return "desconocido"


def registrar(carpeta: Path, accion: str, dominio: str = "", detalle: str = "") -> None:
    """Añade una línea al registro. Nunca para el trabajo: si no se puede escribir, se avisa y se sigue."""
    from auditoria import cifrado

    try:
        fichero = ruta(carpeta)
        fichero.parent.mkdir(parents=True, exist_ok=True)
        ultima = _ultima(fichero)
        clave = _clave()
        cuerpo = {
            "n": (ultima["n"] + 1) if ultima else 1,
            "fecha": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "usuario": _usuario(),
            "equipo": platform.node(),
            "accion": accion,
            "dominio": dominio,
            "detalle": detalle[:300],
            "anterior": ultima["sello"] if ultima else _INICIO,
            "con_clave": clave is not None,
        }
        cuerpo["sello"] = _sello(cuerpo, clave)
        with fichero.open("a", encoding="utf-8") as f:
            f.write(_a_linea(cuerpo) + "\n")
    except (OSError, ValueError, KeyError, cifrado.ErrorCifrado) as exc:
        import sys

        print(f"AVISO: no se pudo anotar en el registro de accesos: {exc}", file=sys.stderr)


def leer(carpeta: Path) -> list[dict]:
    fichero = ruta(carpeta)
    if not fichero.exists():
        return []
    return [_de_linea(x) for x in fichero.read_text(encoding="utf-8").splitlines() if x.strip()]


def verificar(carpeta: Path) -> tuple[bool, str]:
    """Comprueba la cadena entera. Devuelve (correcto, explicación)."""
    from auditoria import cifrado

    try:
        lineas = leer(carpeta)
    except (OSError, ValueError, cifrado.ErrorCifrado) as exc:
        return False, f"El registro no se puede leer: {exc}"
    if not lineas:
        return True, "El registro está vacío."
    clave = _clave()
    anterior = _INICIO
    sin_comprobar = 0
    for i, linea in enumerate(lineas, 1):
        cuerpo = {k: v for k, v in linea.items() if k != "sello"}
        if linea.get("n") != i:
            return False, f"Línea {i}: falta o sobra una entrada (número {linea.get('n')})."
        if linea.get("anterior") != anterior:
            return False, f"Línea {i}: no encadena con la anterior (se ha quitado, cambiado o movido algo)."
        if linea.get("con_clave") and clave is None:
            sin_comprobar += 1
        elif not hmac.compare_digest(_sello(cuerpo, clave if linea.get("con_clave") else None), linea.get("sello", "")):
            return False, f"Línea {i} ({linea.get('fecha')}): el contenido no coincide con su sello (se ha cambiado)."
        anterior = linea["sello"]
    nota = (f" {sin_comprobar} entradas selladas con la contraseña de datos no se han podido comprobar porque no "
            "está disponible." if sin_comprobar else "")
    return sin_comprobar == 0, (f"Correcto: {len(lineas)} entradas encadenadas, de {lineas[0]['fecha'][:10]} a "
                                f"{lineas[-1]['fecha'][:10]}. Último sello: {anterior[:16]}.{nota}")
