"""Cifrado de los datos de clientes guardados en el equipo del consultor.

Todo lo que la herramienta guarda de un cliente (evidencias, equipos, pruebas, hallazgos, informes) pasa por
`escribir_*` y `leer_*`. Si está definida la variable de entorno AUDITORIA_CLAVE_DATOS, los ficheros se guardan
cifrados con AES-256-GCM y una clave derivada de esa contraseña con scrypt (sal distinta en cada fichero).
El nombre del fichero no cambia: un fichero cifrado empieza por la cabecera `CABECERA`.

Leer es transparente: un fichero sin cifrar (anterior a esta versión) se lee tal cual. Sin la contraseña,
un fichero cifrado no se puede leer y se avisa con un error claro.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

VARIABLE = "AUDITORIA_CLAVE_DATOS"
CABECERA = b"AUDITORIA-CIFRADO-1\n"
MIN_LONGITUD = 12
_SAL = 16
_NONCE = 12


class ErrorCifrado(Exception):
    pass


# En Windows la contraseña también se puede guardar protegida con DPAPI (la protección de datos del propio Windows):
# solo la puede abrir el mismo usuario en el mismo equipo. Es más seguro que la variable de entorno, que Windows
# guarda en claro en el registro, y evita perderla. La variable, si está definida, manda.
_ENTROPIA = b"AuditorIA - clave de datos"
_ES_WINDOWS = os.name == "nt"


def almacen_windows() -> Path:
    return Path(os.environ.get("APPDATA") or Path.home()) / "AuditorIA" / "clave-datos.dpapi"


def _dpapi(datos: bytes, proteger: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def blob(b: bytes):
        buffer = ctypes.create_string_buffer(b, len(b))
        return Blob(len(b), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))), buffer

    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    entrada, _b1 = blob(datos)
    entropia, _b2 = blob(_ENTROPIA)
    salida = Blob()
    sin_ventanas = 0x1  # CRYPTPROTECT_UI_FORBIDDEN
    if proteger:
        ok = crypt32.CryptProtectData(ctypes.byref(entrada), ctypes.c_wchar_p("AuditorIA"), ctypes.byref(entropia),
                                      None, None, sin_ventanas, ctypes.byref(salida))
    else:
        ok = crypt32.CryptUnprotectData(ctypes.byref(entrada), None, ctypes.byref(entropia), None, None,
                                        sin_ventanas, ctypes.byref(salida))
    if not ok:
        raise ErrorCifrado("Windows no pudo abrir la clave guardada (¿otro usuario u otro equipo?).")
    try:
        return ctypes.string_at(salida.pbData, salida.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(salida.pbData, ctypes.c_void_p))


def guardar_en_windows(contrasena: str) -> Path:
    if not _ES_WINDOWS:
        raise ErrorCifrado("Guardar la clave protegida solo está disponible en Windows; usa la variable "
                           f"{VARIABLE}.")
    if len(contrasena) < MIN_LONGITUD:
        raise ErrorCifrado(f"La contraseña debe tener al menos {MIN_LONGITUD} caracteres.")
    ruta = almacen_windows()
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_bytes(_dpapi(contrasena.encode("utf-8"), proteger=True))
    _contrasena_guardada.cache_clear()
    return ruta


def quitar_de_windows() -> bool:
    ruta = almacen_windows()
    existia = ruta.exists()
    ruta.unlink(missing_ok=True)
    _contrasena_guardada.cache_clear()
    return existia


@lru_cache(maxsize=1)
def _contrasena_guardada() -> str | None:
    if not _ES_WINDOWS:
        return None
    ruta = almacen_windows()
    if not ruta.exists():
        return None
    return _dpapi(ruta.read_bytes(), proteger=False).decode("utf-8")


def origen() -> str | None:
    """De dónde sale la contraseña: «variable», «windows» o None si no hay."""
    if os.environ.get(VARIABLE):
        return "variable"
    return "windows" if _contrasena_guardada() else None


def _contrasena() -> str | None:
    valor = os.environ.get(VARIABLE) or _contrasena_guardada()
    if not valor:
        return None
    if len(valor) < MIN_LONGITUD:
        raise ErrorCifrado(f"La contraseña de {VARIABLE} debe tener al menos {MIN_LONGITUD} caracteres.")
    return valor


def activo() -> bool:
    """True si los ficheros nuevos se guardan cifrados."""
    return _contrasena() is not None


@lru_cache(maxsize=256)
def _clave(contrasena: str, sal: bytes) -> bytes:
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    return Scrypt(salt=sal, length=32, n=2**15, r=8, p=1).derive(contrasena.encode("utf-8"))


def esta_cifrado(datos: bytes) -> bool:
    return datos.startswith(CABECERA)


def cifrar(datos: bytes, contrasena: str | None = None) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    contrasena = contrasena or _contrasena()
    if contrasena is None:
        raise ErrorCifrado(f"Falta la contraseña de datos: define la variable {VARIABLE} o guárdala con «clave-datos guardar».")
    sal, nonce = os.urandom(_SAL), os.urandom(_NONCE)
    return CABECERA + sal + nonce + AESGCM(_clave(contrasena, sal)).encrypt(nonce, datos, CABECERA)


def descifrar(datos: bytes, contrasena: str | None = None, nombre: str = "fichero") -> bytes:
    if not esta_cifrado(datos):
        return datos
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    contrasena = contrasena or _contrasena()
    if contrasena is None:
        raise ErrorCifrado(f"{nombre} está cifrado: define la variable {VARIABLE} con tu contraseña de datos o guárdala "
                           "una vez con «python -m auditoria.cli clave-datos guardar».")
    cuerpo = datos[len(CABECERA):]
    if len(cuerpo) < _SAL + _NONCE + 16:
        raise ErrorCifrado(f"{nombre}: fichero cifrado dañado.")
    sal, nonce, resto = cuerpo[:_SAL], cuerpo[_SAL:_SAL + _NONCE], cuerpo[_SAL + _NONCE:]
    try:
        return AESGCM(_clave(contrasena, sal)).decrypt(nonce, resto, CABECERA)
    except InvalidTag as exc:
        raise ErrorCifrado(f"{nombre}: contraseña de datos incorrecta o fichero alterado.") from exc


# ---------- lectura y escritura de ficheros

def escribir_bytes(ruta: Path, datos: bytes) -> Path:
    """Guarda `datos`; cifrados si hay contraseña. Se escribe en un temporal y se renombra al final."""
    ruta = Path(ruta)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    contenido = cifrar(datos) if activo() else datos
    temporal = ruta.with_name(ruta.name + ".tmp")
    temporal.write_bytes(contenido)
    os.replace(temporal, ruta)
    return ruta


def escribir_texto(ruta: Path, texto: str) -> Path:
    return escribir_bytes(ruta, texto.encode("utf-8"))


def leer_bytes(ruta: Path) -> bytes:
    ruta = Path(ruta)
    return descifrar(ruta.read_bytes(), nombre=ruta.name)


def leer_texto(ruta: Path) -> str:
    return leer_bytes(ruta).decode("utf-8-sig")


# ---------- carpetas enteras (cifrar lo que ya existía, sacar una copia legible)

def cifrar_carpeta(carpeta: Path) -> list[Path]:
    """Cifra en su sitio todos los ficheros sin cifrar de `carpeta` (y subcarpetas). Devuelve los cifrados."""
    if not activo():
        raise ErrorCifrado(f"Define la variable {VARIABLE} (o «clave-datos guardar») antes de cifrar.")
    hechos = []
    for ruta in sorted(Path(carpeta).rglob("*")):
        if not ruta.is_file() or ruta.name.endswith(".tmp") or ruta.name == ".demo":
            continue
        datos = ruta.read_bytes()
        if esta_cifrado(datos):
            continue
        escribir_bytes(ruta, datos)
        hechos.append(ruta)
    return hechos


def descifrar_a(origen: Path, destino: Path) -> Path:
    """Copia legible de un fichero (por ejemplo, el informe para entregarlo al cliente)."""
    destino = Path(destino)
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_bytes(leer_bytes(origen))
    return destino
