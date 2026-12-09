"""Cifrado del resultado de la sonda con la clave pública del consultor.

La sonda se ejecuta en el PC del cliente y no debe llevar ningún secreto. Por eso usa cifrado híbrido:
genera una clave aleatoria, cifra el .zip con ella (AES-256-CBC + HMAC-SHA256) y guarda esa clave cifrada con
la clave pública RSA del consultor (OAEP). Solo la clave privada, que está en el equipo del consultor y
protegida con AUDITORIA_CLAVE_DATOS, puede abrirlo. Así el fichero que queda en el PC del cliente, o que viaja
por correo o por la asistencia remota, no se puede leer.

Formato (`.zip.cifrado`):
    MAGIA | longitud de la clave envuelta (2 bytes, big endian) | clave envuelta (RSA-OAEP-SHA1)
    | IV (16) | datos cifrados (AES-256-CBC, PKCS7) | HMAC-SHA256 de todo lo anterior (32)
La clave aleatoria tiene 64 bytes: los 32 primeros para AES y los 32 últimos para el HMAC.
OAEP con SHA-1 es lo que ofrece Windows PowerShell 5.1 (RSACryptoServiceProvider) y sigue siendo seguro
para envolver claves.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
from pathlib import Path

from auditoria import cifrado

MAGIA = b"AUDITORIA-SONDA-1\n"
EXTENSION = ".cifrado"
CARPETA_CLAVES = "claves"
PRIVADA = "sonda-privada.pem"
PUBLICA = "clave-publica.xml"
BITS = 3072


class ErrorPaquete(Exception):
    pass


def es_paquete(datos: bytes) -> bool:
    return datos.startswith(MAGIA)


def _rutas(carpeta_base: Path) -> tuple[Path, Path]:
    carpeta = Path(carpeta_base) / CARPETA_CLAVES
    return carpeta / PRIVADA, carpeta / PUBLICA


def _b64(n: int) -> str:
    return base64.b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).decode()


def publica_xml(publica) -> str:
    """Clave pública en el XML que entiende RSACryptoServiceProvider.FromXmlString (PowerShell 5.1)."""
    numeros = publica.public_numbers()
    return f"<RSAKeyValue><Modulus>{_b64(numeros.n)}</Modulus><Exponent>{_b64(numeros.e)}</Exponent></RSAKeyValue>"


def generar(carpeta_base: Path, reemplazar: bool = False) -> tuple[Path, Path]:
    """Crea el par de claves del consultor. La privada se guarda protegida con AUDITORIA_CLAVE_DATOS."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    privada_ruta, publica_ruta = _rutas(carpeta_base)
    if privada_ruta.exists() and not reemplazar:
        raise ErrorPaquete(f"Ya hay claves en {privada_ruta.parent}. Si las cambias, no podrás abrir los .cifrado "
                           "hechos con la clave anterior (usa --reemplazar si es lo que quieres).")
    if not cifrado.activo():
        raise ErrorPaquete(f"Define antes {cifrado.VARIABLE}: protege la clave privada.")
    clave = rsa.generate_private_key(public_exponent=65537, key_size=BITS)
    pem = clave.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.BestAvailableEncryption(os.environ[cifrado.VARIABLE].encode()))
    cifrado.escribir_bytes(privada_ruta, pem)
    publica_ruta.write_text(publica_xml(clave.public_key()), encoding="utf-8")
    return privada_ruta, publica_ruta


def _privada(carpeta_base: Path):
    from cryptography.hazmat.primitives import serialization

    privada_ruta, _ = _rutas(carpeta_base)
    if not privada_ruta.exists():
        raise ErrorPaquete(f"No hay clave privada en {privada_ruta}: genera las claves con `auditoria claves`.")
    contrasena = os.environ.get(cifrado.VARIABLE)
    if not contrasena:
        raise ErrorPaquete(f"Para abrir el resultado cifrado de la sonda define {cifrado.VARIABLE}.")
    try:
        return serialization.load_pem_private_key(cifrado.leer_bytes(privada_ruta), contrasena.encode())
    except ValueError as exc:
        raise ErrorPaquete("No se pudo abrir la clave privada: contraseña de datos incorrecta.") from exc


def cifrar_paquete(datos: bytes, publica) -> bytes:
    """Lo mismo que hace la sonda en PowerShell (para pruebas y para el recolector de Mac en el futuro)."""
    from cryptography.hazmat.primitives import hashes, padding
    from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    clave, iv = os.urandom(64), os.urandom(16)
    envuelta = publica.encrypt(clave, rsa_padding.OAEP(mgf=rsa_padding.MGF1(hashes.SHA1()),  # noqa: S303
                                                       algorithm=hashes.SHA1(), label=None))
    relleno = padding.PKCS7(128).padder()
    cifrador = Cipher(algorithms.AES(clave[:32]), modes.CBC(iv)).encryptor()
    cuerpo = cifrador.update(relleno.update(datos) + relleno.finalize()) + cifrador.finalize()
    sin_mac = MAGIA + len(envuelta).to_bytes(2, "big") + envuelta + iv + cuerpo
    return sin_mac + hmac.new(clave[32:], sin_mac, hashlib.sha256).digest()


def descifrar_paquete(datos: bytes, carpeta_base: Path, nombre: str = "fichero") -> bytes:
    from cryptography.hazmat.primitives import hashes, padding
    from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    if not es_paquete(datos):
        raise ErrorPaquete(f"{nombre}: no es un resultado cifrado de la sonda.")
    privada = _privada(carpeta_base)
    try:
        pos = len(MAGIA)
        largo = int.from_bytes(datos[pos:pos + 2], "big")
        envuelta = datos[pos + 2:pos + 2 + largo]
        iv = datos[pos + 2 + largo:pos + 18 + largo]
        cuerpo, mac = datos[pos + 18 + largo:-32], datos[-32:]
        if len(envuelta) != largo or len(iv) != 16 or not cuerpo or len(cuerpo) % 16:
            raise ValueError("tamaños")
        clave = privada.decrypt(envuelta, rsa_padding.OAEP(mgf=rsa_padding.MGF1(hashes.SHA1()),  # noqa: S303
                                                          algorithm=hashes.SHA1(), label=None))
    except ValueError as exc:
        raise ErrorPaquete(f"{nombre}: no se puede abrir (dañado o cifrado con otra clave).") from exc
    if len(clave) != 64 or not hmac.compare_digest(hmac.new(clave[32:], datos[:-32], hashlib.sha256).digest(), mac):
        raise ErrorPaquete(f"{nombre}: el fichero se ha modificado o está dañado.")
    descifrador = Cipher(algorithms.AES(clave[:32]), modes.CBC(iv)).decryptor()
    quitar = padding.PKCS7(128).unpadder()
    try:
        return quitar.update(descifrador.update(cuerpo) + descifrador.finalize()) + quitar.finalize()
    except ValueError as exc:
        raise ErrorPaquete(f"{nombre}: el fichero está dañado.") from exc
