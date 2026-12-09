"""Lee un fichero de prueba y lo convierte en un bloque de contenido para la API de Claude.

Solo se guarda en la sesión el nombre, el tipo y la huella SHA-256: el fichero se queda donde está.
"""

from __future__ import annotations

import base64
import hashlib
import re
import zipfile
from dataclasses import dataclass
from pathlib import Path

IMAGENES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
            ".webp": "image/webp"}
TEXTO = {".txt", ".md", ".csv", ".log", ".json", ".xml", ".html", ".htm"}
MAX_IMAGEN = 5 * 1024 * 1024  # límite de la API por imagen
MAX_PDF = 30 * 1024 * 1024
MAX_CARACTERES = 150_000


class ErrorPrueba(ValueError):
    pass


@dataclass
class Prueba:
    nombre: str
    tipo: str
    sha256: str
    bloque: dict  # bloque de contenido de la API (image, document o text)
    texto: str | None = None  # para documentos de texto, por si se revisan sin IA

    def ficha(self) -> dict:
        return {"fichero": self.nombre, "tipo": self.tipo, "sha256": self.sha256}


def _texto_docx(datos: bytes) -> str:
    import io

    try:
        with zipfile.ZipFile(io.BytesIO(datos)) as z:
            xml = z.read("word/document.xml").decode("utf-8", errors="replace")
    except (zipfile.BadZipFile, KeyError) as exc:
        raise ErrorPrueba("El .docx está dañado o no es un documento de Word.") from exc
    xml = re.sub(r"</w:p>", "\n", xml)
    xml = re.sub(r"<w:tab/>", "\t", xml)
    texto = re.sub(r"<[^>]+>", "", xml)
    for entidad, caracter in (("&lt;", "<"), ("&gt;", ">"), ("&quot;", '"'), ("&apos;", "'"), ("&amp;", "&")):
        texto = texto.replace(entidad, caracter)
    return re.sub(r"\n{3,}", "\n\n", texto).strip()


def leer_prueba(ruta: Path) -> Prueba:
    if not ruta.is_file():
        raise ErrorPrueba(f"No existe el fichero {ruta}.")
    from auditoria import cifrado

    datos = cifrado.leer_bytes(ruta)
    huella = hashlib.sha256(datos).hexdigest()
    ext = ruta.suffix.lower()
    if ext in IMAGENES:
        if len(datos) > MAX_IMAGEN:
            raise ErrorPrueba("La imagen pasa de 5 MB: recórtala o guárdala en JPG.")
        bloque = {"type": "image", "source": {"type": "base64", "media_type": IMAGENES[ext],
                                              "data": base64.b64encode(datos).decode()}}
        return Prueba(ruta.name, "imagen", huella, bloque)
    if ext == ".pdf":
        if len(datos) > MAX_PDF:
            raise ErrorPrueba("El PDF pasa de 30 MB.")
        bloque = {"type": "document", "source": {"type": "base64", "media_type": "application/pdf",
                                                 "data": base64.b64encode(datos).decode()}, "title": ruta.name}
        return Prueba(ruta.name, "pdf", huella, bloque)
    if ext == ".docx":
        texto = _texto_docx(datos)
    elif ext in TEXTO:
        texto = datos.decode("utf-8", errors="replace")
    else:
        raise ErrorPrueba(f"Formato no admitido ({ext or 'sin extensión'}). Usa PNG, JPG, PDF, DOCX o texto.")
    if not texto.strip():
        raise ErrorPrueba("El documento está vacío.")
    if len(texto) > MAX_CARACTERES:
        texto = texto[:MAX_CARACTERES] + "\n[… documento recortado …]"
    bloque = {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": texto},
              "title": ruta.name}
    return Prueba(ruta.name, "texto", huella, bloque, texto)
