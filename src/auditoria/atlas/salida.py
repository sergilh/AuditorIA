"""Lo que sale hacia el cliente pasa por este filtro antes de guardarse. Si encuentra algo que no debe salir,
bloquea la salida entera y lo dice, en vez de intentar borrarlo a medias."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_SECRETOS = [
    ("clave de AWS", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("clave privada", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----")),
    ("token de API", re.compile(r"\b(?:sk|pk|xox[baprs])-[A-Za-z0-9_-]{16,}")),
    ("cadena de conexión", re.compile(r"(?i)(?:password|passwd|pwd)\s*=\s*[^\s;&'\"]{6,}")),
    ("token de Microsoft", re.compile(r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}")),
]


class SalidaBloqueada(RuntimeError):
    pass


@dataclass
class Revision:
    ok: bool
    motivos: list[str] = field(default_factory=list)


def revisar(texto: str, cliente: str, otros_clientes: list[str] | tuple[str, ...] = ()) -> Revision:
    motivos = []
    for nombre, patron in _SECRETOS:
        if patron.search(texto):
            motivos.append(f"Contiene algo con forma de {nombre}.")
    for otro in otros_clientes:
        if otro and otro != cliente and otro.lower() in texto.lower():
            motivos.append("Menciona a otro cliente.")
            break
    return Revision(ok=not motivos, motivos=motivos)


def exigir(texto: str, cliente: str, otros_clientes=()) -> str:
    rev = revisar(texto, cliente, otros_clientes)
    if not rev.ok:
        raise SalidaBloqueada("; ".join(rev.motivos))
    return texto
