"""Recorre la web como lo haría un visitante: solo GET, sin enviar formularios y sin entrar en enlaces que
puedan cambiar algo (cerrar sesión, borrar, darse de baja, añadir al carrito...)."""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from html.parser import HTMLParser

from auditoria.escaneo.contexto import ErrorFuente, RespuestaHTTP
from auditoria.seguridad_web.alcance import Parado

MAX_PAGINAS = 40
MAX_VARIANTES = 3  # misma ruta con distinta consulta (?page=1, ?page=2...)
_PELIGROSAS = re.compile(r"logout|log-out|salir|cerrar[-_]?sesion|delete|borrar|eliminar|remove|unsubscribe|"
                         r"darse[-_]de[-_]baja|add[-_]to[-_]cart|add-to-cart|cart/add|action=|wp-admin|"
                         r"wp-login|reset|password|nonce=|token=", re.I)
_ESTATICOS = re.compile(r"\.(?:jpe?g|png|gif|webp|svg|ico|bmp|pdf|zip|rar|7z|gz|tar|mp4|mp3|webm|avi|mov|"
                        r"woff2?|ttf|eot|otf|css|js|map|xml|json|docx?|xlsx?|pptx?|csv|txt)$", re.I)


@dataclass
class Formulario:
    pagina: str
    accion: str
    metodo: str
    campos: list[str]  # tipos de campo (text, password, email, file...)
    nombres: list[tuple[str, str]] = field(default_factory=list)  # (tipo, nombre) de cada campo
    pegar_bloqueado: bool = False  # algún campo de contraseña impide pegar (onpaste)


@dataclass
class Recorrido:
    paginas: dict[str, RespuestaHTTP] = field(default_factory=dict)
    formularios: list[Formulario] = field(default_factory=list)
    recursos: set[str] = field(default_factory=set)  # scripts, estilos, imágenes, iframes (URL absolutas)
    recursos_por_pagina: dict[str, list[tuple[str, str]]] = field(default_factory=dict)  # (etiqueta, URL)
    meta_generator: list[str] = field(default_factory=list)
    con_integridad: set[str] = field(default_factory=set)  # scripts y estilos con atributo integrity (SRI)
    saltadas: list[str] = field(default_factory=list)
    errores: list[str] = field(default_factory=list)
    parado: str = ""


class _Analizador(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.enlaces: list[str] = []
        self.recursos: list[tuple[str, str]] = []
        self.formularios: list[dict] = []
        self.generator: list[str] = []
        self.integridad: list[str] = []
        self._form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("script", "link") and a.get("integrity") and (a.get("src") or a.get("href")):
            self.integridad.append(a.get("src") or a.get("href"))
        if tag == "a" and a.get("href"):
            self.enlaces.append(a["href"])
        elif tag in ("script", "img", "iframe", "embed", "source", "audio", "video") and a.get("src"):
            self.recursos.append((tag, a["src"]))
        elif tag == "link" and a.get("href"):
            self.recursos.append(("link", a["href"]))
        elif tag == "meta" and a.get("name", "").lower() == "generator" and a.get("content"):
            self.generator.append(a["content"])
        elif tag == "form":
            self._form = {"accion": a.get("action", ""), "metodo": (a.get("method") or "get").lower(), "campos": [],
                          "nombres": [], "pegar": False}
            self.formularios.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None:
            tipo = (a.get("type") or ("text" if tag == "input" else tag)).lower()
            self._form["campos"].append(tipo)
            self._form["nombres"].append((tipo, (a.get("name") or a.get("id") or "").lower()))
            if "return false" in a.get("onpaste", "").lower() and (tipo == "password" or "pass" in a.get("name", "")):
                self._form["pegar"] = True

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def _normalizar(base: str, enlace: str) -> str | None:
    enlace = enlace.strip()
    if not enlace or enlace.startswith(("mailto:", "tel:", "javascript:", "data:", "#")):
        return None
    url = urllib.parse.urljoin(base, enlace)
    partes = urllib.parse.urlsplit(url)
    if partes.scheme not in ("http", "https"):
        return None
    return urllib.parse.urlunsplit((partes.scheme, partes.netloc.lower(), partes.path or "/", partes.query, ""))


def analizar_html(url: str, cuerpo: str) -> _Analizador:
    a = _Analizador()
    try:
        a.feed(cuerpo)
    except Exception:  # noqa: BLE001 - un HTML roto no para el recorrido
        pass
    return a


def recorrer(cliente, inicio: str, alcance, max_paginas: int = MAX_PAGINAS) -> Recorrido:
    r = Recorrido()
    cola = [inicio]
    vistos = {inicio}
    variantes: dict[str, int] = {}
    while cola and len(r.paginas) < max_paginas:
        url = cola.pop(0)
        try:
            resp = cliente.obtener(url)
            saltos = 0
            while 300 <= resp.estado < 400 and resp.cabecera("location") and saltos < 3:
                destino = _normalizar(url, resp.cabecera("location") or "")
                if not destino or not alcance.permite(destino) or destino in r.paginas:
                    break
                url, resp, saltos = destino, cliente.obtener(destino), saltos + 1
        except Parado as exc:
            r.parado = str(exc)
            break
        except ErrorFuente as exc:
            r.errores.append(str(exc)[:200])
            continue
        if resp.estado >= 400 or not resp.cuerpo:
            continue
        r.paginas[url] = resp
        a = analizar_html(url, resp.cuerpo)
        r.meta_generator += a.generator
        recursos = []
        for etiqueta, src in a.recursos:
            absoluta = _normalizar(url, src)
            if absoluta:
                r.recursos.add(absoluta)
                recursos.append((etiqueta, absoluta))
        r.recursos_por_pagina[url] = recursos
        for src in a.integridad:
            absoluta = _normalizar(url, src)
            if absoluta:
                r.con_integridad.add(absoluta)
        for f in a.formularios:
            r.formularios.append(Formulario(url, _normalizar(url, f["accion"]) or url, f["metodo"], f["campos"],
                                            f["nombres"], f["pegar"]))
        for enlace in a.enlaces:
            destino = _normalizar(url, enlace)
            if not destino or destino in vistos or not alcance.permite(destino):
                continue
            vistos.add(destino)
            if _PELIGROSAS.search(destino):
                r.saltadas.append(destino)
                continue
            if _ESTATICOS.search(urllib.parse.urlsplit(destino).path):
                r.recursos.add(destino)
                continue
            sin_consulta = destino.split("?")[0]
            variantes[sin_consulta] = variantes.get(sin_consulta, 0) + 1
            if variantes[sin_consulta] > MAX_VARIANTES:
                continue
            cola.append(destino)
    return r
