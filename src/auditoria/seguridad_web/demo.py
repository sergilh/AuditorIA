"""Web de demostración (todo ficticio y sin red): un WordPress de pyme con los fallos más habituales.

CVE y versiones ilustrativas para enseñar el servicio; no describen ninguna web real.
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit

from auditoria.escaneo.contexto import Certificado, RespuestaHTTP

_CAB = {"server": "Apache/2.4.29 (Ubuntu)", "x-powered-by": "PHP/7.4.3", "content-type": "text/html; charset=UTF-8"}

_PORTADA = """<!doctype html><html lang="es"><head><title>Gestoría Demo</title>
<meta name="generator" content="WordPress 6.1.1">
<link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css?ver=6.1.1">
<link rel="stylesheet" href="/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.3.1">
<link rel="stylesheet" href="/wp-content/plugins/revslider/public/assets/css/rs6.css?ver=6.2.2">
<link rel="stylesheet" href="/wp-content/themes/astra/style.css?ver=3.9.2">
<script src="/wp-includes/js/jquery/jquery.min.js?ver=1.12.4"></script>
<script src="http://cdn.ejemplo-externo.com/widget.js"></script>
</head><body>
<nav><a href="/">Inicio</a> <a href="/servicios/">Servicios</a> <a href="/area-clientes/">Área de clientes</a>
<a href="/contacto/">Contacto</a> <a href="/wp-login.php?action=logout">Salir</a></nav>
<h1>Asesoría fiscal, laboral y contable</h1>
<img src="/wp-content/uploads/2023/01/equipo.jpg"></body></html>"""

_PAGINAS = {
    "/servicios": "<html><body><b>Warning</b>:  Undefined variable $precio in /var/www/html/wp-content/themes/"
                  "astra/functions.php on line <b>212</b><h1>Servicios</h1><a href='/contacto/'>Pide cita</a>"
                  "</body></html>",
    "/contacto": "<html><body><form action='/wp-json/contact-form-7/v1/contact-forms/5/feedback' method='post'>"
                 "<input type='text' name='nombre'><input type='email' name='correo'><textarea></textarea>"
                 "<input type='file' name='adjunto'></form></body></html>",
    "/area-clientes": "<html><body><h1>Área de clientes</h1><form action='http://gestoria-demo.es/area-clientes/'"
                      " method='post'><input type='text' name='usuario'><input type='password' name='clave'>"
                      "</form></body></html>",
}

_FICHEROS = {
    "/.env": "APP_ENV=production\nDB_HOST=localhost\nDB_USER=gestoria\nDB_PASSWORD=ficticia\nSMTP_PASSWORD=x\n",
    "/wp-content/plugins/contact-form-7/readme.txt": "=== Contact Form 7 ===\nStable tag: 5.3.1\n",
    "/wp-content/plugins/revslider/readme.txt": "=== Slider Revolution ===\nStable tag: 6.2.2\n",
    "/wp-content/themes/astra/style.css": "/*\nTheme Name: Astra\nVersion: 3.9.2\n*/",
    "/xmlrpc.php": "XML-RPC server accepts POST requests only.",
    "/wp-content/uploads": "<html><head><title>Index of /wp-content/uploads</title></head><body><h1>Index of "
                           "/wp-content/uploads</h1><a href='2023/'>2023/</a></body></html>",
    "/wp-json/wp/v2/users": json.dumps([{"id": 1, "name": "Admin", "slug": "admin"},
                                        {"id": 2, "name": "Laura", "slug": "laura"}]),
}


class WebSeguridadDemo:
    def obtener(self, url: str) -> RespuestaHTTP:
        partes = urlsplit(url)
        if partes.scheme == "http" and partes.path in ("", "/"):
            return RespuestaHTTP(301, {"location": url.replace("http://", "https://", 1)})
        ruta = partes.path.rstrip("/") or "/"
        if ruta == "/":
            return RespuestaHTTP(200, {**_CAB, "set-cookie": "wordpress_test_cookie=WP; path=/\n"
                                                              "PHPSESSID=sesion-secreta-demo; path=/"}, _PORTADA)
        if ruta in _PAGINAS:
            return RespuestaHTTP(200, _CAB, _PAGINAS[ruta])
        if ruta in _FICHEROS:
            tipo = "application/json" if ruta.startswith("/wp-json") else "text/plain"
            if ruta.endswith(".php") or ruta.endswith("uploads"):
                tipo = "text/html; charset=UTF-8"
            return RespuestaHTTP(200, {**_CAB, "content-type": tipo}, _FICHEROS[ruta])
        if ruta == "/backup.zip":
            return RespuestaHTTP(200, {**_CAB, "content-type": "application/zip", "content-length": "48211022"})
        return RespuestaHTTP(404, _CAB, "<html><body>No encontrado</body></html>")

    def certificado(self, host: str) -> Certificado:
        return Certificado(valido=True, dias_restantes=12, emisor="R11 (Let's Encrypt)")

    def protocolos_antiguos(self, host: str) -> list[str]:
        return ["TLS 1.0"]


class FuenteWordPressDemo:
    ULTIMAS = {"core:wordpress": "6.7.1", "plugin:contact-form-7": "6.0.1", "plugin:revslider": None,
               "tema:astra": "4.8.8"}
    VULNS = {
        ("plugin", "contact-form-7"): [{"cve": "CVE-2020-35489", "titulo": "Subida de ficheros sin restricción",
                                        "cvss": 10.0, "corregida": "5.3.2"}],
        ("plugin", "revslider"): [{"cve": "CVE-2014-9734", "titulo": "Descarga de ficheros arbitrarios "
                                   "(ilustrativo)", "cvss": 7.5, "corregida": "6.2.23"}],
    }

    def ultima(self, tipo: str, slug: str) -> dict | None:
        v = self.ULTIMAS.get(f"{tipo}:{slug}")
        return {"version": v, "cerrado": False} if v else None

    def vulnerabilidades(self, tipo: str, slug: str, version: str) -> list[dict] | None:
        return list(self.VULNS.get((tipo, slug), []))


KEV_DEMO = {"CVE-2014-9734"}


class ResolutorSeguridadDemo:
    def __init__(self, valor_txt: str = ""):
        self.valor = valor_txt

    def txt(self, nombre: str) -> list[str]:
        return [self.valor] if self.valor and nombre.startswith("_auditoria.") else []

    def registros(self, nombre: str, tipo: str) -> list[str]:
        return []
