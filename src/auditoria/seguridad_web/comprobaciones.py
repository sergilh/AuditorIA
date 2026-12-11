"""Lo que se revisa en cualquier web, tenga o no WordPress. Nada de esto ataca: son peticiones GET normales,
las mismas que haría un navegador o un buscador, y nunca se leen ni se guardan los secretos que aparezcan."""

from __future__ import annotations

import re
import secrets
import urllib.parse
from dataclasses import dataclass, field

from auditoria.escaneo import web as web_base
from auditoria.escaneo.contexto import Contexto, ErrorFuente, RespuestaHTTP
from auditoria.modelos import Estado, Severidad
from auditoria.seguridad_web.alcance import Alcance, Parado
from auditoria.seguridad_web.modelos import HallazgoWeb, Prueba
from auditoria.seguridad_web.recorrido import Recorrido

S = Severidad

BLOQUEAR_FICHEROS = """# Apache (.htaccess en la raíz de la web)
<FilesMatch "^(\\.env|\\.git|\\.htpasswd|wp-config\\.php\\..*|.*\\.(sql|bak|old|zip|tar|gz|log))$">
  Require all denied
</FilesMatch>
RedirectMatch 404 /\\.git

# nginx (dentro del bloque server)
location ~ /\\.(?!well-known) { deny all; }
location ~* \\.(sql|bak|old|zip|tar|gz|log)$ { deny all; }"""

ARREGLO_CABECERAS = """# Apache (.htaccess)
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
Header always set X-Content-Type-Options "nosniff"
Header always set X-Frame-Options "SAMEORIGIN"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
Header unset X-Powered-By

# Cloudflare: SSL/TLS > Edge Certificates > HSTS (activar) y Rules > Transform Rules para el resto"""

ARREGLO_COOKIES = """# PHP (php.ini o panel del alojamiento)
session.cookie_secure = 1
session.cookie_httponly = 1
session.cookie_samesite = "Lax"
"""


@dataclass
class ContextoWeb:
    cliente: object  # ClientePrudente
    alcance: Alcance
    dominio: str
    base: str  # https://host-principal
    recorrido: Recorrido
    resolutor: object = None
    fuente_wp: object = None
    kev: set[str] = field(default_factory=set)
    tecnologias: dict = field(default_factory=dict)
    escaneo: Contexto | None = None  # fuentes públicas (DNS, CT, RDAP) para la superficie; su web es el cliente
    _pagina_inexistente: RespuestaHTTP | None = None
    _inexistente_probada: bool = False

    def obtener(self, ruta_o_url: str) -> RespuestaHTTP | None:
        """GET dentro del alcance; None si no responde. La parada (Parado) sí se propaga."""
        url = ruta_o_url if ruta_o_url.startswith("http") else self.base + ruta_o_url
        try:
            return self.cliente.obtener(url)
        except ErrorFuente:
            return None

    def inexistente(self) -> RespuestaHTTP | None:
        """Cómo responde la web a una página que no existe (para no confundir un «200 de mentira» con un fichero)."""
        if not self._inexistente_probada:
            self._inexistente_probada = True
            self._pagina_inexistente = self.obtener(f"/no-existe-{secrets.token_hex(6)}.txt")
        return self._pagina_inexistente

    def parece_real(self, resp: RespuestaHTTP) -> bool:
        falsa = self.inexistente()
        if falsa is None or falsa.estado != 200 or resp.estado != 200:
            return True
        a, b = len(resp.cuerpo or ""), len(falsa.cuerpo or "")
        return not (b and abs(a - b) <= max(200, b * 0.05))


def hallazgo(tipo: str, clave: str, **datos) -> HallazgoWeb:
    return HallazgoWeb(id=HallazgoWeb.nuevo_id(tipo, clave), tipo=tipo, **datos)


# --- Base: HTTPS, certificado, cabeceras y TLS (las mismas comprobaciones del diagnóstico) -----------------

_BASE = {
    "https": ({Estado.NO_CUMPLE: S.ALTA, Estado.PARCIAL: S.MEDIA}, "La web no fuerza el cifrado (HTTPS)",
              "Activar el certificado gratuito y redirigir todo a HTTPS (en Cloudflare: SSL/TLS > Edge "
              "Certificates > Always Use HTTPS).", "CWE-319"),
    "certificado": ({Estado.NO_CUMPLE: S.ALTA, Estado.PARCIAL: S.MEDIA}, "Problema con el certificado de la web",
                    "Renovar el certificado y dejar la renovación automática (Let's Encrypt o el alojamiento).",
                    "CWE-295"),
    "cabeceras": ({Estado.NO_CUMPLE: S.MEDIA, Estado.PARCIAL: S.BAJA}, "Faltan cabeceras de seguridad",
                  ARREGLO_CABECERAS, "CWE-693"),
    "tls": ({Estado.NO_CUMPLE: S.MEDIA}, "La web acepta cifrados antiguos (TLS 1.0/1.1)",
            "Dejar solo TLS 1.2 y 1.3 (en Cloudflare: SSL/TLS > Edge Certificates > Minimum TLS Version 1.2).",
            "CWE-326"),
}


def base(ctx: ContextoWeb) -> list[HallazgoWeb]:
    escaneo = Contexto(resolutor=ctx.resolutor, web=ctx.cliente)
    salida = []
    for nombre, (severidades, titulo, arreglo, cwe) in _BASE.items():
        try:
            res = web_base.COMPROBACIONES[nombre](escaneo, ctx.dominio)
        except ErrorFuente:
            continue
        if res.estado not in severidades:
            continue
        salida.append(hallazgo(
            f"base-{nombre}", ctx.dominio, titulo=titulo, severidad=severidades[res.estado], url=ctx.base + "/",
            descripcion=res.resumen + (" " + " ".join(res.detalles) if res.detalles else ""),
            evidencia={**res.evidencia, "repetir": nombre, "estado": res.estado.value}, arreglo=arreglo,
            referencias=[cwe]))
    return salida


# --- Ficheros que no deberían verse ---------------------------------------------------------------------

_WPCONFIG = r"DB_PASSWORD|DB_USER|DB_NAME"
_COPIA_WP = "Copia de wp-config.php legible (acceso a la base de datos)"
_BD = "Copia de la base de datos descargable"
# (ruta, patrón que lo confirma, gravedad, título, CWE, clase → tipo «fichero-<clase>»)
FICHEROS: list[tuple[str, str, Severidad, str, str, str]] = [
    ("/.env", r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=", S.CRITICA,
     "Fichero .env con la configuración (y normalmente contraseñas) a la vista", "CWE-538", "env"),
    ("/.git/HEAD", r"^ref: refs/", S.ALTA, "Repositorio .git publicado: se puede descargar el código de la web",
     "CWE-527", "git"),
    ("/.svn/entries", r"\A\s*\d{1,2}\s*\Z", S.ALTA, "Repositorio .svn publicado: se puede descargar el código",
     "CWE-527", "svn"),
    ("/wp-config.php.bak", _WPCONFIG, S.CRITICA, _COPIA_WP, "CWE-530", "config"),
    ("/wp-config.php~", _WPCONFIG, S.CRITICA, _COPIA_WP, "CWE-530", "config"),
    ("/wp-config.php.old", _WPCONFIG, S.CRITICA, _COPIA_WP, "CWE-530", "config"),
    ("/wp-config.php.save", _WPCONFIG, S.CRITICA, _COPIA_WP, "CWE-530", "config"),
    ("/.htpasswd", r"(?m)^[\w.@-]+:\S{6,}", S.ALTA, "Fichero de contraseñas .htpasswd a la vista", "CWE-538",
     "config"),
    ("/phpinfo.php", r"phpinfo\(\)|PHP Version", S.MEDIA, "Página phpinfo publicada (configuración del servidor)",
     "CWE-200", "phpinfo"),
    ("/info.php", r"phpinfo\(\)|PHP Version", S.MEDIA, "Página phpinfo publicada (configuración del servidor)",
     "CWE-200", "phpinfo"),
    ("/server-status", r"Apache Server Status", S.MEDIA, "Estado interno de Apache a la vista (server-status)",
     "CWE-200", "estado"),
    ("/debug.log", r"PHP (?:Notice|Warning|Fatal|Parse|Deprecated)", S.MEDIA, "Registro de errores publicado",
     "CWE-532", "log"),
    ("/wp-content/debug.log", r"PHP (?:Notice|Warning|Fatal|Parse|Deprecated)", S.MEDIA,
     "Registro de errores de WordPress publicado (debug.log)", "CWE-532", "log"),
    ("/adminer.php", r"Adminer", S.ALTA, "Panel de base de datos (Adminer) abierto a internet", "CWE-306", "panel"),
    ("/phpmyadmin/", r"phpMyAdmin", S.ALTA, "Panel de base de datos (phpMyAdmin) abierto a internet", "CWE-306",
     "panel"),
    ("/backup.sql", r"CREATE TABLE|INSERT INTO", S.CRITICA, _BD, "CWE-530", "bd"),
    ("/database.sql", r"CREATE TABLE|INSERT INTO", S.CRITICA, _BD, "CWE-530", "bd"),
    ("/dump.sql", r"CREATE TABLE|INSERT INTO", S.CRITICA, _BD, "CWE-530", "bd"),
    ("/actuator/env", r'"propertySources"|"activeProfiles"', S.ALTA,
     "Variables internas de la aplicación a la vista (Spring Actuator)", "CWE-215", "actuator"),
    ("/swagger.json", r'"swagger"\s*:|"openapi"\s*:', S.BAJA, "Documentación interna de la API publicada",
     "CWE-200", "api"),
    ("/openapi.json", r'"openapi"\s*:', S.BAJA, "Documentación interna de la API publicada", "CWE-200", "api"),
]
BINARIOS: list[str] = ["/backup.zip", "/backup.tar.gz", "/web.zip", "/www.zip", "/site.zip", "/wordpress.zip"]
_TIPOS_BINARIOS = re.compile(r"zip|gzip|x-tar|octet-stream|x-7z|x-rar|sql", re.I)


def _resumen_seguro(ruta: str, cuerpo: str) -> dict:
    """Lo mínimo para demostrar el hallazgo sin copiar secretos."""
    if ruta == "/.env":
        nombres = re.findall(r"(?m)^([A-Z][A-Z0-9_]{2,})\s*=", cuerpo)
        return {"variables": nombres[:12], "nota": "Solo se anotan los nombres, nunca los valores."}
    if "wp-config" in ruta:
        return {"contiene": sorted(set(re.findall(_WPCONFIG, cuerpo))), "nota": "No se copian los valores."}
    if ruta == "/.htpasswd":
        return {"usuarios": len(re.findall(r"(?m)^[\w.@-]+:", cuerpo)), "nota": "No se copian las contraseñas."}
    if ruta.endswith(".sql"):
        return {"tablas": len(re.findall(r"CREATE TABLE", cuerpo)), "nota": "No se guarda el contenido."}
    return {"tamano": len(cuerpo)}


def ficheros_expuestos(ctx: ContextoWeb) -> list[HallazgoWeb]:
    salida = []
    for ruta, patron, sev, titulo, cwe, clase in FICHEROS:
        resp = ctx.obtener(ruta)
        if resp is None or resp.estado != 200 or not resp.cuerpo or not ctx.parece_real(resp):
            continue
        if not re.search(patron, resp.cuerpo):
            continue
        url = ctx.base + ruta
        salida.append(hallazgo(f"fichero-{clase}", url, titulo=titulo, severidad=sev, url=url,
                               descripcion=f"Cualquiera puede descargar {ruta}. Se ha comprobado su contenido sin "
                                           "guardar ningún dato sensible.",
                               evidencia={"estado": resp.estado, **_resumen_seguro(ruta, resp.cuerpo)},
                               arreglo="Borrar el fichero del servidor (si hay contraseñas dentro, cambiarlas) y "
                                       "bloquear este tipo de ficheros:\n```\n" + BLOQUEAR_FICHEROS + "\n```",
                               referencias=[cwe], prueba=Prueba(url=url, patron=patron)))
    for ruta in BINARIOS + [f"/{ctx.dominio}.zip"]:
        resp = ctx.obtener(ruta)
        if resp is None or resp.estado != 200:
            continue
        tipo = resp.cabecera("content-type") or ""
        if "html" in tipo.lower() or not _TIPOS_BINARIOS.search(tipo):
            continue
        url = ctx.base + ruta
        salida.append(hallazgo("fichero-backup", url, titulo="Copia de seguridad de la web descargable",
                               severidad=S.ALTA,
                               url=url, descripcion=f"{ruta} se puede descargar ({tipo}). No se ha descargado: solo "
                                                    "se ha visto que existe.",
                               evidencia={"estado": resp.estado, "tipo": tipo,
                                          "tamano": resp.cabecera("content-length")},
                               arreglo="Sacar las copias de la carpeta pública y guardarlas fuera del servidor.\n```\n"
                                       + BLOQUEAR_FICHEROS + "\n```",
                               referencias=["CWE-530"], prueba=Prueba(url=url, binario=True)))
    return salida


# --- Listado de carpetas ----------------------------------------------------------------------------------

_LISTADO = r"<title>\s*Index of /|Directory listing for /|<h1>Index of /"


def listado_carpetas(ctx: ContextoWeb) -> list[HallazgoWeb]:
    carpetas = []
    for url in sorted(ctx.recorrido.recursos):
        if not ctx.alcance.permite(url):
            continue
        ruta = urllib.parse.urlsplit(url).path
        carpeta = ruta.rsplit("/", 1)[0] + "/"
        if carpeta != "/" and carpeta not in carpetas:
            carpetas.append(carpeta)
    candidatas = (["/wp-content/uploads/"] if ctx.tecnologias.get("wordpress") else []) + carpetas[:6]
    salida, vistas = [], set()
    for carpeta in candidatas:
        if carpeta in vistas:
            continue
        vistas.add(carpeta)
        resp = ctx.obtener(carpeta)
        if resp is None or resp.estado != 200 or not re.search(_LISTADO, resp.cuerpo or "", re.I):
            continue
        url = ctx.base + carpeta
        salida.append(hallazgo("listado", url, titulo="Carpeta con el contenido a la vista", severidad=S.MEDIA,
                               url=url, descripcion=f"{carpeta} enseña la lista de todos sus ficheros, incluidos los "
                                                    "que no están enlazados en la web (facturas, CV, copias...).",
                               evidencia={"estado": resp.estado}, referencias=["CWE-548"],
                               arreglo="Desactivar el listado de carpetas:\n```\n# Apache (.htaccess)\nOptions -Indexes"
                                       "\n\n# nginx\nautoindex off;\n```",
                               prueba=Prueba(url=url, patron=_LISTADO)))
    return salida


# --- Cookies -----------------------------------------------------------------------------------------------

_SESION = re.compile(r"sess|auth|token|login|^jsessionid|^asp\.net|^wordpress_|^wp-settings|^laravel|^ci_", re.I)


def cookies(ctx: ContextoWeb) -> list[HallazgoWeb]:
    problemas: dict[str, list[str]] = {}
    for url, resp in ctx.recorrido.paginas.items():
        for galleta in (resp.cabecera("set-cookie") or "").split("\n"):
            nombre = galleta.split("=", 1)[0].strip()
            if not nombre or not _SESION.search(nombre):
                continue
            faltan = [f for f in ("Secure", "HttpOnly", "SameSite")
                      if not re.search(rf";\s*{f}\b", galleta, re.I)]
            if faltan:
                problemas.setdefault(nombre, faltan)
    if not problemas:
        return []
    graves = any(f in ("Secure", "HttpOnly") for fs in problemas.values() for f in fs)
    return [hallazgo("cookies", ",".join(sorted(problemas)), titulo="Cookies de sesión sin protección",
                     severidad=S.MEDIA if graves else S.BAJA, url=ctx.base + "/",
                     descripcion="Las cookies que mantienen la sesión no llevan todas las protecciones: sin Secure "
                                 "pueden viajar sin cifrar, sin HttpOnly un script malicioso puede robarlas y sin "
                                 "SameSite se facilita que otra web actúe en nombre del usuario.",
                     evidencia={"cookies": {n: f"falta {', '.join(f)}" for n, f in problemas.items()}},
                     arreglo="```\n" + ARREGLO_COOKIES + "```", referencias=["CWE-614", "CWE-1004"])]


# --- Contenido mixto -------------------------------------------------------------------------------------

def contenido_mixto(ctx: ContextoWeb) -> list[HallazgoWeb]:
    activos, pasivos = set(), set()
    for pagina, recursos in ctx.recorrido.recursos_por_pagina.items():
        if not pagina.startswith("https://"):
            continue
        for etiqueta, url in recursos:
            if url.startswith("http://"):
                (activos if etiqueta in ("script", "iframe", "link", "embed") else pasivos).add(url)
    if not activos and not pasivos:
        return []
    return [hallazgo("mixto", ctx.dominio, titulo="La web carga elementos sin cifrar dentro de páginas HTTPS",
                     severidad=S.MEDIA if activos else S.BAJA, url=ctx.base + "/",
                     descripcion="Algunas páginas seguras cargan scripts o imágenes por HTTP. Un script cargado así "
                                 "puede ser cambiado por un atacante en una wifi pública.",
                     evidencia={"scripts": sorted(activos)[:8], "otros": sorted(pasivos)[:8]},
                     arreglo="Cambiar esos enlaces a https:// (en WordPress, el plugin «Better Search Replace» o, en "
                             "Cloudflare, SSL/TLS > Edge Certificates > Automatic HTTPS Rewrites).",
                     referencias=["CWE-319"])]


# --- Formularios de acceso -------------------------------------------------------------------------------

def formularios(ctx: ContextoWeb) -> list[HallazgoWeb]:
    salida = []
    for f in ctx.recorrido.formularios:
        if "password" not in f.campos:
            continue
        if f.pagina.startswith("http://") or f.accion.startswith("http://"):
            salida.append(hallazgo("login-http", f.accion, titulo="Contraseñas enviadas sin cifrar",
                                   severidad=S.ALTA, url=f.pagina,
                                   descripcion="Un formulario con contraseña se envía por HTTP: cualquiera en la misma "
                                               "red puede leerla.",
                                   evidencia={"pagina": f.pagina, "envia_a": f.accion}, referencias=["CWE-319"],
                                   arreglo="Servir la web solo por HTTPS y cambiar la dirección del formulario."))
        elif f.metodo == "get":
            salida.append(hallazgo("login-get", f.accion, titulo="Contraseñas en la dirección de la página",
                                   severidad=S.MEDIA, url=f.pagina,
                                   descripcion="El formulario envía la contraseña dentro de la URL (método GET): queda "
                                               "en el historial y en los registros del servidor.",
                                   evidencia={"pagina": f.pagina}, referencias=["CWE-598"],
                                   arreglo="Cambiar el formulario a method=\"post\"."))
    return salida


# --- Librerías JavaScript con fallos conocidos -------------------------------------------------------------

def _version(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


LIBRERIAS = [
    ("jQuery", re.compile(r"/jquery(?:\.min)?\.js\?(?:.*&)?ver=([\d.]+)|/jquery[-.]([\d.]+)(?:\.min)?\.js", re.I),
     lambda v: _version(v) < (3, 5, 0), ["CVE-2020-11022", "CVE-2020-11023"]),
    ("Bootstrap", re.compile(r"/bootstrap(?:\.bundle)?(?:\.min)?\.js\?(?:.*&)?ver=([\d.]+)|/bootstrap/([\d.]+)/",
                             re.I),
     lambda v: _version(v) < (3, 4, 1) or (4, 0, 0) <= _version(v) < (4, 3, 1), ["CVE-2019-8331"]),
]


def librerias(ctx: ContextoWeb) -> list[HallazgoWeb]:
    salida = []
    for nombre, patron, vulnerable, cves in LIBRERIAS:
        versiones = set()
        for url in ctx.recorrido.recursos:
            m = patron.search(url)
            if m:
                versiones.add(next(g for g in m.groups() if g))
        malas = sorted(v for v in versiones if vulnerable(v))
        if malas:
            salida.append(hallazgo("libreria", nombre, titulo=f"{nombre} antiguo con fallos conocidos",
                                   severidad=S.MEDIA, url=ctx.base + "/",
                                   descripcion=f"La web carga {nombre} {', '.join(malas)}, con fallos publicados que "
                                               "permiten inyectar código en el navegador (XSS) en ciertos usos.",
                                   evidencia={"versiones": malas}, referencias=cves,
                                   kev=any(c in ctx.kev for c in cves),
                                   arreglo=f"Actualizar {nombre} (en WordPress suele venir del tema o de un plugin: "
                                           "actualizarlos)."))
    return salida


# --- Cabeceras que pide el ASVS además de las básicas ------------------------------------------------------

HSTS_ANUAL = 31_536_000


def _paginas_https(ctx: ContextoWeb) -> list[tuple[str, RespuestaHTTP]]:
    return [(u, r) for u, r in ctx.recorrido.paginas.items() if u.startswith("https://")][:15]


def hsts(ctx: ContextoWeb) -> list[HallazgoWeb]:
    """ASVS 3.4.1: HSTS de al menos un año en todas las respuestas (si falta del todo, ya lo dice base)."""
    cortas, sin = [], []
    for url, resp in _paginas_https(ctx):
        valor = resp.cabecera("strict-transport-security") or ""
        m = re.search(r"max-age\s*=\s*\"?(\d+)", valor, re.I)
        if not m:
            sin.append(url)
        elif int(m.group(1)) < HSTS_ANUAL:
            cortas.append(url)
    if not cortas and (not sin or len(sin) == len(_paginas_https(ctx))):
        return []
    return [hallazgo("hsts", ctx.dominio, titulo="HSTS corto o no presente en todas las páginas", severidad=S.BAJA,
                     url=ctx.base + "/", descripcion="El navegador solo recuerda usar HTTPS si todas las respuestas "
                     "llevan HSTS con al menos un año (OWASP ASVS 3.4.1).",
                     evidencia={"paginas_con_hsts_corto": len(cortas), "paginas_sin_hsts": len(sin)},
                     arreglo="```\n" + ARREGLO_CABECERAS + "\n```", referencias=["CWE-319"])]


def csp(ctx: ContextoWeb) -> list[HallazgoWeb]:
    paginas = _paginas_https(ctx)
    sin = [u for u, r in paginas if not r.cabecera("content-security-policy")]
    if not paginas or not sin:
        return []
    return [hallazgo("csp", ctx.dominio, titulo="Sin política de seguridad de contenidos (CSP)", severidad=S.BAJA,
                     url=ctx.base + "/", descripcion="Sin CSP, si alguien consigue colar un script en la web (XSS o "
                     "un plugin comprometido) el navegador lo ejecuta sin más.",
                     evidencia={"paginas_sin_csp": len(sin), "paginas_revisadas": len(paginas)},
                     arreglo="Empezar en modo informe y endurecer poco a poco:\n```\nContent-Security-Policy-"
                             "Report-Only: default-src 'self'; script-src 'self' https://www.googletagmanager.com; "
                             "frame-ancestors 'self'; object-src 'none'; base-uri 'self'\n```",
                     referencias=["CWE-1021", "CWE-79"])]


def cors(ctx: ContextoWeb) -> list[HallazgoWeb]:
    malas = {}
    for url, resp in ctx.recorrido.paginas.items():
        origen = (resp.cabecera("access-control-allow-origin") or "").strip()
        credenciales = (resp.cabecera("access-control-allow-credentials") or "").strip().lower() == "true"
        if origen == "null" or (origen == "*" and credenciales):
            malas[url] = f"{origen} con credenciales" if credenciales else origen
    if not malas:
        return []
    return [hallazgo("cors", ctx.dominio, titulo="CORS demasiado abierto", severidad=S.MEDIA, url=next(iter(malas)),
                     descripcion="La web deja que cualquier otra web lea sus respuestas (Access-Control-Allow-Origin "
                                 "«*» con credenciales o «null»).", evidencia={"paginas": dict(list(malas.items())[:5])},
                     arreglo="Poner en Access-Control-Allow-Origin solo los dominios propios que lo necesiten.",
                     referencias=["CWE-942"])]


def content_type(ctx: ContextoWeb) -> list[HallazgoWeb]:
    malas = [u for u, r in ctx.recorrido.paginas.items()
             if r.cuerpo and ("charset" not in (r.cabecera("content-type") or "").lower())]
    if not malas:
        return []
    return [hallazgo("content-type", ctx.dominio, titulo="Páginas sin tipo de contenido o juego de caracteres",
                     severidad=S.BAJA, url=malas[0], descripcion="Sin Content-Type con charset el navegador adivina "
                     "cómo leer la página, y eso abre la puerta a algunos XSS (OWASP ASVS 4.1.1).",
                     evidencia={"paginas": malas[:5]}, referencias=["CWE-436"],
                     arreglo="```\n# Apache\nAddDefaultCharset UTF-8\n# nginx\ncharset utf-8;\n```")]


# --- Scripts de terceros sin integridad (cadena de suministro, PCI DSS 6.4.3) -----------------------------

def scripts_terceros(ctx: ContextoWeb) -> list[HallazgoWeb]:
    externos: dict[str, set[str]] = {}
    for _pagina, recursos in ctx.recorrido.recursos_por_pagina.items():
        for etiqueta, url in recursos:
            if etiqueta != "script" or ctx.alcance.permite(url) or url in ctx.recorrido.con_integridad:
                continue
            externos.setdefault(urllib.parse.urlsplit(url).hostname or "", set()).add(url)
    if not externos:
        return []
    return [hallazgo("scripts-terceros", ",".join(sorted(externos)), titulo="Scripts de otras empresas sin "
                     "comprobación de integridad", severidad=S.BAJA, url=ctx.base + "/",
                     descripcion=f"La web carga código de {len(externos)} dominio(s) ajeno(s) sin atributo integrity. "
                                 "Si uno de esos proveedores se ve comprometido, el código malicioso se ejecuta en "
                                 "vuestra web (ataques tipo Magecart en tiendas).",
                     evidencia={"dominios": sorted(externos)[:12]}, referencias=["CWE-829"],
                     arreglo="Quitar los que no se usen; en los fijos (librerías de un CDN) añadir integrity=\"sha384-"
                             "...\" crossorigin=\"anonymous\"; en los dinámicos (analítica, chat) limitarlos con CSP. "
                             "Si hay pagos en la web, es obligatorio por PCI DSS 6.4.3.")]


# --- Errores con detalles internos y modo depuración ------------------------------------------------------

_ERRORES = re.compile(r"(Fatal error|Parse error|Warning|Notice|Deprecated)</b>:.{0,200} on line <b>\d+|"
                      r"Stack trace:|Traceback \(most recent call last\)|You're seeing this error because you have "
                      r"<code>DEBUG = True|Whoops! There was an error|SQLSTATE\[|You have an error in your SQL syntax|"
                      r"Microsoft OLE DB Provider|ORA-\d{5}|Server Error in '/' Application", re.I | re.S)


def errores(ctx: ContextoWeb) -> list[HallazgoWeb]:
    vistas = list(ctx.recorrido.paginas.items())
    falsa = ctx.inexistente()
    if falsa is not None and falsa.cuerpo:
        vistas.append((ctx.base + "/(página inexistente)", falsa))
    con = [(u, _ERRORES.search(r.cuerpo or "").group(0)[:80]) for u, r in vistas if _ERRORES.search(r.cuerpo or "")]
    if not con:
        return []
    url, muestra = con[0]
    return [hallazgo("errores", ctx.dominio, titulo="La web enseña errores internos (modo depuración)",
                     severidad=S.MEDIA, url=url, descripcion="Algunas páginas muestran mensajes de error del servidor "
                     "con rutas, consultas o código. Dan pistas a un atacante (OWASP ASVS 13.4.2 y 16.5.1).",
                     evidencia={"paginas": [u for u, _ in con][:5], "muestra": re.sub(r"<[^>]+>", "", muestra)},
                     referencias=["CWE-209", "CWE-489"],
                     arreglo="```\n# php.ini\ndisplay_errors = Off\nlog_errors = On\n# wp-config.php\n"
                             "define('WP_DEBUG', false);\ndefine('WP_DEBUG_DISPLAY', false);\n```")]


# --- Datos sensibles en la URL ----------------------------------------------------------------------------

_SENSIBLE_URL = re.compile(r"[?&](?:token|access_token|session|sessionid|sid|jsessionid|phpsessid|api_?key|"
                           r"password|passwd|clave|contrase[nñ]a|secret)=[^&]{4,}", re.I)


def datos_url(ctx: ContextoWeb) -> list[HallazgoWeb]:
    urls = sorted({u for u in [*ctx.recorrido.paginas, *ctx.recorrido.recursos, *ctx.recorrido.saltadas]
                   if _SENSIBLE_URL.search(u)})
    if not urls:
        return []
    nombres = sorted({m.group(0).split("=")[0].lstrip("?&") for u in urls for m in _SENSIBLE_URL.finditer(u)})
    return [hallazgo("datos-url", ctx.dominio, titulo="Datos sensibles dentro de las direcciones", severidad=S.MEDIA,
                     url=ctx.base + "/", descripcion="Hay enlaces con tokens, sesiones o claves en la URL: quedan en "
                     "el historial, en los registros y se filtran a terceros por el Referer (ASVS 14.2.1).",
                     evidencia={"parametros": nombres, "enlaces": len(urls),
                                "nota": "No se guardan los valores."},
                     referencias=["CWE-598"], arreglo="Mover esos datos al cuerpo de la petición o a una cookie segura.")]


# --- Campos de contraseña ---------------------------------------------------------------------------------

_NOMBRE_CLAVE = re.compile(r"pass|pwd|clave|contrase", re.I)


def campos_contrasena(ctx: ContextoWeb) -> list[HallazgoWeb]:
    salida = []
    visibles = [f for f in ctx.recorrido.formularios
                if any(t in ("text", "email", "tel") and _NOMBRE_CLAVE.search(n) for t, n in f.nombres)]
    if visibles:
        salida.append(hallazgo("campo-contrasena", visibles[0].pagina, titulo="Contraseñas que se ven al escribirlas",
                               severidad=S.MEDIA, url=visibles[0].pagina, descripcion="Un campo de contraseña no usa "
                               "type=password: se ve en pantalla y el navegador puede guardarla (ASVS 6.2.6).",
                               evidencia={"paginas": sorted({f.pagina for f in visibles})[:5]},
                               referencias=["CWE-549"], arreglo="Cambiar el campo a <input type=\"password\">."))
    bloqueados = [f for f in ctx.recorrido.formularios if f.pegar_bloqueado]
    if bloqueados:
        salida.append(hallazgo("pegar-bloqueado", bloqueados[0].pagina, titulo="No deja pegar la contraseña",
                               severidad=S.BAJA, url=bloqueados[0].pagina, descripcion="Impedir pegar obliga a usar "
                               "contraseñas cortas y fáciles y estorba a los gestores de contraseñas (ASVS 6.2.7).",
                               evidencia={"paginas": sorted({f.pagina for f in bloqueados})[:5]},
                               arreglo="Quitar onpaste=\"return false\" del campo."))
    return salida


def websocket(ctx: ContextoWeb) -> list[HallazgoWeb]:
    sin_cifrar = sorted({m.group(0) for r in ctx.recorrido.paginas.values()
                         for m in re.finditer(r"ws://[\w.-]+[^\s\"'<>]*", r.cuerpo or "")})
    if not sin_cifrar:
        return []
    return [hallazgo("websocket", ctx.dominio, titulo="WebSocket sin cifrar", severidad=S.MEDIA, url=ctx.base + "/",
                     descripcion="La web abre conexiones ws:// en vez de wss:// (ASVS 4.4.1).",
                     evidencia={"conexiones": sin_cifrar[:5]}, referencias=["CWE-319"],
                     arreglo="Usar wss:// con el mismo certificado de la web.")]


def tecnologias(ctx: ContextoWeb) -> dict:
    """Qué hay delante y detrás de la web (cortafuegos, servidor, gestor de contenidos)."""
    t = ctx.tecnologias
    for resp in list(ctx.recorrido.paginas.values())[:5]:
        servidor = (resp.cabecera("server") or "").lower()
        if "cloudflare" in servidor or resp.cabecera("cf-ray"):
            t["cortafuegos"] = "Cloudflare"
        elif resp.cabecera("x-sucuri-id") or "sucuri" in servidor:
            t["cortafuegos"] = "Sucuri"
        if resp.cabecera("server"):
            t.setdefault("servidor", resp.cabecera("server"))
    textos = " ".join(ctx.recorrido.meta_generator) + " " + " ".join(sorted(ctx.recorrido.recursos))
    if re.search(r"WordPress|/wp-content/|/wp-includes/", textos, re.I):
        t["wordpress"] = True
    for gestor in ("Joomla", "Drupal", "PrestaShop", "Wix", "Shopify"):
        if re.search(gestor, textos, re.I):
            t.setdefault("gestor", gestor)
    cuerpos = " ".join((r.cuerpo or "")[:100_000] for r in ctx.recorrido.paginas.values())
    formularios = ctx.recorrido.formularios
    t["aplica"] = {
        "login": bool(t.get("wordpress")) or any("password" in f.campos for f in formularios),
        "subidas": any("file" in f.campos for f in formularios),
        "api": bool(re.search(r"/wp-json/|/api/|application/json", cuerpos + textos)),
        "websocket": bool(re.search(r"wss?://", cuerpos)),
        "tokens": bool(re.search(r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.", cuerpos)),
        "oauth": bool(re.search(r"oauth|/authorize\?|client_id=", cuerpos + textos, re.I)),
        "tienda": bool(re.search(r"woocommerce|prestashop|shopify|add-to-cart|carrito|checkout|finalizar-compra",
                                 cuerpos + textos + " ".join(ctx.recorrido.saltadas), re.I)),
    }
    return t


GENERALES = [base, ficheros_expuestos, listado_carpetas, cookies, contenido_mixto, formularios, librerias, hsts, csp,
             cors, content_type, scripts_terceros, errores, datos_url, campos_contrasena, websocket]


def ejecutar_todas(ctx: ContextoWeb, extra=()) -> tuple[list[HallazgoWeb], str]:
    """Ejecuta las comprobaciones; si se pulsa la parada, devuelve lo que haya y el motivo."""
    salida: list[HallazgoWeb] = []
    for comprobacion in [*GENERALES, *extra]:
        try:
            salida += comprobacion(ctx)
        except Parado as exc:
            return salida, str(exc)
    return salida, ""
