"""Obligaciones legales visibles en la web pública: aviso legal (LSSI), política de privacidad (RGPD) y cookies.

Lee la portada como un navegador y, como mucho, las páginas de aviso legal y privacidad enlazadas desde ella
(siempre del mismo sitio). No ejecuta JavaScript: si la web se pinta con JavaScript y la portada no trae
enlaces, mira su sitemap.xml y, si no, busca los textos legales en el código de sus scripts (sin ejecutarlo); si
tampoco puede leerlo, el control queda sin evaluar en vez de dar un falso incumplimiento.
"""

from __future__ import annotations

import html
import re
from urllib.parse import urljoin, urlsplit

from auditoria.escaneo.contexto import Contexto, ErrorFuente, RespuestaHTTP
from auditoria.escaneo.correo_dns import Resultado
from auditoria.escaneo.web import _host_web, _web
from auditoria.modelos import Estado

_ENLACE = re.compile(r"<a\b([^>]*)>(.*?)</a>", re.IGNORECASE | re.DOTALL)
_HREF = re.compile(r"""href\s*=\s*["']([^"'#]+)["']""", re.IGNORECASE)
_ETIQUETAS = re.compile(r"<[^>]+>")
_AVISO = re.compile(r"aviso[\s_-]*legal|informaci[oó]n[\s_-]*legal|legal[\s_-]*notice|nota[\s_-]*legal|"
                    r"t[eé]rminos[\s_-]*legales|^legal$|/legal/?$|avis[\s_-]*legal", re.IGNORECASE)
_PRIVACIDAD = re.compile(r"privacidad|privacy|protecci[oó]n[\s_-]*de[\s_-]*datos|privacitat|pol[ií]tica[\s_-]*de"
                         r"[\s_-]*datos", re.IGNORECASE)
# NIF de sociedad (letra + 7 cifras + control) o de persona (8 cifras + letra; X/Y/Z para extranjeros).
_NIF = re.compile(r"\b(?:[ABCDEFGHJNPQRSUVW][\s.-]?\d{7}[\s.-]?[0-9A-J]|[XYZ]?\d{7,8}[\s.-]?[A-Z])\b")

# Rastreadores de analítica y publicidad que necesitan consentimiento (cargados desde la portada).
RASTREADORES = {
    "Google Analytics / Tag Manager": r"googletagmanager\.com|google-analytics\.com|gtag\(",
    "Meta (Facebook) Pixel": r"connect\.facebook\.net|fbq\(",
    "Hotjar": r"static\.hotjar\.com|hotjar\.com",
    "Microsoft Clarity": r"clarity\.ms",
    "LinkedIn Insight": r"snap\.licdn\.com",
    "TikTok Pixel": r"analytics\.tiktok\.com",
    "Google Ads / DoubleClick": r"googleadservices\.com|doubleclick\.net",
    "Yandex Metrica": r"mc\.yandex\.ru",
}
# Herramientas de consentimiento (CMP) habituales en webs españolas.
CONSENTIMIENTO = {
    "Cookiebot": r"cookiebot",
    "OneTrust": r"onetrust|cookielaw\.org",
    "CookieYes": r"cookieyes|cookie-law-info",
    "Complianz": r"complianz|cmplz",
    "iubenda": r"iubenda",
    "Usercentrics": r"usercentrics",
    "Didomi": r"didomi",
    "Axeptio": r"axeptio",
    "Cookie Notice": r"cookie-notice|cookie_notice",
    "Borlabs": r"borlabs",
    "CookieFirst": r"cookiefirst",
    "Klaro": r"klaro",
    "Tarteaucitron": r"tarteaucitron",
    "Quantcast Choice": r"quantcast\.mgr\.consensu|cmp\.quantcast",
    "Consent Mode con banner propio": r"gtag\(\s*['\"]consent['\"]\s*,\s*['\"]default['\"]",
}
# Nombres de cookies de seguimiento que no deberían llegar antes de aceptar.
COOKIES_SEGUIMIENTO = re.compile(r"(?:^|\n|,\s*)\s*(_ga|_gid|_gat|_gcl_au|_fbp|_hjSession\w*|_hjid|_clck|_clsk|"
                                 r"IDE|test_cookie|_uetsid|_uetvid|_ttp)=", re.IGNORECASE)

MAX_REDIRECCIONES = 3


def _portada(ctx: Contexto, dominio: str) -> tuple[str, RespuestaHTTP]:
    """Portada (siguiendo redirecciones dentro del mismo sitio). Se guarda en el contexto para no repetirla."""
    guardada = getattr(ctx, "_portada_legal", None)
    if guardada is not None:
        return guardada
    host, resp = _host_web(ctx, dominio)
    url = f"https://{host}/"
    for _ in range(MAX_REDIRECCIONES):
        destino = resp.cabecera("location")
        if not (300 <= resp.estado < 400 and destino):
            break
        siguiente = urljoin(url, destino)
        if not _mismo_sitio(siguiente, dominio):
            break
        url, resp = siguiente, _web(ctx).obtener(siguiente)
    object.__setattr__(ctx, "_portada_legal", (url, resp))
    return url, resp


def _mismo_sitio(url: str, dominio: str) -> bool:
    partes = urlsplit(url)
    host = (partes.hostname or "").lower()
    return partes.scheme in ("http", "https") and (host == dominio or host.endswith("." + dominio))


def _enlaces(cuerpo: str) -> list[tuple[str, str]]:
    """(href, texto visible) de cada enlace de la página."""
    salida = []
    for atributos, interior in _ENLACE.findall(cuerpo):
        m = _HREF.search(atributos)
        if not m:
            continue
        texto = html.unescape(_ETIQUETAS.sub(" ", interior))
        salida.append((html.unescape(m.group(1)).strip(), " ".join(texto.split())))
    return salida


def _buscar(enlaces, patron, base: str, dominio: str) -> str | None:
    for href, texto in enlaces:
        if patron.search(texto) or patron.search(urlsplit(href).path or ""):
            destino = urljoin(base, href)
            if _mismo_sitio(destino, dominio):
                return destino
    return None


def _sin_enlaces(cuerpo: str) -> bool:
    return len(_enlaces(cuerpo)) < 3


def _enlaces_sitio(ctx: Contexto, url: str, portada: RespuestaHTTP, dominio: str) -> list[tuple[str, str]] | None:
    """Enlaces de la portada; si la portada se pinta con JavaScript, las páginas de su sitemap.xml (o None)."""
    if not _sin_enlaces(portada.cuerpo):
        return _enlaces(portada.cuerpo)
    mapa = _pagina(ctx, urljoin(url, "/sitemap.xml"))
    if not mapa:
        return None
    locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", mapa.cuerpo, re.IGNORECASE)
    return [(html.unescape(x), "") for x in locs[:1000]] or None


def _sin_texto(pagina: RespuestaHTTP | None) -> bool:
    """Página vacía para quien no ejecuta JavaScript (la web solo trae el esqueleto)."""
    return not pagina or len(_texto(pagina.cuerpo)) < 200


def _texto(cuerpo: str) -> str:
    sin_scripts = re.sub(r"<(script|style)\b.*?</\1>", " ", cuerpo, flags=re.IGNORECASE | re.DOTALL)
    return " ".join(html.unescape(_ETIQUETAS.sub(" ", sin_scripts)).split())


def _pagina(ctx: Contexto, url: str) -> RespuestaHTTP | None:
    try:
        resp = _web(ctx).obtener(url)
    except ErrorFuente:
        return None
    for _ in range(MAX_REDIRECCIONES):
        destino = resp.cabecera("location")
        if not (300 <= resp.estado < 400 and destino):
            break
        url = urljoin(url, destino)
        try:
            resp = _web(ctx).obtener(url)
        except ErrorFuente:
            return None
    return resp if resp.estado == 200 else None


_SCRIPT = re.compile(r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_NIF_CERCA = re.compile(r"(?:N\.?I\.?F|C\.?I\.?F|Tax ID|VAT)[^A-Za-z0-9]{0,20}.{0,40}", re.IGNORECASE)
MAX_SCRIPTS = 8
MAX_TROZOS = 25
_TROZO = re.compile(r"""["'`]((?:\.{1,2}/|/)?(?:[\w@-]+/)*[\w@.-]+\.m?js)["'`]""")
_TROZO_LEGAL = re.compile(r"legal|aviso|privac|privacy|cookie|terms|termin|condicion|policy|politica", re.I)


def _n_scripts(codigo: dict) -> str:
    return "1 fichero" if codigo["scripts"] == 1 else f"{codigo['scripts']} ficheros"


def _codigo_js(ctx: Contexto, url: str, portada: RespuestaHTTP, dominio: str) -> dict | None:
    """Cuando la web se pinta con JavaScript, los textos legales van dentro de su código: se leen los scripts del
    propio sitio (sin ejecutarlos) y se buscan en ellos. Devuelve None si no hay scripts que leer."""
    guardado = getattr(ctx, "_codigo_legal", False)
    if guardado is not False:
        return guardado
    fuentes = [urljoin(url, html.unescape(x)) for x in _SCRIPT.findall(portada.cuerpo)]
    fuentes = [x for x in dict.fromkeys(fuentes) if _mismo_sitio(x, dominio)][:MAX_SCRIPTS]
    leidos = {x: _pagina(ctx, x) for x in fuentes}
    textos = [p.cuerpo for p in leidos.values() if p]
    # Las webs hechas con Vite, React o Next separan cada página en su propio fichero (code splitting), que el
    # código principal carga al visitarla: se leen también, empezando por los que suenan a páginas legales.
    trozos: dict[str, None] = {}
    for script, pagina in leidos.items():
        for ref in _TROZO.findall(pagina.cuerpo if pagina else ""):
            for candidato in ((urljoin(script, ref),) if ref.startswith(".") else
                              (urljoin(url, "/" + ref.lstrip("/")), urljoin(script, ref))):
                if _mismo_sitio(candidato, dominio) and candidato not in leidos:
                    trozos[candidato] = None
    orden = sorted(trozos, key=lambda x: not _TROZO_LEGAL.search(x.rsplit("/", 1)[-1]))
    vistos_nombre: set[str] = set()
    for candidato in orden[:MAX_TROZOS * 2]:
        nombre = candidato.rsplit("/", 1)[-1]
        if nombre in vistos_nombre or len(vistos_nombre) >= MAX_TROZOS:
            continue
        pagina = _pagina(ctx, candidato)
        if pagina and not pagina.cuerpo.lstrip().startswith("<"):  # una web SPA devuelve su HTML para todo
            vistos_nombre.add(nombre)
            textos.append(pagina.cuerpo)
    resultado = None
    if textos:
        codigo = "\n".join(textos)
        nif = any(_NIF.search(m.group(0)) for m in _NIF_CERCA.finditer(codigo))
        minus = codigo.lower()
        resultado = {"scripts": len(textos), "aviso": bool(_AVISO.search(codigo)), "nif": nif,
                     "privacidad": bool(_PRIVACIDAD.search(codigo)),
                     "faltan": [n for n, pat in (("responsable", r"responsable"),
                                                 ("derechos", r"derecho|rectificaci|supresi"),
                                                 ("finalidad", r"finalidad|fines")) if not re.search(pat, minus)]}
    object.__setattr__(ctx, "_codigo_legal", resultado)
    return resultado


def comprobar_aviso_legal(ctx: Contexto, dominio: str) -> Resultado:
    url, portada = _portada(ctx, dominio)
    js = _sin_enlaces(portada.cuerpo)
    enlaces = _enlaces_sitio(ctx, url, portada, dominio)
    enlace = _buscar(enlaces, _AVISO, url, dominio) if enlaces else None
    if js and not enlace:
        codigo = _codigo_js(ctx, url, portada, dominio)
        if codigo and codigo["aviso"]:
            nota = [f"Leído del código JavaScript de la web ({_n_scripts(codigo)}), sin ejecutarlo: confirmarlo a mano."]
            if codigo["nif"]:
                return Resultado(Estado.CUMPLE, "Aviso legal publicado y con el NIF de la empresa.", nota,
                                 {"aviso_legal": "en el código de la web", "nif": True})
            return Resultado(Estado.PARCIAL, "Hay aviso legal, pero no se ve el NIF ni los datos de identificación.",
                             nota, {"aviso_legal": "en el código de la web", "nif": False})
        if codigo:
            return Resultado(Estado.NO_CUMPLE, "No hay aviso legal: ni la portada ni el código de la web lo mencionan "
                             "(LSSI, art. 10).", [f"Portada: {url}", f"Revisado el código JavaScript ({_n_scripts(codigo)})."],
                             {"aviso_legal": None, "nif": codigo["nif"]})
        return Resultado(Estado.NO_EVALUADO, "La portada se genera con JavaScript: revisar el aviso legal a mano.",
                         [f"Portada: {url}"])
    nif_portada = _NIF.search(_texto(portada.cuerpo))
    if not enlace:
        if nif_portada:
            return Resultado(Estado.PARCIAL, "No hay página de aviso legal, aunque el NIF aparece en la portada.",
                             [f"Portada: {url}"], {"aviso_legal": None, "nif": True})
        return Resultado(Estado.NO_CUMPLE, "La portada no enlaza a ningún aviso legal (LSSI, art. 10).",
                         [f"Portada revisada: {url}"], {"aviso_legal": None, "nif": False})
    pagina = _pagina(ctx, enlace)
    if js and _sin_texto(pagina):
        codigo = _codigo_js(ctx, url, portada, dominio)
        if codigo and codigo["nif"]:
            return Resultado(Estado.CUMPLE, "Aviso legal publicado y con el NIF de la empresa.",
                             [f"Aviso legal (del mapa del sitio): {enlace}",
                              f"NIF leído del código JavaScript de la web ({_n_scripts(codigo)})."],
                             {"aviso_legal": enlace, "nif": True})
        return Resultado(Estado.NO_EVALUADO, "La web se genera con JavaScript: el aviso legal existe, pero hay que "
                         "comprobar a mano que lleve el NIF.", [f"Aviso legal (del mapa del sitio): {enlace}"],
                         {"aviso_legal": enlace})
    nif = bool(nif_portada) or bool(pagina and _NIF.search(_texto(pagina.cuerpo)))
    evidencia = {"aviso_legal": enlace, "nif": nif}
    if nif:
        return Resultado(Estado.CUMPLE, "Aviso legal publicado y con el NIF de la empresa.", [f"Aviso legal: {enlace}"],
                         evidencia)
    return Resultado(Estado.PARCIAL, "Hay aviso legal, pero no se ve el NIF ni los datos de identificación.",
                     [f"Aviso legal: {enlace}"], evidencia)


def comprobar_privacidad(ctx: Contexto, dominio: str) -> Resultado:
    url, portada = _portada(ctx, dominio)
    js = _sin_enlaces(portada.cuerpo)
    enlaces = _enlaces_sitio(ctx, url, portada, dominio)
    enlace = _buscar(enlaces, _PRIVACIDAD, url, dominio) if enlaces else None
    if js and not enlace:
        codigo = _codigo_js(ctx, url, portada, dominio)
        if codigo and codigo["privacidad"]:
            nota = [f"Leído del código JavaScript de la web ({_n_scripts(codigo)}), sin ejecutarlo: confirmarlo a mano."]
            if len(codigo["faltan"]) == 3:
                return Resultado(Estado.PARCIAL, "La web habla de privacidad (por ejemplo, en el aviso de cookies), "
                                 "pero no se encuentra una política con responsable, finalidades y derechos.",
                                 nota, {"privacidad": "en el código de la web", "faltan": codigo["faltan"]})
            if codigo["faltan"]:
                return Resultado(Estado.PARCIAL, f"La política de privacidad no menciona: {', '.join(codigo['faltan'])}.",
                                 nota, {"privacidad": "en el código de la web", "faltan": codigo["faltan"]})
            return Resultado(Estado.CUMPLE, "Política de privacidad publicada con responsable, finalidades y derechos.",
                             nota, {"privacidad": "en el código de la web", "faltan": []})
        if codigo:
            return Resultado(Estado.NO_CUMPLE, "No hay política de privacidad: ni la portada ni el código de la web la "
                             "mencionan (RGPD, art. 13).", [f"Portada: {url}",
                                                            f"Revisado el código JavaScript ({_n_scripts(codigo)})."],
                             {"privacidad": None})
        return Resultado(Estado.NO_EVALUADO, "La portada se genera con JavaScript: revisar la política de privacidad "
                         "a mano.", [f"Portada: {url}"])
    if not enlace:
        return Resultado(Estado.NO_CUMPLE, "La portada no enlaza a ninguna política de privacidad (RGPD, art. 13).",
                         [f"Portada revisada: {url}"], {"privacidad": None})
    pagina = _pagina(ctx, enlace)
    if js and _sin_texto(pagina):
        codigo = _codigo_js(ctx, url, portada, dominio)
        if codigo and codigo["privacidad"] and not codigo["faltan"]:
            return Resultado(Estado.CUMPLE, "Política de privacidad publicada con responsable, finalidades y derechos.",
                             [f"Política (del mapa del sitio): {enlace}",
                              f"Contenido leído del código JavaScript de la web ({_n_scripts(codigo)})."],
                             {"privacidad": enlace, "faltan": []})
        return Resultado(Estado.NO_EVALUADO, "La web se genera con JavaScript: la política de privacidad existe, pero "
                         "hay que revisar su contenido a mano.", [f"Política (del mapa del sitio): {enlace}"],
                         {"privacidad": enlace})
    texto = _texto(pagina.cuerpo).lower() if pagina else ""
    faltan = [nombre for nombre, patron in (("responsable", r"responsable"),
                                            ("derechos", r"derecho|acceso.{0,40}supresi|rectificaci"),
                                            ("finalidad", r"finalidad|para qu[eé]|fines"))
              if not re.search(patron, texto)]
    evidencia = {"privacidad": enlace, "faltan": faltan}
    if not pagina:
        return Resultado(Estado.PARCIAL, "Hay enlace a la política de privacidad, pero la página no se pudo leer.",
                         [f"Política: {enlace}"], evidencia)
    if faltan:
        return Resultado(Estado.PARCIAL, f"La política de privacidad no menciona: {', '.join(faltan)}.",
                         [f"Política: {enlace}"], evidencia)
    return Resultado(Estado.CUMPLE, "Política de privacidad publicada con responsable, finalidades y derechos.",
                     [f"Política: {enlace}"], evidencia)


def comprobar_cookies(ctx: Contexto, dominio: str) -> Resultado:
    url, portada = _portada(ctx, dominio)
    cuerpo = portada.cuerpo
    rastreadores = sorted(n for n, p in RASTREADORES.items() if re.search(p, cuerpo, re.IGNORECASE))
    herramientas = sorted(n for n, p in CONSENTIMIENTO.items() if re.search(p, cuerpo, re.IGNORECASE))
    galletas = sorted({m.group(1) for m in COOKIES_SEGUIMIENTO.finditer(portada.cabecera("set-cookie") or "")})
    evidencia = {"rastreadores": rastreadores, "consentimiento": herramientas, "cookies_sin_aceptar": galletas}
    detalles = []
    if rastreadores:
        detalles.append(f"Rastreadores en la portada: {', '.join(rastreadores)}.")
    if herramientas:
        detalles.append(f"Herramienta de consentimiento: {', '.join(herramientas)}.")
    if galletas:
        detalles.append(f"Cookies de seguimiento instaladas antes de aceptar: {', '.join(galletas)}.")
        return Resultado(Estado.NO_CUMPLE, "La web instala cookies de seguimiento antes de que el visitante acepte.",
                         detalles, evidencia)
    if rastreadores and not herramientas:
        return Resultado(Estado.NO_CUMPLE, "La web carga analítica o publicidad sin herramienta de consentimiento.",
                         detalles, evidencia)
    if rastreadores:
        detalles.append("Comprobar en una ventana privada que nada se carga hasta pulsar «Aceptar» y que rechazar "
                        "es igual de fácil.")
        return Resultado(Estado.PARCIAL, "Hay rastreadores con herramienta de consentimiento: falta comprobar que "
                         "bloquea antes de aceptar.", detalles, evidencia)
    if _sin_enlaces(cuerpo):
        return Resultado(Estado.NO_EVALUADO, "La portada se genera con JavaScript: revisar las cookies a mano.",
                         [f"Portada: {url}"], evidencia)
    return Resultado(Estado.CUMPLE, "No se ven rastreadores de analítica ni de publicidad en la portada.",
                     detalles, evidencia)


COMPROBACIONES = {
    "aviso_legal": comprobar_aviso_legal,
    "privacidad": comprobar_privacidad,
    "cookies": comprobar_cookies,
}
