"""WordPress: versión, plugins y temas con sus vulnerabilidades, usuarios a la vista y XML-RPC.

Las versiones se sacan de lo que la web publica (meta generator, ?ver= de los ficheros, readme.txt de cada
plugin). Las últimas versiones vienen de la API pública de wordpress.org y las vulnerabilidades, de la base de
Wordfence Intelligence (gratuita con registro: AUDITORIA_WORDFENCE_CLAVE). Sin esa clave solo se avisa de lo
desactualizado. Las CVE se cruzan con el catálogo KEV de CISA.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Protocol

from auditoria.modelos import Severidad
from auditoria.recolector.vulnerabilidades_red import comparar
from auditoria.seguridad_web.alcance import AGENTE
from auditoria.seguridad_web.comprobaciones import ContextoWeb, hallazgo
from auditoria.seguridad_web.modelos import HallazgoWeb, Prueba, severidad_cvss

S = Severidad
MAX_COMPONENTES = 25
_PLUGIN = re.compile(r"/wp-content/plugins/([a-z0-9_-]+)/", re.I)
_TEMA = re.compile(r"/wp-content/themes/([a-z0-9_-]+)/", re.I)
_VER = re.compile(r"[?&]ver=([\d.]+)")

ARREGLO_ACTUALIZAR = ("Actualizar desde Escritorio > Actualizaciones (antes, copia de seguridad). Activar las "
                      "actualizaciones automáticas de plugins en Plugins > «Activar actualizaciones automáticas».")
ARREGLO_USUARIOS = """// En functions.php del tema hijo o en un plugin de fragmentos (Code Snippets)
add_filter('rest_endpoints', function ($e) {
    if (!is_user_logged_in()) { unset($e['/wp/v2/users'], $e['/wp/v2/users/(?P<id>[\\d]+)']); }
    return $e;
});
// Y en Wordfence: Ajustes > Brute Force Protection > «Prevent discovery of usernames»"""
ARREGLO_XMLRPC = """# Apache (.htaccess)
<Files xmlrpc.php>
  Require all denied
</Files>
# O en Wordfence / Cloudflare: bloquear /xmlrpc.php (salvo que se use Jetpack o la app móvil)"""


class FuenteWordPress(Protocol):
    def ultima(self, tipo: str, slug: str) -> dict | None:
        """{"version": "x.y.z", "cerrado": bool} o None si no se sabe (p. ej. plugin de pago)."""

    def vulnerabilidades(self, tipo: str, slug: str, version: str) -> list[dict] | None:
        """[{"cve", "titulo", "cvss", "corregida"}] o None si no hay base de vulnerabilidades disponible."""


# --- Detección ---------------------------------------------------------------------------------------------

def _texto_recorrido(ctx: ContextoWeb) -> str:
    return "\n".join([*sorted(ctx.recorrido.recursos), *(r.cuerpo[:200_000] for r in ctx.recorrido.paginas.values())])


def version_core(ctx: ContextoWeb) -> tuple[str | None, str]:
    for g in ctx.recorrido.meta_generator:
        m = re.search(r"WordPress\s+([\d.]+)", g, re.I)
        if m:
            return m.group(1), "meta generator"
    resp = ctx.obtener("/feed/")
    if resp and resp.estado == 200:
        m = re.search(r"<generator>https?://wordpress\.org/\?v=([\d.]+)</generator>", resp.cuerpo or "")
        if m:
            return m.group(1), "/feed/"
    for url in ctx.recorrido.recursos:
        if "/wp-includes/" in url:
            m = _VER.search(url)
            if m:
                return m.group(1), "?ver= de wp-includes (orientativo)"
    return None, ""


def componentes(ctx: ContextoWeb, tipo: str) -> dict[str, dict]:
    patron = _PLUGIN if tipo == "plugin" else _TEMA
    encontrados: dict[str, dict] = {}
    texto = _texto_recorrido(ctx)
    for m in patron.finditer(texto):
        encontrados.setdefault(m.group(1).lower(), {"version": None, "origen": ""})
    for url in ctx.recorrido.recursos:
        m = patron.search(url)
        v = _VER.search(url)
        if m and v and not encontrados[m.group(1).lower()]["version"]:
            encontrados[m.group(1).lower()] = {"version": v.group(1), "origen": "?ver= (orientativo)"}
    for slug in sorted(encontrados)[:MAX_COMPONENTES]:
        if tipo == "plugin":
            ruta, campo = f"/wp-content/plugins/{slug}/readme.txt", r"Stable tag:\s*([\d.]+)"
        else:
            ruta, campo = f"/wp-content/themes/{slug}/style.css", r"Version:\s*([\d.]+)"
        resp = ctx.obtener(ruta)
        if resp and resp.estado == 200:
            m = re.search(campo, resp.cuerpo or "", re.I)
            if m:
                encontrados[slug] = {"version": m.group(1), "origen": ruta, "patron": campo}
    return dict(sorted(encontrados.items())[:MAX_COMPONENTES])


# --- Comprobaciones ----------------------------------------------------------------------------------------

def _rama(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split(".")[:2] if x.isdigit())


def _vulnerable(ctx: ContextoWeb, tipo: str, slug: str, nombre: str, version: str, origen: dict,
                url: str) -> list[HallazgoWeb]:
    fuente = ctx.fuente_wp
    salida = []
    vulns = fuente.vulnerabilidades(tipo, slug, version) if fuente else None
    prueba = Prueba(url=ctx.base + origen["origen"], patron=origen["patron"].replace(r"([\d.]+)", re.escape(version)))\
        if origen.get("patron") else None
    if vulns:
        cves = sorted({v["cve"] for v in vulns if v.get("cve")})
        peor = max((v.get("cvss") or 0.0) for v in vulns)
        kev = any(c in ctx.kev for c in cves)
        sev = S.CRITICA if kev else severidad_cvss(peor)
        corregida = max((v.get("corregida") or "" for v in vulns), key=lambda x: [int(p) for p in re.findall(r"\d+", x)]
                        or [0])
        salida.append(hallazgo(
            f"wp-{tipo}-vulnerable", slug, titulo=f"{nombre} con vulnerabilidades conocidas", severidad=sev, url=url,
            descripcion=f"La versión {version} tiene {len(vulns)} fallo(s) publicado(s)"
                        + (", alguno se está explotando ya (catálogo KEV de CISA)" if kev else "")
                        + f". El peor: {max(vulns, key=lambda v: v.get('cvss') or 0)['titulo']}.",
            evidencia={"version": version, "origen": origen.get("origen"), "cvss_max": peor,
                       "vulnerabilidades": [{k: v.get(k) for k in ("cve", "cvss", "titulo")} for v in vulns[:8]]},
            arreglo=(f"Actualizar a la {corregida} o posterior. " if corregida else "") + ARREGLO_ACTUALIZAR,
            referencias=cves[:10], kev=kev, prueba=prueba))
        return salida
    ultima = fuente.ultima(tipo, slug) if fuente else None
    if ultima and ultima.get("cerrado"):
        salida.append(hallazgo(
            f"wp-{tipo}-cerrado", slug, titulo=f"{nombre} retirado del directorio oficial de WordPress",
            severidad=S.ALTA, url=url,
            descripcion="wordpress.org lo ha retirado (a menudo por un fallo de seguridad sin arreglar o por abandono) "
                        "y ya no recibe actualizaciones.",
            evidencia={"version": version}, arreglo="Sustituirlo por una alternativa mantenida y borrarlo."))
    elif ultima and ultima.get("version") and version and comparar(version, ultima["version"]) < 0:
        salida.append(hallazgo(
            f"wp-{tipo}-antiguo", slug, titulo=f"{nombre} sin actualizar", severidad=S.MEDIA, url=url,
            descripcion=f"Usa la {version} y la última es la {ultima['version']}."
                        + ("" if vulns is not None else " No se ha podido consultar la base de vulnerabilidades."),
            evidencia={"version": version, "ultima": ultima["version"], "origen": origen.get("origen")},
            arreglo=ARREGLO_ACTUALIZAR, prueba=prueba))
    return salida


def wordpress(ctx: ContextoWeb) -> list[HallazgoWeb]:
    if not ctx.tecnologias.get("wordpress"):
        return []
    salida: list[HallazgoWeb] = []
    fuente = ctx.fuente_wp
    version, origen = version_core(ctx)
    ctx.tecnologias["wordpress_version"] = version
    if version:
        if origen == "meta generator" or origen == "/feed/":
            salida.append(hallazgo("wp-version-visible", ctx.dominio, titulo="La web anuncia su versión de WordPress",
                                   severidad=S.BAJA, url=ctx.base + "/",
                                   descripcion=f"Publica que usa WordPress {version} ({origen}): facilita buscar "
                                               "fallos de esa versión.",
                                   evidencia={"version": version, "origen": origen},
                                   arreglo="Quitar la versión (Wordfence, Yoast o `remove_action('wp_head', "
                                           "'wp_generator');`)."))
        vulns = fuente.vulnerabilidades("core", "wordpress", version) if fuente else None
        ultima = fuente.ultima("core", "wordpress") if fuente else None
        if vulns:
            salida += _vulnerable(ctx, "core", "wordpress", "WordPress", version, {"origen": origen}, ctx.base + "/")
        elif ultima and ultima.get("version") and comparar(version, ultima["version"]) < 0:
            otra_rama = _rama(version) < _rama(ultima["version"])
            salida.append(hallazgo("wp-core-antiguo", ctx.dominio, titulo="WordPress sin actualizar",
                                   severidad=S.ALTA if otra_rama else S.MEDIA, url=ctx.base + "/",
                                   descripcion=f"Usa WordPress {version} y la última es la {ultima['version']}."
                                               + (" Las ramas antiguas ya no reciben parches de seguridad."
                                                  if otra_rama else ""),
                                   evidencia={"version": version, "ultima": ultima["version"], "origen": origen},
                                   arreglo=ARREGLO_ACTUALIZAR))
    plugins = componentes(ctx, "plugin")
    temas = componentes(ctx, "tema")
    ctx.tecnologias["plugins"] = {s: d["version"] for s, d in plugins.items()}
    ctx.tecnologias["temas"] = {s: d["version"] for s, d in temas.items()}
    for tipo, lista in (("plugin", plugins), ("tema", temas)):
        for slug, datos in lista.items():
            if datos["version"]:
                url = ctx.base + (f"/wp-content/plugins/{slug}/" if tipo == "plugin" else f"/wp-content/themes/{slug}/")
                salida += _vulnerable(ctx, tipo, slug, f"{'Plugin' if tipo == 'plugin' else 'Tema'} {slug}",
                                      datos["version"], datos, url)
    salida += usuarios(ctx) + xmlrpc(ctx)
    return salida


def usuarios(ctx: ContextoWeb) -> list[HallazgoWeb]:
    resp = ctx.obtener("/wp-json/wp/v2/users")
    if resp and resp.estado == 200:
        try:
            datos = json.loads(resp.cuerpo or "[]")
        except ValueError:
            datos = None
        if isinstance(datos, list) and datos and isinstance(datos[0], dict) and "slug" in datos[0]:
            url = ctx.base + "/wp-json/wp/v2/users"
            genericos = sorted({str(d.get("slug", "")).lower() for d in datos if isinstance(d, dict)}
                               & {"admin", "administrator", "administrador", "root", "webmaster", "test"})
            extra = [hallazgo("usuario-admin", ctx.dominio, titulo="Hay un usuario genérico tipo «admin»",
                              severidad=S.MEDIA, url=url,
                              descripcion="Existe un usuario con nombre genérico, el primero que prueban los robots "
                                          "(OWASP ASVS 6.3.2).", evidencia={"nombres_genericos": genericos},
                              arreglo="Crear un administrador con nombre propio, pasarle el contenido y borrar el "
                                      "genérico.", referencias=["CWE-1392"],
                              prueba=Prueba(url=url, patron=r'"slug"\s*:\s*"(?:' + "|".join(genericos) + r')"'))] \
                if genericos else []
            return extra + [hallazgo("wp-usuarios", ctx.dominio, titulo="Se pueden sacar los nombres de usuario de WordPress",
                             severidad=S.MEDIA, url=url,
                             descripcion="Cualquiera puede ver los nombres de acceso de quienes publican. Con ellos "
                                         "solo falta adivinar la contraseña.",
                             evidencia={"usuarios_visibles": len(datos),
                                        "nota": "No se guardan los nombres."},
                             arreglo="```\n" + ARREGLO_USUARIOS + "\n```", referencias=["CWE-200"],
                             prueba=Prueba(url=url, patron=r'"slug"\s*:'))]
    resp = ctx.obtener("/?author=1")
    if resp and resp.estado in (301, 302) and re.search(r"/author/[^/]+", resp.cabecera("location") or ""):
        url = ctx.base + "/?author=1"
        return [hallazgo("wp-usuarios", ctx.dominio, titulo="Se pueden sacar los nombres de usuario de WordPress",
                         severidad=S.MEDIA, url=url,
                         descripcion="La página de autor revela el nombre de acceso (/?author=1).",
                         evidencia={"estado": resp.estado, "nota": "No se guarda el nombre."},
                         arreglo="```\n" + ARREGLO_USUARIOS + "\n```", referencias=["CWE-200"],
                         prueba=Prueba(url=url, cabecera="location", patron=r"/author/[^/]+", estados=[301, 302]))]
    return []


def xmlrpc(ctx: ContextoWeb) -> list[HallazgoWeb]:
    resp = ctx.obtener("/xmlrpc.php")
    patron = r"XML-RPC server accepts POST requests only"
    if resp and resp.estado in (200, 405) and re.search(patron, resp.cuerpo or ""):
        url = ctx.base + "/xmlrpc.php"
        return [hallazgo("wp-xmlrpc", ctx.dominio, titulo="XML-RPC activo (permite probar contraseñas en masa)",
                         severidad=S.MEDIA, url=url,
                         descripcion="xmlrpc.php deja probar cientos de contraseñas en una sola petición y se salta "
                                     "muchos límites de intentos. Casi ninguna web lo necesita.",
                         evidencia={"estado": resp.estado}, arreglo="```\n" + ARREGLO_XMLRPC + "\n```",
                         referencias=["CWE-307"], prueba=Prueba(url=url, patron=patron, estados=[200, 405]))]
    return []


# --- Fuentes -----------------------------------------------------------------------------------------------

def _afectada(rango: dict, version: str) -> bool:
    desde, hasta = str(rango.get("from_version", "*")), str(rango.get("to_version", "*"))
    if desde != "*":
        c = comparar(version, desde)
        if c < 0 or (c == 0 and not rango.get("from_inclusive", True)):
            return False
    if hasta != "*":
        c = comparar(version, hasta)
        if c > 0 or (c == 0 and not rango.get("to_inclusive", True)):
            return False
    return True


def vulnerabilidades_wordfence(feed: dict, tipo: str, slug: str, version: str) -> list[dict]:
    tipo_wf = {"tema": "theme"}.get(tipo, tipo)
    salida = []
    for v in feed.values():
        for sw in v.get("software") or []:
            if sw.get("type") != tipo_wf or sw.get("slug") != slug:
                continue
            if any(_afectada(r, version) for r in (sw.get("affected_versions") or {}).values()):
                parches = sw.get("patched_versions") or []
                salida.append({"cve": v.get("cve"), "titulo": str(v.get("title") or "")[:200],
                               "cvss": (v.get("cvss") or {}).get("score"),
                               "corregida": parches[-1] if parches else ""})
                break
    return sorted(salida, key=lambda x: -(x["cvss"] or 0))


class FuenteWordPressReal:
    API = "https://api.wordpress.org"
    WORDFENCE = "https://www.wordfence.com/api/intelligence/v2/vulnerabilities/scanner"

    def __init__(self, cache: Path, clave: str | None = None):
        self.cache = Path(cache)
        self.cache.mkdir(parents=True, exist_ok=True)
        self.clave = clave if clave is not None else os.environ.get("AUDITORIA_WORDFENCE_CLAVE")
        self._feed: dict | None = None
        self._ultimas: dict[str, dict | None] = {}

    def _get(self, url: str, cabeceras: dict | None = None, tiempo: float = 30):
        peticion = urllib.request.Request(url, headers={"User-Agent": AGENTE, **(cabeceras or {})})
        with urllib.request.urlopen(peticion, timeout=tiempo) as r:  # noqa: S310
            return json.loads(r.read().decode("utf-8"))

    def ultima(self, tipo: str, slug: str) -> dict | None:
        clave = f"{tipo}:{slug}"
        if clave in self._ultimas:
            return self._ultimas[clave]
        try:
            if tipo == "core":
                datos = self._get(f"{self.API}/core/version-check/1.7/")
                res = {"version": datos["offers"][0]["version"], "cerrado": False}
            else:
                accion = "plugin_information" if tipo == "plugin" else "theme_information"
                url = (f"{self.API}/{'plugins' if tipo == 'plugin' else 'themes'}/info/1.2/?"
                       + urllib.parse.urlencode({"action": accion, "request[slug]": slug}))
                try:
                    datos = self._get(url)
                except urllib.error.HTTPError as exc:
                    datos = json.loads(exc.read().decode("utf-8") or "{}") if exc.code == 404 else None
                if not datos:
                    res = None
                elif datos.get("error") == "closed" or datos.get("closed"):
                    res = {"version": None, "cerrado": True}
                elif datos.get("version"):
                    res = {"version": datos["version"], "cerrado": False}
                else:
                    res = None  # de pago o de fuera del directorio
        except (OSError, ValueError, KeyError, IndexError):
            res = None
        self._ultimas[clave] = res
        return res

    def _cargar_feed(self) -> dict | None:
        if not self.clave:
            return None
        if self._feed is None:
            ruta = self.cache / "wordfence-scanner.json"
            fresco = ruta.exists() and datetime.now(timezone.utc) - datetime.fromtimestamp(
                ruta.stat().st_mtime, timezone.utc) < timedelta(days=1)
            if fresco:
                self._feed = json.loads(ruta.read_text(encoding="utf-8"))
            else:
                try:
                    self._feed = self._get(self.WORDFENCE, {"Authorization": f"Bearer {self.clave}"}, 120)
                    ruta.write_text(json.dumps(self._feed), encoding="utf-8")
                except (OSError, ValueError):
                    self._feed = json.loads(ruta.read_text(encoding="utf-8")) if ruta.exists() else {}
        return self._feed or None

    def vulnerabilidades(self, tipo: str, slug: str, version: str) -> list[dict] | None:
        feed = self._cargar_feed()
        return None if feed is None else vulnerabilidades_wordfence(feed, tipo, slug, version)
