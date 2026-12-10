"""Vulnerabilidades conocidas de los dispositivos de la red (router, NAS, cámaras, impresoras...).

El recolector (con -Red) guarda lo que cada dispositivo dice de sí mismo al conectarse: la cabecera Server y
el título de su web, el saludo de SSH o FTP y el servidor RTSP de las cámaras. Aquí se identifica el producto
y la versión, y se cruzan con la base pública de vulnerabilidades del NIST (NVD) y con el catálogo de
vulnerabilidades explotadas de CISA (KEV). Es pasivo: no se ataca nada ni se prueba ninguna contraseña.

El resultado se guarda junto a los ficheros del recolector (vulnerabilidades-red.json) y entra en la
instantánea como evidencia del agente de red.
"""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from auditoria import __version__, cifrado
from auditoria.instantanea import Evidencia, Instantanea

FORMATO = "auditoria-vulnerabilidades-red"
FICHERO = "vulnerabilidades-red.json"
AGENTE_HTTP = f"AuditorIA/{__version__} (auditoria de ciberseguridad)"
DEMO = Path(__file__).parent / "demo" / "nvd_demo.json"

# Producto reconocible en el saludo → (nombre, productos CPE de NVD)
PRODUCTOS: list[tuple[re.Pattern, str, list[str]]] = [
    (re.compile(r"OpenSSH[_ ]([\d.]+(?:p\d+)?)", re.I), "OpenSSH", ["openbsd:openssh"]),
    (re.compile(r"dropbear[_ ]([\d.]+)", re.I), "Dropbear SSH", ["dropbear_ssh_project:dropbear_ssh"]),
    (re.compile(r"Apache/([\d.]+)", re.I), "Apache HTTP Server", ["apache:http_server"]),
    (re.compile(r"nginx/([\d.]+)", re.I), "nginx", ["f5:nginx", "nginx:nginx"]),
    (re.compile(r"lighttpd/([\d.]+)", re.I), "lighttpd", ["lighttpd:lighttpd"]),
    (re.compile(r"Microsoft-IIS/([\d.]+)", re.I), "IIS", ["microsoft:internet_information_services"]),
    (re.compile(r"mini_httpd/([\d.]+)", re.I), "mini_httpd", ["acme:mini_httpd"]),
    (re.compile(r"Boa/([\d.]+)", re.I), "Boa", ["boa:boa"]),
    (re.compile(r"GoAhead-(?:Webs|http)/?([\d.]+)?", re.I), "GoAhead", ["embedthis:goahead"]),
    (re.compile(r"vsFTPd ([\d.]+)", re.I), "vsftpd", ["beasts:vsftpd"]),
    (re.compile(r"ProFTPD ([\d.]+[a-z]?)", re.I), "ProFTPD", ["proftpd:proftpd"]),
    (re.compile(r"miniupnpd/([\d.]+)", re.I), "MiniUPnPd", ["miniupnp_project:miniupnpd"]),
    (re.compile(r"Portable SDK for UPnP devices/([\d.]+)", re.I), "libupnp", ["libupnp_project:libupnp"]),
]

# Marca y tipo de dispositivo por lo que muestra (título, realm, servidor, certificado)
MARCAS: list[tuple[re.Pattern, str, str]] = [
    (re.compile(r"hikvision|DNVRS-Webs|App-webs", re.I), "Hikvision", "camara"),
    (re.compile(r"dahua|DH_|DVRDVS", re.I), "Dahua", "camara"),
    (re.compile(r"\bNVR\b|\bDVR\b|IP ?Camera|IPCAM", re.I), "", "camara"),
    (re.compile(r"synology|DiskStation", re.I), "Synology", "nas"),
    (re.compile(r"QNAP|QTS", re.I), "QNAP", "nas"),
    (re.compile(r"My ?Cloud|WDMyCloud", re.I), "Western Digital", "nas"),
    (re.compile(r"TP-?LINK|Archer|Deco", re.I), "TP-Link", "router"),
    (re.compile(r"FRITZ!Box", re.I), "AVM", "router"),
    (re.compile(r"zyxel", re.I), "Zyxel", "router"),
    (re.compile(r"mikrotik|RouterOS", re.I), "MikroTik", "router"),
    (re.compile(r"UniFi|Ubiquiti", re.I), "Ubiquiti", "router"),
    # Routers de operadora en España: la marca que importa es la operadora, que es quien actualiza el firmware.
    (re.compile(r"movistar|\bHGU\b|smart ?wi-?fi|mitrastar|GPT-\d{4}|askey|RTF\d{4}", re.I), "Movistar", "router"),
    (re.compile(r"vodafone|\bVOX\b|sercomm.*vodafone", re.I), "Vodafone", "router"),
    (re.compile(r"livebox|orange|jazztel", re.I), "Orange / Jazztel", "router"),
    (re.compile(r"\bdigi\b", re.I), "Digi", "router"),
    (re.compile(r"m[aá]sm[oó]vil|yoigo|pepephone", re.I), "MásMóvil / Yoigo", "router"),
    (re.compile(r"\bO2\b|lowi|simyo", re.I), "Operadora (O2 / Lowi / Simyo)", "router"),
    (re.compile(r"huawei|HG8\d{3}|EchoLife", re.I), "Huawei", "router"),
    (re.compile(r"\bZTE\b|ZXHN|\bF6\d{2,3}[A-Z]?\b", re.I), "ZTE", "router"),
    (re.compile(r"nokia|G-\d{3,4}[A-Z]{0,2}-?\w*", re.I), "Nokia", "router"),
    (re.compile(r"sercomm", re.I), "Sercomm", "router"),
    (re.compile(r"arcadyan", re.I), "Arcadyan", "router"),
    (re.compile(r"sagemcom", re.I), "Sagemcom", "router"),
    (re.compile(r"ASUS|RT-AX\d+|RT-AC\d+", re.I), "ASUS", "router"),
    (re.compile(r"netgear|nighthawk|orbi", re.I), "Netgear", "router"),
    (re.compile(r"linksys", re.I), "Linksys", "router"),
    (re.compile(r"d-?link", re.I), "D-Link", "router"),
    (re.compile(r"teltonika|RUT\d{3}", re.I), "Teltonika", "router"),
    (re.compile(r"router|gateway|pasarela", re.I), "", "router"),
    (re.compile(r"LaserJet|OfficeJet|HP-ChaiSOE|HP HTTP Server|\bHP\b", re.I), "HP", "impresora"),
    (re.compile(r"Brother", re.I), "Brother", "impresora"),
    (re.compile(r"EPSON", re.I), "Epson", "impresora"),
    (re.compile(r"KYOCERA|RICOH|Canon|Lexmark|Xerox", re.I), "", "impresora"),
]

# Códigos de modelo habituales en la página de acceso de los routers
MODELO = re.compile(r"\b(?:GPT-\d{4}\w*|RTF\d{4}\w*|HG\d{4}\w*|ZXHN ?[A-Z]?\d+\w*|F\d{3,4}[A-Z]?|G-\d{3,4}\w*(?:-\w+)?|"
                    r"Archer ?[A-Z]+\d+\w*|FRITZ!Box \d+\w*|RT-A[CX]\d+\w*|PRV\d{4}\w*|Livebox ?\d?\w*)\b", re.I)

MODELO_GENERICO = re.compile(r"\b[A-Z]{1,5}-?\d{2,5}[A-Z]{0,4}\+?(?![\w.])")

CVSS_CRITICO = 9.0
CVSS_ALTO = 7.0


class ErrorNVD(RuntimeError):
    pass


# --- Identificación -----------------------------------------------------------------------------------

def _textos(dispositivo: dict) -> list[str]:
    salida = []
    for s in (dispositivo.get("servicios") or {}).values():
        if isinstance(s, dict):
            salida += [str(v) for k, v in s.items()
                       if k in ("server", "realm", "titulo", "banner", "certificado", "modelo", "texto", "fabricante") and v]
    return salida


def identificar(dispositivo: dict) -> dict:
    """Marca, tipo y productos con versión que se pueden deducir de lo que el dispositivo muestra."""
    textos = _textos(dispositivo)
    junto = " | ".join(textos + [str(dispositivo.get("nombre") or "")])
    marca, tipo = "", ""
    for patron, nombre, clase in MARCAS:
        if patron.search(junto):
            marca, tipo = marca or nombre, tipo or clase
            if marca and tipo:
                break
    puertos = set(dispositivo.get("puertos") or [])
    if not tipo:
        tipo = ("camara" if 554 in puertos else "impresora" if 9100 in puertos
                else "router" if dispositivo.get("es_puerta_enlace") else "")
    productos, vistos = [], set()
    for texto in textos:
        for patron, nombre, cpes in PRODUCTOS:
            m = patron.search(texto)
            if m and (nombre, m.group(1)) not in vistos:
                vistos.add((nombre, m.group(1)))
                productos.append({"producto": nombre, "version": m.group(1), "cpes": cpes, "visto": texto[:120]})
    modelo = next((str(s.get("modelo")) for s in (dispositivo.get("servicios") or {}).values()
                   if isinstance(s, dict) and s.get("modelo")), "")
    if not modelo:
        m = MODELO.search(junto)
        modelo = m.group(0) if m else ""
    if not modelo and tipo in ("router", "nas", "camara", "impresora"):
        # Un código de modelo genérico (letras y cifras, como SGP200W o DS920+) en el título de la página
        m = MODELO_GENERICO.search(" | ".join(str(s.get("titulo") or "") for s in (dispositivo.get("servicios") or {})
                                              .values() if isinstance(s, dict)))
        modelo = m.group(0) if m else ""
    return {"marca": marca, "tipo": tipo, "modelo": modelo[:40], "productos": productos, "textos": textos[:6]}


# --- Comparación de versiones y criterios de NVD ------------------------------------------------------

def _normalizar(v: str) -> str:
    return re.sub(r"p\d+$", "", (v or "").strip().lower())  # OpenSSH 7.4p1 → 7.4


def _clave(v: str) -> list[tuple[int, object]]:
    return [(0, int(x)) if x.isdigit() else (1, x) for x in re.findall(r"\d+|[a-z]+", _normalizar(v))]


def comparar(a: str, b: str) -> int:
    ka, kb = _clave(a), _clave(b)
    return (ka > kb) - (ka < kb)


def afecta(criterio: dict, producto: str, version: str) -> bool:
    """¿Este criterio de NVD (cpeMatch) incluye esta versión del producto?"""
    if not criterio.get("vulnerable", True):
        return False
    partes = str(criterio.get("criteria") or "").split(":")
    if len(partes) < 6 or f"{partes[3]}:{partes[4]}" != producto:
        return False
    exacta = partes[5]
    rangos = {k: criterio[k] for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding",
                                       "versionEndExcluding") if criterio.get(k)}
    if exacta not in ("*", "-", ""):
        return comparar(exacta, version) == 0
    if not rangos:
        return False  # «todas las versiones»: demasiado genérico para afirmarlo
    if "versionStartIncluding" in rangos and comparar(version, rangos["versionStartIncluding"]) < 0:
        return False
    if "versionStartExcluding" in rangos and comparar(version, rangos["versionStartExcluding"]) <= 0:
        return False
    if "versionEndIncluding" in rangos and comparar(version, rangos["versionEndIncluding"]) > 0:
        return False
    if "versionEndExcluding" in rangos and comparar(version, rangos["versionEndExcluding"]) >= 0:
        return False
    return True


def _cvss(cve: dict) -> float:
    notas = []
    for clave in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        for m in (cve.get("metrics") or {}).get(clave) or []:
            nota = (m.get("cvssData") or {}).get("baseScore")
            if nota is not None:
                notas.append(float(nota))
    return max(notas) if notas else 0.0


def _resumen(cve: dict) -> str:
    textos = cve.get("descriptions") or []
    texto = next((d["value"] for d in textos if d.get("lang") == "es"), None) or \
        next((d["value"] for d in textos if d.get("lang") == "en"), "")
    return texto[:220]


def vulnerabilidades_de(cves: list[dict], producto: str, version: str, kev: set[str]) -> list[dict]:
    salida = []
    for item in cves:
        cve = item.get("cve", item)
        criterios = [m for conf in cve.get("configurations") or [] for nodo in conf.get("nodes") or []
                     for m in nodo.get("cpeMatch") or []]
        if any(afecta(m, producto, version) for m in criterios):
            salida.append({"id": cve.get("id"), "cvss": _cvss(cve), "kev": cve.get("id") in kev,
                           "resumen": _resumen(cve)})
    return sorted(salida, key=lambda v: (not v["kev"], -v["cvss"], v["id"] or ""))


def cves_del_modelo(cves: list[dict], modelo: str, kev: set[str]) -> dict:
    """Las vulnerabilidades que nombran el modelo exacto en su descripción o en sus CPE (la búsqueda por palabra
    de NVD también trae modelos parecidos)."""
    exacto = re.compile(rf"(?<![\w-]){re.escape(modelo)}(?![\w])", re.I)
    vistas = []
    for item in cves:
        cve = item.get("cve", item)
        cpes = " ".join(m.get("criteria", "") for conf in cve.get("configurations") or []
                        for nodo in conf.get("nodes") or [] for m in nodo.get("cpeMatch") or [])
        if exacto.search(_resumen(cve) + " " + " ".join(d.get("value", "") for d in cve.get("descriptions") or [])) \
                or exacto.search(cpes.replace("_", " ")):
            vistas.append({"id": cve.get("id"), "cvss": _cvss(cve), "kev": cve.get("id") in kev})
    vistas.sort(key=lambda v: (not v["kev"], -v["cvss"], v["id"] or ""))
    return {"total": len(vistas), "graves": [v for v in vistas if v["kev"] or v["cvss"] >= CVSS_CRITICO][:5],
            "altas": [v for v in vistas if not v["kev"] and CVSS_ALTO <= v["cvss"] < CVSS_CRITICO][:5]}


# --- Fuentes ----------------------------------------------------------------------------------------------

class FuenteNVD:
    """API 2.0 del NVD (NIST) y catálogo KEV de CISA, con caché local. Clave opcional en AUDITORIA_NVD_CLAVE
    (sin clave, NIST pide unos 6 segundos entre consultas)."""

    URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def __init__(self, cache: Path, clave: str | None = None, dias: int = 7):
        self.cache = Path(cache)
        self.cache.mkdir(parents=True, exist_ok=True)
        self.clave = clave if clave is not None else os.environ.get("AUDITORIA_NVD_CLAVE")
        self.dias = dias
        self._ultima = 0.0

    def _get(self, url: str) -> dict:
        espera = (0.7 if self.clave else 6.5) - (time.monotonic() - self._ultima)
        if espera > 0 and "nvd.nist.gov" in url:
            time.sleep(espera)
        cabeceras = {"User-Agent": AGENTE_HTTP}
        if self.clave and "nvd.nist.gov" in url:
            cabeceras["apiKey"] = self.clave
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=cabeceras), timeout=60) as r:
                return json.loads(r.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise ErrorNVD(f"No se pudo consultar {urllib.parse.urlsplit(url).netloc}: {exc}") from exc
        finally:
            self._ultima = time.monotonic()

    def _cacheado(self, nombre: str, dias: int, leer):
        ruta = self.cache / nombre
        if ruta.exists() and datetime.now(timezone.utc) - datetime.fromtimestamp(ruta.stat().st_mtime, timezone.utc) \
                < timedelta(days=dias):
            return json.loads(cifrado.leer_texto(ruta))
        datos = leer()
        cifrado.escribir_texto(ruta, json.dumps(datos))
        return datos

    def cves(self, producto: str) -> list[dict]:
        def leer():
            salida, inicio = [], 0
            while True:
                consulta = urllib.parse.urlencode({"virtualMatchString": f"cpe:2.3:*:{producto}",
                                                   "resultsPerPage": 2000, "startIndex": inicio})
                datos = self._get(f"{self.URL}?{consulta}")
                salida += datos.get("vulnerabilities") or []
                inicio += datos.get("resultsPerPage") or 0
                if not datos.get("resultsPerPage") or inicio >= (datos.get("totalResults") or 0):
                    return salida
        return self._cacheado("nvd-" + producto.replace(":", "_") + ".json", self.dias, leer)

    def cves_modelo(self, modelo: str) -> list[dict]:
        """Vulnerabilidades publicadas que nombran el modelo, de cualquier versión (para cuando el aparato no
        enseña la suya)."""
        def leer():
            consulta = urllib.parse.urlencode({"keywordSearch": modelo, "resultsPerPage": 200})
            return self._get(f"{self.URL}?{consulta}").get("vulnerabilities") or []
        return self._cacheado("nvd-modelo-" + re.sub(r"[^\w.-]", "_", modelo) + ".json", self.dias, leer)

    def kev(self) -> set[str]:
        datos = self._cacheado("cisa-kev.json", 1, lambda: self._get(self.KEV))
        return {v.get("cveID") for v in datos.get("vulnerabilities") or []}


class FuenteDemo:
    """Datos de ejemplo para la demostración (sin conexión). CVE ilustrativos."""

    def __init__(self):
        self.datos = json.loads(DEMO.read_text(encoding="utf-8"))

    def cves(self, producto: str) -> list[dict]:
        return self.datos["productos"].get(producto, [])

    def cves_modelo(self, modelo: str) -> list[dict]:
        return (self.datos.get("modelos") or {}).get(modelo.upper(), [])

    def kev(self) -> set[str]:
        return set(self.datos.get("kev", []))


# --- Análisis -----------------------------------------------------------------------------------------

def analizar(dispositivos: list[dict], fuente, recogido: str | None = None) -> dict:
    """Identifica cada dispositivo y sus vulnerabilidades conocidas. Si la fuente falla, lo anota y sigue."""
    kev, avisos = set(), []
    try:
        kev = fuente.kev()
    except ErrorNVD as exc:
        avisos.append(str(exc))
    salida = []
    for d in dispositivos:
        info = identificar(d)
        if not (info["productos"] or info["marca"] or info["tipo"]):
            continue
        productos = []
        for p in info["productos"]:
            encontradas = []
            for cpe in p["cpes"]:
                try:
                    encontradas += vulnerabilidades_de(fuente.cves(cpe), cpe, p["version"], kev)
                except ErrorNVD as exc:
                    avisos.append(str(exc))
            unicas = list({v["id"]: v for v in encontradas}.values())
            unicas.sort(key=lambda v: (not v["kev"], -v["cvss"]))
            productos.append({"producto": p["producto"], "version": p["version"], "visto": p["visto"],
                              "total": len(unicas), "cves": unicas[:10]})
        del_modelo = None
        if not productos and len(info["modelo"]) >= 4 and hasattr(fuente, "cves_modelo"):
            try:
                del_modelo = cves_del_modelo(fuente.cves_modelo(info["modelo"]), info["modelo"], kev)
            except ErrorNVD as exc:
                avisos.append(str(exc))
        upnp = (d.get("servicios") or {}).get("upnp") if isinstance(d.get("servicios"), dict) else None
        salida.append({"ip": d.get("ip"), "nombre": d.get("nombre"), "marca": info["marca"], "tipo": info["tipo"],
                       "modelo": info["modelo"], "puertos": d.get("puertos") or [], "muestra": info["textos"],
                       "productos": productos, "cves_modelo": del_modelo,
                       "firmware": (upnp or {}).get("firmware") if isinstance(upnp, dict) else None,
                       "upnp_internet": bool(isinstance(upnp, dict) and upnp.get("igd")),
                       "es_puerta_enlace": bool(d.get("es_puerta_enlace"))})
    return {"formato": FORMATO, "version": 1, "recogido": recogido or datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"), "base": "NVD (NIST) y KEV (CISA)", "avisos": sorted(set(avisos))[:5],
        "dispositivos": salida}


def dispositivos_de(inst: Instantanea) -> list[dict]:
    vistos, salida = set(), []
    for ev in inst.buscar(tipo="descubrimiento_red"):
        for d in ev.datos.get("dispositivos") or []:
            if d.get("ip") not in vistos and not d.get("es_este_equipo"):
                vistos.add(d.get("ip"))
                salida.append(d)
    return salida


def a_evidencia(inst: Instantanea, datos: dict) -> None:
    fecha = datetime.fromisoformat(str(datos.get("recogido")).replace("Z", "+00:00"))
    inst.agregar(Evidencia(id="red/vulnerabilidades", fuente="recolector", agente="red", sujeto="red local",
                           tipo="vulnerabilidades_red", recogida=fecha,
                           datos={k: datos.get(k) for k in ("base", "avisos", "dispositivos")}))


def actualizar(inst: Instantanea, carpeta: Path, fuente) -> dict | None:
    """Analiza los dispositivos de la red de la instantánea, guarda el resultado junto a los ficheros del
    recolector (para que entre en las siguientes instantáneas) y lo añade a esta."""
    dispositivos = dispositivos_de(inst)
    if not dispositivos:
        return None
    datos = analizar(dispositivos, fuente)
    from auditoria import cifrado

    cifrado.escribir_texto(Path(carpeta) / FICHERO, json.dumps(datos, ensure_ascii=False, indent=2))
    inst.evidencias = [e for e in inst.evidencias if e.id != "red/vulnerabilidades"]
    a_evidencia(inst, datos)
    return datos


def fuente_para(carpeta_base: Path, demo: bool):
    return FuenteDemo() if demo else FuenteNVD(Path(carpeta_base) / "cache")
