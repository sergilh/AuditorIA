"""Implementaciones reales de las fuentes externas (web y transparencia de certificados)."""

from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

from auditoria import __version__
from auditoria.escaneo.contexto import Certificado, ErrorFuente, RespuestaHTTP

AGENTE = f"AuditorIA/{__version__} (diagnostico pasivo)"
MAX_CUERPO = 600_000  # bytes de cada página que se leen como mucho


PUERTOS_PUBLICOS = frozenset({80, 443})


def es_ip_publica(ip: str) -> bool:
    """True si la dirección es de internet (ni privada, ni local, ni de enlace, ni reservada)."""
    try:
        direccion = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    if isinstance(direccion, ipaddress.IPv6Address) and direccion.ipv4_mapped:
        direccion = direccion.ipv4_mapped
    return direccion.is_global and not direccion.is_multicast


def _conectar(host: str, puerto: int, tiempo_limite: float, solo_publicas: bool = False) -> socket.socket:
    """Conecta probando antes IPv4: muchas redes (y servidores) tienen IPv6 a medias y el intento se queda colgado.

    solo_publicas (uso desde internet, p. ej. el diagnóstico lite): solo puertos 80/443 y solo si TODAS las
    direcciones del nombre son públicas. Se conecta a la dirección ya comprobada, así que un cambio de DNS
    entre la comprobación y la conexión (DNS rebinding) no sirve para llegar a una red interna.
    """
    if solo_publicas and puerto not in PUERTOS_PUBLICOS:
        raise ErrorFuente(f"{host}:{puerto}: solo se permiten los puertos 80 y 443.")
    try:
        direcciones = socket.getaddrinfo(host, puerto, type=socket.SOCK_STREAM)
    except OSError:
        if solo_publicas:
            raise ErrorFuente(f"No se pudo resolver {host}.") from None
        return socket.create_connection((host, puerto), timeout=tiempo_limite)
    if solo_publicas and (not direcciones or not all(es_ip_publica(d[4][0]) for d in direcciones)):
        raise ErrorFuente(f"{host} apunta a una dirección interna o reservada: no se visita.")
    direcciones.sort(key=lambda d: d[0] != socket.AF_INET)
    ultimo: OSError | None = None
    for familia, tipo, proto, _, destino in direcciones:
        sock = socket.socket(familia, tipo, proto)
        sock.settimeout(tiempo_limite)
        try:
            sock.connect(destino)
            return sock
        except OSError as exc:
            sock.close()
            ultimo = exc
    raise ultimo or OSError(f"Sin direcciones para {host}")


class _ConexionHTTP(http.client.HTTPConnection):
    solo_publicas = False

    def connect(self):
        self.sock = _conectar(self.host, self.port, self.timeout, self.solo_publicas)


class _ConexionHTTPS(http.client.HTTPSConnection):
    solo_publicas = False

    def connect(self):
        sock = _conectar(self.host, self.port, self.timeout, self.solo_publicas)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class ClienteWebReal:
    """solo_publicas=True para escaneos pedidos desde internet: nunca visita redes internas ni otros puertos."""

    def __init__(self, tiempo_limite: float = 10.0, solo_publicas: bool = False, agente: str = AGENTE):
        self.tiempo_limite = tiempo_limite
        self.solo_publicas = solo_publicas
        self.agente = agente

    def _conectar(self, host: str, puerto: int) -> socket.socket:
        return _conectar(host, puerto, self.tiempo_limite, self.solo_publicas)

    def obtener(self, url: str) -> RespuestaHTTP:
        partes = urllib.parse.urlsplit(url)
        if partes.scheme not in ("http", "https") or not partes.hostname:
            raise ErrorFuente(f"{url}: dirección no válida.")
        try:
            puerto = partes.port
        except ValueError as exc:
            raise ErrorFuente(f"{url}: puerto no válido.") from exc
        if partes.scheme == "https":
            # Sin verificar: la validez del certificado se evalúa aparte, en certificado().
            contexto = ssl._create_unverified_context()  # noqa: S323
            conexion = _ConexionHTTPS(partes.hostname, puerto or 443, timeout=self.tiempo_limite, context=contexto)
        else:
            conexion = _ConexionHTTP(partes.hostname, puerto or 80, timeout=self.tiempo_limite)
        conexion.solo_publicas = self.solo_publicas
        try:
            ruta = (partes.path or "/") + (f"?{partes.query}" if partes.query else "")
            conexion.request("GET", ruta, headers={"User-Agent": self.agente})
            resp = conexion.getresponse()
            cabeceras = {k.lower(): v for k, v in resp.getheaders()}
            datos = resp.read(MAX_CUERPO)
            tipo = cabeceras.get("content-type", "")
            cuerpo = ""
            if "html" in tipo or "text" in tipo:
                juego = tipo.split("charset=")[-1].split(";")[0].strip() if "charset=" in tipo else "utf-8"
                try:
                    cuerpo = datos.decode(juego, errors="replace")
                except LookupError:
                    cuerpo = datos.decode("utf-8", errors="replace")
            # Las cookies pueden venir en varias cabeceras Set-Cookie: se juntan para poder revisarlas todas.
            galletas = resp.headers.get_all("Set-Cookie") or []
            if galletas:
                cabeceras["set-cookie"] = "\n".join(galletas)
            return RespuestaHTTP(resp.status, cabeceras, cuerpo)
        except (OSError, http.client.HTTPException) as exc:
            raise ErrorFuente(f"{url}: {exc}") from exc
        finally:
            conexion.close()

    def certificado(self, host: str, _reintento: bool = True) -> Certificado:
        contexto = ssl.create_default_context()
        try:
            with self._conectar(host, 443) as sock:
                with contexto.wrap_socket(sock, server_hostname=host) as tls:
                    datos = tls.getpeercert()
        except ssl.SSLCertVerificationError as exc:
            return Certificado(valido=False, error=exc.verify_message or str(exc))
        except ConnectionResetError as exc:
            if _reintento:  # algunos servidores cortan de vez en cuando el saludo: se reintenta una vez
                time.sleep(2)
                return self.certificado(host, _reintento=False)
            raise ErrorFuente(f"No se pudo obtener el certificado de {host}: {exc}") from exc
        except ErrorFuente:
            raise
        except (OSError, ssl.SSLError) as exc:
            raise ErrorFuente(f"No se pudo obtener el certificado de {host}: {exc}") from exc
        caduca = datetime.fromtimestamp(ssl.cert_time_to_seconds(datos["notAfter"]), tz=timezone.utc)
        dias = (caduca - datetime.now(timezone.utc)).days
        emisor = dict(x[0] for x in datos.get("issuer", ())).get("organizationName")
        return Certificado(valido=True, dias_restantes=dias, emisor=emisor)


    def protocolos_antiguos(self, host: str) -> list[str] | None:
        """Intenta un saludo TLS 1.0 y otro 1.1, como haría un navegador antiguo. No envía nada más."""
        aceptados = []
        for nombre, version in (("TLS 1.0", "TLSv1"), ("TLS 1.1", "TLSv1_1")):
            try:
                contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                contexto.check_hostname = False
                contexto.verify_mode = ssl.CERT_NONE
                contexto.minimum_version = contexto.maximum_version = getattr(ssl.TLSVersion, version)
                contexto.set_ciphers("ALL:@SECLEVEL=0")
            except (ValueError, ssl.SSLError, AttributeError):
                return None  # este Python u OpenSSL ya no sabe hablar esas versiones: no se puede probar
            try:
                with self._conectar(host, 443) as sock:
                    with contexto.wrap_socket(sock, server_hostname=host):
                        aceptados.append(nombre)
            except ErrorFuente:
                raise
            except ssl.SSLError as exc:
                if "NO_PROTOCOLS_AVAILABLE" in str(exc) or "NO_CIPHERS_AVAILABLE" in str(exc):
                    return None
            except OSError as exc:
                raise ErrorFuente(f"No se pudo conectar a {host}:443: {exc}") from exc
        return aceptados


class FuenteCrtSh:
    """Consulta crt.sh, un buscador público de los registros de transparencia de certificados."""

    URL = "https://crt.sh/?q={consulta}&output=json"

    def __init__(self, tiempo_limite: float = 60.0, reintentos: int = 2):
        self.tiempo_limite = tiempo_limite
        self.reintentos = reintentos

    def nombres(self, dominio: str) -> list[str]:
        url = self.URL.format(consulta=urllib.parse.quote(f"%.{dominio}"))
        peticion = urllib.request.Request(url, headers={"User-Agent": AGENTE})
        ultimo = None
        for intento in range(self.reintentos + 1):
            try:
                with urllib.request.urlopen(peticion, timeout=self.tiempo_limite) as resp:
                    datos = json.loads(resp.read().decode("utf-8") or "[]")
                break
            except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
                ultimo = exc
                time.sleep(2 * (intento + 1))
        else:
            # crt.sh se cae a menudo (502): mismos registros de transparencia por Cert Spotter (SSLMate).
            try:
                return self._certspotter(dominio)
            except (OSError, urllib.error.URLError, json.JSONDecodeError, ValueError) as exc:
                raise ErrorFuente(f"crt.sh no respondió ({ultimo}) y Cert Spotter tampoco ({exc})") from exc
        nombres = []
        for entrada in datos:
            nombres.extend(str(entrada.get("name_value", "")).splitlines())
            nombres.append(str(entrada.get("common_name", "")))
        return [n for n in nombres if n]


    def _certspotter(self, dominio: str) -> list[str]:
        url = ("https://api.certspotter.com/v1/issuances?" +
               urllib.parse.urlencode({"domain": dominio, "include_subdomains": "true", "expand": "dns_names"}))
        nombres: list[str] = []
        for _ in range(10):  # páginas de 100 certificados como mucho
            peticion = urllib.request.Request(url, headers={"User-Agent": AGENTE})
            with urllib.request.urlopen(peticion, timeout=self.tiempo_limite) as resp:  # noqa: S310
                datos = json.loads(resp.read().decode("utf-8") or "[]")
            if not isinstance(datos, list):
                raise ValueError("respuesta inesperada")
            for entrada in datos:
                nombres.extend(str(n) for n in entrada.get("dns_names") or [])
            if len(datos) < 100:
                break
            url = url.split("&after=")[0] + "&after=" + urllib.parse.quote(str(datos[-1].get("id")))
        return [n for n in nombres if n]


class FuenteRDAP:
    """Caducidad del dominio por RDAP (sucesor de WHOIS), usando el directorio de servidores de la IANA."""

    DIRECTORIO = "https://data.iana.org/rdap/dns.json"

    def __init__(self, tiempo_limite: float = 20.0):
        self.tiempo_limite = tiempo_limite
        self._servidores: dict[str, str] | None = None
        self._cache: dict[str, dict | None] = {}

    def _json(self, url: str) -> dict:
        peticion = urllib.request.Request(url, headers={"User-Agent": AGENTE, "Accept": "application/rdap+json"})
        try:
            with urllib.request.urlopen(peticion, timeout=self.tiempo_limite) as resp:  # noqa: S310
                return json.loads(resp.read().decode("utf-8"))
        except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
            raise ErrorFuente(f"RDAP no respondió ({url}): {exc}") from exc

    def _dominio(self, dominio: str) -> dict | None:
        if dominio in self._cache:
            return self._cache[dominio]
        if self._servidores is None:
            self._servidores = {}
            for tlds, urls in self._json(self.DIRECTORIO).get("services", []):
                for tld in tlds:
                    self._servidores[tld.lower()] = next((u for u in urls if u.startswith("https://")), urls[0])
        base = self._servidores.get(dominio.rsplit(".", 1)[-1])
        # Sin servidor, el registro (por ejemplo .es) no ofrece RDAP.
        datos = self._json(base.rstrip("/") + "/domain/" + urllib.parse.quote(dominio)) if base else None
        self._cache[dominio] = datos
        return datos

    def estados(self, dominio: str) -> list[str] | None:
        datos = self._dominio(dominio)
        return None if datos is None else [str(s).lower() for s in datos.get("status", [])]

    def caducidad(self, dominio: str):
        datos = self._dominio(dominio)
        if datos is None:
            return None
        for evento in datos.get("events", []):
            if evento.get("eventAction") == "expiration":
                return datetime.fromisoformat(evento["eventDate"].replace("Z", "+00:00"))
        return None


class FuenteInternetDB:
    """Shodan InternetDB: puertos y CVE ya observados por Shodan en una IP. Gratuito, sin clave y pasivo.

    Su uso gratuito es solo no comercial; para vender el servicio hay que usar la API de pago de Shodan.
    """

    URL = "https://internetdb.shodan.io/{ip}"

    def __init__(self, tiempo_limite: float = 15.0):
        self.tiempo_limite = tiempo_limite

    def host(self, ip: str) -> dict | None:
        peticion = urllib.request.Request(self.URL.format(ip=urllib.parse.quote(ip)), headers={"User-Agent": AGENTE})
        try:
            with urllib.request.urlopen(peticion, timeout=self.tiempo_limite) as resp:  # noqa: S310
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise ErrorFuente(f"InternetDB respondió {exc.code}") from exc
        except (OSError, urllib.error.URLError, json.JSONDecodeError) as exc:
            raise ErrorFuente(f"InternetDB no respondió: {exc}") from exc
