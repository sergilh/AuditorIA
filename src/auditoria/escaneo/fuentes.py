"""Implementaciones reales de las fuentes externas (web y transparencia de certificados)."""

from __future__ import annotations

import http.client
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


class ClienteWebReal:
    def __init__(self, tiempo_limite: float = 10.0):
        self.tiempo_limite = tiempo_limite

    def obtener(self, url: str) -> RespuestaHTTP:
        partes = urllib.parse.urlsplit(url)
        if partes.scheme == "https":
            # Sin verificar: la validez del certificado se evalúa aparte, en certificado().
            contexto = ssl._create_unverified_context()  # noqa: S323
            conexion = http.client.HTTPSConnection(partes.hostname, partes.port or 443,
                                                   timeout=self.tiempo_limite, context=contexto)
        else:
            conexion = http.client.HTTPConnection(partes.hostname, partes.port or 80, timeout=self.tiempo_limite)
        try:
            conexion.request("GET", partes.path or "/", headers={"User-Agent": AGENTE})
            resp = conexion.getresponse()
            cabeceras = {k.lower(): v for k, v in resp.getheaders()}
            resp.read(65536)
            return RespuestaHTTP(resp.status, cabeceras)
        except (OSError, http.client.HTTPException) as exc:
            raise ErrorFuente(f"{url}: {exc}") from exc
        finally:
            conexion.close()

    def certificado(self, host: str) -> Certificado:
        contexto = ssl.create_default_context()
        try:
            with socket.create_connection((host, 443), timeout=self.tiempo_limite) as sock:
                with contexto.wrap_socket(sock, server_hostname=host) as tls:
                    datos = tls.getpeercert()
        except ssl.SSLCertVerificationError as exc:
            return Certificado(valido=False, error=exc.verify_message or str(exc))
        except (OSError, ssl.SSLError) as exc:
            raise ErrorFuente(f"No se pudo obtener el certificado de {host}: {exc}") from exc
        caduca = datetime.fromtimestamp(ssl.cert_time_to_seconds(datos["notAfter"]), tz=timezone.utc)
        dias = (caduca - datetime.now(timezone.utc)).days
        emisor = dict(x[0] for x in datos.get("issuer", ())).get("organizationName")
        return Certificado(valido=True, dias_restantes=dias, emisor=emisor)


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
            raise ErrorFuente(f"crt.sh no respondió: {ultimo}")
        nombres = []
        for entrada in datos:
            nombres.extend(str(entrada.get("name_value", "")).splitlines())
            nombres.append(str(entrada.get("common_name", "")))
        return [n for n in nombres if n]
