"""Escaneo externo de demostración: un dominio ficticio con respuestas realistas, sin tocar internet.

Sirve para enseñar la herramienta (`auditoria demo`) con una pyme típica: correo con SPF blando y DMARC
sin aplicar, web con cabeceras incompletas y versión antigua a la vista, un subdominio huérfano en Azure,
acceso remoto expuesto, el dominio a punto de caducar y una web con Google Analytics sin consentimiento
de cookies un aviso legal sin NIF, WordPress
antiguo, TLS 1.0 activo y el dominio sin bloqueo de transferencia.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from auditoria.escaneo.contexto import Certificado, Contexto, RespuestaHTTP

IP_WEB = "203.0.113.10"  # rangos de documentación (RFC 5737): nunca son de nadie
IP_VPN = "203.0.113.25"
IP_CORREO = "198.51.100.7"


class ResolutorDemo:
    def __init__(self, dominio: str):
        d = dominio
        self.zona: dict[tuple[str, str], list[str]] = {
            (d, "TXT"): ["v=spf1 include:spf.protection.outlook.com ~all", "MS=ms12345678"],
            ("spf.protection.outlook.com", "TXT"): ["v=spf1 ip4:40.92.0.0/15 ip4:52.100.0.0/14 -all"],
            (f"_dmarc.{d}", "TXT"): [f"v=DMARC1; p=none; rua=mailto:dmarc@{d}"],
            (f"selector1._domainkey.{d}", "TXT"): ["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"],
            (d, "MX"): [f"0 {d.replace('.', '-')}.mail.protection.outlook.com."],
            (d, "A"): [IP_WEB],
            (f"www.{d}", "A"): [IP_WEB],
            (f"vpn.{d}", "A"): [IP_VPN],
            (f"correo.{d}", "A"): [IP_CORREO],
            (f"pruebas.{d}", "CNAME"): ["gestoria-pruebas-2019.azurewebsites.net."],
        }

    def txt(self, nombre: str) -> list[str]:
        return list(self.zona.get((nombre.rstrip("."), "TXT"), []))

    def registros(self, nombre: str, tipo: str) -> list[str]:
        return list(self.zona.get((nombre.rstrip("."), tipo), []))


# Web de la empresa ficticia: tiene aviso legal (sin NIF) y privacidad, pero carga Google Analytics sin
# herramienta de consentimiento y deja la cookie _ga antes de aceptar.
_PORTADA_DEMO = """<!doctype html><html lang="es"><head><title>Gestoría</title><meta name="generator" content="WordPress 5.9.3">
<script async src="https://www.googletagmanager.com/gtag/js?id=G-DEMO0000"></script></head><body>
<nav><a href="/">Inicio</a> <a href="/servicios">Servicios</a> <a href="/contacto">Contacto</a></nav>
<h1>Asesoría fiscal, laboral y contable</h1>
<footer><a href="/aviso-legal">Aviso legal</a> · <a href="/politica-de-privacidad">Política de privacidad</a>
</footer></body></html>"""
_PAGINAS_DEMO = {
    "/aviso-legal": "<html><body><h1>Aviso legal</h1><p>Este sitio web pertenece a Gestoría Demo, con domicilio "
                    "en Calle Mayor 1, Madrid. Contacto: info@ejemplo.es.</p></body></html>",
    "/politica-de-privacidad": "<html><body><h1>Política de privacidad</h1><p>Responsable del tratamiento: "
                               "Gestoría Demo. Finalidad: atender consultas. Derechos: acceso, rectificación, "
                               "supresión, oposición y portabilidad. Puede reclamar ante la AEPD.</p></body></html>",
}


class WebDemo:
    def obtener(self, url: str) -> RespuestaHTTP:
        if url.startswith("http://"):
            return RespuestaHTTP(301, {"location": url.replace("http://", "https://", 1)})
        cabeceras = {"server": "Apache/2.4.29 (Ubuntu)", "x-powered-by": "PHP/7.2.24",
                     "x-content-type-options": "nosniff", "content-type": "text/html; charset=utf-8"}
        ruta = urlsplit(url).path.rstrip("/") or "/"
        if ruta == "/":
            return RespuestaHTTP(200, {**cabeceras, "set-cookie": "_ga=GA1.1.000.000; Path=/; Max-Age=63072000"},
                                 _PORTADA_DEMO)
        if ruta in _PAGINAS_DEMO:
            return RespuestaHTTP(200, cabeceras, _PAGINAS_DEMO[ruta])
        return RespuestaHTTP(404, cabeceras, "<html><body>No encontrado</body></html>")

    def certificado(self, host: str) -> Certificado:
        return Certificado(valido=True, dias_restantes=41, emisor="R11 (Let's Encrypt)")

    def protocolos_antiguos(self, host: str) -> list[str]:
        return ["TLS 1.0", "TLS 1.1"]  # alojamiento antiguo sin actualizar


class CTDemo:
    def __init__(self, dominio: str):
        self.dominio = dominio

    def nombres(self, dominio: str) -> list[str]:
        return [f"{s}.{dominio}" for s in ("www", "vpn", "correo", "pruebas", "autodiscover")]


class RDAPDemo:
    def caducidad(self, dominio: str):
        return datetime.now(timezone.utc) + timedelta(days=23)

    def estados(self, dominio: str) -> list[str]:
        return ["active"]  # sin bloqueo de transferencia


class ExposicionDemo:
    DATOS = {
        IP_WEB: {"ports": [80, 443], "vulns": ["CVE-2021-44790", "CVE-2022-22720"], "tags": []},
        IP_VPN: {"ports": [443, 3389], "vulns": [], "tags": []},
        IP_CORREO: {"ports": [21, 443], "vulns": [], "tags": []},
    }

    def host(self, ip: str):
        return self.DATOS.get(ip)


def contexto_demo(dominio: str) -> Contexto:
    return Contexto(resolutor=ResolutorDemo(dominio), web=WebDemo(), ct=CTDemo(dominio), rdap=RDAPDemo(),
                    exposicion=ExposicionDemo())
