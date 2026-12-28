"""API pública del diagnóstico lite, para el chatbot o un formulario de la web de Almaia.

Flujo en dos pasos para comprobar que quien lo pide es de la empresa:
1. POST /lite/codigo {dominio, correo, acepta_privacidad, acepta_contacto}: el correo tiene que ser del
   propio dominio (no gratuito). Se envía un código de 6 cifras a ese correo.
2. POST /lite {dominio, correo, codigo, respuestas}: si el código vale, se hace el escaneo pasivo, se
   devuelve el resultado y se manda también por correo.

Protecciones: límite de peticiones por IP y por dominio, código de un solo uso con caducidad y máximo
de intentos, escaneo en caché 24 h por dominio, CORS solo para los orígenes configurados y ningún dato
del visitante en los registros. Solo se guarda el contacto de quien acepta que le contactemos.

Configuración (variables de entorno):
- AUDITORIA_SMTP_HOST, AUDITORIA_SMTP_PUERTO (587), AUDITORIA_SMTP_USUARIO, AUDITORIA_SMTP_CONTRASENA,
  AUDITORIA_SMTP_REMITENTE: envío de correo (STARTTLS).
- AUDITORIA_LITE_ORIGENES: orígenes permitidos separados por comas (p. ej. https://almaia.tech).
- AUDITORIA_LITE_CONTACTOS: fichero JSONL donde se guardan los contactos que aceptan (por defecto
  informes/lite-contactos.jsonl, cifrado si hay AUDITORIA_CLAVE_DATOS).
- AUDITORIA_LITE_PROXIES: IP del proxy inverso (Caddy, nginx) del que se acepta X-Forwarded-For.
- AUDITORIA_LITE_MODO: «gancho» (por defecto: de lo comprobado se enseña lo más grave y del resto solo
  cuántos hay, el tema y la gravedad) o «abierto» (todo).
- AUDITORIA_LITE_PRUEBA=1: sin correo; el código vuelve en la respuesta. Solo para probar en local.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import smtplib
import ssl
import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from auditoria import lite
from auditoria.escaneo.correo_dns import normalizar_dominio
from auditoria.modelos import Hallazgo

# Correos gratuitos: no prueban que la persona sea de la empresa.
GRATUITOS = frozenset({
    "gmail.com", "googlemail.com", "hotmail.com", "hotmail.es", "outlook.com", "outlook.es", "live.com",
    "live.es", "msn.com", "yahoo.com", "yahoo.es", "ymail.com", "icloud.com", "me.com", "mac.com",
    "aol.com", "gmx.com", "gmx.es", "proton.me", "protonmail.com", "pm.me", "yandex.com", "zoho.com",
    "mail.com", "tutanota.com", "tuta.io", "telefonica.net", "movistar.es",
})
CADUCIDAD_CODIGO = 15 * 60
INTENTOS_CODIGO = 5
CACHE_ESCANEO = 24 * 3600
LIMITE_IP_HORA = 10
LIMITE_DOMINIO_DIA = 5
LIMITE_CORREO_DIA = 3
LIMITE_ESCANEOS_HORA = 120  # para todo el servicio: tope de coste y de abuso
ESCANEOS_A_LA_VEZ = 4
MAX_CUERPO = 8 * 1024  # bytes de una petición
MAX_CLAVES = 50_000  # entradas en memoria antes de limpiar
_USUARIO = re.compile(r"^[a-z0-9](?:[a-z0-9._%+-]{0,62}[a-z0-9])?$")
CABECERAS = {
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "Strict-Transport-Security": "max-age=31536000",
}


class PeticionCodigo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dominio: str = Field(max_length=253)
    correo: str = Field(max_length=254)
    acepta_privacidad: bool
    acepta_contacto: bool = False


class PeticionLite(BaseModel):
    model_config = ConfigDict(extra="forbid")

    dominio: str = Field(max_length=253)
    correo: str = Field(max_length=254)
    codigo: str = Field(pattern=r"^\s*\d{6}\s*$")
    respuestas: dict[str, str]

    @field_validator("respuestas")
    @classmethod
    def _tamano(cls, v: dict[str, str]) -> dict[str, str]:
        if len(v) > len(lite.PREGUNTAS) or any(len(k) > 40 or len(x) > 10 for k, x in v.items()):
            raise ValueError("Demasiadas respuestas o demasiado largas.")
        return v


def correo_del_dominio(correo: str, dominio: str) -> str:
    """Devuelve el correo normalizado si es del dominio (o de un subdominio suyo) y no es gratuito."""
    correo = correo.strip().lower()
    if correo.count("@") != 1:
        raise ValueError("El correo no es válido.")
    usuario, host = correo.split("@")
    if not _USUARIO.match(usuario) or ".." in usuario:
        raise ValueError("El correo no es válido.")
    host = normalizar_dominio(host)
    if host in GRATUITOS:
        raise ValueError("Usa el correo de tu empresa, no uno gratuito: así sabemos que eres de esa empresa.")
    if host != dominio and not host.endswith("." + dominio):
        raise ValueError(f"El correo tiene que ser de {dominio}: así evitamos que alguien analice una empresa ajena.")
    return f"{usuario}@{host}"


@dataclass
class _Codigo:
    resumen: str  # SHA-256 del código; el código no se guarda
    caduca: float
    intentos: int = 0
    acepta_contacto: bool = False  # se guarda el contacto solo cuando el código demuestra que el correo es suyo


@dataclass
class Estado:
    codigos: dict[tuple[str, str], _Codigo] = field(default_factory=dict)
    peticiones: dict[str, deque] = field(default_factory=lambda: defaultdict(deque))
    cache: dict[str, tuple[float, list[Hallazgo]]] = field(default_factory=dict)
    cerrojo: threading.Lock = field(default_factory=threading.Lock)

    def limpiar(self, ahora: float) -> None:
        """Quita lo caducado para que nadie pueda llenar la memoria. Se llama con el cerrojo cogido."""
        if len(self.codigos) > MAX_CLAVES:
            self.codigos = {k: c for k, c in self.codigos.items() if c.caduca > ahora}
        if len(self.cache) > MAX_CLAVES // 10:
            self.cache = {k: v for k, v in self.cache.items() if v[0] > ahora - CACHE_ESCANEO}
        if len(self.peticiones) > MAX_CLAVES:
            viejas = [k for k, c in self.peticiones.items() if not c or c[-1] <= ahora - 86400]
            for k in viejas:
                del self.peticiones[k]
            if len(self.peticiones) > MAX_CLAVES:  # sigue llena: mejor olvidar contadores que caerse
                self.peticiones.clear()

    def limitar(self, clave: str, maximo: int, ventana: float, ahora: float) -> bool:
        """True si la clave aún puede hacer otra petición dentro de la ventana."""
        with self.cerrojo:
            self.limpiar(ahora)
            cola = self.peticiones[clave]
            while cola and cola[0] <= ahora - ventana:
                cola.popleft()
            if len(cola) >= maximo:
                return False
            cola.append(ahora)
            return True


def _resumen(codigo: str) -> str:
    return hashlib.sha256(codigo.encode()).hexdigest()


def enviar_smtp(destino: str, asunto: str, cuerpo: str) -> None:
    host = os.environ.get("AUDITORIA_SMTP_HOST")
    if not host:
        raise RuntimeError("Falta AUDITORIA_SMTP_HOST para enviar correos.")
    msg = EmailMessage()
    msg["From"] = os.environ.get("AUDITORIA_SMTP_REMITENTE") or os.environ.get("AUDITORIA_SMTP_USUARIO", "")
    msg["To"] = destino
    msg["Subject"] = asunto
    msg.set_content(cuerpo)
    with smtplib.SMTP(host, int(os.environ.get("AUDITORIA_SMTP_PUERTO", "587")), timeout=20) as s:
        s.starttls(context=ssl.create_default_context())  # verifica el certificado del servidor de correo
        usuario = os.environ.get("AUDITORIA_SMTP_USUARIO")
        if usuario:
            s.login(usuario, os.environ.get("AUDITORIA_SMTP_CONTRASENA", ""))
        s.send_message(msg)


_CERROJO_CONTACTOS = threading.Lock()


def _guardar_contacto(ruta: Path, dominio: str, correo: str) -> None:
    from auditoria import cifrado

    linea = json.dumps({"fecha": datetime.now(timezone.utc).isoformat(timespec="seconds"), "dominio": dominio,
                        "correo": correo, "acepta_contacto": True}, ensure_ascii=False)
    with _CERROJO_CONTACTOS:
        ruta.parent.mkdir(parents=True, exist_ok=True)
        previo = cifrado.leer_texto(ruta) if ruta.exists() else ""
        cifrado.escribir_texto(ruta, previo + linea + "\n")
        try:
            os.chmod(ruta, 0o600)
        except OSError:
            pass


def ip_cliente(request: Request, proxies: frozenset[str]) -> str:
    """IP del visitante. Solo se fía de X-Forwarded-For si la conexión viene de un proxy configurado."""
    directa = request.client.host if request.client else "desconocida"
    if directa not in proxies:
        return directa
    for salto in reversed(request.headers.get("x-forwarded-for", "").split(",")):
        salto = salto.strip()
        if salto and salto not in proxies:
            try:
                return str(ipaddress.ip_address(salto))
            except ValueError:
                return directa
    return directa


def crear_app_lite(
    escanear: Callable[[str], list[Hallazgo]],
    catalogo: dict,
    enviar: Callable[[str, str, str], None] | None = enviar_smtp,
    contactos: Path | None = None,
    origenes: list[str] | None = None,
    proxies: list[str] | None = None,
    prueba: bool = False,
    reloj: Callable[[], float] = time.time,
    modo: str = "gancho",
) -> FastAPI:
    """escanear(dominio) hace el escaneo pasivo; enviar(destino, asunto, cuerpo) manda el correo.

    Con prueba=True no se envía nada y el código vuelve en la respuesta (solo para probar en local).
    """
    if modo not in lite.MODOS:
        raise ValueError(f"AUDITORIA_LITE_MODO tiene que ser {' o '.join(lite.MODOS)}.")
    if not prueba and enviar is None:
        raise ValueError("Sin envío de correo solo se puede arrancar en modo prueba.")
    if "*" in (origenes or []):
        raise ValueError("No se permite cualquier origen: indica las webs que pueden usar la API.")
    app = FastAPI(title="Diagnóstico lite · Almaia", docs_url=None, redoc_url=None, openapi_url=None)
    if origenes:
        app.add_middleware(CORSMiddleware, allow_origins=origenes, allow_methods=["GET", "POST"],
                           allow_headers=["Content-Type"], allow_credentials=False)
    estado = Estado()
    app.state.lite = estado
    de_confianza = frozenset(proxies or [])
    escaneos = threading.BoundedSemaphore(ESCANEOS_A_LA_VEZ)

    from fastapi.exceptions import RequestValidationError

    @app.exception_handler(RequestValidationError)
    async def _datos_no_validos(request: Request, exc: RequestValidationError):
        # Sin repetir lo enviado: solo qué campo falla.
        campos = sorted({str(e.get("loc", ["", "?"])[-1]) for e in exc.errors()})
        return JSONResponse({"detail": "Datos no válidos: " + ", ".join(campos)}, status_code=400)

    @app.middleware("http")
    async def _proteger(request: Request, call_next):
        largo = request.headers.get("content-length")
        if request.method == "POST":
            if largo is None or not largo.isdigit():
                return JSONResponse({"detail": "Falta Content-Length."}, status_code=411, headers=CABECERAS)
            if int(largo) > MAX_CUERPO:
                return JSONResponse({"detail": "Petición demasiado grande."}, status_code=413, headers=CABECERAS)
            if "application/json" not in request.headers.get("content-type", ""):
                return JSONResponse({"detail": "Se espera JSON."}, status_code=415, headers=CABECERAS)
        try:
            respuesta = await call_next(request)
        except Exception:  # nunca se enseñan trazas ni datos internos
            respuesta = JSONResponse({"detail": "Error interno. Prueba más tarde."}, status_code=500)
        respuesta.headers.update(CABECERAS)
        return respuesta

    def _limitar(request: Request, dominio: str | None = None, correo: str | None = None) -> None:
        ahora = reloj()
        if not estado.limitar("ip:" + ip_cliente(request, de_confianza), LIMITE_IP_HORA, 3600, ahora):
            raise HTTPException(429, "Demasiadas peticiones. Prueba dentro de una hora.")
        if dominio and not estado.limitar("dom:" + dominio, LIMITE_DOMINIO_DIA, 86400, ahora):
            raise HTTPException(429, "Este dominio ya se ha analizado varias veces hoy. Prueba mañana.")
        if correo and not estado.limitar("correo:" + correo, LIMITE_CORREO_DIA, 86400, ahora):
            raise HTTPException(429, "Ya hemos enviado varios códigos a este correo hoy. Prueba mañana.")

    @app.get("/lite/preguntas")
    def preguntas() -> dict:
        return {"preguntas": [{"id": p.id, "texto": p.texto, "tanda": p.tanda, "opciones": ["si", "no", "nose"]}
                              for p in lite.PREGUNTAS],
                "aviso": lite.AVISO}

    @app.post("/lite/codigo")
    def pedir_codigo(datos: PeticionCodigo, request: Request) -> dict:
        if not datos.acepta_privacidad:
            raise HTTPException(400, "Hace falta aceptar la política de privacidad.")
        try:
            dominio = normalizar_dominio(datos.dominio)
            correo = correo_del_dominio(datos.correo, dominio)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        _limitar(request, dominio, correo)
        codigo = f"{secrets.randbelow(10**6):06d}"
        with estado.cerrojo:
            estado.codigos[(dominio, correo)] = _Codigo(_resumen(codigo), reloj() + CADUCIDAD_CODIGO,
                                                         acepta_contacto=datos.acepta_contacto)
        if prueba:
            return {"enviado": False, "prueba": True, "codigo": codigo}
        enviar(correo, "Tu código para el diagnóstico de ciberseguridad",
               f"Tu código es {codigo}. Caduca en 15 minutos.\n\nSi no lo has pedido tú, ignora este correo.")
        return {"enviado": True}

    @app.post("/lite")
    def diagnostico(datos: PeticionLite, request: Request) -> dict:
        try:
            dominio = normalizar_dominio(datos.dominio)
            correo = correo_del_dominio(datos.correo, dominio)
            respuestas = lite.normalizar_respuestas(datos.respuestas)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        _limitar(request)
        clave = (dominio, correo)
        with estado.cerrojo:
            guardado = estado.codigos.get(clave)
            if guardado is None or guardado.caduca < reloj():
                estado.codigos.pop(clave, None)
                raise HTTPException(403, "El código ha caducado o no existe. Pide otro.")
            guardado.intentos += 1
            if not hmac.compare_digest(guardado.resumen, _resumen(datos.codigo.strip())):
                if guardado.intentos >= INTENTOS_CODIGO:
                    estado.codigos.pop(clave, None)
                raise HTTPException(403, "El código no es correcto.")
            estado.codigos.pop(clave, None)  # un solo uso
            en_cache = estado.cache.get(dominio)
        # Hasta aquí no se sabe si el correo es de quien lo pide: cualquiera podría escribir el de otra persona.
        if guardado.acepta_contacto and contactos is not None:
            _guardar_contacto(contactos, dominio, correo)
        if en_cache and en_cache[0] > reloj() - CACHE_ESCANEO:
            escaneo = en_cache[1]
        else:
            if not estado.limitar("servicio", LIMITE_ESCANEOS_HORA, 3600, reloj()):
                raise HTTPException(503, "Hay mucha demanda ahora mismo. Prueba dentro de un rato.")
            if not escaneos.acquire(blocking=False):
                raise HTTPException(503, "Hay mucha demanda ahora mismo. Prueba dentro de un minuto.")
            try:
                escaneo = escanear(dominio)
            finally:
                escaneos.release()
            with estado.cerrojo:
                estado.cache[dominio] = (reloj(), escaneo)
        # En modo gancho lo bloqueado ni siquiera entra en el resultado: no viaja al navegador ni al correo.
        res = lite.evaluar(dominio, escaneo, respuestas, catalogo, modo)
        cuerpo = lite.texto(res)
        if not prueba:
            enviar(correo, f"Diagnóstico rápido de ciberseguridad de {dominio}", cuerpo)
        # El detalle técnico sale de lo que responde la web analizada (texto ajeno): no se publica.
        publico = res.model_dump(mode="json", exclude={"hallazgos": {"__all__": {"detalle"}}})
        return {"resultado": publico, "texto": cuerpo}

    return app


def app_desde_entorno(carpeta: str = "informes") -> FastAPI:
    """App real: escaneo pasivo sin exposición (Shodan gratuito no permite uso comercial)."""
    from auditoria.catalogo import cargar_catalogo
    from auditoria.escaneo.contexto import Contexto
    from auditoria.escaneo.fuentes import ClienteWebReal, FuenteCrtSh, FuenteRDAP
    from auditoria.escaneo.orquestador import escanear_dominio
    from auditoria.escaneo.resolutor import ResolutorDNS

    catalogo = cargar_catalogo()
    controles = lite.controles_lite(catalogo)

    def escanear(dominio: str) -> list[Hallazgo]:
        ctx = Contexto(resolutor=ResolutorDNS(), web=ClienteWebReal(solo_publicas=True), ct=FuenteCrtSh(),
                       rdap=FuenteRDAP())
        return escanear_dominio(dominio, ctx, controles)

    prueba = os.environ.get("AUDITORIA_LITE_PRUEBA") == "1"
    origenes = [o.strip() for o in os.environ.get("AUDITORIA_LITE_ORIGENES", "").split(",") if o.strip()]
    proxies = [p.strip() for p in os.environ.get("AUDITORIA_LITE_PROXIES", "").split(",") if p.strip()]
    contactos = Path(os.environ.get("AUDITORIA_LITE_CONTACTOS") or Path(carpeta) / "lite-contactos.jsonl")
    if not prueba and not os.environ.get("AUDITORIA_SMTP_HOST"):
        raise RuntimeError("Configura AUDITORIA_SMTP_HOST (y usuario, contraseña y remitente) o usa "
                           "AUDITORIA_LITE_PRUEBA=1 para probar en local sin correo.")
    return crear_app_lite(escanear, catalogo, enviar=enviar_smtp, contactos=contactos, origenes=origenes,
                          proxies=proxies, prueba=prueba, modo=os.environ.get("AUDITORIA_LITE_MODO", "gancho"))
