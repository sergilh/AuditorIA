"""Qué tiene que cumplir una web segura y cómo lo comprueba la herramienta.

Base: OWASP ASVS 5.0 (mayo de 2025), entero en su nivel 1 y los requisitos de nivel 2 y 3 que se pueden ver
desde fuera, agrupados por las categorías del OWASP Top 10:2025. Encima, lo que piden las normas a una web en
España (ENS, RGPD, LSSI, NIS2 y PCI DSS si cobra con tarjeta) y la superficie externa que vigila Aikido.

Cada requisito dice cómo se comprueba:
- auto: lo comprueba la herramienta sin atacar (tipos de hallazgo que lo incumplen).
- cliente: lo comprueba el consultor con el cliente o con un usuario de solo lectura en el panel.
- pentest: necesita pruebas activas con cuentas de prueba (Daybreak Red Team o agentes propios, con contrato).
- codigo: necesita el código o al desarrollador (Codex Security si hay repositorio).
El propio ASVS 5.0 avisa de que mirar desde fuera no basta para el nivel 1 entero: el informe lo dice claro.
"""

from __future__ import annotations

from dataclasses import dataclass

from auditoria.seguridad_web.modelos import EstadoRevision, ResultadoWeb

TOP10 = {
    "A01": "Control de acceso roto",
    "A02": "Configuración de seguridad incorrecta",
    "A03": "Fallos en la cadena de suministro de software",
    "A04": "Fallos criptográficos",
    "A05": "Inyección",
    "A06": "Diseño inseguro",
    "A07": "Fallos de autenticación",
    "A08": "Fallos de integridad de software o datos",
    "A09": "Fallos de registro y alertas",
    "A10": "Mala gestión de situaciones excepcionales",
}
COMO = {"auto": "Automático (sin atacar)", "cliente": "Con el cliente o el panel", "pentest": "Necesita pentest",
        "codigo": "Necesita el código o al desarrollador"}


@dataclass(frozen=True)
class Requisito:
    id: str
    nivel: int
    top10: str
    titulo: str
    como: str
    tipos: tuple[str, ...] = ()  # prefijos de tipo de hallazgo que lo incumplen
    manual: str = ""  # comprobación con el cliente
    aplica: str = "siempre"  # siempre | login | subidas | api | tokens | oauth | websocket | tienda


R = Requisito
ASVS: list[Requisito] = [
    # V1 Codificación y saneamiento
    R("1.2.1", 1, "A05", "La web codifica lo que escribe en HTML según el contexto (evita XSS)", "pentest"),
    R("1.2.2", 1, "A05", "Los datos que entran en URL se codifican", "pentest"),
    R("1.2.3", 1, "A05", "Los datos que entran en JavaScript o JSON se codifican", "pentest"),
    R("1.2.4", 1, "A05", "Las consultas a la base de datos van parametrizadas (evita inyección SQL)", "pentest"),
    R("1.2.5", 1, "A05", "Protección frente a inyección de órdenes del sistema", "pentest"),
    R("1.3.1", 1, "A05", "El HTML de los editores (WYSIWYG) se sanea con una librería fiable", "codigo"),
    R("1.3.2", 1, "A05", "No se usa eval() ni ejecución dinámica de código", "codigo"),
    R("1.5.1", 1, "A05", "Los lectores de XML no resuelven entidades externas (XXE)", "pentest"),
    # V2 Validación y lógica de negocio
    R("2.1.1", 1, "A06", "Las reglas de validación de datos están documentadas", "codigo"),
    R("2.2.1", 1, "A06", "Las entradas se validan según lo que espera el negocio", "pentest"),
    R("2.2.2", 1, "A06", "La validación se hace en el servidor, no solo en el navegador", "pentest"),
    R("2.3.1", 1, "A06", "Los procesos de varios pasos no se pueden saltar ni desordenar", "pentest"),
    # V3 Seguridad del navegador
    R("3.2.1", 1, "A02", "El navegador no interpreta respuestas en un contexto equivocado (nosniff y similares)",
      "auto", ("base-cabeceras",)),
    R("3.2.2", 1, "A05", "El texto se pinta como texto, no como HTML", "codigo"),
    R("3.3.1", 1, "A02", "Las cookies llevan el atributo Secure", "auto", ("cookies",)),
    R("3.4.1", 1, "A02", "HSTS en todas las respuestas con al menos un año", "auto", ("base-cabeceras", "hsts")),
    R("3.4.2", 1, "A02", "CORS solo permite orígenes de confianza", "auto", ("cors",)),
    R("3.4.3", 2, "A05", "Política de seguridad de contenidos (CSP)", "auto", ("csp",)),
    R("3.4.4", 2, "A02", "X-Content-Type-Options: nosniff en todas las respuestas", "auto", ("base-cabeceras",)),
    R("3.4.5", 2, "A02", "Política de Referer para no filtrar datos a terceros", "auto", ("base-cabeceras",)),
    R("3.4.6", 2, "A02", "La web no se puede incrustar en otras (frame-ancestors)", "auto", ("base-cabeceras",)),
    R("3.5.1", 1, "A01", "Protección frente a peticiones falsificadas desde otras webs (CSRF)", "pentest",
      aplica="login"),
    R("3.5.2", 1, "A01", "Las funciones sensibles no se pueden llamar sin comprobación previa de CORS", "pentest",
      aplica="login"),
    R("3.5.3", 1, "A01", "Las acciones sensibles no usan GET", "auto", ("login-get",), aplica="login"),
    R("3.6.1", 3, "A08", "Los scripts de terceros van versionados y con integridad (SRI)", "auto",
      ("scripts-terceros",)),
    # V4 API y servicios web
    R("4.1.1", 1, "A02", "Cada respuesta declara su tipo de contenido y juego de caracteres", "auto",
      ("content-type",)),
    R("4.4.1", 1, "A04", "Los WebSocket van cifrados (WSS)", "auto", ("websocket",), aplica="websocket"),
    # V5 Ficheros
    R("5.2.1", 1, "A06", "Solo se aceptan ficheros de un tamaño razonable", "pentest", aplica="subidas"),
    R("5.2.2", 1, "A06", "Se comprueba la extensión y el contenido de los ficheros subidos", "pentest",
      aplica="subidas"),
    R("5.3.1", 1, "A02", "Los ficheros subidos no se pueden ejecutar en el servidor", "pentest", aplica="subidas"),
    R("5.3.2", 1, "A01", "Las rutas de fichero no se construyen con el nombre que envía el usuario", "pentest",
      aplica="subidas"),
    # V6 Autenticación
    R("6.1.1", 1, "A07", "Están definidos los límites de intentos y la protección contra robots", "cliente",
      manual="intentos", aplica="login"),
    R("6.2.1", 1, "A07", "Contraseñas de al menos 8 caracteres (mejor 15)", "cliente", manual="contrasenas",
      aplica="login"),
    R("6.2.2", 1, "A07", "Cada usuario puede cambiar su contraseña", "pentest", aplica="login"),
    R("6.2.3", 1, "A07", "Para cambiarla se pide la contraseña actual", "pentest", aplica="login"),
    R("6.2.4", 1, "A07", "Se rechazan las contraseñas más comunes", "cliente", manual="contrasenas",
      aplica="login"),
    R("6.2.5", 1, "A07", "Sin reglas absurdas de composición de contraseñas", "cliente", manual="contrasenas",
      aplica="login"),
    R("6.2.6", 1, "A07", "Los campos de contraseña la ocultan (type=password)", "auto", ("campo-contrasena",),
      aplica="login"),
    R("6.2.7", 1, "A07", "Se puede pegar la contraseña y usar gestores de contraseñas", "auto",
      ("pegar-bloqueado",), aplica="login"),
    R("6.2.8", 1, "A07", "La contraseña se comprueba tal cual, sin recortarla", "pentest", aplica="login"),
    R("6.3.1", 1, "A07", "Hay protección contra quien prueba contraseñas", "cliente", ("wp-xmlrpc",),
      manual="intentos", aplica="login"),
    R("6.3.2", 1, "A07", "No hay cuentas por defecto («admin», «root»...)", "cliente", ("usuario-admin",),
      manual="administradores", aplica="login"),
    R("6.3.3", 2, "A07", "Doble factor para entrar", "cliente", manual="doble-factor", aplica="login"),
    R("6.4.1", 1, "A07", "Las contraseñas iniciales y códigos de activación son aleatorios y caducan", "codigo",
      aplica="login"),
    R("6.4.2", 1, "A07", "No hay preguntas secretas ni pistas de contraseña", "cliente", manual="contrasenas",
      aplica="login"),
    # V7 Sesiones
    R("7.2.1", 1, "A07", "La sesión se comprueba en el servidor", "pentest", aplica="login"),
    R("7.2.2", 1, "A07", "Las sesiones usan identificadores dinámicos, no claves fijas", "pentest", aplica="login"),
    R("7.2.3", 1, "A07", "Los identificadores de sesión son aleatorios y largos", "pentest", aplica="login"),
    R("7.2.4", 1, "A07", "Al entrar se crea una sesión nueva", "pentest", aplica="login"),
    R("7.4.1", 1, "A07", "Al salir, la sesión deja de valer", "pentest", aplica="login"),
    R("7.4.2", 1, "A07", "Al borrar un usuario se cierran sus sesiones", "pentest", aplica="login"),
    # V8 Autorización
    R("8.1.1", 1, "A01", "Las reglas de permisos están documentadas", "codigo", aplica="login"),
    R("8.2.1", 1, "A01", "Cada función solo la usa quien tiene permiso", "pentest", aplica="login"),
    R("8.2.2", 1, "A01", "Nadie ve datos de otro cambiando un número en la URL (IDOR)", "pentest", aplica="login"),
    R("8.3.1", 1, "A01", "Los permisos se aplican en el servidor, no en el navegador", "pentest", aplica="login"),
    # V9 Tokens
    R("9.1.1", 1, "A08", "Los tokens se validan con su firma", "pentest", aplica="tokens"),
    R("9.1.2", 1, "A08", "Solo se aceptan algoritmos de firma permitidos", "pentest", aplica="tokens"),
    R("9.1.3", 1, "A08", "Las claves de validación vienen de fuentes de confianza", "pentest", aplica="tokens"),
    R("9.2.1", 1, "A07", "Los tokens caducados no se aceptan", "pentest", aplica="tokens"),
    # V10 OAuth
    R("10.4.1", 1, "A07", "OAuth: solo direcciones de retorno registradas", "pentest", aplica="oauth"),
    R("10.4.2", 1, "A07", "OAuth: los códigos de autorización se usan una vez", "pentest", aplica="oauth"),
    R("10.4.3", 1, "A07", "OAuth: los códigos de autorización caducan pronto", "pentest", aplica="oauth"),
    R("10.4.4", 1, "A07", "OAuth: cada cliente solo usa los flujos que necesita", "pentest", aplica="oauth"),
    R("10.4.5", 1, "A07", "OAuth: protección contra reutilizar tokens de refresco", "pentest", aplica="oauth"),
    # V11 Criptografía
    R("11.3.1", 1, "A04", "No se usan modos de cifrado inseguros (ECB...)", "codigo"),
    R("11.3.2", 1, "A04", "Solo cifrados aprobados (AES-GCM...)", "codigo"),
    R("11.4.1", 1, "A04", "Solo funciones hash aprobadas (nada de MD5)", "codigo"),
    # V12 Comunicaciones
    R("12.1.1", 1, "A04", "Solo TLS 1.2 y 1.3", "auto", ("base-tls",)),
    R("12.2.1", 1, "A04", "Todo va cifrado, sin volver a HTTP", "auto", ("base-https", "mixto", "login-http")),
    R("12.2.2", 1, "A04", "Certificado de confianza pública", "auto", ("base-certificado",)),
    # V13 Configuración
    R("13.4.1", 1, "A02", "Sin carpetas .git o .svn publicadas", "auto", ("fichero-git", "fichero-svn")),
    R("13.4.2", 2, "A02", "Sin modo de depuración en producción", "auto", ("errores", "fichero-phpinfo",
                                                                          "fichero-log")),
    R("13.4.3", 2, "A02", "Sin listados de carpetas", "auto", ("listado",)),
    R("13.4.5", 2, "A02", "Sin documentación interna ni paneles de monitorización expuestos", "auto",
      ("fichero-estado", "fichero-api", "fichero-actuator")),
    R("13.4.6", 3, "A02", "No se muestran versiones de los componentes", "auto",
      ("wp-version-visible", "control-WEB-04")),
    # V14 Protección de datos
    R("14.2.1", 1, "A04", "Ningún dato sensible viaja en la URL", "auto", ("datos-url", "login-get")),
    R("14.3.1", 1, "A04", "Al salir se borran los datos del navegador", "pentest", aplica="login"),
    # V15 Código seguro y arquitectura
    R("15.1.1", 1, "A03", "Hay plazos definidos para parchear componentes vulnerables", "cliente",
      manual="actualizaciones"),
    R("15.2.1", 1, "A03", "Ningún componente con fallos conocidos fuera de plazo", "auto",
      ("wp-core", "wp-plugin", "wp-tema", "libreria"), manual="actualizaciones"),
    R("15.2.3", 2, "A02", "No hay funciones sobrantes en producción (copias, paneles, plugins sin uso)", "auto",
      ("fichero-backup", "fichero-bd", "fichero-config", "fichero-env", "fichero-panel"), manual="plugins-sobrantes"),
    R("15.3.1", 1, "A01", "Las respuestas solo devuelven los datos necesarios", "auto", ("wp-usuarios",)),
    # V16 Registro y errores
    R("16.3.1", 2, "A09", "Se registran los accesos, correctos y fallidos", "cliente", manual="registros",
      aplica="login"),
    R("16.5.1", 2, "A10", "Los errores muestran un mensaje genérico, sin detalles internos", "auto", ("errores",)),
]


@dataclass(frozen=True)
class Norma:
    norma: str
    articulo: str
    titulo: str
    tipos: tuple[str, ...] = ()
    manuales: tuple[str, ...] = ()
    aplica: str = "siempre"


NORMAS: list[Norma] = [
    Norma("ENS (RD 311/2022)", "mp.s.2", "Protección de servicios y aplicaciones web",
          ("base-", "fichero-", "listado", "wp-", "libreria", "errores", "cors", "csp"), ("cortafuegos",)),
    Norma("ENS (RD 311/2022)", "mp.com.2", "Protección de la confidencialidad (cifrado)",
          ("base-https", "base-tls", "base-certificado", "mixto", "login-http")),
    Norma("ENS (RD 311/2022)", "op.exp.4", "Mantenimiento y actualizaciones de seguridad",
          ("wp-core", "wp-plugin", "wp-tema", "libreria"), ("actualizaciones",)),
    Norma("ENS (RD 311/2022)", "op.exp.8", "Registro de la actividad", (), ("registros",)),
    Norma("ENS (RD 311/2022)", "op.acc.6", "Mecanismo de autenticación (doble factor)", (), ("doble-factor",),
          aplica="login"),
    Norma("RGPD", "art. 32", "Seguridad del tratamiento (cifrado, confidencialidad, copias)",
          ("base-https", "fichero-", "wp-usuarios", "datos-url", "cookies"), ("copias",)),
    Norma("RGPD", "art. 13", "Información a los usuarios (política de privacidad)", ("control-LEG-02",)),
    Norma("LSSI", "art. 10", "Aviso legal con los datos de la empresa", ("control-LEG-01",)),
    Norma("LSSI", "art. 22.2", "Cookies solo con consentimiento", ("control-LEG-03",)),
    Norma("NIS2", "art. 21.2.e", "Seguridad en el mantenimiento y gestión de vulnerabilidades",
          ("wp-core", "wp-plugin", "wp-tema", "libreria"), ("actualizaciones",)),
    Norma("NIS2", "art. 21.2.h", "Criptografía y cifrado", ("base-https", "base-tls", "base-certificado")),
    Norma("NIS2", "art. 21.2.j", "Autenticación multifactor", (), ("doble-factor",), aplica="login"),
    Norma("PCI DSS 4.0.1", "6.4.3 y 11.6.1", "Scripts de la página de pago autorizados, íntegros y vigilados",
          ("scripts-terceros",), ("pagos",), aplica="tienda"),
]

SUPERFICIE = [  # lo que vigila Aikido fuera de la web («attack surface»)
    ("COR-01", "SPF del correo"), ("COR-02", "DMARC del correo"), ("COR-03", "Firma DKIM"),
    ("COR-04", "Cifrado del transporte del correo (MTA-STS)"), ("DNS-02", "DNSSEC"), ("DNS-03", "CAA"),
    ("DNS-04", "Renovación del dominio"), ("DNS-05", "Bloqueo de transferencia del dominio"),
    ("EXT-02", "Subdominios huérfanos (robo de subdominio)"), ("EXT-03", "Servicios delicados abiertos"),
]


# --- Evaluación --------------------------------------------------------------------------------------------

def _validos(res: ResultadoWeb, borrador: bool):
    if borrador:
        return [h for h in res.hallazgos if h.revision.estado != EstadoRevision.DESCARTADO]
    return [h for h in res.hallazgos if h.revision.estado == EstadoRevision.APROBADO]


def _falla(hallazgos, tipos) -> list[str]:
    return sorted({h.titulo for h in hallazgos if any(h.tipo.startswith(t) for t in tipos)})


def aplica(res: ResultadoWeb, condicion: str) -> bool:
    return condicion == "siempre" or bool((res.tecnologias.get("aplica") or {}).get(condicion))


def _manual(res: ResultadoWeb, mid: str) -> str:
    m = next((m for m in res.manuales if m.id == mid), None)
    return m.respuesta if m else ""


def evaluar(res: ResultadoWeb, borrador: bool = False) -> list[tuple[Requisito, str, str]]:
    """(requisito, estado, detalle). Estados: cumple, no_cumple, no_aplica, sin_dato, pentest, codigo,
    pentest_hecho."""
    hs = _validos(res, borrador)
    pentest_importado = any(h.motor == "daybreak" for h in hs)
    salida = []
    for r in ASVS:
        if not aplica(res, r.aplica):
            salida.append((r, "no_aplica", "No se ha visto en la web"))
            continue
        fallos = _falla(hs, r.tipos) if r.tipos else []
        respuesta = _manual(res, r.manual) if r.manual else ""
        if fallos or respuesta == "no":
            salida.append((r, "no_cumple", "; ".join(fallos) or "Comprobado con el cliente"))
        elif r.como == "auto":
            if res.parado:
                salida.append((r, "sin_dato", "La revisión se paró antes de terminar"))
            elif r.manual and respuesta in ("", "ns"):
                salida.append((r, "sin_dato", "Falta confirmarlo con el cliente"))
            else:
                salida.append((r, "cumple", "Comprobado sin incidencias"))
        elif r.como == "cliente":
            estado = {"si": "cumple", "no_aplica": "no_aplica"}.get(respuesta, "sin_dato")
            salida.append((r, estado, "Comprobado con el cliente" if estado == "cumple" else
                           "El cliente no lo sabe" if respuesta == "ns" else "Sin respuesta"))
        elif r.como == "pentest":
            salida.append((r, "pentest_hecho" if pentest_importado else "pentest",
                           "Revisado en el pentest" if pentest_importado else "Necesita pruebas activas autorizadas"))
        else:
            salida.append((r, "codigo", "Necesita el código o al desarrollador"))
    return salida


def evaluar_normas(res: ResultadoWeb, borrador: bool = False) -> list[tuple[Norma, str, str]]:
    hs = _validos(res, borrador)
    salida = []
    for n in NORMAS:
        if not aplica(res, n.aplica) and not any(_manual(res, m) for m in n.manuales):
            salida.append((n, "no_aplica", "No se ha visto"))
            continue
        fallos = _falla(hs, n.tipos)
        respuestas = [_manual(res, m) for m in n.manuales]
        if fallos or "no" in respuestas:
            salida.append((n, "no_cumple", "; ".join(fallos[:4]) or "Comprobado con el cliente"))
        elif all(r == "no_aplica" for r in respuestas) and respuestas:
            salida.append((n, "no_aplica", "No aplica"))
        elif any(r in ("", "ns") for r in respuestas) or res.parado:
            salida.append((n, "sin_dato", "Falta confirmarlo con el cliente"))
        else:
            salida.append((n, "cumple", "Sin incidencias"))
    return salida


def resumen_top10(evaluados: list[tuple[Requisito, str, str]]) -> dict[str, dict[str, int]]:
    cuenta: dict[str, dict[str, int]] = {k: {} for k in TOP10}
    for r, estado, _ in evaluados:
        cuenta[r.top10][estado] = cuenta[r.top10].get(estado, 0) + 1
    return cuenta
