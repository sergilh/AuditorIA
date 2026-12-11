"""Arreglos listos para copiar (la idea del AutoFix de Aikido, adaptada a una pyme).

Para los fallos del escaneo externo que se arreglan con un registro DNS o unas líneas de configuración,
se prepara el cambio exacto con el dominio del cliente y los datos que se han visto: el registro SPF para
su proveedor de correo, el DMARC por etapas, las cabeceras que faltan para Apache, nginx o WordPress, etc.
Así el informático del cliente (o el propio cliente) lo copia y lo pega, en vez de tener que investigar.

Reglas:
- Nunca se aplica nada: es una propuesta que revisa una persona antes de tocar el DNS o el servidor.
- Solo se usan datos de la evidencia que pasan una lista blanca de caracteres (vienen de DNS y webs ajenas).
- Si falta un dato (proveedor de correo desconocido, por ejemplo), se dice qué hay que completar.
"""

from __future__ import annotations

import re

from pydantic import BaseModel

from auditoria.modelos import Estado, Hallazgo


class Bloque(BaseModel):
    etiqueta: str  # «Registro DNS (TXT) en _dmarc.empresa.es», «Apache (.htaccess)»...
    contenido: str  # lo que se copia


class Arreglo(BaseModel):
    control_id: str
    titulo: str
    pasos: list[str]
    bloques: list[Bloque] = []
    aviso: str = ""  # qué comprobar antes o después


_SEGURO = re.compile(r"^[A-Za-z0-9._:/=+~?\-]{1,120}$")
_NOMBRE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,250}[a-z0-9])?$")

# Lo que hay que incluir en el SPF y cómo se activa DKIM según el proveedor del MX (DNS-01). Solo los dos
# proveedores con valores documentados y estables; para el resto se deja el hueco a completar.
_SPF = {
    "Microsoft 365": "include:spf.protection.outlook.com",
    "Google Workspace": "include:_spf.google.com",
}
_DKIM = {
    "Microsoft 365": ["Entrar en el portal de Microsoft Defender (security.microsoft.com) > Correo y colaboración > "
                      "Directivas y reglas > Directivas de amenazas > DKIM (Email Authentication settings).",
                      "Elegir el dominio, copiar los dos registros CNAME (selector1 y selector2) que muestra y "
                      "crearlos en el DNS.",
                      "Volver al portal y activar «Firmar mensajes para este dominio con firmas DKIM»."],
    "Google Workspace": ["Entrar en admin.google.com > Aplicaciones > Google Workspace > Gmail > Autenticar correo "
                         "electrónico.",
                         "Generar un registro nuevo con clave de 2048 bits y selector «google».",
                         "Crear en el DNS el registro TXT que muestra (google._domainkey) y, cuando el DNS lo "
                         "publique (hasta 48 h), pulsar «Empezar autenticación»."],
}


def _valor(x: object) -> str | None:
    return x if isinstance(x, str) and _SEGURO.match(x) else None


def _proveedores(hallazgos: dict[str, Hallazgo]) -> list[str]:
    mx = hallazgos.get("DNS-01")
    prov = (mx.evidencia or {}).get("proveedores", []) if mx else []
    return [p for p in prov if p in _SPF]


def _spf(dominio: str, h: Hallazgo, todos: dict[str, Hallazgo]) -> Arreglo:
    ev = h.evidencia or {}
    previo = ev.get("registro") if isinstance(ev.get("registro"), str) else None
    terminos: list[str] = []
    if previo:  # se conserva lo que ya autoriza (si es legible) y se corrige el final
        terminos = [t for t in previo.split()[1:] if _valor(t) and not re.fullmatch(r"[+\-~?]?all", t.lower())
                    and not t.lower().lstrip("+").startswith("ptr")]
    for p in _proveedores(todos):
        if _SPF[p] not in terminos:
            terminos.append(_SPF[p])
    pasos = ["Entrar en el panel del DNS del dominio (registrador o alojamiento)."]
    if len(ev.get("registros", [])) > 1:
        pasos.append("Borrar los registros SPF que sobran: solo puede haber uno.")
    pasos.append(f"{'Sustituir el registro SPF por' if previo else 'Crear un registro TXT en'} "
                 f"{dominio} con este contenido:")
    pasos.append("Añadir los demás servicios que envían correo en vuestro nombre (boletines, facturación, web, "
                 "CRM) con el «include» que indique cada uno.")
    contenido = "v=spf1 " + " ".join(terminos + ["~all"]) if terminos else "v=spf1 include:<proveedor-de-correo> ~all"
    aviso = ("Con ~all los correos no autorizados se marcan; cuando DMARC esté en cuarentena o rechazo se puede "
             "pasar a -all. No superar 10 consultas DNS (cada include cuenta).")
    if not terminos:
        aviso = "No se ha reconocido el proveedor de correo: sustituir <proveedor-de-correo> por el suyo. " + aviso
    return Arreglo(control_id=h.control_id, titulo="Registro SPF", pasos=pasos,
                   bloques=[Bloque(etiqueta=f"Registro DNS (TXT) en {dominio}", contenido=contenido)], aviso=aviso)


def _dmarc(dominio: str, h: Hallazgo, _todos: dict[str, Hallazgo]) -> Arreglo:
    politica = str((h.evidencia or {}).get("politica") or "").lower()
    buzon = f"dmarc@{dominio}"
    nombre = f"_dmarc.{dominio}"
    if politica == "none":
        pasos = ["Revisar los informes de DMARC de las últimas semanas: todo lo que envía en vuestro nombre tiene "
                 "que salir con SPF o DKIM correctos.",
                 f"Cambiar el registro TXT de {nombre} a cuarentena:",
                 "Tras un mes sin problemas, pasar a rechazo (segundo registro)."]
        bloques = [Bloque(etiqueta=f"Paso 1 · TXT en {nombre}", contenido=f"v=DMARC1; p=quarantine; rua=mailto:{buzon}"),
                   Bloque(etiqueta=f"Paso 2 · TXT en {nombre}", contenido=f"v=DMARC1; p=reject; rua=mailto:{buzon}")]
    else:
        pasos = [f"Crear el buzón {buzon} (o un alias) para recibir los informes.",
                 f"Crear un registro TXT en {nombre} en modo observación durante 2 a 4 semanas:",
                 "Con los informes, comprobar que todos los servicios legítimos pasan SPF o DKIM.",
                 "Pasar a cuarentena y, tras un mes sin problemas, a rechazo."]
        bloques = [Bloque(etiqueta=f"Semana 1 · TXT en {nombre}", contenido=f"v=DMARC1; p=none; rua=mailto:{buzon}"),
                   Bloque(etiqueta="Semana 3 a 5", contenido=f"v=DMARC1; p=quarantine; rua=mailto:{buzon}"),
                   Bloque(etiqueta="Después", contenido=f"v=DMARC1; p=reject; rua=mailto:{buzon}")]
    if len((h.evidencia or {}).get("registros", [])) > 1:
        pasos.insert(0, f"Borrar los registros DMARC repetidos en {nombre}: solo puede haber uno.")
    return Arreglo(control_id=h.control_id, titulo="Política DMARC por etapas", pasos=pasos, bloques=bloques,
                   aviso="Pasar a cuarentena sin revisar los informes puede mandar a spam correos legítimos "
                         "(facturas, boletines). Un servicio gratuito de lectura de informes DMARC ayuda.")


def _dkim(dominio: str, h: Hallazgo, todos: dict[str, Hallazgo]) -> Arreglo:
    provs = [p for p in _proveedores(todos) if p in _DKIM]
    if provs:
        pasos = _DKIM[provs[0]]
    else:
        pasos = ["En el panel del proveedor de correo, buscar «DKIM» o «autenticación de correo».",
                 "Generar la clave (2048 bits), publicar en el DNS el registro que indique y activar la firma."]
    pasos = pasos + ["Comprobar después enviando un correo a una cuenta de Gmail: en «Mostrar original» debe salir "
                     f"«DKIM: PASS» con el dominio {dominio}."]
    return Arreglo(control_id=h.control_id, titulo="Activar la firma DKIM", pasos=pasos)


_CABECERAS = {
    "HSTS": ("Strict-Transport-Security", "max-age=31536000"),
    "X-Content-Type-Options": ("X-Content-Type-Options", "nosniff"),
    "Content-Security-Policy": ("Content-Security-Policy", "frame-ancestors 'self'"),
    "Referrer-Policy": ("Referrer-Policy", "strict-origin-when-cross-origin"),
}


def _cabeceras(_dominio: str, h: Hallazgo, _todos: dict[str, Hallazgo]) -> Arreglo:
    faltan = [str(f) for f in (h.evidencia or {}).get("faltan", [])]
    elegidas = [v for k, v in _CABECERAS.items() if not faltan or any(f.startswith(k) for f in faltan)]
    apache = "<IfModule mod_headers.c>\n" + "\n".join(
        f'  Header always set {n} "{v}"' for n, v in elegidas) + "\n</IfModule>"
    nginx = "\n".join(f'add_header {n} "{v}" always;' for n, v in elegidas)
    return Arreglo(
        control_id=h.control_id, titulo="Cabeceras de seguridad que faltan",
        pasos=["Elegir según el servidor de la web y añadir estas líneas (o pedírselo al alojamiento).",
               "En WordPress sin acceso al servidor, un plugin de cabeceras de seguridad hace lo mismo.",
               "Comprobar después la web entera (formularios, pagos, vídeos incrustados)."],
        bloques=[Bloque(etiqueta="Apache (.htaccess)", contenido=apache),
                 Bloque(etiqueta="nginx (bloque server)", contenido=nginx)],
        aviso="HSTS obliga a HTTPS durante un año: activarlo solo si toda la web y sus subdominios van por HTTPS.")


def _https(_dominio: str, h: Hallazgo, _todos: dict[str, Hallazgo]) -> Arreglo:
    return Arreglo(
        control_id=h.control_id, titulo="Redirigir todo a HTTPS",
        pasos=["Activar un certificado gratuito (Let's Encrypt) en el panel del alojamiento si no lo hay.",
               "Añadir la redirección permanente de HTTP a HTTPS:"],
        bloques=[Bloque(etiqueta="Apache (.htaccess)", contenido="RewriteEngine On\nRewriteCond %{HTTPS} off\n"
                        "RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]"),
                 Bloque(etiqueta="nginx (bloque server del puerto 80)", contenido="return 301 https://$host$request_uri;")])


def _tls(_dominio: str, h: Hallazgo, _todos: dict[str, Hallazgo]) -> Arreglo:
    return Arreglo(
        control_id=h.control_id, titulo="Dejar solo TLS 1.2 y 1.3",
        pasos=["En alojamientos compartidos o con Cloudflare, buscar «versión mínima de TLS» en el panel y "
               "poner 1.2.", "En un servidor propio:"],
        bloques=[Bloque(etiqueta="Apache", contenido="SSLProtocol -all +TLSv1.2 +TLSv1.3"),
                 Bloque(etiqueta="nginx", contenido="ssl_protocols TLSv1.2 TLSv1.3;")])


def _huerfanos(dominio: str, h: Hallazgo, _todos: dict[str, Hallazgo]) -> Arreglo:
    filas = []
    for x in (h.evidencia or {}).get("huerfanos", [])[:20]:
        sub, cname = str(x.get("subdominio", "")).lower(), str(x.get("cname", "")).lower()
        if _NOMBRE.match(sub) and _NOMBRE.match(cname) and sub.endswith(dominio):
            filas.append(f"{sub}  CNAME  {cname}")
    return Arreglo(
        control_id=h.control_id, titulo="Borrar los subdominios abandonados",
        pasos=["En el panel del DNS, borrar estos registros (apuntan a servicios que ya no existen):"]
        if filas else ["Revisar en el panel del DNS los registros CNAME a servicios dados de baja y borrarlos."],
        bloques=[Bloque(etiqueta="Registros que hay que borrar", contenido="\n".join(filas))] if filas else [],
        aviso="Si alguno se sigue usando, volver a dar de alta el servicio en vez de borrarlo.")


def _bloqueo(_dominio: str, h: Hallazgo, _todos: dict[str, Hallazgo]) -> Arreglo:
    return Arreglo(control_id=h.control_id, titulo="Bloquear el dominio contra transferencias",
                   pasos=["En el panel del registrador, buscar «bloqueo de transferencia» (transfer lock) y "
                          "activarlo; si no aparece, pedirlo al soporte.",
                          "Activar el doble factor en la cuenta del registrador.",
                          "Comprobar después que el estado del dominio incluye «clientTransferProhibited»."])


def _caducidad(_dominio: str, h: Hallazgo, _todos: dict[str, Hallazgo]) -> Arreglo:
    return Arreglo(control_id=h.control_id, titulo="Asegurar la renovación del dominio",
                   pasos=["Activar la renovación automática en el registrador.",
                          "Revisar que la tarjeta de pago no caduca antes y que el correo de avisos es de la empresa "
                          "(no de un antiguo empleado).",
                          "Si se puede, renovar por varios años."])


_GENERADORES = {
    "COR-01": _spf, "COR-02": _dmarc, "COR-03": _dkim, "WEB-01": _https, "WEB-03": _cabeceras, "WEB-05": _tls,
    "EXT-02": _huerfanos, "DNS-04": _caducidad, "DNS-05": _bloqueo,
}


def arreglo(dominio: str, h: Hallazgo, todos: dict[str, Hallazgo]) -> Arreglo | None:
    """Arreglo listo para un hallazgo que falla, o None si no hay plantilla para ese control."""
    if h.estado not in (Estado.NO_CUMPLE, Estado.PARCIAL) or h.control_id not in _GENERADORES:
        return None
    if not _NOMBRE.match(dominio):
        return None
    return _GENERADORES[h.control_id](dominio, h, todos)


def arreglos(dominio: str, hallazgos: dict[str, Hallazgo]) -> dict[str, Arreglo]:
    salida = {}
    for cid, h in hallazgos.items():
        a = arreglo(dominio, h, hallazgos)
        if a:
            salida[cid] = a
    return salida


def markdown(a: Arreglo) -> list[str]:
    """Líneas de Markdown para el anexo técnico del informe."""
    lineas = [f"**Arreglo listo · {a.titulo}** (revisar antes de aplicarlo)", ""]
    lineas += [f"- {p}" for p in a.pasos]
    for b in a.bloques:
        lineas += ["", f"*{b.etiqueta}:*", "", "```", b.contenido, "```"]
    if a.aviso:
        lineas += ["", f"> {a.aviso}"]
    return lineas
