"""Comprobaciones pasivas de correo y DNS de un dominio.

Solo hace consultas DNS públicas: no se conecta a los servidores del cliente.
Criterios: SPF (RFC 7208), DKIM (RFC 6376), DMARC (RFC 9989), MTA-STS (RFC 8461),
TLS-RPT (RFC 8460), MX nulo (RFC 7505), DNSSEC y CAA (RFC 8659).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from auditoria.escaneo.resolutor import ErrorDNS, Resolutor
from auditoria.modelos import Control, Estado, Hallazgo, Respaldo, Severidad

LIMITE_CONSULTAS_SPF = 10

# Selectores DKIM habituales. Sin acceso al cliente no se puede listar la zona,
# así que se prueban los más comunes y, si no aparece ninguno, se pide prueba.
SELECTORES_DKIM = [
    "selector1", "selector2",  # Microsoft 365
    "google",  # Google Workspace
    "default", "dkim", "mail", "smtp", "email",
    "k1", "k2", "k3",  # Mailchimp y otros
    "s1", "s2", "sig1", "mx", "mandrill", "zoho", "protonmail",
]

_PATRON_DOMINIO = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z0-9-]{2,63}$")


@dataclass
class Resultado:
    estado: Estado
    resumen: str
    detalles: list[str] = field(default_factory=list)
    evidencia: dict = field(default_factory=dict)


def normalizar_dominio(texto: str) -> str:
    """Acepta 'Empresa.es', 'https://www.empresa.es/' o 'correo@empresa.es' y devuelve 'empresa.es' o el host."""
    d = texto.strip().lower()
    d = re.sub(r"^[a-z]+://", "", d)
    d = d.split("/")[0].split("@")[-1].rstrip(".")
    if d.startswith("www."):
        d = d[4:]
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"Dominio no válido: {texto!r}") from exc
    if not _PATRON_DOMINIO.match(d):
        raise ValueError(f"Dominio no válido: {texto!r}")
    return d


# ---------------------------------------------------------------- SPF

def _registros_spf(r: Resolutor, dominio: str) -> list[str]:
    return [t.strip() for t in r.txt(dominio) if re.match(r"(?i)^v=spf1(\s|$)", t.strip())]


def _terminos(spf: str) -> list[str]:
    return spf.split()[1:]


def _contar_consultas(r: Resolutor, dominio: str, visitados: set[str], errores: list[str]) -> int:
    """Cuenta los términos que generan consultas DNS (RFC 7208, 4.6.4), siguiendo include y redirect."""
    if dominio in visitados:
        errores.append(f"Bucle de include/redirect en {dominio}")
        return 0
    visitados.add(dominio)
    registros = _registros_spf(r, dominio)
    if len(registros) != 1:
        errores.append(f"{dominio}: {len(registros)} registros SPF (se esperaba 1)")
        return 0
    total = 0
    for termino in _terminos(registros[0]):
        t = termino.lstrip("+-~?").lower()
        if t.startswith("include:"):
            total += 1 + _contar_consultas(r, t.split(":", 1)[1], visitados, errores)
        elif t.startswith("redirect="):
            total += 1 + _contar_consultas(r, t.split("=", 1)[1], visitados, errores)
        elif re.match(r"^(a|mx|ptr|exists)([:/]|$)", t):
            total += 1
    return total


def _calificador_all(r: Resolutor, spf: str, saltos: int = 0) -> str | None:
    for termino in _terminos(spf):
        m = re.fullmatch(r"([+\-~?]?)all", termino.lower())
        if m:
            return m.group(1) or "+"
    for termino in _terminos(spf):
        if termino.lower().startswith("redirect=") and saltos < 5:
            destino = _registros_spf(r, termino.split("=", 1)[1])
            if len(destino) == 1:
                return _calificador_all(r, destino[0], saltos + 1)
    return None


def comprobar_spf(r: Resolutor, dominio: str) -> Resultado:
    registros = _registros_spf(r, dominio)
    if not registros:
        return Resultado(Estado.NO_CUMPLE, "El dominio no publica SPF.")
    if len(registros) > 1:
        return Resultado(
            Estado.NO_CUMPLE,
            f"Hay {len(registros)} registros SPF; con más de uno, SPF falla siempre (permerror).",
            evidencia={"registros": registros},
        )
    spf = registros[0]
    errores: list[str] = []
    consultas = _contar_consultas(r, dominio, set(), errores)
    calificador = _calificador_all(r, spf)
    evidencia = {"registro": spf, "consultas_dns": consultas, "all": calificador}
    detalles = []
    if any(t.lstrip("+-~?").lower().startswith("ptr") for t in _terminos(spf)):
        detalles.append("Usa el mecanismo ptr, desaconsejado por la RFC 7208.")

    if errores:
        return Resultado(Estado.NO_CUMPLE, "El SPF tiene errores al resolver sus include o redirect.",
                         detalles + errores, evidencia)
    if consultas > LIMITE_CONSULTAS_SPF:
        return Resultado(Estado.NO_CUMPLE,
                         f"El SPF necesita {consultas} consultas DNS; el máximo es {LIMITE_CONSULTAS_SPF}.",
                         detalles, evidencia)
    if calificador == "+":
        return Resultado(Estado.NO_CUMPLE, "El SPF termina en +all: autoriza a cualquiera a enviar.", detalles, evidencia)
    if calificador in (None, "?"):
        texto = "no tiene mecanismo all final" if calificador is None else "termina en ?all (neutral)"
        return Resultado(Estado.PARCIAL, f"El SPF {texto}, así que no protege frente a suplantación.", detalles, evidencia)
    return Resultado(Estado.CUMPLE, f"SPF válido, termina en {calificador}all, {consultas} consultas DNS.", detalles, evidencia)


# ---------------------------------------------------------------- DMARC

def _parsear_dmarc(texto: str) -> dict[str, str]:
    etiquetas = {}
    for parte in texto.split(";"):
        if "=" in parte:
            k, v = parte.split("=", 1)
            etiquetas[k.strip().lower()] = v.strip()
    return etiquetas


def _buscar_dmarc(r: Resolutor, dominio: str) -> tuple[str, list[str]]:
    """Recorre el árbol hacia arriba (simplificado: hasta el dominio de dos etiquetas)."""
    etiquetas = dominio.split(".")
    for i in range(len(etiquetas) - 1):
        candidato = ".".join(etiquetas[i:])
        registros = [t.strip() for t in r.txt(f"_dmarc.{candidato}") if re.match(r"(?i)^v\s*=\s*DMARC1\s*(;|$)", t.strip())]
        if registros:
            return candidato, registros
    return dominio, []


def comprobar_dmarc(r: Resolutor, dominio: str) -> Resultado:
    origen, registros = _buscar_dmarc(r, dominio)
    if not registros:
        return Resultado(Estado.NO_CUMPLE, "El dominio no publica DMARC.")
    if len(registros) > 1:
        return Resultado(Estado.NO_CUMPLE, "Hay varios registros DMARC; los receptores lo tratan como si no hubiera ninguno.",
                         evidencia={"registros": registros})
    etiquetas = _parsear_dmarc(registros[0])
    heredado = origen != dominio
    detalles = []
    if heredado:
        politica = etiquetas.get("sp") or etiquetas.get("p")
        detalles.append(f"Política heredada de {origen}.")
    else:
        politica = etiquetas.get("p")
    evidencia = {"registro": registros[0], "origen": origen, "politica": politica}

    if "pct" in etiquetas:
        detalles.append("Usa pct=, que la RFC 9989 declara obsoleto; conviene quitarlo.")
    if "rua" not in etiquetas:
        detalles.append("No tiene rua=, así que nadie recibe los informes agregados.")
    if not heredado and etiquetas.get("np") is None and etiquetas.get("p", "").lower() != "reject":
        detalles.append("Puede añadirse np=reject para los subdominios que no existen.")

    if politica is None or politica.lower() not in ("none", "quarantine", "reject"):
        return Resultado(Estado.PARCIAL, "DMARC publicado sin política válida; los receptores lo tratan como p=none.",
                         detalles, evidencia)
    if politica.lower() == "none":
        return Resultado(Estado.PARCIAL, "DMARC en modo p=none: solo monitoriza, no frena la suplantación.",
                         detalles, evidencia)
    return Resultado(Estado.CUMPLE, f"DMARC con política p={politica.lower()}.", detalles, evidencia)


# ---------------------------------------------------------------- DKIM

def comprobar_dkim(r: Resolutor, dominio: str) -> Resultado:
    validas, revocadas = [], []
    for selector in SELECTORES_DKIM:
        for registro in r.txt(f"{selector}._domainkey.{dominio}"):
            etiquetas = _parsear_dmarc(registro)  # mismo formato etiqueta=valor
            if "p" not in etiquetas:
                continue
            (validas if etiquetas["p"] else revocadas).append(selector)
    evidencia = {"selectores_probados": len(SELECTORES_DKIM), "validos": validas, "revocados": revocadas}
    if validas:
        return Resultado(Estado.CUMPLE, f"Clave DKIM publicada en: {', '.join(validas)}.", evidencia=evidencia)
    if revocadas:
        return Resultado(Estado.PARCIAL, f"Solo hay claves DKIM revocadas en: {', '.join(revocadas)}.", evidencia=evidencia)
    return Resultado(
        Estado.NO_EVALUADO,
        "No se ha encontrado DKIM en los selectores habituales.",
        ["Puede usar otro selector: hay que pedir las cabeceras de un correo enviado."],
        evidencia,
    )


# ---------------------------------------------------------------- MTA-STS y TLS-RPT

def comprobar_mta_sts(r: Resolutor, dominio: str) -> Resultado:
    sts = [t for t in r.txt(f"_mta-sts.{dominio}") if re.match(r"(?i)^v=STSv1\s*(;|$)", t.strip())]
    rpt = [t for t in r.txt(f"_smtp._tls.{dominio}") if re.match(r"(?i)^v=TLSRPTv1\s*(;|$)", t.strip())]
    evidencia = {"mta_sts": sts, "tls_rpt": rpt}
    detalles = ["No se descarga la política MTA-STS (https://mta-sts.<dominio>); solo se comprueba el registro DNS."] if sts else []
    if sts and rpt:
        return Resultado(Estado.CUMPLE, "MTA-STS y TLS-RPT publicados.", detalles, evidencia)
    if sts or rpt:
        falta = "TLS-RPT" if sts else "MTA-STS"
        return Resultado(Estado.PARCIAL, f"Falta {falta}.", detalles, evidencia)
    return Resultado(Estado.NO_CUMPLE, "Ni MTA-STS ni TLS-RPT publicados.", evidencia=evidencia)


# ---------------------------------------------------------------- DNS

_PROVEEDORES_MX = {
    "protection.outlook.com": "Microsoft 365",
    "google.com": "Google Workspace",
    "googlemail.com": "Google Workspace",
    "zoho.eu": "Zoho Mail",
    "zoho.com": "Zoho Mail",
    "ovh.net": "OVHcloud",
    "ionos.es": "IONOS",
}


def comprobar_mx(r: Resolutor, dominio: str) -> Resultado:
    mx = r.registros(dominio, "MX")
    if not mx:
        return Resultado(Estado.NO_CUMPLE, "Sin registros MX ni MX nulo.")
    hosts = [m.split()[-1].rstrip(".").lower() for m in mx]
    if hosts == [""] or any(m.split() == ["0", "."] for m in mx):
        return Resultado(Estado.CUMPLE, "MX nulo: el dominio declara que no recibe correo.", evidencia={"mx": mx})
    proveedores = sorted({p for h in hosts for suf, p in _PROVEEDORES_MX.items() if h == suf or h.endswith("." + suf)})
    resumen = f"{len(mx)} registro(s) MX" + (f"; proveedor: {', '.join(proveedores)}." if proveedores else ".")
    return Resultado(Estado.CUMPLE, resumen, evidencia={"mx": mx, "proveedores": proveedores})


def comprobar_dnssec(r: Resolutor, dominio: str) -> Resultado:
    ds = r.registros(dominio, "DS")
    if ds:
        return Resultado(Estado.CUMPLE, "DNSSEC activo: registro DS publicado.", evidencia={"ds": ds})
    return Resultado(Estado.NO_CUMPLE, "Sin DNSSEC: no hay registro DS en la zona padre.")


def comprobar_caa(r: Resolutor, dominio: str) -> Resultado:
    caa = r.registros(dominio, "CAA")
    if any(re.search(r"\sissue(wild)?\s", f" {c} ") for c in caa):
        return Resultado(Estado.CUMPLE, "Registro CAA publicado.", evidencia={"caa": caa})
    return Resultado(Estado.NO_CUMPLE, "Sin registro CAA: cualquier autoridad de certificación puede emitir certificados.",
                     evidencia={"caa": caa})


COMPROBACIONES: dict[str, Callable[[Resolutor, str], Resultado]] = {
    "spf": comprobar_spf,
    "dmarc": comprobar_dmarc,
    "dkim": comprobar_dkim,
    "mta_sts": comprobar_mta_sts,
    "mx": comprobar_mx,
    "dnssec": comprobar_dnssec,
    "caa": comprobar_caa,
}


# ---------------------------------------------------------------- orquestación

_BAJAR = {Severidad.CRITICA: Severidad.ALTA, Severidad.ALTA: Severidad.MEDIA,
          Severidad.MEDIA: Severidad.BAJA, Severidad.BAJA: Severidad.BAJA}


def severidad_para(control: Control, estado: Estado) -> Severidad:
    """Un incumplimiento hereda la severidad del control; un parcial, un nivel menos."""
    if estado == Estado.NO_CUMPLE:
        return control.severidad_si_falla
    if estado == Estado.PARCIAL:
        return _BAJAR[control.severidad_si_falla]
    return Severidad.BAJA


def escanear_dominio(dominio: str, resolutor: Resolutor, catalogo: dict[str, Control]) -> list[Hallazgo]:
    """Ejecuta todas las comprobaciones automáticas del catálogo contra el dominio."""
    dominio = normalizar_dominio(dominio)
    hallazgos = []
    for control in catalogo.values():
        if not control.comprobacion:
            continue
        funcion = COMPROBACIONES.get(control.comprobacion)
        if funcion is None:
            raise KeyError(f"{control.id}: comprobación desconocida {control.comprobacion!r}")
        try:
            res = funcion(resolutor, dominio)
        except ErrorDNS as exc:
            res = Resultado(Estado.NO_EVALUADO, "No se pudo completar la consulta DNS.", [str(exc)])
        hallazgos.append(Hallazgo(
            control_id=control.id,
            estado=res.estado,
            respaldo=Respaldo.VERIFICADO,
            severidad=severidad_para(control, res.estado),
            resumen=res.resumen,
            detalles=res.detalles,
            evidencia={"dominio": dominio, **res.evidencia},
        ))
    return hallazgos
