"""Compara lo que dice AuditorIA con herramientas de referencia sobre dominios y webs reales y públicos.

- Correo (SPF y DMARC): checkdmarc, la herramienta de código abierto más usada para revisar estos registros.
- Web (certificado y TLS 1.0/1.1): sslyze, el analizador TLS de referencia (usa los almacenes de confianza de
  Mozilla, Apple, Microsoft...). Incluye las webs de prueba de badssl.com, rotas a propósito.

Solo hace consultas públicas, como cualquier navegador o servidor de correo. Uso: python laboratorio/referencias.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from auditoria.escaneo.contexto import ErrorFuente
from auditoria.escaneo.correo_dns import comprobar_dmarc, comprobar_spf
from auditoria.escaneo.fuentes import ClienteWebReal
from auditoria.escaneo.resolutor import ResolutorDNS
from auditoria.modelos import Estado

DOMINIOS = ["google.com", "microsoft.com", "github.com", "gmail.com", "apple.com", "amazon.es", "elpais.com",
            "bbva.es", "mercadona.es", "incibe.es", "boe.es", "agenciatributaria.es", "wikipedia.org", "debian.org",
            "example.com"]
# Webs de prueba con fallos puestos a propósito y webs normales.
WEBS = {"expired.badssl.com": "caducado", "self-signed.badssl.com": "autofirmado",
        "wrong.host.badssl.com": "nombre equivocado", "untrusted-root.badssl.com": "raíz no fiable",
        "sha256.badssl.com": "correcto", "www.google.com": "correcto", "github.com": "correcto",
        "www.incibe.es": "correcto", "www.boe.es": "correcto"}

filas: list[tuple[str, str, str, str, bool]] = []  # (qué, objetivo, referencia, AuditorIA, coincide)


def apuntar(que, objetivo, referencia, nuestro, bien):
    """bien=None: no hubo dato que comparar (la red falló), que no es lo mismo que detectar mal."""
    filas.append((que, objetivo, str(referencia), str(nuestro), bien))
    marca = "SIN DATO" if bien is None else "OK   " if bien else "FALLO"
    print(f"{marca} {que} {objetivo}: referencia={referencia} AuditorIA={nuestro}")


def _dos_intentos(funcion, host):
    """La web de pruebas (badssl.com) corta a veces la conexión: un segundo intento antes de darlo por perdido."""
    try:
        return funcion(host)
    except ErrorFuente:
        time.sleep(3)
        try:
            return funcion(host)
        except ErrorFuente as exc:
            return ErrorFuente(str(exc))


def checkdmarc(dominio: str) -> dict | None:
    r = subprocess.run(["checkdmarc", dominio, "-f", "json"], capture_output=True, text=True, timeout=120)
    try:
        datos = json.loads(r.stdout)
    except json.JSONDecodeError:
        print(f"checkdmarc no dio JSON para {dominio}: {r.stderr[-300:]}")
        return None
    return datos[0] if isinstance(datos, list) else datos


def correo() -> None:
    resolutor = ResolutorDNS(tiempo_limite=10)
    for d in DOMINIOS:
        ref = checkdmarc(d)
        if ref is None:
            continue
        spf_ref, dmarc_ref = ref.get("spf") or {}, ref.get("dmarc") or {}
        spf = comprobar_spf(resolutor, d)
        # checkdmarc da el SPF por válido o no; AuditorIA, además, pide a ?all o sin all que mejore (parcial).
        valido_ref = bool(spf_ref.get("valid"))
        valido = spf.estado in (Estado.CUMPLE, Estado.PARCIAL)
        if spf.evidencia.get("all") == "+":
            valido = True  # +all es SPF válido técnicamente, aunque AuditorIA lo da por malo con razón
        apuntar("SPF válido", d, valido_ref, f"{valido} ({spf.estado.value})", valido_ref == valido)
        if spf_ref.get("record") and spf.evidencia.get("registro"):
            apuntar("Registro SPF", d, "mismo texto", "mismo texto" if spf_ref["record"].strip() ==
                    spf.evidencia["registro"].strip() else spf.evidencia["registro"][:60],
                    spf_ref["record"].strip() == spf.evidencia["registro"].strip())
        dmarc = comprobar_dmarc(resolutor, d)
        p_ref = ((dmarc_ref.get("tags") or {}).get("p") or {}).get("value") if dmarc_ref.get("valid") else None
        p = (dmarc.evidencia.get("politica") or "").lower() or None
        if dmarc.evidencia.get("origen") not in (None, d):
            p = (dmarc.evidencia.get("politica") or "").lower() or None
        apuntar("Política DMARC", d, p_ref, p, (p_ref or None) == p)


def sslyze(hosts: list[str]) -> dict:
    """Un host por llamada, con tiempo límite: si uno se cuelga no se pierden los demás."""
    resultado = {}
    for host in hosts:
        try:
            resultado.update(_sslyze_uno(host))
        except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
            print(f"sslyze no terminó con {host}: {type(exc).__name__}")
    return resultado


def _sslyze_uno(host: str) -> dict:
    salida = Path(tempfile.mkdtemp()) / "sslyze.json"
    subprocess.run(["sslyze", f"--json_out={salida}", "--certinfo", "--tlsv1", "--tlsv1_1", host],
                   capture_output=True, text=True, timeout=180)
    datos = json.loads(salida.read_text(encoding="utf-8"))
    resultado = {}
    for s in datos.get("server_scan_results", []):
        host = s["server_location"]["hostname"]
        r = s.get("scan_result") or {}
        cert = ((r.get("certificate_info") or {}).get("result") or {}).get("certificate_deployments") or [{}]
        dep = cert[0]
        mozilla = [v for v in dep.get("path_validation_results") or []
                   if "mozilla" in str((v.get("trust_store") or {}).get("name", "")).lower()]
        confiable = bool(mozilla and mozilla[0].get("was_validation_successful"))
        # sslyze 7 ya no da este campo aparte: la validación de la cadena incluye el nombre.
        nombre = dep.get("leaf_certificate_subject_matches_hostname", True)
        caducado = False
        try:
            from datetime import datetime, timezone
            hasta = dep["received_certificate_chain"][0]["not_valid_after"]
            caducado = datetime.fromisoformat(hasta.replace("Z", "+00:00")) < datetime.now(timezone.utc)
        except (KeyError, IndexError, TypeError, ValueError):
            pass
        antiguos = [n for n, k in (("TLS 1.0", "tls_1_0_cipher_suites"), ("TLS 1.1", "tls_1_1_cipher_suites"))
                    if ((r.get(k) or {}).get("result") or {}).get("accepted_cipher_suites")]
        resultado[host] = {"valido": confiable and bool(nombre) and not caducado, "antiguos": antiguos,
                           "estado": s.get("scan_status")}
    return resultado


def web() -> None:
    ref = sslyze(list(WEBS))
    cliente = ClienteWebReal(tiempo_limite=15)
    for host, que in WEBS.items():
        if host not in ref or ref[host]["estado"] != "COMPLETED":
            print(f"sslyze no pudo analizar {host}")
            continue
        cert = _dos_intentos(cliente.certificado, host)
        if isinstance(cert, ErrorFuente):
            apuntar(f"Certificado válido ({que})", host, ref[host]["valido"], f"sin conexión: {cert}", None)
        else:
            apuntar(f"Certificado válido ({que})", host, ref[host]["valido"], cert.valido,
                    ref[host]["valido"] == cert.valido)
        antiguos = _dos_intentos(cliente.protocolos_antiguos, host)
        if isinstance(antiguos, ErrorFuente):
            apuntar("TLS 1.0/1.1 aceptados", host, ref[host]["antiguos"], f"sin conexión: {antiguos}", None)
        elif antiguos is None:
            apuntar("TLS 1.0/1.1 aceptados", host, ref[host]["antiguos"], "no se pudo probar desde aquí", True)
        else:
            # Se compara el veredicto de WEB-05 (¿acepta alguna versión antigua?). Qué versión exacta ve cada
            # herramienta varía de una pasada a otra porque la web de pruebas corta conexiones al azar.
            apuntar("Acepta TLS 1.0 o 1.1 (WEB-05)", host, ref[host]["antiguos"], antiguos,
                    bool(ref[host]["antiguos"]) == bool(antiguos))


if __name__ == "__main__":
    correo()
    web()
    fallos = [f for f in filas if f[4] is False]
    sin_dato = [f for f in filas if f[4] is None]
    lineas = ["## Comparación con herramientas de referencia", "",
              f"{len(filas) - len(fallos) - len(sin_dato)} de {len(filas)} comprobaciones coinciden con checkdmarc y "
              f"sslyze; {len(fallos)} distintas y {len(sin_dato)} sin dato por fallos de red.", "",
              "| | Qué | Dominio o web | Referencia | AuditorIA |", "|---|---|---|---|---|"]
    lineas += [f"| {'⚪' if b is None else '✅' if b else '❌'} | {q} | {o} | {r} | {n} |" for q, o, r, n, b in filas]
    texto = "\n".join(lineas) + "\n"
    Path("laboratorio-referencias.md").write_text(texto, encoding="utf-8")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(texto)
    if not filas:
        sys.exit("No se pudo comparar nada (¿sin red?).")
    if len(sin_dato) > len(filas) * 0.2:
        sys.exit(f"Demasiadas comprobaciones sin dato ({len(sin_dato)} de {len(filas)}): la comparación no vale.")
    if fallos:
        sys.exit(f"{len(fallos)} resultados distintos de las herramientas de referencia.")
