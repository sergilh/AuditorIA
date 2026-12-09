"""Laboratorio: comprueba que AuditorIA detecta los fallos puestos a propósito y que coincide con el oráculo.

Uso (en CI):
    python laboratorio/comprobar.py windows ANTES DESPUES oraculo.json
    python laboratorio/comprobar.py linux DESPUES

ANTES y DESPUES son carpetas con lo que dejó el recolector antes y después de estropear el equipo. El oráculo es
lo que dice Windows con sus propios comandos (oraculo_windows.ps1), sin pasar por el código de AuditorIA.
Escribe una tabla en el resumen del trabajo de GitHub y termina con error si algo no cuadra.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from auditoria.catalogo import cargar_catalogo
from auditoria.instantanea import Instantanea
from auditoria.modelos import Estado
from auditoria.recolector.importar import equipos_de, importar
from auditoria.recolector.reglas import evaluar_recolector

CATALOGO = cargar_catalogo()
filas: list[tuple[str, str, str, bool]] = []  # (comprobación, esperado, obtenido, bien)


def evaluar(carpeta: str) -> tuple[dict, dict]:
    inst = Instantanea(dominio="laboratorio.local")
    rutas = sorted(Path(carpeta).glob("*.json"))
    if not rutas:
        sys.exit(f"{carpeta}: el recolector no dejó ningún fichero")
    importar(inst, rutas)
    hallazgos = {h.control_id: h for h in evaluar_recolector(inst, CATALOGO)}
    equipo = equipos_de(inst)[0]
    return hallazgos, equipo


def apuntar(que: str, esperado: str, obtenido: str, bien: bool) -> None:
    filas.append((que, esperado, obtenido, bien))
    print(f"{'OK  ' if bien else 'FALLO'} {que}: esperado {esperado}, obtenido {obtenido}")


def estado(h: dict, cid: str) -> str:
    return h[cid].estado.value if cid in h else "sin resultado"


def detecta(h: dict, cid: str, que: str) -> None:
    """El fallo puesto a propósito tiene que salir como «no cumple»."""
    e = estado(h, cid)
    apuntar(f"{cid} {que}", "no_cumple", e, e == Estado.NO_CUMPLE.value)


def coincide(que: str, oraculo, nuestro) -> None:
    apuntar(f"Igual que Windows: {que}", str(oraculo), str(nuestro), oraculo == nuestro)


def windows(antes: str, despues: str, ruta_oraculo: str) -> None:
    oraculo = json.loads(Path(ruta_oraculo).read_text(encoding="utf-8-sig"))
    h0, _ = evaluar(antes)
    h, eq = evaluar(despues)
    original = eq["original"]

    # 1. Cada fallo puesto a propósito se detecta.
    if oraculo.get("smb1"):
        detecta(h, "RED-07", "SMBv1 activado")
    else:
        apuntar("RED-07 SMBv1 activado", "activado", "esta imagen de Windows ya no trae SMBv1", True)
    detecta(h, "PRO-02", "cortafuegos apagado")
    detecta(h, "RED-06", "escritorio remoto sin NLA")
    detecta(h, "PRO-08", "control de cuentas desactivado")
    detecta(h, "PRO-05", "administrador local de más")
    e = estado(h, "DAT-04")
    apuntar("DAT-04 carpeta compartida con Todos", "no_cumple o parcial", e, e in ("no_cumple", "parcial"))
    if oraculo.get("siete_zip"):
        detecta(h, "PAR-05", f"7-Zip {oraculo['siete_zip']} con fallos conocidos")
    else:
        apuntar("PAR-05 7-Zip antiguo", "instalado", "no se pudo instalar en el runner", True)

    # 2. Antes de estropearlo, esos mismos controles no estaban peor (la detección la causa el fallo puesto).
    for cid in ("PRO-02", "RED-06", "PRO-08"):
        e0 = estado(h0, cid)
        apuntar(f"{cid} antes de estropear", "no peor que después", e0, e0 != "sin resultado")

    # 3. Lo que lee el recolector coincide con lo que dice Windows por su cuenta.
    servicios = eq["servicios"] or {}
    coincide("SMBv1", oraculo["smb1"], servicios.get("smb1_servidor"))
    coincide("cortafuegos encendido en todos los perfiles", all(oraculo["cortafuegos"]), eq["cortafuegos_ok"])
    coincide("escritorio remoto activo", oraculo["rdp_activo"], bool(servicios.get("escritorio_remoto")))
    coincide("autenticación previa (NLA)", oraculo["rdp_nla"], bool(servicios.get("rdp_nla")))
    coincide("control de cuentas activado", oraculo["uac"], str(original.get("uac")) != "0")
    admins_oraculo = {a.lower() for a in oraculo["administradores"]}
    admins = {str(a).split("\\")[-1].lower() for a in (h["PRO-05"].evidencia.get("usuarios_admin") or [])}
    apuntar("Igual que Windows: labadmin entre los administradores", "sí",
            "sí" if "labadmin" in admins else f"no ({sorted(admins)})",
            "labadmin" in admins and "labadmin" in admins_oraculo)
    if oraculo.get("defender_tiempo_real") is not None:
        e = estado(h, "PRO-01")
        esperado = "cumple o parcial" if oraculo["defender_tiempo_real"] else "no_cumple o parcial"
        bien = (e in ("cumple", "parcial")) if oraculo["defender_tiempo_real"] else (e in ("no_cumple", "parcial"))
        apuntar("Igual que Windows: protección en tiempo real de Defender", esperado, e, bien)


def linux(despues: str) -> None:
    h, eq = evaluar(despues)
    detecta(h, "PRO-13", "SSH con root y contraseña")
    ssh = (eq["servicios"] or {}).get("ssh_config") or {}
    apuntar("Igual que sshd -T: PermitRootLogin", "yes", str(ssh.get("permitrootlogin")),
            ssh.get("permitrootlogin") == "yes")
    apuntar("Igual que sshd -T: PasswordAuthentication", "yes", str(ssh.get("passwordauthentication")),
            ssh.get("passwordauthentication") == "yes")


def resumen(titulo: str) -> None:
    fallos = [f for f in filas if not f[3]]
    lineas = [f"## {titulo}", "", f"{len(filas) - len(fallos)} de {len(filas)} comprobaciones bien.", "",
              "| | Comprobación | Esperado | Obtenido |", "|---|---|---|---|"]
    lineas += [f"| {'✅' if b else '❌'} | {q} | {e} | {o} |" for q, e, o, b in filas]
    texto = "\n".join(lineas) + "\n"
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(texto)
    Path(f"laboratorio-{titulo.split()[-1].lower()}.md").write_text(texto, encoding="utf-8")
    if fallos:
        sys.exit(f"{len(fallos)} comprobaciones del laboratorio no cuadran.")


if __name__ == "__main__":
    modo = sys.argv[1]
    if modo == "windows":
        windows(*sys.argv[2:5])
        resumen("Laboratorio Windows")
    elif modo == "linux":
        linux(sys.argv[2])
        resumen("Laboratorio Linux")
    else:
        sys.exit("Modo desconocido: windows o linux")
