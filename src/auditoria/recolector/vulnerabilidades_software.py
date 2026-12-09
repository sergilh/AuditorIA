"""Vulnerabilidades conocidas de los programas instalados en los equipos (PAR-02).

El recolector ya guarda la lista de programas con su versión (la de «Agregar o quitar programas»). Aquí se
reconocen los más habituales en pymes y los que más se atacan (compresores, lectores de PDF, acceso remoto,
VPN, copias, clientes de FTP o SSH...) y se cruzan con NVD (NIST) y el catálogo KEV de CISA, con la misma
fuente y caché que los dispositivos de red. No se toca nada en los equipos.

Los navegadores y el sistema operativo no se cruzan aquí: los revisan PAR-07 y PAR-01/PAR-03.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from auditoria import cifrado
from auditoria.instantanea import Evidencia, Instantanea
from auditoria.recolector.vulnerabilidades_red import ErrorNVD, vulnerabilidades_de

FICHERO = "vulnerabilidades-software.json"
FORMATO = "auditoria-vulnerabilidades-software"

# Nombre en «Agregar o quitar programas» → (producto, productos CPE de NVD)
PROGRAMAS: list[tuple[re.Pattern, str, list[str]]] = [
    (re.compile(r"^7-Zip\b", re.I), "7-Zip", ["7-zip:7-zip"]),
    (re.compile(r"^WinRAR\b", re.I), "WinRAR", ["rarlab:winrar"]),
    (re.compile(r"Acrobat Reader|Adobe Reader", re.I), "Adobe Acrobat Reader", ["adobe:acrobat_reader_dc", "adobe:acrobat_reader"]),
    (re.compile(r"^Adobe Acrobat(?! Reader)", re.I), "Adobe Acrobat", ["adobe:acrobat_dc", "adobe:acrobat"]),
    (re.compile(r"Foxit (PDF )?Reader", re.I), "Foxit PDF Reader", ["foxit:pdf_reader"]),
    (re.compile(r"^VLC media player", re.I), "VLC", ["videolan:vlc_media_player"]),
    (re.compile(r"^AnyDesk\b", re.I), "AnyDesk", ["anydesk:anydesk"]),
    (re.compile(r"^TeamViewer\b", re.I), "TeamViewer", ["teamviewer:teamviewer"]),
    (re.compile(r"^Zoom( Workplace)?\b", re.I), "Zoom", ["zoom:meetings", "zoom:zoom"]),
    (re.compile(r"^PuTTY\b", re.I), "PuTTY", ["putty:putty"]),
    (re.compile(r"^FileZilla( Client)?\b", re.I), "FileZilla", ["filezilla-project:filezilla_client"]),
    (re.compile(r"^WinSCP\b", re.I), "WinSCP", ["winscp:winscp"]),
    (re.compile(r"^KeePass\b", re.I), "KeePass", ["keepass:keepass"]),
    (re.compile(r"^LibreOffice\b", re.I), "LibreOffice", ["libreoffice:libreoffice"]),
    (re.compile(r"^Mozilla Thunderbird\b", re.I), "Thunderbird", ["mozilla:thunderbird"]),
    (re.compile(r"^Wireshark\b", re.I), "Wireshark", ["wireshark:wireshark"]),
    (re.compile(r"^OpenVPN\b", re.I), "OpenVPN", ["openvpn:openvpn", "openvpn:openvpn_connect"]),
    (re.compile(r"^FortiClient\b", re.I), "FortiClient", ["fortinet:forticlient"]),
    (re.compile(r"Citrix Workspace", re.I), "Citrix Workspace", ["citrix:workspace"]),
    (re.compile(r"^VMware Workstation\b", re.I), "VMware Workstation", ["vmware:workstation"]),
    (re.compile(r"^VMware Tools\b", re.I), "VMware Tools", ["vmware:tools"]),
    (re.compile(r"^Veeam Backup & Replication\b", re.I), "Veeam Backup & Replication", ["veeam:veeam_backup_\\&_replication"]),
    (re.compile(r"^Veeam Agent for Microsoft Windows", re.I), "Veeam Agent", ["veeam:agent_for_windows"]),
    (re.compile(r"^Python \d", re.I), "Python", ["python:python"]),
    (re.compile(r"^Node\.?js\b", re.I), "Node.js", ["nodejs:node.js"]),
    (re.compile(r"^Git\b(?! LFS)", re.I), "Git", ["git-scm:git"]),
    (re.compile(r"Apache Tomcat", re.I), "Apache Tomcat", ["apache:tomcat"]),
    (re.compile(r"^Notepad\+\+", re.I), "Notepad++", ["notepad-plus-plus:notepad\\+\\+"]),
]


def version_limpia(v: str | None) -> str | None:
    """«6.02.0» → «6.02»; «6.0.2 (33403)» → «6.0.2»."""
    m = re.match(r"\s*(\d+(?:\.\d+)*)", str(v or ""))
    if not m:
        return None
    partes = m.group(1).split(".")
    while len(partes) > 2 and partes[-1].strip("0") == "":
        partes.pop()
    return ".".join(partes)


def reconocer(programa: dict) -> dict | None:
    nombre = str(programa.get("nombre") or "")
    version = version_limpia(programa.get("version"))
    if not version:
        return None
    for patron, producto, cpes in PROGRAMAS:
        if patron.search(nombre):
            return {"producto": producto, "version": version, "cpes": cpes, "nombre": nombre}
    return None


def programas_de(inst: Instantanea) -> list[tuple[str, dict]]:
    """(equipo, programa) de todos los equipos de la instantánea."""
    salida = []
    for ev in inst.buscar(tipo="software_instalado"):
        for p in ev.datos.get("software") or []:
            if isinstance(p, dict):
                salida.append((ev.sujeto, p))
    return salida


def analizar(programas: list[tuple[str, dict]], fuente, recogido: str | None = None) -> dict:
    kev, avisos = set(), []
    try:
        kev = fuente.kev()
    except ErrorNVD as exc:
        avisos.append(str(exc))
    por_version: dict[tuple[str, str], dict] = {}
    for equipo, p in programas:
        r = reconocer(p)
        if not r:
            continue
        clave = (r["producto"], r["version"])
        entrada = por_version.setdefault(clave, {"producto": r["producto"], "version": r["version"],
                                                 "cpes": r["cpes"], "equipos": []})
        if equipo not in entrada["equipos"]:
            entrada["equipos"].append(equipo)
    salida = []
    for entrada in por_version.values():
        encontradas = []
        for cpe in entrada["cpes"]:
            try:
                encontradas += vulnerabilidades_de(fuente.cves(cpe), cpe, entrada["version"], kev)
            except ErrorNVD as exc:
                avisos.append(str(exc))
        unicas = sorted({v["id"]: v for v in encontradas}.values(), key=lambda v: (not v["kev"], -v["cvss"]))
        salida.append({"producto": entrada["producto"], "version": entrada["version"], "equipos": entrada["equipos"],
                       "total": len(unicas), "cves": unicas[:10]})
    salida.sort(key=lambda x: (-max([v["kev"] * 100 + v["cvss"] for v in x["cves"]] or [0]), x["producto"]))
    return {"formato": FORMATO, "version": 1,
            "recogido": recogido or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "base": "NVD (NIST) y KEV (CISA)", "avisos": sorted(set(avisos))[:5],
            "reconocidos": len(salida), "programas": salida}


def a_evidencia(inst: Instantanea, datos: dict) -> None:
    fecha = datetime.fromisoformat(str(datos.get("recogido")).replace("Z", "+00:00"))
    inst.evidencias = [e for e in inst.evidencias if e.id != "parches/vulnerabilidades-software"]
    inst.agregar(Evidencia(id="parches/vulnerabilidades-software", fuente="recolector", agente="parches",
                           sujeto="equipos", tipo="vulnerabilidades_software", recogida=fecha,
                           datos={k: datos.get(k) for k in ("base", "avisos", "reconocidos", "programas")}))


def actualizar(inst: Instantanea, carpeta: Path, fuente) -> dict | None:
    """Cruza los programas de la instantánea, guarda el resultado junto a los ficheros del recolector y lo añade."""
    programas = programas_de(inst)
    if not programas:
        return None
    datos = analizar(programas, fuente)
    cifrado.escribir_texto(Path(carpeta) / FICHERO, json.dumps(datos, ensure_ascii=False, indent=2))
    a_evidencia(inst, datos)
    return datos
