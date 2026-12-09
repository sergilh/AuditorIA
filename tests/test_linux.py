"""Servidores Linux: recolector de Linux, soporte de las distribuciones y PRO-13 (bastionado)."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from auditoria.instantanea import Instantanea
from auditoria.modelos import Estado
from auditoria.recolector.importar import a_evidencias, equipos_de, ficheros_demo, leer, linux_soportado, normalizar
from auditoria.recolector.reglas import evaluar_recolector, linux_bastionado

RAIZ = Path(__file__).parents[1]
DEMO = next(f for f in ficheros_demo() if "linux" in f.name)


def test_soporte_de_distribuciones():
    assert linux_soportado("ubuntu", "debian", "24.04") is True
    assert linux_soportado("ubuntu", "debian", "22.04") is True
    assert linux_soportado("ubuntu", "debian", "20.04") is False
    assert linux_soportado("ubuntu", "debian", "25.04") is False
    assert linux_soportado("debian", None, "11") is False
    assert linux_soportado("debian", None, "12") is True
    assert linux_soportado("rocky", "rhel centos fedora", "9.4") is True
    assert linux_soportado("centos", "rhel fedora", "7") is False
    assert linux_soportado("rhel", "fedora", "7.9") is False
    assert linux_soportado("opensuse-leap", "suse", "15.6") is None  # sin datos: no se concluye


def test_normalizar_demo_con_seudonimos():
    inst = Instantanea(dominio="gestoria-demo.es")
    datos = leer(DEMO)
    e = normalizar(datos, inst)
    assert e.so == "linux" and e.tipo == "servidor" and e.soportado is False
    assert e.cortafuegos_ok is False and e.antivirus_ok is False and e.actualizaciones_auto is False
    assert "SSH permite entrar como root con contraseña" in e.servicios_riesgo
    assert "jgarcia" not in e.administradores
    a_evidencias(inst, datos)
    texto = json.dumps([ev.datos for ev in inst.evidencias])
    assert "jgarcia" not in texto
    assert equipos_de(inst)[0]["so"] == "linux"


def _eq(**cambios):
    base = {"nombre": "srv", "so": "linux", "sistema": "Debian 12", "soportado": True, "cortafuegos_ok": True,
            "antivirus_ok": True, "actualizaciones_auto": True, "servicios_riesgo": [],
            "servicios": {"ssh": True, "ssh_config": {"permitrootlogin": "prohibit-password",
                                                      "passwordauthentication": "no"}}}
    base.update(cambios)
    return base


def test_reglas_pro13():
    assert linux_bastionado([{**_eq(), "so": "windows"}], None) is None
    assert linux_bastionado([_eq()], None).estado == Estado.CUMPLE
    con_clave = _eq(servicios={"ssh": True, "ssh_config": {"passwordauthentication": "yes"}})
    assert linux_bastionado([_eq(), con_clave], None).estado == Estado.PARCIAL
    root = _eq(servicios_riesgo=["SSH permite entrar como root con contraseña"])
    r = linux_bastionado([root], None)
    assert r.estado == Estado.NO_CUMPLE and "root" in r.resumen
    assert linux_bastionado([_eq(cortafuegos_ok=False, antivirus_ok=False)], None).estado == Estado.NO_CUMPLE


def test_demo(catalogo):
    inst = Instantanea(dominio="gestoria-demo.es")
    for f in ficheros_demo():
        a_evidencias(inst, leer(f))
    h = {x.control_id: x for x in evaluar_recolector(inst, catalogo)}
    assert h["PRO-13"].estado == Estado.NO_CUMPLE
    assert "erp-linux" in h["PAR-03"].detalles[0]


@pytest.mark.skipif(not shutil.which("bash"), reason="sin bash")
def test_recolector_real_en_este_equipo():
    salida = subprocess.run(["bash", str(RAIZ / "recolector" / "linux" / "recolector.sh"), "-s", "-"],
                            capture_output=True, text=True, timeout=120, check=True).stdout
    datos = json.loads(salida)
    assert datos["formato"] == "auditoria-recolector" and datos["sistema_operativo"] == "linux"
    e = normalizar(datos, Instantanea(dominio="ci.local"))
    assert e.nombre and e.nombre != "?"


def test_la_sonda_lee_linux_y_mac_por_ssh():
    sonda = (RAIZ / "recolector" / "windows" / "sonda.ps1").read_text(encoding="utf-8-sig")
    assert "function ScriptSsh" in sonda and "AUDITORIA_FIN_LINUX" in sonda and '"bash -s"' in sonda
    assert "StrictHostKeyChecking=accept-new" in sonda
    for script in ("linux", "macos"):
        texto = (RAIZ / "recolector" / script / "recolector.sh").read_text(encoding="utf-8")
        assert 'SALIDA" = "-"' in texto  # admite escribir por la salida estándar
        assert "AUDITORIA_FIN_" not in texto
