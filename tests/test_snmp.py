"""SNMP de la sonda: RED-15 (comunidad de fábrica «public»), modelo por SNMP y agente falso de CI."""

import importlib.util
from pathlib import Path
from types import SimpleNamespace

from auditoria.instantanea import Instantanea
from auditoria.modelos import Estado
from auditoria.recolector.importar import a_evidencias, ficheros_demo, leer
from auditoria.recolector.reglas import evaluar_recolector, snmp_publico
from auditoria.recolector.vulnerabilidades_red import identificar

RAIZ = Path(__file__).parents[1]


class _Inst:
    def __init__(self, red):
        self.red = red

    def buscar(self, tipo=None, **_):
        return [SimpleNamespace(datos=self.red)] if tipo == "descubrimiento_red" else []


def _red(probado=True, comunidad=None):
    servicios = {"snmp": {"responde": True, "banner": "HP JETDIRECT", "comunidad": comunidad}} if comunidad else {}
    return {"snmp_publico_probado": probado,
            "dispositivos": [{"ip": "192.168.1.20", "puertos": [9100], "servicios": servicios},
                             {"ip": "192.168.1.1", "puertos": [80], "servicios": {}}]}


def test_regla():
    assert snmp_publico([], _Inst(_red(probado=False))) is None  # sin comprobar no se concluye
    assert snmp_publico([], _Inst(_red())).estado == Estado.CUMPLE
    r = snmp_publico([], _Inst(_red(comunidad="public")))
    assert r.estado == Estado.NO_CUMPLE and "192.168.1.20" in r.detalles[0]
    assert snmp_publico([], _Inst(_red(comunidad="del_cliente"))).estado == Estado.PARCIAL


def test_demo(catalogo):
    inst = Instantanea(dominio="gestoria-demo.es")
    for f in ficheros_demo():
        a_evidencias(inst, leer(f))
    h = {x.control_id: x for x in evaluar_recolector(inst, catalogo)}
    assert h["RED-15"].estado == Estado.NO_CUMPLE


def test_modelo_por_snmp():
    """El texto de SNMP entra en la identificación del aparato (y de ahí, en la búsqueda de CVE)."""
    d = {"ip": "192.168.1.20", "puertos": [], "servicios": {
        "snmp": {"banner": "HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM JSI24090012"}}}
    info = identificar(d)
    assert any("JETDIRECT" in t for t in info["textos"])
    assert info["marca"]


def _agente_falso():
    spec = importlib.util.spec_from_file_location("snmp_falso", RAIZ / "scripts" / "snmp_falso.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _peticion(comunidad: bytes, falso) -> bytes:
    t = falso.tlv
    pares = b"".join(t(0x30, t(0x06, falso.oid(f"1.3.6.1.2.1.1.{n}.0")) + b"\x05\x00") for n in (1, 2, 5))
    pdu = t(0xA0, t(0x02, b"\x07") + t(0x02, b"\x00") + t(0x02, b"\x00") + t(0x30, pares))
    return t(0x30, t(0x02, b"\x01") + t(0x04, comunidad) + pdu)


def test_agente_falso():
    falso = _agente_falso()
    resp = falso.responder(_peticion(b"public", falso))
    hojas = falso.leer(resp)
    assert hojas[1][1] == b"public" and hojas[2][1] == b"\x07"
    assert b"JETDIRECT" in hojas[6][1] and hojas[10][1] == b"IMPRESORA-OFICINA"
    assert falso.responder(_peticion(b"otra", falso)) is None
