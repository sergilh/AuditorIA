"""Sonda a escala: RED-16 (redes separadas) con varias subredes o VLAN probadas desde la red de oficina."""

from pathlib import Path
from types import SimpleNamespace

from auditoria.instantanea import Instantanea
from auditoria.modelos import Estado
from auditoria.recolector.importar import a_evidencias, ficheros_demo, leer
from auditoria.recolector.reglas import evaluar_recolector, segmentacion

RAIZ = Path(__file__).parents[1]
OFICINA, SERVIDORES = "10.0.0.0/22", "10.0.10.0/24"


class _Inst:
    def __init__(self, red):
        self.red = red

    def buscar(self, tipo=None, **_):
        return [SimpleNamespace(datos=self.red)] if tipo == "descubrimiento_red" else []


def _red(otros, segmentos=(OFICINA, SERVIDORES), aviso=None):
    disp = [{"ip": "10.0.1.7", "puertos": [135, 445], "segmento": OFICINA, "es_este_equipo": True}]
    disp += [{"ip": f"10.0.10.{i}", "puertos": p, "segmento": SERVIDORES} for i, p in enumerate(otros, 2)]
    return {"segmento": OFICINA, "segmentos": list(segmentos), "dispositivos": disp, "aviso": aviso}


def test_sin_otras_redes_no_concluye():
    assert segmentacion([], _Inst(_red([], segmentos=(OFICINA,)))) is None


def test_estados():
    r = segmentacion([], _Inst(_red([])))
    assert r.estado == Estado.CUMPLE and "no responde ningún" in r.resumen
    assert segmentacion([], _Inst(_red([[445], [80]]))).estado == Estado.CUMPLE
    r = segmentacion([], _Inst(_red([[22, 443]], aviso="La red de este equipo es /16")))
    assert r.estado == Estado.PARCIAL
    assert any("10.0.10.2" in d and "SSH" in d for d in r.detalles)
    assert any("/16" in d for d in r.detalles)
    assert any(d.startswith(f"{SERVIDORES}: 1 dispositivo") for d in r.detalles)
    assert segmentacion([], _Inst(_red([[23]]))).estado == Estado.NO_CUMPLE
    assert segmentacion([], _Inst(_red([[3389], [22], [5900]]))).estado == Estado.NO_CUMPLE


def test_demo(catalogo):
    inst = Instantanea(dominio="gestoria-demo.es")
    for f in ficheros_demo():
        a_evidencias(inst, leer(f))
    h = {x.control_id: x for x in evaluar_recolector(inst, catalogo)}
    assert h["RED-16"].estado == Estado.PARCIAL
    assert h["RED-09"].estado != Estado.NO_APLICA


def test_limites_de_la_sonda():
    """El recolector admite redes medianas: rangos de /20 (4096 direcciones) y hasta 16384 en total."""
    texto = (RAIZ / "recolector" / "windows" / "recolector.ps1").read_text(encoding="utf-8-sig")
    assert "$bits -lt 20" in texto and "4096" in texto and "16384" in texto
    assert "segmento = $segmentoDe[$d]" in texto
