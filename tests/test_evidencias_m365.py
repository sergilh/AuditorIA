import json

from auditoria.cli import main
from auditoria.conectores import evidencias_m365
from auditoria.conectores.demo import ClienteDefenderDemo, ClienteGraphDemo
from auditoria.conectores.graph import ClienteDefenderReal, ErrorGraph
from auditoria.instantanea import Instantanea
from auditoria.modelos import Estado

import pytest


def test_recoger_premium_con_defender():
    crudo = evidencias_m365.recoger(ClienteGraphDemo("premium"), ClienteDefenderDemo())
    assert crudo["faltan"] == {}
    assert crudo["sharepoint"]["sharingCapability"] == "externalUserAndGuestSharing"
    windows = [e for e in crudo["equipos"] if e["operatingSystem"] == "Windows"]
    assert windows and all("proteccion" in e for e in windows)
    assert len(crudo["defender_vulnerabilidades"]) == 5


def test_recoger_estandar_anota_lo_que_falta():
    crudo = evidencias_m365.recoger(ClienteGraphDemo("estandar"))
    assert "equipos" in crudo["faltan"] and crudo["equipos"] is None
    assert "defender_equipos" not in crudo


def test_a_evidencias_seudonimiza():
    crudo = evidencias_m365.recoger(ClienteGraphDemo("premium"), ClienteDefenderDemo())
    inst = Instantanea(dominio="talleresdemo.es")
    assert evidencias_m365.a_evidencias(inst, crudo) == 13
    texto = json.dumps(inst.para_agentes(), ensure_ascii=False)
    assert "marta.gerente@talleresdemo.es" not in texto and "jordi.taller" not in texto
    roles = inst.obtener("m365/identidad/roles").datos["roles"]
    assert roles[0]["miembros"][0].startswith("usuario-")
    # Los nombres de las directivas no son personas: se mantienen.
    assert any(p["displayName"] for p in inst.obtener("m365/identidad/directivas").datos["acceso_condicional"])
    assert inst.obtener("m365/datos/compartir").agente == "datos"
    assert inst.obtener("m365/defender/vulnerabilidades").datos["por_gravedad"]["Critical"] == 1


def test_defender_par02(catalogo):
    crudo = evidencias_m365.recoger(ClienteGraphDemo("premium"), ClienteDefenderDemo())
    [h] = evidencias_m365.evaluar_defender(crudo, catalogo)
    assert h.control_id == "PAR-02" and h.estado == Estado.NO_CUMPLE
    assert "td-taller-01" in h.detalles[1]
    crudo["defender_vulnerabilidades"] = []
    assert evidencias_m365.evaluar_defender(crudo, catalogo)[0].estado == Estado.CUMPLE
    del crudo["defender_vulnerabilidades"]
    assert evidencias_m365.evaluar_defender(crudo, catalogo) == []


def test_cliente_defender_no_sale_de_su_api():
    c = ClienteDefenderReal("t", "a", "s")
    c._token = "x"
    with pytest.raises(ErrorGraph):
        c.obtener("https://graph.microsoft.com/v1.0/users")


def test_cli_m365_demo_guarda_crudo_e_instantanea(tmp_path):
    salida = tmp_path / "talleresdemo.es.m365.json"
    assert main(["m365", "--demo", "--salida", str(salida)]) == 0
    assert (tmp_path / "talleresdemo.es.m365.crudo.json").exists()
    assert any(h["control_id"] == "PAR-02" for h in json.loads(salida.read_text(encoding="utf-8")))
    assert main(["instantanea", "talleresdemo.es", "--carpeta", str(tmp_path)]) == 0
    inst = Instantanea.cargar(tmp_path / "talleresdemo.es.instantanea.json")
    assert inst.obtener("m365/equipos/td-taller-01") is not None
    assert inst.obtener("m365/par-02") is not None
