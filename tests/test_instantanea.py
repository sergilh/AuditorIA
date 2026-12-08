import json

import pytest

from auditoria.catalogo import AREAS
from auditoria.cli import main
from auditoria.conectores.demo import ClienteGraphDemo
from auditoria.conectores.m365 import evaluar_m365
from auditoria.instantanea import (AGENTES, ErrorInstantanea, Evidencia, Instantanea, agente_de_area,
                                   desde_hallazgos)
from auditoria.modelos import Estado, Hallazgo, Respaldo, Severidad


def test_todas_las_areas_del_catalogo_tienen_un_agente(catalogo):
    asignadas = [a for _, areas in AGENTES.values() for a in areas]
    assert sorted(asignadas) == sorted(AREAS)
    for c in catalogo.values():
        assert agente_de_area(c.area) in AGENTES


def _ev(ident="recolector/pc-01/cifrado", agente="equipos"):
    return Evidencia(id=ident, fuente="recolector", agente=agente, sujeto="equipo-1", tipo="cifrado_disco",
                     datos={"bitlocker": "on"})


def test_agregar_buscar_y_citas():
    inst = Instantanea(dominio="ejemplo.es")
    inst.agregar(_ev())
    inst.agregar(_ev("m365/mfa-01", "identidad"))
    with pytest.raises(ErrorInstantanea):
        inst.agregar(_ev())
    assert [e.id for e in inst.para_agente("equipos")] == ["recolector/pc-01/cifrado"]
    assert inst.citas_invalidas(["recolector/pc-01/cifrado"]) == []
    assert inst.citas_invalidas(["inventada/1"]) == ["inventada/1"]
    # Un agente no puede citar evidencias de otra área.
    assert inst.citas_invalidas(["m365/mfa-01"], agente="equipos") == ["m365/mfa-01"]
    assert inst.resumen()["equipos"] == {"recolector": 1}


def test_agente_desconocido_rechazado():
    with pytest.raises(ValueError):
        _ev(agente="inventado")


def test_seudonimo_estable_y_propio_de_cada_instantanea():
    a, b = Instantanea(dominio="ejemplo.es"), Instantanea(dominio="ejemplo.es")
    assert a.seudonimo("Ana@Ejemplo.es") == a.seudonimo("ana@ejemplo.es")
    assert a.seudonimo("ana@ejemplo.es").startswith("usuario-")
    assert a.seudonimo("ana@ejemplo.es") != b.seudonimo("ana@ejemplo.es")


def test_guardar_cargar_y_huella(tmp_path):
    inst = Instantanea(dominio="ejemplo.es")
    inst.agregar(_ev())
    ruta = inst.guardar(tmp_path / "i.json")
    otra = Instantanea.cargar(ruta)
    assert otra.huella() == inst.huella()
    otra.evidencias[0].datos["bitlocker"] = "off"
    assert otra.huella() != inst.huella()


def test_desde_hallazgos_m365_demo(catalogo):
    hallazgos, _ = evaluar_m365(ClienteGraphDemo("premium"), catalogo)
    inst = Instantanea(dominio="demo.es")
    nuevas = desde_hallazgos(inst, hallazgos, catalogo)
    assert nuevas and all(e.fuente == "m365" for e in nuevas)
    mfa = inst.obtener("m365/mfa-01")
    assert mfa.agente == "identidad" and mfa.control_id == "MFA-01"
    assert "fuente" not in mfa.datos["datos"]


def test_desde_hallazgos_omite_no_evaluados(catalogo):
    inst = Instantanea(dominio="ejemplo.es")
    h = Hallazgo(control_id="DNS-01", estado=Estado.NO_EVALUADO, respaldo=Respaldo.VERIFICADO,
                 severidad=Severidad.BAJA, resumen="sin datos")
    assert desde_hallazgos(inst, [h], catalogo, "escaneo") == []


def test_cli_instantanea(tmp_path, catalogo, capsys):
    hallazgos, _ = evaluar_m365(ClienteGraphDemo("premium"), catalogo)
    (tmp_path / "demo.es.m365.json").write_text(
        json.dumps([h.model_dump(mode="json") for h in hallazgos]), encoding="utf-8")
    assert main(["instantanea", "demo.es", "--carpeta", str(tmp_path)]) == 0
    assert (tmp_path / "demo.es.instantanea.json").exists()
    assert main(["instantanea", "demo.es", "--carpeta", str(tmp_path), "--ver"]) == 0
    salida = capsys.readouterr().out
    assert "Identidad y accesos" in salida


def test_cli_instantanea_sin_datos(tmp_path):
    assert main(["instantanea", "nada.es", "--carpeta", str(tmp_path)]) == 2


def test_los_resultados_importados_llevan_seudonimos(catalogo):
    from auditoria.instantanea import Instantanea, desde_hallazgos
    from auditoria.modelos import Estado, Hallazgo, Respaldo

    inst = Instantanea(dominio="pyme.es")
    h = Hallazgo(control_id="ACC-06", estado=Estado.CUMPLE, respaldo=Respaldo.VERIFICADO, severidad="baja",
                 resumen="2 administradores", detalles=["Administradores globales: ana@pyme.es, luis@pyme.es"],
                 evidencia={"fuente": "Microsoft 365", "admins": ["ana@pyme.es"]})
    [ev] = desde_hallazgos(inst, [h], catalogo, "m365")
    texto = json.dumps(ev.datos)
    assert "ana@pyme.es" not in texto and "luis@pyme.es" not in texto
    assert "ana@pyme.es" in inst.revelar(texto)
