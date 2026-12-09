import json
from datetime import date

import pytest

from auditoria.cli import main
from auditoria.escaneo.orquestador import severidad_para
from auditoria.informe import DatosInforme, combinar_hallazgos, generar_informe, puntuacion
from auditoria.modelos import Estado, Hallazgo, Respaldo
from auditoria.riesgos import cargar_escenarios, evaluar_riesgos, nivel_texto, plan_de_accion


def h(catalogo, cid, estado, respaldo=Respaldo.DECLARADO, resumen="r"):
    estado = Estado(estado)
    return Hallazgo(control_id=cid, estado=estado, respaldo=respaldo,
                    severidad=severidad_para(catalogo[cid], estado), resumen=resumen)


def todos(catalogo, estado, respaldo=Respaldo.VERIFICADO):
    return {cid: h(catalogo, cid, estado, respaldo) for cid in catalogo}


@pytest.fixture
def escenarios(catalogo):
    return cargar_escenarios(catalogo)


def test_escenarios_validos(escenarios):
    assert len(escenarios) == 21
    assert len({e.id for e in escenarios}) == 21


def test_escenario_con_control_desconocido(catalogo, tmp_path):
    ruta = tmp_path / "e.yaml"
    ruta.write_text("- {id: R01, nombre: x, descripcion: x, probabilidad_base: 3, impacto: 3, "
                    "dimensiones: [a], controles: [XXX-99]}", encoding="utf-8")
    with pytest.raises(ValueError, match="XXX-99"):
        cargar_escenarios(catalogo, ruta)


def test_sin_salvaguardas_queda_la_probabilidad_base(catalogo, escenarios):
    for r in evaluar_riesgos(escenarios, catalogo, todos(catalogo, "no_cumple")):
        assert r.probabilidad == r.escenario.probabilidad_base
        assert r.cobertura == 0


def test_todo_verificado_baja_a_probabilidad_1(catalogo, escenarios):
    for r in evaluar_riesgos(escenarios, catalogo, todos(catalogo, "cumple")):
        assert r.probabilidad == 1
        assert r.nivel == r.impacto


def test_declarado_mitiga_menos_que_verificado(catalogo, escenarios):
    verif = {r.escenario.id: r for r in evaluar_riesgos(escenarios, catalogo, todos(catalogo, "cumple"))}
    decl = {r.escenario.id: r for r in evaluar_riesgos(escenarios, catalogo,
                                                        todos(catalogo, "cumple", Respaldo.DECLARADO))}
    assert all(decl[k].cobertura < verif[k].cobertura for k in verif)


def test_sin_evaluar_cuenta_como_no_mitigado(catalogo, escenarios):
    riesgos = evaluar_riesgos(escenarios, catalogo, {})
    assert riesgos[0].nivel >= riesgos[-1].nivel  # ordenados
    assert all(r.sin_evaluar for r in riesgos)
    assert "Sin evaluar" in riesgos[0].justificacion


def test_no_aplica_no_penaliza(catalogo, escenarios):
    hallazgos = todos(catalogo, "cumple")
    hallazgos["MFA-03"] = h(catalogo, "MFA-03", "no_aplica", Respaldo.DECLARADO)
    r04 = next(r for r in evaluar_riesgos(escenarios, catalogo, hallazgos) if r.escenario.id == "R04")
    assert r04.cobertura == 1


def test_niveles():
    assert [nivel_texto(n) for n in (25, 16, 15, 10, 9, 5, 4, 1)] == \
        ["crítico", "crítico", "alto", "alto", "medio", "medio", "bajo", "bajo"]


def test_plan_de_accion(catalogo, escenarios):
    hallazgos = {
        "MFA-01": h(catalogo, "MFA-01", "no_cumple"),  # crítico -> 30 días
        "DNS-02": h(catalogo, "DNS-02", "no_cumple", Respaldo.VERIFICADO),  # severidad baja -> 180
        "COR-03": h(catalogo, "COR-03", "parcial", Respaldo.VERIFICADO),  # media -> parcial baja -> 180
        "COP-01": h(catalogo, "COP-01", "cumple"),  # crítico declarado -> pedir prueba
        "MFA-03": h(catalogo, "MFA-03", "no_evaluado"),  # crítico sin evaluar -> evaluar
        "WEB-01": h(catalogo, "WEB-01", "cumple", Respaldo.VERIFICADO),  # nada que hacer
    }
    riesgos = evaluar_riesgos(escenarios, catalogo, hallazgos)
    acciones = {a.control_id: a for a in plan_de_accion(catalogo, hallazgos, riesgos)}
    assert set(acciones) == {"MFA-01", "DNS-02", "COR-03", "COP-01", "MFA-03"}
    assert acciones["MFA-01"].plazo_dias == 30 and acciones["MFA-01"].responsable == "proveedor_it"
    assert acciones["DNS-02"].plazo_dias == 180 and acciones["DNS-02"].responsable == "proveedor_it"
    assert acciones["COP-01"].responsable == "consultor" and "prueba" in acciones["COP-01"].descripcion.lower()
    assert acciones["MFA-03"].responsable == "consultor"
    assert "R03" in acciones["MFA-01"].riesgos
    plazos = [a.plazo_dias for a in plan_de_accion(catalogo, hallazgos, riesgos)]
    assert plazos == sorted(plazos)


def test_combinar_prefiere_verificado(catalogo):
    escaneo = [h(catalogo, "COR-01", "cumple", Respaldo.VERIFICADO)]
    entrevista = [h(catalogo, "COR-01", "no_cumple"), h(catalogo, "MFA-01", "parcial")]
    combinados = combinar_hallazgos(catalogo, escaneo, entrevista)
    assert combinados["COR-01"].estado == Estado.CUMPLE
    assert combinados["MFA-01"].estado == Estado.PARCIAL


def test_combinar_no_pisa_con_no_evaluado(catalogo):
    combinados = combinar_hallazgos(catalogo, [h(catalogo, "MFA-01", "parcial")], [h(catalogo, "MFA-01", "no_evaluado")])
    assert combinados["MFA-01"].estado == Estado.PARCIAL


def test_combinar_rechaza_control_desconocido(catalogo):
    malo = Hallazgo(control_id="XXX-01", estado=Estado.CUMPLE, respaldo=Respaldo.DECLARADO,
                    severidad="baja", resumen="r")
    with pytest.raises(ValueError):
        combinar_hallazgos(catalogo, [malo])


def test_puntuacion(catalogo):
    controles = list(catalogo.values())
    assert puntuacion(controles, todos(catalogo, "cumple"))[0] == 100
    assert puntuacion(controles, todos(catalogo, "no_cumple"))[0] == 0
    assert puntuacion(controles, {}) == (None, 0, len(controles))


def test_informe_completo(catalogo, escenarios):
    hallazgos = {"MFA-01": h(catalogo, "MFA-01", "no_cumple", resumen="Solo el gerente tiene MFA | y nadie más"),
                 "COR-01": h(catalogo, "COR-01", "cumple", Respaldo.VERIFICADO)}
    riesgos = evaluar_riesgos(escenarios, catalogo, hallazgos)
    texto = generar_informe(DatosInforme("Pyme X", "pyme.es", catalogo, hallazgos, riesgos,
                                         plan_de_accion(catalogo, hallazgos, riesgos), date(2026, 12, 8)))
    for titulo in ("Resumen ejecutivo", "Estado por área", "Análisis de riesgos", "Plan de acción",
                   "Mapa de cumplimiento", "NIS2", "Anexo técnico", "Metodología"):
        assert titulo in texto
    assert "08/12/2026" in texto and "pyme.es" in texto and "BORRADOR" in texto
    assert "nadie más" in texto and "\\|" in texto  # el | del resumen no rompe la tabla
    assert all(f"· {c.titulo}" in texto for c in catalogo.values())  # todos los controles en el anexo
    assert "No cubierto por este diagnóstico" not in texto  # todas las letras de NIS2 y funciones CSF tienen controles


def test_cli_informe(catalogo, tmp_path, capsys):
    escaneo = tmp_path / "esc.json"
    # PowerShell guarda en UTF-16 al redirigir con >
    escaneo.write_text(json.dumps([{**h(catalogo, "COR-02", "no_cumple", Respaldo.VERIFICADO).model_dump(mode="json"),
                                    "evidencia": {"dominio": "pyme.es"}}]), encoding="utf-16")
    sesion = tmp_path / "s.json"
    sesion.write_text(json.dumps({"empresa": "Pyme Y", "creada": "x", "controles": {
        "MFA-01": {"transcripcion": [], "hallazgo": h(catalogo, "MFA-01", "parcial").model_dump(mode="json")}}}),
        encoding="utf-8")
    salida = tmp_path / "out" / "informe.md"
    assert main(["informe", "--escaneo", str(escaneo), "--sesion", str(sesion), "--salida", str(salida)]) == 0
    texto = salida.read_text(encoding="utf-8")
    assert "Pyme Y" in texto and "pyme.es" in texto
    assert "Informe guardado" in capsys.readouterr().out


def test_cli_informe_sin_entradas(capsys):
    assert main(["informe"]) == 2


def test_cli_informe_fichero_inexistente(tmp_path):
    assert main(["informe", "--sesion", str(tmp_path / "no.json")]) == 2
