from dataclasses import dataclass

import pytest

from auditoria.agentes.cierre import cargar_para_informe, cerrar
from auditoria.agentes.coordinador import auditar
from auditoria.agentes.motor import Config, Gasto
from auditoria.cli import _cierre_auditoria, main
from auditoria.informe import DatosInforme, combinar_hallazgos, generar_informe
from auditoria.instantanea import Instantanea
from auditoria.recolector.importar import ficheros_demo, importar
from auditoria.recolector.reglas import evaluar_recolector
from auditoria.riesgos import cargar_escenarios, evaluar_riesgos, plan_de_accion


@dataclass
class Uso:
    input_tokens: int = 5000
    output_tokens: int = 800
    cache_creation_input_tokens: int = 0
    cache_read_input_tokens: int = 0


class Guion:
    def __init__(self, respuestas):
        self.respuestas = list(respuestas)
        self.ultimo_uso = None
        self.peticiones = []

    def json(self, sistema, mensajes, esquema, esfuerzo="low"):
        self.peticiones.append(mensajes[0]["content"])
        self.ultimo_uso = Uso()
        return self.respuestas.pop(0)


@pytest.fixture
def base(catalogo):
    inst = Instantanea(dominio="gestoria-demo.es")
    importar(inst, ficheros_demo(), demostracion=True)
    previos = evaluar_recolector(inst, catalogo)
    hallazgos = combinar_hallazgos(catalogo, previos)
    riesgos = evaluar_riesgos(cargar_escenarios(catalogo), catalogo, hallazgos)
    return inst, previos, hallazgos, riesgos, plan_de_accion(catalogo, hallazgos, riesgos)


def analista(riesgos):
    return {"explicaciones": [{"escenario": riesgos[0].escenario.id, "porque": "Hay portátiles sin cifrar."},
                              {"escenario": "R99", "porque": "inventado"}],
            "escenarios": [
                {"nombre": "Ransomware desde PC-RECEPCION", "descripcion": "RDP sin NLA y Windows 10.",
                 "probabilidad": 4, "impacto": 5, "controles": ["PAR-03", "XXX-99"],
                 "citas": ["recolector/pc-recepcion/servicios"]},
                {"nombre": "Sin base", "descripcion": "x", "probabilidad": 5, "impacto": 5, "controles": ["PAR-03"],
                 "citas": ["inventada/1"]}]}


def test_cierre_completo_con_correccion(base, catalogo):
    inst, _, hallazgos, riesgos, acciones = base
    redactor = Guion([
        {"resumen": "Mal: ver COR-01.", "puntos_clave": ["a"], "controles_citados": ["COR-01"]},
        {"resumen": "La empresa tiene equipos sin soporte (PAR-03) y cuentas sin uso.", "puntos_clave": ["Actualizar"],
         "controles_citados": ["PAR-03", "ACC-02"]}])
    modelos = {"analista_riesgos": Guion([analista(riesgos)]), "redactor": redactor,
               "revisor": Guion([{"aprobado": True, "problemas": []}])}
    config = Config.cargar()
    gasto = Gasto(5, config.precios)
    c = cerrar(inst, catalogo, hallazgos, riesgos, acciones, [], modelos, config.cierre, gasto)
    assert c.estado == "ok" and c.revision["intentos"] == 2
    assert list(c.explicaciones) == [riesgos[0].escenario.id]
    [extra] = c.riesgos_extra
    assert extra["nivel"] == 20 and extra["controles"] == ["PAR-03"]
    assert "COR-01" in redactor.peticiones[1]  # el redactor recibe el motivo del rechazo
    assert c.coste > 0 and gasto.total == pytest.approx(c.coste)
    # A los modelos no les llegan nombres reales de usuarios.
    assert all("laura.antigua" not in p for p in modelos["analista_riesgos"].peticiones + redactor.peticiones)


def test_revisor_rechaza_dos_veces(base, catalogo):
    inst, _, hallazgos, riesgos, acciones = base
    borrador = {"resumen": "Todo perfecto.", "puntos_clave": [], "controles_citados": []}
    rechazo = {"aprobado": False, "problemas": [{"texto": "Todo perfecto.", "motivo": "contradice los datos"}]}
    modelos = {"analista_riesgos": Guion([{"explicaciones": [], "escenarios": []}]),
               "redactor": Guion([borrador, borrador]), "revisor": Guion([rechazo, rechazo])}
    config = Config.cargar()
    c = cerrar(inst, catalogo, hallazgos, riesgos, acciones, [], modelos, config.cierre, Gasto(5, config.precios))
    assert c.estado == "resumen_rechazado" and c.resumen == "" and not c.revision["aprobado"]


def test_presupuesto_agotado_en_cierre(base, catalogo):
    inst, _, hallazgos, riesgos, acciones = base
    config = Config.cargar()
    c = cerrar(inst, catalogo, hallazgos, riesgos, acciones, [], {}, config.cierre, Gasto(0, config.precios))
    assert c.estado == "error" and "Presupuesto" in c.error


def test_informe_con_agentes_y_cli(base, catalogo, tmp_path):
    inst, previos, hallazgos, riesgos, acciones = base
    config = Config.cargar()
    resultado = auditar(inst, catalogo, config, None, previos)
    modelos = {"analista_riesgos": Guion([analista(riesgos)]),
               "redactor": Guion([{"resumen": "Resumen para el gerente.", "puntos_clave": ["Punto uno"],
                                   "controles_citados": ["PAR-03"]}]),
               "revisor": Guion([{"aprobado": True, "problemas": []}])}
    resultado.cierre = _cierre_auditoria(tmp_path, "gestoria-demo.es", inst, catalogo, config, previos, resultado,
                                         modelos)
    resultado.informes[0].riesgos = [{"titulo": "Cámara con Telnet", "descripcion": "Abierto en la red.",
                                      "gravedad": "alta", "citas": ["recolector/servidor/red"]}]
    resultado.informes[0].peticiones = [{"control_id": "COP-03", "que_falta": "Prueba de restauración."}]
    resultado.guardar(tmp_path / "gestoria-demo.es.agentes.json")
    ag = cargar_para_informe(tmp_path / "gestoria-demo.es.agentes.json")
    texto = generar_informe(DatosInforme("Gestoría", "gestoria-demo.es", catalogo, hallazgos, riesgos, acciones,
                                         agentes=ag))
    for fragmento in ("Resumen para el gerente.", "Punto uno", "Por qué en esta empresa",
                      "Riesgos propios de esta empresa", "Ransomware desde PC-RECEPCION", "Cámara con Telnet",
                      "Información pendiente de aportar", "Prueba de restauración"):
        assert fragmento in texto
    # El informe por línea de órdenes lo recoge solo, al estar junto al informe.
    from auditoria.cli import _guardar_hallazgos

    _guardar_hallazgos(tmp_path / "gestoria-demo.es.auditoria.json", resultado.hallazgos())
    assert main(["informe", "--agentes", str(tmp_path / "gestoria-demo.es.auditoria.json"),
                 "--dominio", "gestoria-demo.es", "--salida", str(tmp_path / "gestoria-demo.es.md")]) == 0
    assert "Resumen para el gerente." in (tmp_path / "gestoria-demo.es.md").read_text(encoding="utf-8")


# ------------------------------------------------------------------ verificador (fase «demostrar» de Aikido)

def test_verificador_quita_lo_que_no_se_sostiene(base, catalogo):
    inst, _, hallazgos, riesgos, acciones = base
    agentes = [
        {"agente": "red", "titulo": "Cámara con Telnet", "descripcion": "Telnet abierto.", "gravedad": "alta",
         "citas": ["recolector/pc-recepcion/servicios"]},
        {"agente": "red", "titulo": "Toda la red comprometida", "descripcion": "Exagerado.", "gravedad": "critica",
         "citas": ["recolector/pc-recepcion/servicios"]},
        {"agente": "red", "titulo": "Sin citas válidas", "descripcion": "x", "gravedad": "media",
         "citas": ["inventada/9"]},
    ]
    verificador = Guion([{"veredictos": [
        {"id": "a0", "sostenido": True, "motivo": "Se ve en la evidencia."},
        {"id": "a1", "sostenido": False, "motivo": "Generaliza a partir de un solo equipo."},
        {"id": "n0", "sostenido": True, "motivo": "Se ve."}]}])
    redactor = Guion([{"resumen": "Resumen.", "puntos_clave": [], "controles_citados": []}])
    modelos = {"analista_riesgos": Guion([analista(riesgos)]), "verificador": verificador, "redactor": redactor,
               "revisor": Guion([{"aprobado": True, "problemas": []}])}
    config = Config.cargar()
    c = cerrar(inst, catalogo, hallazgos, riesgos, acciones, agentes, modelos, config.cierre, Gasto(5, config.precios))
    assert c.estado == "ok"
    v = c.verificacion
    assert v["estado"] == "hecha" and v["confirmados"] == 2
    assert {(d["titulo"], d["motivo"]) for d in v["descartados"]} == {
        ("Sin citas válidas", "no cita evidencias existentes"),
        ("Toda la red comprometida", "Generaliza a partir de un solo equipo.")}
    assert [x["nombre"] for x in c.riesgos_extra] == ["Ransomware desde PC-RECEPCION"]
    # El verificador recibe el contenido de las evidencias citadas, no solo su id.
    assert "EVIDENCIA" in verificador.peticiones[0] and "Sin citas válidas" not in verificador.peticiones[0]
    # El redactor ya no ve lo descartado.
    assert "Toda la red comprometida" not in redactor.peticiones[0] and "Cámara con Telnet" in redactor.peticiones[0]


def test_sin_veredicto_no_se_da_por_bueno(base, catalogo):
    inst, _, hallazgos, riesgos, acciones = base
    modelos = {"analista_riesgos": Guion([analista(riesgos)]), "verificador": Guion([{"veredictos": []}]),
               "redactor": Guion([{"resumen": "R.", "puntos_clave": [], "controles_citados": []}]),
               "revisor": Guion([{"aprobado": True, "problemas": []}])}
    config = Config.cargar()
    c = cerrar(inst, catalogo, hallazgos, riesgos, acciones, [], modelos, config.cierre, Gasto(5, config.precios))
    assert not c.riesgos_extra and c.verificacion["descartados"][0]["motivo"] == "sin veredicto del verificador"


def test_sin_verificador_configurado_funciona_como_antes(base, catalogo):
    inst, _, hallazgos, riesgos, acciones = base
    modelos = {"analista_riesgos": Guion([analista(riesgos)]),
               "redactor": Guion([{"resumen": "R.", "puntos_clave": [], "controles_citados": []}]),
               "revisor": Guion([{"aprobado": True, "problemas": []}])}
    config = Config.cargar()
    c = cerrar(inst, catalogo, hallazgos, riesgos, acciones, [], modelos, config.cierre, Gasto(5, config.precios))
    assert c.verificacion == {"estado": "no_configurado"} and len(c.riesgos_extra) == 1


def test_informe_quita_los_descartados_y_lo_dice(base, catalogo, tmp_path):
    inst, previos, hallazgos, riesgos, acciones = base
    config = Config.cargar()
    resultado = auditar(inst, catalogo, config, None, previos)
    resultado.informes[0].riesgos = [
        {"titulo": "Cámara con Telnet", "descripcion": "Abierto.", "gravedad": "alta",
         "citas": ["recolector/pc-recepcion/servicios"]},
        {"titulo": "Exagerado", "descripcion": "x", "gravedad": "critica", "citas": ["recolector/pc-recepcion/servicios"]}]
    modelos = {"analista_riesgos": Guion([{"explicaciones": [], "escenarios": []}]),
               "verificador": Guion([{"veredictos": [{"id": "a0", "sostenido": True, "motivo": "ok"},
                                                     {"id": "a1", "sostenido": False, "motivo": "no"}]}]),
               "redactor": Guion([{"resumen": "R.", "puntos_clave": [], "controles_citados": []}]),
               "revisor": Guion([{"aprobado": True, "problemas": []}])}
    resultado.cierre = _cierre_auditoria(tmp_path, "gestoria-demo.es", inst, catalogo, config, previos, resultado,
                                         modelos)
    resultado.guardar(tmp_path / "a.json")
    ag = cargar_para_informe(tmp_path / "a.json")
    texto = generar_informe(DatosInforme("Gestoría", "gestoria-demo.es", catalogo, hallazgos, riesgos, acciones,
                                         agentes=ag))
    assert "Cámara con Telnet" in texto and "**Exagerado**" not in texto
    assert "verificador independiente" in texto and "se han descartado 1" in texto


def test_agentes_yaml_tiene_verificador():
    assert "verificador" in Config.cargar().cierre
