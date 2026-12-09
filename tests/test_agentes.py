import json
from dataclasses import dataclass, field

import pytest

from auditoria.agentes.coordinador import auditar
from auditoria.agentes.motor import NOTA_IA, Agente, Config, Gasto
from auditoria.cli import main
from auditoria.entrevista.modelo import ErrorModeloFatal
from auditoria.instantanea import Instantanea
from auditoria.modelos import Estado
from auditoria.recolector.importar import ficheros_demo, importar
from auditoria.recolector.reglas import evaluar_recolector


@dataclass
class Bloque:
    type: str
    text: str = ""
    id: str = ""
    name: str = ""
    input: dict = field(default_factory=dict)


@dataclass
class Uso:
    input_tokens: int = 2000
    output_tokens: int = 500
    cache_creation_input_tokens: int = 0
    cache_read_input_tokens: int = 0


@dataclass
class Respuesta:
    content: list
    stop_reason: str = "tool_use"
    usage: Uso = field(default_factory=Uso)


def herramienta(nombre, entrada=None, ident="t1"):
    return Respuesta([Bloque("tool_use", id=ident, name=nombre, input=entrada or {})])


class ModeloGuion:
    """Devuelve respuestas preparadas por agente; registra lo que recibe."""

    def __init__(self, guiones):
        self.guiones = {k: list(v) for k, v in guiones.items()}
        self.llamadas = []

    def paso(self, cfg, sistema, mensajes, herramientas):
        agente = next(a for a in self.guiones if f"«{a}»" in sistema)
        self.llamadas.append((agente, mensajes[-1]))
        guion = self.guiones[agente]
        return guion.pop(0) if guion else Respuesta([Bloque("text", text="...")], "end_turn")


@pytest.fixture
def demo():
    inst = Instantanea(dominio="gestoria-demo.es")
    importar(inst, ficheros_demo(), demostracion=True)
    return inst


@pytest.fixture
def config():
    return Config.cargar()


def informe_equipos(citas):
    return {"hallazgos": [
        {"control_id": "PRO-03", "estado": "parcial", "resumen": "Un portátil sin cifrar.",
         "detalles": ["PORTATIL-COMERCIAL sin BitLocker."], "citas": citas},
        {"control_id": "PRO-06", "estado": "sin_datos", "resumen": "", "detalles": [], "citas": []}],
        "riesgos": [{"titulo": "Robo de portátil", "descripcion": "Datos legibles.", "gravedad": "alta",
                     "citas": citas}],
        "peticiones": [{"control_id": "PRO-06", "que_falta": "Directiva de macros de Office."}]}


def test_config_por_defecto(config):
    assert set(config.agentes) == {"identidad", "equipos", "parches", "red", "correo", "exposicion", "copias",
                                   "datos", "gobierno", "ia"}
    assert config.agentes["equipos"].modelo == "claude-haiku-5-5" and config.presupuesto > 0


def test_agente_lee_corrige_y_entrega(demo, catalogo, config):
    buena = "recolector/portatil-comercial/proteccion"
    modelo = ModeloGuion({"Equipos": [
        herramienta("listar_evidencias"),
        herramienta("leer_evidencia", {"id": buena}),
        herramienta("leer_evidencia", {"id": "recolector/servidor/directorio"}),  # de otra área: error
        herramienta("entregar_informe", informe_equipos(["inventada/1"])),  # cita inválida: se rechaza
        herramienta("entregar_informe", informe_equipos([buena])),
    ]})
    gasto = Gasto(config.presupuesto, config.precios)
    inf = Agente("equipos", demo, catalogo, [], config.agentes["equipos"], modelo, gasto).ejecutar()
    assert inf.estado == "ok" and inf.pasos == 5
    [h] = inf.hallazgos
    assert h.control_id == "PRO-03" and h.estado == Estado.PARCIAL and h.evidencia["citas"] == [buena]
    assert NOTA_IA in h.detalles
    assert inf.peticiones[0]["control_id"] == "PRO-06" and inf.riesgos[0]["gravedad"] == "alta"
    assert inf.coste > 0 and gasto.total == pytest.approx(inf.coste)
    # El modelo recibió el error de la evidencia ajena y el de la cita inventada.
    resultados = [m["content"] for _, m in modelo.llamadas if isinstance(m["content"], list)]
    assert any(r[0].get("is_error") and "No existe" in r[0]["content"] for r in resultados)
    assert any(r[0].get("is_error") and "inventada/1" in r[0]["content"] for r in resultados)


def test_resultados_previos_sin_nombres_reales(demo, catalogo, config):
    previos = evaluar_recolector(demo, catalogo)
    assert "laura.antigua" in " ".join(h.detalles[0] for h in previos if h.control_id == "ACC-02")
    agente = Agente("identidad", demo, catalogo, previos, config.agentes["identidad"], None,
                    Gasto(1, config.precios))
    texto, error = agente._ejecutar("resultados_previos", {})
    assert not error and "ACC-02" in texto and "laura.antigua" not in texto and "usuario-" in texto


def test_sin_informe_se_queda_con_lo_automatico(demo, catalogo, config):
    previos = evaluar_recolector(demo, catalogo)
    modelo = ModeloGuion({"Equipos": [Respuesta([Bloque("text", text="Hola")], "end_turn")]})
    inf = Agente("equipos", demo, catalogo, previos, config.agentes["equipos"], modelo,
                 Gasto(5, config.precios)).ejecutar()
    assert inf.estado == "incompleto"
    assert {h.control_id for h in inf.hallazgos} >= {"PRO-01", "PRO-03"}


def test_presupuesto_agotado(demo, catalogo, config):
    gasto = Gasto(0.0, config.precios)
    inf = Agente("equipos", demo, catalogo, [], config.agentes["equipos"], ModeloGuion({"Equipos": []}),
                 gasto).ejecutar()
    assert inf.estado == "presupuesto" and inf.pasos == 0


def test_error_fatal_se_propaga(demo, catalogo, config):
    class Roto:
        def paso(self, *a):
            raise ErrorModeloFatal("sin clave")

    with pytest.raises(ErrorModeloFatal):
        auditar(demo, catalogo, config, Roto(), agentes=["equipos"])


def test_coordinador_sin_ia(demo, catalogo, config):
    previos = evaluar_recolector(demo, catalogo)
    res = auditar(demo, catalogo, config, None, previos)
    assert len(res.informes) == 10 and res.coste == 0
    assert {i.estado for i in res.informes} == {"sin_ia"}
    assert len(res.hallazgos()) == len(previos)


def test_agente_sin_evidencias_no_gasta(demo, catalogo, config):
    modelo = ModeloGuion({"Correo y dominio": []})
    res = auditar(demo, catalogo, config, modelo, agentes=["correo"])
    assert res.informes[0].estado == "sin_evidencias" and modelo.llamadas == []


def test_cli_auditar_sin_ia_e_informe(tmp_path):
    assert main(["recolector", "gestoria-demo.es", "--demo", "--carpeta", str(tmp_path)]) == 0
    assert main(["auditar", "gestoria-demo.es", "--carpeta", str(tmp_path), "--sin-ia"]) == 0
    datos = json.loads((tmp_path / "gestoria-demo.es.agentes.json").read_text(encoding="utf-8"))
    assert len(datos["agentes"]) == 10
    assert main(["informe", "--agentes", str(tmp_path / "gestoria-demo.es.auditoria.json"),
                 "--dominio", "gestoria-demo.es", "--salida", str(tmp_path / "i.md")]) == 0
    assert main(["auditar", "gestoria-demo.es", "--carpeta", str(tmp_path), "--sin-ia",
                 "--agentes", "inventado"]) == 2
