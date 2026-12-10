from auditoria.cli import main
from auditoria.entrevista.entrevistador import Entrevistador, Sesion, controles_de_entrevista
from auditoria.entrevista.sin_ia import AVISO_SIN_IA, ModeloSinIA
from auditoria.modelos import Estado, Respaldo


def correr(catalogo, respuestas, areas):
    entradas = iter(respuestas)
    salida = []
    sesion = Sesion(empresa="Pyme")
    Entrevistador(catalogo, ModeloSinIA(), preguntar=lambda _: next(entradas), mostrar=salida.append,
                  aviso=AVISO_SIN_IA).entrevistar(sesion, areas)
    return sesion, salida


def respuestas_para(control, opcion):
    n = min(len(control.preguntas), 3)
    return [f"respuesta {i}" for i in range(n)] + [opcion]


def test_todas_las_preguntas_y_eleccion(catalogo):
    controles = controles_de_entrevista(catalogo, ["copias"])
    opciones = (["3", "1", "4", "0", "2"] * 3)[:len(controles)]
    respuestas = [r for c, o in zip(controles, opciones) for r in respuestas_para(c, o)]
    sesion, salida = correr(catalogo, respuestas, ["copias"])
    assert salida[0] == AVISO_SIN_IA
    hallazgos = {h.control_id: h for h in sesion.hallazgos()}
    esperado = {"3": Estado.NO_CUMPLE, "1": Estado.CUMPLE, "4": Estado.NO_APLICA, "0": Estado.NO_EVALUADO,
                "2": Estado.PARCIAL}
    for control, opcion in zip(controles, opciones):
        h = hallazgos[control.id]
        assert h.respaldo == Respaldo.DECLARADO
        if opcion == "1" and control.critico:
            assert h.estado == Estado.PARCIAL  # la regla de críticos también se aplica sin IA
        else:
            assert h.estado == esperado[opcion]
        assert "respuesta 0" in h.resumen
    assert any(c.preguntas[0] in s for c in controles for s in salida)


def test_opcion_invalida_se_vuelve_a_preguntar(catalogo):
    """«exit» o «quizá» en la elección no se guardan como respuesta: se vuelve a pedir el número."""
    control = controles_de_entrevista(catalogo, ["mfa"])[0]
    sesion, salida = correr(catalogo, respuestas_para(control, "quizá") + ["3", "salir"], ["mfa"])
    assert sesion.hallazgos()[0].estado == Estado.NO_CUMPLE
    assert any("Escribe solo el número" in s for s in salida)


def test_exit_tambien_sale(catalogo):
    sesion, salida = correr(catalogo, ["exit"], ["mfa"])
    assert sesion.hallazgos() == [] and any("Guardado" in s for s in salida)


def test_ningun_tema_supera_el_limite_de_turnos(catalogo):
    for area in {c.area for c in controles_de_entrevista(catalogo)}:
        controles = controles_de_entrevista(catalogo, [area])
        respuestas = [r for c in controles for r in respuestas_para(c, "2")]
        sesion, _ = correr(catalogo, respuestas, [area])
        for c in controles:
            assert sesion.controles[c.id]["hallazgo"]["estado"] == "parcial", c.id


def test_cli_sin_ia(tmp_path, monkeypatch, capsys):
    respuestas = iter(["sí, todos", "todos", "2", "salir"])
    monkeypatch.setattr("builtins.input", lambda _: next(respuestas))
    ruta = tmp_path / "s" / "p.sesion.json"
    assert main(["entrevistar", "--sesion", str(ruta), "--sin-ia", "--areas", "mfa"]) == 0
    assert ruta.exists()
    assert "modo sin IA" in capsys.readouterr().out
