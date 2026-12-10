from auditoria.cli import main
from auditoria.entrevista.entrevistador import Entrevistador, Sesion, controles_de_entrevista, por_importancia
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
    """Una elección por tema y, si cuenta algo (1, 2 o 3), el detalle opcional."""
    return [opcion] + (["respuesta 0"] if opcion in ("1", "2", "3") else [])


def test_todas_las_preguntas_y_eleccion(catalogo):
    controles = por_importancia(controles_de_entrevista(catalogo, ["copias"]))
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
        if opcion in ("1", "2", "3"):
            assert "respuesta 0" in h.resumen
    # Las preguntas guía se enseñan, en el mismo mensaje que las opciones: una sola pregunta por tema.
    for c in controles:
        mensaje = next(s for s in salida if c.criterios.cumple in s)
        assert all(p in mensaje for p in c.preguntas) and "Escribe el número" in mensaje


def test_detalle_opcional_con_intro(catalogo):
    control = por_importancia(controles_de_entrevista(catalogo, ["mfa"]))[0]
    sesion, _ = correr(catalogo, ["3", "", "salir"], ["mfa"])
    h = sesion.hallazgos()[0]
    assert h.control_id == control.id and h.estado == Estado.NO_CUMPLE and "sin detalles" in h.resumen


def test_no_se_pregunta_lo_ya_comprobado_ni_lo_que_no_aplica(tmp_path, monkeypatch, capsys, catalogo):
    """Lo verificado por la herramienta se salta; lo declarado o sin datos se sigue preguntando."""
    import json

    from auditoria.modelos import Hallazgo, Severidad

    controles = controles_de_entrevista(catalogo, ["mfa"])
    verificado, declarado = controles[0], controles[1]
    hallazgos = [Hallazgo(control_id=verificado.id, estado=Estado.NO_CUMPLE, respaldo=Respaldo.VERIFICADO,
                          severidad=Severidad.ALTA, resumen="comprobado"),
                 Hallazgo(control_id=declarado.id, estado=Estado.CUMPLE, respaldo=Respaldo.DECLARADO,
                          severidad=Severidad.ALTA, resumen="solo dicho")]
    (tmp_path / "pyme.es.recolector.json").write_text(json.dumps([h.model_dump(mode="json") for h in hallazgos]))
    respuestas = iter(["0"] * 50)

    def entrada(_):
        return next(respuestas)

    monkeypatch.setattr("builtins.input", entrada)
    assert main(["entrevistar", "--sesion", str(tmp_path / "pyme.es.sesion.json"), "--sin-ia", "--areas", "mfa"]) == 0
    salida = capsys.readouterr().out
    assert f": {verificado.titulo}" not in salida
    assert f": {declarado.titulo}" in salida
    assert "Solo se pregunta lo que la herramienta no ha podido comprobar" in salida
    # Con --todas se pregunta también lo comprobado.
    respuestas = iter(["0"] * 50)
    (tmp_path / "pyme.es.sesion.json").unlink()
    assert main(["entrevistar", "--sesion", str(tmp_path / "pyme.es.sesion.json"), "--sin-ia", "--areas", "mfa",
                 "--todas"]) == 0
    assert f": {verificado.titulo}" in capsys.readouterr().out


def test_opcion_invalida_se_vuelve_a_preguntar(catalogo):
    """«exit» o «quizá» en la elección no se guardan como respuesta: se vuelve a pedir el número."""
    control = controles_de_entrevista(catalogo, ["mfa"])[0]
    sesion, salida = correr(catalogo, ["quizá", "3", "", "salir"], ["mfa"])
    assert sesion.hallazgos()[0].estado == Estado.NO_CUMPLE
    assert any("Escribe solo el número" in s for s in salida)


def test_exit_tambien_sale(catalogo):
    sesion, salida = correr(catalogo, ["exit"], ["mfa"])
    assert sesion.hallazgos() == [] and any("Guardado" in s for s in salida)


def test_ningun_tema_supera_el_limite_de_turnos(catalogo):
    for area in {c.area for c in controles_de_entrevista(catalogo)}:
        controles = por_importancia(controles_de_entrevista(catalogo, [area]))
        respuestas = [r for c in controles for r in respuestas_para(c, "2")]
        sesion, _ = correr(catalogo, respuestas, [area])
        for c in controles:
            assert sesion.controles[c.id]["hallazgo"]["estado"] == "parcial", c.id


def test_cli_sin_ia(tmp_path, monkeypatch, capsys):
    respuestas = iter(["2", "todos con MFA", "salir"])
    monkeypatch.setattr("builtins.input", lambda _: next(respuestas))
    ruta = tmp_path / "s" / "p.sesion.json"
    assert main(["entrevistar", "--sesion", str(ruta), "--sin-ia", "--areas", "mfa"]) == 0
    assert ruta.exists()
    assert "modo sin IA" in capsys.readouterr().out
