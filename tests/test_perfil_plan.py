from auditoria import cli
from auditoria.escaneo.orquestador import severidad_para
from auditoria.informe import DatosInforme, generar_informe, puntuacion, semaforo
from auditoria.modelos import Estado, Hallazgo, Respaldo
from auditoria.perfil import Autorizacion, Perfil, preguntar_perfil
from auditoria.riesgos import cargar_escenarios, evaluar_riesgos, plan_de_accion


def h(catalogo, cid, estado, respaldo=Respaldo.VERIFICADO):
    estado = Estado(estado)
    return Hallazgo(control_id=cid, estado=estado, respaldo=respaldo, severidad=severidad_para(catalogo[cid], estado),
                    resumen="r")


def test_puntuacion_del_diseno_criticos_pesan_el_triple(catalogo):
    controles = [catalogo["MFA-01"], catalogo["CON-03"]]  # crítico y normal
    # crítico cumple (2×3) + normal no cumple (0×1) = 6 de 8
    assert puntuacion(controles, {"MFA-01": h(catalogo, "MFA-01", "cumple"),
                                  "CON-03": h(catalogo, "CON-03", "no_cumple")})[0] == 75
    # crítico parcial (1×3) + normal cumple (2×1) = 5 de 8
    assert puntuacion(controles, {"MFA-01": h(catalogo, "MFA-01", "parcial"),
                                  "CON-03": h(catalogo, "CON-03", "cumple")})[0] == 62
    assert semaforo(None).startswith("⚪") and semaforo(80).startswith("🟢") and semaforo(49).startswith("🔴")


def test_informe_sin_nota_global_y_con_semaforo_por_funcion(catalogo):
    esc = cargar_escenarios(catalogo)
    hallazgos = {"MFA-01": h(catalogo, "MFA-01", "no_cumple")}
    riesgos = evaluar_riesgos(esc, catalogo, hallazgos)
    texto = generar_informe(DatosInforme("P", None, catalogo, hallazgos, riesgos, plan_de_accion(catalogo, hallazgos,
                                                                                                    riesgos)))
    assert "/100" not in texto and "Nivel general" not in texto
    assert "| Proteger (PR) | 🔴 deficiente |" in texto
    assert "Controles críticos sin cumplir del todo o sin comprobar" in texto and "MFA en el correo" in texto
    assert "Falta la entrevista" in texto


def test_perfil_ajusta_impacto_y_probabilidad(catalogo):
    esc = cargar_escenarios(catalogo)
    sin = {r.escenario.id: r for r in evaluar_riesgos(esc, catalogo, {})}
    con = {r.escenario.id: r for r in evaluar_riesgos(esc, catalogo, {}, Perfil(factores={
        "datos_sensibles": True, "teletrabajo": True, "pagos_frecuentes": True}))}
    assert con["R09"].impacto == sin["R09"].impacto + 1
    assert con["R12"].probabilidad == min(5, sin["R12"].probabilidad + 1)
    assert con["R02"].impacto == 5 and "Ajustado por el perfil" in con["R02"].justificacion
    assert con["R01"].impacto == 5  # sin ajustes, no pasa de 5


def test_plan_con_esfuerzo_coste_y_orden_por_reduccion(catalogo):
    esc = cargar_escenarios(catalogo)
    hallazgos = {cid: h(catalogo, cid, "no_cumple") for cid in ("MFA-01", "COP-01", "DNS-03", "PAR-03", "RED-01")}
    riesgos = evaluar_riesgos(esc, catalogo, hallazgos)
    acciones = plan_de_accion(catalogo, hallazgos, riesgos)
    por = {a.control_id: a for a in acciones}
    assert por["MFA-01"].esfuerzo == "bajo" and "0 €" in por["MFA-01"].coste
    assert por["PAR-03"].esfuerzo == "alto" and "€" in por["PAR-03"].coste
    assert por["MFA-01"].reduccion > por["DNS-03"].reduccion > 0 or por["DNS-03"].reduccion == 0
    treinta = [a for a in acciones if a.plazo_dias == 30]
    claves = [a.reduccion / (1 + {"bajo": 0, "medio": 1, "alto": 2}[a.esfuerzo]) for a in treinta]
    assert claves == sorted(claves, reverse=True)
    assert all(c.coste_orientativo != "A valorar" for c in catalogo.values())


def test_alta_guiada():
    respuestas = iter(["Asesoría", "12", "Google Workspace", "s", "quizá", "n", "n", "s", "n", "s",
                       "Ana Pérez", "Gerente", "2026-12-01", ""])
    salida = []
    perfil = preguntar_perfil(lambda _: next(respuestas), salida.append, "asesoria.es")
    assert perfil.sector == "Asesoría" and perfil.empleados == 12
    assert perfil.factores == {"datos_sensibles": True, "venta_online": False, "pagos_frecuentes": False,
                               "teletrabajo": True, "proveedor_nis2": False}
    assert "Responde s o n." in salida
    assert perfil.autorizacion.firmada and perfil.autorizacion.firmante == "Ana Pérez"
    assert "asesoria.es" in perfil.autorizacion.alcance


def test_m365_real_exige_autorizacion(monkeypatch, tmp_path):
    from auditoria.entrevista.entrevistador import Sesion

    sesion = Sesion(empresa="P", ruta=tmp_path / "s.json", perfil=Perfil(autorizacion=Autorizacion()).model_dump())
    sesion.guardar()
    monkeypatch.setattr(cli, "ResolutorDNS", lambda: None)
    codigo = cli.main(["diagnosticar", "pyme.es", "--sesion", str(tmp_path / "s.json"), "--carpeta", str(tmp_path),
                       "--m365-tenant", "pyme.onmicrosoft.com", "--sin-ia"])
    assert codigo == 2


def test_cli_alta(monkeypatch, tmp_path):
    respuestas = iter(["Taller", "5", "M365", "n", "n", "n", "n", "n", "n"])
    monkeypatch.setattr("builtins.input", lambda _: next(respuestas))
    ruta = tmp_path / "c.sesion.json"
    assert cli.main(["alta", "--sesion", str(ruta), "--empresa", "Taller SL"]) == 0
    assert '"sector": "Taller"' in ruta.read_text(encoding="utf-8")


def test_salir_en_el_alta_cancela_sin_guardar(monkeypatch, tmp_path):
    from auditoria import cli

    respuestas = iter(["salir"])
    monkeypatch.setattr("builtins.input", lambda _: next(respuestas))
    assert cli.main(["alta", "--sesion", str(tmp_path / "s.json"), "--empresa", "P"]) == 1
    assert not (tmp_path / "s.json").exists()


def test_plan_con_controles_que_no_aplican(catalogo):
    from auditoria.modelos import Estado, Hallazgo, Respaldo
    from auditoria.riesgos import cargar_escenarios, evaluar_riesgos, plan_de_accion

    hallazgos = {"MFA-03": Hallazgo(control_id="MFA-03", estado=Estado.NO_APLICA, respaldo=Respaldo.DECLARADO,
                                    severidad="baja", resumen="Sin acceso remoto"),
                 "COP-03": Hallazgo(control_id="COP-03", estado=Estado.NO_CUMPLE, respaldo=Respaldo.DECLARADO,
                                    severidad="alta", resumen="Nunca")}
    riesgos = evaluar_riesgos(cargar_escenarios(catalogo), catalogo, hallazgos)
    acciones = plan_de_accion(catalogo, hallazgos, riesgos)
    assert [a.control_id for a in acciones if a.control_id in hallazgos] == ["COP-03"]
