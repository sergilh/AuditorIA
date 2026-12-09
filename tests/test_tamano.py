"""Informe según el tamaño: en pequeñas, los controles avanzados (CIS IG2) son mejoras; en medianas cuentan."""

from auditoria.escaneo.orquestador import severidad_para
from auditoria.informe import DatosInforme, generar_informe
from auditoria.modelos import Estado, Hallazgo, Respaldo
from auditoria.perfil import Perfil
from auditoria.riesgos import cargar_escenarios, evaluar_riesgos, plan_de_accion

AVANZADOS = {"ACC-08", "ACC-09", "ACC-10", "ACC-11", "ACC-14", "ACC-15", "RED-16", "PRO-10", "PRO-14", "INC-05", "INC-06"}


def _h(catalogo, cid, estado):
    estado = Estado(estado)
    return Hallazgo(control_id=cid, estado=estado, respaldo=Respaldo.VERIFICADO,
                    severidad=severidad_para(catalogo[cid], estado), resumen=f"resumen de {cid}")


def _informe(catalogo, empleados):
    hallazgos = {"MFA-01": _h(catalogo, "MFA-01", "cumple"), "INC-06": _h(catalogo, "INC-06", "no_cumple"),
                 "PRO-14": _h(catalogo, "PRO-14", "no_cumple")}
    perfil = Perfil(sector="consultoría", empleados=empleados)
    riesgos = evaluar_riesgos(cargar_escenarios(catalogo), catalogo, hallazgos, perfil)
    acciones = plan_de_accion(catalogo, hallazgos, riesgos, basico_primero=not perfil.es_mediana())
    return generar_informe(DatosInforme("P", None, catalogo, hallazgos, riesgos, acciones, perfil=perfil)), acciones


def test_niveles_del_catalogo(catalogo):
    assert {c.id for c in catalogo.values() if c.nivel == "avanzado"} == AVANZADOS
    assert not any(catalogo[c].critico for c in AVANZADOS)


def test_pequena(catalogo):
    texto, acciones = _informe(catalogo, 12)
    assert "pequeña empresa, controles básicos (CIS IG1)" in texto
    assert "### Medidas avanzadas para cuando la empresa crezca" in texto
    assert "| INC-06 · Registros centralizados y vigilados | 🔴 No cumple | resumen de INC-06 |" in texto
    # Los avanzados no cuentan en el resumen: se evalúan 1 de los básicos (MFA-01) y 1 cumple.
    assert "Se han evaluado 1 de" in texto and "1 cumplen, 0 parcialmente y 0 no cumplen" in texto
    assert all(a.plazo_dias == 180 for a in acciones if a.control_id in AVANZADOS)
    assert "unas 12 personas" in texto
    assert "INC-06 · Registros centralizados y vigilados (avanzado, CIS IG2)" in texto


def test_mediana(catalogo):
    texto, acciones = _informe(catalogo, 80)
    assert "empresa mediana, controles básicos y avanzados (CIS IG1 e IG2)" in texto
    assert "Medidas avanzadas para cuando la empresa crezca" not in texto
    assert "Se han evaluado 3 de" in texto and "2 no cumplen" in texto
    assert any(a.control_id == "PRO-14" and a.plazo_dias < 180 for a in acciones) or \
        all(a.plazo_dias <= 180 for a in acciones)
    assert "| Avanzado (IG2): empresa mediana | 11 | Con carencias (9 sin evaluar) |" in texto
