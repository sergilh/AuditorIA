"""Si una fuente no puede evaluar un control, otra que sí lo cubre lo sustituye (vía alternativa)."""
from auditoria.informe import combinar_hallazgos
from auditoria.modelos import Estado, Hallazgo, Metodo, Respaldo, Severidad


class _Control:
    def __init__(self, id):
        self.id = id


def _h(id, estado, respaldo=Respaldo.DECLARADO, fuente=""):
    return Hallazgo(control_id=id, estado=estado, respaldo=respaldo, severidad=Severidad.ALTA,
                    resumen=fuente)


def test_fuente_principal_sin_datos_cede_a_la_alternativa():
    catalogo = {"PRO-01": _Control("PRO-01")}
    principal = [_h("PRO-01", Estado.NO_EVALUADO, fuente="graph")]
    alternativa = [_h("PRO-01", Estado.CUMPLE, Respaldo.VERIFICADO, fuente="recolector")]
    r = combinar_hallazgos(catalogo, principal, alternativa)
    assert r["PRO-01"].estado == Estado.CUMPLE
    assert r["PRO-01"].resumen == "recolector"


def test_alternativa_sin_datos_no_borra_lo_evaluado():
    catalogo = {"PRO-01": _Control("PRO-01")}
    principal = [_h("PRO-01", Estado.CUMPLE, Respaldo.VERIFICADO, fuente="graph")]
    alternativa = [_h("PRO-01", Estado.NO_EVALUADO, fuente="recolector")]
    r = combinar_hallazgos(catalogo, principal, alternativa)
    assert r["PRO-01"].estado == Estado.CUMPLE
