from auditoria.informe import cobertura
from auditoria.modelos import Estado


class _C:
    def __init__(self, id):
        self.id = id


def test_cobertura_cuenta_aplicables_y_lista_sin_evaluar():
    controles = [_C("A"), _C("B"), _C("C"), _C("D")]
    estado = {"A": Estado.CUMPLE, "B": Estado.NO_EVALUADO, "C": Estado.NO_APLICA}
    r = cobertura(controles, estado)
    assert r["aplicables"] == 3          # C no aplica; D sin entrada cuenta como sin evaluar
    assert r["evaluados"] == 1
    assert r["sin_evaluar"] == ["B", "D"]
    assert r["porcentaje"] == 33


def test_cobertura_completa():
    controles = [_C("A")]
    r = cobertura(controles, {"A": Estado.NO_CUMPLE})
    assert r == {"aplicables": 1, "evaluados": 1, "porcentaje": 100, "sin_evaluar": []}
