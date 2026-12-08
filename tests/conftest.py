import pytest

from auditoria.catalogo import cargar_catalogo


class ResolutorFalso:
    """Zona DNS en memoria: {(nombre, tipo): [valores]}."""

    def __init__(self, zona: dict[tuple[str, str], list[str]]):
        self.zona = zona

    def txt(self, nombre):
        return list(self.zona.get((nombre, "TXT"), []))

    def registros(self, nombre, tipo):
        return list(self.zona.get((nombre, tipo), []))


@pytest.fixture
def falso():
    return ResolutorFalso


@pytest.fixture(scope="session")
def catalogo():
    return cargar_catalogo()
