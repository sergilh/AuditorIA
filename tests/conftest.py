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


@pytest.fixture(autouse=True)
def _sin_contrasena_de_datos(monkeypatch):
    """Las pruebas no heredan la contraseña de datos del equipo; las de cifrado la ponen ellas."""
    monkeypatch.delenv("AUDITORIA_CLAVE_DATOS", raising=False)
