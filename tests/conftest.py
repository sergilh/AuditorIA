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


@pytest.fixture
def alta_firmada():
    """Registra en la carpeta un cliente con la autorización firmada (necesaria para los conectores reales)."""
    from auditoria.entrevista.entrevistador import Sesion
    from auditoria.perfil import Autorizacion, Perfil

    def registrar(carpeta, dominio="pyme.es"):
        sesion = Sesion.abrir(carpeta / f"{dominio}.sesion.json", "Pyme")
        sesion.perfil = Perfil(empleados=8, autorizacion=Autorizacion(
            firmada=True, firmante="Ana", fecha="2026-12-01", alcance=dominio)).model_dump()
        sesion.guardar()

    return registrar


@pytest.fixture(autouse=True)
def _sin_red(monkeypatch):
    """Las pruebas no salen a internet (ni DNS ni HTTP): solo se permite la propia máquina.

    Si una prueba olvida sustituir una fuente real (RDAP, crt.sh, InternetDB...), falla en vez de consultar
    servicios de terceros desde el CI."""
    import ipaddress
    import socket

    for variable in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(variable, raising=False)

    def _local(host) -> bool:
        if host in (None, "", "localhost", "testserver"):
            return True
        try:
            return ipaddress.ip_address(str(host).split("%")[0]).is_loopback
        except ValueError:
            return False

    original_connect = socket.socket.connect
    original_getaddrinfo = socket.getaddrinfo

    def connect(self, direccion, *args, **kwargs):
        if isinstance(direccion, tuple) and not _local(direccion[0]):
            raise OSError(f"Prueba sin red: conexión a {direccion[0]} bloqueada")
        return original_connect(self, direccion, *args, **kwargs)

    def getaddrinfo(host, *args, **kwargs):
        if not _local(host.decode() if isinstance(host, bytes) else host):
            raise socket.gaierror(f"Prueba sin red: no se resuelve {host}")
        return original_getaddrinfo(host, *args, **kwargs)

    original_sendto = socket.socket.sendto

    def sendto(self, datos, *args):
        direccion = args[-1]
        if isinstance(direccion, tuple) and not _local(direccion[0]):
            raise OSError(f"Prueba sin red: envío a {direccion[0]} bloqueado")
        return original_sendto(self, datos, *args)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "sendto", sendto)
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
