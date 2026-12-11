import io
import urllib.error

import pytest

from auditoria.conectores import graph


def _http(codigo, cabeceras=None):
    return urllib.error.HTTPError("https://graph.microsoft.com/v1.0/x", codigo, "err", cabeceras or {},
                                  io.BytesIO(b'{"error": {"message": "limite"}}'))


class _Respuesta:
    def __init__(self, datos):
        self._datos = datos

    def read(self):
        return self._datos

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _cliente(monkeypatch, secuencia):
    """secuencia: lista de excepciones o bytes; cada llamada consume un elemento."""
    llamadas = []
    esperas = []

    def fake_urlopen(peticion, timeout):
        llamadas.append(peticion)
        valor = secuencia.pop(0)
        if isinstance(valor, Exception):
            raise valor
        return _Respuesta(valor)

    monkeypatch.setattr(graph.urllib.request, "urlopen", fake_urlopen)
    cli = graph.ClienteGraphReal("t", "c", "s", reintentos=2, esperar=esperas.append)
    cli._token = "x"
    return cli, llamadas, esperas


def test_limite_de_uso_se_reintenta_y_respeta_retry_after(monkeypatch):
    cli, llamadas, esperas = _cliente(monkeypatch, [_http(429, {"Retry-After": "7"}), b'{"ok": 1}'])
    assert cli.obtener("/users") == {"ok": 1}
    assert len(llamadas) == 2
    assert esperas == [7.0]


def test_error_del_servidor_se_reintenta_con_espera_creciente(monkeypatch):
    cli, llamadas, esperas = _cliente(monkeypatch, [_http(503), _http(503), b"{}"])
    assert cli.obtener("/users") == {}
    assert len(llamadas) == 3
    assert esperas == [1.0, 2.0]


def test_permisos_no_se_reintentan(monkeypatch):
    cli, llamadas, esperas = _cliente(monkeypatch, [_http(403)])
    with pytest.raises(graph.ErrorGraph) as info:
        cli.obtener("/users")
    assert info.value.estado == 403
    assert len(llamadas) == 1 and esperas == []


def test_corte_de_red_se_reintenta_y_luego_falla(monkeypatch):
    fallo = urllib.error.URLError("corte")
    cli, llamadas, esperas = _cliente(monkeypatch, [fallo, fallo, fallo])
    with pytest.raises(graph.ErrorGraph):
        cli.obtener("/users")
    assert len(llamadas) == 3 and len(esperas) == 2


def test_retry_after_se_limita(monkeypatch):
    cli, _, esperas = _cliente(monkeypatch, [_http(429, {"Retry-After": "9999"}), b"{}"])
    cli.obtener("/users")
    assert esperas == [graph.ESPERA_MAXIMA]
