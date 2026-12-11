import io
import urllib.error

import pytest

from auditoria.conectores import google


def _http(codigo):
    return urllib.error.HTTPError("https://admin.googleapis.com/x", codigo, "err", {},
                                  io.BytesIO(b'{"error": {"message": "x"}}'))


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
    llamadas, esperas = [], []

    def fake_urlopen(peticion, timeout):
        llamadas.append(peticion)
        valor = secuencia.pop(0)
        if isinstance(valor, Exception):
            raise valor
        return _Respuesta(valor)

    monkeypatch.setattr(google.urllib.request, "urlopen", fake_urlopen)
    cli = google.ClienteGoogleReal("clave.json", "admin@x.es", reintentos=2, esperar=esperas.append)
    cli._tokens = {"admin@x.es": "t"}
    return cli, llamadas, esperas


URL = "https://admin.googleapis.com/admin/directory/v1/users"


def test_limite_se_reintenta(monkeypatch):
    cli, llamadas, esperas = _cliente(monkeypatch, [_http(429), b'{"users": []}'])
    assert cli.obtener(URL) == {"users": []}
    assert len(llamadas) == 2 and esperas == [1.0]


def test_permisos_no_se_reintentan(monkeypatch):
    cli, llamadas, esperas = _cliente(monkeypatch, [_http(403)])
    with pytest.raises(google.ErrorGoogle) as info:
        cli.obtener(URL)
    assert info.value.estado == 403
    assert len(llamadas) == 1 and esperas == []


def test_corte_de_red_agota_reintentos(monkeypatch):
    fallo = urllib.error.URLError("corte")
    cli, llamadas, esperas = _cliente(monkeypatch, [fallo, fallo, fallo])
    with pytest.raises(google.ErrorGoogle):
        cli.obtener(URL)
    assert len(llamadas) == 3 and esperas == [1.0, 2.0]
