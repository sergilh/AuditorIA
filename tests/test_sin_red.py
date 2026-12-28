"""Las pruebas no pueden salir a internet: el CI nunca consulta ni escanea sistemas de terceros."""
import socket
import urllib.request

import pytest


def test_http_a_internet_bloqueado():
    with pytest.raises(OSError):
        urllib.request.urlopen("https://example.com", timeout=3)  # noqa: S310


def test_dns_a_internet_bloqueado():
    with pytest.raises(OSError):
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("192.0.2.1", 53))
    with pytest.raises(OSError):
        socket.getaddrinfo("example.com", 443)
