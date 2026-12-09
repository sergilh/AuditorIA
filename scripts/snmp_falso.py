"""Agente SNMP v2c falso para probar la sonda en CI: responde a GetRequest con la comunidad "public"."""

import socket
import sys


def tlv(tipo: int, valor: bytes) -> bytes:
    largo = len(valor)
    cab = bytes([largo]) if largo < 128 else bytes([0x81, largo])
    return bytes([tipo]) + cab + valor


def leer(b: bytes, i: int = 0):
    """Hojas (tipo, valor) en orden, entrando en SEQUENCE y PDU."""
    hojas = []
    while i < len(b):
        tipo, largo = b[i], b[i + 1]
        i += 2
        if largo & 0x80:
            n, largo = largo & 0x7F, 0
            for k in range(n):
                largo = (largo << 8) + b[i + k]
            i += n
        if tipo in (0x30, 0xA0, 0xA2):
            hojas += leer(b[i:i + largo])
        else:
            hojas.append((tipo, b[i:i + largo]))
        i += largo
    return hojas


def oid(texto: str) -> bytes:
    partes = [int(x) for x in texto.split(".")]
    salida = [40 * partes[0] + partes[1]]
    for p in partes[2:]:
        trozo = [p & 0x7F]
        p >>= 7
        while p:
            trozo.insert(0, (p & 0x7F) | 0x80)
            p >>= 7
        salida += trozo
    return bytes(salida)


VALORES = {
    "1.3.6.1.2.1.1.1.0": tlv(0x04, b"HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM JSI24090012"),
    "1.3.6.1.2.1.1.2.0": tlv(0x06, oid("1.3.6.1.4.1.11.2.3.9.1")),
    "1.3.6.1.2.1.1.5.0": tlv(0x04, b"IMPRESORA-OFICINA"),
}


def responder(peticion: bytes) -> bytes | None:
    hojas = leer(peticion)
    if len(hojas) < 5 or hojas[1][1] != b"public":
        return None  # otra comunidad: un agente real no contesta
    pares = b""
    for tipo, valor in hojas[5::2]:
        texto = ".".join(str(x) for x in [valor[0] // 40, valor[0] % 40] + list(valor[1:]))
        pares += tlv(0x30, tlv(0x06, valor) + VALORES.get(texto, b"\x80\x00"))
    pdu = tlv(0xA2, tlv(0x02, hojas[2][1]) + tlv(0x02, b"\x00") + tlv(0x02, b"\x00") + tlv(0x30, pares))
    return tlv(0x30, tlv(0x02, b"\x01") + tlv(0x04, b"public") + pdu)


if __name__ == "__main__":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 161))
    s.settimeout(120)
    while True:
        try:
            datos, origen = s.recvfrom(2048)
        except socket.timeout:
            break
        r = responder(datos)
        if r:
            s.sendto(r, origen)
