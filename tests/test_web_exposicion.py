import pytest

from auditoria.escaneo import exposicion, web
from auditoria.escaneo.contexto import Certificado, Contexto, ErrorFuente, RespuestaHTTP
from auditoria.escaneo.orquestador import escanear_dominio
from auditoria.modelos import Estado

D = "empresa.es"

CABECERAS_BUENAS = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-content-type-options": "nosniff",
    "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    "referrer-policy": "strict-origin-when-cross-origin",
}


class WebFalsa:
    """{url: RespuestaHTTP o None (sin conexión)}, {host: Certificado}."""

    def __init__(self, paginas, certificados=None):
        self.paginas = paginas
        self.certificados = certificados or {}

    def obtener(self, url):
        r = self.paginas.get(url)
        if r is None:
            raise ErrorFuente(f"sin conexión con {url}")
        return r

    def certificado(self, host):
        return self.certificados.get(host, Certificado(valido=True, dias_restantes=80, emisor="Let's Encrypt"))


class CTFalsa:
    def __init__(self, nombres):
        self._nombres = nombres
        self.llamadas = 0

    def nombres(self, dominio):
        self.llamadas += 1
        return self._nombres


def ctx_web(paginas, certificados=None, falso=None):
    return Contexto(resolutor=falso({}) if falso else None, web=WebFalsa(paginas, certificados))


# ---------- HTTPS

def test_https_con_redireccion(falso):
    ctx = ctx_web({f"https://{D}/": RespuestaHTTP(200, {}),
                   f"http://{D}/": RespuestaHTTP(301, {"location": f"https://{D}/"})}, falso=falso)
    assert web.comprobar_https(ctx, D).estado == Estado.CUMPLE


def test_https_sin_redireccion(falso):
    ctx = ctx_web({f"https://{D}/": RespuestaHTTP(200, {}), f"http://{D}/": RespuestaHTTP(200, {})}, falso=falso)
    assert web.comprobar_https(ctx, D).estado == Estado.PARCIAL


def test_https_en_www(falso):
    ctx = ctx_web({f"https://www.{D}/": RespuestaHTTP(200, {}),
                   f"http://www.{D}/": RespuestaHTTP(301, {"location": f"https://www.{D}/"})}, falso=falso)
    res = web.comprobar_https(ctx, D)
    assert res.estado == Estado.CUMPLE
    assert res.evidencia["host"] == f"www.{D}"


def test_solo_http(falso):
    ctx = ctx_web({f"http://{D}/": RespuestaHTTP(200, {})}, falso=falso)
    assert web.comprobar_https(ctx, D).estado == Estado.NO_CUMPLE


def test_sin_web(falso):
    ctx = ctx_web({}, falso=falso)
    assert web.comprobar_https(ctx, D).estado == Estado.NO_APLICA
    assert web.comprobar_certificado(ctx, D).estado == Estado.NO_APLICA


def test_sin_cliente_web_lanza_error(falso):
    with pytest.raises(ErrorFuente):
        web.comprobar_certificado(Contexto(falso({})), D)


# ---------- certificado

@pytest.mark.parametrize("cert,estado", [
    (Certificado(valido=True, dias_restantes=60), Estado.CUMPLE),
    (Certificado(valido=True, dias_restantes=5), Estado.PARCIAL),
    (Certificado(valido=False, error="certificate has expired"), Estado.NO_CUMPLE),
])
def test_certificado(falso, cert, estado):
    ctx = ctx_web({f"https://{D}/": RespuestaHTTP(200, {})}, {D: cert}, falso=falso)
    assert web.comprobar_certificado(ctx, D).estado == estado


# ---------- cabeceras

def test_cabeceras_completas(falso):
    ctx = ctx_web({f"https://{D}/": RespuestaHTTP(200, CABECERAS_BUENAS)}, falso=falso)
    assert web.comprobar_cabeceras(ctx, D).estado == Estado.CUMPLE


def test_cabeceras_hsts_corto_y_version_expuesta(falso):
    cab = dict(CABECERAS_BUENAS, **{"strict-transport-security": "max-age=300", "server": "Apache/2.4.41 (Ubuntu)"})
    ctx = ctx_web({f"https://{D}/": RespuestaHTTP(200, cab)}, falso=falso)
    res = web.comprobar_cabeceras(ctx, D)
    assert res.estado == Estado.PARCIAL
    assert any("HSTS" in d for d in res.detalles)
    assert any("Apache/2.4.41" in d for d in res.detalles)


def test_cabeceras_ninguna(falso):
    ctx = ctx_web({f"https://{D}/": RespuestaHTTP(200, {"server": "nginx"})}, falso=falso)
    res = web.comprobar_cabeceras(ctx, D)
    assert res.estado == Estado.NO_CUMPLE
    assert not any("revela" in d for d in res.detalles)  # 'nginx' sin versión no se señala


def test_x_frame_options_vale_como_proteccion(falso):
    cab = {k: v for k, v in CABECERAS_BUENAS.items() if k != "content-security-policy"}
    cab["x-frame-options"] = "SAMEORIGIN"
    ctx = ctx_web({f"https://{D}/": RespuestaHTTP(200, cab)}, falso=falso)
    assert web.comprobar_cabeceras(ctx, D).estado == Estado.CUMPLE


# ---------- subdominios

def test_subdominios_limpia_y_cachea(falso):
    ct = CTFalsa(["*.empresa.es", "WWW.empresa.es", "correo@empresa.es", "empresa.es", "otra.com",
                  "vpn.empresa.es\n", "tienda.empresa.es", "tienda.empresa.es"])
    ctx = Contexto(falso({}), ct=ct)
    assert ctx.subdominios(D) == ["tienda.empresa.es", "vpn.empresa.es", "www.empresa.es"]
    ctx.subdominios(D)
    assert ct.llamadas == 1


def test_subdominios_delicados(falso):
    zona = {("vpn.empresa.es", "A"): ["203.0.113.5"], ("test-tienda.empresa.es", "CNAME"): ["x.example.net."]}
    ctx = Contexto(falso(zona), ct=CTFalsa(["www.empresa.es", "vpn.empresa.es", "test-tienda.empresa.es",
                                             "contestar.empresa.es", "old.empresa.es"]))
    res = exposicion.comprobar_subdominios(ctx, D)
    assert res.estado == Estado.PARCIAL
    assert res.evidencia["delicados"] == ["test-tienda.empresa.es", "vpn.empresa.es"]  # 'contestar' no cuenta
    # «old» salió en un certificado antiguo pero ya no está en el DNS: no se da como riesgo.
    assert res.evidencia["delicados_retirados"] == ["old.empresa.es"]


def test_subdominios_ninguno(falso):
    assert exposicion.comprobar_subdominios(Contexto(falso({}), ct=CTFalsa([])), D).estado == Estado.CUMPLE


# ---------- huérfanos

def test_subdominio_huerfano(falso):
    zona = falso({
        (f"promo.{D}", "CNAME"): ["promo-empresa.azurewebsites.net."],
        (f"web.{D}", "CNAME"): ["empresa.github.io."],
        ("empresa.github.io", "A"): ["185.199.108.153"],
        (f"cdn.{D}", "CNAME"): ["noexiste.proveedor-propio.es."],
    })
    ctx = Contexto(zona, ct=CTFalsa([f"promo.{D}", f"web.{D}", f"cdn.{D}"]))
    res = exposicion.comprobar_huerfanos(ctx, D)
    assert res.estado == Estado.NO_CUMPLE
    assert res.evidencia["huerfanos"] == [{"subdominio": f"promo.{D}", "cname": "promo-empresa.azurewebsites.net"}]


def test_sin_huerfanos(falso):
    zona = falso({(f"web.{D}", "CNAME"): ["empresa.github.io."], ("empresa.github.io", "AAAA"): ["2606:50c0::153"]})
    ctx = Contexto(zona, ct=CTFalsa([f"web.{D}"]))
    assert exposicion.comprobar_huerfanos(ctx, D).estado == Estado.CUMPLE


# ---------- escaneo completo

def test_escaneo_completo_con_web_y_ct(falso, catalogo):
    zona = falso({(D, "TXT"): ["v=spf1 -all"], (f"_dmarc.{D}", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@empresa.es"]})
    ctx = Contexto(zona,
                   web=WebFalsa({f"https://{D}/": RespuestaHTTP(200, CABECERAS_BUENAS),
                                 f"http://{D}/": RespuestaHTTP(301, {"location": f"https://{D}/"})}),
                   ct=CTFalsa([f"www.{D}"]))
    hallazgos = {h.control_id: h for h in escanear_dominio(D, ctx, catalogo)}
    for control in ("WEB-01", "WEB-02", "WEB-03", "EXT-01", "EXT-02", "COR-01", "COR-02"):
        assert hallazgos[control].estado == Estado.CUMPLE, control


def test_crtsh_caido_deja_no_evaluado(falso, catalogo):
    class CTCaida:
        def nombres(self, dominio):
            raise ErrorFuente("crt.sh no respondió")

    hallazgos = {h.control_id: h for h in escanear_dominio(D, Contexto(falso({}), ct=CTCaida()), catalogo)}
    assert hallazgos["EXT-01"].estado == Estado.NO_EVALUADO
    assert hallazgos["EXT-02"].estado == Estado.NO_EVALUADO


def test_subdominios_si_crtsh_falla_usa_cert_spotter(monkeypatch):
    import io
    import json as _json
    import urllib.error

    from auditoria.escaneo import fuentes

    def abrir(peticion, timeout=None):
        url = peticion.full_url
        if "crt.sh" in url:
            raise urllib.error.HTTPError(url, 502, "Bad Gateway", {}, None)
        assert "certspotter" in url and "include_subdomains=true" in url

        class R(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        return R(_json.dumps([{"id": "1", "dns_names": ["ejemplo.es", "www.ejemplo.es", "vpn.ejemplo.es"]}]).encode())

    monkeypatch.setattr(fuentes.urllib.request, "urlopen", abrir)
    monkeypatch.setattr(fuentes.time, "sleep", lambda _: None)
    assert "vpn.ejemplo.es" in fuentes.FuenteCrtSh(reintentos=0).nombres("ejemplo.es")
