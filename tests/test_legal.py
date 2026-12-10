"""Área de obligaciones legales: comprobación de la web, controles según el perfil y mapa legal del informe."""

from auditoria.catalogo import cargar_catalogo
from auditoria.escaneo.contexto import Contexto, RespuestaHTTP
from auditoria.escaneo.legal_web import comprobar_aviso_legal, comprobar_cookies, comprobar_privacidad
from auditoria.informe import DatosInforme, generar_informe
from auditoria.legal import LEYES, aplica, aplica_ley, no_aplican
from auditoria.modelos import Estado
from auditoria.perfil import Perfil
from auditoria.resumen import generar_resumen

MENU = '<a href="/">Inicio</a><a href="/servicios">Servicios</a><a href="/contacto">Contacto</a>'


class WebFalsa:
    def __init__(self, paginas: dict[str, tuple[str, dict]]):
        self.paginas = paginas
        self.pedidas: list[str] = []

    def obtener(self, url: str) -> RespuestaHTTP:
        self.pedidas.append(url)
        if url.startswith("http://"):
            return RespuestaHTTP(301, {"location": url.replace("http://", "https://", 1)})
        ruta = "/" + url.split("/", 3)[3] if url.count("/") >= 3 else "/"
        cuerpo, cabeceras = self.paginas.get(ruta.rstrip("/") or "/", ("", None))
        if cabeceras is None:
            return RespuestaHTTP(404, {}, "")
        return RespuestaHTTP(200, cabeceras, cuerpo)

    def certificado(self, host):
        raise NotImplementedError


class SinDNS:
    def consultar(self, nombre, tipo):
        return ["203.0.113.10"] if tipo == "A" else []


def _ctx(paginas):
    return Contexto(resolutor=SinDNS(), web=WebFalsa(paginas))


def _portada(extra="", cabeceras=None):
    return (f"<html><head>{extra}</head><body>{MENU}<a href='/aviso-legal'>Aviso legal</a>"
            f"<a href='/privacidad'>Política de privacidad</a></body></html>", cabeceras or {})


def test_web_en_regla():
    ctx = _ctx({"/": _portada('<script src="https://consent.cookiebot.com/uc.js"></script>'
                              '<script src="https://www.googletagmanager.com/gtag/js"></script>'),
                "/aviso-legal": ("<p>Empresa Ejemplo, S.L. CIF B12345674. Calle Mayor 1.</p>", {}),
                "/privacidad": ("<p>Responsable del tratamiento. Finalidad. Derechos de acceso y supresión. "
                                "AEPD.</p>", {})})
    assert comprobar_aviso_legal(ctx, "ejemplo.es").estado == Estado.CUMPLE
    assert comprobar_privacidad(ctx, "ejemplo.es").estado == Estado.CUMPLE
    # Con herramienta de consentimiento queda a medias: hay que ver a mano que bloquea antes de aceptar.
    assert comprobar_cookies(ctx, "ejemplo.es").estado == Estado.PARCIAL
    assert comprobar_cookies(_ctx({"/": _portada()}), "ejemplo.es").estado == Estado.CUMPLE


def test_web_sin_textos_legales_y_cookies_sin_permiso():
    ctx = _ctx({"/": _portada('<script src="https://connect.facebook.net/en_US/fbevents.js"></script>',
                              {"set-cookie": "_fbp=fb.1.123; Path=/"})})
    # Los enlaces existen pero no llevan a ninguna página.
    assert comprobar_aviso_legal(ctx, "ejemplo.es").estado in (Estado.NO_CUMPLE, Estado.PARCIAL)
    assert comprobar_cookies(ctx, "ejemplo.es").estado == Estado.NO_CUMPLE


def test_web_pintada_con_javascript_no_da_falsos_incumplimientos():
    ctx = _ctx({"/": ('<html><body><div id="app"></div><script src="/app.js"></script></body></html>', {})})
    for f in (comprobar_aviso_legal, comprobar_privacidad, comprobar_cookies):
        assert f(ctx, "ejemplo.es").estado == Estado.NO_EVALUADO


def test_solo_lee_paginas_del_mismo_sitio():
    ctx = _ctx({"/": (f"<html><body>{MENU}<a href='https://otro.com/aviso-legal'>Aviso legal</a></body></html>",
                      {})})
    comprobar_aviso_legal(ctx, "ejemplo.es")
    assert not any("otro.com" in u for u in ctx.web.pedidas)


def test_controles_segun_el_perfil():
    catalogo = cargar_catalogo()
    pequena = Perfil(empleados=8, factores={"venta_online": False, "proveedor_nis2": False,
                                            "datos_sensibles": False})
    fuera = {h.control_id for h in no_aplican(catalogo, pequena)}
    assert {"LEG-05", "LEG-06", "LEG-07", "LEG-08", "DAT-09"} <= fuera
    assert "LEG-01" not in fuera and "DAT-07" not in fuera
    mediana = Perfil(empleados=60, factores={"venta_online": True})
    assert aplica(catalogo["LEG-05"], mediana) and aplica(catalogo["LEG-08"], mediana)
    # Sin perfil no se descarta nada: mejor preguntar de más que dejar fuera una obligación.
    assert no_aplican(catalogo, None) == []
    assert not no_aplican(catalogo, Perfil())


def test_aplica_ley():
    leyes = {ley.id: ley for ley in LEYES}
    assert aplica_ley(leyes["rgpd"], None) == "Sí"
    assert aplica_ley(leyes["canal"], Perfil(empleados=10)) == "No"
    assert aplica_ley(leyes["canal"], Perfil(empleados=80)).startswith("Sí, porque")
    assert aplica_ley(leyes["nis2"], None).startswith("Solo si")


def test_informe_y_resumen_traen_el_mapa_legal():
    catalogo = cargar_catalogo()
    perfil = Perfil(empleados=8, factores={"venta_online": False, "proveedor_nis2": False})
    hallazgos = {h.control_id: h for h in no_aplican(catalogo, perfil)}
    d = DatosInforme("Ejemplo", "ejemplo.es", catalogo, hallazgos, [], [], perfil=perfil)
    informe = generar_informe(d)
    assert "### Obligaciones legales de la empresa" in informe and "Ley 2/2023" in informe
    assert "No aplica: la empresa tiene menos de 50 personas" in informe
    resumen = generar_resumen(d)
    assert "## 5. ¿Cumple con la ley?" in resumen and "Ley 2/2023" not in resumen  # no le aplica


def test_web_con_javascript_usa_el_mapa_del_sitio():
    app = ('<html><body><div id="app"></div><script src="/app.js"></script></body></html>', {})
    mapa = ("<urlset><url><loc>https://ejemplo.es/</loc></url><url><loc>https://ejemplo.es/aviso-legal</loc></url>"
            "<url><loc>https://ejemplo.es/politica-de-privacidad</loc></url></urlset>", {})
    relleno = " Texto del aviso legal de la empresa conforme a la LSSI." * 5
    # Páginas legales con texto en el HTML: se evalúan de verdad.
    ctx = _ctx({"/": app, "/sitemap.xml": mapa,
                "/aviso-legal": (f"<p>Empresa Ejemplo, S.L. CIF B12345674.{relleno}</p>", {}),
                "/politica-de-privacidad": (f"<p>Responsable. Finalidad. Derechos de acceso.{relleno}</p>", {})})
    assert comprobar_aviso_legal(ctx, "ejemplo.es").estado == Estado.CUMPLE
    assert comprobar_privacidad(ctx, "ejemplo.es").estado == Estado.CUMPLE
    # Páginas legales también pintadas con JavaScript: sin evaluar, pero con el enlace para revisarlas.
    ctx = _ctx({"/": app, "/sitemap.xml": mapa, "/aviso-legal": app, "/politica-de-privacidad": app})
    r = comprobar_aviso_legal(ctx, "ejemplo.es")
    assert r.estado == Estado.NO_EVALUADO and "aviso-legal" in r.detalles[0]
    assert comprobar_privacidad(ctx, "ejemplo.es").estado == Estado.NO_EVALUADO


def test_web_con_javascript_lee_los_textos_legales_de_su_codigo():
    app = ('<html><body><div id="root"></div><script type="module" src="/assets/index-abc.js"></script>'
           '<script src="https://otra.com/x.js"></script></body></html>', {})
    codigo = ('const r=[{path:"/aviso-legal",t:"Aviso legal"},{path:"/privacidad",t:"Política de privacidad"}];'
              'const a="Titular: Ejemplo SL. NIF: B12345674. Responsable del tratamiento... finalidad... derechos de '
              'acceso, rectificación y supresión";', {})
    ctx = _ctx({"/": app, "/assets/index-abc.js": codigo})
    r = comprobar_aviso_legal(ctx, "ejemplo.es")
    assert r.estado == Estado.CUMPLE and "código JavaScript" in r.detalles[0]
    assert comprobar_privacidad(ctx, "ejemplo.es").estado == Estado.CUMPLE
    # el código se lee y no hay nada legal: no cumple
    ctx = _ctx({"/": app, "/assets/index-abc.js": ('const x="Hola mundo";', {})})
    assert comprobar_aviso_legal(ctx, "ejemplo.es").estado == Estado.NO_CUMPLE
    assert comprobar_privacidad(ctx, "ejemplo.es").estado == Estado.NO_CUMPLE


def test_web_javascript_con_paginas_en_trozos_aparte():
    """Vite/React: la página del aviso legal va en su propio fichero, que el código principal carga."""
    app = ('<html><body><div id="root"></div><script type="module" src="/assets/index-abc.js"></script></body></html>', {})
    principal = ('const r=[{path:"/",c:()=>import("./Inicio-1a.js")},{path:"/aviso-legal",'
                 'c:()=>import("./AvisoLegal-9f.js")}];', {})
    aviso = ('export default "Aviso legal. Titular: Ejemplo SL, NIF B12345674. Política de privacidad: responsable, '
             'finalidad y derechos.";', {})
    ctx = _ctx({"/": app, "/assets/index-abc.js": principal, "/assets/AvisoLegal-9f.js": aviso,
                "/assets/Inicio-1a.js": ('export default "Hola";', {})})
    assert comprobar_aviso_legal(ctx, "ejemplo.es").estado == Estado.CUMPLE
    assert comprobar_privacidad(ctx, "ejemplo.es").estado == Estado.CUMPLE
