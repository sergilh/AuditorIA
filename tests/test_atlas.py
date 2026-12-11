"""Pruebas de ATLAS: cada freno tiene que funcionar y fallar cerrado."""

import pytest

from auditoria.atlas import politica, red, salida, zonas
from auditoria.atlas.aprobaciones import Aprobaciones, SinAprobacion
from auditoria.atlas.nucleo import Atlas, Orden, ServicioNoRegistrado
from auditoria.atlas.presupuesto import Presupuesto, PresupuestoAgotado
from auditoria.atlas.secretos import Secretos, SecretoNoDeclarado

CLIENTE = "pyme.es"
AUTH = politica.Autorizacion(cliente=CLIENTE, firmante="Ana", fecha="2026-12-01", alcance=(CLIENTE,),
                             metodos=frozenset({"lectura", "intrusivo"}))


class ServicioPrueba:
    nombre = "prueba"

    def __init__(self, regla=None, funcion=None):
        self.regla = regla or politica.ReglaServicio(
            nombre="prueba", metodos_permitidos=frozenset({"lectura", "intrusivo"}),
            tope_presupuesto_usd=2.0, hosts_permitidos=frozenset({"api.anthropic.com"}),
            datos=frozenset({"CLAVE_IA"}))
        self.funcion = funcion or (lambda orden, ctx: {"ok": True})

    def ejecutar(self, orden, ctx):
        return self.funcion(orden, ctx)


def _atlas(tmp_path, servicio=None, con_auth=True):
    secretos = Secretos(lector={"CLAVE_IA": "sk-prueba-1234567890abcdef"}.get,
                        anotar=lambda s, n: None)
    a = Atlas(carpeta=tmp_path, secretos=secretos)
    a.registrar(servicio or ServicioPrueba())
    if con_auth:
        a.autorizar(AUTH)
    return a


# --- Servicios y autorización ----------------------------------------------------------------------------

def test_servicio_desconocido_se_rechaza(tmp_path):
    with pytest.raises(ServicioNoRegistrado):
        _atlas(tmp_path).ejecutar(Orden("inventado", CLIENTE, "lectura"))


def test_sin_autorizacion_firmada_no_hay_ejecucion(tmp_path):
    a = _atlas(tmp_path, con_auth=False)
    with pytest.raises(politica.SinAutorizacion):
        a.ejecutar(Orden("prueba", CLIENTE, "lectura"))


def test_autorizacion_de_otro_cliente_no_vale(tmp_path):
    a = _atlas(tmp_path)
    with pytest.raises(politica.SinAutorizacion):
        a.ejecutar(Orden("prueba", "otra.es", "lectura"))


def test_autorizacion_incompleta_se_rechaza():
    with pytest.raises(politica.SinAutorizacion):
        politica.Autorizacion(cliente=CLIENTE, firmante="", fecha="2026-12-01", alcance=(CLIENTE,)).valida()


def test_metodo_no_permitido_al_servicio(tmp_path):
    servicio = ServicioPrueba(regla=politica.ReglaServicio(nombre="prueba",
                                                           metodos_permitidos=frozenset({"lectura"})))
    with pytest.raises(PermissionError):
        _atlas(tmp_path, servicio).ejecutar(Orden("prueba", CLIENTE, "intrusivo"))


def test_intrusivo_necesita_que_la_autorizacion_lo_cubra(tmp_path):
    a = _atlas(tmp_path)
    a.autorizar(politica.Autorizacion(cliente=CLIENTE, firmante="Ana", fecha="2026-12-01", alcance=(CLIENTE,)))
    with pytest.raises(politica.SinAutorizacion):
        a.ejecutar(Orden("prueba", CLIENTE, "intrusivo"))


# --- Aprobaciones y presupuesto --------------------------------------------------------------------------

def test_aprobacion_se_usa_una_vez(tmp_path):
    ap = Aprobaciones()
    ap.conceder("escanear-login", "Sergi")
    ap.consumir("escanear-login")
    with pytest.raises(SinAprobacion):
        ap.consumir("escanear-login")
    with pytest.raises(SinAprobacion):
        ap.consumir("sin-aprobar")


def test_paso_intrusivo_sin_aprobacion_se_bloquea(tmp_path):
    def funcion(orden, ctx):
        ctx.pedir_aprobacion("probar-sqli")
        return {"ok": True}

    with pytest.raises(SinAprobacion):
        _atlas(tmp_path, ServicioPrueba(funcion=funcion)).ejecutar(Orden("prueba", CLIENTE, "intrusivo"))


def test_paso_intrusivo_con_aprobacion_pasa_una_vez(tmp_path):
    def funcion(orden, ctx):
        ctx.pedir_aprobacion("probar-sqli")
        return {"ok": True}

    a = _atlas(tmp_path, ServicioPrueba(funcion=funcion))
    a.aprobar("probar-sqli", "Sergi")
    assert a.ejecutar(Orden("prueba", CLIENTE, "intrusivo")) == {"ok": True}
    with pytest.raises(SinAprobacion):
        a.ejecutar(Orden("prueba", CLIENTE, "intrusivo"))


def test_presupuesto_corta_al_llegar_al_tope():
    p = Presupuesto(1.0)
    p.cargar(0.6)
    with pytest.raises(PresupuestoAgotado):
        p.cargar(0.5)
    assert p.gastado == pytest.approx(0.6)
    with pytest.raises(ValueError):
        Presupuesto(0)


# --- Zonas de datos --------------------------------------------------------------------------------------

def test_datos_brutos_no_llegan_a_la_ia_sin_seudonimizar():
    assert zonas.paso_para(zonas.Zona.ENTRADA, zonas.Zona.ANALISIS) == "seudonimizar"
    with pytest.raises(zonas.FlujoNoPermitido):
        zonas.paso_para(zonas.Zona.ENTRADA, zonas.Zona.SALIDA)
    assert not zonas.puede_llegar_a_modelo(zonas.Zona.ENTRADA, seudonimizado=True)
    assert not zonas.puede_llegar_a_modelo(zonas.Zona.ANALISIS, seudonimizado=False)
    assert zonas.puede_llegar_a_modelo(zonas.Zona.ANALISIS, seudonimizado=True)


def test_nada_sale_a_zona_3_sin_aprobar_salvo_por_el_paso_de_aprobacion():
    with pytest.raises(zonas.FlujoNoPermitido):
        zonas.paso_para(zonas.Zona.ENTRADA, zonas.Zona.SALIDA)


# --- Secretos ----------------------------------------------------------------------------------------------

def test_secreto_solo_para_quien_lo_tiene_declarado():
    s = Secretos(lector={"CLAVE_IA": "valor-largo-123456"}.get)
    s.declarar("web", frozenset({"CLAVE_IA"}))
    assert s.obtener("web", "CLAVE_IA") == "valor-largo-123456"
    with pytest.raises(SecretoNoDeclarado):
        s.obtener("escaner", "CLAVE_IA")
    with pytest.raises(SecretoNoDeclarado):
        s.obtener("web", "OTRA")
    assert "valor-largo" not in repr(s)


def test_clave_que_no_esta_en_el_gestor_falla_cerrado():
    s = Secretos(lector=lambda _n: None)
    s.declarar("web", frozenset({"CLAVE_IA"}))
    with pytest.raises(KeyError):
        s.obtener("web", "CLAVE_IA")


# --- Red -----------------------------------------------------------------------------------------------------

def test_red_solo_destinos_de_la_lista_y_https():
    permitidos = frozenset({"api.anthropic.com", "pyme.es"})
    assert red.comprobar("https://api.anthropic.com/v1/messages", permitidos) == "api.anthropic.com"
    for url in ("https://evil.com/", "http://pyme.es/", "https://127.0.0.1/", "https://192.168.1.1/",
                "https://intranet.local/", "https://[::1]/"):
        with pytest.raises(red.DestinoNoPermitido):
            red.comprobar(url, permitidos)


# --- Salida ------------------------------------------------------------------------------------------------

def test_salida_bloquea_secretos_y_otros_clientes():
    assert salida.revisar("Todo correcto en pyme.es", CLIENTE).ok
    assert not salida.revisar("password=Hunter2!! en la web", CLIENTE).ok
    assert not salida.revisar("clave AKIAABCDEFGHIJKLMNOP", CLIENTE).ok
    assert not salida.revisar("Visto también en otra.es", CLIENTE, ["otra.es"]).ok
    with pytest.raises(salida.SalidaBloqueada):
        salida.exigir("-----BEGIN RSA PRIVATE KEY-----", CLIENTE)


def test_entrega_queda_anotada_y_filtrada(tmp_path):
    a = _atlas(tmp_path)
    assert a.entregar(CLIENTE, "Informe limpio") == "Informe limpio"
    with pytest.raises(salida.SalidaBloqueada):
        a.entregar(CLIENTE, "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4eHh4eHh4eHh4eHh4eHh4In0.abcdefghijk")


# --- Registro ----------------------------------------------------------------------------------------------

def test_cada_ejecucion_deja_rastro_verificable(tmp_path):
    from auditoria import registro

    a = _atlas(tmp_path)
    a.ejecutar(Orden("prueba", CLIENTE, "lectura"))
    ok, _ = registro.verificar(tmp_path)
    assert ok
    acciones = [e["accion"] for e in registro.leer(tmp_path)]
    assert any("inicio prueba" in x for x in acciones) and any("fin prueba" in x for x in acciones)
