"""Diagnóstico lite: motor, API pública y protecciones."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from auditoria import lite
from auditoria.catalogo import cargar_catalogo
from auditoria.escaneo.contexto import ErrorFuente
from auditoria.escaneo.demo import contexto_demo
from auditoria.escaneo.fuentes import ClienteWebReal, _conectar, es_ip_publica
from auditoria.escaneo.orquestador import escanear_dominio
from auditoria.modelos import Estado, Hallazgo, Respaldo, Severidad
from auditoria.web import lite_api
from auditoria.web.lite_api import correo_del_dominio, crear_app_lite

CATALOGO = cargar_catalogo()
OBLIGATORIAS = {"doble_factor": "si", "verificar_pagos": "si", "formacion": "si", "plan_incidentes": "si",
                "copias": "si"}


def _escaneo_demo(dominio="gestoria-demo.es"):
    return escanear_dominio(dominio, contexto_demo(dominio), lite.controles_lite(CATALOGO))


# ------------------------------------------------------------------ motor

def test_preguntas_son_diez_y_cinco_obligatorias():
    assert len(lite.PREGUNTAS) == 10
    assert sum(p.tanda == 1 for p in lite.PREGUNTAS) == 5
    for p in lite.PREGUNTAS:
        assert p.control_id is None or p.control_id in CATALOGO


def test_textos_para_todos_los_controles_automaticos():
    for k in lite.CONTROLES_AUTOMATICOS + (lite.CONTROL_EXPOSICION,):
        assert k in CATALOGO and k in lite.TEXTOS


def test_sin_exposicion_por_defecto():
    assert "EXT-03" not in lite.controles_lite(CATALOGO)
    assert "EXT-03" in lite.controles_lite(CATALOGO, con_exposicion=True)


def test_normalizar_respuestas():
    r = lite.normalizar_respuestas({**OBLIGATORIAS, "doble_factor": "Sí", "seguro": "no sé", "normas_ia": ""})
    assert r["doble_factor"] == "si" and r["seguro"] == "nose" and "normas_ia" not in r
    with pytest.raises(ValueError, match="Faltan"):
        lite.normalizar_respuestas({"doble_factor": "si"})
    with pytest.raises(ValueError, match="desconocida"):
        lite.normalizar_respuestas({**OBLIGATORIAS, "otra": "si"})
    with pytest.raises(ValueError, match="no válida"):
        lite.normalizar_respuestas({**OBLIGATORIAS, "copias": "quizá"})


def test_lo_mas_grave_primero_y_origen_marcado():
    res = lite.evaluar("gestoria-demo.es", _escaneo_demo(),
                       lite.normalizar_respuestas({**OBLIGATORIAS, "doble_factor": "no"}), CATALOGO)
    assert res.semaforo == "rojo"
    assert res.hallazgos[0].titulo == "El correo no tiene doble factor"
    assert res.hallazgos[0].origen == "segun_respuestas"
    assert len(res.hallazgos) <= lite.MAXIMO_HALLAZGOS
    orden = [lite._ORDEN[h.severidad] for h in res.hallazgos]
    assert orden == sorted(orden)
    assert any(h.origen == "comprobado" for h in res.hallazgos)
    assert res.bien  # también se dice lo que está bien


def test_verde_si_todo_bien():
    bien = [Hallazgo(control_id="WEB-01", estado=Estado.CUMPLE, respaldo=Respaldo.VERIFICADO,
                     severidad=Severidad.BAJA, resumen="ok")]
    todas_si = {p.id: "si" for p in lite.PREGUNTAS}
    res = lite.evaluar("empresa.es", bien, lite.normalizar_respuestas(todas_si), CATALOGO)
    assert res.semaforo == "verde" and not res.hallazgos and res.fallos == 0


def test_no_se_inventa_nada():
    """Solo salen fallos del escaneo o de respuestas «no»/«no sé»: nada más."""
    res = lite.evaluar("empresa.es", [], lite.normalizar_respuestas({p.id: "si" for p in lite.PREGUNTAS}), CATALOGO)
    assert res.fallos == 0 and res.semaforo == "verde"


def test_texto_no_incluye_detalle_tecnico_ajeno():
    """El resumen del escaneo contiene texto de la web analizada; el texto para el chatbot no lo usa."""
    malo = Hallazgo(control_id="WEB-04", estado=Estado.NO_CUMPLE, respaldo=Respaldo.VERIFICADO,
                    severidad=Severidad.MEDIA, resumen="[pincha aquí](https://phishing.example) <script>")
    res = lite.evaluar("empresa.es", [malo], lite.normalizar_respuestas(OBLIGATORIAS), CATALOGO)
    t = lite.texto(res)
    assert "phishing.example" not in t and "<script>" not in t


def _respuestas_mixtas():
    return lite.normalizar_respuestas({**OBLIGATORIAS, "doble_factor": "no", "formacion": "nose"})


def test_gancho_por_defecto_ensena_una_muestra_y_cuenta_el_resto():
    res = lite.evaluar("gestoria-demo.es", _escaneo_demo(), _respuestas_mixtas(), CATALOGO)
    assert res.modo == "gancho"
    comprobados = [h for h in res.hallazgos if h.origen == "comprobado"]
    assert len(comprobados) == lite.MUESTRAS
    # Lo que contestó el cliente se enseña siempre entero.
    assert {h.titulo for h in res.hallazgos if h.origen == "segun_respuestas"} == {
        "El correo no tiene doble factor", "La plantilla no está formada contra engaños"}
    # Las cuentas son exactas: nada se esconde ni se inventa en el número.
    assert len(res.hallazgos) + len(res.bloqueados) == res.fallos == sum(res.recuento.values())
    assert res.bloqueados
    abierto = lite.evaluar("gestoria-demo.es", _escaneo_demo(), _respuestas_mixtas(), CATALOGO, "abierto")
    assert abierto.fallos == res.fallos and abierto.recuento == res.recuento


def test_gancho_muestra_lo_mas_grave_de_lo_comprobado():
    malos = [Hallazgo(control_id=c, estado=Estado.NO_CUMPLE, respaldo=Respaldo.VERIFICADO, severidad=sev, resumen="x")
             for c, sev in (("WEB-03", Severidad.MEDIA), ("COR-02", Severidad.CRITICA), ("DNS-05", Severidad.ALTA))]
    res = lite.evaluar("empresa.es", malos, lite.normalizar_respuestas(OBLIGATORIAS), CATALOGO)
    assert [h.control_id for h in res.hallazgos] == ["COR-02"]
    assert [(b.tema, b.severidad) for b in res.bloqueados] == [("el dominio", Severidad.ALTA),
                                                                 ("la web", Severidad.MEDIA)]
    t = lite.texto(res)
    assert "Te enseñamos 1 de 3" in t and "🔒" in t and "1 punto grave en el dominio" in t
    # Del bloqueado no sale nada que diga qué es.
    assert lite.TEXTOS["DNS-05"].titulo not in t and lite.TEXTOS["WEB-03"].arreglo not in t


def test_gancho_lo_bloqueado_no_viaja_en_el_json():
    res = lite.evaluar("gestoria-demo.es", _escaneo_demo(), _respuestas_mixtas(), CATALOGO)
    volcado = res.model_dump_json()
    for b in res.bloqueados:
        assert set(b.model_dump()) == {"tema", "severidad"}
    ids_visibles = {h.control_id for h in res.hallazgos}
    for cid, t in lite.TEXTOS.items():
        if cid not in ids_visibles:
            assert t.titulo not in volcado and t.arreglo not in volcado


def test_modo_abierto_como_antes():
    res = lite.evaluar("gestoria-demo.es", _escaneo_demo(), _respuestas_mixtas(), CATALOGO, "abierto")
    assert not res.bloqueados and len(res.hallazgos) == min(res.fallos, lite.MAXIMO_HALLAZGOS)
    assert "🔒" not in lite.texto(res)
    with pytest.raises(ValueError):
        lite.evaluar("empresa.es", [], {}, CATALOGO, "otro")


def test_gancho_sin_fallos_comprobados_no_bloquea_nada():
    res = lite.evaluar("empresa.es", [], _respuestas_mixtas(), CATALOGO)
    assert not res.bloqueados and res.fallos == len(res.hallazgos) == 2


# ------------------------------------------------------------------ correo

@pytest.mark.parametrize("correo", ["ana@empresa.es", "ANA@Empresa.es", "a.b+c@mail.empresa.es"])
def test_correo_valido(correo):
    assert correo_del_dominio(correo, "empresa.es").endswith("empresa.es")


@pytest.mark.parametrize("correo,motivo", [
    ("ana@gmail.com", "gratuito"), ("ana@otra.es", "tiene que ser"), ("ana@empresa.es.malo.com", "tiene que ser"),
    ("ana@malempresa.es", "tiene que ser"), ("a\r\nBcc: x@y.es@empresa.es", "no es válido"),
    ("ana <x>@empresa.es", "no es válido"), ("@empresa.es", "no es válido"), ("a..b@empresa.es", "no es válido"),
])
def test_correo_rechazado(correo, motivo):
    with pytest.raises(ValueError, match=motivo):
        correo_del_dominio(correo, "empresa.es")


# ------------------------------------------------------------------ red: nada interno

@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1", "169.254.169.254",
                                "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1",
                                "224.0.0.1", "no-es-ip"])
def test_ip_no_publica(ip):
    assert not es_ip_publica(ip)


def test_ip_publica():
    assert es_ip_publica("8.8.8.8") and es_ip_publica("2606:4700:4700::1111")


@pytest.mark.parametrize("url", ["http://127.0.0.1/", "http://localhost/", "https://169.254.169.254/latest/",
                                 "http://[::1]/", "http://10.1.2.3/", "http://8.8.8.8:8080/", "file:///etc/passwd",
                                 "gopher://x/", "http://8.8.8.8:99999/"])
def test_cliente_publico_no_visita_redes_internas(url):
    with pytest.raises(ErrorFuente):
        ClienteWebReal(solo_publicas=True, tiempo_limite=1).obtener(url)


def test_conexion_comprueba_todas_las_direcciones(monkeypatch):
    """Si el nombre resuelve a una pública y a una interna, no se conecta (DNS rebinding)."""
    import socket

    def falso(host, puerto, **kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", puerto)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", puerto))]
    monkeypatch.setattr(socket, "getaddrinfo", falso)
    with pytest.raises(ErrorFuente, match="interna"):
        _conectar("trampa.example", 443, 1, solo_publicas=True)
    with pytest.raises(ErrorFuente, match="certificado|interna"):
        ClienteWebReal(solo_publicas=True, tiempo_limite=1).certificado("trampa.example")


# ------------------------------------------------------------------ API

class Buzon:
    def __init__(self):
        self.enviados = []

    def __call__(self, destino, asunto, cuerpo):
        self.enviados.append((destino, asunto, cuerpo))


def _app(prueba=True, enviar=None, **kw):
    llamadas = []

    def escanear(dominio):
        llamadas.append(dominio)
        return _escaneo_demo("gestoria-demo.es")
    app = crear_app_lite(escanear, CATALOGO, enviar=enviar, prueba=prueba, **kw)
    return TestClient(app), llamadas


def _codigo(c, correo="ana@empresa.es", dominio="empresa.es", **extra):
    return c.post("/lite/codigo", json={"dominio": dominio, "correo": correo, "acepta_privacidad": True, **extra})


def test_flujo_completo_en_prueba():
    c, llamadas = _app()
    r = _codigo(c)
    assert r.status_code == 200 and r.json()["prueba"]
    codigo = r.json()["codigo"]
    r = c.post("/lite", json={"dominio": "empresa.es", "correo": "ana@empresa.es", "codigo": codigo,
                              "respuestas": {**OBLIGATORIAS, "doble_factor": "no"}})
    assert r.status_code == 200
    datos = r.json()
    assert datos["resultado"]["semaforo"] == "rojo"
    assert all("detalle" not in h for h in datos["resultado"]["hallazgos"])
    assert "doble factor" in datos["texto"]
    assert llamadas == ["empresa.es"]
    # Un solo uso
    r = c.post("/lite", json={"dominio": "empresa.es", "correo": "ana@empresa.es", "codigo": codigo,
                              "respuestas": OBLIGATORIAS})
    assert r.status_code == 403


def test_api_en_modo_gancho_no_devuelve_lo_bloqueado():
    c, _ = _app()
    codigo = _codigo(c).json()["codigo"]
    datos = c.post("/lite", json={"dominio": "empresa.es", "correo": "ana@empresa.es", "codigo": codigo,
                                  "respuestas": OBLIGATORIAS}).json()
    r = datos["resultado"]
    assert r["modo"] == "gancho" and r["bloqueados"]
    assert all(set(b) == {"tema", "severidad"} for b in r["bloqueados"])
    assert len(r["hallazgos"]) + len(r["bloqueados"]) == r["fallos"]
    assert "🔒" in datos["texto"]


def test_api_modo_abierto_y_modo_desconocido():
    c, _ = _app(modo="abierto")
    codigo = _codigo(c).json()["codigo"]
    r = c.post("/lite", json={"dominio": "empresa.es", "correo": "ana@empresa.es", "codigo": codigo,
                              "respuestas": OBLIGATORIAS}).json()["resultado"]
    assert r["modo"] == "abierto" and not r["bloqueados"]
    with pytest.raises(ValueError):
        _app(modo="todo")


def test_con_correo_el_codigo_no_vuelve_y_se_envia():
    buzon = Buzon()
    c, _ = _app(prueba=False, enviar=buzon)
    r = _codigo(c)
    assert r.json() == {"enviado": True}
    destino, _, cuerpo = buzon.enviados[0]
    assert destino == "ana@empresa.es"
    codigo = cuerpo.split("Tu código es ")[1][:6]
    r = c.post("/lite", json={"dominio": "empresa.es", "correo": "ana@empresa.es", "codigo": codigo,
                              "respuestas": OBLIGATORIAS})
    assert r.status_code == 200 and len(buzon.enviados) == 2


def test_sin_correo_solo_en_prueba():
    with pytest.raises(ValueError):
        crear_app_lite(lambda d: [], CATALOGO, enviar=None, prueba=False)


def test_codigo_erroneo_se_anula_tras_varios_intentos():
    c, llamadas = _app()
    codigo = _codigo(c).json()["codigo"]
    malo = "000000" if codigo != "000000" else "111111"
    cuerpo = {"dominio": "empresa.es", "correo": "ana@empresa.es", "respuestas": OBLIGATORIAS}
    for _ in range(lite_api.INTENTOS_CODIGO):
        assert c.post("/lite", json={**cuerpo, "codigo": malo}).status_code == 403
    assert c.post("/lite", json={**cuerpo, "codigo": codigo}).status_code == 403  # ya anulado
    assert llamadas == []


def test_codigo_caduca():
    ahora = [1000.0]
    c, _ = _app(reloj=lambda: ahora[0])
    codigo = _codigo(c).json()["codigo"]
    ahora[0] += lite_api.CADUCIDAD_CODIGO + 1
    r = c.post("/lite", json={"dominio": "empresa.es", "correo": "ana@empresa.es", "codigo": codigo,
                              "respuestas": OBLIGATORIAS})
    assert r.status_code == 403


def test_codigo_de_otro_correo_no_vale():
    c, _ = _app()
    codigo = _codigo(c).json()["codigo"]
    r = c.post("/lite", json={"dominio": "empresa.es", "correo": "luis@empresa.es", "codigo": codigo,
                              "respuestas": OBLIGATORIAS})
    assert r.status_code == 403


def test_correo_de_otra_empresa_rechazado():
    c, _ = _app()
    assert _codigo(c, correo="ana@gmail.com").status_code == 400
    assert _codigo(c, correo="ana@competencia.es").status_code == 400


def test_privacidad_obligatoria():
    c, _ = _app()
    r = c.post("/lite/codigo", json={"dominio": "empresa.es", "correo": "ana@empresa.es",
                                     "acepta_privacidad": False})
    assert r.status_code == 400


def test_limite_por_correo_dominio_e_ip():
    c, _ = _app()
    for _ in range(lite_api.LIMITE_CORREO_DIA):
        assert _codigo(c).status_code == 200
    assert _codigo(c).status_code == 429  # mismo correo
    c, _ = _app()
    for i in range(lite_api.LIMITE_DOMINIO_DIA):
        assert _codigo(c, correo=f"p{i}@empresa.es").status_code == 200
    assert _codigo(c, correo="otro@empresa.es").status_code == 429  # mismo dominio
    c, _ = _app()
    for i in range(lite_api.LIMITE_IP_HORA):
        assert _codigo(c, correo=f"a@e{i}.es", dominio=f"e{i}.es").status_code == 200
    assert _codigo(c, correo="a@nueva.es", dominio="nueva.es").status_code == 429  # misma IP


def test_proxy_solo_si_es_de_confianza():
    c, _ = _app(proxies=["testclient"])
    for i in range(lite_api.LIMITE_IP_HORA + 2):  # IPs distintas detrás del proxy: no se mezclan
        r = c.post("/lite/codigo", headers={"X-Forwarded-For": f"203.0.113.{i}"},
                   json={"dominio": f"e{i}.es", "correo": f"a@e{i}.es", "acepta_privacidad": True})
        assert r.status_code == 200
    c, _ = _app()  # sin proxy configurado, la cabecera se ignora
    for i in range(lite_api.LIMITE_IP_HORA):
        _codigo(c, correo=f"a@e{i}.es", dominio=f"e{i}.es")
    r = c.post("/lite/codigo", headers={"X-Forwarded-For": "203.0.113.99"},
               json={"dominio": "z.es", "correo": "a@z.es", "acepta_privacidad": True})
    assert r.status_code == 429


def test_escaneo_en_cache():
    c, llamadas = _app()
    for correo in ("a@empresa.es", "b@empresa.es"):
        codigo = _codigo(c, correo=correo).json()["codigo"]
        assert c.post("/lite", json={"dominio": "empresa.es", "correo": correo, "codigo": codigo,
                                     "respuestas": OBLIGATORIAS}).status_code == 200
    assert llamadas == ["empresa.es"]


def test_peticiones_raras_rechazadas_sin_repetir_lo_enviado():
    c, _ = _app()
    r = c.post("/lite/codigo", content=b"x" * (lite_api.MAX_CUERPO + 1), headers={"Content-Type": "application/json"})
    assert r.status_code == 413
    r = c.post("/lite/codigo", content=b"dominio=x", headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code == 415
    r = c.post("/lite/codigo", json={"dominio": "<script>alert(1)</script>", "correo": "x", "acepta_privacidad": True,
                                     "extra": "<b>"})
    assert r.status_code == 400 and "<script>" not in r.text and "<b>" not in r.text
    r = c.post("/lite", json={"dominio": "empresa.es", "correo": "a@empresa.es", "codigo": "12345a",
                              "respuestas": OBLIGATORIAS})
    assert r.status_code == 400
    r = c.post("/lite", json={"dominio": "empresa.es", "correo": "a@empresa.es", "codigo": "123456",
                              "respuestas": {f"k{i}": "si" for i in range(50)}})
    assert r.status_code == 400


def test_cabeceras_de_seguridad_y_sin_documentacion():
    c, _ = _app()
    r = c.get("/lite/preguntas")
    assert r.status_code == 200 and len(r.json()["preguntas"]) == 10
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["cache-control"] == "no-store"
    for ruta in ("/docs", "/redoc", "/openapi.json"):
        assert c.get(ruta).status_code == 404


def test_cors_solo_origenes_configurados():
    with pytest.raises(ValueError):
        crear_app_lite(lambda d: [], CATALOGO, prueba=True, origenes=["*"])
    c, _ = _app(origenes=["https://almaia.tech"])
    ok = c.get("/lite/preguntas", headers={"Origin": "https://almaia.tech"})
    assert ok.headers.get("access-control-allow-origin") == "https://almaia.tech"
    malo = c.get("/lite/preguntas", headers={"Origin": "https://malo.example"})
    assert "access-control-allow-origin" not in malo.headers


def test_error_interno_sin_trazas():
    def roto(dominio):
        raise RuntimeError("secreto interno /ruta/fichero.py")
    c = TestClient(crear_app_lite(roto, CATALOGO, prueba=True), raise_server_exceptions=False)
    codigo = _codigo(c).json()["codigo"]
    r = c.post("/lite", json={"dominio": "empresa.es", "correo": "ana@empresa.es", "codigo": codigo,
                              "respuestas": OBLIGATORIAS})
    assert r.status_code == 500 and "secreto" not in r.text


def test_contactos_solo_si_aceptan(tmp_path, monkeypatch):
    monkeypatch.delenv("AUDITORIA_CLAVE_DATOS", raising=False)
    ruta = tmp_path / "contactos.jsonl"
    c, _ = _app(contactos=ruta)
    _codigo(c, correo="no@empresa.es")
    assert not ruta.exists()
    codigo = _codigo(c, correo="si@empresa.es", acepta_contacto=True).json()["codigo"]
    assert not ruta.exists()  # aún no se ha demostrado que el correo sea de quien lo pide
    r = c.post("/lite", json={"dominio": "empresa.es", "correo": "si@empresa.es", "codigo": codigo,
                              "respuestas": OBLIGATORIAS})
    assert r.status_code == 200
    lineas = [json.loads(x) for x in ruta.read_text(encoding="utf-8").splitlines()]
    assert [x["correo"] for x in lineas] == ["si@empresa.es"]


def test_contacto_no_se_guarda_con_codigo_incorrecto(tmp_path, monkeypatch):
    """Quien escribe el correo de otra persona no puede darla de alta como contacto."""
    monkeypatch.delenv("AUDITORIA_CLAVE_DATOS", raising=False)
    ruta = tmp_path / "contactos.jsonl"
    c, _ = _app(contactos=ruta)
    codigo = _codigo(c, correo="otra@empresa.es", acepta_contacto=True).json()["codigo"]
    malo = f"{(int(codigo) + 1) % 10**6:06d}"
    for _ in range(lite_api.INTENTOS_CODIGO):
        r = c.post("/lite", json={"dominio": "empresa.es", "correo": "otra@empresa.es", "codigo": malo,
                                  "respuestas": OBLIGATORIAS})
        assert r.status_code == 403
    assert not ruta.exists()


def test_memoria_acotada():
    estado = lite_api.Estado()
    for i in range(lite_api.MAX_CLAVES + 10):
        estado.peticiones[f"ip:{i}"].append(0.0)
    estado.limitar("ip:nueva", 10, 3600, 10 * 86400)
    assert len(estado.peticiones) <= 2


def test_prueba_solo_en_local(monkeypatch, capsys):
    from auditoria import cli
    monkeypatch.setenv("AUDITORIA_LITE_PRUEBA", "1")
    assert cli.main(["lite-servidor", "--host", "0.0.0.0"]) == 2
    assert "127.0.0.1" in capsys.readouterr().err


def test_orden_lite_demo(capsys):
    from auditoria import cli
    assert cli.main(["lite", "gestoria-demo.es", "--demo", "--respuestas",
                     "doble_factor=no,verificar_pagos=si,formacion=si,plan_incidentes=si,copias=si"]) == 0
    salida = capsys.readouterr().out
    assert "🔴" in salida and "doble factor" in salida


def test_orden_lite_abierto(capsys):
    from auditoria import cli
    assert cli.main(["lite", "gestoria-demo.es", "--demo", "--abierto", "--respuestas",
                     "doble_factor=si,verificar_pagos=si,formacion=si,plan_incidentes=si,copias=si"]) == 0
    assert "🔒" not in capsys.readouterr().out
