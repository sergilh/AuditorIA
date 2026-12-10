"""Comprobaciones y reglas añadidas o corregidas en la revisión de áreas y metodología."""

from auditoria.catalogo import cargar_catalogo
from auditoria.escaneo import publicas, web
from auditoria.escaneo.contexto import Certificado, Contexto, ErrorFuente, RespuestaHTTP
from auditoria.modelos import Estado, Hallazgo, Respaldo, Severidad
from auditoria.recolector.reglas import _agregado
from auditoria.riesgos import cargar_escenarios, evaluar_riesgos, plan_de_accion, responsable

D = "empresa.es"


class Web:
    def __init__(self, antiguos=None, cuerpo="", cabeceras=None):
        self.antiguos, self.cuerpo, self.cabeceras = antiguos, cuerpo, cabeceras or {}

    def obtener(self, url):
        if url.startswith("http://"):
            return RespuestaHTTP(301, {"location": "https://" + url[7:]})
        return RespuestaHTTP(200, self.cabeceras, self.cuerpo)

    def certificado(self, host):
        return Certificado(valido=True, dias_restantes=90)

    def protocolos_antiguos(self, host):
        return self.antiguos


class RDAP:
    def __init__(self, estados):
        self._estados = estados

    def caducidad(self, dominio):
        return None

    def estados(self, dominio):
        return self._estados


def test_tls_antiguo(falso):
    assert web.comprobar_tls(Contexto(falso({}), web=Web(["TLS 1.0"])), D).estado == Estado.NO_CUMPLE
    assert web.comprobar_tls(Contexto(falso({}), web=Web([])), D).estado == Estado.CUMPLE
    # Si este Python no sabe hablar TLS 1.0, no se inventa el resultado.
    assert web.comprobar_tls(Contexto(falso({}), web=Web(None)), D).estado == Estado.NO_EVALUADO


def test_bloqueo_del_dominio(falso):
    def estado(estados):
        return publicas.comprobar_bloqueo(Contexto(falso({}), rdap=RDAP(estados)), D).estado

    assert estado(["client transfer prohibited", "client delete prohibited"]) == Estado.CUMPLE
    assert estado(["client delete prohibited"]) == Estado.PARCIAL
    assert estado(["active"]) == Estado.NO_CUMPLE
    assert estado(None) == Estado.NO_EVALUADO  # .es y otros registros sin RDAP


def test_gestor_de_contenidos_antiguo(falso):
    cuerpo = '<html><head><meta name="generator" content="WordPress 5.8.1"></head></html>'
    res = publicas.comprobar_versiones(Contexto(falso({}), web=Web(cuerpo=cuerpo)), D)
    assert res.estado == Estado.NO_CUMPLE and "WordPress" in res.resumen


def test_cookie_de_sesion_sin_atributos(falso):
    cab = {"set-cookie": "PHPSESSID=abc; path=/\n_ga=1; Secure", "strict-transport-security": "max-age=31536000"}
    res = web.comprobar_cabeceras(Contexto(falso({}), web=Web(cabeceras=cab)), D)
    assert any("PHPSESSID" in d and "Secure" in d and "HttpOnly" in d for d in res.detalles)


def test_exposicion_incluye_servidor_de_correo_propio(falso):
    zona = {(D, "MX"): ["10 correo.empresa.es.", "20 empresa-es.mail.protection.outlook.com."],
            ("correo.empresa.es", "A"): ["203.0.113.9"]}

    class Expo:
        def host(self, ip):
            return {"ports": [443, 3389]} if ip == "203.0.113.9" else None

    res = publicas.comprobar_servicios(Contexto(falso(zona), exposicion=Expo()), D)
    assert res.estado == Estado.NO_CUMPLE and "correo.empresa.es" in res.detalles[0]


def test_cumple_exige_datos_de_casi_todos_los_equipos():
    pocos = _agregado([("A", True), ("B", None), ("C", None), ("D", None)], "antivirus", "tienen antivirus", "Sin")
    assert pocos.estado == Estado.PARCIAL and "1 de 4" in pocos.resumen
    casi = _agregado([("A", True)] * 4 + [("E", None)], "antivirus", "tienen antivirus", "Sin")
    assert casi.estado == Estado.CUMPLE


def test_riesgo_pesa_mas_lo_grave():
    """Con el mismo número de controles fallando, fallar en copias sube más el ransomware que fallar en algo leve."""
    catalogo = cargar_catalogo()
    escenarios = [e for e in cargar_escenarios(catalogo) if e.id == "R01"]

    def nivel(malo):
        hallazgos = {c: Hallazgo(control_id=c, estado=Estado.CUMPLE, respaldo=Respaldo.VERIFICADO,
                                 severidad=Severidad.BAJA, resumen="") for c in escenarios[0].controles}
        hallazgos[malo] = hallazgos[malo].model_copy(update={"estado": Estado.NO_CUMPLE})
        return evaluar_riesgos(escenarios, catalogo, hallazgos)[0].cobertura

    assert nivel("COP-02") < nivel("PRO-07")


def test_reduccion_ignora_lo_que_no_aplica():
    catalogo = cargar_catalogo()
    escenarios = cargar_escenarios(catalogo)
    base = {"MFA-01": Hallazgo(control_id="MFA-01", estado=Estado.NO_CUMPLE, respaldo=Respaldo.VERIFICADO,
                               severidad=Severidad.CRITICA, resumen="")}
    con_na = dict(base, **{c: Hallazgo(control_id=c, estado=Estado.NO_APLICA, respaldo=Respaldo.DECLARADO,
                                       severidad=Severidad.BAJA, resumen="") for c in ("MFA-03", "MFA-04")})

    def reduccion(h):
        acciones = plan_de_accion(catalogo, h, evaluar_riesgos(escenarios, catalogo, h))
        return next(a.reduccion for a in acciones if a.control_id == "MFA-01")

    assert reduccion(con_na) > reduccion(base)


def test_responsables():
    c = cargar_catalogo()
    assert responsable(c["RED-07"]) == "proveedor_it" and responsable(c["ACC-08"]) == "proveedor_it"
    assert responsable(c["ACC-01"]) == "proveedor_it"  # se comprueba en los sistemas
    assert responsable(c["LEG-05"]) == "empresa" and responsable(c["FOR-03"]) == "empresa"


def test_office_2021_sin_soporte():
    from auditoria.recolector.reglas import _problema_software

    assert _problema_software({"nombre": "Microsoft Office LTSC Professional Plus 2021", "version": "16.0"})
    assert _problema_software({"nombre": "Microsoft Office Hogar y Empresas 2024", "version": "16.0"}) is None


def test_un_solo_equipo_mal_no_cumple():
    from auditoria.recolector.reglas import _por_numero

    r = _por_numero(["PC1"], 1, "Equipos con SMBv1 activo", "Ninguno")
    assert r.estado == Estado.NO_CUMPLE
    r = _por_numero(["PC1"], 5, "Equipos con SMBv1 activo", "Ninguno")
    assert r.estado == Estado.PARCIAL


def test_powershell_lista_de_uno_suelta():
    """PowerShell 5.1 convierte una lista de un elemento en el elemento suelto (lo halló el laboratorio)."""
    from auditoria.recolector.reglas import inicios_fallidos

    eq = {"nombre": "PC1", "inicios_fallidos": {"dias": 7, "total": 3,
                                                "por_origen": {"clave": "local", "veces": 3},
                                                "por_cuenta": {"clave": "PC1\\ana", "veces": 3}}}
    r = inicios_fallidos([eq], None)
    assert r.estado == Estado.CUMPLE


def test_redaccion_genero_y_mayusculas():
    from auditoria.recolector.reglas import _cuantos, _los, _mayuscula, _ninguno

    assert _cuantos(1, "carpeta compartida", "carpetas compartidas", todos=True) == "La única carpeta compartida"
    assert _ninguno(3, "cuenta", "cuentas") == "Ninguna de las 3 cuentas"
    assert _mayuscula(_los(1, "ordenador Windows visto", "x")) == "El único ordenador Windows visto"


def test_bloqueo_por_suspension_con_clave():
    from auditoria.recolector.importar import _bloqueo_por_suspension

    b = {"suspension_segundos": {"ac": 600, "dc": 300}, "clave_al_volver": {"ac": 1, "dc": 1}}
    assert _bloqueo_por_suspension(b, "sobremesa") == 600
    assert _bloqueo_por_suspension(b, "portatil") == 600
    assert _bloqueo_por_suspension({**b, "clave_al_volver": {"ac": 0, "dc": 1}}, "sobremesa") is None
    assert _bloqueo_por_suspension({**b, "suspension_segundos": {"ac": 0, "dc": 300}}, "portatil") is None


def test_informes_siempre_en_la_raiz_del_repositorio(tmp_path):
    from auditoria.cli import _carpeta_informes

    (tmp_path / "pyproject.toml").write_text("")
    (tmp_path / "src" / "auditoria").mkdir(parents=True)
    (tmp_path / "recolector" / "windows").mkdir(parents=True)
    assert _carpeta_informes(tmp_path / "recolector" / "windows") == (tmp_path / "informes").resolve()


def test_seccion_vacia_de_powershell_es_sin_dato(tmp_path):
    """PowerShell 5.1 escribe {} cuando una sección no devuelve nada (lo halló Sergi: carpeta «None»)."""
    import json

    from auditoria.recolector.importar import FORMATO, leer

    ruta = tmp_path / "pc.json"
    ruta.write_text(json.dumps({"formato": FORMATO, "version": 1, "sistema_operativo": "windows",
                                "compartidos": {}, "cifrado": {}}), encoding="utf-8")
    datos = leer(ruta)
    assert datos["compartidos"] is None and datos["cifrado"] is None


def test_aparatos_sin_identificar_y_mac_privada():
    from auditoria.recolector.reglas import _mac_privada

    assert _mac_privada("B21C2A") and _mac_privada("5E32AF") and _mac_privada("463F32")
    assert not _mac_privada("00606B")


def test_inicios_fallidos_dice_cuantos_dias_ha_podido_mirar():
    from auditoria.recolector.reglas import inicios_fallidos

    eq = {"nombre": "PC1", "inicios_fallidos": {"dias": 7, "total": 0}, "registros": {"dias_seguridad": 2}}
    r = inicios_fallidos([eq], None)
    assert r.estado == Estado.CUMPLE and "2 días" in r.resumen and "solo guarda 2 días" in r.detalles[0]


def test_codex_se_delata_por_sus_cuentas():
    from auditoria.recolector.ia import detectar_por_cuentas

    assert detectar_por_cuentas([{"nombre": "CodexSandboxOnline"}])[0]["herramienta"] == "Codex (OpenAI)"
    assert detectar_por_cuentas([{"nombre": "serki"}]) == []


def test_macros_no_aplican_sin_office():
    from auditoria.recolector.reglas import macros

    sin = {"nombre": "PC1", "macros": "predeterminado", "software": [{"nombre": "Node.js"}]}
    assert macros([sin], None).estado == Estado.NO_APLICA
    con = {**sin, "software": [{"nombre": "Microsoft 365 - es-es"}]}
    assert macros([con], None).estado == Estado.PARCIAL


def test_navegadores_protegidos_extensiones_y_navegacion_segura():
    from auditoria.recolector.reglas import navegadores_protegidos

    def eq(*ext, **directivas):
        return {"nombre": "PC1", "extensiones": list(ext), "navegadores": directivas}

    gestor = {"navegador": "Chrome", "nombre": "Bitwarden", "todas_las_webs": True, "de_la_tienda": True}
    rara = {"navegador": "Chrome", "nombre": "Cupones Gratis", "todas_las_webs": True, "de_la_tienda": True}
    fuera = {"navegador": "Edge", "nombre": "Ayudante", "todas_las_webs": True, "de_la_tienda": False}
    assert navegadores_protegidos([eq(gestor)], None).estado == Estado.CUMPLE
    r = navegadores_protegidos([eq(gestor, rara)], None)
    assert r.estado == Estado.PARCIAL and "Cupones Gratis" in " ".join(r.detalles)
    r = navegadores_protegidos([eq(fuera)], None)
    assert r.estado == Estado.NO_CUMPLE and "fuera de la tienda" in " ".join(r.detalles)
    r = navegadores_protegidos([eq(gestor, perfiles_sin_navegacion_segura=1)], None)
    assert r.estado == Estado.NO_CUMPLE and "navegación segura desactivada" in " ".join(r.detalles)
    assert navegadores_protegidos([{"nombre": "PC1", "extensiones": None, "navegadores": None}], None) is None
    # una VPN de la tienda con permiso de proxy se revisa; una extensión señalada por robar datos no cumple
    vpn = {"navegador": "Edge", "nombre": "Windscribe VPN", "todas_las_webs": True, "de_la_tienda": True,
           "permisos_delicados": ["proxy", "management"]}
    r = navegadores_protegidos([eq(vpn)], None)
    assert r.estado == Estado.PARCIAL and "permisos: proxy, management" in " ".join(r.detalles)
    urban = {"navegador": "Edge", "nombre": "Urban Browser Guard", "todas_las_webs": True, "de_la_tienda": True}
    r = navegadores_protegidos([eq(urban)], None)
    assert r.estado == Estado.NO_CUMPLE and "conversaciones con asistentes de IA" in " ".join(r.detalles)
