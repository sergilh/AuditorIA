"""Carpetas compartidas, LAPS, navegadores, inicios sospechosos y móviles (DAT-04, ACC-07, PAR-07, INC-04, PRO-12)."""

from datetime import date, datetime, timezone
from pathlib import Path

from auditoria.conectores.moviles import evaluar_moviles, sin_soporte
from auditoria.instantanea import Instantanea
from auditoria.modelos import Estado
from auditoria.recolector.importar import a_evidencias, ficheros_demo, leer
from auditoria.recolector.reglas import (administrador_local, carpetas_compartidas, evaluar_recolector,
                                         inicios_fallidos, navegadores)

AHORA = datetime(2026, 12, 9, tzinfo=timezone.utc)
TODOS = {"cuenta": "Todos", "sid": "S-1-1-0", "tipo": "Allow"}


def _inst():
    inst = Instantanea(dominio="gestoria-demo.es")
    for f in ficheros_demo():
        a_evidencias(inst, leer(f))
    return inst


def test_reglas_con_la_demo(catalogo):
    inst = _inst()
    h = {x.control_id: x for x in evaluar_recolector(inst, catalogo)}
    assert h["DAT-04"].estado == Estado.NO_CUMPLE and "«Datos»" in h["DAT-04"].detalles[0]
    assert h["ACC-07"].estado == Estado.NO_CUMPLE
    assert any("«soporte» es administradora en 2 equipos" in d for d in h["ACC-07"].detalles)
    assert "PORTATIL-GERENCIA" not in " ".join(h["ACC-07"].detalles)  # tiene LAPS
    assert h["PAR-07"].estado == Estado.NO_CUMPLE
    assert h["INC-04"].estado == Estado.NO_CUMPLE and "45.155.205.12" in h["INC-04"].detalles[0]
    # los nombres de usuario llegan a la instantánea con seudónimo
    cuentas = inst.obtener("recolector/pc-recepcion/cuentas_locales").datos["cuentas"]
    assert cuentas[0]["nombre"] == "Administrador" and cuentas[1]["nombre"].startswith("usuario-")
    datos = inst.obtener("recolector/servidor/compartidos").datos["compartidos"]
    assert datos[0]["permisos"][0]["cuenta"] == "Todos" and datos[1]["permisos"][0]["cuenta"].startswith("usuario-")


def _eq(nombre="PC1", **extra):
    return {"nombre": nombre, "so": "windows", "software": [], "sistema": "Windows 11 Pro", **extra}


def test_carpetas_compartidas():
    def carpeta(derecho, ntfs):
        return {"nombre": "Datos", "permisos": [dict(TODOS, derecho=derecho)],
                "ntfs": None if ntfs is None else [{"cuenta": "Todos", "sid": "S-1-1-0", "derechos": ntfs,
                                                    "tipo": "Allow"}]}

    assert carpetas_compartidas([_eq()], None) is None
    assert carpetas_compartidas([_eq(compartidos=[])], None).estado == Estado.CUMPLE
    # escribir en el recurso pero solo leer en la carpeta: lectura
    assert carpetas_compartidas([_eq(compartidos=[carpeta("Full", "ReadAndExecute, Synchronize")])],
                                None).estado == Estado.PARCIAL
    assert carpetas_compartidas([_eq(compartidos=[carpeta("Change", "Modify, Synchronize")])],
                                None).estado == Estado.NO_CUMPLE
    assert carpetas_compartidas([_eq(compartidos=[carpeta("Full", "268435456")])], None).estado == Estado.NO_CUMPLE
    # sin permisos de la carpeta se decide con los del recurso
    assert carpetas_compartidas([_eq(compartidos=[carpeta("Read", None)])], None).estado == Estado.PARCIAL
    grupo = {"nombre": "Conta", "permisos": [{"cuenta": "X\\Conta", "sid": "S-1-5-21-9-9-9-1301", "derecho": "Full",
                                               "tipo": "Allow"}], "ntfs": []}
    assert carpetas_compartidas([_eq(compartidos=[grupo])], None).estado == Estado.CUMPLE
    # «Usuarios del dominio» también es acceso para todos
    dominio = {"nombre": "Comun", "permisos": [{"cuenta": "X\\Usuarios del dominio", "sid": "S-1-5-21-9-9-9-513",
                                                "derecho": "Change", "tipo": "Allow"}], "ntfs": None}
    assert carpetas_compartidas([_eq(compartidos=[dominio])], None).estado == Estado.NO_CUMPLE


def test_administrador_local():
    def eq(nombre, laps=None, activa=True):
        sid = f"S-1-5-21-{nombre}-1001"
        return _eq(nombre, cuentas_locales={
            "cuentas": [{"nombre": "soporte", "sid": sid, "activa": activa}],
            "administradores": [{"sid": sid}], "laps": {"windows_csp": laps}})

    assert administrador_local([_eq()], None) is None
    assert administrador_local([eq("A", laps=1), eq("B", activa=False)], None).estado == Estado.CUMPLE
    r = administrador_local([eq("A"), eq("B", laps=1)], None)
    assert r.estado == Estado.PARCIAL and r.resumen.startswith("1 equipo")
    r = administrador_local([eq("A"), eq("B")], None)
    assert r.estado == Estado.NO_CUMPLE and any("«soporte» es administradora en 2 equipos" in d for d in r.detalles)
    # un controlador de dominio no tiene cuentas locales: no cuenta
    assert administrador_local([_eq(cuentas_locales={"cuentas": [], "laps": {}})], None) is None


def test_navegadores():
    def eq(*programas, directivas=None):
        return _eq(software=[{"nombre": n, "version": v} for n, v in programas], navegadores=directivas)

    assert navegadores([eq(("Google Chrome", "159.0.1"), ("Microsoft Edge", "159.0.2"),
                           ("Mozilla Firefox (x64 es-ES)", "162.0"))], None, AHORA).estado == Estado.CUMPLE
    assert navegadores([eq(("Google Chrome", "155.0.1"))], None, AHORA).estado == Estado.PARCIAL
    # la 153 salió hace tres meses (ahora hay una versión cada dos semanas): atrasada, pero no medio año
    assert navegadores([eq(("Google Chrome", "153.0.1"))], None, AHORA).estado == Estado.PARCIAL
    assert navegadores([eq(("Google Chrome", "148.0.1"))], None, AHORA).estado == Estado.NO_CUMPLE
    assert navegadores([eq(("Mozilla Firefox", "140.0"))], None, AHORA).estado == Estado.NO_CUMPLE
    # la versión esperada avanza con el tiempo: dentro de un año la 159 está muy atrasada
    assert navegadores([eq(("Google Chrome", "159.0"))], None,
                       datetime(2027, 12, 9, tzinfo=timezone.utc)).estado == Estado.NO_CUMPLE
    # WebView2 y Firefox ESR no se miden con la versión normal
    assert navegadores([eq(("Microsoft Edge WebView2 Runtime", "100.0"), ("Mozilla Firefox ESR", "140.5"))],
                       None, AHORA) is None
    r = navegadores([eq(("Google Chrome", "159.0"), directivas={"chrome_actualizar": 0})], None, AHORA)
    assert r.estado == Estado.PARCIAL and "bloqueada" in r.detalles[0]


def test_calendario_de_navegadores():
    from auditoria.recolector.reglas import NAVEGADORES, _fecha_version, _version_esperada

    chrome, edge, firefox = (NAVEGADORES[n][1] for n in ("Chrome", "Edge", "Firefox"))
    casos = [(chrome, 152, date(2026, 8, 11)), (chrome, 155, date(2026, 10, 6)), (chrome, 162, date(2027, 2, 2)),
             (edge, 158, date(2026, 11, 19)), (edge, 163, date(2027, 2, 18)),
             (firefox, 161, date(2026, 11, 24)), (firefox, 164, date(2027, 1, 26))]
    for fechas, version, salida in casos:
        assert _fecha_version(fechas, version) == salida
    # en Navidad no hay versiones nuevas; después siguen cada dos semanas
    assert [_version_esperada(chrome, d) for d in (date(2026, 12, 7), date(2027, 1, 4), date(2027, 1, 19))] == \
        [158, 159, 161]


def test_inicios_fallidos_windows():
    def eq(origenes, cuentas):
        return _eq(inicios_fallidos={"dias": 7, "total": sum(v for _, v in origenes),
                                     "por_origen": [{"clave": k, "veces": v} for k, v in origenes],
                                     "por_cuenta": [{"clave": k, "veces": v} for k, v in cuentas]})

    assert inicios_fallidos([_eq()], None) is None
    assert inicios_fallidos([eq([("local", 3)], [("X\\ana", 3)])], None).estado == Estado.CUMPLE
    assert inicios_fallidos([eq([("192.168.1.5", 25)], [("X\\ana", 25)])], None).estado == Estado.PARCIAL
    assert inicios_fallidos([eq([("172.20.0.4", 2), ("8.8.4.4", 5)], [("X\\ana", 7)])],
                            None).estado == Estado.NO_CUMPLE


def test_moviles():
    assert sin_soporte("Android", "13") and not sin_soporte("Android", "14.0") and sin_soporte("iOS", "18.7.2")
    assert sin_soporte("iOS", "26.7") is False and sin_soporte("Windows", "10") is None
    assert evaluar_moviles([], [], "Microsoft 365", AHORA) is None
    ok = {"nombre": "iPhone", "sistema": "iOS", "version": "27.1", "gestionado": True}
    assert evaluar_moviles([ok], [], "x", AHORA).estado == Estado.CUMPLE
    assert evaluar_moviles([dict(ok, gestionado=False)], [], "x", AHORA).estado == Estado.PARCIAL
    assert evaluar_moviles([dict(ok, gestionado=False)], ["Protección de apps"], "x", AHORA).estado == Estado.CUMPLE
    assert evaluar_moviles([dict(ok, con_codigo=False)], [], "x", AHORA).estado == Estado.NO_CUMPLE
    assert evaluar_moviles([dict(ok, comprometido=True)], [], "x", AHORA).estado == Estado.NO_CUMPLE


def test_m365_y_google_en_la_demo(catalogo):
    from auditoria.conectores.demo import ClienteGoogleDemo, ClienteGraphDemo
    from auditoria.conectores.m365 import evaluar_m365
    from auditoria.conectores.workspace import evaluar_workspace

    h = {x.control_id: x for x in evaluar_m365(ClienteGraphDemo("premium", AHORA), catalogo, AHORA)[0]}
    assert h["INC-04"].estado == Estado.PARCIAL and "US" in h["INC-04"].detalles[0]
    assert h["PRO-12"].estado == Estado.NO_CUMPLE and "Galaxy A12" in h["PRO-12"].detalles[0]
    assert "iPhone antiguo" not in " ".join(h["PRO-12"].detalles)  # sin usar en 90 días
    g = {x.control_id: x for x in evaluar_workspace(ClienteGoogleDemo(AHORA), catalogo, AHORA)[0]}
    assert g["INC-04"].estado == Estado.NO_CUMPLE and "carlos.fiscal" in g["INC-04"].detalles[0]
    assert g["PRO-12"].estado == Estado.NO_CUMPLE and "Galaxy Tab A7" in g["PRO-12"].detalles[0]


def test_m365_inicios_de_riesgo(catalogo):
    from auditoria.conectores.m365 import DatosM365, inicios_sospechosos

    class Falso:
        def __init__(self, inicios):
            self.inicios = inicios

        def listar(self, ruta):
            return self.inicios

    def ini(u, pais="ES", err=0, riesgo="none"):
        return {"userPrincipalName": u, "location": {"countryOrRegion": pais}, "status": {"errorCode": err},
                "riskLevelDuringSignIn": riesgo, "riskState": "atRisk"}

    normales = [ini("ana@x.es") for _ in range(5)]
    assert inicios_sospechosos(DatosM365(Falso(normales), AHORA)).estado == Estado.CUMPLE
    r = inicios_sospechosos(DatosM365(Falso(normales + [ini("luis@x.es", riesgo="high")]), AHORA))
    assert r.estado == Estado.NO_CUMPLE
    # contraseñas fallidas y después un inicio correcto desde otro país: probable cuenta robada
    ataque = [ini("luis@x.es", "RU", err=50126) for _ in range(12)] + [ini("luis@x.es", "RU")]
    assert inicios_sospechosos(DatosM365(Falso(normales + ataque), AHORA)).estado == Estado.NO_CUMPLE


def test_recolector_no_lee_contrasenas():
    texto = (Path(__file__).parents[1] / "recolector" / "windows" / "recolector.ps1").read_text(encoding="utf-8-sig")
    seccion = texto.split("# --- Cuentas locales y LAPS")[1].split("# --- Actualización de los navegadores")[0]
    assert "ms-Mcs-AdmPwd" not in seccion and "Get-LapsADPassword" not in seccion
    assert "Get-LapsAADPassword" not in texto and "Get-Content" not in texto.split("# --- Carpetas compartidas")[1]


def test_laps_no_cuenta_la_cuenta_personal_del_usuario():
    def eq(nombre, cuenta, sid_final="1001"):
        sid = f"S-1-5-21-{nombre}-{sid_final}"
        return _eq(nombre, cuentas_locales={"cuentas": [{"nombre": cuenta, "sid": sid, "activa": True}],
                                            "administradores": [{"sid": sid}], "laps": {}})

    # el portátil de una persona con su propia cuenta de administrador: no es un problema de LAPS
    r = administrador_local([eq("SEERKIO", "serki")], None)
    assert r.estado == Estado.CUMPLE and "PRO-05" in " ".join(r.detalles)
    # la integrada, un nombre genérico o la misma cuenta en dos equipos sí
    assert administrador_local([eq("A", "Administrador", "500")], None).estado == Estado.PARCIAL
    assert administrador_local([eq("A", "soporte")], None).estado == Estado.PARCIAL
    assert administrador_local([eq("A", "ana"), eq("B", "ana")], None).estado == Estado.NO_CUMPLE
