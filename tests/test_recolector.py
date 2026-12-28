import json
from pathlib import Path

import pytest

from auditoria.cli import main
from auditoria.instantanea import Instantanea
from auditoria.modelos import Estado
from auditoria.recolector.importar import (ErrorRecolector, equipos_de, ficheros_demo, importar, leer,
                                           normalizar)
from auditoria.recolector.reglas import evaluar_recolector


@pytest.fixture
def demo():
    inst = Instantanea(dominio="gestoria-demo.es")
    importar(inst, ficheros_demo(), demostracion=True)
    return inst


def _demo(nombre):
    return json.loads(next(p for p in ficheros_demo() if nombre in p.name).read_text(encoding="utf-8"))


def test_leer_rechaza_ficheros_ajenos(tmp_path):
    otro = tmp_path / "x.json"
    otro.write_text('{"hola": 1}', encoding="utf-8")
    with pytest.raises(ErrorRecolector):
        leer(otro)
    roto = tmp_path / "y.json"
    roto.write_text("{", encoding="utf-8")
    with pytest.raises(ErrorRecolector):
        leer(roto)


def test_leer_utf16_de_powershell(tmp_path):
    f = tmp_path / "pc.json"
    f.write_bytes(json.dumps(_demo("pc-recepcion")).encode("utf-16"))
    assert leer(f)["equipo"]["nombre"] == "PC-RECEPCION"


def test_normalizar_windows():
    inst = Instantanea(dominio="x.es")
    pc = normalizar(_demo("pc-recepcion"), inst)
    assert (pc.so, pc.soportado, pc.cifrado_ok, pc.cortafuegos_ok) == ("windows", False, False, False)
    assert pc.bloqueo_segundos is None and pc.bloqueo_conocido
    assert len(pc.administradores) == 2 and all(a.startswith("usuario-") for a in pc.administradores)
    assert "Escritorio remoto activo sin NLA" in pc.servicios_riesgo
    gerencia = normalizar(_demo("portatil-gerencia"), inst)
    assert gerencia.soportado and gerencia.cifrado_ok and gerencia.macros == "directiva"
    assert gerencia.administradores == [] and gerencia.bloqueo_segundos == 600
    comercial = normalizar(_demo("portatil-comercial"), inst)
    assert comercial.antivirus_ok is False and comercial.bloqueo_segundos == 1200


def test_soporte_de_windows_server_por_fecha():
    datos = _demo("servidor")
    assert datos["sistema"]["compilacion"] == 14393  # Windows Server 2016: soporte hasta el 12-1-2027 incluido
    for recogido, compilacion, soportado in (("2027-01-12T10:00:00Z", 14393, True), ("2027-01-13T10:00:00Z", 14393, False),
                                             ("2027-01-13T10:00:00Z", 17763, True), ("2027-01-13T10:00:00Z", 20348, True),
                                             ("2026-12-01T10:00:00Z", 9600, False)):
        datos["recogido"], datos["sistema"]["compilacion"] = recogido, compilacion
        assert normalizar(datos, Instantanea(dominio="x.es")).soportado is soportado, (recogido, compilacion)


@pytest.mark.parametrize("crudo", [b"\xff\xfe\x00", b"\x80\x81", b"[" * 200_000])
def test_fichero_ilegible_da_un_error_claro(tmp_path, crudo):
    (tmp_path / "x.json").write_bytes(crudo)
    with pytest.raises(ErrorRecolector, match="no es un JSON"):
        leer(tmp_path / "x.json")


def test_powershell_lista_de_un_elemento():
    """ConvertTo-Json convierte listas de un elemento en objetos sueltos."""
    datos = _demo("portatil-comercial")
    datos["cifrado"] = datos["cifrado"][0]
    datos["antivirus"]["productos"] = datos["antivirus"]["productos"][0]
    e = normalizar(datos, Instantanea(dominio="x.es"))
    assert e.cifrado_ok is False and e.antivirus_ok is False


def test_normalizar_mac():
    mac = normalizar(_demo("macbook"), Instantanea(dominio="x.es"))
    assert (mac.so, mac.soportado, mac.cifrado_ok, mac.cortafuegos_ok) == ("macos", True, True, False)
    assert mac.bloqueo_segundos == 300
    assert mac.dias_ultimo_parche == 5  # 2-12-2026 → 7-12-2026
    assert "Compartir pantalla activo" in mac.servicios_riesgo
    viejo = _demo("macbook")
    viejo["sistema"]["version"] = "14.7"
    assert normalizar(viejo, Instantanea(dominio="x.es")).soportado is False


def test_evidencias_sin_nombres_de_usuario(demo):
    texto = json.dumps(demo.para_agentes(), ensure_ascii=False)
    for nombre in ("recepcion\\\\", "laura.antigua", "becario2024", '"diseno"'):
        assert nombre not in texto
    assert "seudonimos" not in demo.para_agentes()
    assert demo.revelar(demo.seudonimo("laura.antigua")) == "laura.antigua"
    assert demo.obtener("recolector/servidor/directorio").agente == "identidad"
    assert demo.obtener("recolector/servidor/red").agente == "red"
    assert len(equipos_de(demo)) == 6


def test_reglas_demo(demo, catalogo):
    h = {x.control_id: x for x in evaluar_recolector(demo, catalogo)}
    assert h["PAR-03"].estado == Estado.NO_CUMPLE
    assert h["PRO-03"].estado == Estado.PARCIAL and "PORTATIL-COMERCIAL" in h["PRO-03"].detalles[0]
    assert h["CON-03"].estado == Estado.NO_CUMPLE
    assert h["ACC-02"].estado == Estado.NO_CUMPLE and "laura.antigua" in h["ACC-02"].detalles[0]
    assert "recepcion" in " ".join(h["PRO-05"].evidencia["usuarios_admin"]).lower()
    for x in h.values():
        assert x.evidencia["citas"] and not demo.citas_invalidas(x.evidencia["citas"])


def test_cli_recolector_demo_e_informe(tmp_path, capsys):
    assert main(["recolector", "gestoria-demo.es", "--demo", "--carpeta", str(tmp_path)]) == 0
    assert (tmp_path / "gestoria-demo.es.recolector.json").exists()
    inst = Instantanea.cargar(tmp_path / "gestoria-demo.es.instantanea.json")
    assert inst.recogidas[0].demostracion
    assert main(["informe", "--recolector", str(tmp_path / "gestoria-demo.es.recolector.json"),
                 "--dominio", "gestoria-demo.es", "--salida", str(tmp_path / "inf.md")]) == 0
    assert "PORTATIL-COMERCIAL" in (tmp_path / "inf.md").read_text(encoding="utf-8")


def test_cli_recolector_ficheros_reales(tmp_path):
    origen = tmp_path / "usb"
    origen.mkdir()
    (origen / "auditoria-mac.json").write_text(json.dumps(_demo("macbook")), encoding="utf-8")
    carpeta = tmp_path / "informes"
    assert main(["recolector", "cliente.es", str(origen), "--carpeta", str(carpeta), "--sin-vulnerabilidades"]) == 0
    inst = Instantanea.cargar(carpeta / "cliente.es.instantanea.json")
    assert not inst.recogidas[0].demostracion and len(equipos_de(inst)) == 1
    malo = tmp_path / "malo.json"
    malo.write_text("{}", encoding="utf-8")
    assert main(["recolector", "cliente.es", str(malo), "--carpeta", str(carpeta)]) == 2


def test_tareas_de_windows_no_cuentan_como_copias():
    datos = _demo("pc-recepcion")
    datos["copias"]["tareas_programadas"] = [{"nombre": "RegIdleBackup", "ruta": "\\Microsoft\\Windows\\Registry\\",
                                              "estado": "Ready"}]
    assert normalizar(datos, Instantanea(dominio="x.es")).copias == []


def test_reglas_de_red_equipos_y_cuentas(demo, catalogo):
    h = {x.control_id: x for x in evaluar_recolector(demo, catalogo)}
    esperado = {"RED-04": Estado.NO_CUMPLE, "RED-05": Estado.PARCIAL, "RED-06": Estado.NO_CUMPLE,
                "RED-07": Estado.NO_CUMPLE, "RED-08": Estado.PARCIAL, "RED-09": Estado.CUMPLE,
                "RED-10": Estado.PARCIAL, "PRO-08": Estado.CUMPLE, "PRO-09": Estado.CUMPLE,
                "PRO-10": Estado.NO_CUMPLE, "COP-05": Estado.PARCIAL, "PAR-05": Estado.NO_CUMPLE,
                "PAR-06": Estado.PARCIAL, "CON-04": Estado.NO_CUMPLE, "CON-05": Estado.CUMPLE,
                "CON-06": Estado.CUMPLE, "ACC-04": Estado.CUMPLE, "ACC-05": Estado.PARCIAL}
    assert {c: h[c].estado for c in esperado} == esperado
    assert "Telnet" in h["RED-04"].resumen and "192.168.1.30" in h["RED-04"].detalles[0]
    assert any("CVE-2025-8088" in d for d in h["PAR-05"].detalles)
    assert h["RED-04"].evidencia["citas"] == ["recolector/servidor/red"]
    assert all(c.startswith("recolector/") and c.endswith("/software") for c in h["PAR-06"].evidencia["citas"])
    # cada control lo puede revisar el agente de su área con las evidencias que cita
    from auditoria.instantanea import agente_de_area
    for x in h.values():
        agente = agente_de_area(catalogo[x.control_id].area)
        assert not demo.citas_invalidas(x.evidencia["citas"], agente), x.control_id


def test_software_sin_soporte_y_acceso_remoto():
    from auditoria.recolector.reglas import _problema_software, acceso_remoto

    assert _problema_software({"nombre": "Microsoft Office Profesional Plus 2016", "version": "16.0.4266"})
    assert _problema_software({"nombre": "Microsoft 365 Apps para empresas - es-es", "version": "16.0.1"}) is None
    assert _problema_software({"nombre": "WinRAR 7.13 (64 bits)", "version": "7.13.0"}) is None
    assert _problema_software({"nombre": "7-Zip 23.01 (x64)", "version": "23.01"})
    assert _problema_software({"nombre": "Java 8 Update 471", "version": "8.0.4710"}) is None
    eqs = [{"nombre": "PC1", "software": [{"nombre": "AnyDesk"}, {"nombre": "TeamViewer"}]},
           {"nombre": "PC2", "software": [{"nombre": "Google Chrome"}]}]
    r = acceso_remoto(eqs, None)
    assert r.estado == Estado.NO_CUMPLE and r.evidencia["marcas"] == ["AnyDesk", "TeamViewer"]
    assert acceso_remoto([{"nombre": "PC2", "software": [{"nombre": "Chrome"}]}], None).estado == Estado.CUMPLE


def _zip_sonda(tmp_path, objetivos, ficheros=None, extra=None):
    import zipfile

    ruta = tmp_path / "sonda-SERVIDOR-20261208-1200.zip"
    manifiesto = {"formato": "auditoria-sonda", "version": 1, "recogido": "2026-12-08T12:00:00Z",
                  "equipo_sonda": "SERVIDOR", "credencial": "dominio", "red_revisada": True, "objetivos": objetivos}
    with zipfile.ZipFile(ruta, "w") as z:
        z.writestr("sonda.json", json.dumps(manifiesto))
        for f in ficheros if ficheros is not None else ficheros_demo():
            z.write(f, f.name)
        for nombre, contenido in (extra or {}).items():
            z.writestr(nombre, contenido)
    return ruta


OBJETIVOS = [
    {"equipo": "PC-RECEPCION", "ip": "192.168.1.41", "origen": ["directorio", "red"], "estado": "leido",
     "motivo": None, "fichero": "auditoria-pc-recepcion.json"},
    {"equipo": "PC-ALMACEN", "ip": None, "origen": ["directorio"], "estado": "sin_respuesta",
     "motivo": "No responde", "fichero": None},
    {"equipo": "PORTATIL-NUEVO", "ip": "192.168.1.77", "origen": ["red"], "estado": "wmi_bloqueado",
     "motivo": "Cortafuegos", "fichero": None},
]


def test_zip_de_la_sonda_y_cobertura(tmp_path, catalogo):
    from auditoria.recolector.importar import extraer_zip

    rutas = extraer_zip(_zip_sonda(tmp_path, OBJETIVOS, extra={"../../fuera.json": json.dumps(
        {"formato": "auditoria-sonda", "version": 1, "objetivos": []})}), tmp_path / "x")
    assert all(r.parent == tmp_path / "x" for r in rutas)  # sin rutas que salgan de la carpeta
    inst = Instantanea(dominio="gestoria-demo.es")
    equipos = importar(inst, rutas)
    assert len(equipos) == 6 and inst.obtener("sonda/cobertura")
    h = {x.control_id: x for x in evaluar_recolector(inst, catalogo)}
    red09 = h["RED-09"]
    assert red09.estado == Estado.PARCIAL and "PC-ALMACEN (no responde)" in red09.detalles[0]
    assert "PORTATIL-NUEVO (WMI bloqueado)" in red09.detalles[0]
    assert "sonda/cobertura" in red09.evidencia["citas"]


def test_zip_no_valido(tmp_path):
    from auditoria.recolector.importar import extraer_zip

    malo = tmp_path / "malo.zip"
    malo.write_bytes(b"no es un zip")
    with pytest.raises(ErrorRecolector):
        extraer_zip(malo, tmp_path / "x")
    with pytest.raises(ErrorRecolector):
        extraer_zip(_zip_sonda(tmp_path, OBJETIVOS, ficheros=[], extra={"otro.json": "{}"}), tmp_path / "y")


def test_cli_recolector_con_zip(tmp_path, capsys):
    zip_ = _zip_sonda(tmp_path, OBJETIVOS)
    assert main(["recolector", "gestoria-demo.es", str(zip_), "--carpeta", str(tmp_path / "informes"), "--sin-vulnerabilidades"]) == 0
    salida = capsys.readouterr().out
    assert "RED-09" in salida and "PC-ALMACEN" in salida


def test_seguridad_wifi():
    from auditoria.recolector.importar import seguridad_wifi

    assert seguridad_wifi("open", "none") == "abierta"
    assert seguridad_wifi("open", "WEP") == "wep"
    assert seguridad_wifi("WPA2PSK", "AES") == "wpa2"
    assert seguridad_wifi("WPA2PSK", "TKIP") == "wpa"
    assert seguridad_wifi("WPA3SAE", "AES") == "wpa3"
    assert seguridad_wifi("WPA2", "AES") == "empresarial"
    assert seguridad_wifi("spairport_security_mode_wpa2_personal") == "wpa2"
    assert seguridad_wifi("spairport_security_mode_wpa2_wpa3_personal") == "wpa2"
    assert seguridad_wifi("spairport_security_mode_none") == "abierta"
    assert seguridad_wifi("spairport_security_mode_wpa2_enterprise") == "empresarial"
    assert seguridad_wifi(None) == "desconocida"


def test_wifi_demo_con_seudonimos(demo, catalogo):
    inst = demo
    evs = inst.buscar(tipo="equipo_wifi")
    assert len(evs) == 5
    texto = json.dumps([e.datos for e in evs])
    assert "Gestoria-Oficina" not in texto and "Hotel-Playa-WiFi" not in texto and "wifi-" in texto
    h = {x.control_id: x for x in evaluar_recolector(inst, catalogo)}
    assert h["RED-01"].estado == Estado.CUMPLE and "Gestoria-Oficina" in h["RED-01"].detalles[0]
    assert h["RED-12"].estado == Estado.PARCIAL and "Hotel-Playa-WiFi" in h["RED-12"].detalles[0]
    assert "Aeropuerto-Free" not in " ".join(h["RED-12"].detalles)  # guardada sin conexión automática


def test_wifi_abierta_no_cumple(catalogo):
    from auditoria.recolector.reglas import wifi_protegida

    eqs = [{"nombre": "PC1", "wifi": {"conectada": "wifi-1", "seguridad_conectada": "abierta"}},
           {"nombre": "PC2", "wifi": {"conectada": "wifi-2", "seguridad_conectada": "wpa2"}},
           {"nombre": "PC3", "wifi": None}]
    assert wifi_protegida(eqs, None).estado == Estado.NO_CUMPLE
    eqs[0]["wifi"]["seguridad_conectada"] = "wpa"
    assert wifi_protegida(eqs, None).estado == Estado.PARCIAL
    assert wifi_protegida([{"nombre": "PC3", "wifi": {"adaptador": False}}], None) is None


@pytest.mark.parametrize("script", ["recolector.ps1", "sonda.ps1"])
def test_powershell_no_pisa_sus_parametros(script):
    """PowerShell no distingue mayúsculas: `$red = ...` cambiaba el parámetro -Red y la red no se revisaba."""
    import re
    from pathlib import Path

    texto = (Path(__file__).parents[1] / "recolector" / "windows" / script).read_text(encoding="utf-8-sig")
    bloque = re.search(r"param\s*\((.*?)\n\)", texto, re.S | re.I).group(1)
    parametros = {p.lower() for p in re.findall(r"\$(\w+)", bloque)}
    cuerpo = texto[texto.index(bloque) + len(bloque):]
    asignados = {v.lower() for v in re.findall(r"^\s*\$(\w+)\s*=", cuerpo, re.M)}
    pisados = parametros & asignados - {"credencial"}  # la sonda pide la credencial si no se pasó: es a propósito
    assert not pisados, f"Variables que pisan parámetros: {pisados}"


def test_equipo_repetido_cuenta_una_vez(tmp_path):
    datos = _demo("pc-recepcion")
    viejo, nuevo = dict(datos, recogido="2026-11-01T10:00:00Z"), dict(datos, recogido="2026-12-01T10:00:00Z")
    rutas = []
    for nombre, d in (("auditoria-a.json", nuevo), ("auditoria-b.json", viejo)):
        (tmp_path / nombre).write_text(json.dumps(d), encoding="utf-8")
        rutas.append(tmp_path / nombre)
    inst = Instantanea(dominio="x.es")
    equipos = importar(inst, rutas)
    assert len(equipos) == 1 and equipos[0].recogido == "2026-12-01T10:00:00Z"


def _restauracion(tmp_path, **cambios):
    datos = {"formato": "auditoria-restauracion", "version": 1, "equipo": "SERVIDOR", "recogido": "2026-12-08T10:00:00Z",
             "sistema": "Veeam", "fecha_copia": "2026-12-07", "minutos": 20, "comparados": 120, "coinciden": 120,
             "distintos": 0, "faltan": 0, "posteriores": 3, "limite_alcanzado": False, "ejemplos": [], **cambios}
    ruta = tmp_path / "restauracion-SERVIDOR.json"
    ruta.write_text(json.dumps(datos), encoding="utf-8")
    return ruta


@pytest.mark.parametrize("cambios, estado", [
    ({}, Estado.CUMPLE),
    ({"coinciden": 118, "distintos": 1, "faltan": 1, "ejemplos": ["falta: Nóminas/Ana Pérez.pdf"]}, Estado.PARCIAL),
    ({"coinciden": 60, "faltan": 60}, Estado.NO_CUMPLE),
    ({"comparados": 4, "coinciden": 4}, Estado.PARCIAL),
    ({"comparados": 0, "coinciden": 0}, Estado.NO_CUMPLE),
])
def test_prueba_de_restauracion(tmp_path, catalogo, cambios, estado):
    from auditoria.recolector.importar import es_de_equipo

    ruta = _restauracion(tmp_path, **cambios)
    assert not es_de_equipo(ruta)
    inst = Instantanea(dominio="x.es")
    assert importar(inst, [ruta]) == []
    ev = inst.buscar(tipo="prueba_restauracion")[0]
    assert ev.agente == "copias" and "Ana Pérez" not in json.dumps(ev.datos, ensure_ascii=False)
    h = {x.control_id: x for x in evaluar_recolector(inst, catalogo)}
    assert h["COP-03"].estado == estado
    if cambios.get("ejemplos"):
        assert "Nóminas/Ana Pérez.pdf" in " ".join(h["COP-03"].detalles)  # el consultor ve el nombre real


def test_restauracion_no_valida(tmp_path):
    with pytest.raises(ErrorRecolector):
        leer(_restauracion(tmp_path, comparados=-1))
    with pytest.raises(ErrorRecolector):
        leer(_restauracion(tmp_path, fecha_copia="ayer"))


def test_powershell_sin_variable_seguida_de_dos_puntos():
    """En PowerShell "$x: texto" no compila (lo toma por una unidad); hay que escribir "${x}: texto"."""
    import re

    raiz = Path(__file__).parents[1]
    patron = re.compile(r"\$(?!env:|script:|global:|local:|using:|private:)\w+:(?!:)")
    for ps in list((raiz / "recolector").rglob("*.ps1")) + list((raiz / "scripts").glob("*.ps1")):
        for n, linea in enumerate(ps.read_text(encoding="utf-8-sig").splitlines(), 1):
            assert not patron.search(linea), f"{ps.name}:{n}: {linea.strip()}"


def test_wifi_por_cable_mira_la_guardada_al_alcance_e_invitados():
    from auditoria.recolector.importar import seguridad_anunciada, wifi_normalizada
    from auditoria.recolector.reglas import wifi_protegida

    assert seguridad_anunciada("WPA2-Personal", "CCMP") == "wpa2"
    assert seguridad_anunciada("WPA3-Personal", "CCMP") == "wpa3"
    assert seguridad_anunciada("Abierta", "Ninguno") == "abierta"
    assert seguridad_anunciada("WPA2-Empresa", "CCMP") == "empresarial"
    inst = Instantanea(dominio="x.es")
    w = wifi_normalizada({"adaptador": True, "conectada": None, "perfiles": [
        {"red": "Oficina", "autenticacion": "WPA2PSK", "cifrado": "AES", "automatica": True}],
        "cercanas": [{"red": "Oficina", "guardada": True, "mismo_router": True, "autenticacion": "WPA-Personal",
                      "cifrado": "TKIP"},
                     {"red": "Oficina-Guest", "guardada": False, "mismo_router": True, "autenticacion": "WPA2-Personal",
                      "cifrado": "CCMP"}]}, inst)
    assert "Oficina" not in json.dumps(w)  # nombres con seudónimo
    r = wifi_protegida([{"nombre": "PC1", "wifi": w}], None)
    texto = " ".join(r.detalles)
    assert r.estado == Estado.PARCIAL and "van por cable" in texto and "red de invitados" in texto


def test_copias_tienen_que_haber_funcionado_hace_poco():
    """Un programa o una tarea de copia instalados no bastan: hace falta ver una copia correcta reciente."""
    from auditoria.recolector.reglas import copia_puestos

    def equipo(**copias):
        datos = _demo("pc-recepcion")
        datos["recogido"] = "2026-12-10T10:00:00Z"
        datos["copias"] = {"software": [], "tareas_programadas": [], "historial_archivos": False,
                           "onedrive_carpetas": False, **copias}
        e = normalizar(datos, Instantanea(dominio="x.es"))
        return {"nombre": e.nombre, "tipo": "portatil", "copias": e.copias, "copia_reciente": e.copia_reciente}

    tarea = {"nombre": "Copia nocturna", "ruta": "\\", "estado": "Ready", "ultima": "2026-12-09T23:00:00Z", "resultado": 0}
    assert copia_puestos([equipo(tareas_programadas=[tarea])], None).estado == Estado.CUMPLE
    vieja = {**tarea, "ultima": "2026-10-01T23:00:00Z"}
    r = copia_puestos([equipo(tareas_programadas=[vieja])], None)
    assert r.estado == Estado.PARCIAL and "hace 70 días" in " ".join(r.detalles)
    con_error = {**tarea, "resultado": 1}
    assert copia_puestos([equipo(tareas_programadas=[con_error])], None).estado == Estado.PARCIAL
    apagada = {**tarea, "estado": "Disabled"}
    assert copia_puestos([equipo(tareas_programadas=[apagada])], None).estado == Estado.NO_CUMPLE
    assert copia_puestos([equipo(software=["Veeam Agent for Microsoft Windows"])], None).estado == Estado.PARCIAL
    assert copia_puestos([equipo(copia_windows_ultima="2026-12-08T02:00:00Z")], None).estado == Estado.CUMPLE
    r = copia_puestos([equipo(onedrive_carpetas=True)], None)
    assert r.estado == Estado.PARCIAL and "OneDrive" in " ".join(r.detalles)
    assert copia_puestos([equipo()], None).estado == Estado.NO_CUMPLE


def test_wifi_por_cable_sin_redes_al_alcance_usa_la_ultima_wifi():
    """Windows 11 no deja ver las redes al alcance sin permiso de ubicación: se usa la última wifi usada."""
    from auditoria.recolector.importar import wifi_normalizada
    from auditoria.recolector.reglas import wifi_protegida

    w = wifi_normalizada({"adaptador": True, "conectada": None, "cercanas": None,
                          "perfiles": [{"red": "Casa", "autenticacion": "WPA2PSK", "cifrado": "AES", "automatica": True}],
                          "ultima": {"red": "Casa", "fecha": "2026-12-09T20:00:00"}}, Instantanea(dominio="x.es"))
    r = wifi_protegida([{"nombre": "PC1", "wifi": w}], None)
    assert r.estado == Estado.CUMPLE and "última conexión 2026-12-09" in r.detalles[0] and "Casa" not in r.detalles[0]
