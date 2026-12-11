"""El lanzamiento del contenedor de revisión web tiene que cumplir las reglas de aislamiento."""

from pathlib import Path

from auditoria.atlas import contenedor as c


def _args(tmp_path):
    lan = c.argumentos_revision(tmp_path, tmp_path, "pyme.es")
    return lan, " ".join(lan.argumentos)


def test_sin_privilegios_y_solo_lectura(tmp_path):
    _, cmd = _args(tmp_path)
    assert "--read-only" in cmd and "--cap-drop ALL" in cmd and "no-new-privileges" in cmd
    assert "--user 10001:10001" in cmd and "--user 0:0" not in cmd and "--privileged" not in cmd


def test_red_interna_sin_salida_directa(tmp_path):
    _, cmd = _args(tmp_path)
    assert f"--network {c.RED_INTERNA}" in cmd
    crear = [" ".join(x) for x in c.redes_comandos()]
    assert crear[0].startswith("docker network create --internal")
    assert "--internal" not in crear[1]  # la de salida es solo para el proxy


def test_limites_de_recursos(tmp_path):
    _, cmd = _args(tmp_path)
    assert "--memory 512m" in cmd and "--pids-limit 128" in cmd and "--cpus 1.0" in cmd


def test_ningun_secreto_entra_en_el_contenedor(tmp_path):
    lan, cmd = _args(tmp_path)
    assert lan.entorno == {}
    assert "--env" not in cmd and " -e " not in f" {cmd} "
    assert not any(p in cmd for p in c.SECRETOS_PROHIBIDOS)


def test_solo_carpetas_de_entrada_y_salida(tmp_path):
    entrada = tmp_path / "e"
    salida = tmp_path / "s"
    lan = c.argumentos_revision(entrada, salida, "pyme.es")
    volumenes = [x for x in lan.argumentos if ":/" in x]
    assert volumenes[0].endswith(":/entrada:ro") and volumenes[1].endswith(":/salida:rw")
    assert len(volumenes) == 2


def test_proxy_con_lista_blanca_y_sin_privilegios(tmp_path):
    cmd = " ".join(c.proxy_comando(Path(tmp_path)))
    assert "--read-only" in cmd and "--cap-drop ALL" in cmd
    assert "squid.conf:/etc/squid/squid.conf:ro" in cmd and "permitidos.txt" in cmd


def test_lista_blanca_solo_proveedores_de_ia_por_defecto():
    lista = (Path(__file__).resolve().parents[1] / "contenedor" / "revision-web" / "permitidos.txt").read_text()
    lineas = [x.strip() for x in lista.splitlines() if x.strip()]
    assert lineas == [".anthropic.com", ".openai.com"]


def test_proxy_se_conecta_a_la_red_interna_con_alias_proxy():
    from auditoria.atlas import contenedor as c

    cmd = c.proxy_conectar_comando()
    assert cmd[:3] == ["docker", "network", "connect"]
    assert "proxy" in cmd and c.RED_INTERNA in cmd and c.PROXY in cmd


def test_proxy_no_lleva_capacidades_de_mas():
    from pathlib import Path
    from auditoria.atlas import contenedor as c

    cmd = c.proxy_comando(Path("contenedor/revision-web"))
    assert "--cap-drop" in cmd and cmd[cmd.index("--cap-drop") + 1] == "ALL"
    assert "--privileged" not in cmd
    assert "--read-only" in cmd
