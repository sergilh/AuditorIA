"""Cómo se lanza la revisión web en su contenedor. Es la única forma de ejecutarla fuera del proceso principal.

Lo que garantiza cada opción:
- --read-only y tmpfs: el contenedor no puede escribir en su sistema de ficheros.
- --cap-drop ALL y no-new-privileges: sin capacidades de administrador ni escalada.
- --user 10001: nunca como root.
- --network interna (--internal): sin salida directa a internet. Toda salida pasa por el proxy.
- proxy con lista blanca: solo los destinos de contenedor/revision-web/permitidos.txt.
- sin variables de secretos: la revisión no recibe claves; las pruebas no las necesitan.
- límites de memoria, procesos y tiempo.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

IMAGEN = "auditoria-revision-web:1"
RED_INTERNA = "atlas-revision-interna"
RED_PROXY = "atlas-revision-salida"
PROXY = "atlas-proxy"
USUARIO = "10001:10001"

SECRETOS_PROHIBIDOS = ("AUDITORIA_", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "AWS_", "AZURE_", "GOOGLE_", "HIBP_")


@dataclass(frozen=True)
class Limites:
    memoria: str = "512m"
    procesos: int = 128
    cpus: str = "1.0"
    segundos: int = 1800


@dataclass
class Lanzamiento:
    argumentos: list[str] = field(default_factory=list)
    entorno: dict[str, str] = field(default_factory=dict)


def argumentos_revision(carpeta_entrada: Path, carpeta_salida: Path, dominio: str,
                        limites: Limites = Limites()) -> Lanzamiento:
    """Devuelve el comando de docker run, sin ejecutarlo. Así se puede comprobar sin tener Docker."""
    args = [
        "docker", "run", "--rm",
        "--name", f"revision-{dominio.replace('.', '-')}"[:60],
        "--user", USUARIO,
        "--network", RED_INTERNA,
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", str(limites.procesos),
        "--memory", limites.memoria,
        "--cpus", limites.cpus,
        "--stop-timeout", "10",
        "-v", f"{carpeta_entrada.resolve()}:/entrada:ro",
        "-v", f"{carpeta_salida.resolve()}:/salida:rw",
        IMAGEN, "--dominio", dominio,
    ]
    return Lanzamiento(argumentos=args, entorno={})


def redes_comandos() -> list[list[str]]:
    """Redes que hay que crear una vez: una interna sin salida y otra con salida, solo para el proxy."""
    return [
        ["docker", "network", "create", "--internal", RED_INTERNA],
        ["docker", "network", "create", RED_PROXY],
    ]


def proxy_comando(carpeta_config: Path) -> list[str]:
    """Proxy de salida con lista blanca. Arranca en la red de salida; luego proxy_conectar_comando lo añade a la
    interna con el alias «proxy», que es el nombre que usa la imagen (HTTP_PROXY=http://proxy:3128).
    Los temporales van a tmpfs porque el sistema de ficheros es de solo lectura."""
    cfg = carpeta_config.resolve()
    return [
        "docker", "run", "-d", "--rm", "--name", PROXY,
        "--network", RED_PROXY, "--network-alias", "proxy",
        "--read-only",
        "--tmpfs", "/run:size=16m",
        "--tmpfs", "/var/run/squid:size=16m,uid=13,gid=13",
        "--tmpfs", "/var/spool/squid:size=64m,uid=13,gid=13",
        "--tmpfs", "/var/log/squid:size=32m,uid=13,gid=13",
        # Squid arranca como root para abrir su fichero de PID y luego baja a «proxy» (uid 13).
        "--cap-drop", "ALL", "--cap-add", "SETUID", "--cap-add", "SETGID",
        "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE",
        "--security-opt", "no-new-privileges",
        "-v", f"{cfg / 'squid.conf'}:/etc/squid/squid.conf:ro",
        "-v", f"{cfg / 'permitidos.txt'}:/etc/squid/permitidos.txt:ro",
        "ubuntu/squid:latest",
    ]


def proxy_conectar_comando() -> list[str]:
    """Añade el proxy a la red interna, donde está la revisión."""
    return ["docker", "network", "connect", "--alias", "proxy", RED_INTERNA, PROXY]
