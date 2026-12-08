# Recolector de equipos y red

Programa de **solo lectura** que se ejecuta una vez en cada equipo del cliente. No instala nada, no cambia nada y no copia documentos, correos ni contraseñas. Genera un fichero `auditoria-EQUIPO-FECHA.json` que se incorpora al diagnóstico.

Solo se usa con la **autorización firmada** del cliente que indique qué equipos y qué red se revisan.

## Windows

Copia `recolector/windows/recolector.ps1` al equipo (USB o asistencia remota) y, en una ventana de PowerShell **como administrador** (sin administrador no se lee BitLocker):

```powershell
powershell -ExecutionPolicy Bypass -File .\recolector.ps1
```

- `-Red`: desde **un solo equipo**, descubre los dispositivos de la red local (/24) y comprueba 14 puertos habituales (FTP, SSH, Telnet, web, SMB, RDP, VNC, cámaras, impresoras). No prueba contraseñas ni explota nada.
- `-Dominio`: si el equipo está en un dominio de Windows, lee la política de contraseñas, las cuentas, los administradores y los equipos del Directorio Activo. Basta con ejecutarlo en un equipo del dominio.
- `-Salida CARPETA`: dónde guardar el fichero.

Lo que lee: versión y parches, antivirus (Defender u otro), cortafuegos, BitLocker, administradores locales, bloqueo de sesión, macros de Office, USB y reproducción automática, escritorio remoto y SMBv1, software instalado y copias de seguridad.

## Mac

Copia `recolector/macos/recolector.sh` y, en Terminal:

```bash
sudo bash recolector.sh
```

Sin `sudo` también funciona, pero no se lee Time Machine. Con `-u` consulta además las actualizaciones pendientes (tarda 1 o 2 minutos).

Lo que lee: versión de macOS, FileVault, Gatekeeper, SIP, XProtect, cortafuegos, administradores, bloqueo de pantalla, actualizaciones automáticas e historial, SSH, compartir pantalla y archivos, Time Machine y aplicaciones.

## Incorporar los ficheros

```powershell
python -m auditoria.cli recolector empresa.es C:\ruta\a\los\ficheros
```

Valida los ficheros, los guarda en `informes/recolector/empresa.es/`, rehace la instantánea de evidencias y comprueba 11 controles (PRO-01 a PRO-07, PAR-01, PAR-03 y, con dominio, CON-03 y ACC-02). El resultado (`empresa.es.recolector.json`) entra en `informe` y en `diagnosticar`, y la entrevista ya no pregunta esos controles.

Para probar sin equipos reales: `python -m auditoria.cli recolector gestoria-demo.es --demo` (gestoría ficticia con 4 equipos Windows, un Mac, red y dominio).

Los nombres de usuario se guardan con seudónimo en lo que verán los agentes de IA; el consultor ve los nombres reales en su informe.

## Pendiente

- Firmar los scripts (hace falta un certificado de firma de código de AuditorIA). Sin firma, Windows puede pedir confirmación o bloquearlo si hay Control de aplicaciones.
- Cifrar el fichero antes de enviarlo por el portal.
- Leer los equipos del dominio a distancia desde un único equipo (hoy se pasa por cada uno).
