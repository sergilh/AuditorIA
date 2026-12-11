# Recolector de equipos y red

Programa de **solo lectura** que se ejecuta una vez en cada equipo del cliente. No instala nada, no cambia nada y no copia documentos, correos ni contraseñas. Genera un fichero `auditoria-EQUIPO-FECHA.json` que se incorpora al diagnóstico.

Solo se usa con la **autorización firmada** del cliente que indique qué equipos y qué red se revisan.

## Windows

Copia `recolector/windows/recolector.ps1` al equipo por asistencia remota (la diagnosis completa es 100 % remota, ver [metodologia-remota.md](metodologia-remota.md)) y, en una ventana de PowerShell **como administrador** (sin administrador no se lee BitLocker):

```powershell
powershell -ExecutionPolicy Bypass -File .\recolector.ps1
```

- `-Red`: desde **un solo equipo**, descubre los dispositivos de la red local (/24) y comprueba 14 puertos habituales (FTP, SSH, Telnet, web, SMB, RDP, VNC, cámaras, impresoras). No prueba contraseñas ni explota nada.
- `-Dominio`: si el equipo está en un dominio de Windows, lee la política de contraseñas, las cuentas, los administradores y los equipos del Directorio Activo. Basta con ejecutarlo en un equipo del dominio.
- `-Salida CARPETA`: dónde guardar el fichero.

Lo que lee: versión y parches, antivirus (Defender u otro), cortafuegos, BitLocker, administradores locales, bloqueo de sesión, macros de Office, USB y reproducción automática, escritorio remoto y SMBv1, wifi (red conectada y redes guardadas con su seguridad, sin las claves), software instalado y copias de seguridad.

## Sonda: toda la oficina desde un solo equipo (Windows)

Funciona como el Data Collector y el Push Deploy de Network Detective Pro: se ejecuta una vez en un PC de la oficina y desde ahí revisa la red y los demás Windows, sin instalar nada. Por asistencia remota (el cliente solo pulsa «Permitir» en Asistencia rápida), copia la carpeta `recolector/windows` (**`IniciarSonda.bat`, `sonda.ps1`, `recolector.ps1`** y, si la tienes, `clave-publica.xml`) a un equipo fijo de la oficina, mejor el servidor, y haz **doble clic en `IniciarSonda.bat`**.

El asistente pide permisos de administrador y pregunta paso a paso:

1. Si hay **autorización firmada** del cliente (sin ella no sigue).
2. Detecta si el equipo está en un **dominio** o en un **grupo de trabajo** y pide la cuenta de administrador que toca: la del dominio, o una local con el mismo usuario y contraseña en todos los PC. **Comprueba la contraseña antes de empezar** (contra el dominio o contra este equipo) y no la guarda.
3. **Otras subredes o VLAN** de la oficina (`10.0.2.0/24`, `192.168.5.10-192.168.5.60`; de /20 a /30, como mucho 4096 direcciones cada una; en total hasta 16384).
4. Algún ordenador más por nombre o IP.
5. Si hacer las **pruebas de salida a internet**.
6. La **comunidad SNMP** de solo lectura del cliente, si la tiene (Enter = ninguna; no se guarda).
7. Enseña un resumen (cuenta, redes, pruebas, si el resultado irá cifrado) y pide confirmación.

Después, sin más intervención:

1. Revisa ese equipo, la red (la suya y los rangos indicados), el Directorio Activo si lo hay y las pruebas de salida a internet:
    - **Filtrado DNS (RED-13):** pregunta al DNS de la oficina por dominios de prueba de malware y phishing que publican [Cloudflare](https://developers.cloudflare.com/cloudflare-one/traffic-controls/dns-policies/test-dns-filtering/) y [Cisco Umbrella](https://www.cisco.com/c/en/us/support/docs/security/umbrella/224911-understand-umbrella-test-destinations.html) (no alojan nada) y compara con un DNS público sin filtro (8.8.8.8). Si los equipos pueden usar ese DNS público, el filtro se puede saltar.
    - **Puertos de salida (RED-14):** intenta conectar con portquiz.net, que escucha en todos los puertos, por 21, 22, 23, 25, 445, 1433, 3389, 4444, 6667 y 8080. No envía datos.
    - **SNMP (RED-15 y RED-11):** a cada aparato encontrado le pide por SNMP v2c, solo lectura, tres datos: descripción (modelo y firmware), identificador del fabricante y nombre. Primero con la comunidad de fábrica «public» (salvo `-SinSnmpPublico`) y, si no contesta, con la del cliente (`-ComunidadSnmp`). Si un aparato responde a «public», RED-15 no cumple; el modelo y firmware leídos se cruzan con NVD y CISA KEV en RED-11. Nunca escribe nada por SNMP. Probar «public» es probar una clave de fábrica conocida: debe constar en la autorización (el plan de auditoría ya lo incluye).
    - **Redes medianas y segmentación (RED-16):** si la red del equipo es de /20 a /23 se revisa entera; si es más grande, solo su /24 y el informe lo avisa. Cada dispositivo queda anotado con su subred o VLAN, y el informe cuenta cuántos hay en cada una. Si se indican otras redes (servidores, otra sede, invitados), RED-16 comprueba si desde la red de la sonda se pueden administrar sus equipos por SSH, Telnet, escritorio remoto o VNC: si se puede, las redes no están separadas. Solo se mira si el puerto está abierto; nunca se intenta entrar.
2. Reúne los ordenadores: los del Directorio Activo, los vistos en la red con puertos de Windows (135 o 3389) y los indicados.
3. **Comprobación previa** de cada uno: responde, puertos 135/445, WMI y recurso `Admin$`.
4. En los accesibles copia el recolector a una carpeta de nombre aleatorio en `C:\Windows\Temp`, comprueba su SHA-256, lo ejecuta por WMI, se trae el resultado y **borra lo copiado**. Lee **hasta 8 equipos a la vez** (`-Simultaneos`), con 5 minutos como mucho cada uno (`-EsperaSegundos`).
5. Deja un **`.zip`** (o `.zip.cifrado`) para subir al panel (o `auditoria recolector empresa.es fichero`) y **lista los equipos que no ha podido leer y por qué**. En esos, pasa el recolector a mano en la misma sesión; si no, cuentan como «sin revisar» en el control RED-09.

Sin asistente, en PowerShell como administrador: `powershell -ExecutionPolicy Bypass -File .\sonda.ps1 [-Rangos 10.0.2.0/24] [-Equipos PC-01,PC-02] [-SinInternet] [-ComunidadSnmp comunidad] [-SinSnmpPublico] [-SinRed] [-SinCredencial] [-Simultaneos 8] [-EsperaSegundos 300]`.

Requisitos en los demás equipos (los mismos que piden Network Detective, Nessus o Lansweeper): encendidos, en la misma red, con «Instrumental de administración de Windows (WMI)» y «Compartir archivos e impresoras» permitidos en el cortafuegos (puertos 135 y 445), `Admin$` activo y la cuenta como administradora. Con cuentas locales (sin dominio), Windows bloquea el acceso remoto de administrador salvo que `LocalAccountTokenFilterPolicy` valga 1 en `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`; conviene volver a ponerlo a 0 al terminar.

La autorización firmada debe cubrir la revisión interna de la red, las pruebas de salida a internet y la ejecución temporal del recolector en los equipos.

### Resultado cifrado

Si junto a `sonda.ps1` está `clave-publica.xml` (se crea con `auditoria claves`, ver [seguridad.md](seguridad.md)), la sonda deja un `.zip.cifrado` que solo se abre en el equipo del consultor, y borra todo lo que no va cifrado. Se carga igual que el .zip.

## Vulnerabilidades de router, NAS, cámaras e impresoras

Con `-Red` (o la sonda), el recolector guarda además lo que cada dispositivo **muestra de sí mismo** al conectarse: la cabecera `Server` y el título de su web, el certificado HTTPS, el saludo de SSH y FTP y el servidor RTSP de las cámaras. No envía contraseñas ni intenta nada más.

Al incorporar los ficheros (`auditoria recolector` o el panel), AuditorIA deduce marca, tipo y versión (TP-Link, Synology, Hikvision, HP...; OpenSSH, Dropbear, lighttpd, nginx, Apache, Boa, vsftpd...) y las cruza con la base pública de vulnerabilidades del **NIST (NVD)** y el catálogo de vulnerabilidades **explotadas de CISA (KEV)**. El resultado (`vulnerabilidades-red.json`, junto a los ficheros del recolector) verifica el control **RED-11**; los dispositivos que no muestran versión salen con la recomendación de revisar firmware y contraseña de fábrica.

- Sin clave, NIST limita a una consulta cada 6 segundos; con una clave gratuita (`AUDITORIA_NVD_CLAVE`, se pide en nvd.nist.gov) va diez veces más rápido. Las respuestas se guardan 7 días en `informes/cache/`.
- `--sin-vulnerabilidades` lo omite. La demostración usa datos de ejemplo sin conexión.
- Es una detección por versión, como la de cualquier escáner de vulnerabilidades: puede haber falsos positivos (parches aplicados sin cambiar la versión) que el consultor confirma.

## Mac

Copia `recolector/macos/recolector.sh` y, en Terminal:

```bash
sudo bash recolector.sh
```

Sin `sudo` también funciona, pero no se lee Time Machine. Con `-u` consulta además las actualizaciones pendientes (tarda 1 o 2 minutos).

Lo que lee: versión de macOS, FileVault, Gatekeeper, SIP, XProtect, cortafuegos, administradores, bloqueo de pantalla, actualizaciones automáticas e historial, SSH, compartir pantalla y archivos, wifi conectada y su seguridad (sin la clave), Time Machine y aplicaciones.

## Linux y Mac por SSH desde la sonda

En empresas medianas suele haber servidores Linux (ERP, web, base de datos, copias) y algún Mac. La sonda los lee por SSH, como Network Detective, sin copiar ni instalar nada en ellos:

```powershell
powershell -ExecutionPolicy Bypass -File sonda.ps1 -Ssh 10.0.2.15,erp-linux -UsuarioSsh auditoria
```

(o el asistente de `IniciarSonda.bat`, que lo pregunta). Para cada servidor, la sonda abre una conexión con el cliente `ssh` de Windows (viene con Windows 10 y 11), le manda por ella el recolector de Linux o de macOS según lo que responda `uname`, y recibe el resultado por la misma conexión. `ssh` pide la contraseña de cada servidor en la ventana; no se guarda. La primera vez acepta la huella del servidor (`StrictHostKeyChecking=accept-new`). Junto a la sonda tienen que estar `recolector-linux.sh` y `recolector-macos.sh`, o la carpeta del repositorio entera.

Conviene una cuenta con `sudo` (si es sin contraseña, mejor: si no, partes como el cortafuegos quedan sin leer). Los servidores que no responden o rechazan la cuenta salen en la lista de «sin leer» de la sonda.

También se puede pasar a mano en el propio servidor: `sudo bash recolector/linux/recolector.sh`.

Lo que lee en Linux (solo lectura): distribución y versión (con su fecha de fin de soporte), actualizaciones pendientes y de seguridad (con la caché del gestor, sin descargar nada), actualizaciones automáticas (unattended-upgrades, dnf-automatic), cortafuegos (ufw, firewalld, nftables, iptables), antivirus o EDR conocidos (por sus procesos), disco cifrado, miembros de sudo/wheel, cuentas con acceso, tres ajustes de SSH (`PermitRootLogin`, `PasswordAuthentication` y el puerto), Samba y NFS, puertos abiertos, programas de copias y tareas programadas de copia, y la versión de los programas de servidor más comunes. Nunca lee claves, `/etc/shadow` (salvo si root tiene contraseña) ni datos.

Controles: PRO-13 (servidores Linux bastionados) y los generales de equipos (PAR-01, PAR-03, PRO-01, PRO-02, PRO-10, COP-05). No se buscan CVE por versión de paquete: las distribuciones corrigen fallos sin cambiar la versión, por eso se usan las actualizaciones de seguridad pendientes.

## Registros, EDR y vigilancia (PRO-14, INC-05, INC-06)

El recolector de Windows lee, sin copiar ningún evento: tamaño y antigüedad del registro de seguridad, la directiva de auditoría (con `auditpol /backup` a un fichero temporal que borra al acabar; se compara por GUID, así no depende del idioma), si se registra la línea de comandos y los bloques de PowerShell, si hay reenvío de eventos (WEF), el alta en Defender for Endpoint y los servicios de EDR, SIEM y Sysmon conocidos, y el origen de la hora (`w32tm /query /source`). En Linux: journal persistente, auditd, reenvío de syslog, agentes de registros y sincronización de hora.

- **PRO-14 EDR:** detección y respuesta, no solo antivirus. El servicio Sense de Windows solo cuenta si el equipo está dado de alta en Defender for Endpoint.
- **INC-05 registros de los equipos:** auditoría de inicio de sesión (aciertos y errores), creación de procesos y cambios de cuentas y grupos; 90 días de registro de seguridad o envío fuera; hora sincronizada.
- **INC-06 registros centralizados:** los servidores (o, si no hay, los equipos) envían sus registros a un SIEM o servicio de vigilancia.

La lista de productos está en `src/auditoria/recolector/vigilancia.py`: se amplía sin cambiar los scripts.

## Wifi

La wifi se lee en cada equipo, sin la clave: Windows exporta los perfiles con `netsh wlan export profile` (sin `key=clear`) a una carpeta temporal que se borra al momento; el Mac usa `system_profiler`. Los nombres de red llegan a la IA con seudónimo.

- **RED-01**: seguridad de la red a la que estaban conectados los equipos (abierta o WEP: no cumple; WPA o TKIP: parcial; WPA2, WPA3 o empresarial: cumple). La robustez de la clave no se comprueba, porque exigiría probarla.
- **RED-12**: portátiles con redes abiertas o WEP guardadas con conexión automática (riesgo de red falsa con el mismo nombre). Solo en Windows: macOS no indica la seguridad de las redes guardadas.

## Herramientas de IA (área 18)

Con la lista de programas instalados se detectan herramientas de IA (ChatGPT, Claude, Gemini, Perplexity, DeepSeek, Ollama, LM Studio...) en `src/auditoria/recolector/ia.py`:

- **IA-01**: si hay alguna, queda *parcial* hasta confirmar que está aprobada y con qué datos se usa. Si no hay ninguna, no se concluye nada, porque el uso desde el navegador no se ve.
- **IA-02**: proveedores que tratan los datos fuera de la UE sin garantías del RGPD (DeepSeek, Doubao, Kimi, Qwen) → *no cumple*. Del resto no se sabe desde el equipo si la cuenta es gratuita o de empresa: se pide prueba.

En Windows también se leen las **extensiones de Chrome, Edge y Brave** de todos los usuarios (solo su `manifest.json`: nombre, versión y si pueden leer todas las webs; nunca historial, cookies ni contraseñas). Las de IA que leen todas las webs se señalan en IA-01, porque pueden enviar al proveedor lo que se ve en pantalla. En Mac aún no se leen.

**IA-07** (apps de IA conectadas al correo, el calendario o los archivos) se comprueba con los conectores de Microsoft 365 y Google Workspace, no con el recolector.

`auditoria documento normas-ia DOMINIO` (o el botón «Normas de uso de IA» del panel) genera una plantilla de normas de uso de la IA con las herramientas encontradas, para que el cliente la complete y la firme. Rellenada, sirve de prueba para IA-03.

Las normas de uso de la IA (IA-03) se revisan con el modelo `uso_ia` de `politicas/modelos.yaml`; formación (IA-04), supervisión humana (IA-05) y avisos del art. 50 del Reglamento de IA (IA-06), con pruebas o entrevista.

## Carpetas compartidas, administrador local, navegadores e inicios fallidos (Windows)

- **Carpetas compartidas (DAT-04):** de cada carpeta compartida (sin las administrativas como `C$`) se leen los permisos del recurso y de la carpeta, sin abrir ningún fichero. Se señalan las que dan acceso a «Todos», «Usuarios», «Usuarios autenticados» o «Usuarios del dominio»: escritura para cualquiera es no cumple; solo lectura, parcial. Los NAS no se ven desde los equipos.
- **Administrador local y LAPS (ACC-07):** se listan las cuentas locales (nombre, si está activa y fechas, nunca la contraseña) y si LAPS (Windows LAPS o el antiguo) gestiona la contraseña del administrador. Si varios equipos tienen un administrador local activo sin LAPS, se avisa de que probablemente comparten contraseña. No se prueba ninguna contraseña.
- **Navegadores (PAR-07):** con la lista de programas se comparan las versiones de Chrome, Edge y Firefox con la versión actual estimada (Chrome y Edge cada 4 semanas desde la 159 del 2-dic-2026; Firefox cada 2 semanas desde la 155 del 1-sep-2026), y se leen las directivas que bloquean su actualización.
- **Inicios fallidos (INC-04):** con permisos de administrador, resumen de los eventos 4625 de los últimos 7 días (cuántos por cuenta, por origen y por tipo, sin guardar cada evento). Intentos desde IP públicas son no cumple; 20 o más contra una cuenta, parcial. Tiene más sentido en servidores y en equipos con escritorio remoto.

## Routers de operadora

Para identificar el router, la página web de cada dispositivo se lee igual que la vería un navegador: título, cabecera `Server`, realm y un trozo del texto visible. Si redirige a su página de acceso, se sigue la redirección una vez, solo dentro del mismo dispositivo. Nunca se envían contraseñas.

Se reconocen los routers de Movistar, Vodafone, Orange/Jazztel, Digi, MásMóvil/Yoigo y O2/Lowi/Simyo, y los fabricantes habituales (ZTE, Huawei, Nokia, Sercomm, Arcadyan, Askey/Mitrastar, TP-Link, AVM, ASUS, Netgear…), con el modelo cuando aparece. Si es un router de operadora y no muestra su versión, RED-11 indica qué revisar: versión en el panel, contraseña de administración, clave de la wifi de la pegatina, WPS y gestión remota.

## Prueba de restauración (COP-03)

COP-03 es crítico y no basta con que la empresa diga que sus copias funcionan. En la sesión remota:

1. Con el programa de copias de la empresa, restaura una carpeta de trabajo real, de la copia del día que elijas, **en una carpeta nueva**, sin sobrescribir nada. Si quieres, anota cuántos minutos tarda.
2. En Windows:
   ```powershell
   powershell -ExecutionPolicy Bypass -File restauracion.ps1 -Original "D:\Datos\Contabilidad" -Restaurado "D:\Prueba-restauracion" -FechaCopia 2026-12-07 -Sistema "Veeam" -Minutos 25
   ```
   En Mac: `bash restauracion.sh -o ORIGINAL -r RESTAURADA -f 2026-12-07 -s "Time Machine" -m 25`
3. Sube el `restauracion-EQUIPO-….json` junto a los demás ficheros (o con `auditoria recolector`).

El script compara con SHA-256 cada fichero que no ha cambiado desde la fecha de la copia: tiene que ser idéntico. Los modificados después no cuentan. No cambia ni borra nada y no guarda nombres de carpetas: solo cifras y, de los ficheros con problemas, la ruta relativa, que llega a la IA con seudónimo.

- **Cumple:** 10 ficheros o más comparados y todos idénticos.
- **Parcial:** algún fichero distinto o ausente (hasta el 10 %), o menos de 10 ficheros.
- **No cumple:** más del 10 % distintos o ausentes, o nada comparable.

Al terminar, borra la carpeta restaurada.

## Vulnerabilidades de los programas instalados (PAR-02)

Al importar, además de los dispositivos de red, se cruzan con NVD y el catálogo KEV de CISA los programas instalados que se reconocen (la lista está en `src/auditoria/recolector/vulnerabilidades_software.py`): 7-Zip, WinRAR, Acrobat y Foxit, VLC, AnyDesk, TeamViewer, Zoom, PuTTY, FileZilla, WinSCP, KeePass, LibreOffice, Thunderbird, Wireshark, OpenVPN, FortiClient, Citrix Workspace, VMware, Veeam, Python, Node.js, Git, Tomcat y Notepad++. Los navegadores y el sistema operativo van aparte (PAR-07, PAR-01 y PAR-03).

PAR-02 no cumple si algún programa tiene una vulnerabilidad explotada (KEV) o crítica (CVSS ≥ 9), y es parcial con vulnerabilidades altas. El resultado se guarda en `vulnerabilidades-software.json` junto a los ficheros del recolector. Usa la misma caché y la misma clave opcional (`AUDITORIA_NVD_CLAVE`) que los dispositivos de red; sin clave, cada programa distinto tarda unos 6 segundos la primera vez.

## Directorio Activo a fondo (ACC-08 a ACC-15)

Con `-Dominio` (la sonda lo pone siempre), además de usuarios, equipos, administradores y política de contraseñas, el recolector revisa lo que miran PingCastle o Purple Knight, **solo leyendo LDAP y SYSVOL**, con una cuenta normal del dominio:

| Control | Qué mira |
|---|---|
| ACC-08 | Cuentas de servicio con SPN y clave de más de un año (Kerberoasting), cuentas sin preautenticación (AS-REP roasting), clave reversible o solo DES |
| ACC-09 | Equipos o cuentas que no son controladores con delegación sin restricciones |
| ACC-10 | Antigüedad de la clave de krbtgt (golden ticket) |
| ACC-11 | Miembros en Operadores de cuentas, servidores, copia e impresión, Administradores de esquema, Propietarios del creador de directivas y DnsAdmins |
| ACC-12 | Plantillas de AD CS publicadas en que el solicitante elige el nombre, sin aprobación, válidas para iniciar sesión y que puede pedir cualquiera (ESC1) |
| ACC-13 | Contraseñas en preferencias de GPO (`cpassword`, MS14-025): solo se anota el fichero, la contraseña no se lee |
| ACC-14 | Sistema de los controladores de dominio y nivel funcional |
| ACC-15 | `ms-DS-MachineAccountQuota` y anónimos en el grupo de compatibilidad con Windows anterior a 2000 |

No se pide ningún ticket ni certificado, no se descifra nada y no se cambia nada. Si los equipos revisados no están en un dominio, estos controles quedan como «no aplica».

## Hojas de identificación (después de la sonda)

Como las *worksheets* de Network Detective: la herramienta ve las cuentas, los equipos y las carpetas, pero no sabe quién sigue en la empresa ni dónde están los datos sensibles. Después de importar la sonda, el consultor lo repasa con el cliente (en la misma sesión remota o por teléfono) y lo marca:

- **Usuarios** (Directorio Activo, cuentas locales de cada PC y Microsoft 365): empleado, proveedor o externo, *ya no trabaja aquí*, cuenta de servicio.
- **Equipos** (los revisados y los del Directorio Activo): datos sensibles, uso normal, *ya no se usa*.
- **Carpetas compartidas**: con datos sensibles o no.

En el panel: ficha del cliente → *Hojas de identificación*. En la terminal: `auditoria fichas DOMINIO --consultor NOMBRE` (pregunta uno a uno; `--ver` enseña lo marcado). Se guarda en `informes/DOMINIO.fichas.json` con los nombres reales; a la instantánea y a los agentes llega con seudónimos.

Al guardar se vuelven a comprobar y se actualiza el informe:

- **ACC-01**: cuentas activas de personas que ya no trabajan aquí → no cumple; cuentas sin identificar → parcial; también lista las cuentas activas de proveedores.
- **ACC-02**: equipos que ya no se usan y siguen activos en el dominio.
- **DAT-04**: carpetas con datos sensibles abiertas a todos → no cumple, aunque solo sea lectura.
- **PRO-03 / PRO-10**: equipos con datos sensibles sin cifrar → no cumple.

**Que lo responda el cliente.** En su portal tiene *Repasar cuentas, ordenadores y carpetas*. Si el panel se arrancó con IA (`auditoria web --ia` y `ANTHROPIC_API_KEY`), un asistente de IA (Sonnet 5.5) se lo pregunta por grupos y va dejando propuestas; si no, el cliente lo marca en un formulario. Las propuestas salen ya seleccionadas en las hojas del consultor, con la nota del cliente y la conversación completa; **solo cuenta lo que guarda el consultor**. Al modelo no le llegan nombres de personas ni de equipos: solo códigos (U1, E2, C3), que la página cambia por el nombre real al enseñarlos; si el cliente escribe un nombre conocido, se cambia por su código antes de enviarlo. Máximo 60 mensajes por conversación. El asistente se presenta como IA (Reglamento de IA, art. 50).

Las excepciones y falsos positivos (la otra hoja de Network Detective) se hacen como hasta ahora: en la ficha del cliente, *Confirmar/Cambiar* el estado del control con una nota.

## Incorporar los ficheros

```powershell
python -m auditoria.cli recolector empresa.es C:\ruta\a\los\ficheros
python -m auditoria.cli recolector empresa.es C:\auditoria\sonda-SERVIDOR-20261208-1200.zip
```

Valida los ficheros, los guarda en `informes/recolector/empresa.es/`, rehace la instantánea de evidencias y comprueba hasta 29 controles:

- Equipos: PRO-01 a PRO-10 (antivirus, cortafuegos, cifrado de portátiles y de sobremesas, bloqueo, administradores, macros, USB, UAC y protecciones de macOS).
- Actualizaciones y software: PAR-01, PAR-03, PAR-05 (programas sin soporte o con fallos explotados, como Office 2016/2019, Java 8 antiguo o WinRAR anterior a 7.13) y PAR-06 (herramientas de acceso remoto como AnyDesk o TeamViewer).
- Servicios de los equipos: RED-06 (escritorio remoto y NLA), RED-07 (SMBv1) y RED-08 (compartir pantalla, archivos o SSH en los puestos).
- Con `-Red`: RED-04 (Telnet, FTP o VNC en la red), RED-05 (cámaras en la red de los ordenadores), RED-09 (ordenadores de la red sin revisar) y RED-10 (paneles de administración sin HTTPS).
- Copias: COP-05 (copia de portátiles y puestos; OneDrive sincronizado no cuenta).
- Con `-Dominio`: CON-03 a CON-06 (política, bloqueo por intentos, cuentas sin contraseña, contraseñas viejas de administradores) y ACC-02, ACC-04 y ACC-05 (cuentas sin uso, número de administradores, uso de la cuenta Administrador integrada). El resultado (`empresa.es.recolector.json`) entra en `informe` y en `diagnosticar`, y la entrevista ya no pregunta esos controles.

Para probar sin equipos reales: `python -m auditoria.cli recolector gestoria-demo.es --demo` (gestoría ficticia con 4 equipos Windows, un Mac, red y dominio).

Los nombres de usuario se guardan con seudónimo en lo que verán los agentes de IA; el consultor ve los nombres reales en su informe.

## Pendiente

- Firmar los scripts (hace falta un certificado de firma de código de AuditorIA). Sin firma, Windows puede pedir confirmación o bloquearlo si hay Control de aplicaciones.
- Cifrar también el JSON del recolector cuando se pasa a mano en un solo equipo (la sonda ya cifra su .zip).
