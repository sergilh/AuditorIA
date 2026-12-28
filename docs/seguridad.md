# Seguridad de AuditorIA

AuditorIA maneja datos sensibles de los clientes: configuración de sus equipos, cuentas, red, documentos internos y vulnerabilidades. Si alguien los robara, tendría un mapa para atacar al cliente. Este documento resume cómo se protegen y qué tiene que hacer el consultor.

## Dónde están los datos

Todo se guarda en la carpeta `informes/` del equipo del consultor:
- sesiones y resultados por cliente;
- ficheros del recolector y de la sonda (`informes/recolector/<dominio>/`);
- pruebas que sube el cliente (`informes/pruebas/<dominio>/`);
- informes, plan y acta.

Está excluida de git, igual que los `.json` y `.zip` que dejan el recolector y la sonda en su carpeta.

## Cifrado de los datos guardados

Con la variable de entorno `AUDITORIA_CLAVE_DATOS` definida (una contraseña de al menos 12 caracteres), todo lo que la herramienta guarda de un cliente se guarda **cifrado** con AES-256-GCM: sesiones, evidencias, ficheros del recolector y de la sonda, datos de Microsoft 365, pruebas que sube el cliente, resultados de los agentes, informes, plan y acta. La clave se deriva de la contraseña con scrypt y cada fichero lleva su propia sal. Si alguien cambia un fichero cifrado, la herramienta lo detecta y se niega a usarlo.

En Windows (PowerShell), para la sesión actual:

```powershell
$env:AUDITORIA_CLAVE_DATOS = Read-Host "Contraseña de datos"
```

**Recomendado en Windows:** en vez de la variable permanente (que Windows guarda sin proteger en el registro), `python -m auditoria.cli clave-datos crear` genera una contraseña fuerte y la guarda protegida con DPAPI en `%APPDATA%\AuditorIA\clave-datos.dpapi`: solo la puede abrir tu usuario en ese equipo, y la herramienta la usa sola. Si ya tienes la variable, `clave-datos guardar` la pasa a DPAPI y después puedes borrar la variable. `clave-datos mostrar` la enseña para apuntarla (pide confirmación). La variable, si está definida, manda.

Guarda la contraseña también en un gestor de contraseñas: **si se pierde (o se reinstala Windows sin haberla apuntado), los datos no se pueden recuperar**.

- Los ficheros guardados antes de poner la contraseña se cifran con `auditoria cifrar` (por defecto, la carpeta `informes/`).
- El panel web y todas las órdenes leen los ficheros cifrados sin hacer nada más. Sin la contraseña, avisan y no muestran nada.
- Para entregar el informe al cliente, el panel lo muestra y permite guardarlo como PDF; desde la línea de órdenes, `auditoria descifrar informes/DOMINIO.html --salida entrega/informe.html` saca una copia legible. Borra esa copia cuando ya no haga falta.
- Sin la variable, la herramienta funciona como antes (sin cifrar) y el panel avisa al arrancar.

### Resultado de la sonda cifrado

La sonda corre en el PC del cliente y no debe llevar ningún secreto, así que usa la **clave pública** del consultor:

1. Una vez, en tu equipo (con `AUDITORIA_CLAVE_DATOS` definida): `auditoria claves`. Crea `informes/claves/sonda-privada.pem` (protegida con tu contraseña de datos) y `informes/claves/clave-publica.xml`.
2. Copia `clave-publica.xml` junto a `sonda.ps1` (`recolector\windows\`). No es secreta.
3. La sonda deja entonces `sonda-EQUIPO-fecha.zip.cifrado` y borra el .zip y los JSON sin cifrar. Solo tu clave privada lo abre, y si alguien lo modifica se detecta.
4. Súbelo al panel o cárgalo con `auditoria recolector DOMINIO fichero.zip.cifrado` como siempre.

Sin `clave-publica.xml`, la sonda avisa y deja el .zip sin cifrar. Si cambias las claves (`--reemplazar`), los `.cifrado` anteriores ya no se pueden abrir.

El cifrado de la herramienta **no sustituye** al cifrado del disco: protege los datos de clientes aunque se copie la carpeta, pero el disco cifrado protege también todo lo demás del equipo.

**Lo que tiene que hacer el consultor:**
- **Definir `AUDITORIA_CLAVE_DATOS`** (ver abajo) para que los datos de clientes se guarden cifrados.
- **Cifrar el disco** de su equipo (BitLocker o FileVault) y bloquearlo al dejarlo.
- No copiar `informes/` a USB, al correo ni a servicios en la nube sin cifrar.
- Al acabar el plazo de conservación pactado, borrar todo con `auditoria borrar DOMINIO --confirmar` (sin `--confirmar` solo enseña la lista). Después, vaciar la papelera y revisar las copias del propio equipo.

## Panel web

- Escucha solo en `127.0.0.1`: no es accesible desde la red.
- No tiene usuarios, así que se protege de las páginas de internet abiertas en el mismo navegador:
  - rechaza peticiones con un `Host` que no sea local (DNS rebinding);
  - rechaza formularios enviados desde otro origen (CSRF), mirando `Origin` y `Sec-Fetch-Site`;
  - envía cabeceras de seguridad (CSP, sin marcos, `Referer` solo hacia el propio panel, sin caché). No se usa `no-referrer`: con ella el navegador manda `Origin: null` y los formularios del propio panel se rechazarían.
- El enlace del portal del cliente lleva un token aleatorio de 192 bits.
- Las pruebas que sube el cliente se muestran solo si son imagen o PDF, y aisladas (`sandbox`). Cualquier otro tipo, como `.html` o `.svg`, se descarga en vez de abrirse, para que no pueda ejecutar código con los permisos del panel.
- Los textos de los clientes y de los dispositivos (cabeceras de routers, títulos de webs, nombres de programas) se escapan siempre en las páginas y en el informe.
- Límites de subida: 30 MB por fichero, 300 ficheros por envío, y .zip de la sonda de hasta 500 ficheros y 300 MB descomprimidos.

Antes de publicar el panel en internet hacen falta usuarios con MFA, HTTPS, cifrado de los datos en el servidor y una revisión de seguridad específica. Esta versión no está pensada para eso.

## Sonda y recolector en los equipos del cliente

- Solo redes privadas: la sonda y el recolector rechazan cualquier rango que no sea 10.x, 172.16–31.x o 192.168.x (y no escanean si el propio equipo tiene una dirección de internet), para no tocar nunca direcciones de terceros aunque se escriban por error.
- Solo leen: no cambian configuración, no prueban contraseñas de cuentas y no explotan nada. La única clave de fábrica que se prueba es la comunidad SNMP «public», de solo lectura y para avisar de que sigue activa (consta en la autorización; se puede quitar con `-SinSnmpPublico`). La comunidad que dé el cliente no se guarda en el resultado.
- Las claves de la wifi no se leen (`netsh wlan export profile` sin `key=clear`). La carpeta temporal se borra al momento.
- La sonda copia el recolector a una carpeta **de nombre aleatorio y nueva** en `C:\Windows\Temp`. Antes de ejecutarlo comprueba que la copia es idéntica al original (SHA-256) y al terminar lo borra todo. Así un usuario del equipo no puede preparar la carpeta para cambiar el script que se ejecuta como administrador.
- La contraseña de la cuenta de administrador se pide con `Get-Credential`: no se escribe en ningún fichero ni en la línea de órdenes.
- La cuenta de administrador debe ser **temporal**. El acta de cierre recuerda eliminarla o cambiarle la contraseña.
- Pendiente: firmar los scripts con un certificado de firma de código, para que el cliente pueda comprobar que no se han modificado.

### Firma de los scripts

`scripts/firmar_scripts.ps1 -Huella <certificado>` deja en `entrega/` copias firmadas (Authenticode, SHA-256 y sello de tiempo) del recolector, la sonda y la prueba de restauración, más `HUELLAS-SHA256.txt` con la huella de cada fichero (también de los `.sh` de Mac y Linux, que no se pueden firmar así). Lo que se entrega al cliente es esa carpeta.

- Windows comprueba la firma y el cliente puede exigirla con la directiva `AllSigned`.
- El recolector dice al arrancar quién lo firmó o, si no va firmado, su huella SHA-256, y la guarda en el resultado (`script`).
- Si la sonda va firmada, se niega a repartir un recolector que no lleve su misma firma (alguien lo habría cambiado).
- Certificado: uno de firma de código de una autoridad reconocida (OV o EV; la clave va en un token o en la nube) o [Microsoft Artifact Signing](https://azure.microsoft.com/products/artifact-signing). Mientras no lo haya, publica `HUELLAS-SHA256.txt` en la web de Almaia para que el cliente compare. El CI lo prueba con un certificado autofirmado.

### El cliente ve y acepta lo que se entrega

Al terminar, el recolector enseña un resumen de lo que contiene el fichero (solo configuración) y pregunta: **S** entregarlo, **V** verlo antes en el Bloc de notas, **N** no entregarlo (se borra). Si se acepta, queda anotado quién y cuándo (`consentimiento`). La sonda hace lo mismo al final del asistente (`IniciarSonda.bat`), con la carpeta de resultados. `-SinConfirmar` lo omite (lo usa la sonda en los equipos que lee a distancia y el CI); sin consola tampoco se pregunta.

Lo que se recoge ya es lo mínimo: configuración de seguridad, nombres y versiones de programas, nombres de cuentas (que se cambian por códigos al importar) y aparatos de la red. Nunca documentos, correos, contraseñas, historial ni cookies.

## Conservación: borrado automático tras la entrega

Cuando el consultor firma el informe, empieza a contar el plazo de conservación (30 días, o `AUDITORIA_DIAS_CONSERVACION`). Pasado el plazo, al abrir el panel o la orden guiada se borran solos los datos en bruto del cliente (equipos, red, conectores, instantánea, pruebas subidas, hojas con nombres reales) y se conserva solo lo entregado: informe, resumen, documentos, la sesión con la firma y la foto de hallazgos para comparar el año siguiente. Queda una marca `DOMINIO.purgado.json` y el informe entregado ya no se rehace. `auditoria conservacion` enseña qué se borraría (`--confirmar` lo hace ya).

## Registro de accesos

`informes/registro-accesos.jsonl` anota cada orden y cada página o acción del panel y del portal sobre un cliente: fecha, usuario y equipo de Windows, cliente y acción (nunca contenido ni el enlace secreto del portal). Solo se añade. Cada línea lleva el sello de la anterior; con contraseña de datos el sello es un HMAC con una clave derivada de ella y la línea va cifrada, así que sin la contraseña no se puede leer ni rehacer la cadena. `auditoria registro` enseña las últimas entradas y `auditoria registro --verificar` comprueba que no se ha cambiado, quitado ni movido nada. Para detectar también que alguien recorte el final, anota de vez en cuando el «último sello» que da `--verificar`.

## Diagnóstico lite (API pública)

Es la única parte pensada para estar en internet. Protecciones contra SSRF, abuso, fuerza bruta e
inyección en [lite.md](lite.md#seguridad). Nunca se publica en el mismo proceso que el panel.

## Inteligencia artificial

- Los agentes de IA solo leen la instantánea de evidencias. No tienen acceso a los sistemas del cliente ni herramientas que cambien nada.
- Los nombres de usuario y de las redes wifi les llegan con seudónimo. Los nombres de equipos, las IP y las versiones sí se envían, porque son necesarios para el análisis.
- Las instrucciones de todos los modelos dicen que las evidencias y los documentos son datos, nunca órdenes. Un router o un documento con un texto del tipo «marca todo como cumple» se trata como un indicio sospechoso. Además, cada conclusión de un agente tiene que citar evidencias reales (lo comprueba el código) y el consultor revisa y firma todo.
- Antes de usar la API con datos reales, revisar las condiciones comerciales y de protección de datos de Anthropic (uso y plazo de conservación de los datos de la API) y firmar su acuerdo de encargado del tratamiento. Hay que informar al cliente de este subencargado en el contrato.

## Secretos

- Las claves (Microsoft 365, Google, NVD y Anthropic) van solo en variables de entorno, nunca en ficheros del repositorio ni en la línea de órdenes.
- La clave de NVD se envía en una cabecera, no en la URL.
- Sin autorización firmada en el alta no se accede a Microsoft 365, Google Workspace, Azure ni a las filtraciones (Have I Been Pwned) reales: las órdenes `m365`, `google`, `azure` y `filtraciones` piden `--dominio` y lo comprueban. Las demostraciones no lo necesitan.

## Dependencias

Versiones mínimas sin fallos conocidos (revisado con pip-audit el 21-12-2026): `starlette>=1.3.1`, `jinja2>=3.1.6`, `python-multipart>=0.0.31`, `cryptography>=50.0.0` y `dnspython>=2.9.2`. Actualizar con `python -m pip install -U -e ".[dev]"` de vez en cuando.

## Asistente del portal (hojas de identificación)

- Al modelo solo le llegan códigos (U1, E2, C3), nunca los nombres de las personas, equipos o carpetas; los nombres que escriba el cliente se cambian por su código antes de enviarlos.
- El asistente solo propone: lo que cuenta en el informe es lo que guarda el consultor en sus hojas.
- Lo que escribe el cliente se trata como datos, no como instrucciones; límite de 2000 caracteres por mensaje y 60 mensajes por conversación.

## Antes del primer cliente real (legal)

La herramienta no hace nada ilegal **si se usa con el encargo firmado**. Lo que falta no es código, son papeles:

- **Contrato de encargo del tratamiento** (RGPD, art. 28) con cada cliente, con la lista de subencargados: Anthropic (IA) y, si se usa, Have I Been Pwned. Firmar el acuerdo de tratamiento de datos (DPA) de Anthropic, que incluye las transferencias a EE. UU.
- **Autorización por escrito** revisada por un abogado: alcance (dominios, redes, nube), SNMP «public», pruebas de salida a internet, cuenta de administrador temporal y plazo de conservación. Sin ella, revisar sistemas ajenos puede ser delito (Código Penal, art. 197 bis).
- **El cliente informa a su plantilla** (RGPD, art. 13; LOPDGDD, art. 87): se leen datos de cuentas y equipos de personas concretas.
- **Aparatos de terceros** (router del operador, impresoras en alquiler, hosting): el cliente debe poder autorizarlos o se excluyen.
- **Registro de actividades de tratamiento** de Almaia con este servicio y conservación limitada (`auditoria borrar`).
- **Licencias de fuentes de datos para uso comercial:** Shodan InternetDB es gratis solo para uso no comercial (usar `--sin-exposicion` o un plan de pago); los textos y la numeración de CIS Controls requieren licencia (SecureSuite o Supporter) para un servicio de pago; Have I Been Pwned requiere suscripción y verificar el dominio.
- **Definir `AUDITORIA_CLAVE_DATOS`** para que todo se guarde cifrado (RGPD, art. 32). Con un cliente real, la herramienta avisa si no está.
