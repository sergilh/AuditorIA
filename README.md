# AuditorIA

Sistema de agentes con IA que hace un diagnóstico inicial de ciberseguridad para pymes pequeñas: evalúa infraestructura, políticas, accesos, MFA, contraseñas, copias de seguridad, parches, correo, DNS del dominio, proveedores y medidas de protección, e identifica los principales riesgos.

Diseño completo: [AuditorIA: diseño del diagnóstico de ciberseguridad para pymes](https://claude.ai/artifact/MXW8mDHQZXL7EM2Z4sDkvq). Resumen en [`docs/diseno.md`](docs/diseno.md).

## Estado

Primera versión (fase 1 del MVP):

- **Catálogo de controles** (`catalogo/*.yaml`): 148 controles en 19 áreas que cubren las diez medidas del art. 21.2 de NIS2: gobierno, inventario, MFA, contraseñas, altas y bajas, copias, protección de equipos (incluidas macros, USB y navegadores), teletrabajo, actualizaciones, red y wifi, correo, DNS, web, exposición externa, formación, incidentes, proveedores, protección de datos, obligaciones legales (aviso legal, privacidad y cookies de la web, normas de dispositivos y desconexión, canal de denuncias, NIS2, ENS, PCI, Verifactu, secretos empresariales) y uso de inteligencia artificial (Reglamento europeo de IA con el «omnibus» de 2026, ISO/IEC 42001 y OWASP Top 10 para LLM: herramientas aprobadas, IA de empresa, normas, formación, supervisión humana, transparencia, apps conectadas al correo, usos prohibidos y de alto riesgo, decisiones sobre personas, chatbots y agentes propios, Copilot y la sobrecompartición, y suplantaciones con voz o vídeo). Los controles que solo obligan a algunas empresas (por ejemplo, el canal de denuncias desde 50 personas) se marcan «no aplica» según el perfil del alta, y el informe incluye un mapa de qué leyes le aplican a la empresa y cómo va en cada una. 20 se comprueban automáticamente desde fuera, 15 con los datos de Microsoft 365 y Defender, 1 con Have I Been Pwned (los de Azure van al servicio de nube, aparte), 56 con el recolector de equipos y red, y el resto en la entrevista o con pruebas. Cada control lleva preguntas para la entrevista, criterios de cumple / parcial / no cumple, recomendación y correspondencias con CIS Controls v8.1, NIST CSF 2.0, NIS2 (art. 21), RGPD (art. 32), ENS e ISO/IEC 27001:2022.
- **Según el tamaño**: cada control es básico (CIS IG1, cualquier pyme) o avanzado (CIS IG2: Directorio Activo a fondo, segmentación, EDR, registros, cifrado de sobremesas y servidores). Desde 50 personas cuentan todos; en las pequeñas los avanzados salen en el informe como «medidas para cuando la empresa crezca» y en el plan a 180 días.
- **Escaneo externo pasivo** (`src/auditoria/escaneo/`):
  - Correo y DNS: SPF, DMARC (RFC 9989), DKIM, MTA-STS, TLS-RPT, MX, DNSSEC y CAA.
  - Web: HTTPS y redirección, certificado (validez y caducidad) y cabeceras de seguridad. Visita solo la portada, como un navegador.
  - Exposición: subdominios publicados en los registros de transparencia de certificados (vía crt.sh) y subdominios huérfanos que apuntan a servicios en la nube dados de baja.
  - Fuentes públicas: caducidad del dominio (RDAP), versiones de software que revela la web y servicios delicados o vulnerabilidades conocidas en las IP del dominio según Shodan InternetDB (datos que Shodan ya recogió; AuditorIA no escanea puertos).
- **Esquema de base de datos** (`supabase/migrations/`): tablas de clientes, evaluaciones, respuestas, pruebas, hallazgos, riesgos, acciones e informes, con seguridad por filas para que cada consultor vea solo lo suyo.

- **Agente entrevistador** (`src/auditoria/entrevista/`): entrevista por terminal, en lenguaje llano y con aviso de que es una IA, sobre los controles que no se ven desde fuera (MFA, copias, contraseñas, parches, filtrado de correo). El código fija el orden, el límite de 3 repreguntas por tema y las reglas (un control crítico solo declarado no pasa de parcial); Claude redacta las preguntas y propone el estado según los criterios del catálogo. La sesión se guarda tras cada tema y se puede retomar.

Pendiente: publicar la web con usuarios y HTTPS sobre Supabase, entrevista con IA en la web y conectores reales desde la web.

## Uso

Requiere Python 3.11 o superior.

### Diagnóstico de un cliente en una orden (recomendado)

```powershell
python -m auditoria.cli cliente almaia.tech            # o: empezar almaia.tech
python -m auditoria.cli cliente almaia.tech --estado   # solo ver qué está hecho y qué falta
```

Enseña en qué punto está cada paso y hace lo que falta, en orden: alta y autorización → escaneo externo → equipos y red (en Windows lanza el recolector como administrador con el aviso de siempre; el resultado se importa y la copia temporal sin cifrar se borra) → comprobaciones por áreas → entrevista corta → informe → panel. Se puede cortar con «salir» o Ctrl+C y relanzar: retoma donde se quedó. Sin autorización firmada solo hace lo público y la entrevista. No usa IA ni gasta créditos salvo con `--ia`.

La **entrevista corta** solo pregunta lo que la herramienta no ha podido comprobar (lo verificado y lo que el perfil deja fuera no se pregunta), una sola vez por tema (preguntas guía + elegir un número, y un detalle opcional), y primero lo crítico y grave. No baja el control: lo declarado nunca sustituye a lo verificado y un control crítico solo declarado se queda en «parcial». `entrevistar --todas` pregunta también lo comprobado.

**Contraseña de datos sin variable (Windows):** `python -m auditoria.cli clave-datos crear` genera una y la guarda protegida por Windows (DPAPI: solo la abre tu usuario en ese equipo); `clave-datos guardar` guarda la que ya tienes en `AUDITORIA_CLAVE_DATOS` (después puedes borrar la variable, que Windows guarda sin proteger). `clave-datos ver` dice de dónde sale y `clave-datos mostrar` la enseña para apuntarla.

**Seguridad de la propia herramienta** (detalles en [docs/seguridad.md](docs/seguridad.md)): scripts firmados (`scripts/firmar_scripts.ps1`) con huellas publicables, el cliente ve y acepta lo que entrega, borrado automático de los datos en bruto 30 días después de la entrega (`auditoria conservacion`) y registro de accesos sellado en cadena (`auditoria registro --verificar`).

### Demostración en una orden

```bash
python -m auditoria.cli demo
```

Monta una gestoría ficticia completa en `informes/` (alta con autorización, escaneo del dominio, Microsoft 365 y Defender, Azure, web oscura, sonda de equipos y red, y agentes por área sin IA), rehace el informe y abre el panel en el navegador. No se conecta a nada real y se puede repetir: siempre empieza de cero. `--empleados 80` la evalúa como empresa mediana; `--sin-web` solo prepara los datos.

Cada informe sale en dos versiones: el completo (`DOMINIO.html`) y el **resumen para dirección** (`DOMINIO.resumen.html`, dos páginas con gráficos y sin tecnicismos). Los dos están en el panel con su botón.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

auditoria catalogo                 # valida el catálogo y muestra un resumen
auditoria escanear empresa.es      # escaneo pasivo de correo y DNS
auditoria escanear empresa.es --json
auditoria escanear empresa.es --sin-web --sin-subdominios --sin-exposicion   # solo DNS
```

### Seguridad web (revisión sin atacar, con verificador y revisión humana)

```bash
python -m auditoria.cli seguridad-web analizar --demo          # WordPress ficticio con los fallos típicos
python -m auditoria.cli seguridad-web revisar gestoria-demo.es  # el consultor aprueba o descarta cada hallazgo
python -m auditoria.cli seguridad-web informe gestoria-demo.es
```

Recorre la web como un visitante y revisa ficheros expuestos, WordPress (núcleo, plugins y temas con sus CVE y
KEV), usuarios a la vista, XML-RPC, cookies, contenido mixto, formularios, librerías y la base de HTTPS. Un
verificador repite cada hallazgo y descarta lo que no se repite; el informe solo sale con la revisión humana
hecha. Solo con autorización firmada y el dominio verificado por DNS, dentro del alcance y con botón de parada.
Daybreak y Codex Security se enchufan como motores cuando haya acceso. Detalles: [docs/seguridad-web.md](docs/seguridad-web.md).

### Diagnóstico lite gratuito (chatbot de la web)

```
python -m auditoria.cli lite gestoria-demo.es --demo
python -m auditoria.cli lite-servidor --prueba
```

Escaneo pasivo reducido y 10 preguntas de sí o no; semáforo con los fallos más graves. API pública
endurecida para el chatbot: ver [docs/lite.md](docs/lite.md).

### Entrevista

Necesita una clave de la API de Anthropic ([console.anthropic.com](https://console.anthropic.com)) en la variable `ANTHROPIC_API_KEY` (o una sesión iniciada con `ant auth login`).

```bash
export ANTHROPIC_API_KEY=...          # Windows PowerShell: $env:ANTHROPIC_API_KEY="..."
auditoria entrevistar --sesion sesiones/pyme-x.sesion.json --empresa "Pyme X"
auditoria entrevistar --sesion sesiones/pyme-x.sesion.json --areas mfa,copias   # solo esas áreas
auditoria entrevistar --sesion sesiones/prueba.sesion.json --areas mfa --sin-ia   # sin IA ni créditos: preguntas del catálogo y elección por número
```

Si se vuelve a lanzar con el mismo fichero de sesión, retoma donde se quedó. Las sesiones contienen datos del cliente: la carpeta `sesiones/` está excluida de git.

### Diagnóstico completo en un comando

```bash
auditoria diagnosticar empresa.es --empresa "Pyme X"            # escaneo + entrevista con IA + informe
auditoria diagnosticar empresa.es --empresa "Pyme X" --sin-ia   # igual, sin créditos de API
```

Al empezar hace el alta del cliente (sector, empleados, herramientas, factores como datos sensibles, venta online o teletrabajo, y si hay autorización firmada) y la guarda en la sesión; también se puede hacer aparte con `auditoria alta --sesion ... --empresa ... --dominio ...`. Sin autorización firmada no se accede al Microsoft 365 real del cliente. Guarda en `informes/` el escaneo, la sesión de la entrevista y el informe en HTML (se abre con doble clic y se puede imprimir a PDF) y en Markdown. Si se escribe "salir" en la entrevista, el informe se genera con lo respondido hasta entonces, y al relanzar el comando se retoma.

### Microsoft 365 (solo lectura)

Con un clic de consentimiento del administrador del cliente, verifica MFA, administradores, cuentas inactivas, antivirus, cifrado, versiones de Windows, reenvíos externos, autenticación heredada y la Puntuación de seguridad de Microsoft sin tocar sus equipos. La entrevista se salta lo ya verificado. Instrucciones: [docs/m365.md](docs/m365.md).

### Google Workspace (solo lectura)

Con una autorización del superadministrador del cliente, verifica la verificación en dos pasos de usuarios y administradores, las cuentas sin uso y los reenvíos externos del correo. Se puede probar con `diagnosticar empresa.es --sin-ia --google-demo`. Instrucciones: [docs/google.md](docs/google.md).

### Pruebas y documentos del cliente

`auditoria prueba` revisa una captura, PDF o documento para un control y `auditoria politica` revisa un documento (normas de uso, teletrabajo, contraseñas, incidentes, contrato de encargado, registro de tratamientos) contra una lista de puntos mínimos basada en INCIBE y el RGPD. Con IA o, sin créditos, por el consultor (`--sin-ia`). Lo que se prueba pasa de declarado a verificado. Detalles: [docs/pruebas.md](docs/pruebas.md).

### Web local

`auditoria web` abre en el navegador el panel del consultor (alta, escaneo, ficheros del recolector, auditoría por áreas con sus evidencias, revisión de cada control y de las pruebas, firma e informe en PDF) y genera un enlace para que el cliente responda la entrevista por formulario y suba pruebas. Solo escucha en el propio equipo. Detalles: [docs/web.md](docs/web.md).

### Instantánea de evidencias (auditoría multiagente)

`python -m auditoria.cli instantanea DOMINIO` reúne en `informes/DOMINIO.instantanea.json` todo lo recogido del cliente (escaneo, Microsoft 365, Google Workspace y, más adelante, el recolector de equipos y red). Es lo único que leerán los agentes por área: cada evidencia tiene un identificador que el agente debe citar, y un «verificado» sin cita válida se rechaza. Con `--ver` muestra cuántas evidencias tiene cada agente. Diseño: [docs/multiagente.md](docs/multiagente.md).

### Recolector de equipos y red (Windows y Mac)

Scripts de solo lectura en `recolector/` que se ejecutan una vez en cada equipo del cliente. `python -m auditoria.cli recolector DOMINIO FICHEROS` los incorpora y verifica 11 controles de equipos, parches y dominio. Prueba sin equipos: `recolector gestoria-demo.es --demo`. Detalles: [docs/recolector.md](docs/recolector.md).

### Auditoría con agentes de IA

`python -m auditoria.cli auditar DOMINIO` lanza diez agentes, uno por área (identidad, equipos, parches, red, correo, exposición, copias, datos, gobierno y uso de IA), sobre la instantánea de evidencias. Cada agente solo ve las evidencias de su área, solo puede leer, y cada conclusión tiene que citar evidencias reales: si no, el programa se la devuelve para que la corrija. Además de los controles, señalan riesgos y piden los datos que faltan. Los nombres de usuario les llegan con seudónimo.

Después, los papeles de cierre (Sonnet 5.5, una llamada cada uno): el **analista de riesgos** explica por qué cada riesgo alto está así en esa empresa y propone escenarios propios combinando hallazgos (sin cambiar los niveles del método); el **verificador** (como la fase «demostrar» de Aikido), que no ha visto el razonamiento de nadie, vuelve a comprobar cada riesgo solo con el contenido de las evidencias que cita y quita del informe lo que no se sostiene; el **redactor** escribe el resumen ejecutivo para el gerente; y el **revisor de calidad** comprueba que no dice nada que no esté en los datos (si lo rechaza dos veces, el resumen no se usa). Todo aparece en el informe, marcado como pendiente de revisión del consultor. `--sin-cierre` lo omite.

Modelos, pasos y gasto máximo están en `src/auditoria/agentes/agentes.yaml` (por defecto Haiku 5.5 y 3 $ como tope). Con `--sin-ia` no gasta nada y cada área se queda con las comprobaciones automáticas. El resultado entra en `informe --agentes` y en `diagnosticar`.

### Revisión, firma y evolución

```bash
auditoria revisar empresa.es                       # lo revisado por IA pendiente de confirmar y los ajustes
auditoria revisar empresa.es --control COP-03 --estado cumple --consultor "Nombre" --nota "Visto el registro"
auditoria firmar empresa.es --consultor "Nombre"   # regenera el informe como definitivo
auditoria firmar empresa.es --consultor "Nombre" --anterior informes/2025/empresa.es.hallazgos.json
```

```bash
auditoria documento plan empresa.es   # plan de auditoría para firmar con el cliente al empezar
auditoria documento acta empresa.es   # acta de cierre: cobertura, limitaciones, entregables y cierre de accesos
auditoria documento carta empresa.es  # carta para que el cliente la enseñe a sus clientes o aseguradora
```

Informes por público (idea tomada de Aikido): el **informe completo** para el informático (con **arreglos listos para copiar** en el anexo: SPF para su proveedor, DMARC por etapas, cabeceras para Apache o nginx, subdominios que borrar...), el **resumen de 2 páginas** para dirección, la **carta para terceros** (alcance y estado por área en dos palabras, sin nada que sirva a un atacante; borrador hasta que el informe esté firmado) y el **informe de seguimiento** con `--anterior` cuando se vuelve a revisar tras arreglar.

El consultor tiene la última palabra sobre cada control. No se puede firmar mientras quede algo revisado por IA sin confirmar, y cualquier cambio posterior (un ajuste o una prueba nueva) anula la firma. Cada informe guarda una instantánea `.hallazgos.json`; pasándola con `--anterior` el informe del año siguiente incluye la evolución por área y los controles que mejoran o empeoran.

### Hojas de identificación

Después de la sonda, el consultor marca con el cliente quién es cada cuenta (empleado, proveedor, ya no trabaja aquí, servicio), qué equipos y carpetas tienen datos sensibles y qué equipos ya no se usan (`auditoria fichas DOMINIO` o en el panel). Con eso se comprueban ACC-01, ACC-02, DAT-04, PRO-03 y PRO-10. Ver [docs/recolector.md](docs/recolector.md#hojas-de-identificación-después-de-la-sonda).

### Riesgos e informe

Cada cliente tiene **un solo informe**, `informes/DOMINIO.html` (y `.md`), que se rehace solo cada vez que se añade algo de ese cliente: escaneo, Microsoft 365 o Google (con `--dominio`), recolector o sonda, auditoría con agentes, entrevista, alta, pruebas, políticas y ajustes del consultor. Lo que aún no se ha revisado sale como «sin evaluar».

```bash
auditoria escanear empresa.es                         # guarda en informes/ y actualiza el informe
auditoria m365 --m365-tenant empresa.es --dominio empresa.es
auditoria recolector empresa.es sonda-PC-01.zip.cifrado
auditoria informe empresa.es                          # rehacerlo a mano con todo lo guardado
```

Lanzar siempre las órdenes desde la carpeta del proyecto (o con la misma `--carpeta`), para que todo vaya al mismo `informes/`. Con ficheros sueltos también se puede: `auditoria informe --escaneo ... --sesion ... --salida ...`.

Une escaneo y entrevista (si un control sale en los dos, gana el verificado), calcula los 21 escenarios de riesgo de `riesgos/escenarios.yaml` (MAGERIT simplificado: probabilidad × impacto, de 1 a 25, ajustado por el perfil del cliente), propone el plan a 30, 90 y 180 días con esfuerzo y coste orientativo (primero lo que más riesgo quita con menos esfuerzo) y genera el informe en Markdown: resumen ejecutivo, estado por área, riesgos, plan, mapa de cumplimiento (NIS2 art. 21.2, NIST CSF 2.0, RGPD, ENS, ISO 27001) y anexo técnico, en Markdown y en HTML. No usa IA ni créditos. Es un borrador que revisa un consultor. La carpeta `informes/` está excluida de git.

Puntuación por área y por función de NIST CSF: cumple 2 puntos, parcial 1, no cumple 0, los controles críticos pesan ×3; semáforo verde ≥ 80 %, ámbar ≥ 50 %, rojo < 50 %. No hay nota global a propósito.

Reglas del cálculo de riesgos: un control sin evaluar cuenta como no protegido; un «cumple» solo declarado protege al 75 %; dentro de cada escenario, cada salvaguarda pesa según su gravedad (crítica 3, alta 2, media 1, baja 0,5) y los controles que no aplican no cuentan. Un control es crítico si y solo si su severidad es crítica (copias, MFA, antivirus, actualizaciones, sistemas con soporte, servicios expuestos y contraseñas en directivas de grupo). Las reglas del recolector solo dan «cumple» si tienen el dato de al menos el 80 % de los equipos revisados.

En Windows con Control de aplicaciones activo, usar `python -m pip ...`, `python -m auditoria.cli ...` y `python -m pytest`.

crt.sh es un servicio público gratuito y a veces tarda o no responde; en ese caso los controles de subdominios quedan como no evaluados.

Shodan InternetDB es gratuito solo para uso no comercial. Para ofrecer AuditorIA como servicio de pago hay que contratar la API de Shodan (o lanzar con `--sin-exposicion`). El registro de `.es` no publica RDAP, así que en esos dominios la caducidad queda como no evaluada y se pregunta en la entrevista.

Leyenda del escaneo: `OK` cumple, `~~` parcial, `XX` no cumple, `??` no evaluado.

## Pruebas

```bash
pytest                             # catálogo y comprobaciones (sin red: DNS simulado)
scripts/probar_esquema.sh          # aplica la migración en un PostgreSQL temporal y prueba la RLS
```

## Avisos

- **Seguridad de la propia herramienta**: guarda datos sensibles de los clientes. Lee [docs/seguridad.md](docs/seguridad.md): definir `AUDITORIA_CLAVE_DATOS` para guardarlo todo cifrado (`auditoria cifrar` para lo que ya había, `auditoria descifrar` para sacar una copia legible), cifrar el disco del consultor, panel solo local y `auditoria borrar DOMINIO --confirmar` al acabar el plazo de conservación.
- Las correspondencias normativas del catálogo son una primera propuesta y debe validarlas un consultor.
- El escaneo es pasivo. Cualquier comprobación activa (escaneo de puertos, pruebas de intrusión) queda fuera y exigiría autorización escrita del cliente.
- El uso comercial de CIS Controls requiere membresía CIS SecureSuite o licencia Supporter.
