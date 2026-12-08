# Web local: panel del consultor y portal del cliente

```bash
python -m pip install -e ".[web]"
python -m auditoria.cli web            # abre http://127.0.0.1:8765
python -m auditoria.cli web --ia       # además, la IA revisa las pruebas que sube el cliente (necesita créditos)
```

Usa la misma carpeta `informes/` que la línea de órdenes, así que un diagnóstico hecho con `diagnosticar` aparece también en la web y al revés.

## Panel del consultor (`/`)

- Alta de clientes con el perfil y la autorización.
- Escaneo externo, y conectores de Microsoft 365 y Google Workspace en modo demostración.
- Tabla de los controles: estado, respaldo, detalles y un formulario para fijar el estado (tu nombre se pide una vez arriba).
- Pruebas que ha subido el cliente: se abren con un clic y se marcan como cumple, parcial, no cumple o no válida.
- Firma: no deja firmar si quedan pruebas sin revisar o revisiones de IA sin confirmar.
- Informe: se regenera al abrirlo; el botón «Guardar como PDF» usa la impresión del navegador.
- **Plan de auditoría** (para firmar con el cliente al empezar: alcance, fuentes, reglas, calendario y responsabilidades) y **acta de cierre** (trabajo hecho, cobertura, limitaciones, equipos que no se pudieron leer, resultado, firma del informe y cierre de accesos). También con `auditoria documento plan|acta DOMINIO`.

### Revisión técnica (equipos, red y agentes por área)

- **Ficheros del recolector**: se suben todos a la vez (uno por equipo). Se validan antes de guardar ninguno, se copian a `informes/recolector/<dominio>/` y se comprueban los controles de equipos (antivirus, cifrado, parches...). «Equipos de demostración» carga la gestoría ficticia.
- **Auditoría por áreas**: rehace la instantánea con todo lo recogido (escaneo, M365 y su detalle en bruto, Google, recolector) y lanza los nueve agentes. Con `web --ia` y clave de la API, con IA y el cierre (riesgos, resumen y revisión de calidad); si no, cada área se queda con las comprobaciones automáticas. Guarda `DOMINIO.agentes.json` y `DOMINIO.auditoria.json`, igual que `auditoria auditar`.
- Tabla por área: estado, evidencias, hallazgos, riesgos y gasto. Debajo, los riesgos concretos (con sus evidencias) y la información que falta.
- **Evidencias**: cada hallazgo enlaza las evidencias que cita. La ficha de una evidencia enseña los datos con los nombres reales (la IA los recibe con seudónimos) y los hallazgos que la citan. `/clientes/<dominio>/evidencias` las lista por área.

## Portal del cliente (`/c/<enlace>`)

El enlace aparece en la ficha del cliente. El cliente:

- Responde la entrevista por formulario: las preguntas de referencia y la opción que mejor le describe (sin IA, las mismas reglas que en la terminal). No se le pregunta lo que ya está verificado por escaneo o conectores.
- Ve la «Información que nos falta» que pidió la auditoría por áreas, y la aporta desde la página de pruebas (esos puntos salen primero).
- Sube pruebas para los controles que las admiten. La web sí guarda estos ficheros, en `informes/pruebas/<dominio>/`, porque el consultor tiene que poder abrirlos.

## Limitaciones de esta versión

- Solo escucha en este equipo (127.0.0.1) y el panel no tiene contraseña: no la expongas a internet. Para que el cliente entre desde su oficina hace falta publicarla con usuarios y HTTPS (siguiente paso, con Supabase).
- La entrevista con IA sigue en la terminal; en la web es por formulario.
- Los conectores reales (no demostración) se lanzan desde la terminal y aparecen en la web.
