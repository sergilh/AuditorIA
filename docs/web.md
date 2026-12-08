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

## Portal del cliente (`/c/<enlace>`)

El enlace aparece en la ficha del cliente. El cliente:

- Responde la entrevista por formulario: las preguntas de referencia y la opción que mejor le describe (sin IA, las mismas reglas que en la terminal). No se le pregunta lo que ya está verificado por escaneo o conectores.
- Sube pruebas para los controles que las admiten. La web sí guarda estos ficheros, en `informes/pruebas/<dominio>/`, porque el consultor tiene que poder abrirlos.

## Limitaciones de esta versión

- Solo escucha en este equipo (127.0.0.1) y el panel no tiene contraseña: no la expongas a internet. Para que el cliente entre desde su oficina hace falta publicarla con usuarios y HTTPS (siguiente paso, con Supabase).
- La entrevista con IA sigue en la terminal; en la web es por formulario.
- Los conectores reales (no demostración) se lanzan desde la terminal y aparecen en la web.
