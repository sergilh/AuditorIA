# Pruebas del cliente y revisión de documentos

Lo que el cliente solo declara en la entrevista vale menos: un control crítico declarado no pasa de «parcial» y, en los riesgos, un «cumple» declarado protege al 75 %. Con una prueba el control pasa a **verificado**.

## Pruebas por control

```bash
python -m auditoria.cli prueba --sesion informes/empresa.es.sesion.json --control COP-03 --fichero restauracion.png
python -m auditoria.cli prueba --sesion ... --control COP-03 --fichero restauracion.png --sin-ia   # la revisas tú
```

Formatos: PNG, JPG, GIF, WEBP (hasta 5 MB), PDF (hasta 30 MB), DOCX y texto. Qué prueba sirve para cada control está en `pruebas_aceptadas` del catálogo.

Con IA (`claude-opus-5-5`), el modelo describe lo que ve, aplica los criterios escritos del control y anota alertas (sin fecha, recortada, solo una parte de los usuarios, posible edición). El código decide:

- Si la prueba no corresponde al control o no permite decidir, no cambia nada (queda anotada).
- Si hay alertas, como mucho «parcial».
- Lo revisado por IA queda marcado «pendiente de confirmar por el consultor».

Sin IA (`--sin-ia`), el consultor abre el fichero y elige el criterio por número.

## Documentos del cliente

```bash
python -m auditoria.cli politica                      # lista de tipos
python -m auditoria.cli politica --tipo teletrabajo --sesion ... --fichero normas.docx [--sin-ia]
```

| Tipo | Control | Puntos mínimos según |
|---|---|---|
| normas_uso | GOB-02 | INCIBE, Políticas de seguridad para la pyme |
| teletrabajo | GOB-04 | INCIBE, Políticas de seguridad para la pyme |
| contrasenas | CON-03 | INCIBE y CIS Control 5.2 |
| incidentes | INC-02 | INCIBE y RGPD arts. 33 y 34 |
| encargado | PRV-02 | RGPD art. 28.3 (modelo de la AEPD) |
| registro_tratamientos | DAT-01 | RGPD art. 30.1 |

Las listas están en `politicas/modelos.yaml`. Cada punto se marca presente, incompleto o ausente (con una cita del documento). Todos presentes: cumple; al menos el 60 %: parcial; si no, no cumple. Una plantilla sin adaptar a la empresa no pasa de parcial.

## Privacidad

El fichero no se copia ni se guarda: en la sesión solo queda su nombre, su huella SHA-256 y lo que se observó. Con IA, el fichero se envía a la API de Anthropic para revisarlo; conviene pedir al cliente capturas sin datos personales innecesarios. La IA tiene instrucción de no reproducir contraseñas ni datos personales.

## Coste orientativo

Una captura o un documento corto cuestan unos céntimos con Opus 5.5 (4 $ por millón de tokens de entrada y 20 $ por millón de salida); un PDF largo, algo más.
