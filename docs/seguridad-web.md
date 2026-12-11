# Seguridad web

Servicio de seguridad web de Almaia, con el esquema de los pentest con IA (mapear, revisar por tipo, demostrar)
pero **sin atacar**: solo peticiones GET como las de un navegador, sin enviar formularios, sin probar contraseñas
y sin explotar nada. Sirve para cualquier web, con o sin repositorio de código (WordPress incluido).

## Flujo con un cliente

1. **Autorización firmada** en el alta (`auditoria alta`), con la web en el alcance. Los subdominios que no sean
   el dominio o `www` tienen que aparecer escritos en el alcance.
2. **Verificar el dominio**: `seguridad-web verificar DOMINIO` enseña el registro TXT (`_auditoria.DOMINIO`) que
   tiene que añadir el cliente y comprueba si ya está. Sin él, la revisión no arranca.
3. **Analizar**: `seguridad-web analizar DOMINIO [--hosts tienda.DOMINIO] [--ritmo 2] [--max-peticiones 400]`.
   - Recorre hasta 40 páginas, sin entrar en enlaces que cambian cosas (salir, borrar, carrito, wp-admin...).
   - Comprueba: HTTPS, certificado, cabeceras y TLS; ficheros que no deberían verse (.env, .git, copias de
     wp-config, volcados .sql, copias .zip, phpinfo, debug.log, phpMyAdmin/Adminer); carpetas con listado;
     cookies de sesión; contenido mixto; formularios con contraseña sin cifrar o por GET; jQuery y Bootstrap
     antiguos; y en WordPress la versión, plugins y temas (CVE de Wordfence Intelligence y KEV de CISA,
     desactualizados o retirados de wordpress.org), usuarios a la vista y XML-RPC.
   - **Verificador**: repite cada hallazgo con otra petición independiente (saltándose cachés) y descarta lo que
     no se repite. También detecta las webs que responden 200 a cualquier dirección.
   - Nunca guarda secretos: de un `.env` solo anota los nombres de las variables; de una copia `.zip` solo que
     existe (no se descarga).
4. **Revisión humana** (obligatoria): `seguridad-web revisar DOMINIO --revisor "Nombre"`. Se aprueba, descarta
   o cambia la gravedad de cada hallazgo, y se contestan 7 comprobaciones con el cliente o con un usuario de
   **solo lectura** en su panel (doble factor, límite de intentos, cortafuegos, actualizaciones, copias,
   administradores, plugins sobrantes). Un «no» se convierte en hallazgo. Sin preguntas:
   `--aprobar id1,id2 --descartar id3 --nota "..." --respuestas doble-factor=no,copias=si`.
5. **Informe**: `seguridad-web informe DOMINIO --empresa "Nombre"`. Solo sale con todo revisado (o
   `--borrador`, marcado como no entregable). Nota de la A a la F, fallos por orden con el arreglo listo para
   copiar (Apache, nginx, Cloudflare, Wordfence), lo comprobado con el cliente, alcance y método.
6. **Re-revisión gratis** tras los arreglos: se vuelve a lanzar `analizar`; se conservan las decisiones del
   consultor, lo importado de otros motores y las respuestas del cliente.

`seguridad-web estado DOMINIO` enseña cómo va. Todo queda en el registro de accesos.

## Salvaguardas (las impone el código, no la IA)

- Alcance: solo el dominio, `www` y subdominios del alcance firmado; puertos 80 y 443; nunca direcciones
  internas (ni aunque el DNS apunte a ellas).
- Ritmo de 2 peticiones/s (máximo 5) y tope de 400 peticiones por revisión.
- **Botón de parada**: Ctrl+C o `seguridad-web parar DOMINIO` desde otra ventana; se guarda lo hecho.
- Cada petición queda anotada (método, URL, estado y hora) para enseñársela al cliente.
- Agente identificable: `AuditorIA/... (revision de seguridad web autorizada; Almaia)`.
- Resultados cifrados con `AUDITORIA_CLAVE_DATOS`.

## Fuentes y claves

- `AUDITORIA_WORDFENCE_CLAVE`: clave gratuita de Wordfence Intelligence (registro en wordfence.com). Sin ella
  solo se avisa de lo desactualizado (api.wordpress.org, sin clave).
- Catálogo KEV de CISA: el mismo que usa el recolector (caché en `informes/cache`).

## Motores externos

`seguridad-web motores` los lista. El propio es el único activo; los demás se enchufan cuando haya acceso:

- **Daybreak Red Team** (OpenAI): pentest web con agentes. Necesita el acceso «Red» aprobado por OpenAI y un
  contrato que cubra las pruebas activas. Mientras, su informe se importa.
- **Codex Security / Daybreak Defense Factory** (OpenAI): revisión del código cuando el cliente da su
  repositorio.

`seguridad-web importar DOMINIO FICHERO --motor daybreak|codex-security` admite SARIF 2.1.0 o una lista JSON de
hallazgos. Lo importado entra siempre como pendiente de revisión humana, y lo que apunte fuera del alcance se
rechaza. Antes de mandar datos de un cliente a OpenAI hace falta su contrato de encargado (DPA) y avisar al
cliente, igual que con Anthropic.

## Pendiente

- Laboratorio con webs vulnerables a propósito (WordPress antiguo, OWASP Juice Shop) para medir aciertos y
  falsos positivos antes de vender.
- Agente de IA que redacte el resumen para dirección y priorice (ahora el texto es fijo).
- Seguridad web gestionada: lectura de los registros de Cloudflare y revisión mensual automática.
