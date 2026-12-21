# Diagnóstico lite (gratuito, para el chatbot de la web)

Muestra gratuita que capta clientes: unas comprobaciones pasivas del dominio y diez preguntas de sí o no
sobre lo que más suelen tener mal las pymes. Devuelve un semáforo con los 3 a 5 fallos más graves en
lenguaje de negocio y la invitación al diagnóstico completo.

## Gancho: se ve cuánto hay, el detalle al contratar

Igual que el pentest de Aikido (que enseña gratis el resultado pero guarda los hallazgos graves y el
informe completo para quien paga), el lite funciona por defecto en modo **gancho**:

- Se dice siempre **cuántos fallos hay y de qué gravedad**, con el número exacto (nada se exagera).
- Se enseña entero **lo que el cliente ha contestado** (ya lo sabe) y **el fallo comprobado más grave**,
  como prueba de que el análisis es real.
- Del resto de lo comprobado solo se dice el **tema y la gravedad** («🔒 2 puntos a mejorar en la web»).
  Qué es y cómo se arregla va en el diagnóstico completo.
- Lo bloqueado **no viaja** en la respuesta de la API ni en el correo: no se puede leer desde el navegador.

`--abierto` (orden `lite`) o `AUDITORIA_LITE_MODO=abierto` (API) enseñan todo como antes, por ejemplo
para la llamada comercial. `lite.MUESTRAS` fija cuántos fallos comprobados se enseñan enteros.

## Qué revisa

- **Comprobado** con información pública (sin tocar los sistemas, no hace falta autorización): SPF,
  DMARC, DKIM, caducidad y bloqueo del dominio, subdominios abandonados, aviso legal, privacidad,
  cookies sin consentimiento, HTTPS, certificado, cabeceras, versiones de la web y TLS antiguo.
- **Según sus respuestas** (se marca así): doble factor, confirmación de pagos, formación, plan de
  incidentes y copias probadas (obligatorias); normas de IA, proveedores, seguro, responsable y revisión
  de equipos (opcionales).
- Los servicios expuestos (Shodan InternetDB) quedan fuera: la versión gratuita no permite uso
  comercial. `--con-exposicion` solo para pruebas internas.

Las preguntas se eligieron por lo poco que se cumplen según el Observatorio de ciberseguridad de la
Cámara de Comercio (2025) y la Cyber Security Breaches Survey 2025/2026. **Solo se enseñan fallos
reales**: nada se exagera.

## Uso

```
python -m auditoria.cli lite gestoria-demo.es --demo
python -m auditoria.cli lite gestoria-demo.es --demo --abierto      # todo, sin candados
python -m auditoria.cli lite empresa.es --respuestas doble_factor=no,verificar_pagos=si,formacion=no,plan_incidentes=nose,copias=si
```

## API para el chatbot

```
python -m auditoria.cli lite-servidor --prueba          # local, sin correo: el código vuelve en la respuesta
python -m auditoria.cli lite-servidor --puerto 8100     # real: necesita SMTP
```

1. `GET /lite/preguntas`: las diez preguntas (id, texto, tanda) y el aviso.
2. `POST /lite/codigo` `{"dominio", "correo", "acepta_privacidad": true, "acepta_contacto": bool}`:
   el correo tiene que ser del dominio (no gratuito). Se envía un código de 6 cifras.
3. `POST /lite` `{"dominio", "correo", "codigo", "respuestas": {"doble_factor": "si", ...}}`:
   devuelve `resultado` (JSON) y `texto` (Markdown para el chat) y lo manda también por correo.

Variables: `AUDITORIA_SMTP_HOST`, `AUDITORIA_SMTP_PUERTO` (587), `AUDITORIA_SMTP_USUARIO`,
`AUDITORIA_SMTP_CONTRASENA`, `AUDITORIA_SMTP_REMITENTE`, `AUDITORIA_LITE_ORIGENES`
(p. ej. `https://almaia.tech`), `AUDITORIA_LITE_PROXIES` (IP del proxy inverso),
`AUDITORIA_LITE_CONTACTOS`, `AUDITORIA_LITE_MODO` (`gancho` o `abierto`) y `AUDITORIA_CLAVE_DATOS` para cifrar los contactos.

## Seguridad

Es lo único de AuditorIA que se expone a internet, así que se trata como hostil todo lo que llega:

| Riesgo | Protección |
|---|---|
| Usarla para entrar en redes internas (SSRF) | El cliente web en modo `solo_publicas` solo visita puertos 80/443 y solo si **todas** las IP del nombre son públicas; se conecta a la IP ya comprobada (sin DNS rebinding). Vale también para redirecciones y scripts enlazados. |
| Analizar a otra empresa o espiar a la competencia | El correo tiene que ser del dominio analizado y se demuestra con un código enviado a ese correo. Correos gratuitos rechazados. |
| Adivinar el código | 6 cifras aleatorias (`secrets`), un solo uso, caduca en 15 min, se anula tras 5 fallos; solo se guarda su SHA-256 y se compara en tiempo constante. |
| Bombardeo de correos o de escaneos | Límites por IP (10/h), dominio (5/día), correo (3/día) y del servicio (120 escaneos/h, 4 a la vez); escaneo en caché 24 h. |
| Llenar la memoria o tumbarla | Peticiones de 8 KB como mucho, solo JSON, campos con longitud máxima y sin campos extra; contadores con limpieza; uvicorn con `limit_concurrency`. |
| Inyectar texto o enlaces en el chat o el correo | El texto se construye solo con frases fijas; el detalle técnico (que viene de la web analizada) no se publica. Los errores no repiten lo enviado. |
| Cabeceras de correo manipuladas | Correo validado con lista blanca de caracteres; asunto fijo; STARTTLS con certificado verificado. |
| Filtrar información interna | Sin `/docs` ni `/openapi.json`, errores 500 genéricos, sin registro de accesos ni cabecera `Server`; cabeceras `nosniff`, CSP `default-src 'none'`, `no-store`, HSTS. |
| Webs de terceros usándola | CORS solo para los orígenes configurados (nunca `*`). |
| Datos personales | Solo se guarda el contacto de quien acepta y, además, demuestra con el código que el correo es suyo; cifrado con `AUDITORIA_CLAVE_DATOS` y con permisos 600. |
| Modo prueba expuesto | `--prueba` (el código va en la respuesta) solo arranca en 127.0.0.1. |

### Despliegue

- Un servidor propio en la UE, con un usuario sin privilegios y solo esta API (nunca el panel `web`).
- La API escucha en 127.0.0.1 y delante va un proxy con HTTPS (Caddy o nginx); poner su IP en
  `AUDITORIA_LITE_PROXIES` para que los límites cuenten la IP real del visitante.
- Cortafuegos: solo 443 (y 80 para el certificado) abiertos.
- Secretos de SMTP en variables de entorno del servicio, nunca en el repositorio.
