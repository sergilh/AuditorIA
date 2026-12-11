# Metodología remota del diagnóstico completo

Todo el diagnóstico se hace a distancia. Nadie va a la oficina del cliente: ni el consultor ni nadie
de Almaia. El cliente solo participa en una sesión de asistencia remota (o una llamada) y
en su portal.

## Decisiones de la metodología

- **Quién lanza la sonda:** el consultor de Almaia, en la sesión remota, con el administrador del cliente presente para dar el permiso. Ni el cliente ni su informático la lanzan solos.
- **Orden de los modelos:** primero la nube (Microsoft 365 y Google, con consentimiento en su portal), y solo después el colector para lo que no se ve desde fuera. Lo que el cliente no tenga, sale como «no aplica».
- **Consentimiento:** la autorización firmada se genera por código y se firma en el portal. La IA responde preguntas, pero no redacta ni negocia la autorización.
- **Sin agentes permanentes:** nada queda instalado en los equipos del cliente.
- **Primer cliente:** un piloto con una empresa que lo acepte a sabiendas.

## Principios

1. **Autorización antes que nada.** Sin autorización firmada que cubra dominios, redes y equipos,
   no se toca nada. Las herramientas lo comprueban (`alta`, `sonda`, `recolector`).
2. **Solo lectura.** Ningún paso cambia la configuración del cliente.
3. **Lo que se ve sin entrar.** Primero lo público (correo, DNS, web) sin credenciales; luego lo que
   el cliente permite por su propia sesión.
4. **Sin nube en este servicio.** Azure, AWS y Google se revisan en su propio servicio, con su
   consentimiento y su cuenta de solo lectura.
5. **Todo queda registrado.** Cada paso queda en el registro de accesos (cadena sellada).

## Orden de la sesión (una hora aproximada)

| Paso | Qué pasa | Quién actúa |
| --- | --- | --- |
| 0. Preparación | Se firma la autorización y se fijan dominios, redes y equipos. Se acuerda la hora de la sesión. | Consultor y cliente, por correo |
| 1. Escaneo externo | Correo, DNS, web y exposición pública, sin credenciales. | Solo la herramienta |
| 2. Microsoft 365 / Google | Consentimiento en el portal del cliente y lectura de Defender, Intune y Workspace. | Cliente (un clic) |
| 3. Sonda | En la sesión remota, el consultor lanza `IniciarSonda.bat` en un equipo de la oficina, con el administrador del cliente presente. La sonda lee la red y los Windows. | Consultor lanza; cliente da el permiso |
| 4. Linux y Mac | Por SSH desde la sonda, con una cuenta de solo lectura. | Cliente da la cuenta; consultor lanza |
| 5. Filtraciones | Búsqueda de correos del dominio en bases públicas. | Solo la herramienta |
| 6. Entrevista | Preguntas solo de lo que no se pudo comprobar. | Cliente, en la sesión o en su portal |
| 7. Hojas de identificación | Cuentas, equipos y carpetas sensibles, con el cliente. | Cliente, en su portal |
| 8. Entrega | Informe revisado por el consultor, enviado por el portal. | Consultor |

## Cómo evitar la presencia

- **No hay USB.** La copia del recolector se hace por asistencia remota. Si el cliente no puede usar
  asistencia remota, el diagnóstico se aplaza. No se envía a nadie a la oficina.
- **Herramienta de acceso remoto controlada.** La sesión se hace con Asistencia rápida de Windows o
  con una herramienta que el consultor fija en la autorización. Se apunta cuál es. Al terminar, el
  cliente cierra la sesión, y el consultor comprueba que no quedó ningún acceso abierto. (El control
  PAR-06 marca AnyDesk y TeamViewer en los equipos del cliente, y lo mismo aplica al consultor.)
- **Sin ventanas de administración en el portátil del cliente.** Los pasos que piden administrador se
  hacen en el equipo de la sonda, con la cuenta que el cliente ya tiene para esto.

## Comprobaciones antes de la sesión

- La autorización está firmada y cubre los dominios, las redes y los equipos de la lista.
- La sonda y el recolector se probaron en el laboratorio (`.github/workflows`), no en el cliente.
- El cliente sabe qué va a pasar y qué no se toca.
- Hay una persona de contacto que confirma por teléfono el inicio de la sesión.

## Si algo sale mal en la sesión

- Parar: cerrar la sesión y borrar lo que se copió (`auditoria borrar DOMINIO --confirmar`).
- Anotar el motivo en el registro de accesos.
- Avisar al cliente por teléfono y reanudar solo con autorización renovada si cambió algo.

## Vías alternativas por control

Si una fuente no puede evaluar un control, la herramienta usa otra que lo cubra (`combinar_hallazgos`:
gana el resultado evaluado y verificado; un «sin evaluar» nunca borra un resultado).

Controles con más de una fuente:
- MFA-01, MFA-02, ACC-02, COR-06, IA-07, INC-04, PRO-12: Microsoft 365 o Google, según el cliente.
- PRO-01, PRO-03, PAR-03: Microsoft 365 y el recolector de equipos.
- PAR-02, PAR-01: Microsoft 365 (Defender), el recolector y el escaneo de software.

Controles sin alternativa (quedan «sin evaluar» con motivo y pregunta al cliente):
- MFA-05, ACC-06, DAT-03, PRO-11, IA-11: solo Microsoft 365.
- CON-07: solo Have I Been Pwned (de pago).
