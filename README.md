# Canario

[![CI](https://github.com/EduuMR73/Canario/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/EduuMR73/Canario/actions/workflows/ci.yml?query=branch%3Amain)

Canal de denuncias anónimo para varias empresas, pensado para cumplir la Ley 2/2023, de 20 de febrero, reguladora de la protección de las personas que informen sobre infracciones normativas y de lucha contra la corrupción.

Quien denuncia no se registra ni da su nombre: escribe la denuncia y recibe un código para seguirla. El personal de la empresa la gestiona desde una aplicación con tres roles.

| Parte | Dirección | Para quién |
|---|---|---|
| Sitio del denunciante (HTML sin JavaScript) | `https://localhost:8444` | Quien denuncia |
| SPA del personal (Angular) | `https://localhost:8445` | Admin, instructor y auditor |
| API REST (FastAPI) | `https://localhost:8443` | Clientes de la API, con el token en la cabecera `Authorization` |

Todo corre en Docker Compose detrás de un proxy Caddy, solo en `127.0.0.1`.

## Producción

Canario está desplegado en un VPS de OVHcloud (Estrasburgo, UE):

- Denunciante (páginas sin JavaScript): https://canario.eduumr.dev
- Personal (SPA): https://canario-personal.eduumr.dev

Cómo se despliega y se opera: [docs/operacion.md](docs/operacion.md). Por qué este proveedor y no Render, AWS, Azure o Google Cloud: [estudio de costes](docs/estudio-costes.md) ([PDF](docs/estudio-costes.pdf)).

## Cómo cumple el enunciado

| Requisito | Cómo se cumple | Más detalle |
|---|---|---|
| Backend y frontend separados, backend en Python | API REST con FastAPI. La SPA en Angular solo habla con ella por JSON, desde otro origen | [api.md](docs/api.md) |
| Registro de usuarios, con cuidado al guardar las claves | El personal pide acceso con su email, lo confirma y un admin lo aprueba. Las contraseñas se guardan con Argon2id (nunca en claro ni cifradas) y el segundo factor TOTP es obligatorio | [modelo de amenazas, 6.3](docs/threat-model.md) |
| Al menos tres roles | `admin` (cuentas y asignación), `instructor` (las denuncias que tiene asignadas) y `auditor` (la auditoría, nunca el contenido). Quien decide es la API (403), no la SPA | [api.md](docs/api.md) |
| JWT, con cuidado en el refresco | JWT de acceso HS256 de 5 minutos y un token de renovación de un solo uso que rota en cada renovación: si alguien reutiliza uno ya gastado, se cierra la sesión. En el navegador, los tokens van en cookies `__Host-` con `HttpOnly`, y ningún script los lee | [modelo de amenazas, 6.3 y 6.11](docs/threat-model.md) |

El enunciado recomienda React o Vue. Se usa Angular porque trae de serie lo que necesita una SPA con datos sensibles: el sanitizado del HTML y Trusted Types (que permiten una CSP sin `unsafe-inline`), y el router, los formularios y el cliente HTTP del propio proyecto. En ejecución solo depende de tres paquetes de terceros.

## Tecnologías

| Capa | Tecnología |
|---|---|
| Backend | Python 3.12, FastAPI 0.143.0, uvicorn 0.54.0, Jinja2 (páginas del denunciante) |
| Base de datos | PostgreSQL 18.7, con seguridad por filas (RLS) entre empresas |
| Límites de peticiones | Redis 8.10.2 |
| Frontend | Angular 22.2.2, TypeScript 6.0.3 |
| Proxy y TLS | Caddy 2.11.9 compilado aquí con Go 1.27.5, con su propia autoridad de certificación |
| Criptografía | Argon2id (argon2-cffi), JWT (PyJWT), AES-GCM para el contenido de las denuncias (cryptography) |
| Correo | Un servicio propio (el cartero) que entrega por TLS: a Mailjet en producción, a Mailpit en desarrollo |
| Pruebas | Baterías propias en Python, unittest, coverage, Vitest, Playwright (Chromium, Firefox y WebKit), ruff, bandit, pip-audit, npm audit, gitleaks y Trivy |
| Despliegue | Docker Compose. Imágenes fijadas por versión y digest, contenedores de solo lectura, sin capacidades y sin root |

## Qué se automatiza

`ci.yml` corre en cada pull request, en cada push a `main`, una vez por semana y a mano. `vigilancia.yml` repite cada día los escaneos y las dos auditorías de dependencias, porque una vulnerabilidad puede publicarse sin que cambie el código.

| Qué | Job | Herramienta | Artefacto |
|---|---|---|---|
| Unitarias del backend, con cobertura y mutantes | `unitarios` | unittest y coverage | `junit-unitarios`, `cobertura` |
| Unitarias del frontend | `vitest` | Vitest | Ninguno, solo log |
| Funcionales de extremo a extremo, en tres navegadores | `funcionales` | pytest y Playwright | `junit-funcionales` |
| La SPA en un navegador real | `spa` | Playwright con Chromium | `junit-spa` |
| Proxy, red y endurecimiento de los contenedores | `esqueleto` | Batería propia | `junit-esqueleto` |
| Páginas del denunciante | `web` | Batería propia | `junit-web` |
| Arranque verificado de la API | `arranque` | Batería propia | `junit-arranque` |
| Esquema, permisos y aislamiento entre empresas | `esquema` | Batería propia | `junit-esquema` |
| Denuncia anónima, cifrado y supresión | `denuncia` | Batería propia | `junit-denuncia` |
| Identidad, roles y auditoría del personal | `personal` | Batería propia | `junit-personal` |
| Sesión del personal con cookies, con la batería en el papel del navegador | `sesion` | Batería propia | `junit-sesion` |
| Inyección SQL y validación de la entrada | `inyeccion` | Batería propia | `junit-inyeccion` |
| Registro del personal y correo | `registro` | Batería propia | `junit-registro` |
| Canje del login con Google | `externo` | Batería propia | `junit-externo` |
| Login con Google de punta a punta | `login_externo` | Batería propia | `junit-login_externo` |
| Despliegue de producción detrás de Traefik | `despliegue` | Batería propia | `junit-despliegue` |
| Copias de seguridad cifradas y su restauración | `copias` | Batería propia | `junit-copias` |
| Dependencias de Python | `pip_audit` | pip-audit | `junit-pip_audit` |
| Dependencias de JavaScript | `npm_audit` | npm audit | `junit-npm_audit` |
| Imágenes, secretos, análisis estático de seguridad y SBOM | `escaneos` | Trivy, gitleaks y bandit | `junit-escaneos`, `sbom` |
| Análisis estático de Python | `ruff` | ruff | Ninguno, solo log |
| El propio CI, con 513 mutantes | `workflows` | Batería propia | Ninguno, solo log |
| Permisos de los ficheros en las imágenes | `c5` | Batería propia | Ninguno, solo log |
| Resultado final: verde solo si los otros 23 lo están | `veredicto` | Orden de shell en `ci.yml` | Ninguno, solo log |

- **Cobertura:** el 75,7 % de las líneas de `app/` con las pruebas unitarias (3208 de 4236, medida del 27/12/2026), sin excluir ningún fichero. No incluye lo que ejercitan las baterías contra contenedores, que no se instrumentan para probar la misma imagen que se despliega. Por eso `gestion.py`, `broker.py` y `comprobar_salud.py` salen a 0 %.
- **SBOM:** qué describe, cómo descargarlo y cómo verificarlo, en [sbom.md](docs/sbom.md).
- **Por qué Trivy y no Grype:** una sola herramienta, fijada por versión y digest, cubre las imágenes, la configuración de los Dockerfiles, el lock de npm y el SBOM en CycloneDX, con un único VEX. Grype añadiría otra base de datos y otra revisión de los mismos hallazgos. El límite: lo que falte en la base de Trivy no lo ve nadie más en los paquetes del sistema. En Python y en npm sí contrastan pip-audit y npm audit.
- **Dependabot** propone versiones nuevas de pip, npm, Docker, Go (solo Caddy, la dependencia directa) y las acciones de GitHub, con 14 días de espera; en Docker no es una garantía: si el registro no da la fecha, propone la versión igual. Propone, no decide: muchas de sus PR salen en rojo a propósito, porque las versiones están selladas en las baterías y se cambian a mano ([modelo de amenazas](docs/threat-model.md), 6.17).
- **Las pruebas de estrés y las de producción no corren en el CI:** se lanzan a mano ([informe de pruebas](docs/informe-pruebas.md)).

## Puesta en marcha

**Requisitos:** Docker Desktop con `docker compose` (probado con Docker Compose v5.1.4 en Windows) y Python 3.12 con el paquete `cryptography` (solo para crear el certificado del correo de desarrollo; el resto usa la biblioteca estándar). Para el manual de uso, además, una aplicación de autenticación en el móvil (Google Authenticator, Microsoft Authenticator o similar): el segundo factor es obligatorio. Las órdenes son de PowerShell, desde la raíz del repositorio.

```powershell
# 1. Crear los secretos (solo los que faltan; no imprime ninguno)
python scripts\generar_secretos.py

# 2. Crear la CA y el certificado del correo de desarrollo (una vez)
python scripts\generar_tls_desarrollo.py

# 3. Arrancar, con el correo de desarrollo (Mailpit)
docker compose --profile desarrollo up -d --build --wait

# 4. Parar sin perder los datos
docker compose --profile desarrollo down
```

> **Nunca `docker compose down -v`** si hay datos que conservar: borra la base de datos y la autoridad de certificación de Caddy.

La puesta en marcha completa (sin Mailpit, cómo comprobar el certificado y la copia de la clave maestra) está en [operacion.md](docs/operacion.md).

## Manual de uso

Un recorrido completo en local. No hay cuentas ni contraseñas de ejemplo: cada cuenta elige la suya al activarse y configura el segundo factor en una aplicación de autenticación del móvil. Conviene ir apuntando el identificador de la empresa, los códigos de seguimiento y las contraseñas que se elijan.

Antes de empezar:

- **El aviso del navegador.** La primera vez que se abre la demo (y quizá de nuevo en otro puerto), el navegador muestra "La conexión no es privada" (`NET::ERR_CERT_AUTHORITY_INVALID`). Es lo esperado: el certificado lo firma la autoridad propia de Caddy, que el navegador no conoce. La conexión va cifrada igual. En Chrome se acepta con **Avanzado** y después **Acceder a localhost (sitio no seguro)**. No conviene instalar esa autoridad como raíz de confianza del sistema: podría firmar un certificado para cualquier dominio. El permiso vale para ese certificado concreto, y Caddy lo renueva solo (dura 12 horas). Después de una renovación, la SPA ya abierta responde "No hay conexión con el servidor" aunque todo funcione: la petición falla antes de llegar, y el navegador no dice por qué. Basta con recargar la página y volver a aceptar el aviso. En producción no pasa, porque el certificado es de Let's Encrypt.
- **Son dos sitios separados.** El denunciante usa el 8444 y el personal entra por `https://localhost:8445`, que lleva a `/entrar`. Ningún enlace del sitio del denunciante lleva al del personal (el canario de su barra vuelve a su propio inicio): es a propósito.
- **Los correos no llegan a ningún buzón real.** En la demo, el cartero los entrega a Mailpit y se leen con `python scripts\buzon.py`, que enseña cada enlace en su línea (la hora sale en UTC). La pantalla dirá "recibirá un correo": en producción llegaría de verdad, desde Mailjet ([operacion.md](docs/operacion.md#correo-en-producción-mailjet)).

### 1. Dar de alta una empresa

```powershell
docker compose run --rm gestion alta-empresa --nombre "Demo S.L." --zona Europe/Madrid
```

En la salida, la línea `empresa creada: ...` termina en `identificador_publico=` y 32 caracteres hexadecimales: es el identificador de la empresa.

> **Cópialo ahora.** Hace falta para todo lo demás, y hasta que el admin entre en la SPA es el único sitio donde aparece: no hay una orden para listar empresas.

### 2. Crear y activar el primer admin

```powershell
docker compose run --rm gestion alta-admin --identificador <identificador> --email admin@demo.test
```

Imprime `token_invitacion=` una sola vez. Abre `https://localhost:8445/activacion#<token>` (con todo lo que va después de `token_invitacion=`) y:

1. Elige una contraseña de 12 caracteres o más, que no contenga el nombre de la empresa.
2. Escanea el código QR con la aplicación de autenticación. Aparece la entrada `Canario: admin@demo.test`.
3. Escribe el código de 6 cifras que muestra la aplicación y pulsa "Activar la cuenta".

Si el móvil no lee el QR, "¿No puede escanear el código QR?" muestra la clave secreta. **No es el código de 6 cifras:** se escribe en la aplicación, y es la aplicación la que da el código.

### 3. Presentar una denuncia (8444)

> **El sitio del denunciante no tiene botón ni buscador de empresas.** Se entra por el enlace del canal de cada empresa, que se forma con su identificador.

El enlace es `https://localhost:8444/empresas/` seguido del identificador del paso 1. Por ejemplo, con un identificador inventado:

```text
https://localhost:8444/empresas/0123456789abcdef0123456789abcdef
```

1. En una ventana privada, abre el enlace, escribe la denuncia y envíala.
2. Apunta el **código de seguimiento** que da la página (un clic lo selecciona entero): es lo único que identifica al denunciante y no se puede recuperar.
3. Con ese código, en `https://localhost:8444/seguimiento`, se consulta el estado y se escriben mensajes.

Si se abre `https://localhost:8444/` sin el enlace, la página pide usar el que da la empresa. Un identificador mal copiado da 404.

**Por qué no hay una lista de empresas:** dejaría a cualquiera averiguar qué empresas usan Canario. En un despliegue real, cada empresa publica el enlace en la página de inicio de su web (art. 25 de la Ley 2/2023).

### 4. Gestionar la denuncia como admin (8445)

1. Entra en `https://localhost:8445/entrar` con el identificador de la empresa, el email, la contraseña y el código de la aplicación.
2. En el **Inicio** está el enlace del canal de la empresa, con el botón "Copiar el enlace" y el enlace "Abrir el formulario".
3. En **Denuncias**, asígnate la denuncia (el desplegable de su fila y "Asignar"). Solo entonces aparece su enlace: el contenido solo lo lee quien la tiene asignada.
4. Abre la denuncia, pulsa "Abrir el expediente", cambia su estado y escribe al denunciante. La respuesta se ve en el 8444 al consultar con el código de seguimiento. Mejor a "En instrucción": si se cierra (resuelta, archivada o inadmitida), en la sección 5 el instructor ya no puede escribir al denunciante.

**Por qué se entra con el identificador y no con el nombre de la empresa:** el nombre no es único, cambia (una fusión, una nueva razón social) y se escribe de varias formas ("S.L." o "SL"). Buscar por nombre, además, dejaría averiguar qué empresas usan Canario. El identificador no es secreto: es el mismo del enlace público del canal.

> **Una cuenta por ventana.** La sesión va en cookies del 8445, así que entrar con otra cuenta en la misma ventana sustituye a la anterior. Lo más cómodo: el admin en una ventana normal y el instructor o el auditor en una ventana de incógnito, que tiene sus propias cookies. Para cambiar de cuenta en la misma ventana, "Cerrar la sesión" en la barra. Cada cuenta añade su propia entrada en la aplicación de autenticación (`Canario: <email>`), que puede guardar varias.

### 5. El instructor: se registra e instruye

1. En `https://localhost:8445/registro`, pide acceso con el identificador y otro email (por ejemplo `instructor@demo.test`).
2. Lee el correo de confirmación con `python scripts\buzon.py` y abre el enlace.
3. Como admin, en **Solicitudes**, apruébala con el rol de instructor.
4. Con `python scripts\buzon.py`, abre la invitación y activa la cuenta como en el paso 2.
5. Como admin, en **Denuncias**, asigna la denuncia al instructor. Desde ese momento el admin ya no puede abrirla: solo la lee quien la tiene asignada.
6. Entra como instructor. Su menú solo tiene Inicio, Denuncias y Mi cuenta. En Denuncias ve solo las suyas: abre la asignada, cambia su estado y escribe al denunciante.

Al activarse una cuenta, los admins y los auditores reciben un aviso sin enlace, que se lee con `python scripts\buzon.py --texto`.

### 6. El auditor: revisa sin leer el contenido

1. Como admin, en **Cuentas**, invita a `auditor@demo.test` con el rol de auditor. El enlace de activación se muestra una sola vez, para entregarlo a mano: cópialo.
2. Abre ese enlace y activa la cuenta como en el paso 2.
3. Entra como auditor. Su menú solo tiene Inicio, Auditoría y Mi cuenta: no ve Denuncias, y a un auditor no se le puede asignar ninguna.
4. En **Auditoría** está todo lo hecho en los pasos anteriores, lo más reciente primero, con el email de quien lo hizo: Entrada, Activación de la cuenta, Invitación, Asignación, Lectura, Mensaje al denunciante, Cambio de estado... El botón "Verificar la cadena" comprueba que ningún registro se ha alterado.

### 7. Cuentas

En **Cuentas**, el admin ve todo el personal con su rol y su estado, invita, reinvita y da de baja.

Invitar, reinvitar, dar de baja y aprobar una solicitud piden además un código de la aplicación de autenticación: con la sesión sola, alguien que la robara no podría crear cuentas ni quitar el acceso a nadie. Cada código vale una sola vez, así que para dos acciones seguidas hay que esperar al siguiente (hasta 30 segundos). Si el código no vale, la página lo dice junto al campo y deja la confirmación abierta para escribir otro. Anular una invitación y rechazar una solicitud no lo piden: solo cierran.

### 8. Entrar con Google (opcional)

Solo si se ha configurado ([operacion.md](docs/operacion.md)); si no, el botón no aparece. En **Mi cuenta**, sección **Cuentas externas**, "Vincular Google" con un código. Después, en el mismo navegador, "Iniciar sesión con Google" en `/entrar` y el código: Google sustituye a la contraseña, no al código.

### Qué más se puede comprobar

| Rol | Ve | No ve |
|---|---|---|
| Admin | Inicio, Denuncias (todas, y abre las asignadas), Cuentas, Solicitudes, Auditoría, Mi cuenta | El contenido de una denuncia asignada a otra cuenta |
| Instructor | Inicio, Denuncias (solo las suyas), Mi cuenta | Cuentas, Solicitudes y Auditoría |
| Auditor | Inicio, Auditoría, Mi cuenta | Denuncias, Cuentas y Solicitudes |

- Quien decide es la API, no la SPA: un instructor o un auditor que pide a la API una ruta de otro rol recibe 403.
- Un código de seguimiento inventado da 404, sin decir si alguna parte era correcta.
- **Caracteres invisibles.** Un texto con un U+202E, que da la vuelta a lo que le sigue, se ve en el expediente con la marca "[invisible: invierte el texto]" y un aviso encima; el texto guardado no cambia. Igual en la página del denunciante con los mensajes del personal.
- **Declarar no veraz (art. 32.3).** Con una segunda denuncia, porque no tiene vuelta atrás: el admin se la asigna, abre el expediente y pulsa "Declarar no veraz" y después "Confirmar: declarar no veraz". La denuncia desaparece del listado, y su código da en el 8444 el mismo "código de seguimiento no válido" que uno inventado. La destruye la siguiente supresión, que en producción se programa cada hora y en la demo se lanza a mano: `docker compose run --rm gestion suprimir-caducadas`, que responde con una línea `suprimidas: ... articulo=art32_3 denuncias=1`. En Auditoría quedan la declaración y la supresión.
- Cinco intentos de entrada fallidos hacen esperar un minuto a quien entra desde un navegador nuevo, pero el titular sigue entrando desde el suyo.
- Tras 13 minutos sin actividad, la SPA avisa de que la sesión se cerrará en menos de 2 minutos y deja seguir conectado. Si nadie responde, a los 15 lleva a `/entrar` y dice por qué.

## Fallos conocidos

Errores reconocidos que no se han corregido antes de la entrega:

- **Avisos que un lector de pantalla puede no anunciar.** Algunos mensajes de la SPA (por ejemplo "Copiado" en Cuentas o la confirmación del registro) se crean a la vez que su región viva. No se ha comprobado con un lector de pantalla real.
- **La redacción no tiene pantalla.** Tachar una parte de una denuncia (art. 32.2) solo se puede hacer por la API.
- **L2 falla con el mamparo del login (A2).** En la prueba de estrés L2 del 04/12/2026, las medianas de los p95 de las víctimas (293, 263 y 249 ms) quedan por debajo de sus SLO, pero la prueba da FALLA por el criterio de degradación B1 y porque denuncia y `web_seguimiento` tienen la mediana de errores en 1,00 %, que no es "menos del 1 %". La amenaza "Agotar los hilos de la API con logins" sigue ABIERTA, con severidad ALTA. Detalle en el [informe de pruebas, sección 8](docs/informe-pruebas.md#8-resultados-del-bloque-1-del-04-al-07122026).
- **La web publicada tiene el fallo anterior y sigue encendida.** Producción (`e2bd349`) está expuesta a "Agotar los hilos de la API con logins" (severidad ALTA, abierta). El riesgo está aceptado hasta el 29/01/2027, con condiciones, en la [sección 8 del modelo de amenazas](docs/threat-model.md#8-límites-asumidos). No hay en ella ninguna empresa ni denuncia real (comprobado el 29/12/2026).
- **`verificar_ci.py` no es determinista si `codigo_malo_ok` recibe una clave que no es texto.** Defecto previo a la aceleración de `verificar_ci.py` (ya estaba en 3f536e0), hallado en la revisión de seguridad del 20/12/2026. En `_reglas_spa_marcas`, las claves que exige `codigo_malo_ok` se guardan aunque la constante no sea una cadena, y se juntan en un conjunto con las de `en_reposo`. Cada marca se busca en ese conjunto con `any(e.startswith(...))`, que para en el primer acierto, y el orden de un conjunto de cadenas cambia de un proceso a otro (`PYTHONHASHSEED`). Con una constante que no sea una cadena como clave (un número, unos bytes, None...), la misma entrada daría unas veces el resultado correcto y otras una excepción que sale de `revisar()` y deja el CI en rojo: nunca un PASA falso, pero sí un resultado que cambia entre ejecuciones. Hoy no ocurre: las tres llamadas de `verificar_spa.py` usan cadenas y ningún mutante las toca. Se arregla fuera del bloque de la aceleración, porque el arreglo cambia la salida de `verificar_ci.py`.
- **El hueco de multiplicidad de `_valor_unico` solo lo vigila su autoprueba.** El índice por contenido de `_valor_unico` solo aporta cuántas veces se liga cada nombre (el valor sale solo si hay una ligadura). Quitarle la multiplicidad no cambia nada en el diferencial contra 3f536e0: ningún mutante de hoy añade a un nombre que lea `_valor_unico` una ligadura que no sea una asignación del nivel del módulo (un `+=`, un `for` o una asignación dentro de una función). El hueco es previo a la aceleración. Lo cubre `control_ligaduras` en cada ejecución del CI, con módulos literales que tienen esas tres formas. Los mutantes que lo cierran son de un bloque posterior; hasta entonces, cualquier cambio en un nombre que lea `_valor_unico` (por ejemplo, `REGISTRO_NPM`, `OPCIONES_PIP_AUDIT` o `DIR_SBOM`, no son los únicos) se revisa a mano.
- **Lo que el diferencial de la aceleración no ve.** El diferencial compara `revisar()` con el de 3f536e0 en 480 casos (el árbol real, los 473 mutantes y los 6 de YAML) y vale el día que se ejecuta. En el índice de `_reglas_spa_marcas`, tres sabotajes no tienen poder en él: los nombres de las marcas sin multiplicidad, una constante sellada guardada en el índice y las navegaciones calculadas fuera de la guarda del inventario. Los detecta `control_indice_spa` en cada ejecución (los dos primeros dan FALLA y el tercero SIN CONCLUSION). Además, ese índice calcula siempre extracciones que antes iban detrás de un "or", y `ast.unparse` lanza `RecursionError` con una expresión muy anidada que `ast.parse` sí acepta: un `verificar_spa.py` así, fuera de los 480 casos, pasaría de dar un motivo a lanzar la excepción. Es un fallo cerrado (el CI en rojo, nunca un PASA), y el umbral depende de la pila y de la versión de Python.
- **El CI no avisa si la imagen de la prueba de estrés se separa de la de Redis.** Las unitarias de `tests/estres` no corren en el CI hasta el bloque Q9: solo se lanzan a mano. `tests/estres/lanzar.py` y `tests/estres/diagnosticar_memoria.py` leen la topología de CPU con una imagen fija (`IMG_TOPOLOGIA`), que tiene que ser la del `FROM` de `redis_imagen/Dockerfile`. Cambiar ese `FROM` obliga a cambiar la constante en los dos ficheros y el literal de `tests/estres/test_lanzar.py`. Si se olvida, solo se ve al ejecutar `python -m unittest tests.estres.test_lanzar`.
- **Las pruebas de las imágenes de medida tampoco corren en el CI.** `tests/estres/test_imagenes.py`, como el resto de unitarias de `tests/estres`, solo se lanza a mano hasta el bloque Q9, el que las mete en el CI. Ese fichero prueba la construcción única de las imágenes, el brazo de control y la opción `--imagenes` de `verificar_escaneos.py`: si un cambio las rompe, el CI sigue en verde. Se ven con `python -m unittest tests.estres.test_lanzar tests.estres.test_imagenes`.
- **Una fecha imposible en el log de la API tira el análisis de la prueba de estrés.** Si una línea de `log_api.txt` empieza por una marca con la forma correcta y una fecha que no existe (por ejemplo, el mes 13), `a_epoch` (`tests/estres/lanzar.py`) lanza una excepción en vez de contarla como ilegible, y el análisis de L2 y de L3b (también el de L3 y el de L7, que leen el log con la misma función) termina en `ERROR INESPERADO`: se pierde la repetición ya medida y no se lanzan las siguientes. Es un fallo visible, nunca un PASA falso. El defecto es anterior a la opción `--imagenes`; los datos que se añadieron con ella sí lo resisten y dicen `sin dato`.

### Rojos abiertos del CI

El CI no se debilita para dejarlos pasar: `veredicto` sigue en rojo mientras haya uno. Cada uno tiene su causa y su arreglo previsto; el seguimiento, en el issue de cada fila.

| Job | Línea literal del log | Run | Causa | Arreglo previsto | Fecha límite |
|---|---|---|---|---|---|
| `funcionales` (webkit) | `SIN CONCLUSION el humo de webkit no concluye: webkit falla sin ignore_https_errors, pero no con el error de certificado fijado`, `SIN CONCLUSION webkit: 2 prueba(s) SIN CONCLUSION: un control positivo fallo`, `FALLA webkit: pasan las 2 pruebas esperadas (0 de 2)` y `FALLA webkit: pytest termina con codigo 0 (1, 1)`. Desde el arreglo de esta fila, la primera termina en `(categoria: <x>)` | [49628790456](https://github.com/EduuMR73/Canario/actions/runs/49628790456) y [51791208802](https://github.com/EduuMR73/Canario/actions/runs/51791208802) | Desconocida. Es intermitente: salió el 15/12/2026 y el 25/12/2026, y no se reprodujo en 5 ejecuciones en local. Falla el control negativo de TLS: webkit no carga el 8444 sin la excepción, como debe, pero con un error distinto del fijado, que el log no publicaba | Publicar la categoría del error, nunca su texto crudo, y arreglarlo según la que salga cuando se repita. Un run en verde no lo cierra. Esta fila declara el defecto, no lo admite: con webkit en SIN CONCLUSION no se fusiona ninguna PR. Única excepción: la PR de diagnóstico, la de la rama `fix/webkit-categoria`, con las condiciones de su plan. [Issue #20](https://github.com/EduuMR73/Canario/issues/20) | 27/01/2027 |

`escaneos` no tiene ninguna línea admitida: cualquier FALLA o SIN CONCLUSION suya se para y se estudia antes de fusionar. Las últimas que hubo, por CVE de Go en dos binarios, se cerraron así ([issue #3](https://github.com/EduuMR73/Canario/issues/3)):

- **caddy:** `proxy/Dockerfile` compila Caddy con Go 1.27.5 y `golang.org/x/net` 0.64.0. Es un cambio del CI y de lo que se construye, no de producción, que sigue con la imagen oficial de Caddy 2.11.9 hasta el despliegue que lleve la nueva ([modelo de amenazas](docs/threat-model.md), 6.17 y 8).
- **mailpit** (solo desarrollo): sube a la 1.35.1, compilada con Go 1.27.5 y `golang.org/x/net` 0.65.0.

Que los dos binarios lleven esas versiones y que Trivy no dé en ellos ninguna HIGH con arreglo lo comprueba `verificar_escaneos.py`, e) y h), en cada pasada.

## Límites aceptados

Decisiones tomadas a sabiendas, con su motivo en la [sección 8 del modelo de amenazas](docs/threat-model.md):

- **Un admin malicioso** puede crear cuentas y dar de baja con su propio código: contra él solo hay detección (aviso por correo y auditoría).
- **El TOTP no resiste el phishing con un proxy en medio**, porque el código no está atado al origen.
- **El código de seguimiento no se puede recuperar.** Es el precio del anonimato.
- **El correo pasa por Mailjet.** Ve el contenido de cada correo, con los enlaces de un solo uso, aunque no los registre por su seguimiento, que está apagado. Si el cartero se para con correos en cola, se pierden con su evento: se recuperan reinvitando.
- **La supresión legal no se ejecuta sola:** hay que programarla cada hora ([operacion.md](docs/operacion.md)).
- **Las copias de seguridad guardan lo suprimido o tachado ~31 días.** Van cifradas a un bucket con Object Lock en modo compliance que nadie puede vaciar antes. Quien tenga root en el VPS puede parar, envenenar, falsificar u ocultar las copias (no borrarlas), y solo se ve desde fuera (los latidos, con el registro de lo subido, y el simulacro mensual); la restauración y la reaplicación de eventos son manuales ([operacion.md](docs/operacion.md), copias de seguridad).
- **No se puede cambiar el nombre de una empresa.**
- **La SPA se prueba a fondo solo en Chromium.** Firefox recorre el circuito completo entre el denunciante y el personal, y WebKit, el motor de Safari, solo las páginas del denunciante. Trusted Types y la batería de la SPA no se ejecutan en ninguno de los dos.
- **Sin adjuntos y sin avisos al personal de una denuncia nueva:** diseñados, no implementados (modelo de amenazas, 6.6 y 10).

## Mejoras futuras

1. **Aviso de homoglifos:** una palabra que mezcla alfabetos, como una "e" cirílica en un nombre latino (Unicode, UTS #39).
2. **Regiones vivas** que existan antes que su texto, para los lectores de pantalla.
3. **Pantalla de redacción** en la SPA.
4. **Adjuntos** y **avisos al personal** de las denuncias nuevas.
5. **Autenticación resistente al phishing** (WebAuthn o passkeys).
6. **Cuatro ojos** para declarar una denuncia no veraz y para tachar, que hoy hace un solo admin.
7. **Cambiar el nombre de una empresa** desde `gestion`, con verificación fuera de banda.
8. **Cifrado de extremo a extremo** y borrado criptográfico, una clave por denuncia.

## Documentación

| Documento | Contenido |
|---|---|
| [docs/api.md](docs/api.md) | Rutas de la API, sesión del navegador, páginas de la SPA y del denunciante, registro, correo y su log |
| [docs/operacion.md](docs/operacion.md) | Puesta en marcha completa, producción en el VPS, correo con Mailjet, `gestion`, supresión legal programada, copias de seguridad cifradas (y restaurarlas), log y reaplicación de eventos |
| [docs/estudio-costes.md](docs/estudio-costes.md) | Coste de explotar Canario en OVHcloud, Render, AWS, Azure y Google Cloud, con su versión en [PDF](docs/estudio-costes.pdf) |
| [docs/pruebas.md](docs/pruebas.md) | Las baterías de seguridad, las pruebas unitarias y ruff, y cómo ejecutarlas |
| [docs/informe-pruebas.md](docs/informe-pruebas.md) | Pruebas funcionales, de estrés y de producción: criterios, resultados y erratas |
| [docs/sbom.md](docs/sbom.md) | Qué describe el SBOM, cómo obtenerlo y cómo verificarlo |
| [docs/threat-model.md](docs/threat-model.md) | Modelo de amenazas: decisiones de diseño, tabla de amenazas y límites |

## Estructura del repositorio

| Ruta | Contenido |
|---|---|
| `app/` | La API, las páginas del denunciante (`rutas_web.py` y `plantillas/`), el broker del login externo (`broker.py`), el cartero del correo (`cartero.py`) y la herramienta `gestion.py` |
| `db/` | Imagen de PostgreSQL y el esquema (`db/init/`) |
| `proxy/` | Imagen y `Caddyfile` del proxy, el único punto de entrada, y los módulos de Go con los que se compila Caddy (`caddy/`) |
| `spa/` | La SPA del personal, que la imagen del proxy compila y sirve |
| `scripts/` | `generar_secretos.py`, `generar_tls_desarrollo.py` (el TLS del correo de desarrollo) y `buzon.py` (los correos de Mailpit) |
| `tests/` | Baterías de seguridad (`security/`), pruebas unitarias (`unit/`), funcionales (`funcionales/`), de estrés (`estres/`) y de producción (`produccion/`) |
| `docs/` | La documentación de la tabla anterior |
