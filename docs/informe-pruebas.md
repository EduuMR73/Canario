# Pruebas funcionales y de estrés

Informe de la tarea de pruebas funcionales y de estrés. Hilo conductor: **¿puede alguien impedir que un denunciante denuncie?** Las pruebas funcionales demuestran que el circuito entre el denunciante y el personal funciona; las de estrés, qué cede primero con carga y si una ruta inundada arrastra a las demás; las de producción, que las defensas están de verdad en el despliegue real.

Las baterías de seguridad (`tests/security/`, [pruebas.md](pruebas.md)) ya recorren partes de la aplicación en un Chromium real: `verificar_spa.py` recorre el sitio del denunciante de punta a punta (q) y las pantallas del personal con denuncias creadas por la API (m). Lo nuevo aquí es el circuito entre los dos actores en el mismo escenario, los motores Firefox y WebKit, y el comportamiento bajo carga.

## 1. Matriz de trazabilidad

Cada frase del enunciado, la pregunta que responde, la prueba que la cubre y la evidencia que se entrega. Una fila sin prueba o sin evidencia es un hueco, no un "hecho".

| Enunciado | Pregunta | Pruebas | Evidencia |
|---|---|---|---|
| "Crear test funcionales de la aplicación web" | ¿Funciona el circuito completo entre los dos actores? | F1, F2 | Informe HTML de pytest, GIF con dos navegadores |
| "Se pueden usar librerías como Selenium, Playwright, etc." | ¿Por qué esa herramienta y no otra? | F3 y la sección 4 | Tabla razonada de la sección 4 |
| "Crear test de estrés de la aplicación" | ¿Cuánto aguanta, qué cede primero y cómo se recupera? | L1, L4 | Exportado de k6, gráficas del p95 con la línea del SLO, tabla de SLO con PASA / NO PASA (sección 3) |
| "pueden estar repartidos entre el despliegue local y el despliegue de producción" | ¿Las defensas medidas en local están también en producción? | L1 a L7 (local), P1 a P6 (producción) | Salidas guardadas, tabla de SLO |
| "Se pueden introducir pruebas para evitar ataques DDOS" (opcional) | ¿Una ruta inundada deja sin servicio a las demás? ¿Qué no frena el límite por IP? ¿Se puede tumbar el limitador? | L2, L3, L5, L6, L7, P6 | Gráfica de L2 con y sin inundación (salga lo que salga), antes y después si hay mitigación; sección 5 |

Las defensas de producción que solo comprueban que un control está (P1 a P5) cubren la frase del despliegue de producción, no la del DDoS.

### Técnicas de ATT&CK (comprobadas en attack.mitre.org el 20/11/2026)

| Técnica | Dónde se ejercita |
|---|---|
| T1499.003 Endpoint Denial of Service: Application Exhaustion Flood | L1 y L2 (login con Argon2, la función más cara), L6 (el contador por IP del limitador, usado para agotar la memoria de Redis) |
| T1499.002 Endpoint Denial of Service: Service Exhaustion Flood | L3, L7 (`/salud`, la ruta más barata) y P6 |
| T1498 Network Denial of Service | No se prueba (sección 5) |

La mitigación que ATT&CK propone para las tres, M1037 (Filter Network Traffic), queda fuera de la aplicación: corresponde al proveedor del VPS y a Traefik.

## 2. Pruebas

### Reglas comunes

- Cada prueba negativa lleva su control positivo. Si el control falla, el resultado es `SIN CONCLUSION`, nunca `PASA`.
- Los oráculos son literales escritos en la prueba, no se derivan del código que se prueba.
- La ejecución termina con `RESULTADO GLOBAL: OK` o `NO OK`, y el código de salida es 0 solo si es OK. Un `SIN CONCLUSION`, una prueba saltada o un fallo esperado (`xfail`, siempre con `strict=True` y su motivo) impiden el OK: en pytest lo fuerza `pytest_sessionfinish`, porque un *skip* y un *xfail* devuelven 0.
- Cada ejecución usa su propia pila de Docker temporal, la borra con `down -v` y comprueba que no ha modificado el repositorio.
- Cada prueba declara qué límites usa y lo comprueba con la línea entera que escribe la API al arrancar (`app/principal.py`): `LIMITES (por defecto): ...` o `LIMITES (configurados): ...`, con las 9 reglas en orden alfabético.
- Ventana fija: el limitador cuenta por ventanas alineadas al reloj UTC (`app/limitador.py`). Una prueba que cuenta hasta un límite empieza justo después de una frontera y comprueba que todas sus peticiones cayeron en la misma ventana; si no, `SIN CONCLUSION`. Es la técnica `esperar_ventana` de `verificar_denuncia.py`.
- El log de la API se captura en streaming durante la prueba, no al final: la rotación (3 ficheros de 10 MB) y las líneas `EVENTO login_fallido` de una inundación de login podrían echar fuera las señales que se buscan.

### Funcionales (`tests/funcionales/`, pytest y Playwright)

Límites relajados (todo sale de la misma IP y un circuito supera las 10 denuncias por hora), comprobados con `LIMITES (configurados)`. El denunciante usa siempre el 8444 sin JavaScript, que es como lo usa de verdad.

| Id | Prueba | Oráculo | Control positivo | Motores |
|---|---|---|---|---|
| F1 | Circuito entre actores con dos contextos de navegador: el denunciante presenta en el 8444, el personal entra en el 8445 (contraseña y TOTP), abre el expediente, responde y cambia el estado; el denunciante consulta con su código, ve el estado y la respuesta y escribe; el personal ve el mensaje | El texto sembrado por un actor aparece literal en el otro; el 8444 muestra la etiqueta del estado escrita a mano en la prueba (por ejemplo, "En instrucción") | Es el propio camino feliz: cada paso comprueba el anterior | Chromium y Firefox |
| F2 | Errores del 8444: formulario no válido, código de seguimiento mal formado y código inexistente | Formulario no válido: 422, `aria-invalid="true"` en el campo y `role="alert"`. Mal formado e inexistente: el mismo 404 con el mismo texto, "código de seguimiento no válido", sin revelar si el código existe | El mismo formulario, válido, se acepta; un código real muestra su denuncia | Chromium, Firefox y WebKit |
| F3 | JavaScript desactivado de verdad en el contexto del denunciante | Una página de control servida con `page.route` desde otro origen sin CSP carga (su marcador estático está en el DOM) y no ejecuta su script en ese contexto | El mismo script se ejecuta en un contexto con JavaScript. Si el marcador no aparece, `SIN CONCLUSION` | Los tres |

Por HTTP, `verificar_web.py` (k, m, r) ya prueba los errores del 8444. F2 aporta el navegador real y los tres motores, no el control de seguridad.

Detalles de ejecución: en serie, una empresa nueva por ejecución, una cuenta por rol y navegador (activada con el cartero y Mailpit), el contexto del navegador vivo entre pasos y un TOTP que recuerda el último paso usado, porque un código es de un solo uso (como `verificar_spa.py`, i). Un fallo de WebKit se marca como fallo esperado con su motivo, se apunta en la sección 5 y deja el resultado en `NO OK`. Trazas de Playwright solo al fallar, guardadas fuera del repositorio (no se publican: llevan códigos y textos). Un modo conserva la pila mientras se desarrolla; la evidencia sale de una ejecución limpia final.

### Estrés en local (`tests/estres/`, k6 v2.3.0 por digest)

**Recursos.** Ningún servicio declara `cpus` en los compose: en producción, Canario no tiene tope de CPU. En la pila de estrés todos los servicios de Canario comparten un cpuset de 2 núcleos, los del VPS (las mismas 2 CPU lógicas, sin hermanas de hiperhilo), y k6 corre aislado con `--cpuset-cpus` en otros núcleos, para no medir el generador. Aun así, los resultados son **relativos**: describen el comportamiento y el orden en que cede cada pieza, no la capacidad del VPS. Modelo abierto (tasa de llegada constante), con calentamiento, 3 repeticiones (se toma la mediana) y una duración que da al menos 600 muestras por ruta medida.

**Qué se registra en todas.** Latencias p50, p95 y p99 por ruta; códigos de estado; y aparte, las conexiones cortadas, los fin de fichero inesperados y los plazos agotados, que no dejan línea en el log de la API (por ejemplo, si se agotan los hilos de trabajo, la petición espera al limitador de hilos de AnyIO dentro del bucle de eventos, y la corta el plazo `write 30s` del servidor de Caddy). Los 429 los cuenta k6, porque la API no los registra (una línea con hora situaría al denunciante). CPU y memoria de cada contenedor (`docker stats`). En cada escalón, dos sondas de atribución a 1 petición por segundo: `POST /salud` (sin base de datos ni limitador) y `GET /web/seguimiento` (síncrona y barata). Si sube solo la de `/web/seguimiento`, faltan hilos; si suben las dos, falta CPU; si no sube ninguna y aparece `SIN CONEXION`, el límite es el pool de 5 conexiones.

**Cota para los vecinos.** Con el cpuset de 2 núcleos, la CPU de la pila mide los topes de la propia prueba. Por eso hay una pasada extra de L1 **sin topes de CPU**, como en producción: su CPU total en el codo es la cota de lo que Canario puede quitar a las aplicaciones vecinas del VPS.

**Control del generador.** Si k6 descarta iteraciones (`dropped_iterations` > 0) o su CPU se satura, el resultado es `SIN CONCLUSION`: se habría medido el generador, no Canario.

| Id | Prueba | Qué se mide | Control positivo | Límites |
|---|---|---|---|---|
| L1 | Capacidad y codo de las rutas caras: login con empresa o email inexistentes (el mismo trabajo de Argon2 que uno real, sin tocar cuentas ni bloqueos), presentar denuncia y seguimiento. El login mide Argon2 más lecturas, no las escrituras de un fallo con cuenta real ni la sesión de un login correcto; el seguimiento inexistente solo calcula el HMAC y hace un SELECT, sin descifrar | Tasa sostenida con p95 bajo el SLO hasta el codo, y qué cede primero: `SIN CONEXION: PoolTimeout`, `SATURACION`, `EVENTO hashes_saturados`, `EVENTO limitador_no_disponible` (con su causa y su espera, agregadas por escalón; información para H7, no un oráculo de L1), contenedor `OOMKilled` o reiniciado, o cola de hilos (conexiones cortadas sin línea en el log) | El primer escalón, a tasa baja, cumple el SLO; si no, `SIN CONCLUSION` (la pila de prueba está mal) | Relajados |
| L2 | **Aislamiento** (la prueba principal): se inunda el login y, a la vez, se mide el p95 de presentar denuncia, de seguimiento y de una ruta síncrona barata (`GET /web/seguimiento`) a una tasa baja constante | p95 de cada ruta con y sin la inundación, frente al SLO. La ruta barata separa "falta CPU o base de datos" de "faltan hilos". Si se rompe, es el hallazgo: se mitiga y se vuelve a medir | La medida de las mismas rutas sin inundación, en la misma ejecución | Relajados: representan una carga repartida entre muchas IPs, cada una bajo su límite (20 logins por segundo sostenidos equivalen a unas 600 IPs a 10 cada 5 minutos) |
| L3 | Carga repartida: k6 en el lugar de Traefik (10.88.1.2, red `edge`) con `Caddyfile.produccion` y la cabecera `Host` de producción, cada IP simulada al final de `X-Forwarded-For` (sin relajar `trusted_proxies`), con 200 IPs | El caudal agregado que llega a la API (200 IPs a 60 seguimientos por minuto son 12 000 por minuto) frente al codo de L1. Oráculo por IP y ventana: como mucho 60 respuestas que no son 429 (hasta 120 si la ráfaga cruza la frontera, el defecto conocido de la ventana fija, que aquí se mide) | Las 60 primeras peticiones de cada IP en su ventana no son 429 | **Producción** |
| L4 | Pico de 10 veces la tasa base durante 30 s y recuperación | Segundos hasta volver al p95 base, y F1 en verde después de la carga | El p95 base medido justo antes del pico | Relajados |
| L5 | IP compartida (Tor o NAT, coste asumido en `docs/threat-model.md`, 8), con la ventana alineada: un cliente presenta 10 denuncias desde una IP | La 11.ª, que en la práctica sería otro denunciante detrás de la misma IP (el servidor no puede distinguirlos), recibe 429 con `Retry-After`. Se documenta como coste asumido, no como fallo | Las 10 primeras dan 201 | **Producción** |
| L6 | Agotar el limitador: con el arnés de L3, denuncias con cuerpo no válido desde IPs simuladas siempre nuevas (el limitador cuenta antes de validar y cada IP crea una clave que vive 3600 s desde su creación, con `EXPIRE ... NX`). Hipótesis de tasa en H5, con una duración máxima de 75 minutos: si Redis no se llena en ese tiempo, el resultado es "no se llenó", que refuta H5, no `SIN CONCLUSION`. La ACL de Redis no permite `INFO`, así que se mide por el efecto | Aparece `EVENTO limitador_no_disponible` con la clase del error y `causa=otra` (con `noeviction`, Redis lleno responde OOM: dentro de la transacción del limitador, redis-py lanza `OutOfMemoryError`, una `ResponseError`, con `ExecAbortError` como causa; no es de conexión ni de plazo); un cliente legítimo recibe 503 con `Retry-After: 5`; `/salud`, exenta, sigue dando 200 (un monitor externo vería el sitio sano durante la caída); se anotan las IPs y el tiempo necesarios. Recuperación, con la carga parada en cuanto aparece el 503: gradual a partir del inicio de la carga + 3600 s, a medida que caducan las claves más antiguas, y completa como mucho 3600 s después de la última clave creada; se mide el instante en que el cliente legítimo deja de recibir 503 (el cambio de hora UTC no libera nada) | El mismo cliente legítimo no recibe 503 antes de empezar a llenar | **Producción** |
| L7 | Inundación de `/salud`: es pública por el puerto de la API, la consulta un monitor externo y está exenta del limitador | El criterio de degradación de la sección 3 sobre denuncia, seguimiento y `GET /web/seguimiento`, con `/salud` como ruta inundada | La medida de las mismas rutas sin inundación, en la misma ejecución | **Producción** |

Lo que L3 demuestra ya está escrito en el diseño: **el límite por IP no frena una carga repartida**. Lo que protege la capacidad es el pool de 5 conexiones, el semáforo de 2 hashes de Argon2 y el fallo cerrado. Que el límite se aplica por IP ya lo prueban `verificar_denuncia.py` (r5, límites de producción) y `verificar_despliegue.py` (c, a través de un Traefik real).

Límites de producción (`LIMITES_POR_DEFECTO`, `app/limitador.py`), con ventana fija: por IP, denuncia 10/h, seguimiento 60/min, mensajes 30/h, acceso 10/5 min, registro 10/h y otras 60/min; por cuenta del personal, 60/min; por email de registro, 3/15 min y 10/día.

### En producción (VPS compartido)

El VPS aloja otras aplicaciones con usuarios reales. Por eso, en producción **no se busca el punto de rotura**: se comprueba que las defensas están. Reglas:

- Cero datos creados.
- Topes fijos dentro del script: se niega a superarlos.
- El destino por defecto es la pila local; producción hay que pedirla de forma explícita.
- Franja acordada con los dueños de las aplicaciones vecinas.
- Antes de empezar se lee, sin tocarla, la configuración de Traefik (log de acceso, `forwardedHeaders` y plazos).
- Dos redes con IPv4 distintas: A, la fibra de casa; B, los datos del móvil, forzando IPv4. Se anota la IP pública de cada una antes de empezar. Dos IPv6 de la misma red compartirían contador (el limitador agrupa IPv6 por /64).

| Id | Prueba | Oráculo | Control positivo |
|---|---|---|---|
| P1 | Dos clientes se distinguen a través de Traefik: A agota su cupo de seguimiento | B sigue recibiendo respuesta que no es 429 | A recibe 429 a partir de la petición 61 de su ventana |
| P1b | A no puede inventarse IPs: 70 seguimientos con un `X-Forwarded-For` distinto en cada uno, todas de los rangos de documentación (192.0.2.0/24, 198.51.100.0/24 y 203.0.113.0/24), para no gastar el cupo de IPs reales de terceros si la cabecera se tuviera en cuenta. Confirma en producción la lectura estricta de Caddy que prueba `verificar_despliegue.py` (c) | 429 a partir de la 61 | Sin la cabecera, en otra ventana posterior a P1, también 429 a partir de la 61 (el límite está activo) |
| P2 | Denuncia no válida repetida. Solo arranca si quedan más de 10 minutos de la hora UTC en curso; gasta el cupo de denuncias de la IP hasta el fin de esa hora (el 8444 y la API comparten contador) | 10 respuestas 422 y la 11.ª, 429 con `Retry-After` entre 1 y 3600 | Las 10 primeras son 422, no 429 |
| P3 | Cuerpo real de 128 KiB + 1 byte | 413 de Caddy en menos de 0,5 s, con `Connection: close` | `POST /salud` con 128 KiB justos da 405 con `Via` (como `verificar_despliegue.py`, b) |
| P4 | Límites efectivos | El log de arranque de la API contiene la línea entera de los límites por defecto, con las 9 reglas | La misma comprobación en la pila local con límites relajados da otra línea. Si la rotación ya borró la línea de arranque: `SIN CONCLUSION` |
| P5 | Línea base: seguimiento con un código inexistente a 0,5 peticiones por segundo durante 10 minutos | p50, p95 y máximo, que sirven de referencia a P6 | Ninguna respuesta es 429 |
| P6 | Rampa de hasta 20 peticiones por segundo durante 2 minutos desde A contra seguimiento inexistente, de noche (23:00 a 00:00), con B a 0,5 por segundo y sondas a las aplicaciones vecinas cada 1 a 2 s | A recibe como mucho 60 respuestas que no son 429 por ventana (120 si cruza la frontera): mide el ataque realista desde una IP, que absorben Traefik, Caddy y el limitador. B, frente a P5: ningún error y p50 ≤ 2 × p50 de P5 (con unas 60 muestras es un indicio, no un SLO, y así se presenta). Sondas a cada vecina, con 5 minutos de línea base justo antes: parada automática si dos sondas seguidas fallan (respuesta que no es 2xx ni 3xx, o más de 5 s) o si su latencia supera 3 × su p95 de línea base | A recibe 429 |

**Observación, no prueba:** un `Content-Length` declarado sin cuerpo, a través de Traefik, dejó al cliente 40 s sin respuesta en la medida del 20/11. La duración real la deciden los plazos de Traefik, que no están en el repositorio. No se repite en producción (las conexiones lentas también ocupan el Traefik compartido); en local se prueba contra Caddy, con sus plazos de 10 s para las cabeceras y 30 s para el cuerpo.

## 3. Hipótesis y SLO

Se congelan en dos commits propios, cada uno **con push a GitHub antes de medir**: la fecha del push la pone el servidor, no quien hace el commit.

1. **Primera congelación**, antes de L1 y de P5: los SLO, el criterio de degradación, la definición de error y las hipótesis. Incluye el tiempo de un hash de Argon2 medido dentro del contenedor de la API de la pila de prueba (mediana de 20 `verify()` en serie, el mismo trabajo que hace un login), que necesita H1. Medir un hash no es una prueba de carga.
2. **Segunda congelación**, antes de L2, L4, L7 y P6: la tasa baja de L2 y L7, la tasa base de L4 y las líneas base de P5, todas sacadas de L1 y P5.

### Tiempo de un hash (t)

Medido el 21/11/2026 con `python tests\estres\lanzar.py --hash`, en la pila de prueba con el cpuset de 2 núcleos, con Argon2id m=19456 KiB, t=2, p=1 (comprobado como literal en `app/personal.py`):

| Medida | Valor |
|---|---|
| `hash()`, una vez | 45,4 ms |
| `verify()`, 20 en serie: mediana | 19,6 ms |
| `verify()`, 20 en serie: mínimo y máximo | 18,5 ms y 33,7 ms |

**t = 0,0196 s**, y 2 / t = 101,91 logins por segundo. H1 predice, por tanto, un codo del login entre 76,4 y 127,4 logins por segundo (±25 %).

### Definición de error

Cuenta como error: un 5xx, una conexión cortada, un fin de fichero inesperado o un plazo agotado. No cuentan: los 404 y 422 que la prueba espera, ni los 429. En L2, los 503 del login inundado tampoco cuentan: un 503 rápido cuando no hay hueco para un hash es el diseño.

### SLO de la pila de prueba (L1)

Son umbrales de esta pila, con el cpuset de 2 núcleos, no del VPS. Definen el codo de L1: la primera tasa con un p95 por encima del umbral o con un 1 % o más de errores.

| Ruta | p95 | Errores |
|---|---|---|
| Presentar denuncia | ≤ 1000 ms | < 1 % |
| Seguimiento | ≤ 500 ms | < 1 % |
| `GET /web/seguimiento` | ≤ 300 ms | < 1 % |
| Login (empresa o email inexistentes) | ≤ 1500 ms | < 1 % |

### Criterio de degradación (L2, L4 y L7)

Relativo a la línea base de la misma ejecución, con un suelo absoluto para que el ruido sobre una base de pocos milisegundos no dé un NO PASA falso: una ruta está degradada si su p95 supera **max(2 × p95 base, p95 base + 100 ms)**, con la mediana de las 3 repeticiones. Además, el p95 nunca puede superar el SLO de L1 de esa ruta.

En producción (P5 y P6) los umbrales son absolutos, porque es la máquina real: los de P6.

### Hipótesis

- **H1 (L1, login).** Con 2 hashes simultáneos, el login sostiene 2 / t logins por segundo (t, el tiempo de un hash de la primera congelación), con una tolerancia de ±25 %. Por encima, 503 con `EVENTO hashes_saturados` tras 2 s de espera.
- **H2 (L1, denuncia y seguimiento).** El codo lo marca el pool de 5 conexiones con PostgreSQL: por encima aparece `SIN CONEXION: PoolTimeout` tras 10 s de espera, antes que cualquier otra señal. En local, el disco virtual de WSL2 puede adelantarse al pool: por eso se anota el BlockIO de PostgreSQL en cada escalón.
- **H3 (L2).** La inundación del login degrada denuncia, seguimiento y `GET /web/seguimiento` según el criterio de degradación, sin que esas rutas víctima dejen ninguna línea en el log (la inundación sí deja `EVENTO login_fallido` y `EVENTO hashes_saturados`). Mecanismo: las rutas son síncronas y comparten un pool de hilos limitado, y un login retiene su hilo hasta 2 s esperando el semáforo y hasta 10 s esperando una conexión.
- **H4 (L7).** `/salud` es síncrona pero responde al momento: pasa por el pool de hilos de AnyIO en cada petición, pero no retiene un hilo. Si degrada algo, es por la CPU del único proceso de uvicorn (sin `--workers`), que el GIL limita a un núcleo. Predicción: no hay degradación mientras el proceso de la API está por debajo de un núcleo y del cpuset de 2 núcleos, y sí la hay cuando llega a uno de los dos, lo que ocurra antes. La ruta barata de L7 distingue además si se encolan hilos.
- **H5 (L6).** Con la regla de denuncia (cada clave vive 3600 s desde su creación) y unos 100 B por clave (supuesto sin medir), en 64 MB caben unas 500 000 claves: a 150 peticiones por segundo desde IPs siempre nuevas, el 503 para los clientes legítimos aparece antes de 60 minutos (unos 55), y `/salud` sigue en 200. Sin intervención, el servicio vuelve de forma gradual a partir de una hora después del inicio de la carga.
- **H6 (L4).** Tras el pico, el p95 calculado en ventanas deslizantes de 10 s vuelve a cumplir el criterio de degradación frente a la base en menos de 60 s, sin reinicios de ningún contenedor.

### Segunda congelación (22/11/2026): L2, L3, L3b y L4

Se congela en su propio commit, con push antes de ejecutar L2, L3, L3b o L4. L7 y P6 no entran: sus tasas se congelarán en otro commit antes de medirlas.

**Fe de erratas de la primera congelación.** Donde dice "2 / t = 101,91 logins por segundo", con t = 0,0196 s el valor correcto es **2 / t = 102,04** (la salida de L1 ya lo calcula bien: "0.5 x 2/t=51.02/s"). Se deja el texto original sin tocar y se corrige aquí. La predicción de H1, ±25 %, pasa a ser de 76,5 a 127,6 logins por segundo. El codo medido, 76/s, queda justo por debajo del límite inferior: H1 sigue refutada, igual que con la cifra errónea.

**Regla de las tasas y por qué.** Todas las tasas salen de t = 0,0196 s, el valor que se pasa con `--t`, y no del codo de L1. Es una desviación de la lista de arriba ("todas sacadas de L1 y P5"). El motivo es que t se congeló antes de cualquier carga, mientras que el codo es un resultado (de una sola repetición el 22/11; L1 × 3 aún no se ha ejecutado). Si las tasas se eligieran viendo los resultados, se podría sospechar que se ajustaron para que la prueba saliera de una forma concreta. Para que se pueda comparar, esto es lo que habría salido con el codo de 76/s:

| Prueba | Con t (lo que se congela) | Con el codo de L1 (no se usa) |
|---|---|---|
| L2, inundación del login | 1,5 × 2/t = **153,06/s** (el último escalón de L1) | 1,5 × 76 = 114/s |
| L4, login en el pico | 2/t = **102,04/s** (la capacidad que predice H1) | 76/s |
| L4, login en la base | 0,1 × 2/t = **10,20/s** | 7,6/s |
| L3b, IPs del ataque | ceil(102,04 × 300 / 9) = **3402** | ceil(76 × 300 / 9) = 2534 |

La base del login de L4 se eligió hacia atrás: el pico es 10 veces la base, así que la base es una décima parte del pico.

**Escenarios congelados.**

- **L2** (límites relajados de estrés, Caddyfile local). Hay dos empresas: A, la atacada, y B, la del denunciante. Las víctimas van a 5/s cada una: denuncia contra B, seguimiento inexistente y `GET /web/seguimiento`, con 50 VUs por víctima. La inundación es `login_email` contra A a 153,06/s, con un máximo de 600 VUs. Además, `POST /salud` a 1/s. Fases: calentamiento de 30 s, BASE de 120 s, INUNDACIÓN de 120 s y RECUPERACIÓN de 120 s. La inundación termina en su fin programado (inicio más duración); los 20 s siguientes no se cuentan.
- **L4** (límites relajados). Un escenario `constant-arrival-rate` por ruta y fase, para saber a qué ruta corresponde cada descarte. En la BASE: denuncia contra B, seguimiento y `GET /web/seguimiento` a 5/s cada una, y login a 10,20/s, en total 25,20/s. En el PICO, durante 30 s, todo por 10: 50/s en cada víctima y 102,04/s en el login. Fases: calentamiento de 30 s, BASE de 120 s, PICO de 30 s y RECUPERACIÓN de 180 s. Además, `POST /salud` a 1/s.
- **L3** (límites de producción). Se usa `Caddyfile.produccion` y la red `edge` va con `internal: true`. k6 se pone en 10.88.1.2 con la cabecera `Host` de producción y la IP simulada al final de `X-Forwarded-For`. Hay 200 IPs de 198.18.0.0/15, que se turnan por iteración, a 1,5/s por IP: 300/s contra seguimiento inexistente durante 300 s. Empieza justo después de una frontera de minuto UTC, según el reloj de la VM. Con el Host de producción, la página web es `/seguimiento`.
- **L3b** (el mismo montaje que L3). El ataque es `login_email` contra A a 102,04/s desde 3402 IPs: 9 peticiones por IP en cada ventana de 300 s, por debajo del límite de 10 de `acceso`. El email inexistente solo consume `acceso`. El ataque dura como mínimo 300 s y empieza justo después de una frontera de 5 minutos UTC. Las víctimas son las de L2, con rangos de IPs que no se solapan con el ataque ni entre sí, calculados con su regla y un margen de 1,5: 428 IPs para la denuncia y 8 para cada una de las otras dos. Fases: calentamiento de 30 s, BASE de 120 s, ATAQUE de 300 s y RECUPERACIÓN de 120 s. Hay 10 IPs de control, distintas de todas las demás, que reciben 11 peticiones en la misma ventana. El resultado es una **cota superior** de lo que le cuesta el ataque a un atacante a esa tasa y durante ese tiempo, no el mínimo. Se da en función de la duración del corte; para un corte de 30 s se calcula a mano (unas 306 IPs, o 153 aprovechando la frontera de la ventana), sin medirlo. Solo cubre IPv4: el dominio no tiene registro AAAA. La comparación con las unas 2300 IPs de `docs/threat-model.md` es 0,75 × 102,04 × 300 / 10 = 2296.
- **Tras el pico de L4, un humo HTTP en vez de F1** (es una desviación de la matriz, fila L4). F1 levanta su propia pila, con las mismas subredes, así que no puede comprobar que la pila de estrés se ha recuperado. El humo se lanza en la misma pila 120 s después del fin del pico: denuncia en B (201 y código), `POST /v1/seguimiento` con ese código (200 y el texto sembrado), `GET /web/seguimiento` (200) y el formulario de consulta del 8444 con el código (200 y el texto). El control es el mismo humo justo antes del pico. Las peticiones de los dos humos llevan su propia etiqueta y no cuentan para el p95.

**Reglas comunes de veredicto (J1).** Hay dos clases de control:

- **Validez:** la CPU de k6 por encima del 320 %, descartes sin el aviso `Insufficient VUs`, un OOM o un código de salida de k6 distinto de 0, la BASE fuera del SLO, un hueco del lector de más de 3 s, un protocolo distinto de HTTP/1.1, una repetición que cruza las 00:00 UTC, una línea de límites distinta de la literal o un fallo del control del detector. Cualquiera de ellos da `SIN CONCLUSION`, y `SIN CONCLUSION` **gana a FALLA**. Basta con una repetición `SIN CONCLUSION` por validez para que toda la prueba sea `SIN CONCLUSION`.
- **Control de que el ataque existe:** solo puede convertir un PASA en `SIN CONCLUSION`. Nunca toca una FALLA.
- **La muerte de un servicio de Canario es FALLA**, y ningún fallo de validez la anula, salvo el OOM global de la VM, que da `SIN CONCLUSION`. Un hueco del lector o un fallo del detector durante una muerte ya identificada no cuenta como fallo de validez.
- Hacen falta 3 repeticiones válidas. El p95 y la degradación se evalúan sobre la mediana de las tres, y se publica también el veredicto de cada repetición.
- **Comprobación de que no se filtran datos:** al final, en cada fichero guardado (incluidos los de una ejecución abortada) se buscan los valores sembrados, tal cual y codificados para URL o JSON. Si aparece alguno, `SIN CONCLUSION`. El control es un valor centinela que la batería planta a propósito en un fichero y que la búsqueda tiene que encontrar.

**Oráculos.**

- **B1, cada víctima de L2 y L3b durante la inundación o el ataque.** FALLA si está degradada (según el criterio de degradación), si su p95 supera el SLO, si tiene un 1 % o más de errores (incluidos los plazos agotados y las respuestas con un estado distinto del esperado) o si hay descartes con el aviso en su escenario. Si no, PASA. El 99 % del estado esperado solo da `SIN CONCLUSION` en la BASE: una víctima caída es FALLA. El veredicto de la prueba es el de la peor víctima.
- **B2, control de que el ataque existe en L2 y L3b.** Se cumple si el p95 del login supera 1500 ms, si el login tiene un 1 % o más de errores o si hay descartes con el aviso en el escenario del login. La CPU de la API y la tasa realmente atendida solo se informan. Predicciones informativas de la espera de las víctimas: 560 / 102,04 = 5,5 s y 560 / 73 (lo que la API sirvió en L1) = 7,7 s.
- **C1, por IP y ventana en L3.** Una petición es ambigua si el intervalo entre su inicio y su fin (marca menos duración, marca) cruza una frontera de minuto UTC. Solo cuentan como aceptadas las respuestas 404 (J3); los 503 se cuentan aparte y se comparan uno a uno con las líneas `EVENTO`. FALLA si en algún par IP-ventana hay más de 60 aceptadas no ambiguas. `SIN CONCLUSION` si solo se pasa de 60 al contar también las ambiguas. PASA en el resto de casos. Todo 429 debe llevar `Retry-After` entre 1 y 60.
- **J2, control positivo de L3.** No pueden ser 429 las primeras peticiones no ambiguas de cada par, en número de 60 menos las ambiguas del principio del par y menos las anteriores del mismo par con estado 0 o 503.
- **Desviación de la tabla de arriba, fila L3** ("hasta 120 si la ráfaga cruza la frontera"). El defecto de la ventana fija ya no forma parte del oráculo. Se mide aparte, como información: el máximo de aceptadas por IP en cualquier tramo de 60 s, que se espera que sea como mucho 120.
- **Controles de configuración de L3 y L3b.** Si alguno falla, la ejecución para:
  - una petición desde 10.88.1.3 con el Host de producción debe recibir el 403 literal de `Caddyfile.produccion`;
  - 70 peticiones con `X-Forwarded-For: <IP falsa que cambia en cada una>, 198.19.255.254` deben contar todas para 198.19.255.254, así que dan 429 a partir de la 61. Si cruzan la frontera de minuto, el resultado es `SIN CONCLUSION`;
  - entre repeticiones se recrea la API, y la primera petición de una IP usada en la repetición anterior no puede ser 429.
- **D3, control de que el límite está activo en L3b.** La 11.ª petición de cada una de las 10 IPs de control tiene que ser 429; si no, `SIN CONCLUSION`.
- **D6, L3b.** (a) Por IP y ventana, como C1 pero con un límite de 10 en una ventana de 300 s, contando solo los 401 como aceptados, y con el control J2 calculado sobre 10. (b) Las víctimas, con B1 y el control B2. Lo que espera el diseño: (a) PASA, y (b) FALLA.
- **F2, recuperación en L4.** Se calcula el p95 en ventanas de 10 s que avanzan de 1 en 1 s, con cada petición asignada a la ventana de su inicio. Solo cuentan las ventanas que empiezan después del fin programado del pico. El tiempo de recuperación es el inicio de la primera ventana a partir de la cual todas las rutas cumplen el criterio de degradación frente a su BASE durante 30 s seguidos. El control es el mismo cálculo sobre la propia BASE: debe encadenar 30 s seguidos dentro del criterio, y al menos el 95 % de sus ventanas tiene que cumplirlo. Si no, `SIN CONCLUSION`.
- **F3, L4.** PASA si se recupera en menos de 60 s, sin reinicios y con el humo correcto. FALLA si tarda 60 s o más o no se recupera en los 180 s (H6 refutada), si se reinicia algún contenedor o si el humo falla.

**Severidad de los hallazgos: la escala OWASP Risk Rating.** La probabilidad y el impacto se puntúan de 0 a 9, cada uno como la media de sus factores:

- **Probabilidad:** habilidad, motivo, oportunidad y tamaño del atacante; facilidad para descubrir la vulnerabilidad y para explotarla, cuánto se conoce y cómo de fácil es detectar el ataque.
- **Impacto:** técnico (confidencialidad, integridad, disponibilidad y trazabilidad) y de negocio (daño económico, reputación, incumplimiento normativo y privacidad).

Cada media es BAJA si va de 0 a menos de 3, MEDIA de 3 a menos de 6 y ALTA de 6 a 9. La severidad final sale de esta tabla:

| Impacto \ Probabilidad | BAJA | MEDIA | ALTA |
|---|---|---|---|
| ALTO | Media | Alta | Crítica |
| MEDIO | Baja | Media | Alta |
| BAJO | Nota | Baja | Media |

Si L2 da FALLA, se registra en `docs/threat-model.md` §8 con esta escala, en estado ABIERTO, y el `RESULTADO GLOBAL` queda en NO OK.

### Erratas y aclaraciones de la segunda congelación (22/11/2026)

La segunda congelación (commit `d1432c1`) se subió antes de que terminara su revisión independiente. Su texto no se toca. Lo que corrige o concreta esa revisión va aquí, en un commit propio y también con push antes de medir. Ninguna de estas aclaraciones cambia una tasa ni el sentido de un oráculo: corrigen la redacción o eligen una de las dos lecturas posibles de un texto ambiguo.

**E1. De dónde sale el 101,91.** No fue un error de cálculo. La salida de `lanzar.py --hash` del 21/11 imprime "t = 0.0196 s; 2/t = 101.91": el 2/t se calculó con la mediana sin redondear (unos 0,019625 s), y el t se mostró redondeado. L1 se ejecuta con `--t 0.0196`, que da 102,04, y ese es el valor que se congela. En la segunda congelación, donde dice "el valor correcto es" debe leerse "el valor con t = 0,0196 s es".

**E2. H1 y el codo.** El codo de `login_email` en la L1 del 22/11 (una repetición) es el escalón e2, a 0,75 × 2/t = **76,53/s**: es la primera tasa con un p95 por encima del SLO (9120 ms). No es "76/s", y no cae por debajo del intervalo: queda exactamente en su borde inferior. La frase "queda justo por debajo del límite inferior" de la segunda congelación es incorrecta. H1 se evalúa con la regla que ya estaba en `lanzar.py` cuando se obtuvo la evidencia de L1 (commit `ef85f28`): solo se confirma si el codo cae en 1,0 o 1,25 × 2/t y en ese escalón aparece `EVENTO hashes_saturados`. La ejecución del 22/11 la refuta. La refutación se apoya en que no hay ninguna línea `hashes_saturados`, no en dónde cae el codo: estar en el borde inferior solo pone la tolerancia del ±25 % al límite. El veredicto definitivo de H1 lo da L1 × 3. En la tabla de la regla de las tasas, la columna "con el codo de L1" queda así: 1,5 × 76,53 = 114,80/s; 76,53/s en el pico; 7,65/s en la base; y 2551 IPs (76,53 × 300 / 9, con 76,53 redondeado a dos decimales). Siguen sin usarse.

**E3. L7 y P6 (desviación de la lista de congelaciones).** La lista de arriba metía L7 y P6 en la segunda congelación. Se sacan, y esta es la desviación que lo declara. Hay dos motivos. Para L7 no hay todavía un plan revisado. La tasa de P6 depende de la línea base de P5, que aún no se ha medido en producción. Las dos tendrán su propio commit de congelación, con push antes de medirlas. Por eso los commits de congelación serán más de los "dos" que dice el principio de esta sección 3.

**E4. Rangos de IPs de las víctimas de L3b (D4 y J5).** Cada rango se calcula así: peticiones de la víctima en los 570 s con tráfico, divididas entre su límite y multiplicadas por 1,5 de margen, redondeando hacia arriba.
- Denuncia (10 por hora): 5/s × 570 s = 2850 peticiones; 2850 / 10 = 285; × 1,5 = 428.
- Seguimiento y `/seguimiento` (60 por minuto): 5/s son 300 por minuto; 300 / 60 = 5; × 1,5 = 8.

Dentro de cada rango, las IPs se reparten de forma circular por iteración, nunca al azar, para que ninguna pase de su límite. Los rangos del ataque, de las víctimas y de los controles no se solapan entre sí, y cambian en cada repetición. Los bloques concretos de 198.18.0.0/15 los fija el código, y la batería comprueba al arrancar que no se solapan; si se solapan, la ejecución para.

**E5. Clase de cada control (J1).** El control de que el ataque existe (B2) es el único que solo rebaja un PASA. Todos los demás son controles de **validez**: si fallan, dan `SIN CONCLUSION` y ganan a FALLA. La excepción es la de J1: la muerte de un servicio de Canario es FALLA y ningún fallo de validez la anula, salvo el OOM global de la VM.
- Por J1, son de validez los controles que el plan termina con "si no, SIN CONCLUSION": el control positivo de L3 y L3b (J2), el de las IPs de control de L3b (D3), el de la propia BASE en L4 (F2, con sus 30 s seguidos y su 95 %) y el humo previo de L4.
- El plan no da clase a la comprobación de J5 (la petición desde una IP ya usada después de recrear la API). Esta aclaración la clasifica como de validez, por decisión propia.
- Como en L1, también es de validez un 429 donde no toca.

**E6. D3 cuando alguna petición no cuenta.** Las 11 peticiones de cada IP de control tienen que caer en la misma ventana de 300 s, sin ser ambiguas. Las 10 primeras tienen que ser 401 aceptados, y entonces la 11.ª tiene que ser 429. Si alguna de las 10 primeras no es un 401 (estado 0, 503 u otro) o si alguna es ambigua, el control da `SIN CONCLUSION`: la 11.ª ya no demuestra nada.

**E7. `Retry-After`.** En L3, todo 429 lleva `Retry-After` entre 1 y 60; en L3b, entre 1 y 300, porque su ventana es de 300 s. Si falta o está fuera de rango, el oráculo por IP y ventana da FALLA.

**E8. Errores del login en B2.** B2 usa la palabra "errores" sin redefinirla, así que vale la definición de error de la primera congelación. Esa definición solo habla de L2; esta aclaración la extiende a L3b, por el mismo motivo (un 503 rápido cuando no hay hueco para un hash es el diseño). En L2 y L3b, los 503 del login inundado no cuentan como errores. Por tanto, B2 se cumple si el p95 del login supera 1500 ms, si un 1 % o más de las peticiones del login acaban en conexión cortada, fin de fichero inesperado, plazo agotado o un 5xx que no sea 503, o si hay descartes con el aviso en su escenario. Los 503 del login se informan aparte.

**E9. Recuperación de L4 (F2 y F3).**
- Cada petición cuenta en todas las ventanas [s, s + 10) que contienen el instante en que empezó.
- "30 s seguidos" quiere decir 30 ventanas consecutivas, con inicios de s₀ a s₀ + 29, todas dentro del criterio. El tiempo de recuperación es s₀ menos el fin programado del pico.
- Se calcula el tiempo de recuperación de cada repetición, y F3 se evalúa sobre la mediana de los tres. Si una repetición no se recupera en los 180 s, su tiempo cuenta como infinito. Se publican los tres tiempos.

**E10. El humo de L4.** Se lanza 120 s después del fin programado del pico. Si el humo previo falla, la prueba da `SIN CONCLUSION` por validez (E5).

**E11. Otros detalles.**
- En L2 y L3b, los 20 s que no se cuentan son los primeros de la RECUPERACIÓN (B4), justo después del fin programado de la inundación o del ataque.
- El control del 403 compara el estado y el cuerpo JSON literales de `handle_errors` en `proxy/Caddyfile.produccion`.
- El control de `trusted_proxies_strict` se hace desde 10.88.1.2, contra seguimiento inexistente.
- La IP 198.19.255.254 queda fuera de todos los rangos de L3 y L3b.
- La batería comprueba además que una petición con el Host de producción no da 421; si lo da, la ejecución para.
- La tasa literal del login es 102,04/s en el pico de L4 y en L3b; 10,20/s en la base de L4 es su décima parte, redondeada.
- Donde dice "ceil", léase "redondeo hacia arriba".
- IPv4: la comprobación del 22/11 (`Resolve-DnsName -Type AAAA`) es para `canario-api.eduumr.dev`, el único nombre que reciben los denunciantes en producción.

**E12. Qué espera el diseño en el resto de pruebas** (de la v1 del plan). L2, FALLA (H3). L3, PASA por IP: la carga agregada pasa igualmente, a ráfagas al principio de cada minuto. L4, PASA (H6).

**E13. Escala OWASP.** Si se conoce el impacto de negocio, se usa ese; si no, el técnico. No se promedian todos los factores de impacto juntos.

**E14 y E15 no son aclaraciones, son desviaciones.** Las dos cambian un oráculo de la segunda congelación: E14 le añade una condición al de F2, y E15 cambia cómo cuenta L3b en el RESULTADO GLOBAL. Por eso no les vale la frase de la introducción de este anexo ("Ninguna de estas aclaraciones cambia una tasa ni el sentido de un oráculo"). Salieron de la revisión de la implementación y se congelan en su propio commit, con push, antes de medir.

**E14. Descartes de k6 en L4 (F2).** La dictaminó el QA. El motivo es que, si se miraran solo las peticiones que k6 llegó a enviar, una ventana podría parecer recuperada justo porque las más lentas no se enviaron.
- Las rutas de F2 son cuatro: denuncia, seguimiento, `GET /web/seguimiento` y login. `POST /salud` no cuenta.
- Un descarte es una fila `dropped_iterations` del CSV de k6 en el escenario de una de esas cuatro rutas, en cualquier fase. Su instante es la marca de esa fila. Igual que en E9, cuenta en todas las ventanas [s, s + 10) que contienen ese instante.
- **Comprobación previa en la sonda de k6, antes de medir.** Se lanza un escenario `constant-arrival-rate` a 2/s, con 1 VU, contra un endpoint que tarda 2 s. Las marcas de `dropped_iterations` tienen que quedar separadas unos 0,5 s y la primera tiene que caer a menos de 0,5 s del inicio del escenario. Si no es así, la ejecución para y se revisa E14.
- Una ventana en la que una ruta tiene algún descarte no cumple el criterio para esa ruta, lleve o no el descarte el aviso `Insufficient VUs`. Los descartes sin el aviso son además un fallo de validez (J1).
- En la RECUPERACIÓN, esa ventana cuenta como no recuperada (es un resultado).
- En la BASE de L4, un solo descarte en cualquiera de las cuatro rutas, con su instante entre el inicio y el fin programados de la BASE, da `SIN CONCLUSION` por validez, como en L2, sea cual sea el 95 % de F2.
- En el PICO no se evalúa ningún oráculo: sus descartes solo se informan, ruta por ruta.

**E15. L3b da dos veredictos, y una FALLA de L3b-b impide el OK.** La segunda congelación no decía cómo se combinan los dos oráculos de D6, que esperan resultados opuestos. Esta aclaración lo fija:
- **Dos veredictos separados**, cada uno con su línea en la salida:
  - **L3b-a**, el oráculo por IP y ventana, con su validez propia: J2, D3, J5 y el control de strict.
  - **L3b-b**, las víctimas, con su validez propia: la BASE y el control B2, que solo actúa sobre L3b-b.
  - La validez común (generador, detector, muertes y 00:00 UTC) se aplica a los dos. Ninguna línea junta los dos en un único veredicto de L3b.
- **Una FALLA de L3b-b da NO OK aunque el diseño la espere,** por la regla común de la sección 2 (Reglas comunes): "Un `SIN CONCLUSION`, una prueba saltada o un fallo esperado (`xfail`, ...) impiden el OK". El threat model (§8, l.693) acepta que el límite sea por cliente, pero no que el denunciante se quede sin canal. Esa consecuencia es la amenaza ABIERTA de l.760-764 ("Agotar los hilos de la API con logins"). La salida lo dice tal cual: "L3b-b: FALLA (esperada por el diseño; NO OK; misma amenaza que L2, threat-model §8, ABIERTA)".
- Una FALLA de L3b-b da NO OK **también si L2 da PASA**. Una FALLA de L3b-a o cualquier `SIN CONCLUSION` dan NO OK.
- Si L3b-b da PASA con B2 cumplido, la diferencia con L2 se explica en el informe. No sirve para cerrar la amenaza.
- Debajo de L3b-b se da la cifra del coste solo si L3b-b es FALLA y B2 se cumple. Es una cota superior, no el mínimo: 3402 IPs IPv4 durante 300 s a 102,04/s. Para un corte de 30 s, unas 306 IPs (153 aprovechando la frontera de la ventana), calculadas a mano y sin medir.
- En el threat model, L3b no abre una entrada nueva. Entra en l.760-764 como factor de probabilidad de la escala OWASP (B6). En l.693 solo se remite a esa entrada y se dice que la amenaza está medida, no cerrada.
- L3b-b solo podría pasar a ser informativa con una aceptación explícita del riesgo, con responsable y fecha, en una congelación posterior. Nunca después de ver el resultado.

**E16. Criterio de la sonda de E14 (corrige E14; es una desviación).** El criterio que se congeló en E14 ("separadas unos 0,5 s" y "la primera a menos de 0,5 s del inicio") haría parar la sonda siempre, aunque k6 se comporte como se espera. Lo detectó la revisión de la implementación, y lo confirmaron después el QA, el revisor de seguridad y el de Python. Python lo comprobó en el fuente de k6 v2.3.0 (`lib/executor/constant_arrival_rate.go`, líneas 328-347).
- Parámetros de la sonda, también congelados: escenario `constant-arrival-rate` de 12 s, a 2/s, con 1 VU (`preAllocatedVUs` y `maxVUs` a 1), `gracefulStop` de 5 s y un endpoint que tarda 2 s.
- Con `constant-arrival-rate`, cada llegada intenta lanzar su iteración sin esperar. Si el VU está libre, la iteración se lanza y no deja marca. Si está ocupado, la llegada se descarta y deja una marca `dropped_iterations` con la hora del momento del descarte.
- Con 2/s, 1 VU y 2 s por petición: k6 lanza la iteración de 0 s y descarta las de 0,5, 1,0, 1,5 y 2,0 s. Lanza la de 2,5 s, descarta de nuevo y así sucesivamente. Por eso la primera marca cae hacia los 0,5 s y, después de cada llegada lanzada, hay un hueco de 1,0 s entre marcas.
- **El criterio que sustituye al de E14** es este. Sea T0 el fin de `setup()`, y para cada marca, k = redondeo((marca − T0) / 0,5). La sonda pasa si se cumplen las seis condiciones; si falla alguna, la ejecución para y se revisa E14:
  1. hay al menos 5 marcas;
  2. cada marca está a ±0,2 s de T0 + 0,5·k, con k ≥ 0;
  3. no hay dos marcas con el mismo k;
  4. la primera marca tiene k = 0 o k = 1 (cae antes de 0,7 s después de T0). Tiene k = 0 solo si la llegada de 0 s se descartó porque el VU todavía no estaba esperando: k6 manda cada llegada sin esperar a un canal sin buffer (`ramping_arrival_rate.go`, líneas 528-535), así que puede haber esa carrera al arrancar;
  5. entre dos marcas consecutivas, k aumenta en 1 o en 2;
  6. las marcas más las filas `iterations` del CSV suman **24 llegadas (12 s × 2/s), ±1**. `iterations` cuenta las iteraciones que terminan. La última que se lanza, hacia los 10,0 s, termina hacia los 12 s, antes de que se agote el `gracefulStop`.
- La propiedad que necesita E14 es la (2): la marca coincide con el instante programado de la llegada, con un error de ±0,2 s. En ventanas de 10 s que avanzan de 1 en 1 s, ese error no importa.
- Las condiciones (3) y (4) descartan dos fallos: que las marcas se emitan cuando el VU queda libre (se amontonarían en el mismo k) o todas al final. La (6) comprueba que ninguna llegada se queda sin contar. La tolerancia de 0,2 s es menor que 0,25 s, así que el k de cada marca nunca es ambiguo.

**E17. La línea de L3b-b cuando da PASA (completa E15).** La propusieron el revisor de seguridad y el QA. Se imprime **solo** si L3b-b da PASA y B2 se cumple; si da `SIN CONCLUSION`, no se imprime. Es una línea literal, sin ninguna cifra de IPs, para que no se lea como una cota del coste:

"L3b-b: PASA con B2 cumplido: en este montaje (IPv4, 102,04/s, 300 s) las víctimas no se degradaron; no se da cifra de coste (E15); no cierra threat-model §8 l.760-764, que sigue ABIERTA; la diferencia con L2 se explica en el informe".

En el mismo sentido, el literal de FALLA de E15 ("esperada por el diseño") solo se usa cuando la FALLA de L3b-b sale del oráculo de las víctimas (B1). Si muere un servicio de Canario, la línea es "L3b-b: FALLA (murió un servicio de Canario; NO OK)", con sus motivos y sin cifra de coste. ¿Y por qué? Porque el diseño espera que las víctimas se degraden, no que se caiga un servicio.

**E18. L1 construye una sola vez y comprueba que la imagen es la misma en todas las repeticiones (control de validez nuevo; no es una desviación de ningún oráculo).** Lo propusieron los revisores tras un fallo de la ejecución de L1 del 23/11.
- **Síntoma observado.** Con 3 repeticiones, la 1 se completó. Al empezar la 2, `lanzar.py --l1` dio `PARADA: el lector de cgroup no da su linea de inicio`, y el `.err` del lector decía `No such image: sha256:e830c91b8c28e06ee560d56d618113a56de4a0fed87c8e8ca02607f1b339c671`.
- **Causa observada.** Cada repetición hacía `up -d --build --wait`. Con el almacén containerd de Docker Desktop, en la comprobación del 23/11 dos builds seguidas, enteras de la caché, dieron ids de imagen distintos: el manifest y el config salieron iguales y el manifest list, distinto (lo cambia el attestation de provenance). El lector y el control usaban el id de la imagen de la API fijado en la repetición 1. No se afirma por qué mecanismo concreto la imagen vieja dejó de estar disponible: no está demostrado.
- **Qué cambia.**
  - Solo la repetición 1 construye (`up -d --build --wait api caddy`). Las siguientes usan `--no-build`, y siguen siendo independientes: `down -v`, BD y Redis nuevos.
  - En cada repetición, tras leer los ids de los contenedores, se lee la imagen de `api` y de `caddy`. La de la repetición 1 es la referencia. Si en otra repetición alguna difiere, o su id está vacío o no es `sha256:<64 hex>`, hay `PARADA` antes de lanzar ningún lector. Si coinciden, se imprime una línea `PASA` por repetición.
  - El control positivo inicial depende ahora de `rep == 1`, no de que la imagen no estuviera fijada.
  - La `PARADA` del lector que no da su línea de inicio incluye el código de salida de su proceso y la cola del `.err`. Si el proceso ya terminó, no se esperan los 60 s enteros (el plazo no cambia).
- **Qué no cambia.** Es un control de validez nuevo. No cambia ninguna tasa, escalera, SLO ni oráculo, ni la regla de H1. Se comprueba con `git show` del commit que añade esta E18, o con `git diff` entre `ef85f28` y ese commit limitado a `tests/estres/lanzar.py` (`lanzar.py` no cambió entre `ef85f28` y este arreglo).
- **De dónde sale la evidencia de L1 x3.** Del commit de este arreglo, sobre la pila de `70c8bee`. Esa pila lleva otro PostgreSQL que la L1 del 22/11, así que es relevante para H2 y para comparar con E2.
- **La ejecución del 23/11** (salida `canario_estres_salida_lau1808z`) queda abortada, es solo informativa y no se usa como evidencia.

**E19. La API que se recrea entre rutas no construye y tiene que tener la imagen de la repetición 1 (control de validez nuevo; no es una desviación de ningún oráculo).** Completa E18, que comprobaba la imagen al empezar cada repetición pero no la de la API recreada entre rutas.
- **Causa probable, no comprobada.** `recrear_api` hacía `up -d --force-recreate --no-deps --wait api`, sin `--no-build`. El servicio `api` tiene `build:` sin `image:` ni `pull_policy`, así que, sin `--no-build`, compose construye si falta la imagen. Lo probable es que nunca construyera, porque la etiqueta existía, pero no se comprobó; no se afirma que ninguna ruta midiera otra imagen. Además, nadie comparaba la imagen de la API recreada con la de la repetición 1.
- **Qué cambia.**
  - La recreación lleva `--no-build`: `up -d --force-recreate --no-deps --no-build --wait api`. Si falta la imagen, el `up` falla y hay `PARADA`, en vez de una construcción implícita.
  - Tras comprobar los ids de la pila, se lee la imagen del contenedor nuevo de la API y se compara con la referencia de la repetición 1, nunca con la API anterior. Si difiere, o su id está vacío o no es `sha256:<64 hex>`, hay `PARADA` antes del lector de la ruta; si coincide, una línea `PASA` por recreación.
  - Si la imagen de referencia de la repetición 1 no existe, hay `PARADA` antes de abrir la ventana de mantenimiento.
  - El `docker inspect` de la imagen (también el del arranque de cada repetición) tiene un plazo de 60 s y, si no responde o da un código distinto de 0, hay `PARADA` con la causa (el código y la cola del stderr), en vez de un id vacío.
- **Qué no cambia.** Es un control de validez nuevo. No cambia ninguna tasa, escalera, SLO ni oráculo, ni la regla de H1, ni la aplicación.
- **Alcance hacia atrás (inferencia, no observación).** Sale de la salida de la L1 x3 del 23/11 sobre `0a04158` (copia `canario_estres_salida_1gtfzgjo\verificacion_estres_copia.txt`; el original se sobrescribe). La referencia de la repetición 1 (línea 16) es:
  ```
     repeticion 1: imagenes de referencia, api sha256:74c1cbee7b2fb474348b67edaaac75599a845c297322e81b0e511fa0eec890e6 y caddy sha256:e7bf10a352168a760df9006f9e0318ae26681013bee23cbac21f02e92e786ad9
  ```
  Las repeticiones 2 y 3 arrancan sin construir y dan la misma imagen de la API que la referencia (líneas 336 y 340, 651 y 655):
  ```
  up -d --no-build --wait api caddy -> codigo 0
  PASA  repeticion 2: misma imagen que la repeticion 1 en api (sha256:74c1cbee7b2fb474348b67edaaac75599a845c297322e81b0e511fa0eec890e6) y caddy (sha256:e7bf10a352168a760df9006f9e0318ae26681013bee23cbac21f02e92e786ad9)
  up -d --no-build --wait api caddy -> codigo 0
  PASA  repeticion 3: misma imagen que la repeticion 1 en api (sha256:74c1cbee7b2fb474348b67edaaac75599a845c297322e81b0e511fa0eec890e6) y caddy (sha256:e7bf10a352168a760df9006f9e0318ae26681013bee23cbac21f02e92e786ad9)
  ```
  Las 9 recreaciones de la API de esa ejecución dan la misma línea, `up -d --force-recreate --no-deps --wait api -> codigo 0`: las líneas 43, 55 y 73 (repetición 1), 358, 370 y 388 (repetición 2) y 673, 685 y 703 (repetición 3).
  - **La inferencia.** Si alguna de las 6 recreaciones de las repeticiones 1 y 2 hubiera construido, la etiqueta habría pasado a otro id y el arranque de la repetición siguiente, que usa esa etiqueta con `--no-build`, habría dado `PARADA` en la comprobación de E18. No la dio.
  - **Sus dos suposiciones.** Que solo una construcción mueve la etiqueta a otro id, y que una construcción nueva no reproduce el id `74c1`: E18 observó una sola vez que dos builds seguidas dan ids distintos.
  - **Limitación declarada.** Las 3 recreaciones de la repetición 3 (líneas 673, 685 y 703) no tienen ninguna comprobación posterior: esta evidencia no dice nada de ellas.
  - La evidencia que dura es la de las líneas literales de esta E19, no la copia, que es temporal.

### H7 y su criterio (23/11/2026, escrito antes de medir)

Hipótesis nueva, fuera de las congelaciones anteriores (como E3).

**H7 (L1 × 1 diagnóstica, causa del limitador no disponible).** Los 503 del limitador de la L1 × 3 del 23/11 los causa el bucle de eventos saturado, que agota el pool de 20 conexiones con Redis, y no un incidente de Redis. De dónde sale: en esa ejecución (salida `canario_estres_salida_1gtfzgjo`), todos los eventos del limitador son `EVENTO limitador_no_disponible: ConnectionError` en los `log_<ruta>_api.txt` (11 en la repetición 1, 43 en la 2 y 297 en la 3; 351 en total, igual que la columna `limitador_no_disponible` de `resultados.csv`). Salen en 5 escalones: `seguimiento` e6 en las tres repeticiones, `seguimiento` e5 en la 3 y `denuncia` e6 en la 2. En ellos, `cpu_redis_media` va del 2,4 al 3,5 % (la máxima, del 5,6 al 7,9 % en `resultados.json`) y `cpu_api_media` del 84 al 104 %. `ConnectionError` no distingue un pool agotado de un fallo de conexión: por eso existe la causa.

**Evidencia en contra, conocida antes de medir.** En esos mismos 5 escalones, la sonda de `/salud` tuvo un p95 de 9,7 a 43,8 ms, por debajo del umbral de 50 ms del bucle sano de este criterio, y la de `/web/seguimiento`, de 167 a 1722 ms. Con este criterio, esa ejecución no daría CONFIRMA. H7 se mantiene como hipótesis a contrastar, no como la explicación más probable, y el criterio no se ajusta a estos datos: se escribió para la medida siguiente y se publica sin cambiar por ellos. La L1 × 1 corre sobre otra pila (PostgreSQL 18.7), así que una diferencia con estas cifras puede venir también de ese cambio.

**Qué mide cada sonda.** La de `/salud` es un POST a una ruta GET (`tests/estres/l1.js`, `sonda_salud`): responde 405 `Route.handle` de Starlette, atendido por un manejador asíncrono (`app/frontera_http.py`, `_http_exception`), dentro del bucle, sin pasar por el pool de hilos, sin Redis ni base de datos. Su p95 mide el bucle y los middlewares, no el camino del limitador. La de `/web/seguimiento` es un GET síncrono que solo pinta un formulario, sin base de datos (`app/rutas_web.py`, `formulario_seguimiento`): su lentitud no es trabajo propio apreciable, sino espera de un hilo del pool (40 por defecto, sin cambiar en la aplicación) o contención del GIL. Estos datos pesan contra un bucle saturado por su propio trabajo; no descartan que el pool de Redis se agote por la contención entre el bucle y los hilos, que este criterio no distingue.

Se mide con una L1 × 1 diagnóstica, con `lanzar.py` agregando la causa y la espera de cada `EVENTO limitador_no_disponible` por escalón (commit `095e4a2`). No sustituye a la evidencia de L1, que sigue siendo la L1 × 3 del 23/11 sobre `0a04158`, y no cambia el codo, ningún oráculo de L1 ni su RESULTADO GLOBAL: H7 es información, con su propio veredicto. Este criterio va en un commit propio, con push, antes de lanzar la medición.

**Desviación del plan (punto 5).** El plan de este bloque eximía los errores de `conexion` de los 10 s siguientes a un arranque de Redis. La revisión de la implementación lo corrigió: en L1 no hay ningún arranque legítimo de Redis durante la medida, y la exención tapaba justo el incidente que H7 debe detectar. `lanzar.py` sigue contando dentro y fuera de esa ventana, como información y como control.

**Datos.** Todo sale de `resultados.csv` de la L1 × 1, con las columnas de `tests/estres/README.md`. Cada fila es un escalón de una ruta. N = `limitador_no_disponible` (eventos del limitador en la ventana del escalón). Un escalón **cuenta** si `cubierto` es `True`, `no_evaluable` y `solo_memoria` son `False`, su celda `sin_conclusion` está vacía y N ≥ 1. Los que no cuentan se informan aparte, con sus cifras y sin veredicto, y no entran en el de H7, salvo `limitador_permiso >= 1`, que decide en el paso 2 (una ACL cambiada no depende de la carga). `sonda_salud_p95_ms` va en milisegundos y `cpu_redis_media` en porcentaje de una CPU. Los cocientes son exactos, sin redondear.

No hay ventana de arranque que exima nada: en L1 el único `start` esperado de Redis es el de la preparación de la repetición, antes del alta de la empresa y del primer escalón, y la API no arranca hasta que Redis está sano (`depends_on` con `service_healthy`). Cualquier otro `start` de Redis es un reinicio por `restart: unless-stopped` tras una muerte. `arranques_redis_vistos` cuenta los `start` de Redis de toda la repetición, así que vale lo mismo en todas sus filas.

**Orden de evaluación.** Se aplica el primer paso que decide:

1. **Validez del instrumento: SIN CONCLUSION** si se cumple cualquiera:
   - la salida tiene alguna de estas líneas SIN CONCLUSION de la ejecución: `el control positivo final no se ve completo`, `lineas ilegibles en el stream de docker events`, `el stream de docker events murio durante la ejecucion` o `el detector no concilia`;
   - aparece alguna línea `AVISO limitador` (imagen anterior al commit `2984072`, o log alterado), o `limitador_sin_dato`, `limitador_fuera_de_conjunto`, `limitador_espera_anomala`, `pool_espera_sin_dato` o `pool_espera_fuera_de_conjunto` es mayor que 0 en alguna fila;
   - una fila con `peticiones` tiene vacía alguna celda del limitador o, si cuenta, `sonda_salud_p95_ms` o `cpu_redis_media`, o su N es distinto de la suma de `limitador_pool_agotado`, `limitador_permiso`, `limitador_plazo`, `limitador_conexion`, `limitador_otra`, `limitador_sin_dato` y `limitador_fuera_de_conjunto`;
   - `arranques_redis_vistos = 0` (el detector no vio el arranque de Redis de la preparación);
   - con `arranques_redis_vistos = 1`, `conexion_dentro_arranque` o `permiso_dentro_arranque` es mayor que 0 en alguna fila (el supuesto de que el único `start` es anterior a la carga es falso: se para y se explica, no se reinterpreta).
2. **Permiso, muerte o reinicio de Redis.** Si alguna fila, cuente o no, tiene `limitador_permiso >= 1`, H7 queda **REFUTADA, incidente de Redis**, aunque la muestra sea menor de 20. Si la puerta emite alguna línea `murio redis`, H7 queda **REFUTADA, incidente de Redis**, salvo que la puerta atribuya esa muerte a "OOM global de la VM", que deja H7 SIN CONCLUSION. Si `arranques_redis_vistos >= 2` sin ninguna línea `murio redis`, SIN CONCLUSION (el detector no cuadra).
3. **Muestra mínima: SIN CONCLUSION** si la suma de N de los escalones que cuentan es menor que 20.
4. **Cada escalón que cuenta**, en este orden, y vale el primero que se cumple:
   - **REFUTA, incidente de Redis**, si `limitador_conexion / N >= 0,10` (`permiso` ya lo decide el paso 2).
   - **CONFIRMA** si se cumplen todas: `limitador_pool_agotado / N >= 0,90`; `limitador_conexion = 0`, `limitador_permiso = 0` y `limitador_otra = 0`; `sonda_salud_p95_ms >= 200`; `cpu_redis_media <= 20`; y `pool_espera_025_a_05 + pool_espera_mas_05 > limitador_pool_agotado / 2`. (`limitador_otra` se exige a cero porque una causa desconocida impide afirmar el mecanismo; la rama que refuta no lo exige.)
   - **REFUTA, pool agotado con el bucle sano** (pool insuficiente, Redis lento sin reinicio o contención entre el bucle y los hilos), si `limitador_pool_agotado / N >= 0,90`, `sonda_salud_p95_ms < 50` y `pool_espera_menos_025 > limitador_pool_agotado / 2`.
   - **ZONA GRIS** en cualquier otro caso (por ejemplo, la sonda entre 50 y 200 ms o las esperas mezcladas). Se informa como tal, con sus cifras.

No hay un mínimo de eventos por escalón: un solo escalón que refute refuta H7, aunque tenga pocos eventos.

**Veredicto de H7:** REFUTADA si decide el paso 2 o si algún escalón que cuenta refuta; CONFIRMADA si hay al menos un escalón que cuenta y todos los que cuentan confirman; ZONA GRIS en cualquier otro caso.

**Límite del veredicto.** CONFIRMA no descarta un Redis detenido sin que su contenedor muera (pausa, proceso congelado, red cortada): no deja `start`, su CPU baja cumple el umbral y, con el bucle saturado, sus `pool_agotado` llevan esperas largas. Solo lo delataría la latencia de Redis medida desde fuera de la API (un corte de red daría además `conexion`; una ACL cambiada, `permiso`). Y "REFUTA, pool agotado con el bucle sano" no separa un pool pequeño de un Redis lento o en pausa, ni de la contención entre el bucle y los hilos (GIL), que la sonda de `/salud` no ve: antes de discutir el tamaño del pool se descartan las otras dos, la primera midiendo la latencia de Redis desde fuera de la API. Además, la sonda es un p95 del escalón entero: una saturación del bucle en ráfagas cortas puede no verse en ella y dar ese mismo veredicto.

**Cómo se lee la espera.** Solo con `pool_agotado`. El pool espera 0,2 s, así que `<0.25` dice que el temporizador del pool despertó con menos de 50 ms de retraso; la salud del bucle la da la sonda de `/salud`, no la espera. Con `0.25-0.5` o `>0.5`, el bucle (o la CPU del contenedor) iba con cola: el temporizador del pool venció tarde, o la petición esperó turno en el candado del pool, que `BlockingConnectionPool.get_connection` toma antes de arrancar el temporizador (redis-py 8.1.0, `redis/asyncio/connection.py`, líneas 3084 y 3085) y que vuelve a tomar al vencer. Con `plazo` o `conexion`, la espera puede pasar de 0,25 s con el bucle sano y no se interpreta.

**Qué no es un arreglo.** Subir el plazo de 0,2 s o las 20 conexiones, reintentar el pool o filtrar los 503 no se plantea a partir de este resultado: serían parches. Si H7 se confirma, el arreglo de raíz es repartir la carga del bucle (otro bloque); si se refuta con el bucle sano, primero se descartan un Redis lento y la contención con los hilos, y después se discute el tamaño del pool con su propia medida; si se refuta por Redis, se investiga Redis.

### Congelación de P6 (25/11/2026, escrita antes de medir)

Producción en `e2bd349` con PostgreSQL 18.7, desplegada el 25/11/2026 a las 18:49 UTC. Las cifras salen de P5 en producción, desde la red B, a las 19:33 UTC (300 respuestas, 0 errores), y se congelan como literales en `tests/produccion/lanzar.py`: `P5_P50_MS = 428.0`, `P5_P95_MS = 634.4`, `P5_MAX_MS = 961.7` y `P6_P50_B_MAX_MS = 856.0` (2 × p50). La latencia de B es sobre todo la de la red móvil; por eso P6 se compara con esta línea base y no con un umbral absoluto. Las vecinas son 5, con el HMAC `210d0bba62fb47aca06fded4221abf56685b24cf31f2c17c84740b040abd16d2`.

**D10, guarda de frontera.** En P6, A solo lanza una llegada en el instante local t si t + d_min >= F_anterior y t + d_max + 1,0 s + 0,001 s <= F_siguiente, con F las fronteras de minuto del servidor y [d_min, d_max] el desfase medido con el `Date` de Caddy (A1). Las llegadas omitidas se registran, no se reenvían y no cuentan como descartes ni en el control de retraso. Es una desviación del perfil de "2 minutos" de l.100: la pausa es de unos 1 + (d_max - d_min) s por minuto. Una aceptada (404) ambigua da `SIN CONCLUSION`; un 429 ambiguo no invalida. En producción **no se mide el caso "120 si cruza la frontera"** de l.100: la guarda lo evita a propósito. Ese defecto de la ventana fija lo mide L3 en local (`maximo_deslizante`, l.192 y l.448); en P6 `maximo_deslizante` se da como información. Las vecinas se fijan con HMAC-SHA256(sal, bytes del fichero), con la sal de 32 bytes fuera del repositorio; quien evalúe puede recibir del autor la sal y el fichero para recalcularlo.

### Tercera congelación (25/11/2026, escrita antes de medir): L5 y L6

Es la "tercera congelación" que cita `tests/estres/README.md` (l.192). El plan la preveía para L5, L6 y L7; esta solo cubre L5 y L6, y es la desviación que lo declara (L7, abajo). Su propio commit, con push antes de ejecutar L5 o L6. Se mide el código de `d7f3d79`. El detalle está en el plan v3.2 (§2, §3.1 a §3.8, §5, §8 y §10, fuera del repositorio) y en `tests/estres/README.md` (l.190-211); aquí se fija lo que no puede cambiar después de ver un resultado, con las constantes literales de `tests/estres/lanzar.py` (en adelante, solo el número de línea). Nada de lo anterior cambia. **L7 no se congela ahora:** su franja del plan (§8: empezar antes de las 16:00 y terminar antes de las 17:00 del 25/11) ya pasó, así que va después de la entrega, con su propia congelación y push antes de medirla.

**L5** (`python tests\estres\lanzar.py --l5`; 3 repeticiones, pila nueva en cada una, límites de producción y arnés de L3). Son 11 denuncias válidas en serie contra B desde una IP: `DENUNCIAS_L5 = LIMITE_DENUNCIA + 1` (`:4414`), con `LIMITE_DENUNCIA, VENTANA_DENUNCIA_S = 10, 3600` (`:3285`). Se empieza con al menos 300 s por delante en la hora UTC (`MARGEN_HORA_L5_S = 300`, `:4417`) y las 11 tienen que caer en la misma hora. Oráculo (`evaluar_l5`, `:4437-4462`): la 11.ª da 429 con un `Retry-After` que casa entero con `PATRON_RETRY_AFTER = re.compile(r"[0-9]+")` (`:4421`) y está entre 1 y 3600. Control positivo: las 10 primeras dan 201.
- FALLA si la 11.ª no es 429, o es 429 con una cabecera no válida.
- `SIN CONCLUSION` si no hay 11 respuestas, si cruzan la hora, si alguna de las 10 primeras no es 201, si la 11.ª es 503 o 0, o por validez (controles, detector, anti-fuga).
- PASA lleva el texto `TEXTO_COSTE_L5 = "coste asumido, threat-model §8 l.706"` (`:4422`).
- Los cuerpos de los 201 llevan el código de seguimiento: se quitan nada más volver del cliente (`sin_cuerpos`, `:4430-4434`) y no se imprimen ni se guardan.

**L6** (`python tests\estres\lanzar.py --l6`).
- **Una repetición, "1 de 3".** Con otro número, PARADA (`:7019-7020`). La línea final lleva `SUFIJO_L6 = "(1 de 3 repeticiones; J1 exige 3)"` (`:4544`) y la salida da NO OK GLOBAL (`:6919`): J1 exige 3 para la evidencia completa. Se lanza después de las 00:00 UTC y sin nada más con Docker local (ni P1-P6, ni sondas, ni la pila de desarrollo), con `docker ps -a` vacío y sin redes 10.88.x.0/28 (plan §8, P-L6). El flujo de L6 llama él mismo a `espera_por_medianoche` con `ESTIMACION_L6_S = 6000` (`:4475` y `:6525`).
- **Redis con el maxmemory de la medida real: 64mb**, el de `docker-compose.yml:22-23`, sin override (`MAXMEMORY_REAL_B = 67108864`, `:4510`). El override de Redis solo se prepara con `--humo` (`:7190-7191`): `MAXMEMORY_HUMO = "4mb"` (`:4511`) es SOLO del humo.
- **Escenario** (`:4478-4485`). BASE de 60 s; relleno a 150/s con 600 VUs y cuerpo `{}` durante como mucho 4500 s, con una IP de 100.64.0.0/10 por petición; legítimo a 0,5/s con 15 VUs desde una IP fija fuera de ese bloque; `GET /salud` y la sonda `POST /salud` a 1/s. El relleno se para cuando un VU recibe 5 respuestas 503 seguidas con `Retry-After: 5` (`RELLENO_PARADO`, salida 108); T_RP es la primera. La fase 2, solo con el vigía y sin controles de configuración, dura hasta `inicio_relleno + 4290 s`, con 300 s como mínimo (`FIN_FASE2_S` y `FASE2_MINIMA_S`, `:4490-4491`); si empieza a 3478 s o más del inicio del relleno (`PLAZO_ARRANQUE_FASE2_S`, `:4493`), H5 da `SIN CONCLUSION`.
- **Línea OOM literal** (`PATRON_OOM`, `:4536-4537`): `EVENTO limitador_no_disponible: OutOfMemoryError causa=otra espera=` seguida de `<0.25`, `0.25-0.5` o `>0.5`, al final de la línea. La clase y la causa las confirmó la sonda A; la línea entera, `EVENTO limitador_no_disponible: OutOfMemoryError causa=otra espera=<0.25`, el humo. **E0 = {"1050"}** (`E0_OOM`, `:4521`): es el único `error_code` con el que un estado 0 puede emparejarse.
- **Conciliación** (`conciliacion_l6`, `:4693-4767`, sobre `conciliar_oom`, `:4630`). Cada línea OOM, en orden de tiempo, se empareja uno a uno con un 503 o un estado 0 de E0 cuyo intervalo la contiene con una tolerancia de 2 s (`TOLERANCIA_OOM_S = 2.0`, `:4522`), en un solo paso y eligiendo la petición que termina antes (emparejamiento máximo). Con F1 el die del k6 de la fase 1 e I2 el start del de la fase 2:
  - **C1:** líneas anteriores a T_RP − 2 s (sin T_RP, toda la fase 1); sin pareja, FALLA.
  - **C2:** líneas en [T_RP − 2 s, min(F1, T_RP + 30 s)] (`VENTANA_ABORTO_S = 30.0`, `:4523`); se concilian después de C1, sin quitarle parejas, y solo se publican.
  - **C3:** cuántas líneas caen a ±2 s de T_RP; información.
  - **C4:** C4a, en (T_RP + 30 s, F1] sin pareja, `SIN CONCLUSION`; C4b, en (F1, F1 + 2 s], información; C4c, en (F1 + 2 s, I2), sin ningún k6 en marcha, `SIN CONCLUSION`.
  - **C5:** líneas de la fase 2, contra sus 503 y sus estados 0 de E0; sin pareja, FALLA.
  - **C6:** F1 − T_RP se publica siempre, como información; la cota de T_RP + 30 s ya acota C2.
- **Veredictos** (`evaluar_l6`, `:4971-5043`).
  - FALLA solo con una línea OOM sin pareja en C1 o C5, una respuesta 500, un 503 del legítimo (de cualquiera de las dos fases) con un `Retry-After` distinto del literal "5" (`:5018`), o la muerte de un servicio de Canario.
  - `SIN CONCLUSION` si el legítimo recibe un 503 sin ninguna línea OOM (Q3), si el relleno abortó sin línea OOM, por C4, por un código de k6 no válido o por un control: en la BASE, al menos 25 respuestas del legítimo, todas 404, y `/salud` 200 (`RESPUESTAS_BASE_L6 = 25`, `:4502`); en el relleno, al menos el 99 % de 422 hasta la primera línea OOM (`UMBRAL_422_RELLENO = 0.99`, `:4503`).
  - `NO_SE_LLENO = "NO SE LLENO (H5 refutada)"` (`:4543`) si no hay línea OOM ni 503 del legítimo y el control del 99 % se cumple. Impide el OK.
  - PASA si hay línea OOM y el legítimo recibe al menos un 503, todos con "5", sin nada de lo anterior.
  - `salud_l6` y H5 (llenado antes de 3600 s y R entre 3598 y 4200 s, `:4496-4498`) son información y no cambian `l6`.

**Reglas añadidas en la implementación** (`tests/estres/README.md` l.209, R1 a R3). El plan no las cubría; se congelan aquí:
- Una línea OOM sin ningún 503 del legítimo da `SIN CONCLUSION` (`:5032-5034`).
- Un 503 del legítimo con un `Retry-After` distinto de "5" (también "ausente") es FALLA aunque se dé Q3 o un aborto del relleno sin línea OOM: la FALLA se decide antes que esos dos casos (`:5022-5029`).
- Un 503 del legítimo sin su fila de `retry_after_503_s`, o una fila sin su 503, es `SIN CONCLUSION` de validez por el instrumento, nunca FALLA (`:5014-5017` y `:6747`).
- Las líneas OOM posteriores a la fase 2 siguen la regla de C4b y C4c sobre su fin (`:4724-4729` y `:4754-4755`).
- D-8, en el humo: vale si el máximo del Trend `fin_relleno_ms` y el fin máximo del CSV difieren en 1000 ms o menos, en los dos sentidos (`TOLERANCIA_D8_MS = 1000`, `:4868`).

**El plan B NO está implementado** (README l.211). Sus funciones puras están marcadas como NO CONECTADAS y ningún flujo las usa. En la medida, si la fase 1 no deja `k6.csv`, el resultado es `SIN CONCLUSION` por fallo del instrumento (`instrumento_fase1`, `:4822-4837`), no el oráculo por recuento de §3.5 del plan. Se congela así solo porque el humo confirmó H-CSV y no hubo PARADA por tamaño.

**Sondas previas, no evidencia.** Ninguna de estas cifras es un resultado de L5 ni de L6.
- **Sonda A** (fuera del repositorio, plan §5.1; imagen fijada `redis:8.10.2-alpine` de `docker-compose.yml:8`, con `--maxmemory 4mb`): `VOLUMENES_DECLARADOS null`; `MEMORIA_INICIAL` de 1 495 112 B; `OutOfMemoryError` con causa `ExecAbortError`; 23 460 claves (18 000 o más, así que el humo se queda en 4mb); `noeviction`; recupera después del TTL.
- **Humo de L6** (`--l6 --humo`) sobre `d7f3d79`: H-CSV cierta; (fin de la última petición del relleno) − T_RP = 0,000 s (la PARADA era a más de 15 s); F1 − T_RP = 0,1 s; CSV extrapolado a 675 000 peticiones, 1,10 GB (tope de 3 GB); memoria de k6 extrapolada, 1,67 GiB, con N2 − N1 = 17 101 (tope de 3 GiB); D-8 con una diferencia de +0 ms; 213,7 B por clave en el humo (maxmemory de 4mb entre claves, sin restar la memoria inicial: cota superior; restándola, unos 140 B); primera línea OOM a los 130,9 s del inicio del relleno; 2 423 líneas OOM, 0 sin pareja; los `Retry-After` de los 503 del legítimo, todos "5". La `MEMORIA_INICIAL` del Redis de la pila no se puede medir: la ACL solo deja al usuario `aplicacion` los comandos del limitador (sin INFO) y `default` está desactivado (`scripts/generar_secretos.py:59-62`).

**E20. Commit medido de L5 y L6 (25/11/2026, después de la primera L5 y antes de las siguientes medidas).** La primera L5 × 3 sobre `dc7a4c1` dio el oráculo en `PASA` en las tres repeticiones, pero `SIN CONCLUSION` de validez: el anti-fuga encontró códigos de seguimiento en `rep*/log_api.txt`. Eran la salida del cliente de control, no del log de la API: el contenedor del cliente usa la imagen de la API, hereda sus etiquetas de compose (`com.docker.compose.project` y `service=api`) y `docker compose logs api` recogía su salida. El arreglo (`481397c`) anula esas dos etiquetas en `cliente_control`; se comprobó en Docker con su control positivo (sin anularlas, el filtro del proyecto encuentra el contenedor; anuladas, no). Solo cambia el instrumento: ningún oráculo, umbral ni literal de esta congelación. Por eso L5 y L6 se miden sobre `481397c` y no sobre `d7f3d79`. Esa primera ejecución se conserva como evidencia y no se publica: contiene códigos de denuncias sintéticas de una pila ya destruida.

### D2: dónde espera el login (predicciones escritas antes de medir, 26/11/2026)

Diagnóstico previo al bloque 1 (plan v4, §2, A0, fuera del repositorio). Pregunta en qué cola espera el login cuando la inundación de L2 deja a las víctimas fuera del SLO (§7: B1 FALLA en las tres). Mide el código de `app/` de `677104a` sin cambiarlo. Este apartado, `tests/estres/diag_hilos.py` y el modo `--d2` de `tests/estres/lanzar.py` van en su propio commit, con push antes de ejecutar D2. Nada de lo congelado antes cambia. Si D2 da PARADA, no hay bloque 1.

**Carga (literal).** Una repetición de L2 con `python tests\estres\lanzar.py --d2 --t 0.0196`: la misma pila de estrés (proyecto `canario_estres`, `LIMITES_ESTRES`, cpuset de 2 CPU, override de PostgreSQL), las mismas empresas y la misma `fases.js` con la INUNDACIÓN de 120 s del login a 153,06/s. Sale de un solo origen y sin `X-Forwarded-For`, así que no hay requisito de IP. Se conservan la vigilancia, el anti-fuga, la limpieza con `down -v` y la comparación de `git status`.

**Proceso de la API.** Solo en un override del compose temporal (`d2_api.yml`), el servicio `api` arranca con el entrypoint `python` y la command `-I -B -u /diag/diag_hilos.py`. El programa está montado de solo lectura. Antes de arrancar, el lanzador compara el servicio resuelto por compose con y sin el override: si cambia algo más que el entrypoint, la command y ese montaje, PARADA. La imagen, `docker-compose.yml` y `compose.produccion.yaml` no cambian. El programa hace `asyncio.run(principal())`: envuelve `anyio.to_thread.run_sync`, crea `uvicorn.Config` con `host="10.88.0.4"`, `port=8000`, `proxy_headers=True`, `forwarded_allow_ips="10.88.0.2"`, `access_log=False` y `server_header=False` (la command de `docker-compose.yml:285-290` más el ENTRYPOINT de `Dockerfile:64`), escribe esa configuración efectiva, importa `app.principal:aplicacion`, crea la tarea de muestreo (con su referencia guardada) y hace `await uvicorn.Server(config).serve()`.

**Muestras.** Una cada 0,5 s, con la hora real, como línea JSON con el prefijo `DIAG2 ` en la salida de la API. Cada una lleva:
- el limitador por defecto de AnyIO (prestados, fichas y en espera), leído dentro del bucle;
- `pool.get_stats()` del pool de la API (`app.state.pool`): `requests_waiting`, `requests_queued` y `requests_wait_ms`;
- el retraso del bucle;
- la CPU del proceso, del hilo principal, de los hilos `argon2_*` y de los de AnyIO (`Thread.native_id` y `/proc/self/task/<tid>/stat`);
- λ, todo lo que entra en el limitador por defecto, contado al envolver `anyio.to_thread.run_sync` cuando `limiter` es None (Starlette 1.7.0 lo busca como atributo en cada llamada, `starlette/concurrency.py:34`);
- un middleware ASGI puro (no `BaseHTTPMiddleware`), dentro de `ProxyHeadersMiddleware`, que cuenta las peticiones salvo `POST /salud` y las que llegan con el cliente igual al literal `10.88.0.2` (el booleano "el cliente visto es la IP de Caddy");
- la clase de cada hilo de AnyIO, solo por `co_name` y `co_filename` de su pila, de dentro afuera, sin los hilos `argon2_*` ni los trabajadores del pool. Gana la primera marca: semáforo (`_tomar_hueco_hash`), Argon2 (`_verificar_en_ejecutor` o `_crear_hash_en_ejecutor`), pool (`_getconn_unchecked` de `psycopg_pool/pool.py`, la cola; `check_connection`, `app/bd.py:147`, ejecuta SQL y sale como BD activa), BD activa (`psycopg/`), libre (`queue.get` llamado desde `WorkerThread.run` de AnyIO) u otra.

**Ventana válida y agregación.** De la INUNDACIÓN + 30 s al fin de la INUNDACIÓN − 5 s (85 s, 170 muestras esperadas), con el t0 de k6. Las fracciones por clase se calculan sobre los hilos de AnyIO NO libres de cada muestra, y después se toma la mediana. Little: W_AnyIO = mediana de los que esperan en el limitador / λ, con λ = Δλ / Δt en la ventana.

**Controles positivos,** en el mismo proceso, dentro del lifespan y antes de abrir el socket (`up --wait` no ve la API sana hasta que terminan). Ninguno deja fichas, huecos ni conexiones para la carga. Cada uno escribe su resultado; si alguno no da PASA, la decisión es SIN CONCLUSION.
1. `limitador_41`: 41 llamadas en `to_thread` dan 40 prestados y 1 en espera; el envoltorio de λ cuenta 41 y al final no queda ninguna ficha prestada.
2. `pool_5_mas_1`: 5 conexiones retenidas + 1 petición dan `requests_waiting = 1` y un hilo clasificado como pool.
3. `pg_sleep_bd_activa`: un `select pg_sleep(1)` en curso se clasifica como BD activa. Los controles 2 y 3 usan un pool aparte, creado con la misma `bd.crear_pool()` y cerrado al acabar: el pool de la API no se toca.
4. `ejecutor_lento_argon2`: con un ejecutor falso lento (1,0 s, no calcula nada) en lugar de `personal._ejecutor`, la función real `_verificar_en_ejecutor` se clasifica como Argon2. El ejecutor real vuelve a su sitio y `_semaforo` queda con sus 2 huecos.
5. `semaforo`: con los 2 huecos de `_semaforo` tomados por el control, un hilo en `_tomar_hueco_hash` se clasifica como semáforo.
6. `retraso_bucle`: un `time.sleep(0.5)` en el bucle da un retraso de 0,5 s o más.
7. `cpu_hilo`: un hilo en bucle activo durante 2 s da 0,9 CPU o más, y uno dormido, 0,05 o menos.
8. `centinela`: la contraseña centinela del control 4 no aparece en la muestra que se escribiría en ese instante. Control: volcando las locales de ese hilo, sí aparece.
9. `booleano_proxy`: la misma petición (cliente `10.88.0.2` con `X-Forwarded-For`) da False con `ProxyHeadersMiddleware` y la configuración efectiva, y True sin el middleware (`proxy_headers=False`) y con `forwarded_allow_ips` sin Caddy (`10.88.0.3`). Se compara con el literal `10.88.0.2`, no con un valor leído de la configuración.

**Reproducción** (si no se cumple, SIN CONCLUSION): el p95 de la INUNDACIÓN de las tres víctimas por encima de su SLO (1000, 500 y 300 ms; un p95 sin respuestas cuenta como infinito, como en L2), 0 × 429 en toda la ejecución y el booleano de proxy en False en todas las muestras.

**Tabla de decisión de D2** (literal del plan v4). Precedencia por orden: gana la primera fila que se cumple.

| # | Condición | Decisión |
|---|---|---|
| 1 | Falla un control o > 10 % de muestras perdidas | SIN CONCLUSION |
| 2 | H-bucle: p95 del retraso ≥ 1 s | PARADA |
| 3 | H-CPU/GIL: (mediana de la CPU del proceso ≥ 1,8) o (hilo principal ≥ 0,9) | PARADA (M1) |
| 4 | H-hilos: (40 prestados en ≥ 95 %) y (W_AnyIO ≥ 5 s) y (mediana de `requests_waiting` ≤ 1) y (fracción semáforo + Argon2 ≥ 0,5) | A2 |
| 5 | H-bd: (mediana de `requests_waiting` ≥ 3) y (Δwait/Δqueued ≥ 1000 ms o "no aplica") y (fracción pool ≥ 0,5) | A2 con nota |
| 6 | Cualquier otra | PARADA |

**Qué cuenta como fallo de control en la fila 1,** además de los 9 controles: la configuración efectiva distinta de los literales (`forwarded_allow_ips == "10.88.0.2"` y el resto de la Config), más de una línea de configuración (el proceso arrancó más de una vez), líneas `DIAG2` ilegibles o muestras con error, λ, el middleware y k6 fuera de ±1 % en la ventana, una muestra de la ventana sin estadísticas del pool, la reproducción y la validez de la propia carga de L2 (k6, vigilancia, BASE, anti-fuga y muertes).

**Precisiones de la implementación** (no estaban escritas en el plan; se fijan aquí, antes de medir):
- La condición del hilo principal (fila 3) se evalúa sobre su mediana, como la del proceso.
- p95 por rango más cercano, el mismo método que `percentil` de `lanzar.py`.
- Muestras perdidas = 170 − las muestras de la ventana; SIN CONCLUSION si pasan de 17.
- ±1 %: cada par (λ y k6, middleware y k6, λ y middleware) con el segundo como referencia. k6 cuenta las peticiones cuyo inicio cae entre la primera y la última muestra de la ventana, sin la sonda `POST /salud`. El healthcheck de la API (`GET /salud` cada 10 s) entra en λ y en el middleware y no en k6: unas 9 peticiones en la ventana, frente a unas 14 000 (153,06/s de login más 3 × 5/s de víctimas).
- Una muestra cuyos hilos de AnyIO están todos libres no entra en la mediana de las fracciones. Si no queda ninguna, la fracción no se cumple.
- Δwait/Δqueued se calcula entre la primera y la última muestra de la ventana. Es "no aplica" si no se encoló ninguna petición en ella. Un contador que psycopg_pool 3.3.3 todavía no ha incrementado no aparece en `get_stats()` y cuenta como 0.
- La salida termina con `D2: <decisión> (fila N de la tabla)`. SIN CONCLUSION deja `RESULTADO GLOBAL: NO OK`; PARADA, PARADA (M1), A2 y A2 con nota son un diagnóstico válido y no lo cambian.

**Desviaciones declaradas.**
- **ENTRYPOINT.** El proceso de la API no es el de la imagen: es `python -I -B -u /diag/diag_hilos.py`, que sirve la misma aplicación con la misma Config. Respecto al `python -u` del plan, `-I` saca del `sys.path` el directorio del script y las variables `PYTHON*` (el programa añade `/srv` a mano, como `diag_memoria_contenedor.py`), y `-B` sustituye a `PYTHONDONTWRITEBYTECODE`, que `-I` ignora. Además, el lifespan de la API va envuelto para correr los controles, y la aplicación va envuelta por el middleware de cuentas.
- **Muestras escritas en el momento.** Nada se escribe después de `serve()`: uvicorn instala sus gestores de señal y vuelve a lanzar la señal al salir (`server.py:88-90` y `:332-349`).
- **force_exit, OOM y SIGKILL.** Una segunda señal (`force_exit`), un OOM o un SIGKILL cortan la salida donde esté. Lo ya escrito queda; lo que falte de la ventana cuenta como muestras perdidas, y un reinicio deja dos líneas de configuración (SIN CONCLUSION).
- **El instrumento cuesta algo.** El muestreo corre en el bucle de eventos (recorre las pilas y lee unos 45 ficheros de `/proc` cada 0,5 s) y entra en lo que mide. Los controles abren y cierran un pool aparte, que deja en el log sus líneas de `psycopg_pool` antes de la carga.
- **λ cuenta llamadas, no peticiones.** La igualdad "1 petición = 1 `run_sync`" vale en L2 (0 × 429, sin rutas `async def` ni con sesión en la carga). Si no se cumple, la comprobación cruzada da SIN CONCLUSION.

### B1: causa de las 2 aceptadas ambiguas de P6 (predicciones escritas antes de abrir los datos, 27/11/2026)

Pregunta por qué P6 (25/11, 22:03) dio SIN CONCLUSION con 2 aceptadas (404) ambiguas en A. Se analizará la salida `canario_produccion_salida_20261125T220309Z_p6` con `tests/produccion/b1_causa_p6.py`, que entra en este mismo commit. Al escribir esto no se ha abierto esa salida ni se ha ejecutado el script sobre ella.

Por cada ambigua:
- **(a) Deriva:** ¿dejaría de ser ambigua con el A1 inicial en lugar de la envolvente? Si es así, la deriva es necesaria. Lado: inicio (`d_min_final < d_min_inicial`) o fin (`d_max_final > d_max_inicial`).
- **(b) Despachador:** ¿la guarda de hoy (`permite_guarda` tal cual en `4ec7d90`), con el A1 inicial y evaluada en el inicio real de la petición, la habría rechazado? Si es así, el despachador es necesario.
- **Resultado:** solo (a), solo (b), las dos o ninguna. "Ninguna" es PARADA de P6. Si faltan las salidas, o falla el control de identidad o el de reconstrucción del script, el resultado es SIN CONCLUSION, y B1(i) entra igual en la tanda 2.

**Visto antes de predecir.** Copia literal de la consola de P6 (25/11, 22:03):

```
   A1: d en [-0.352; -0.211] s con 10 muestras (inicial)
   A1: d en [-0.382; -0.197] s con 10 muestras (final)
P6 SIN CONCLUSION: A: 2 aceptadas (404) ambiguas: veredicto_l3 las sumaria a dos ventanas; A: 1 pares solo pasan de 60 contando peticiones ambiguas
```

También se vieron, en el plan del bloque 1 y sin publicar, las duraciones de las dos ambiguas: 277,9 ms y 139,0 ms. Por eso la predicción (a) NO es ciega: se escribe después de ver el A1 inicial y el final, y puede estar condicionada por ellos. La predicción (b) sí es ciega.

**Predicciones.**

| Ambigua | (a) Deriva necesaria | Lado | (b) Despachador necesario |
|---|---|---|---|
| 277,9 ms | sí | no sé | sí |
| 139,0 ms | sí | no sé | sí |

Resultado predicho: las dos, en ambas ambiguas. Confianza baja. Motivo: el rango de A1 se ensanchó por los dos extremos entre la medida inicial y la final, y el despachador pudo lanzar las peticiones más tarde de lo planeado; no hay motivo para descartar ninguna de las dos causas.

**Resultado (27/11/2026, después del push de las predicciones en `38359a1`).** `python tests\produccion\b1_causa_p6.py "$env:TEMP\canario_produccion_salida_20261125T220309Z_p6"` da `B1 HECHO`.
- Identidad: `head` 4ec7d90aae26 y `sha256_lanzar` igual al de `4ec7d90`.
- A1 inicial [-0,351892; -0,211145] s, final [-0,381521; -0,197360] s; la envolvente es la de `combinar_a1`.
- Reconstrucción: 1785 filas de A; hueco `inicio_local - real` con máximo 0,127792 ms, mediana 0,062943 ms y 0 filas con hueco negativo.

| Ambigua (línea del CSV) | Inicio local (s) | Duración | (a) Deriva | Lado | (b) Despachador | Resultado |
|---|---|---|---|---|---|---|
| 1317 | 1795644540,362688 | 277,917 ms | sí | inicio (d_min final -0,381521 < inicial -0,351892) | no (la guarda pasa en `planeada` y en `real`) | solo (a) |
| 1925 | 1795644600,362565 | 139,033 ms | sí | inicio | no | solo (a) |

**Frente a la predicción.** La (a) se acertó y la (b) no: la causa es solo la deriva del desfase durante P6, no el retraso del despachador. Las dos peticiones empezaron unos 0,36 s después de una frontera de minuto local. Con el A1 inicial, su inicio en hora del servidor caía 10,8 y 10,7 ms dentro de la ventana nueva, y la guarda las dejó pasar. Durante P6, `d_min` bajó 29,6 ms, y con la envolvente el inicio podía caer 18,8 y 19,0 ms antes de la frontera. La guarda de `4ec7d90` no deja margen frente a la deriva de A1 entre la medida inicial y la final. B1(i) lo cubre: ensancha la guarda `ANCHURA_A1_MAX_S` (1,5 s) por cada lado y la evalúa en el trabajador, en el instante del inicio.

### Cuarta congelación (bloque 1, 02/12/2026, escrita antes de medir): L2, L3b, L4, L6, L7 y P6

Versión 3.3, sobre `f3bf89e` (tanda 4b). Sustituye a la v2 (escrita sobre `9c0dc05`) y aplica: los dictámenes de seguridad y de QA sobre la v2 (los dos CON CONDICIONES), el plan de la tanda 4b (v2) con su enmienda v2.1 y sus secciones "Para la congelación v3", los dictámenes de seguridad y de QA sobre el plan de la 4b, los ensayos del 01/12/2026 sobre `f3bf89e` y las decisiones que Eduardo cerró el 01/12/2026. La 3.1 aplica además los dictámenes de seguridad (C1 a C6) y de QA (9 condiciones) sobre la v3 y las decisiones 8 a 13, cerradas el 02/12/2026. La 3.2 aplica la segunda vuelta (seguridad, condiciones 1 y 2; QA, N1 a N4) y las decisiones 14 a 17, cerradas también el 02/12/2026. La 3.3 aplica la tercera vuelta (dictámenes sobre la v3.2) y las decisiones 18 y 19, del mismo día. No queda ninguna decisión abierta: las diecinueve están cerradas, con su motivo, en "Decisiones de Eduardo". **Nota del 13/12/2026 (rama `ci/todo`).** Las citas `fichero:línea` de `tests/produccion/` y `tests/estres/` en esta sección se refieren a `654ae19`, que en esas dos carpetas es igual a `f3bf89e` (`git diff f3bf89e 654ae19 -- tests/estres tests/produccion` sale vacío), y no se renumeran. Desde `bc7651e` (corrección de los hallazgos de ruff, sin cambio de comportamiento: las suites y el AST se compararon con la línea base), el `sha256_lanzar` de `tests/produccion/lanzar.py` en `ci/todo`, y en `main` cuando lo reciba, ya no es `894193df...e2cfc1` (el literal de las l.554, 869, 958, 985 y 1042), así que P0 y P6 solo se miden desde el commit congelado de `fix/login-argon2`.

**Por qué este título.** Las congelaciones con número son la primera y la segunda (l.108-109) y la tercera (l.395), que se llamó así aunque la "Congelación de P6" (l.389) fue antes: la de P6 se nombró por su prueba y no entró en la cuenta. D2 (l.439) y B1 (l.500) son predicciones de un diagnóstico, no congelaciones de oráculos. Esta fija oráculos de L2, L3b, L4, L6, L7 y P6, así que sigue la numeración: cuarta.

Es el paso 2 del §5 del plan del bloque 1 (v4, 26/11/2026, fuera del repositorio): "UNA congelación con estos literales". Va en su propio commit, solo de documentación, con push a GitHub antes de lanzar ninguna medida del bloque (regla de la sección 3, l.106: la fecha del push la pone el servidor). Ese mismo commit cambia una sola línea de `docs/threat-model.md` (la l.782, decisión 2).

**Qué se mide.**

- **Se mide `f3bf89e`** (rama `fix/login-argon2`); sobre él solo puede haber commits de `docs/`. El commit de esta congelación solo toca `docs/informe-pruebas.md` y `docs/threat-model.md`, así que mide exactamente lo mismo.
- `app/`, `proxy/`, `db/`, `despliegue/`, `Dockerfile`, `requirements.txt`, `docker-compose.yml` y `compose.produccion.yaml` no cambian desde el mamparo A2 (`42cbd20`): `git diff --name-status 42cbd20 f3bf89e` sobre esas rutas sale vacío (comprobado). `git diff --name-status 9c0dc05 f3bf89e` solo tiene 7 ficheros, todos bajo `tests/` (`tests/estres/README.md`, `lanzar.py` y `test_lanzar.py`; `tests/produccion/README.md`, `b1_causa_p6.py`, `lanzar.py` y `test_lanzar.py`). El instrumento es el de `tests/` en `f3bf89e`: B1 a B4 y la comprobación previa de P3 (`32a4fe0`), la tanda 3 (`cbc31d4`), la tanda 4 (`9c0dc05`) y la tanda 4b (`f3bf89e`).
- **Regla de este texto (decisión 5).** Una medida del bloque vale solo si se lanza desde un HEAD cuyo `git diff --name-status f3bf89e HEAD` tiene únicamente rutas bajo `docs/`. Un cambio en `tests/` después de esta congelación es un cambio del instrumento y necesita su errata con push antes de medir (como E18 a E20).
  - **Estrés.** Desde la tanda 4b, todos los modos imprimen `=== commit: <HEAD>` y paran antes de Docker con el árbol sucio (apartado "Puerta de origen git de estrés"). Lo que no es mecánico es que ese HEAD sea `f3bf89e` o un descendiente con solo `docs/`: es una regla de lectura sobre el HEAD impreso, y por eso cada consola se guarda con su tee y se publica (residuo (a) de QA).
  - **Producción.** P6 sí deja rastro (corrige la v2, l.12): `comprobar_push` (`tests/produccion/lanzar.py:1856-1867`, llamada en `:3626`) y el `resumen.json` con `head`, `sha256_lanzar` y `porcelana_vacia` (`:3616-3619`). P3 sigue admitiendo cualquier estado bajo `LIBRES_P3 = ("tests/", "docs/")` (`:1345`), así que la regla también es de lectura para P6, sobre `head` y `sha256_lanzar`. Literal para esa lectura: el `sha256_lanzar` de `tests/produccion/lanzar.py` en `f3bf89e` es `894193df790c12695a3f088bdeb3fc78fd36ccd7c17db785de108f3fd7e2cfc1` (calculado con `sha256sum` sobre el árbol limpio, igual al del control local de P4 de los ensayos). **Regla (decisión 10, C3 de seguridad, con la cadena de la decisión 14):** si el `resumen.json` de P0 o de P6 no trae `head` = C_último (el último commit de la cadena de erratas; C si no hubo ninguna), `sha256_lanzar` = `894193df790c12695a3f088bdeb3fc78fd36ccd7c17db785de108f3fd7e2cfc1` y `porcelana_vacia` = true (`:3616-3619`), el resultado es SIN CONCLUSION, no HECHO ni PASA, diga lo que diga la consola. Motivo: producción no tiene H-b; un `lanzar.py` marcado assume-unchanged pasaría `comprobar_push` (`:1856-1867`) y solo lo delata `sha256_lanzar`. En P4 el mismo literal ya lo exige el código frente al control local (`:2943-2946`).
- **Nombres (decisión 14).** En este texto, **C** es el commit de esta congelación, con push. La **cadena** es C más las erratas posteriores de la regla de repetición, cada una solo de `docs/` y con push, una detrás de otra; **C_último** es el último commit de la cadena (C si no hubo erratas). Donde una regla dice "C" como commit medido, vale cualquier commit de la cadena según el apartado "Cadena de erratas"; donde dice C_último, solo el último.
- **Dónde queda el commit.** En estrés, todos los modos imprimen `=== commit: <HEAD>` al arrancar (`tests/estres/lanzar.py:8903`) y, al terminar, `PASA  el commit no cambia durante la prueba (<HEAD>)` (`:8998`, con `comparar_head`, `:8824-8831`). L3, L3b, L5, L6 y L7 imprimen además `commit del repo` (`comprobar_origen_produccion`, `:8349-8378`, la línea en `:8358`, llamada en `:8642-8643` para `MODOS_PRODUCCION`, `:4862`). Producción guarda `head` en `resumen.json` (`tests/produccion/lanzar.py:3617`).
- **Precondición de producción** (resuelve la contradicción de la v2 entre l.14 y l.213). `comprobar_push` exige árbol limpio y `origin/main` igual a HEAD (`tests/produccion/lanzar.py:1856-1867`) en toda prueba contra producción, P4 incluida (`:3624-3626`). El día 1 se mide desde `fix/login-argon2` con push, sin tocar `main`; `main` se adelanta por avance rápido solo si se cumple la regla de parada y antes de desplegar (apartado "Avance de `main` y orden de la campaña").

**Cómo se cita.**

- Las constantes van como `NOMBRE = valor` con su línea de `tests/estres/lanzar.py` en `f3bf89e` (solo `:número`); las de otro fichero, con su ruta.
- "l.N" es una línea de `docs/informe-pruebas.md` en `f3bf89e`, **antes de insertar este texto** (igual que en `9c0dc05`: la tanda 4b no tocó `docs/`). Este texto se inserta antes de la l.540 (apartado "Dónde va"), así que en el informe ya commiteado las l.N de 540 en adelante (§4 a §7: l.576, l.578, l.588, l.594, l.598, l.599, l.620-626 y l.645) quedan desplazadas por las líneas insertadas; las anteriores a 540 no se mueven.
- "threat-model l.N" es `docs/threat-model.md`, sin cambios desde `42cbd20` (comprobado) y antes de cambiar su l.782.
- **Citas rehechas.** Las de la v2 eran de `9c0dc05`. Se recalcularon con `git diff -U0 9c0dc05 f3bf89e -- tests/` y se comprobó cada una abriendo el fichero en `f3bf89e`.
  - `tests/estres/lanzar.py`: con `-U0` son 11 bloques (en líneas de `9c0dc05`: :580, :582, :5647, :5689, :5692, :5694, :7580, :7606, :8733, :8797 y :8884). En líneas de `f3bf89e`: hasta :5646 nada se mueve (salvo `estado_git`, :580 y :582, con el mismo número de líneas); de :5647 a :5700 cambian el comentario de `HUECO_MAXIMO_M1_S` y `linea_h4_repeticion` (O1); de :5701 a :7585, +6; `analizar_l7` cambia en :7586-7588 (O1); de :7589 a :8738, +5; de :8739 a :8833, funciones nuevas de (a) y (b); de :8834 (`main`) a :8897, +100; de :8898 a :8908, nuevo; de :8909 a :8995, +111; de :8996 a :8998, nuevo, y desde :8999, +114.
  - `tests/produccion/lanzar.py`: hasta :2283 nada se mueve (las docstrings de las copias conservan su número de líneas); de :2284 a :2655 es C4 nuevo; de :2656 a :2706, `prueba_p0`, +372 a +389 con su C4; de :2707 a :3234, +389; de :3235 a :3242, C4 nuevo en `relectura_api`; de :3243 a :3553, +397, y desde :3555, +398.
  - `tests/estres/test_lanzar.py`: de :4304 a :4311, +5; de :4315 a :4319, -2; de :4320 a :4332, nuevo; de :4333 a :4522, +11; de :4526 a :7665, +14; desde :7666, clases nuevas (`H4ConHuecos` y `OrigenGitAlArrancar`). `tests/produccion/test_lanzar.py`: de :26 a :1377, +6; de :1380 a :1426, +7; de :1427 a :1494, nuevo; de :1495 a :1849, +75; de :1850 a :2321, clases nuevas de C4, y desde :2322, +547.
  - `tests/estres/README.md`: +2 desde la l.54 (la fila de L6 pasa a la l.199 y la de L7 a la l.200). `tests/produccion/README.md`: +322 desde la l.69.
- **Erratas de la v2 corregidas aquí** (dictámenes de QA y de seguridad sobre la v2):
  - v2, l.16: con `-U0`, el diff `cbc31d4..9c0dc05` de `tests/estres/lanzar.py` tenía 7 bloques, no 5 (los 5 eran de `-U3`).
  - v2, l.151: en u4 los llamantes de un hash dentro de `app/personal.py` son `LLAMANTES_EN_PERSONAL = {"_comprobar_factores", "iniciar_sesion", "cambiar_contrasena", "activar"}` (`tests/unit/test_mamparo.py:595`); las tres rutas son `RUTAS_CON_HASH` (`:596-597`).
  - v2, l.12: P6 sí deja rastro del commit (arriba, "Qué se mide"). Lo que no lo tenía eran L2 y L4, y desde la tanda 4b sí lo tienen.
  - v2, l.14 frente a l.213: la precondición de `main` era contradictoria (antes de P0 y P6 frente a antes del día 1). Se fija en "Avance de `main` y orden de la campaña".

**Qué cambia y qué no.**

Nada de lo congelado antes cambia salvo lo que se nombra aquí, cada cosa con la regla que reemplaza:
- **H3 (l.148) pasa a H3′** (abajo). Con ello dejan de valer como expectativa de este bloque E12 (l.261, "L2, FALLA (H3)") y la de D6 para L3b (l.198, "(b) FALLA"): con A2 se espera PASA en L2 y en L3b-b.
- **Literales de L3b-b (C5).** Son reemplazos explícitos de los de E15 y E17, con la regla que cambia:
  - FALLA: el literal de E15 (l.281, y su uso en l.306), "L3b-b: FALLA (esperada por el diseño; NO OK; misma amenaza que L2, threat-model §8, ABIERTA)", pasa a `LINEA_L3B_B_FALLA = "L3b-b: FALLA (NO OK; con el mamparo de A2 el diseño ya no la espera; threat-model §8, \"Agotar los hilos de la API con logins\", sigue ABIERTA)"` (`:5827-5828`). Regla que cambia: con A2 una FALLA de L3b-b ya no es lo que el diseño espera; sigue dando NO OK.
  - PASA: el literal de E17 (l.304) pasa a `LINEA_L3B_B_PASA = "L3b-b: PASA con B2 cumplido: en este montaje (IPv4, 102,04/s, 300 s) las víctimas no se degradaron; no se da cifra de coste (E15); por sí sola no cierra threat-model §8, \"Agotar los hilos de la API con logins\": la mitigación exige además L2 y L3b-b 3 de 3 PASA; el personal entre empresas sigue ABIERTO"` (`:5833-5836`; el final, por C3). Regla que cambia: E15 decía que un PASA de L3b-b "No sirve para cerrar la amenaza" (l.283); ahora por sí solo no la cierra, pero cuenta para "mitigada" junto con L2 (apartado Mitigada). Se quita "la diferencia con L2 se explica en el informe".
  - La amenaza se cita por su título, no por líneas (comentario de `:5823-5826`): las "l.760-764" de E15 y E17 son hoy threat-model l.773-782 (lo anota §7, l.578).
  - No cambia la línea de la muerte de l.306 (`linea_l3b_b`, `:5839-5853`, la muerte en `:5848-5849`).
  - El texto del informe (E15, E17 y la fila de l.594) no se toca: es historia. La unitaria comprueba que el literal histórico de E17 ya no es el de la salida (`tests/estres/test_lanzar.py:4304-4318`), que sigue en el informe, sin pasar en silencio si falta el informe o E17 y con un control que discrimina (`:4320-4331`, tanda 4b (e)), y que la FALLA no dice "esperada" (`:4333-4337`).
- **E5 (l.233).** La sonda del login de B es una excepción expresa: su control de la BASE solo califica su propia línea, sin ser validez ni rebajar nada (`:6652-6653`).
- **H4 (l.149) y B4 (reemplazo explícito, O1, decisión 3).** B4, congelada en la v2 con la CPU de `cpu_en_ventana` (la media de las muestras que hubiera), pasa a medir la CPU de H4 con `cpu_api_en_carga` y la regla de cobertura de M1, `HUECO_MAXIMO_M1_S = 10.0` (`:5650`, constante única y sin copia). Regla que cambia: una repetición de L7 con un hueco de más de 10 s entre muestras de `docker stats` de la API dentro de la INUNDACIÓN deja la CPU en None y H4 en SIN CONCLUSION, cuando antes daba una media con las muestras que hubiera. **H4 dará SIN CONCLUSION más a menudo** por los huecos. La rama del cpuset de 2 núcleos de H4 no se evalúa, y se declara degradación = FALLA de B1.
- **C1 (l.190) pasa a tres niveles** (B1(ii)), en L3, L3b-a y P6.
- **La guarda D10 (l.393) pasa a la de B1(i)**, comprobada en el trabajador. El literal de D10 sobre las llegadas omitidas no cambia.
- **L6 deja de ser "1 de 3"** (l.406, que cita líneas de `d7f3d79`): pasa a 3 repeticiones en una invocación.
- **B2 de L6 quita `PLAZO_ARRANQUE_FASE2_S`** (l.408, 3478 s) y cambia cómo se calcula R. Los umbrales de H5 (l.422) no cambian.
- **L7 se congela por fin.** E3 (l.225) y la tercera congelación (l.397) la dejaban sin congelar porque su franja había pasado.
- **P6 tiene la regla nueva** que pedía §7 (l.645: "No se repite P6 sin una regla nueva").
- **El paso manual de C4 de la v2 (v2, l.183-186) se sustituye por el bloque C4 mecánico** en P0 y P6 (apartado C4; decisión 7).
- **M1 es nuevo** (información).
- **La puerta de origen git de estrés es nueva** (tanda 4b, (a) y (b)): cambio del instrumento que no toca ningún oráculo, pero añade una PARADA antes de Docker y dos líneas en el `finally` que nombran las reglas Mitigada y de parada (H-d).
- **B3, cambio del instrumento sin efecto en ningún oráculo** (como E20, l.437): los contenedores efímeros llevan las etiquetas de compose anuladas, `SIN_ETIQUETAS_COMPOSE = ("--label", "com.docker.compose.project=", "--label", "com.docker.compose.service=")` (`:1851`; usos en `:1872`, `:2938`, `:6154` y `:6391`, y `tests/estres/sonda_descartes.py:62` y `:348`), con su guarda por ast (`tests/estres/test_lanzar.py:6218-6263`). No cambia ninguna tasa, umbral ni literal.

No cambian: los SLO (l.131-136), el criterio de degradación (l.140), la definición de error (l.125) y su extensión de E8 (l.242), J1 (l.178-184), B1 (l.188), B2 de L2 y L3b (l.189), F2, F3, E9, E14 y E16 de L4, L5 entera, H5 salvo la R (l.150), R1 a R3 (l.424-428) y las tasas de la segunda congelación.

**Dos B2.** En este informe "B2" es el control de que el ataque existe (l.189). En el plan del bloque, B2 es además la regla de R de L6 (§3). Aquí la primera se llama **B2** y la segunda **B2 de L6**. Igual con "B4": en E11 (l.252) son los 20 s que no se cuentan al principio de la RECUPERACIÓN (también en `:3409`); aquí, B4 es la regla de H4 del plan del bloque.

**H3′ (L2 y L3b-b, con el mamparo A2).**

**H3′.** Con el mamparo (`app/personal.py`, `HASHES_SIMULTANEOS = 2` en `:169` y `ESPERA_HASH = 2.0` en `:170`; `en_mamparo`, `:954-974`), la inundación del login ya no degrada a las víctimas: B1 completo, por víctima, sobre la mediana de las 3 repeticiones, en L2 y en L3b-b. Para denuncia, seguimiento y `GET /web/seguimiento`:
- sin degradación: p95 ≤ max(2 × p95 base, p95 base + 100 ms) (`degradada`, `:3827-3830`);
- p95 ≤ SLO: `SLO_VICTIMAS_MS = {"denuncia": 1000, "seguimiento": 500, "web_seguimiento": 300}` (`:3439`);
- menos del 1 % de errores (estado distinto del esperado, `ESTADO_RUTAS`, `:3441-3442`, plazos y conexiones cortadas incluidos);
- ningún descarte con el aviso `Insufficient VUs` en su escenario.

Lo decide `veredicto_victima` (`:3833-3849`), con la peor víctima (`veredicto_l2`, `:3852-3857`), sobre `victimas_medianas` (`:6026-6041`): mediana de los p95 (un p95 sin respuestas cuenta como infinito, `mediana_p95`, `:3874-3878`), mediana de las tasas de error y **suma** de los descartes con aviso, así que un solo descarte con aviso en cualquier repetición es FALLA. Se aplica en `agregar_fases` (`:7669-7675`) y se combina con la validez y B2 en `:7701`.

**Más B2.** H3′ solo se puede confirmar si el ataque existió. B2 es la congelada (l.189 y E8, l.242), no la del plan (discrepancia 1): `ataque_efectivo` (`:3866-3871`) da el ataque por existente si el p95 del login supera 1500 ms (estricto), **o** con un 1 % o más de errores según `es_error_login` (`:3860-3863`, E8), **o** con algún descarte con aviso. Por repetición sale de `analizar_login` (`:6044-6056`); en el agregado, con la mediana del p95 y de los errores y la suma de los descartes (`:7681-7685`). Solo rebaja un PASA (`veredicto_con_validez`, `:3906-3907`).

Nota (QA 8, seguridad 6). Con el mamparo, un login sin turno espera `ESPERA_HASH = 2.0` dentro de `anyio.fail_after` antes del 503 (`app/personal.py:964-969`), y ese 503 entra en el p95 del login (`analizar_login` toma todas las filas del login en la carga, `:6049-6050`). En cuanto esos 503 pasan de alrededor del 5 % de los logins, el p95 pasa de 1500 ms por construcción. B2 mide así que el mamparo se saturó (λ por encima de c), no que llegó la tasa de 153,06/s; la tasa servida solo se informa (`servida_por_s`, `:6055`). Vale como control de que el ataque llegó a la cola, y se congela con esa lectura.

**M1 (hallazgo de CPU, información).**

Con L2 o L3b-b en FALLA, si la CPU de la API en la fase de carga llega a 1,8 CPU, la FALLA trae un hallazgo nuevo de CPU (plan §5.2).
- **Estadístico.** Por repetición, la media aritmética de las muestras `CPUPerc` de `docker stats` del contenedor `api` dentro de la fase de carga [t0 + desde_s ; t0 + hasta_s], con la misma corrección del desfase que `cpu_en_ventana` (`cpu_api_en_carga`, `:5717-5743`, llamada en `:7215`). La fase es la INUNDACIÓN de 120 s en L2 y el ATAQUE de 300 s en L3b (`FASE_M1 = {"l2": "la INUNDACION", "l3b-b": "el ATAQUE"}`, `:5652`). Final: mediana de las 3, solo si no falta ninguna (`:7709-7711`), con el veredicto FINAL de la parte (`:7714`).
- **Umbral.** `UMBRAL_M1_CPU = 180.0` (`:5640`), en % de una CPU, como `docker stats`; frontera incluida (`>=`, `:5714`). El techo del cpuset de 2 núcleos es 200 %.
- **Cobertura (decisión 6, cerrada).** `HUECO_MAXIMO_M1_S = 10.0` (`:5650`; su porqué, `:5641-5649`): si pasan más de 10 s entre el inicio de la fase y la primera muestra, entre dos muestras o entre la última y el fin de la fase (`huecos_de_serie` con `desde` y `hasta`, `:940-962`, llamada en `:5740`), la CPU de esa repetición es None y se publica el hueco (`MOTIVO_HUECO_M1 = "hueco de docker stats"`, `:5653`; `:5753-5754` y `:7712-7716`). Sustituye a C2 (discrepancia 13). Mínimo implícito: al menos 11 muestras en los 120 s de L2 y 29 en los 300 s de L3b. La misma constante vale para H4 (O1).
- **Tabla** (`evaluar_m1`, `:5704-5714`): FALLA por muerte, CPU None o un veredicto que no es PASA ni FALLA, SIN CONCLUSION; PASA, "no aplica (sin FALLA)"; FALLA con CPU ≥ 180 %, `TEXTO_M1_HALLAZGO = "hallazgo nuevo de CPU (M1)"` (`:5651`); FALLA por debajo, "sin hallazgo de CPU".
- **Dónde.** Por repetición, solo en L2 y L3b-b, nunca en L3b-a ni en D2 (`:7209-7218`); el final, en `agregar_fases` (`:7704-7718`). Ni en L7 ni en L4.
- **Solo información.** No entra en `finales`, `PARTES`, `controles` ni `emitir` (`:7705-7708`), y la propia línea lo dice: "no cambia ningun veredicto ni la regla de parada" (`:7717-7718`). Nunca convierte una FALLA en otra cosa. Pruebas con control positivo: `tests/estres/test_lanzar.py:7485` (`M1Informativo`), con la frontera de 10 s en `:7531`.
- **Lectura de una FALLA con M1 en "hallazgo" (decisión 4, cerrada).** Una FALLA de L2 o de L3b-b es FALLA de H3′, con M1 en cualquier valor, y la amenaza sigue ABIERTA. M1 solo apunta a revisar el tamaño de c (`HASHES_SIMULTANEOS`) frente a las CPU de la API; no atribuye la FALLA a otra causa ni abre otra entrada.
- **N1 (seguridad, declarado): M1 sale "hallazgo" casi siempre por construcción.** `HASHES_SIMULTANEOS = 2` y `PARALELISMO_ARGON2 = 1` (`app/personal.py:169` y `:162`); Canario entero tiene 2 CPU en estrés (`elegir_cpus`, `:1380`); y B2 exige el mamparo saturado, con los 2 hilos de Argon2 ocupados, que piden cerca de 200 % de CPU. D2 dio 1,72 y L2 una máxima del 177 % (threat-model l.776). Es un razonamiento, no una medida. Si la FALLA es por CPU, la causa está en el tamaño de A2 (c frente a las CPU), no fuera de A2.
- **N4 (QA, declarado): 180 % está cerca del punto de trabajo** del mamparo saturado (unos 1,19 CPU de Argon2 más el resto, con el techo en 200 %): M1 puede cambiar de lado por ruido entre repeticiones o entre ejecuciones. Por eso M1 no decide nada.
- **N6 (seguridad, declarado).** La media no está ponderada por tiempo (`statistics.fmean`, `:5743`); el tope de 10 s entre muestras lo acota.
- **No comparable con D2.** La fila 3 de D2 (l.477; resultado, l.623: 1,72) mide la CPU del proceso por `/proc` en muestras de 0,5 s: es otro instrumento.
- **CPU diluida.** La línea "CPU por contenedor (media/maxima)" (`:7172-7173`) sigue siendo de toda la repetición, con la BASE y la RECUPERACIÓN dentro: es información y no es la de M1.

**Mitigada (E17).**

La amenaza "Agotar los hilos de la API con logins" (threat-model §8, l.773) solo puede pasar a mitigada si se cumplen todas estas condiciones en la consola que cuenta de L2 y en la de L3b (apartado "Qué ejecución cuenta"). Todas las líneas se comparan por **igualdad de línea entera** (sin espacios al final), nunca por subcadena (C1 de seguridad, condición 1 de QA):
1. **Por repetición.** Para N = 1, 2 y 3 aparece la línea exacta `   repeticion N, l2: PASA` (en la de L3b, `   repeticion N, l3b-b: PASA`), y no hay ninguna línea que empiece por `   repeticion N, l2: ` (o `   repeticion N, l3b-b: `) con otro veredicto ni con N > 3 (condición 2 de QA). Cada una sale dos veces, al analizar la repetición (`:7204`) y en el resumen de `agregar_fases` (`:7627`); un PASA no lleva motivos (`:3908`), así que la línea no tiene paréntesis. Ya llevan la validez de su repetición y su B2 (`:7200-7202`).
2. **Final.** La línea exacta `PASA  l2: PASA` en la consola de L2, y en la de L3b la línea exacta `PASA  ` seguida de `LINEA_L3B_B_PASA` (`:5833-5836`). Salen de `emitir` (`:8722`, `:2604-2611`) con el prefijo de `pasa` (`"PASA  "`, dos espacios, `:553`). La validez global (el control final del detector, el stream de eventos y el anti-fuga de los ficheros) entra en el final (`fallos_globales`, `:7629`, reunidos en `:8675-8698`); la anti-fuga del texto de la consola no, y por eso va la condición 3.
3. **Lectura de la consola (H-d y decisiones 8 y 14).** Las condiciones del apartado "Lectura de la consola", más abajo: la línea `=== commit:` con un commit de la cadena y el diff vacío, las dos líneas exactas de git del `finally` y ninguna línea prohibida.

No se exige `RESULTADO GLOBAL: OK` entero: lo pondrían en NO OK fallos que no son de esta amenaza, como una FALLA de L3b-a, que va en la misma consola que L3b-b, o una FALLA de la limpieza. **Corrección de la v3** (condición 4 de QA): la v3 daba por equivalentes `NO OK (PARADA)` y "PARADA antes de medir", y es falso. `terminar_con_parada` (`:573-574`) solo la usan las PARADA antes de Docker (`:1519-1536`, `:8866-8907` y `:8917-8918`). Una PARADA dentro de `ejecutar_modo`, también antes de arrancar la pila (t no congelada, `:8610`; franja previa de L7, `:8629`; `comprobar_origen_produccion`, `:8643`), imprime `PARADA: <motivo>` (`:8684`), las líneas del `finally` y `RESULTADO GLOBAL: NO OK (hay FALLA o SIN CONCLUSION)` (`:8955-8960`, `:563-570` y `:9007-9009`). Qué es "antes de medir" lo fija el apartado "Qué ejecución cuenta", por la ausencia de `=== arranque de la pila (`.

Precisiones:
- `LINEA_L3B_B_PASA` sale del final sobre las medianas y puede imprimirse con una repetición en FALLA. Por sí sola no hace "mitigada" (QA, dictamen 3).
- Alcance: solo el montaje local medido. L2, con los límites de estrés y un solo origen; L3b-b, con los límites de producción y 3402 IPv4 (l.175). En producción no se mide.
- `activar` y `cambiar_contrasena` quedan cubiertas por construcción, no por medida: u4 (`tests/unit/test_mamparo.py:590-604` y `U4GrafoDeLlamantes`, `:709`) comprueba por ast que las tres rutas que calculan un hash (`RUTAS_CON_HASH`, `:596-597`) son `async def`, pasan por el mamparo con su `limiter=` y llevan `abandon_on_cancel=False`. L2 y L3b solo inundan `login_email`.
- El personal entre empresas queda ABIERTO (threat-model l.705: con la cola FIFO entra más o menos c/λ de los logins, también los del personal legítimo de otra empresa). Lo dice el literal (C3).
- Con 2 de 3 PASA se despliega, pero la amenaza no pasa a mitigada (decisión 1).
- Dónde y cuándo se escribe "mitigada" (decisión 2): en el commit de esta congelación solo cambia threat-model l.782, sin escribir "mitigada"; partir §8 (logins dentro de la empresa / personal entre empresas) y escribir "mitigada" va solo en el commit de resultados, y solo si se cumplen las tres condiciones de arriba (3 de 3).

**Login de B (información, solo L2).**

Una sonda fuera de k6 (`SondaLoginB`, `:6362-6482`; programa `CODIGO_SONDA_LOGIN_B`, `:6246-6349`), en un contenedor efímero de la imagen de la API dentro del espacio de red de Caddy, solo en L2 y nunca en D2 (`usa_sonda_login_b`, `:6352-6355`).
- Una llegada cada `PERIODO_SONDA_LOGIN_B_S = 5` (`:6177`), modelo abierto, como mucho `EN_VUELO_MAX_SONDA_LOGIN_B = 10` en vuelo (`:6183`); la que encuentra el tope se publica como omitida.
- La empresa B real (`ej.id_b`, `:6379`) y un email INEXISTENTE aleatorio por petición, `sonda-b-<16 hex>@estres.invalid` (`:6255`). La contraseña sintética va en un fichero de `/datos` montado de solo lectura, nunca en argv ni en variables de entorno (`:6365`, `:6394-6395`). Solo se guardan estado, tiempos, `Retry-After` y la clase del error, nunca cuerpos (`CLAVES_SONDA_LOGIN_B`, `:6216-6219`).
- Control de recuento: al menos `MINIMO_RESPUESTAS_FASE_SONDA = 23` (`:6199`) respuestas en la BASE, todas 401, y 23 en la INUNDACIÓN (`resumir_sonda_login_b`, `:6545-6642`, el control en `:6631-6635`). Si no, la sonda es SIN CONCLUSION y no se publica la fracción.
- Se publica, por repetición (`lineas_sonda_login_b`, `:6650-6679`) y sumada (`agregar_fases`, `:7656-7668`, solo con las repeticiones de sonda completa y sin motivo, `:7283-7286`), la fracción ADMITIDA (401) frente a c/λ con `C_LOGIN_HASH = 66.0` (`:6202`) y `TASA_INUNDACION_CONGELADA = 153.06` (`:3366`) (`:6674-6675` y `:7667`), más el porcentaje de 503 aparte (`:6661`). Ver la discrepancia 6.
- No entra en ningún veredicto ni en la validez de L2 (excepción expresa a E5, `:6652-6653`).

**L4 (dentro de la campaña, H6 sin cambios).**

L4 se repite con el mamparo. H6 (l.151), F2 y F3 (l.199-200), E9, E14 y E16 no cambian: `VENTANA_P95_S = 10`, `SOSTENIDO_S = 30`, `UMBRAL_RECUPERACION_S = 60` y `MINIMO_BASE_OK = 0.95` (`:3413-3416`).
- Entre `cbc31d4` y `9c0dc05`, por ast (QA), solo cambiaron `agregar_fases`, `analizar_repeticion_fases`, `linea_l3b_b`, los dos literales de L3b-b y los 8 símbolos nuevos de M1. Lo de `agregar_fases` va dentro de `if nombre in FASE_M1` (`:7704`), en el que `pico` no entra (prueba `test_ni_en_l7_ni_en_l4`, `tests/estres/test_lanzar.py:7619`), y lo de `analizar_repeticion_fases`, dentro de `modo in ("l2", "l3b")` (`:7212`).
- Entre `9c0dc05` y `f3bf89e`, por los 11 bloques de `git diff -U0` (no por ast), solo cambian `estado_git` (el mismo número de líneas), el comentario de `HUECO_MAXIMO_M1_S`, `linea_h4_repeticion`, `analizar_l7`, las funciones nuevas de la puerta de git y `main`: ninguna función de L4. Entre `677104a` y `cbc31d4` el QA ya comprobó por ast que las funciones de L4 no cambiaban.

**L7 (inundación de `GET /salud`).**

`python tests\estres\lanzar.py --l7 --t 0.0196`, 3 repeticiones, límites de producción y arnés de L3.
- **Tasa:** `TASA_SALUD_CONGELADA = 153.06` (`:5629`), la de L2 por la regla de las tasas; el lanzador para si la derivada de t no coincide (`:8618-8620`). Hasta `TOPE_VUS = 600` (`:177`) desde una IP, durante la INUNDACIÓN de 120 s, con las víctimas de L2 a 5/s (`escenarios_l7`, `:5790-5805`).
- **Oráculo:** B1 sobre la mediana de 3 (`analizar_l7`, `:7563-7611`; `agregar_fases`, `:7669-7675`).
- **Control de inundación:** `UMBRAL_INUNDACION_L7 = 17449` (`:5632`) respuestas 200 de `GET /salud` en la INUNDACIÓN, 0,95 × 153,06 × 120 hacia arriba (`control_inundacion`, `:5656-5658`). Solo rebaja un PASA (`"control_ataque": ok_inundacion`, `:7609`), y se cumple solo si se cumple en CADA repetición (`:7676-7679`).
- **H4 (información, B4 con O1).** `evaluar_h4(resultado_l7, cpu_api_media, por_muerte)` (`:5661-5680`) recibe el veredicto COMPLETO de L7 (con validez y muertes), no solo el del oráculo. Con `UMBRAL_H4_CPU = 90.0` (`:5635`, % de una CPU):
  - CONFIRMA: L7 FALLA y CPU ≥ 90;
  - REFUTA: FALLA con CPU < 90, o PASA con CPU ≥ 90;
  - NO EVALUADA: PASA con CPU < 90;
  - SIN CONCLUSION: L7 ni PASA ni FALLA, o falta la CPU; y además (precisión del código, discrepancia 7) una FALLA que viene de la muerte de un servicio, con cualquier CPU (`:5673-5674`; `TEXTO_H4_MUERTE`, `:5684`).
  - **La CPU (O1, reemplaza la B4 de la v2).** Es la media de la API en la INUNDACIÓN de cada repetición, con `cpu_api_en_carga` y la regla de cobertura de M1 (`:7586-7588`; el detalle lleva `huecos_h4`, `:7611`): con un hueco de más de `HUECO_MAXIMO_M1_S = 10.0` (`:5650`), la CPU de esa repetición es None y su línea publica el hueco (`linea_h4_repeticion`, `:5687-5701`, el hueco en `:5696-5698`, llamada en `:7207-7208`). H4 final, sobre la mediana de las tres (`:7639-7655`, la mediana en `:7643-7644`); una repetición sin CPU, por falta de muestras o por un hueco, deja H4 en SIN CONCLUSION. Sin huecos da la misma media que `cpu_en_ventana` (`:5963-5975`). Pruebas: `H4ConHuecos` (`tests/estres/test_lanzar.py:7666`; 10,0 s vale y 10,1 s no, `:7688`; misma media, `:7703`; cableado en `analizar_l7`, `:7712`). Fila de L7 del README (`tests/estres/README.md`, l.200) ya al día. La media no está ponderada por tiempo (N6, como M1).
  - Declarado: degradación = FALLA de B1. La rama del cpuset de 2 núcleos de H4 (l.149) no se evalúa.
- **Franja (P-L7, decidida por Eduardo el 26/11).** L7 empieza entre las 13:00:00 y las 17:00:00 UTC (14:00-18:00 peninsular), ambas incluidas, y termina antes de las 18:00:00 UTC (19:00 peninsular) del mismo día: `FRANJA_L7_DESDE_S = 13 * 3600`, `FRANJA_L7_HASTA_INICIO_S = 17 * 3600` y `FRANJA_L7_FIN_S = 18 * 3600` (`:5762-5764`), en `evaluar_franja_l7` (`:5772-5787`).
  - La comprobación que decide va después de medir, del `t_ini` de la repetición 1 al fin del reposo de la última (`:8706-8713`). Fuera de la franja, fallo de validez global: SIN CONCLUSION.
  - Antes de medir hay una comprobación previa con `MARGEN_PREVIO_FRANJA_L7_S = 300` (`:5769`): con la hora del motor `ahora`, exige que `ahora + 300` caiga entre las 13:00:00 y las 17:00:00 UTC y que `ahora + estimar_total_s("l7", 3)` acabe antes de las 18:00:00; si no, PARADA (`:8621-8629`). Solo ahorra una ejecución inútil. La ventana del día 1 que la respeta, en "Ventana de inicio del día 1 (N2)".
  - **Errata L7-1 (06/12/2026).** El margen solo protege el límite de las 17:00:00 (es lo que dice su comentario, `:5765-5768`). En el de las 13:00:00 juega en contra: `t_ini` se lee en `:6991` y `:7007`, unos segundos después de `ahora`, no 300 s después, así que la previa deja pasar un lanzamiento desde las 12:55:00 cuya medida empieza antes de las 13:00:00. **La previa no garantiza el límite inferior**; lo garantiza el operador ("Ventana de inicio del día 1" y apartado "Errata L7-1"). Deuda declarada: discrepancia 18.

**L6 × 3 (desviación de D-L6-2).**

`python tests\estres\lanzar.py --l6 --repeticiones 3` (o sin `--repeticiones`: 3 por defecto).
- **P-L6, decidido por Eduardo el 26/11; hora cambiada por la errata L6-1 (07/12/2026).** UNA invocación de unas 5 h (`ESTIMACION_L6_S = 6000`, `:4928`, por repetición; peor caso `estimar_total_s("l6", 3)` = 3 × 6000 + 240 = 18 240 s, `:6942-6944` y `:231`) que se lanza con la hora del motor entre las 11:00:00 y las 16:55:00 UTC (12:00:00 a 17:55:00 peninsular, CET), mejor antes de las 16:30:00, de modo que en el peor caso estimado acaba antes de las 22:00:00 UTC (23:00:00 peninsular); en un día sin clase y distinto del día 1, sin otro uso del PC durante toda la ejecución y sin nada más con Docker local, con las comprobaciones de l.406 (`docker ps -a` vacío y ninguna red 10.88.x.0/28). Antes decía "arranca hacia las 09:00-09:30 UTC (10:00-10:30 peninsular)", sin motivo escrito. La franja es de planificación: el código no la comprueba y no cambia la validez; la única hora que decide es la de las 00:00 UTC (`espera_por_medianoche`, `:4784-4796`, llamada en `:7888`; validez en `:8104-8106`). La L6 del 26/11 no cuenta.
- `REPETICIONES_L6 = 3` (`:5009`). Con otro número, PARADA antes de tocar nada (`repeticiones_l6`, `:8404-8419`, llamada en `:8866-8874` y `:8630-8634`); el humo admite 1 o 3. Esa PARADA va antes de la puerta de git (`:8866-8874` frente a `:8897`).
- Cada repetición con pila nueva (`preparar_repeticion`, `:2712-2726`), con la misma imagen que la 1 (E18, `comprobar_imagenes`, `:2689-2709`), sin cruzar las 00:00 UTC: espera previa con `espera_por_medianoche` (`:4784-4796`, llamada en `:7888`) y, si aun así cruza, fallo de validez (`:8104-8106`).
- `--combinar-l6` no está implementado y no hace falta en este bloque.
- **Combinación según J1** (`combinar_l6`, `:5537-5582`), en este orden:
  1. muerte de un servicio de Canario en cualquier repetición: FALLA, salvo un OOM global de la VM (SIN CONCLUSION);
  2. validez de cualquier repetición o global: SIN CONCLUSION;
  3. FALLA del oráculo en alguna: FALLA;
  4. `NO_SE_LLENO = "NO SE LLENO (H5 refutada)"` (`:5004`) en alguna: impide el OK;
  5. exactamente 3 repeticiones y las 3 PASA: PASA; si no, SIN CONCLUSION. "Menos de 3" es esta regla, por debajo de la FALLA del oráculo, no un fallo de validez.
- Línea final (`linea_l6`, `:5585-5590`): `SUFIJO_L6_COMPLETO = "(3 de 3 repeticiones, J1)"` (`:5008`) con 3, y `SUFIJO_L6 = "({n} de 3 repeticiones; J1 exige 3)"` (`:5007`) con menos, que además da `NO OK GLOBAL` (`emitir_l6`, `:8301-8304`). Cada repetición publica su l6, `salud_l6`, H5 y su ventana UTC (`:8281-8287`).
- El oráculo de cada repetición (`evaluar_l6`, `:5450-5522`, y `veredicto_l6`, `:5525-5534`) y la conciliación C1 a C6 (`conciliacion_l6`, `:5158-5232`) son los de la tercera congelación, con sus constantes en otras líneas: `E0_OOM = frozenset({"1050"})` (`:4982`), `TOLERANCIA_OOM_S = 2.0` (`:4983`), `VENTANA_ABORTO_S = 30.0` (`:4984`), `PATRON_OOM` (`:4997-4998`), `RESPUESTAS_BASE_L6 = 25` (`:4963`), `UMBRAL_422_RELLENO = 0.99` (`:4964`), `MAXMEMORY_REAL_B = 67108864` (`:4971`), `FIN_FASE2_S = 4290` y `FASE2_MINIMA_S = 300` (`:4945-4946`).
- **H5, por repetición** (información, no cambia `l6`; `evaluar_h5`, `:5414-5447`): llenado antes de `H5_LLENADO_S = 3600` (`:4951`) y R entre `H5_R_MINIMO_S = 3598` y `H5_R_MAXIMO_S = 4200` (`:4952-4953`), con la R de B2 de L6.

**B2 de L6 (literales del §3 del plan).**

Desviación del criterio de H5: se quita `PLAZO_ARRANQUE_FASE2_S` (ya no existe en el código; el porqué, en `:4940-4944`). R se calcula con `calcular_r` (`:5235-5264`):
- las respuestas del legítimo de las dos fases, unidas por tiempo y ordenadas por la hora de ENVÍO (el inicio: `"t": f["inicio"]` en `legitimo_con_ra`, `:7992-8008`, la línea en `:8006`);
- después del primer 503, la primera racha de `RACHA_R = 30` (`:4954`) respuestas 404 seguidas; un estado 0 o cualquier otro la rompe;
- R vale solo si la respuesta inmediatamente anterior al primer 404 de la racha es un 503 enviado `ANCLA_R_S = 4.0` (`:4960`) s o menos antes; si no, H5 da SIN CONCLUSION ("R sin anclar", `:5435-5436`);
- un 503 sin conciliar cuenta para R (`:5430-5432`); para `l6`, sigue la regla R3 de la tercera congelación (l.424-428);
- los 100 B por clave de H5 (l.150) no se tocan.

**Conciliación con n (H14 y cotas por fase; información).**

El mamparo ya no deja una línea por 503 de hash: deja la primera saturación de cada minuto y un resumen con n al cerrarse (`app/personal.py`, `ResumenSaturacion`, `:977`; `VENTANA_RESUMEN = 60` en `:181`). El lanzador no importa la API y copia esos literales: `VENTANA_SATURACION_S = 60` (`:495`) y `ESPERA_HASH_S = 2.0` (`:496`).
- **Ventanas, por los campos `inicio`/`fin`** del resumen: `PATRON_RESUMEN` (`:487-488`), con `PATRON_ADMISION` (`:486`), `PATRON_INTERNO` (`:489`), `PATRON_RESUMEN_CAIDO` (`:490`) y el prefijo laxo `PATRON_SATURACION_LAXO` (`:483`); una línea que casa el laxo y no un estricto es anómala, se cuenta y se publica (`parsear_saturacion`, `:4516-4541`). El n de cada ventana sale de `ventanas_saturacion` (`:4544-4604`): resúmenes del mismo inicio sumados, y un resumen perdido cuenta 1 con la ventana marcada como cota inferior. Heurística declarada: `LATENCIA_LOG_ADMISION_S = 1.0` (`:501`).
- **H14, en dos pasos** (`informar_503`, `:7420-7484`):
  1. uno a uno, con ±2 s (`emparejar_503`, `:4443-4463`), de las líneas "una por 503" (`CLASES_503`, `:4490-4498`, que incluye `limitador_no_disponible`, que sigue uno a uno) con los 503 de k6 y de la sonda, por clase (`conciliar_uno_a_uno`, `:4607-4631`; `RUTAS_HASH = ("login_email",)`, `:4485`; `CLASES_SOLO_HASH`, `:4504`);
  2. los 503 de hash que quedan sin línea, contra el n de las ventanas, en [inicio + `ESPERA_HASH_S` ; fin] y sin tolerancia (`conciliar_n`, `:4634-4719`; "No se sube ninguna tolerancia (D4)", `:4643`), con precedencia: "cuadra", "cuadra en el total, no en j ventanas", "cuadra solo con la incertidumbre del uno a uno" o "NO CUADRA" (`:4657-4665` y `:4706-4712`). Ver la discrepancia 4.
- **Por fase** (L2, L3, L3b y L7): cotas cierta y posible del n de cada fase (`cotas_saturacion_por_fase`, `:4722-4748`; `publicar_cotas_por_fase`, `:4751-4766`).
- Un log incompleto o ausente da "sin dato", nunca un n bajo (`:7434-7436`).
- **H1 con n: no aplica** mientras L1 sea histórica (discrepancia 5). No se congela una regla que no se ejecuta.

**L1 y R1.**

L1 (codo, H1) es histórica: no se repite en este bloque y sus resultados de §7 (l.588) no se tocan. R1 (el ejecutor de Argon2 y la puerta de memoria) sigue valiendo porque u4 (`tests/unit/test_mamparo.py:590-604` y `:709`, `U4GrafoDeLlamantes`) comprueba por ast que los llamantes del hash dentro de `app/personal.py` son `LLAMANTES_EN_PERSONAL = {"_comprobar_factores", "iniciar_sesion", "cambiar_contrasena", "activar"}` (`:595`), y que las tres rutas que lo piden desde fuera, `RUTAS_CON_HASH` (`:596-597`: `iniciar_sesion`, `activar` y `cambiar_contrasena` de `rutas_personal.py`), son `async def`, con el limitador del mamparo y `abandon_on_cancel=False` (corrige la v2, l.151, que omitía `_comprobar_factores`).

**C1 en tres niveles (B1(ii); L3, L3b-a y P6).**

`veredicto_l3` (`:3673-3709`), con `asignacion_factible` (`:3629-3670`, EDF con montón), en este orden:
1. FALLA: algún par IP-ventana con más del límite de aceptadas no ambiguas;
2. FALLA: alguna IP sin asignación factible de sus aceptadas ambiguas entre los contadores en que pudieron caer;
3. FALLA: algún 429 sin `Retry-After` válido (E7);
4. SIN CONCLUSION: una aceptada ambigua cruza dos fronteras (precisión del código: la regla de PASA no la cubre);
5. SIN CONCLUSION: solo se pasa del límite contando las ambiguas (la regla de PASA de siempre);
6. PASA en el resto.

Controles sintéticos en `tests/estres/test_lanzar.py`: 61 no ambiguas FALLA y 60 PASA (`:6123`); 59 + 59 + 3 ambiguas FALLA y 59 + 59 + 2 SIN CONCLUSION (`:6128`); 50 + 50 + 2 PASA (`:6141`); el contraejemplo EDF frente al voraz (`:6169`) y la fuerza bruta (`:6179`). Las copias de `tests/produccion/lanzar.py` (`asignacion_factible`, `:266-297`; `veredicto_l3`, `:300-329`; `control_l3`, `:332-350`) se comparan por ast con las de estrés (`tests/produccion/test_lanzar.py:1405` y `:1495`), y desde la tanda 4b sus docstrings citan por nombre, no por línea (`test_ninguna_cita_de_lineas_de_estres`, `:1484`). D6a hereda los tres niveles, J2 no cambia y `maximo_deslizante` ≤ 120 sigue siendo información. Las ambiguas solo se reducen con el `Retry-After` del 429; el `Date` en local queda excluido. Los resultados de L3 del 24/11 y de P6 del 25/11 siguen en SIN CONCLUSION: esta regla vale para las medidas nuevas, no los reinterpreta.

**B1(i): la guarda nueva de P6 (sustituye a D10, l.393).**

`permite_guarda` (`tests/produccion/lanzar.py:628-655`): A lanza la llegada del instante local t, con [d_min, d_max] el A1 INICIAL, solo si [t + d_min − 1,5 ; t + d_max + 1,5 + 1,0 + 0,001] cae entero en una ventana del servidor (`ANCHURA_A1_MAX_S = 1.5`, `:122`; `GUARDA_DURACION_S = 1.0` y `GUARDA_MARGEN_S = 0.001`, `:106-107`, todas de `tests/produccion/lanzar.py`).
- La última palabra la tiene el trabajador, en el instante del inicio: ese mismo instante es el inicio de la petición (`ejecutar_a`, `tests/produccion/lanzar.py:3044-3146`, docstring `:3053-3065`; `peticion`, `:1942-1971`, con su argumento `inicio`). El despachador queda como prefiltro, que solo puede omitir de más.
- Zona ciega declarada: 4,301 s por minuto con d = [0; 0,3] y 5,501 s con d = [0; 1,5] (`tests/produccion/lanzar.py:646-648`).
- En el veredicto (`veredicto_p6`, `tests/produccion/lanzar.py:1218-1233`): una aceptada ambigua de más de 1,0 s es "esperada por D10", y una de 1,0 s o menos, "fallo del instrumento". Las dos son SIN CONCLUSION, con su causa. El literal de D10 sobre las llegadas omitidas no cambia.

**P3: comprobación previa de P6.**

No es la prueba P3 del 413 (l.97): es la comprobación de que P6 mide lo mismo que P5. Va al empezar `prueba_p6` (`tests/produccion/lanzar.py:3248-3249`, tras `comprobar_congelacion`), en `comprobar_diff_p6` (`:1870-1924`). Todas las citas de este apartado son de `tests/produccion/lanzar.py` salvo que digan otra ruta.
- **Cifras de `5bd462a`, sin cambios:** `P5_P50_MS = 428.0`, `P5_P95_MS = 634.4`, `P5_MAX_MS = 961.7` y `P6_P50_B_MAX_MS = 856.0` (`:137-140`).
- **Diff desde `BASE_P3 = "5bd462a"`** (`:1317`), lista de PERMITIDOS (`ficheros_prohibidos`, `:1666-1689`): en `git diff --name-status --no-renames 5bd462a HEAD` se admite cualquier estado bajo `LIBRES_P3 = ("tests/", "docs/")` (`:1345`) y solo `M` sobre `COMPARADOS_P3 = ("app/personal.py", "app/principal.py", "app/rutas_personal.py")` (`:1346`). Cualquier otra ruta o estado es PARADA: un fichero nuevo bajo `app/`, `proxy/`, `db/`, `despliegue/`, la raíz, `CLAUDE.md` o una ruta que git cite entre comillas. Pruebas: `tests/produccion/test_lanzar.py:1690-1701`. En `f3bf89e`, fuera de `tests/` y `docs/` solo salen esas tres `M` (comprobado con `git diff --name-status 5bd462a f3bf89e`).
- **`app/principal.py`, por ast** frente a `git show 5bd462a:app/principal.py` (`comparar_principal`, `:1590-1612`): idéntico fuera de `ciclo_de_vida`, e idéntico dentro al quitar las 9 sentencias literales del mamparo (`MAMPARO_A2`, `:1321-1334`), cada una exactamente una vez y en su sitio (`SITIO_MAMPARO`, `:1337`; `quitar_mamparo`, `:1553-1587`). Discrepancia 8.
- **`app/rutas_personal.py`, por ast** (`comparar_rutas_personal`, `:1619-1663`): una sola definición de nivel superior por cada uno de `NOMBRES_RUTAS_A2 = ("activar", "iniciar_sesion", "cambiar_contrasena")` (`:1352`), `def` en `5bd462a` y `async def` en HEAD; cada una igual a su literal de `RUTAS_A2` (`:1353-1387`, copiados de `cbc31d4`); el mismo orden; y, cambiadas por `Pass` en su sitio y quitado solo el docstring del módulo, los dos módulos iguales. Así se vigila `instalar_errores` (`app/rutas_personal.py:960-988`), que instala manejadores globales que alcanzan a las víctimas.
- **`app/personal.py`, por blob:** `BLOB_PERSONAL_P3 = "452d2fb078fc8397ded9b7a297de5240be9686f4"` (`:1396`), igual a `git rev-parse f3bf89e:app/personal.py` (comprobado; también en `42cbd20`, `cbc31d4` y `9c0dc05`). Si cambia, PARADA hasta revisar y actualizar el literal.
- **Qué prueban (C12).** `BLOB_PERSONAL_P3` y `RUTAS_A2` prueban que `personal.py` y las 3 rutas no han cambiado desde `cbc31d4`; NO prueban que A2 sea correcto, que lo dan u1 a u6 y la revisión. Los controles que cuentan son los negativos: el mutante de `instalar_errores` con una línea más, `Saturado` con 500, `iniciar_sesion` sin `en_mamparo`, rutas en otro orden, un import arriba, una cuarta ruta async y una ruta duplicada dan distinto (`tests/produccion/test_lanzar.py:1819-1841`); un blob distinto o vacío y un `show` con rc 128 o vacío dan PARADA (`:1660-1679`); el diff real de `cbc31d4`, en `:1681-1687`.
- **Controles en ejecución,** antes de los reales: el par `CONTROL_P3_VIEJO`/`CONTROL_P3_NUEVO` (`:1400` y `:1410`) tiene que dar igual y el mutante `CONTROL_P3_ELSE` (`:1432`), distinto; y el par `CONTROL_RP_VIEJO`/`CONTROL_RP_NUEVO` (`:1462` y `:1492`), igual, y el mutante `CONTROL_RP_ERRORES` (`:1529`), distinto. Si no, PARADA "SIN CONCLUSION del control de P3" (`:1886-1897`).
- La v2 ejecutó `comprobar_diff_p6` con HEAD cambiado por `9c0dc05`. En esta redacción no se ha ejecutado nada (prohibido ejecutar lanzadores): entre `9c0dc05` y `f3bf89e` no cambian `app/` ni las funciones de P3 (todas antes de :2284, sin bloques de diff salvo las docstrings de las copias, :13-:1793), así que el resultado de la v2 vale para `f3bf89e`; lo vuelve a dar P6 en ejecución.
- **El supuesto C4 de la v2 queda cubierto por el bloque C4** (apartado siguiente). El comentario `:1310-1316` y el docstring `:1881-1884` todavía dicen "paso manual de P0": es texto que la tanda 4b no actualizó (discrepancia 16). Vale el código.

**C4: lo que corre en el VPS es el HEAD (P0 y P6).**

Sustituye explícitamente al paso manual de C4 de la v2 (v2, l.183-186) y cierra la decisión 7. Citas de `tests/produccion/lanzar.py` salvo otra ruta.
- **El bloque.** La orden fija de la sesión `ssh ovh` (`orden_c4_vps`, `:2413-2430`; la misma en `tests/produccion/README.md`, l.78, vigilada por `OrdenC4EnElReadme`, `tests/produccion/test_lanzar.py:2033`) da, entre `CANARIO_C4_INICIO` y `CANARIO_C4_FIN` (`:2290`), exactamente 7 líneas en este orden (`analizar_bloque_c4`, `:2463-2494`; "no las 7 de la orden", `:2473-2474`): `HEAD <40 hex>`, `PORCELANA_BYTES <n>`, `API <StartedAt> <RestartCount> <Image>`, `IMAGEN sha256:<64 hex>`, `CMD <json Entrypoint> <json Cmd>`, `CONTROL_HASH_APP <64 hex>` y `HASH_APP <n> <64 hex>` (patrones, `:2291-2296` y `PATRON_LINEA_API`, `:928`). Con `&&`, cualquier fallo, también que `ps -q api` no dé exactamente un id (`:2422`), deja el bloque sin líneas y se rechaza. `PORCELANA_BYTES` cuenta caracteres de `git status --porcelain -uall` (`:2423`): solo 0 es limpio.
- **El hash.** Una única definición, el literal `SCRIPT_HASH_APP` (`:2314-2410`), solo ASCII y sin comillas simples, que se ejecuta con `python -I -B` en el contenedor (raíz `/srv/app`), en el PC con `--lista` sobre los blobs de git y con `--control`. Excluye lo mismo que `.dockerignore` dentro de `app/` (`:2319-2332`) y termina con código distinto de 0 ante cualquier enlace o lo que no sea un fichero normal (`:2343-2368`). La referencia sale de git en el PC, sin tar ni sistema de ficheros (`registros_app_de_head`, `:2540-2570`; un modo `120000` o `160000` bajo `app/` da PARADA, `:2562-2563`; `hash_app_de_head`, `:2581-2587`). `CONTROL_HASH_APP = "eed2618e9f202072c6aeedfab339405f26c7f193e9bff181cf4f145d72db3c68"` (`:2300`), que el script tiene que dar también en el PC (`comprobar_control_hash_local`, `:2590-2595`).
- **Lo que se compara** (`comparar_c4`, `:2497-2531`, con la referencia de git en `evaluar_c4`, `:2640-2653`): el control; el árbol del VPS limpio; el HEAD del VPS igual al HEAD local (`head_git()`, `:2509-2510` y `:2653`); la línea IMAGEN igual a la `{{.Image}}` de la línea API del mismo bloque; en P6, la línea API igual a la de la relectura de P4 (imagen, `StartedAt` y `RestartCount`, `:2513-2517`); el ENTRYPOINT igual al de `git show HEAD:Dockerfile` en forma exec (`entrypoint_de_head`, `:2598-2615`; hoy `Dockerfile:64`); el `Cmd` igual a `services.api.command` de `docker compose config` en el PC (`comando_api_compose`, `:2618-2637`; hoy `docker-compose.yml:285-290`), comparados como listas y nunca como textos (`leer_cmd`, `:2446-2460`); y el número de ficheros y el hash de `/srv/app` iguales a los de `app/` en HEAD.
- **Motivos literales, que son PARADA de P6** (`relectura_api`, `:3235-3241`: si no coincide, `raise Parada(motivo_c4)` y P6 no se lanza):
  - `C4: falta --c4-entrada (el bloque C4 recien leido del VPS)` (`:2646`);
  - `C4: bloque rechazado (<motivo del formato>)` (`:2651`);
  - `C4: el control del script de hash no da el literal: el bloque no sale de este script` (`:2504`);
  - `C4: el arbol del VPS no esta limpio (PORCELANA_BYTES <n>)` (`:2506`);
  - `C4: el HEAD local no es un commit` (`:2508`);
  - `C4: el HEAD del VPS no es el HEAD local` (`:2510`);
  - `C4: la linea IMAGEN no es la {{.Image}} de la linea API del mismo bloque` (`:2512`);
  - `C4: la imagen en marcha no es la {{.Image}} de P4` (`:2515`);
  - `C4: la linea API no es la de la relectura de P4 (StartedAt o RestartCount)` (`:2517`);
  - `C4: el ENTRYPOINT del contenedor no es el del Dockerfile de HEAD` (`:2519`);
  - `C4: el Cmd del contenedor no es el command de la API de docker compose config` (`:2521`);
  - `C4: la referencia HASH_APP del PC esta fuera de formato` (`:2524`);
  - `C4: el numero de ficheros de /srv/app (<n>) no es el de app/ del HEAD (<n>)` (`:2526-2527`);
  - `C4: el codigo de /srv/app del contenedor no es el app/ del HEAD (hash distinto)` (`:2529`);
  - y las PARADA de la referencia, que suben igual: las de `registros_app_de_head`, `hash_app_de_head`, `comprobar_control_hash_local`, `entrypoint_de_head` y `comando_api_compose` (`:2552-2636`, todas con el prefijo `C4:`).
- **P6.** El bloque se pide NUEVO dentro de `relectura_api` (`:3222-3242`), después de la comparación Q-5 y no se relee el de P0, que es un fichero editable (C-d). Se publica y queda en `resumen.json` como `c4_p6` (`:3239`). Con el bloque bueno sale la línea `C4: HEAD <HEAD>, arbol del VPS limpio, ENTRYPOINT y Cmd como en HEAD y /srv/app igual al app/ del HEAD (35 ficheros)` (`:2530-2531`, `:3242`). Solo en una máquina o en el rol a (`:3266-3267`); el rol b del plan B no la hace.
- **P0.** Acepta la misma `--c4-entrada`, sin P4 con el que comparar la línea API, y la publica como historia (`prueba_p0`, `:2684-2695`; `c4_p0` en `resumen.json`). **Sin bloque, o si no coincide, P0 da SIN CONCLUSION** con el motivo (`:2702-2704`); HECHO exige además C4 (`:2705-2706`). Y, aunque la consola diga HECHO o PASA, P0 y P6 son SIN CONCLUSION si su `resumen.json` no trae `head` = C_último, el `sha256_lanzar` de `f3bf89e` y `porcelana_vacia` true (decisión 10, "Qué se mide"). El rótulo de la nota pasa a `P0, nota del autor:` (`:2683`; QA N5 de la v2). Con `--rol` (plan B), P0 sigue siendo SIN CONCLUSION en cada rol y `--combinar` no mira C4 (`:3468-3470`): con dos máquinas, el C4 que decide es el de P6 del rol a.
- **Pruebas** (`tests/produccion/test_lanzar.py`): `ScriptHashApp` (`:1892`), `OrdenC4EnElReadme` (`:2033`, con el oráculo independiente que ejecuta el script extraído del README, `:2047`), `BloqueC4` (`:2061`, cada motivo con su control, `:2102`), `ReferenciaC4DesdeGit` (`:2140`) y `C4EnRelecturaYP0` (`:2257`; P0 con y sin bloque, `:2301`).
- **Encadenamiento** (seguridad, decisión 7): el bloque de P6 exige que su línea API sea la de la relectura de P4, que a su vez se compara con P4 (Q-5, `:3231-3234`); así el HEAD del VPS, el código de `/srv/app`, la imagen en marcha y P4 quedan atados en un solo punto, justo antes del P5 de control.

**P5 de control (dentro de P6).**

Implementado en `9c0dc05` (discrepancia 9), sin cambios en `f3bf89e`. Citas de `tests/produccion/lanzar.py`.
- **Dónde.** Dentro de `prueba_p6`, en el mismo proceso, con el mismo HEAD (ya pasó `comprobar_push`), justo antes de abrir P6 y después de `comprobar_congelacion`, `comprobar_diff_p6`, las vecinas y la relectura con C4 (`:3248-3290`). No se lee de un `resumen.json` previo. Si no da ok, `P6 SIN CONCLUSION` con su texto y se sale ANTES de `abrir_prueba(ctx, "p6")` (`:3284-3287` frente a `:3291`): A no inunda.
- **Medida.** La misma que P5 (`medir_p5`, `:2845-2875`, compartida con `prueba_p5`, `:2878-2897`), 600 s (`TOPE_P5_S = 600`, `:84`) a 0,5/s desde B: 300 llegadas.
- **Oráculo** (`veredicto_control_p5`, `:880-908`), con `P5_CONTROL_P50_MAX_MS = 642.0` (`:145`), literal y no derivado (1,5 × 428,0):
  1. `veredicto_p5` (`:854-877`) tiene que dar PASA: ningún 429, el retraso del planificador correcto, las 300 llegadas lanzadas y al menos 290 respuestas;
  2. 0 errores según `es_error` (`:694-696`: estado 0 o 5xx) y 0 respuestas 429. Un solo estado 0 de la red móvil da no ok (C13), aunque `veredicto_p5` diera PASA;
  3. las 300 respuestas, el 404 literal de seguimiento (`es_404_literal`, `:686-687`; C1): un 421, 403 o 200, aunque sea rápido, da no ok;
  4. p50 ≤ 642,0 ms, comparado sin redondear y publicado con 3 decimales (C8): 642,0 entra, 642,04 no.
  - Sin A1 válido o con la IP cambiada (CGNAT), no ok con su motivo (`:3276-3281`).
- **Congelación de la cifra.** `P5_CONTROL_P50_MAX_MS` entra en `valores_congelados` (`:1145-1148`) y `comprobar_congelacion` exige `P5_P50_MS < P5_CONTROL_P50_MAX_MS <= P6_P50_B_MAX_MS` (`:1171-1172`), no igualdad con 1,5 × 428,0.
- **Franja (C14).** El P5 de control solo puede empezar si acaba no antes de las 22:00:00 UTC del servidor y, con su margen, no después de las 22:47:00 (`comprobar_inicio_p5_control`, `:911-923`, entre `abrir_prueba("p5")`, `:2853`, y la primera petición, `:2856-2857`; C7): con desfase nulo, de las 21:50:00 a las 22:36:00. `--franja-autorizada` tiene que cubrir P5 y P6 enteros, desde el inicio del P5 de control hasta el fin de P6 (P5 se comprueba en `abrir_prueba`, `:2217-2219`, con `DURACION_ESTIMADA_S["p5"] = 660`, `:118`; P6 en `comprobar_franja_p6`, `:518-528`, con `P6_DURACION_S = 12.6 * 60`, `:116`).
- **Lo que no es.** El P5 de control es una foto de B en los ~11 min anteriores a P6, no una vigilancia durante P6 (C14; comentario `:3268-3273`).
- **Plan B, dos máquinas (C6).** El P5 de control lo mide el rol b. El rol a no arranca sin `--p5-control-b-revisado` (`:3253-3264`; argumento en `:3543-3544`), y `--combinar` da P6 SIN CONCLUSION si el `resumen.json` del rol b no trae `p5_control` con `ok` True o si el rol a no lo declaró (`:3481-3489`). `combinar` confía en el `resumen.json` del rol b, como ya hace con todo lo demás. Con dos máquinas, que A no inunde con un B degradado depende de una lectura humana (C6).
- Pruebas: `tests/produccion/test_lanzar.py:645-652` (orden de la cifra), `:727-788` (`P5DeControl`, con su control positivo en cada negativo), `:822-941` (`P5EnP6`: orden diff, relectura, P5, P6; la línea "para el commit de congelacion", `:2897`, no sale dentro de P6, C9) y `:1243-1263` (`combinar` y el argumento).

**Puerta de origen git de estrés.**

Tanda 4b, (a) y (b), en `tests/estres/lanzar.py`. Cierra N2 de seguridad y N1 de QA sobre la v2 (las medidas de estrés no quedaban atadas al commit: la imagen se construye desde el árbol de trabajo, `--build` en `:1574` y `COPY app/ /srv/app/` en `Dockerfile:37`).
- **Dónde.** En `main`, antes de `comprobaciones_previas()` (`:8910`), que es lo primero que toca Docker (`docker info`, `:1518`): `git_arranque = estado_git()` (`:8897`; `estado_git`, `:579-587`, con `git status --porcelain -uall`), `head_arranque = head_repo()` (`:8902`; `head_repo`, `:8749-8757`) y `p(f"=== commit: {head_arranque or 'sin leer'}")` (`:8903`). Pasan por ahí los 10 modos; antes solo hay PARADA de argumentos (`:8866-8895`).
- **PARADA antes de Docker**, con `PARADA: <motivo>` y `RESULTADO GLOBAL: NO OK (PARADA)` (`:8904-8907`, `terminar_con_parada`, `:573-574`), con los motivos literales de `motivo_origen_git` (`:8799-8821`), en este orden:
  - `git rev-parse HEAD no da un commit: no se sabe que se mide` (sin HEAD o que no casa con `PATRON_HEAD = re.compile(r"[0-9a-f]{40}")`, `:8746`, el mismo literal que `tests/produccion/lanzar.py:2289`);
  - `git status --porcelain falla: no se sabe si el arbol esta limpio`;
  - `git status --porcelain no esta vacio: el arbol tiene que estar limpio para medir el commit <HEAD> (<n> rutas: <primeras 10>)`;
  - `git ls-files falla: no se sabe si la imagen sale del commit`;
  - `hay ficheros ignorados por git en lo que copia la imagen (app/, requirements.txt): <primeros 10>: entrarian en la imagen sin estar en el commit` (H-a; `ignorados_git`, `:8760-8771`; excepción, `ignorados_que_entran`, `:8786-8790`: solo un componente exactamente `__pycache__` o el sufijo `.pyc`);
  - `git ls-files -v marca ficheros con assume-unchanged o skip-worktree: <primeros 10>: git status no veria sus cambios` (H-b; `etiquetas_git`, `:8774-8783`; `etiquetas_ocultas`, `:8793-8796`: etiqueta en minúscula o `S`).
- **Si no hay motivo**, la línea `   git status --porcelain vacio al arrancar; sin ignorados en app/ ni ficheros ocultos a git status` (`:8908`).
- **Al terminar** (`finally` de `main`): `PASA  la prueba no ha modificado el repo (git status igual al del arranque)` (`:8992`; con la porcelana ilegible, `SIN CONCLUSION no se pudo comparar el estado de Git`, `:8988-8989`) y `comparar_head` (`:8824-8831`, emitida en `:8998`): `PASA  el commit no cambia durante la prueba (<HEAD>)`, `FALLA el commit cambia durante la prueba: <A> -> <B>` o `SIN CONCLUSION no se pudo leer el commit al terminar`.
- **El tee y la copia (decisión 15; condición 1 de seguridad y N2 de QA sobre la v3.1).** Por cada orden, con `<n>` el número de orden de esa prueba (1, 2, ...), para que una repetición no pise la evidencia de la anterior, en PowerShell 5 y en la raíz del repo:
  1. `Remove-Item "$env:TEMP\verificacion_estres.txt" -ErrorAction SilentlyContinue`, para que no quede el de la ejecución anterior: el lanzador solo lo escribe en `terminar` y `terminar_con_parada` (`:569` y `:575`; `SALIDA_TEXTO` solo aparece en `:112`, `:569` y `:575`) y nunca lo borra, y hay ejecuciones que acaban sin pasar por ninguna de las dos (un error de argparse, un Ctrl+C durante el `down` del `finally` de `main`, `:8980-8981`, una excepción que salga de ese `finally` o matar el proceso);
  2. la orden, con su tee fuera del repo (un fichero nuevo en el árbol da PARADA; `tests/estres/README.md`, l.54): `python tests\estres\lanzar.py <modo> --t 0.0196 2>&1 | Tee-Object -FilePath "$env:TEMP\canario_<modo>_<n>.txt"`;
  3. nada más terminar, la copia: `Copy-Item "$env:TEMP\verificacion_estres.txt" "$env:TEMP\canario_<modo>_<n>_salida.txt"`;
  4. el tee de PowerShell 5 sale en UTF-16 y se convierte a UTF-8 sin BOM y con LF, como el de D2: `[IO.File]::WriteAllText("$env:TEMP\canario_<modo>_<n>_utf8.txt", [IO.File]::ReadAllText("$env:TEMP\canario_<modo>_<n>.txt").Replace("`r`n", "`n"), (New-Object Text.UTF8Encoding $false))` (`ReadAllText` detecta la marca UTF-16; la orden no se ha ejecutado en esta redacción).
- **Dónde se leen los literales.** `LINEA_L3B_B_PASA` lleva caracteres no ASCII ("víctimas", "sí", "mitigación", "§"), el lanzador no fija la codificación de su salida (`p`, `:537-539`, sin `reconfigure`) y PowerShell 5 decodifica la tubería con la suya: el tee puede no traer el literal byte a byte. Las reglas se leen en la copia (`canario_<modo>_<n>_salida.txt`), que el propio lanzador escribe en UTF-8 y con LF con las mismas líneas que imprime (`lineas_salida`, `:539`). **La copia vale solo si**:
  - existe;
  - su última línea empieza por `RESULTADO GLOBAL:`;
  - trae la línea `=== commit: ` y la cabecera del modo, `=== <modo>: tasas ` (`:8637`; por ejemplo `=== l2: tasas `);
  - tiene el mismo número de líneas que el tee convertido (si no, la posición de cada línea no está definida);
  - y sus líneas que son solo ASCII coinciden una a una, en el mismo orden, con las del tee convertido.
- **"Vale la copia" solo para las diferencias en caracteres no ASCII.** Si la copia y el tee convertido difieren solo en líneas con caracteres no ASCII, vale la copia y se declara la diferencia. Cualquier otra diferencia, o una copia que no cumple lo de arriba, deja la ejecución en SIN CONCLUSION, que solo se repite con errata (apartado "Qué ejecución cuenta"). Lo que no pasa por `p` (por ejemplo, un traceback no capturado) solo está en el tee. Se publican los dos, la copia y el tee convertido, salvo la excepción de la decisión 16.
  - Supuesto comprobado por lectura (QA sobre la v3.2), salvo los tracebacks de hilos y los avisos del intérprete: en una ejecución normal el lanzador no escribe nada fuera de `p`. No escribe en `sys.stderr` ni usa `warnings` ni `logging`; `ejecutar` captura la salida de sus procesos (`:544`), y todos los `Popen` redirigen stdout y stderr a fichero, a tubería o a DEVNULL (`:1732-1733`, `:1748-1749`, `:1782-1784` y `:1871-1875`). Lo que queda sin cubrir es lo que Python escribe solo: el traceback de una excepción en los hilos lectores (pasa por `threading.excepthook`) y los avisos del intérprete. En ese caso el tee y la copia no tendrían las mismas líneas, y la regla da SIN CONCLUSION de más, nunca un PASA falso, y se vería en la primera ejecución; se arreglaría con una errata que defina qué líneas del tee se ignoran.
- **Reglas de lectura.** Qué ejecución cuenta y qué se repite, en "Qué ejecución cuenta". Las del día 1 (y una L7 medida otro día antes de P6) llevan la línea `=== commit:` con un commit de la cadena (decisión 14); la L6 × 3 y cualquier medida posterior a P6, con un commit que cumpla la decisión 18. Una consola sin esa línea no vale.
- **Pruebas** (`tests/estres/test_lanzar.py`, `OrigenGitAlArrancar`, `:7719`): los motivos con su control (`:7736`), H-a (`:7759`), H-b (`:7770`), los argumentos exactos de git (`:7780`), `main` en los 10 modos sin llegar a Docker (`:7821`), `comparar_head` (`:7843`), su cableado en el `finally` con control (`:7864`) y el repo real (`:7871`). Ensayada en el PC (precondiciones).

**Lectura de la consola (decisión 8).**

Vale para Mitigada y para la regla de parada, en cada consola que cuenta (L2, pico y L3b; para Mitigada, L2 y L3b), leída en la copia válida de `verificacion_estres.txt` (apartado anterior). Todo por **igualdad de línea entera** salvo las prohibidas, que van por **prefijo** (para comprobar una ausencia, el prefijo es más estricto). Abajo, `<H>` es el SHA de 40 hex de esa consola:
- **El commit (C3 de seguridad, con la decisión 14).** La línea exacta `=== commit: <H>` (`:8903`), con `<H>` en la cadena y el diff vacío según "Cadena de erratas". Sustituye a "el mismo en las tres consolas" de la v3.1: cada consola que cuenta está en la cadena y con el diff vacío. En L3b, además, la línea exacta `   commit del repo: <H>` (`:8358`), con el mismo `<H>`.
- **H-d.** Las dos líneas exactas de git del `finally`: `PASA  la prueba no ha modificado el repo (git status igual al del arranque)` (`:8992`) y `PASA  el commit no cambia durante la prueba (<H>)` (`comparar_head`, `:8830`, emitida en `:8998`). Las dos llevan el prefijo de `pasa` (`"PASA  "`, dos espacios, `:553`). Están cubiertas por la prueba de cableado con control (C-a, `tests/estres/test_lanzar.py:7864-7869`).
- **Líneas prohibidas** (C2 (A) de seguridad, condición 3 de QA): ninguna línea que empiece por
  - `PARADA:` (`:1519-1536`, `:8684`, `:8872-8906`, `:8917`, `:8960` y `:8964`; en una ejecución normal no sale ninguna);
  - `ERROR INESPERADO` (`:8967`);
  - `SIN CONCLUSION anti-fuga` (`:8342`, `:8346`, `:8736` y `:9006`);
  - `FALLA anti-fuga`. **Este literal no lo puede imprimir el código de `f3bf89e`**: la única salida candidata es `emitir(v_fuga, f"anti-fuga (ejecucion abortada): {t_fuga}")` (`:8734`), y `veredicto_fuga` (`:4372-4379`) solo devuelve PASA o SIN CONCLUSION, nunca FALLA. Se mantiene en la lista como defensa: no cuesta nada y cubre un cambio futuro del escáner.
- **Por qué hacen falta las prohibidas.** La anti-fuga del texto de la consola (`escanear_texto_final`, `:8331-8346`) corre en el `finally` de `main` (`:8999-9006`), DESPUÉS de las líneas finales y de las de H-d, y no entra en ningún veredicto final: sin esta regla, una fuga en el texto (regla común, l.184: "Si aparece alguno, `SIN CONCLUSION`") no impediría Mitigada ni el despliegue. Corrige la v3, que decía que la anti-fuga "solo entra en el final": eso vale para la de los ficheros (`escanear_salida`, `:8688-8698`), no para la del texto. Un Ctrl+C o una excepción en el `finally` interno de `ejecutar_modo` (`:8723-8736`) después de las líneas finales sube a `main` (`:8961-8967`) e imprime `PARADA: interrumpido con Ctrl+C ...` o `ERROR INESPERADO`, con las dos líneas de H-d en PASA detrás: también lo cubren las prohibidas. Con ellas, además, una PARADA en el control final (`:8677`) que dejara las líneas por repetición no pasa (C1 por otro camino).
- **`RESULTADO GLOBAL: NO OK (PARADA)`.** Su ausencia se mantiene como comprobación defensiva: es redundante, porque `terminar_con_parada` (`:573-576`) sale antes de las líneas finales.
- **La FALLA de la limpieza no cuenta** para Mitigada ni para la regla de parada: `FALLA ningun contenedor, red, volumen ni imagen con prefijo ...` (`:8984`) va después de medir y dice que quedaron restos en el motor, no que la medida esté mal; los restos se limpian antes de la orden siguiente, que si no da PARADA al arrancar (`:1523`). Se publica y se declara con el resultado.
- **`SIN CONCLUSION no se pudo guardar resultados.json: ...` tampoco cuenta** (N4 de QA). Sale del `finally` interno de `ejecutar_modo` (`:8726-8730`), después de las líneas finales, cuando falla el SEGUNDO guardado; el primero (`guardar_resultados`, `:8687`) ocurrió antes del anti-fuga y del veredicto, así que la medida está guardada. No choca con las prohibidas (no empieza por ninguno de sus prefijos) ni con la decisión 17 (no es una condición de esta lectura); solo pone `RESULTADO GLOBAL` en NO OK, que estas reglas no exigen. Se publica y se declara con el resultado.
- **Una consola con valores sembrados en el texto** (`SIN CONCLUSION anti-fuga: valores sembrados en el texto de la salida: [<nombres>]`, `:8346`) **NO se publica** (decisión 16, N3 de QA). Se publica en su lugar una declaración con esa línea de S7, que solo lleva los NOMBRES de lo encontrado (`buscar_en_bytes`, `:4316-4321`), el commit de la consola, la hora y la causa; la consola (tee y copia) se conserva fuera del repo, como en E20 (l.437). Es una excepción declarada a "se publican todas las ejecuciones". La ejecución no cumple ninguna de las dos reglas y, como no es una FALLA final, es SIN CONCLUSION (decisión 17).
- **Cualquier otro incumplimiento (decisión 17, condición 2 de seguridad sobre la v3.1).** Una ejecución completa (con las líneas finales) que no cumple este apartado por cualquier causa distinta de una FALLA final se trata como SIN CONCLUSION: solo se repite con errata con push. Por ejemplo, un `ERROR INESPERADO` o un `PARADA: interrumpido con Ctrl+C ...` después de las líneas finales (`:8961-8967`), o una copia que no vale.

**Qué ejecución cuenta (decisión 9).**

C4 de seguridad y condiciones 2 y 4 de QA.
- **Órdenes** (PowerShell, raíz del repo, cada una con su tee a `%TEMP%` y la copia de `verificacion_estres.txt`): las de `tests/estres/README.md`, l.150-153, sin `--repeticiones` (3 por defecto, `REPETICIONES_POR_DEFECTO = 3`, `:224`): `python tests\estres\lanzar.py --l2 --t 0.0196`, `python tests\estres\lanzar.py --pico --t 0.0196`, `python tests\estres\lanzar.py --l3 --t 0.0196` y `python tests\estres\lanzar.py --l3b --t 0.0196`; L7 y L6, con las órdenes de sus apartados. Motivo: el lanzador acepta `--repeticiones` mayor que 3 (solo para con menos de 1, `:8890`, y da fallo de validez con menos de 3, `:7630`), y con 4 o 5 saca la mediana de todas y sigue imprimiendo "3 repeticiones validas" (`:7624`).
- **Se publican todas las ejecuciones lanzadas desde un commit de la cadena**, también las que acaban en PARADA antes de la pila, con la única excepción de la consola con valores sembrados (decisión 16, "Lectura de la consola").
- **Cuenta la primera ejecución completa**: la primera que imprime las líneas finales (`:8714-8722`). Tras una errata, la de la decisión 14 (apartado siguiente).
- **Una FALLA final no se repite** en este bloque.
- **Una SIN CONCLUSION, una PARADA durante la medida o un fallo de instrumento del `finally`** (`FALLA la prueba no ha modificado el repo ...`, `FALLA el commit cambia durante la prueba: ...`, `SIN CONCLUSION no se pudo comparar el estado de Git` o `SIN CONCLUSION no se pudo leer el commit al terminar`, `:8988-8998`) solo se repite con una errata con push ANTES de repetir (precedente: E20, l.437), según "Cadena de erratas". Lo mismo una ejecución completa que no cumple "Lectura de la consola" por cualquier causa distinta de una FALLA final (decisión 17).
- **Una PARADA antes de la pila se repite libremente.** El criterio: la consola no tiene NINGUNA línea que empiece por `=== arranque de la pila (`, que imprime `arrancar` (`:1579`), llamada desde `preparar_repeticion` (`:2721`) y esta desde `ejecutar_repeticion_fases` (`:7011`) en la repetición 1 de L2, pico, L3, L3b y L7 (la repetición 1 va siempre por la rama de pila nueva, `:7008-7011`). La única otra llamada es la de `--hash` (`:8948`), que no se usa el día 1. Se comprueba por la ausencia de la línea, no por `RESULTADO GLOBAL`.
  - Quedan antes de esa línea, y se repiten libremente: las PARADA de argumentos, de git y de `comprobaciones_previas` (`:8866-8918`, `:1519-1536`), la de t no congelada (`:8610`), la franja previa de L7 (`:8629`), `comprobar_origen_produccion` (`:8643`), la hora del motor de `EventosDocker` (`:8666`) y, en la repetición 1, la hora del motor y la espera por medianoche (`:6991` y `:7003-7007`).
  - **Residuo declarado** (conservador, aceptado por los dos revisores): una PARADA después de esa línea y antes de k6, en `comprobar_imagenes`, `comprobar_postgres_args` o el control positivo inicial (`:2723-2726`; el control, `:2725-2726`) o en la sonda de descartes de pico (`:7012-7013`), ya necesita errata, aunque k6 no haya empezado. No hay una línea fija de "arranca k6": `ejecutar_k6` (`:2064`) no imprime nada al empezar.
  - No sirven de marcador: `=== repeticion 1, ` (`:2991`), que solo imprime L1 (`ejecutar_ruta`, `:2985`); `   repeticion 1, ` (`:7204`), que sale al ANALIZAR la repetición 1, así que una PARADA a mitad de ella se colaría; ni `RESULTADO GLOBAL`, porque las PARADA de `ejecutar_modo` (`:8610`, `:8629`) terminan en `NO OK (hay FALLA o SIN CONCLUSION)`.
- **Corrección de la v3.** La v3 decía que "una ejecución que acaba en PARADA de git no cuenta y se repite" y trataba `NO OK (PARADA)` como "antes de medir". Las dos cosas quedan sustituidas por esta tabla.

**Cadena de erratas (decisión 14).**

N1 de QA sobre la v3.1: la regla de repetición crea commits nuevos, y la v3.1 trataba C como fijo.
- **Una errata solo toca `docs/`.** Si toca `tests/` (o cualquier otra ruta fuera de `docs/`), es un cambio del instrumento (decisión 5) e invalida la cadena: las consolas anteriores dejan de contar y hace falta una congelación nueva.
- **Cada errata nombra, ANTES del push, qué consola repite y por qué** (la prueba, el número de orden `<n>` de la consola que no cuenta y la causa, con su línea).
- **Qué cuenta después de una errata.** Cuenta la primera ejecución completa de ESA prueba posterior a su errata, con este literal: `git merge-base --is-ancestor <E> <H>` (código 0), con `<E>` el commit de la errata y `<H>` el de la consola (decisión 19), y con la evidencia de push de la decisión 19. Las otras pruebas no se repiten: sus consolas anteriores siguen publicadas y siguen contando.
- **Comprobación literal por consola** (PowerShell 5, raíz del repo, con `<H>` el SHA de su línea `=== commit:`), las tres con código 0 o salida vacía:
  1. `git merge-base --is-ancestor <C> <H>` (código 0): la consola es de C o posterior. **Precisión añadida en esta redacción:** sin esta comprobación, una consola lanzada desde `f3bf89e`, antes del push de la congelación, pasaría las dos siguientes, porque entre `f3bf89e` y la cadena solo cambia `docs/`; y medir antes de congelar no vale (sección 3, l.106).
  2. `git merge-base --is-ancestor <H> <C_último>` (código 0): la consola está en la cadena.
  3. `git diff --name-only <H> <C_último> -- . ':(exclude)docs/'` vacío: entre la consola y el último commit de la cadena solo cambia `docs/`.
  - Comprobación cruzada: `sha256_lanzar` (`894193df...e2cfc1`, en producción) y `HASH_APP 35 21dc420f...1faa1a` (en C4) no cambian a lo largo de la cadena, porque ninguna errata toca `tests/` ni `app/`.
- **"El mismo commit en las tres consolas" se sustituye** por "cada consola que cuenta está en la cadena y con el diff vacío" (Lectura de la consola; Regla de parada).
- **P0 y P6** (decisión 10) usan `head` = C_último, que es el que está en `origin/main` y en el VPS.
- **Estabilidad.** Ningún commit salvo las erratas de `docs/` de esta regla, cada una con push antes de repetir; y ninguno, ni siquiera una errata, desde el paso 3 de "Avance de `main`" hasta el final de P6.
- La alternativa de repetir las tres consolas de la regla de parada tras cada errata (QA) es más cara y no hace falta con la comprobación por consola.
- **Límite declarado (seguridad sobre la v3.2).** La ascendencia prueba que el commit de la consola es C o posterior, no que el push fuera antes de lanzarla: un C commiteado en local sin push pasa las tres comprobaciones. El orden lo decide la evidencia de la decisión 19.

**Push antes de medir o de repetir (decisión 19).**

Condición 2 de seguridad y condición 2 de QA sobre la v3.2.
- **Lo que decide.** Justo antes de la orden de CADA consola que cuenta (las del día 1 desde C, la orden repetida tras una errata y la de cualquier medida posterior a P6, decisión 18), en la misma sesión de PowerShell 5 y en la raíz del repo, se guarda la salida de `git ls-remote origin refs/heads/fix/login-argon2` y la de `git rev-parse HEAD` en un fichero numerado junto a su tee, por ejemplo `git ls-remote origin refs/heads/fix/login-argon2 > "$env:TEMP\canario_<modo>_<n>_push.txt"; git rev-parse HEAD >> "$env:TEMP\canario_<modo>_<n>_push.txt"`. El SHA de `ls-remote` tiene que ser igual al de `rev-parse HEAD`, y ese mismo SHA tiene que ser el `<H>` de la línea `=== commit:` de la consola.
- **"Posterior a su errata"** es `git merge-base --is-ancestor <E> <H>` (código 0), con `<E>` el commit de la errata.
- **Comprobación cruzada.** La hora del push en la actividad de GitHub (rama, SHA y hora) se guarda para C (paso 1 de "Avance de `main`") y para cada errata, justo después de su push.
- **La fecha de creación del tee NO es criterio**: depende del reloj del PC. Las consolas de L2 y pico tampoco imprimen una hora UTC antes de arrancar la pila (las únicas horas son la frontera de L3 y L3b, `:7071`, y la franja de L7).
- **Sin la evidencia de `ls-remote`, la ejecución es SIN CONCLUSION** (decisión 17).
- **Límites declarados.** La salida la copia el autor, con la misma confianza que P4 y C4. Y la ascendencia no prueba por sí sola que el push fue antes: lo que lo prueba es la evidencia de `ls-remote` guardada antes de la orden.
- **Las órdenes del día 1 desde C también lo necesitan** (condición única de seguridad y de QA sobre la v3.3; decisión 20). El push de C con su hora guardada (paso 1 de "Avance de `main`") fecha el push, pero no fija cuándo se lanzó cada consola: un C commiteado en local sin push pasa las tres comprobaciones de ascendencia (límite de la cadena), la fecha del tee no es criterio y las consolas de L2 y pico no imprimen ninguna hora antes de la pila. Sin el fichero, "medir solo después del push" (sección 3) quedaría sin evidencia justo en las consolas que deciden la regla de parada y Mitigada. Una sola regla para todas las consolas que cuentan: `canario_<modo>_<n>_push.txt` con los SHA iguales, y sin él, SIN CONCLUSION.

**Medidas posteriores a P6 (decisión 18).**

Condición 1 de seguridad y condición 1 de QA sobre la v3.2. A la L6 × 3, a la L7 que se mida otro día después de P6 y a cualquier medida posterior a P6 se les aplica la decisión 5 como literal, sin la comprobación de que `<H>` sea antepasado de C_último:
1. `git merge-base --is-ancestor <C> <H>` (código 0);
2. `git diff --name-only <C> <H> -- . ':(exclude)docs/'` vacío;
3. y `<H>` en `fix/login-argon2` con push antes de medir, con la evidencia de la decisión 19.

Así, los resultados del día 1 y de P6 se pueden commitear antes de la L6 × 3 (son commits de `docs/`). Lo que decide es la comprobación 2, que solo admite `docs/`. Una errata de una medida posterior a P6 sigue la decisión 14, con la cadena que empieza en el `<H>` de esa medida.

**Regla de parada.**

Decisión 1, opción (A): el veredicto final sobre las medianas.
- Se despliega y hay P6 solo si se cumplen las tres, cada una en la consola que cuenta de su prueba, por igualdad de línea entera (C1 de seguridad, condición 1 de QA):
  1. L2: la línea exacta `PASA  l2: PASA` (`:8722`);
  2. L3b-b: la línea exacta `PASA  ` seguida de `LINEA_L3B_B_PASA` (`:5833-5836`, emitida en `:8718-8722`);
  3. L4 (H6): la línea exacta `PASA  pico: PASA` (`:8722`);
- y además, en cada una de las tres consolas, todo lo de "Lectura de la consola": `=== commit: <H>` con su commit en la cadena y el diff vacío (decisión 14; en L3b, igual a `commit del repo`), las dos líneas exactas de H-d y ninguna línea prohibida. No se exige `RESULTADO GLOBAL: OK` entero, que acoplaría L3b-b a L3b-a.
- Las líneas por repetición (`   repeticion N, l2: PASA`, `:7204` y `:7627`) contienen la subcadena "l2: PASA" y no valen por sí solas: por eso la comparación es de línea entera.
- "No dan PASA" incluye SIN CONCLUSION.
- **Si no se cumple, no se lanza ninguna prueba de producción** (C5 (c) de seguridad): ni P0, ni P4, ni las de la franja, ni P6. Una FALLA de L2 no para el día 1: se sigue con el resto de pruebas en local, y no se despliega.
- **Con 2 de 3 PASA se despliega, pero la amenaza no pasa a mitigada** (la regla Mitigada exige 3 de 3 por repetición, arriba).
- Motivo de seguridad: es la regla A1 ya congelada (el final sobre las 3 repeticiones válidas, `:7624` y `:7630-7631`), y bloquear por una repetición deja en producción el código viejo, que falla 3 de 3 (§7, l.591 y l.594). Motivo de QA: otro estadístico crearía un segundo oráculo; la validez y las muertes de cualquier repetición ya entran en el final (`:7628`, `:7629` y `:7636`).
- M1 no cambia esta regla (`:7717-7718`), y H4 y la sonda del login de B tampoco (son información).

**Ventana de inicio del día 1 (N2).**

Literal: **el día 1 empieza (se lanza L2) entre las 09:12:26 y las 13:12:26 UTC** (10:12:26 a 14:12:26 peninsular, CET), y **L7 se lanza entre las 13:00:00 y las 16:55:00 UTC según la hora del motor** (errata L7-1, 06/12/2026; antes decía 12:55:00). Si L3b acaba antes de las 13:00:00, se espera sin lanzar nada con Docker y L7 se lanza a partir de esa hora (espera explícita, no una PARADA).

Cálculo, con `estimar_total_s` (`:6942-6944`) y `estimar_repeticion_s` (`:6916-6939`), que son los que usa la comprobación previa de L7 (`:8621-8629`) y los que imprime cada consola como "tiempo estimado (peor caso)". Constantes: `REPOSO_S = 30` (`:215`), `SOBRECOSTE_S = 15` (`:222`), `SOBRECOSTE_REPETICION_S = 4 * 60` (`:230`) y `SOBRECOSTE_CONTROLES_S = 4 * 60` (`:231`), así que cada repetición suma 30 + 15 + 240 = 285 s a su duración, y cada ejecución 240 s de controles.
- **L2:** duración 390 s (`:6936`). Repetición: 390 + 285 = 675 s. Total: 3 × 675 + 240 = **2265 s** (37 min 45 s).
- **Pico (L4):** duración = max(fin de la última fase, fin de los humos) (`:6930-6934`). Fases `(30, 120, 30, 180)` (`fases_de`, `:4049-4050`): 360 s. Humos (`humos_pico`, `:4131-4137`; `fin_humo`, `:4140-4143`): inicio `HUMO_PREVIO_S, HUMO_POSTERIOR_S = 140, 300` (`:3419`) + `HUMO_MAX_DURACION_S = (HUMO_PASOS + HUMO_PLAZOS_MARGEN) * SEGUNDOS_PLAZO` = (4 + 2) × 15 = 90 s (`:3435-3437` y `:181`) + `HUMO_GRACEFUL_STOP_S = GRACEFUL_STOP_S` = 20 s (`:3438` y `:186`): 250 s y 410 s. Duración 410 s. Repetición: 410 + 285 = 695 s. Total: 3 × 695 + 240 = **2325 s** (38 min 45 s).
- **L3:** duración 300 s, más la espera a la frontera `MARGEN_ARRANQUE_S + 60` = 120 + 60 = 180 s (`:6937`; `MARGEN_ARRANQUE_S = 120`, `:6096`). A partir de la repetición 2 se suma el sándwich de J5 (`sandwich_j5_maximo_s`, `:6778-6784`): `MARGEN_SANDWICH_J5_S` 120 (`:6772`) + 1 + `MARGEN_RECREAR_API_S` 120 (`:2822`) + los clientes (11 × `PLAZO_PETICION_CONTROL_S` 15 + `MARGEN_CLIENTE_S` 60) + (1 × 15 + 60) = 225 + 75 (`:6098-6099`; `LIMITE_ACCESO = 10`, `:3360`) = 541 s. Repetición 1: 300 + 285 + 180 = 765 s; 2 y 3: 765 + 541 = 1306 s. Total: 765 + 2 × 1306 + 240 = **3617 s** (60 min 17 s).
- **L3b:** duración 570 s, espera 120 + 300 = 420 s. Repetición 1: 570 + 285 + 420 = 1275 s; 2 y 3: 1275 + 541 = 1816 s. Total: 1275 + 2 × 1816 + 240 = **5147 s** (85 min 47 s).
- **Antes de L7:** 2265 + 2325 + 3617 + 5147 = **13 354 s** (3 h 42 min 34 s).
- **L7:** duración 390 s; total 3 × 675 + 240 = **2265 s** (37 min 45 s). La previa (`:8621-8629`) exige, con la hora del motor `A` al lanzar: `A + MARGEN_PREVIO_FRANJA_L7_S` (300 s, `:5769`) entre las 13:00:00 y las 17:00:00 UTC, es decir A entre las 12:55:00 y las 16:55:00; y `A + 2265 s` antes de las 18:00:00, que con A ≤ 16:55:00 se cumple (17:32:45 como tarde). **Errata L7-1:** que la previa admita A desde las 12:55:00 no garantiza que `t_ini` caiga a partir de las 13:00:00; L7 se lanza con A entre las 13:00:00 y las 16:55:00.
- **Inicio del día 1:** 12:55:00 − 13 354 s = **09:12:26 UTC**, y 16:55:00 − 13 354 s = **13:12:26 UTC**. (Errata L7-1: con la ventana corregida sería 13:00:00 − 13 354 s = 09:17:26 UTC; el límite de las 13:12:26 no cambia. No se aplica: es una ventana de planificación, sin efecto en la validez, y el día 1 ya se midió el 04/12/2026.)

Límites del literal:
- **Es una regla de planificación, sin efecto en la validez** (condición 7 de QA). Empezar L2 fuera de 09:12:26-13:12:26 no invalida ninguna medida; las únicas guardas mecánicas son la previa de L7 (PARADA, `:8621-8629`) y la final (SIN CONCLUSION, `:8706-8713`).
- "Peor caso" es la etiqueta del estimador, no una cota medida: `SOBRECOSTE_S` y `SOBRECOSTE_REPETICION_S` son "Supuesto" (comentarios `:220-229`) y `MARGEN_RECREAR_API_S` "Sigue SIN MEDIR" (`:6773-6775`). El límite superior no está garantizado.
- Lo normal es que las cuatro primeras acaben antes, y por eso el límite inferior se cumple con la espera explícita antes de L7, no exigiendo que L2 empiece justo a las 09:12:26.
- El límite superior no cuenta los huecos entre órdenes (lanzar la siguiente, copiar la salida y guardar el tee): cada minuto entre órdenes resta un minuto a las 13:12:26. Conviene empezar cerca de las 09:12:26 para tener ese margen.
- **Si L7 no puede lanzarse ese día** dentro de su franja: se mide otro día, con la misma franja, antes o después de P6; antes de P6, con un commit de la cadena (decisión 14), y después de P6, con la regla de la decisión 18, y en los dos casos con la evidencia de push de la decisión 19 (L7 no entra en la regla de parada ni en Mitigada). Una PARADA de la previa de L7 es una PARADA antes de la pila y se repite libremente.
- **La hora del motor** (condición 6 de QA; corrige la v3, que decía que la consola publicaba el desfase, y en estos modos no lo hace: el aviso de desfase solo sale en el análisis por escalón de L1, `:2235`, y el "reloj de fases (H15)" de `:7279`, `:7381` y `:7606` es otra cosa). Antes de lanzar L7 se lee la hora del motor con la misma fuente que `hora_motor_ahora` (`:2614-2620`): `docker info --format "{{.SystemTime}}"` (PowerShell), y L7 se lanza si esa hora está entre las 13:00:00 y las 16:55:00 UTC (errata L7-1). La lectura se guarda junto al tee (`canario_l7_<n>_motor.txt`) y es orientativa. La comprobación que decide sigue siendo la final.
- El README de estrés da "unos 50 min" para L7 (l.200) y la v2, también; el estimador da 37 min 45 s, que es lo que usa el lanzador. Vale el estimador. L7 no tiene espera a frontera ni sándwich (`:6937-6938`), así que el README está desfasado; incluso con 50 min, 16:55 + 50 min = 17:45, antes de las 18:00.

**Avance de `main` y orden de la campaña.**

**El paso fijado** (recomendación de seguridad del dictamen sobre la v2; la enmienda v2.1 pedía fijarlo antes del push de la congelación). Las órdenes de git las ejecuta Eduardo, en PowerShell, en la raíz del repo:
1. **Antes de nada:** el commit de esta congelación (C), solo `docs/informe-pruebas.md` y `docs/threat-model.md`, sobre `f3bf89e` en `fix/login-argon2`, con push de la rama (`git push origin fix/login-argon2`). `main` no se toca: sigue en `677104a`, que es antepasado de `f3bf89e` (comprobado con `git merge-base --is-ancestor`), así que el avance rápido es posible. Justo después del push se guarda la prueba de su hora (pregunta 3 de seguridad: la rama no es la de por defecto), por ejemplo una captura de la actividad del repositorio en GitHub con la rama, el SHA de C y la hora. Lo mismo después del push de cada errata; es comprobación cruzada, y lo que decide el orden entre push y medida es la evidencia de `ls-remote` de la decisión 19.
2. **Día 1, desde la rama, con HEAD = C** (o, tras una errata, el commit de esa errata). La consola de estrés no mira `origin`: la puerta de git y `comprobar_origen_produccion` solo leen el HEAD local y el árbol (`:8897-8908` y `:8349-8378`). Entre el día 1 y P6 no se hace ningún commit salvo las erratas de `docs/` de la regla de repetición, con push antes de repetir (decisión 14); y ninguno desde el paso 3.
   - **Errata L6-1 (07/12/2026).** La regla de parada no se cumplió: la consola que cuenta de L2 (`canario_l2_1`, `=== commit: 40e1b8869adb5cd9971abd3e85224dea38daf9e3`, 04/12/2026) acaba en la línea `FALLA l2: FALLA` (línea 158 de la copia), una FALLA final que no se repite ("Qué ejecución cuenta"). Así que no hay pasos 3 a 6: ni avance de `main`, ni despliegue, ni P0, P4, C4 ni P6 (l.906). Las restricciones de commits de este paso y del paso 6 protegían el HEAD desplegado (C4 y `comprobar_push`, pasos 5 y 6) y decaen sin despliegue. Desde aquí, los commits de `docs/` siguen la decisión 14, la L6 × 3 sigue la decisión 18 y no se lanza ninguna prueba de producción. Eduardo lo decidió el 07/12/2026 con el dictamen de seguridad y de QA, y queda declarado como cambio del orden de este apartado.
3. **Solo si se cumple la regla de parada, y antes de desplegar:** avance rápido de `origin/main` a C_último. `git fetch origin` (C5 (a) de seguridad), después `git merge-base --is-ancestor origin/main HEAD` (código 0) y después `git push origin HEAD:main`, que git rechaza si no es avance rápido (nunca con `--force`; la guarda real es el push). Comprobar `git ls-remote origin refs/heads/main` = `git rev-parse HEAD`. **Si la regla de parada no se cumple, no se lanza ninguna prueba de producción** (C5 (c)): `main` se queda en `677104a`, no se despliega y los resultados van a la rama.
4. **Desplegar** en el VPS desde `main` (en `~/apps/canario`, el HEAD tiene que quedar en C_último, con `git status --porcelain -uall` vacío y la API recreada desde esa carpeta), con el procedimiento de despliegue habitual, que este texto no cambia.
5. **Producción:** P0 con `--c4-entrada` (historia), P4 y las demás de la franja, según `tests/produccion/README.md` (l.412-427); antes de P6, la relectura de P4 y un bloque C4 nuevo (l.439), y P6, que lleva dentro el P5 de control, con el P5 de control entre las 21:50 y las 22:36 UTC y P6 entre las 22:00 y las 22:47 UTC de inicio (`P6_INICIO_MIN_S = 22 * 3600` y `P6_INICIO_MAX_S = 22 * 3600 + 47 * 60`, `tests/produccion/lanzar.py:114-115`), con `--franja-autorizada` cubriendo los dos; Q-12.
6. **Ningún commit, ni local ni a `main`, desde el paso 3 hasta el final de P6** (N3 (b) de seguridad sobre la v2 y C5 (b) sobre la v3; P0 y P4 también pasan por `comprobar_push`): `comprobar_push` lee `origin/main` en vivo con `git ls-remote` (`tests/produccion/lanzar.py:1862-1866`) y daría PARADA, y C4 compara el HEAD del VPS con el local.
7. **L6 × 3** según P-L6 (errata L6-1: sin P6 en esta campaña, se mide sin esperar a ningún paso anterior), otro día, sin nada más con Docker, desde un commit que cumpla la decisión 18 (C o un descendiente con solo `docs/`, con push y con la evidencia de la decisión 19).
8. **Resultados** en commits de documentación, después de P6 o, sin P6 (errata L6-1), cuando estén las consolas que cuentan. Pueden ir antes de la L6 × 3: la decisión 18 no exige que la consola de la L6 sea antepasada de C_último.

**Compatibilidad comprobada en el código:**
- Con `comprobar_push` (`tests/produccion/lanzar.py:1856-1867`): compara `git ls-remote origin refs/heads/main` con el `git rev-parse HEAD` local, no nombres de rama. Con `fix/login-argon2` en local y `origin/main` en C_último, pasa. Se aplica a toda prueba contra producción, P4 incluida (`:3624-3626`): el avance de `main` va antes de P0 y de P4.
- Con la regla de C4 (HEAD del VPS = `head_git()`, `:2509-2510` y `:2653`): el VPS en `main` = C_último y el PC en la rama con HEAD = C_último dan el mismo hash. Un commit de `docs/` posterior en el PC daría `C4: el HEAD del VPS no es el HEAD local` (y `comprobar_push`, PARADA): por eso el punto 6.
- Con medir el día 1 desde la rama: la puerta de git de estrés no consulta `origin` ni `main`, y la regla de lectura de "Qué se mide" se aplica al HEAD impreso.
- Con P3: el diff desde `5bd462a` hasta C_último solo añade `docs/` a lo de `f3bf89e` (`LIBRES_P3`, `:1345`).
- Con el control local de P4: se hizo sobre `f3bf89e`, y vale con HEAD = C_último porque P4 compara `sha256_lanzar` y no el commit (`:2943-2946`); ningún commit de la cadena toca `tests/`.

**Precondiciones de la campaña.**

**Ya cumplidas** (ensayos del 01/12/2026 sobre `f3bf89e`, `ensayos-tanda4b-01dic.md`, fuera del repositorio; valen para C porque C no toca `tests/` ni `app/`):
- **Puerta de git de estrés, en el PC** (PowerShell, `DOCKER_HOST` a un pipe inexistente): positivo con `=== commit: f3bf89e1223a37dbbe5c9baeca2b2b02091db941`, la línea "vacio al arrancar" y `PARADA: docker info falla`; negativo con `prueba_arbol.txt`, `PARADA: git status --porcelain no esta vacio: ... (1 rutas: ?? prueba_arbol.txt)` sin llegar a `docker info`. Tees en `%TEMP%` (`hash_puerta_positivo_tee.txt` y `hash_puerta_negativo_tee.txt`).
- **Referencia de C4 en el PC, con Docker en marcha y sin daemon (P-1):** `comando_api_compose()` da `['--host', '10.88.0.4', '--proxy-headers', '--forwarded-allow-ips', '10.88.0.2']` y `hash_app_de_head()` da `HASH_APP 35 21dc420f5406ff2aada0aefd502c10c0ef0bdfbf91309f974777400dad1faa1a`. Así queda comprobado el supuesto que el README de producción todavía declara sin comprobar (`docker compose config` sin el daemon; discrepancia 17). Ese `HASH_APP` es el que tiene que dar el contenedor de la API tras desplegar C.
- **Control local de P4 repetido con el lanzador nuevo:** `RESULTADO GLOBAL OK`, head `f3bf89e`, `sha256_lanzar` `894193df790c12695a3f088bdeb3fc78fd36ccd7c17db785de108f3fd7e2cfc1` y porcelana vacía; copia en `Documents\Canario_planes\p4_control_f3bf89e`, que es la que se usa con `--p4-control`.
- **Ensayo de la orden C4 en el VPS** (`ssh ovh`, 18:33 UTC): 7 líneas, `CONTROL_HASH_APP` con el literal y `PORCELANA_BYTES 0`: PASA. Contraste de extremo a extremo: el VPS estaba en `e2bd349` (antepasado de `677104a`) y su `HASH_APP 35 aceff36b...3f3dd` es IGUAL al calculado en el PC desde los blobs de `e2bd349`; el de `f3bf89e` es distinto porque A2 cambió 3 ficheros de `app/`, así que hoy P6 daría PARADA, como corresponde, hasta desplegar. La `CMD` del VPS coincide con el ENTRYPOINT de `Dockerfile:64` y el `command` de compose.
- **Oráculo real del enlace en el VPS** (`python3` del anfitrión, Python 3.12.3): `HASH_APP: no es un fichero normal (enlace u otro tipo): l`, `codigo 2` y ninguna línea `HASH_APP <n> <hex>`: PASA.

**Faltan** (sin constancia en los ensayos; cada una con su resultado publicado antes de la medida que cubre):
- **Las dos baterías de unitarias sobre C, no sobre `f3bf89e`** (decisión 12, condición 5 de QA), sin Docker: `python -m unittest tests.estres.test_lanzar tests.estres.test_diag_hilos` y `python -m unittest tests.produccion.test_lanzar tests.produccion.test_b1_causa_p6 -v` (PowerShell, raíz del repo). Motivo: `test_literal_historico_de_e17_sigue_en_el_informe` lee `docs/informe-pruebas.md` (`tests/estres/test_lanzar.py:4320-4331`), que es justo lo que cambia C. En la de producción, `test_s2_enlace_real_a_fichero_informativo` sale como omitida en un Windows sin privilegio de enlaces, y es informativa.
- **Después de cada errata y antes de P0** (condición 3 de QA sobre la v3.2): `python -m unittest tests.estres.test_lanzar` sobre cada errata, antes de su orden repetida (la de E17 lee `docs/informe-pruebas.md`, que es lo que cambia una errata); y las dos baterías sobre C_último antes de P0, con el resultado publicado.
- **La lectura de los literales** (decisión 12): se recomienda leerlos en la copia de `verificacion_estres.txt` (apartado "Puerta de origen git de estrés"), que no necesita ensayo previo. Si en lugar de eso se quiere leer en el tee, antes del día 1 se ensaya la orden del tee y su conversión con una línea no ASCII (por ejemplo, la de `LINEA_L3B_B_PASA`) y se publica el resultado.
- `python tests\produccion\lanzar.py --prueba verificar-congelacion` con `CONGELACION PASA` y código 0 (PowerShell, raíz del repo, sin red).
- Recomendación, no precondición (QA): la P3 previa (`comprobar_diff_p6`) no se ha ejecutado sobre `f3bf89e` ni sobre C; si falla, se sabrá a las 21:50 UTC de la noche de P6. Las unitarias de `ComprobacionPreviaP3` (`tests/produccion/test_lanzar.py:1564`) no lo adelantan: su diff real es el de `cbc31d4` (`:1681-1687`), no el de HEAD.
- El commit C con push y `git status --short -uall` vacío después.
- Antes de P0 y de P6: el avance rápido de `main` y el despliegue de C_último (pasos 3 y 4 de arriba).
- El día 1 dentro de su ventana (apartado anterior).

**Lo que se declara.**

De la tanda 4b (plan v2, "Para la congelación v3"; enmienda v2.1, "Para la congelación v3"; dictámenes de seguridad y de QA sobre su plan) y de los dictámenes sobre la v2:
- **H-c.** Un HEAD que pasa de A a B y vuelve a A, o una edición revertida a mitad de prueba, no lo ven ni `comparar_head` ni la porcelana final (lo dice el docstring, `:8825-8826`). Los `.js` montados (`DIR_ESTRES`, montaje en `:2092`) se leen en cada repetición: una edición a mitad de campaña que se deshace antes de terminar no deja rastro.
- **Residuos de QA.** (a) "Solo `docs/` sobre `f3bf89e`" sigue siendo una regla de lectura sobre el HEAD impreso: se conserva y se publica el tee de `%TEMP%`. (b) Con H-a, un fichero ignorado por `.gitignore` dentro de `app/` o `requirements.txt` ya da PARADA, con la excepción de un componente exactamente `__pycache__` o el sufijo `.pyc` (`:8786-8790`), que `.dockerignore` también excluye.
- **Lo que no queda atado al commit.** `secrets/` (por ejemplo `redis_acl`, montado en `docker-compose.yml:36` y declarado en `:59`), en estrés y en producción. Un `.env` en la raíz no cambia nada porque los compose no interpolan `${...}` ni usan `env_file` (comprobado en `docker-compose.yml` y `compose.produccion.yaml`); que no haya variables `COMPOSE_*` en el entorno es un supuesto. `BASE` (`:115`) pasa `-p` y `-f` explícitos, así que no se carga ningún `docker-compose.override.yml`. `spa/src/` y lo que copian `proxy/` y `spa/` quedan fuera de H-a (solo mira `app/` y `requirements.txt`).
- **Lo que C4 no ve** (`tests/produccion/README.md`, l.285): el venv (`/opt/venv`, fijado por `requirements.txt` con `--require-hashes` en la construcción: una imagen construida antes de un cambio de `requirements.txt`, con el mismo `app/`, no se detecta) y la imagen del proxy.
- **`CONTROL_HASH_APP` no autentica** (l.284 del mismo README): detecta otro script o una versión vieja de este; el bloque lo pega el autor, con la misma confianza que P4 (l.49). Lo mismo vale para HEAD, porcelana, API y CMD: son lo que imprime la orden en el VPS, copiado por el autor.
- **El `docker exec` en producción** (l.283): un segundo proceso python de solo lectura dentro del contenedor de la API, sin `-u root` y siempre con la raíz `/srv/app`; queda en `docker events`; se lanza antes del P5 de control y nunca durante P6.
- **La línea `CMD` publica las IP internas** `10.88.0.4` y `10.88.0.2` en la salida de P0 y P6. Son direcciones privadas de la red interna de Docker y ya están en el repositorio público (`docker-compose.yml:286-290`): publicarlas no da información nueva.
- **El enlace real a un fichero no se prueba en el PC.** En Windows sin privilegio de enlaces, `test_s2_enlace_real_a_fichero_informativo` (`tests/produccion/test_lanzar.py:2016-2030`) se omite con `skipTest("SIN CONCLUSION (informativo): ...")`; la rama que decide (`not stat.S_ISREG` sobre `lstat`) la cubre la prueba con doble (`:1985`), los directorios una junction real (`:1996`) y la integración real el oráculo del VPS, ya ejecutado (precondiciones). La rama `not S_ISREG` con un fichero especial real queda sin probar en local.
- **La puerta de git solo cubre `tests/estres/lanzar.py`.** `diag_hilos.py` corre dentro de `--d2`, que pasa por la puerta; `tests/estres/diagnosticar_memoria.py` y `tests/estres/diag_memoria_contenedor.py` no tienen puerta y no se usan en esta campaña.
- **`ignorados_git` y `etiquetas_git` leen sin `-z`** (`:8765-8766` y `:8778`). Git entrecomilla los nombres con caracteres raros; en `ignorados_que_entran` un nombre entrecomillado solo puede dar una PARADA de más (no acaba en `.pyc` por la comilla), y en `etiquetas_ocultas` la etiqueta es el primer carácter, que no se entrecomilla. No puede ocultar un fichero.
- **N4 de seguridad.** `comprobar_congelacion` comprueba el orden de las cifras de P5 y P6 y no su valor (`tests/produccion/lanzar.py:1171-1172`): un cambio de `P5_CONTROL_P50_MAX_MS` en `tests/` pasaría P3. Se audita después con `head` y `sha256_lanzar` del `resumen.json` (`:3616-3617`) y el literal `894193df...e2cfc1` de "Qué se mide".
- **N5 de seguridad.** La relectura de P4 y el C4 de P6 van unos 11 min antes de abrir P6 (`relectura_api` en `:3267`, el P5 de control de 600 s en medio y `abrir_prueba(ctx, "p6")` en `:3291`): un reinicio o un `git pull` en esos minutos no lo ven.
- **Citas por línea fuera de alcance, sin vigilar** (ni por ast ni por prueba): en `tests/produccion/lanzar.py`, `tests/funcionales/lanzar.py:75-76` (citada en `:188`) y las de `tests/security` en `:167`, `:171`, `:174`, `:184`, `:189`, `:429`, `:437` y `:448`. Eran correctas en `9c0dc05` según el plan de la 4b, y esos ficheros no cambian hasta `f3bf89e`; esta redacción no las ha vuelto a abrir.
- **Ignorados fuera de `.gitignore` (C6 de seguridad).** `docs/traspaso-canario.md` está ignorado por `.git/info/exclude` (l.7) y `.claude/settings.local.json` por el ignore global del usuario (comprobado con `git check-ignore -v`). Hoy no afectan (están fuera de `app/` y la porcelana no los enseña); en otra máquina, sin esas reglas, darían PARADA por la porcelana.
- **Un `.py` ignorado junto a los lanzadores (C6 de seguridad).** H-a solo mira `app/` y `requirements.txt`. Un `.py` ignorado (por `.git/info/exclude` o el ignore global) en `tests/estres/` o `tests/produccion/` se importaría antes que la biblioteca estándar (`sys.path[0]` es la carpeta del script), y no lo verían ni la porcelana ni `sha256_lanzar`. Hoy los únicos ignorados ahí son `tests/estres/__pycache__` y `tests/produccion/__pycache__` (comprobado con `git ls-files --others --ignored --exclude-standard`).
- **La salida en la codificación local (recomendación de QA sobre la v3.1).** `p` escribe con `print` (`:538`) en la codificación local y en modo estricto, sin `reconfigure`: un texto externo con un carácter fuera de cp1252 (por ejemplo, un mensaje de error de docker) haría fallar ese `print` y acabaría en `ERROR INESPERADO`. No comprobado y no es nuevo; si pasa, la decisión 17 lo trata como SIN CONCLUSION, nunca como PASA.
- **CPU de la API en el VPS: dato no disponible.** Si son 2 (pregunta abierta de seguridad sobre la v2), N1 valdría también en producción. No cambia ningún oráculo: M1 no se evalúa en P6.
- **Lo que esta redacción no ejecutó:** ninguna batería, unitaria ni lanzador (está prohibido). Las cifras de las precondiciones cumplidas son las de `ensayos-tanda4b-01dic.md`, no de esta redacción.

**Discrepancias plan/código.**

Una congelación congela lo que el código hace. Donde el código se aparta del plan, se declara con las dos citas; nada de esto se ajusta después de medir. Estado de las 15 de la v2 y las nuevas:

1. **B2 en H3′. Congelada como hace el código.** Plan §5.2: "Más B2: p95 del login ≥ 1500 ms". Código: `ataque_efectivo` (`:3866-3871`), estricto (> 1500) y con las otras dos ramas; es la B2 congelada (l.189 y E8, l.242), no una desviación. Con la nota de `ESPERA_HASH` (apartado H3′, "Más B2").
2. **M1. Resuelta por `9c0dc05`** (`UMBRAL_M1_CPU`, `:5640`; `cpu_api_en_carga`, `:5717-5743`; `evaluar_m1`, `:5704-5714`; agregado, `:7704-7718`). Su lectura y su cobertura, cerradas (decisiones 4 y 6).
3. **H3′, Mitigada y parada. Congeladas.** Mitigada, con las líneas por repetición, las finales y las del `finally` (H-d); parada, con la decisión 1 y H-d.
4. **±2 s de H14. Congelada como hace el código; se corrige el plan.** Plan §5.2: "H14 compara los 503 de k6 dentro de esos límites (±2 s) con n". Código: el ±2 s solo vale en el uno a uno (`emparejar_503`, `tolerancia_s=2.0`, `:4443`); contra n, [inicio + 2,0 ; fin] sin tolerancia (`:4638-4643`), que sale del mecanismo (la API anota al vencer el `fail_after`) y es más estricto. `LATENCIA_LOG_ADMISION_S = 1.0` (`:501`) y los 4 niveles (`:4657-4665`) se congelan como literales informativos.
5. **H1 con n. Congelada como hace el código: no aplica.** Plan §5.2: "H1 suma los n de las ventanas que solapan el escalón". Código: `hipotesis` (`:2511-2539`) sigue con `SENALES` (`:465-473`), que no cambia a propósito (`:475-479`); las cotas por n solo existen por fase (`:4722-4766`). Se corrige el plan: no aplica mientras L1 sea histórica.
6. **Sonda del login de B. Congelada como hace el código.** Plan §5.2: "Se publica la fracción de 503 frente a c/λ". Código: la fracción ADMITIDA (401) frente a c/λ (`:6674-6675` y `:7667`), con el % de 503 aparte (`:6661`). c/λ es la fracción que entra; los 503 corresponden a 1 − c/λ.
7. **H4 y el control de L7. Congelada como hace el código** (más conservador). Plan §5.2: SIN CONCLUSION solo "L7 en SIN CONCLUSION o falta la CPU". Código: además, una FALLA por muerte da SIN CONCLUSION con cualquier CPU (`:5673-5674`); el control de inundación se exige en las tres repeticiones (`:7676-7679`); y, desde `f3bf89e` (O1), una repetición con un hueco de más de 10 s deja la CPU en None (`:7586-7588`).
8. **P3. Resuelta por `9c0dc05`** en lo que pedía seguridad (lista de permitidos, `rutas_personal.py` por ast y `personal.py` por blob), y **congelada como hace el código** en lo que declaraba el v1: plan §5.2 "quitar las sentencias con {`semaforo_hash`, `limitador_hash`, `resumen_saturacion`, `tarea_resumen`, `comprobar_mamparo`, `ResumenSaturacion`}"; código, una lista literal de 9 sentencias enteras con su sitio (`tests/produccion/lanzar.py:1321-1337`), más estricta: puede dar una PARADA de más, nunca un PASA falso.
9. **P5 de control. Resuelta por `9c0dc05`**, mecánica en una máquina y en el rol b (`tests/produccion/lanzar.py:3274-3290`, `:880-908`); en el plan B, con la declaración manual de C6. Es más estricta que el plan (discrepancia 15).
10. **Líneas citadas en las copias de `tests/produccion/`. Resuelta por `f3bf89e`** (tanda 4b, (c)): las docstrings de las copias, `:202`, `:449`, `:1793`, `tests/produccion/b1_causa_p6.py:109` y `tests/produccion/test_lanzar.py:996` citan por nombre; `test_ninguna_cita_de_lineas_de_estres` (`tests/produccion/test_lanzar.py:1484`) lo vigila, y `COPIADAS` (`:1377-1379`) suma las 3 copias del anti-fuga. Las citas por línea a otros ficheros siguen fuera de alcance (se declaran).
11. **Documentación del §4 del plan. Resuelta.** La fila de L6 del README (`tests/estres/README.md`, l.199) y su orden (l.206) ya dicen 3 repeticiones y P-L6 (desde `9c0dc05`); la fila de L7 (l.200) ya lleva la franja y B4 con la regla de huecos (desde `f3bf89e`); las filas de L2 y L3b (l.138 y l.141 del mismo README, l.136 y l.139 en la v2) y la línea de E15 (l.170, l.168 en la v2) ya dicen H3′ y el literal nuevo. threat-model l.782 cambia en el commit de esta congelación (decisión 2); la partición de §8 va con los resultados. (Errata L6-1: la hora de P-L6 de la fila de L6 ya no coincide; ver la discrepancia 19.)
12. **D2. Resuelta por `9c0dc05`** (C15): l.599 (fila de la tabla) y l.620-626 ("D2, A2 (fila 4 de la tabla)", desde la consola de D2; `cpu_proceso_mediana` 1,72, por debajo del 1,8 de la fila 3).
13. **Cobertura de M1. Cerrada (decisión 6).** C2 (plan de la tanda 4): `MINIMO_MUESTRAS_M1 = 0.8`, fracción de las muestras esperadas. Código: `HUECO_MAXIMO_M1_S = 10.0` (`:5650`, "sustituye a C2", `:5641-5649`), justificado por la ventana (1/12 de la INUNDACIÓN de 120 s) porque `docker stats` no tiene un periodo que fije el lanzador (corrección del propio revisor de seguridad); prueba de la frontera de 10 s (`tests/estres/test_lanzar.py:7531`). Ratificada por seguridad para M1 y para H4.
14. **Premisa falsa del plan v4. Resuelta por `9c0dc05`.** Plan §5.2: "`personal.py` queda fuera del camino (nadie lo importa desde las víctimas)". Es falso: lo importan, entre otros, `app/principal.py:27` y `app/rutas_personal.py:129`, e `instalar_errores` (`app/rutas_personal.py:960-988`, llamado en `app/principal.py:180`) instala manejadores globales de sus clases (`Saturado` da 503 en cualquier ruta, `app/rutas_personal.py:968`). Por eso P3 lo fija por blob.
15. **P5 de control más estricto que el plan. Congelada como hace el código.** Plan §5.2: "un p50 > 642,0 ms, o cualquier error o 429, da P6 SIN CONCLUSION". Código: además exige PASA de `veredicto_p5` (300 llegadas, al menos 290 respuestas, retraso correcto) y el 404 literal en las 300 respuestas (C1). Puede dar un SIN CONCLUSION de más, nunca un PASA falso.
16. **Comentarios de C4 desfasados (nueva).** `tests/produccion/lanzar.py:1310-1316` y el docstring de `comprobar_diff_p6` (`:1881-1884`) siguen diciendo que "que la imagen desplegada salga de ese HEAD no lo comprueba nada" y que lo cubre "un paso manual de P0". Es falso desde `f3bf89e`: lo cubre el bloque C4 mecánico (`:3235-3241` y `:2684-2704`). Solo es texto: no cambia ningún oráculo. **Se corrige DESPUÉS de P6 y de la L6 × 3** (decisión 13, condición 8 de QA), con una unitaria que prohíba el texto "paso manual de P0" en `tests/produccion/lanzar.py`: cualquier cambio en `tests/` antes rompería "Qué se mide" (decisión 5) y el literal de `sha256_lanzar`, y obligaría a repetir `--p4-control` y a rehacer las citas.
17. **README de producción y `docker compose config` sin daemon (nueva).** `tests/produccion/README.md`, l.286, lo da por "supuesto sin comprobar"; el ensayo P-1 del 01/12 lo comprobó (precondiciones), como ensayo único y no reproducido. Si fallara, falla de forma visible (P0 SIN CONCLUSION, P6 PARADA). El README se corrige con la discrepancia 16, después de P6 y de la L6 × 3.
18. **La previa de L7 no garantiza el límite inferior de la franja (nueva, errata L7-1, 06/12/2026).** `tests/estres/lanzar.py:8625-8627` suma `MARGEN_PREVIO_FRANJA_L7_S = 300` (`:5769`) a la hora del motor también para el límite de las 13:00:00, y `t_ini` (`:6991` y `:7007`) llega unos segundos después. La unitaria de la previa (`test_parada_previa_de_la_franja`, `tests/estres/test_lanzar.py:7451-7457`, con `ejecutar_l7`, `:7430-7449`) solo cubre el límite superior (PARADA a las 16:56; sigue a las 14:00 y a las 16:54); ninguna cubre el inferior. Lo que decide es la final (`:8706-8713`), que está bien. **Se corrige DESPUÉS de P6 y de la L6 × 3**, como la 16: exigir `ahora` ≥ 13:00:00 y `ahora + 300` ≤ 17:00:00, con un caso de control en esa misma prueba (un lanzamiento a las 12:56:00 que la previa nueva rechaza y que la actual deja pasar). Hasta entonces lo cubre el operador con la lectura de la hora del motor ("Ventana de inicio del día 1").
19. **La fila de L6 del README de estrés conserva la hora vieja de P-L6 (nueva, errata L6-1, 07/12/2026).** `tests/estres/README.md`, l.199, sigue diciendo "09:00-09:30 UTC" y "día sin clase", sin la franja nueva. Está en `tests/`, así que no se toca ahora: rompería la comprobación 2 de la decisión 18 para la L6 × 3. Solo es texto: el código no comprueba la hora de L6. **Se corrige DESPUÉS de la L6 × 3**, con la 16, la 17 y la 18.

**Decisiones de Eduardo (cerradas el 01/12/2026 y el 02/12/2026).**

1. **Regla de parada: opción (A), el veredicto final sobre las medianas** (las líneas exactas `PASA  l2: PASA`, `PASA  ` + `LINEA_L3B_B_PASA` y `PASA  pico: PASA`, `:8714-8722`, con la lectura de la decisión 8). Con 2 de 3 PASA se despliega, pero la amenaza no pasa a mitigada.
   - Motivo de seguridad: es la regla A1 ya congelada, y bloquear por una repetición deja en producción el código viejo, que falla 3 de 3.
   - Motivo de QA: otro estadístico crearía un segundo oráculo.
2. **threat-model §8: en el MISMO commit de esta congelación se cambia SOLO la l.782**, a "mitigación implementada en A2 (`42cbd20`), pendiente de medir; ABIERTA hasta que se cumpla la regla Mitigada de la cuarta congelación", sin escribir "mitigada" (texto exacto en el apartado siguiente). Partir §8 (logins dentro de la empresa / personal entre empresas) y escribir "mitigada" va solo en el commit de resultados, y solo si se cumple 3 de 3 (regla Mitigada).
   - Motivo: que el informe y el threat model no se contradigan desde el push de la congelación (la l.782 de hoy dice "Mitigación propuesta, después de la entrega", y A2 ya está en el código), sin adelantar un resultado que todavía no existe.
3. **H4 de L7 adopta la regla de cobertura de M1** (O1, hecho en `f3bf89e`): `HUECO_MAXIMO_M1_S` es la constante única y compartida (`:5650`). Cambia B4, que estaba congelada; se declara como reemplazo explícito ("Qué cambia y qué no") y H4 dará SIN CONCLUSION más a menudo.
   - Motivo: el mismo estadístico para M1 y H4 (seguridad lo pidió en su dictamen 2 sobre la v1), sin una media de pocas muestras dada por la de la fase.
4. **Lectura de M1: opción (A).** Una FALLA es FALLA de H3′ y la amenaza sigue ABIERTA; M1 solo apunta a revisar el tamaño de c frente a las CPU.
   - Motivo: (B) sería un parche; por N1 (M1 sale "hallazgo" casi siempre por construcción) excusaría casi cualquier FALLA, y por N4 (180 % cerca del punto de trabajo) dependería del ruido.
5. **Commit medido: se mide `f3bf89e`, y sobre él solo commits de `docs/`** (resuelta por la tanda 4b: puerta de git de estrés y copias citadas por nombre en el mismo commit de `tests/`).
   - Motivo: cerrar N2 de seguridad y N1 de QA (estrés no atado al commit) y la discrepancia 10 en un solo commit de `tests/`, antes de congelar, para no rehacer las citas otra vez.
6. **Cobertura de M1: `HUECO_MAXIMO_M1_S = 10.0`** (`:5650`, comprobado en el código), ratificada por seguridad también para H4.
   - Motivo: `docker stats` no tiene un periodo que fije el lanzador, así que C2 (fracción de muestras esperadas) no tenía denominador; 10 s es 1/12 de la INUNDACIÓN de L2.
7. **C4: bloque mecánico en P0 y P6** (`--c4-entrada`; PARADA de P6 con sus motivos literales, P0 sin bloque = SIN CONCLUSION). Sustituye al paso manual de la v2 (v2, l.183-186).
   - Motivo: el paso manual dependía de una declaración; el bloque ata, en el mismo punto, el HEAD del VPS al local, el código de `/srv/app` al `app/` del HEAD, el ENTRYPOINT y el `Cmd` a los de HEAD, y la imagen en marcha a la de P4 (seguridad y QA, con encadenamiento a la línea API de P4). Cubre también un `git pull` sin recrear el contenedor: el HEAD del VPS sería C_último, pero el hash de `/srv/app` seguiría siendo el viejo (`tests/produccion/lanzar.py:2528-2529`).

Cerradas el 02/12/2026, sobre los dictámenes de la v3 (Eduardo, con el apoyo de los dos revisores):

8. **Lectura de la consola: opción (A)** (C1 y C2 (A) de seguridad; condiciones 1 y 3 de QA). Las líneas finales por igualdad de línea entera, la línea `=== commit:` con un commit de la cadena y el diff vacío (decisión 14; en L3b igual a `commit del repo`), las dos líneas exactas de git del `finally` y ninguna línea que empiece por `PARADA:`, `ERROR INESPERADO`, `SIN CONCLUSION anti-fuga` o `FALLA anti-fuga`; la FALLA de la limpieza no cuenta. Apartado "Lectura de la consola".
   - Motivo: leída por subcadena, una PARADA en el control final dejaba líneas que cumplían Mitigada; y la anti-fuga del texto sale después de las líneas finales. (B), exigir `RESULTADO GLOBAL: OK`, bloquearía por una FALLA de la limpieza y no serviría para L3b.
9. **Qué ejecución cuenta** (C4 de seguridad; condiciones 2 y 4 de QA): las órdenes del README sin `--repeticiones`, todas publicadas, cuenta la primera completa, una FALLA no se repite, una SIN CONCLUSION, una PARADA durante la medida o un fallo de instrumento del `finally` solo con errata con push, y una PARADA antes de la pila (sin ninguna línea que empiece por `=== arranque de la pila (`) se repite libremente. Apartado "Qué ejecución cuenta".
   - Motivo: sin regla, nada impedía relanzar hasta obtener un PASA; y el marcador `=== repeticion 1, ` propuesto al principio solo lo imprime L1 (`:2991`), así que no servía.
10. **P0 y P6 sin `head` = C_último (C si no hubo erratas, decisión 14), `sha256_lanzar` = `894193df...e2cfc1` y `porcelana_vacia` true en su `resumen.json`: SIN CONCLUSION** (C3 de seguridad). Apartado "Qué se mide".
11. **`main`** (C5 de seguridad): `git fetch origin` antes del `merge-base`; ningún commit, ni local ni a `main`, desde el paso 3 hasta el final de P6; sin regla de parada, ninguna prueba de producción. Apartado "Avance de `main`".
12. **Precondiciones nuevas** (condición 5 de QA): las dos baterías de unitarias sobre C, y la lectura de los literales en la copia de `verificacion_estres.txt` (recomendada) o el ensayo del tee con una línea no ASCII. Apartado "Precondiciones".
13. **La corrección de `tests/` de las discrepancias 16 y 17 va después de P6 y de la L6 × 3**, con una unitaria que prohíba "paso manual de P0" (condición 8 de QA).

Cerradas el 02/12/2026, sobre los dictámenes de la v3.1 (Eduardo, con el apoyo de los dos revisores):

14. **Cadena de erratas** (N1 de QA). Una errata solo toca `docs/`; nombra antes del push qué consola repite y por qué; cuenta la primera ejecución completa de esa prueba posterior a su errata y las demás consolas siguen contando; cada consola que cuenta está en la cadena y con el diff vacío fuera de `docs/`; P0 y P6, con `head` = C_último. Apartado "Cadena de erratas".
   - Motivo: con C fijo, la regla de repetición de la decisión 9 era imposible de cumplir (la errata cambia el HEAD de la consola repetida).
15. **Fichero de salida** (condición 1 de seguridad y N2 de QA): `Remove-Item` antes de cada orden, nombres numerados, copia válida solo con las cuatro condiciones, y "vale la copia" solo para diferencias en caracteres no ASCII. Apartado "Puerta de origen git de estrés".
   - Motivo: el lanzador no borra `verificacion_estres.txt` y hay salidas que no lo escriben, así que la copia podía ser de otra ejecución; y los nombres fijos pisaban la evidencia.
16. **Consola con valores sembrados: NO se publica** (N3 de QA). Se publica la declaración con la línea de S7 (`:8346`, solo nombres), el commit, la hora y la causa; la consola se conserva fuera del repo (E20, l.437). Excepción declarada a "se publican todas".
   - Motivo: S7 busca además los ids de empresa, `PATRON_CODIGO` y las formas codificadas (`:8316-8317`, `:3457`, `:8338-8340`); una redacción con los dos patrones de `literales_siembra` (`:8308-8313`) no garantiza quitar la fuga, y esa ejecución ya no cumple ninguna regla; precedente E20 (l.437).
17. **Una ejecución completa que no cumple "Lectura de la consola" por cualquier causa distinta de una FALLA final es SIN CONCLUSION**: solo se repite con errata (condición 2 de seguridad).
   - Motivo: sin esta regla, una consola con las líneas finales y una línea prohibida no tenía clase.

Cerradas el 02/12/2026, sobre los dictámenes de la v3.2 (Eduardo, con el apoyo de los dos revisores):

18. **L6 × 3, L7 medida otro día después de P6 y cualquier medida posterior a P6: la decisión 5 como literal** (`git merge-base --is-ancestor <C> <H>` con código 0 y `git diff --name-only <C> <H> -- . ':(exclude)docs/'` vacío), sin exigir que `<H>` sea antepasado de C_último, y con `<H>` en la rama con push antes de medir (decisión 19). Apartado "Medidas posteriores a P6".
   - Motivo: la v3.2 exigía la cadena también a la L6, y los commits de resultados posteriores a P6 la habrían dejado fuera; así los resultados del día 1 y de P6 se pueden commitear antes de la L6 sin forzar el calendario.
19. **Push antes de medir o de repetir**: decide la salida de `git ls-remote origin refs/heads/fix/login-argon2`, igual a `git rev-parse HEAD`, guardada justo antes de la orden de cada consola que cuenta (también las del día 1, decisión 20) en un fichero numerado junto a su tee; "posterior a su errata" es `git merge-base --is-ancestor <E> <H>`; la hora del push en GitHub es comprobación cruzada; la fecha del tee no es criterio; sin esa evidencia, SIN CONCLUSION. Apartado "Push antes de medir o de repetir".
20. **La evidencia de `ls-remote` es obligatoria también en las órdenes del día 1 desde C** (condición única de seguridad y de QA sobre la v3.3, aprobada por Eduardo el 02/12/2026). Motivo: la ascendencia no prueba el orden entre el push y la consola, la fecha del tee no es criterio y L2 y pico no imprimen hora antes de la pila; sin el fichero, "push antes de medir" no tendría evidencia en las consolas que deciden. Cuesta dos órdenes por consola. Apartado "Push antes de medir o de repetir".
   - Motivo: "push antes de repetir" no se podía comprobar desde las consolas de L2 y pico, que no imprimen ninguna hora UTC antes de arrancar la pila.

**Texto nuevo de threat-model l.782 (listo para pegar).**

Sustituye la l.782 entera de `docs/threat-model.md` (hoy: `  - **Mitigación propuesta, después de la entrega:** que el login espere a Argon2 sin ocupar un hilo de AnyIO, con su propia revisión, sus pruebas y una nueva medida de L2 y L3b. Hasta entonces el `RESULTADO GLOBAL` de L2 y L3b es NO OK, y así se entrega.`), con la misma sangría de dos espacios y en una sola línea:

```
  - **Mitigación implementada en A2 (`42cbd20`), pendiente de medir; ABIERTA hasta que se cumpla la regla Mitigada de la cuarta congelación** (`docs/informe-pruebas.md`, sección 3). Hasta entonces valen las medidas de arriba, con el `RESULTADO GLOBAL` de L2 y L3b en NO OK.
```

No toca la cabecera de la entrada (threat-model l.773, "(abierto, medido; ...)"), que sigue siendo cierta, ni ninguna otra línea. La palabra "mitigada" solo aparece como nombre de la regla.

**Trazabilidad.**

| Origen | Dónde se resuelve |
|---|---|
| Seg v2 N1 (M1 "hallazgo" por construcción) | M1 (N1); decisión 4 |
| Seg v2 N2 y QA v2 N1 (estrés sin atar al commit) | Puerta de origen git de estrés; Qué se mide; decisión 5 |
| Seg v2 N3 (a) (`git status` del VPS) | C4 (`PORCELANA_BYTES`) |
| Seg v2 N3 (b) (nada a `main` entre P0 y P6) | Avance de `main`, punto 6 |
| Seg v2 N4 (orden y no valor) | Lo que se declara; Qué se mide (`sha256_lanzar`) |
| Seg v2 N5 (relectura ~11 min antes) | Lo que se declara |
| Seg v2 N6 (`fmean`) | M1; L7 (H4) |
| Seg v2 N7 y QA v2 N3 (E17 en silencio) | Qué cambia (literales de L3b-b, `:4320-4331`) |
| QA v2 N2 (ventana del día 1) | Ventana de inicio del día 1 |
| QA v2 N4 (180 % cerca del punto de trabajo) | M1 (N4); decisión 4 |
| QA v2 N5 (rótulo "Traefik") | C4 (P0, `:2683`) |
| QA v2, citas l.16, l.151 y l.12 | Cómo se cita (erratas); L1 y R1; Qué se mide |
| QA v2, `main` contradictorio (l.14 y l.213) | Qué se mide (precondición); Avance de `main` |
| Seg y QA v2, decisiones 1 a 7 | Decisiones de Eduardo 1 a 7 (8 a 13, sobre la v3; 14 a 17, sobre la v3.1; 18 y 19, sobre la v3.2) |
| Seg v2, rama (`main` en `677104a`, avance rápido) | Avance de `main` |
| Seg v2, pregunta de las CPU del VPS | Lo que se declara |
| Tanda 4b, H-a y H-b | Puerta de origen git de estrés; Lo que se declara (residuos de QA) |
| Tanda 4b, H-c | Lo que se declara |
| Tanda 4b, H-d (acordado) | Mitigada (condición 3); Regla de parada |
| Tanda 4b, tee a `%TEMP%` en UTF-8 | Puerta de origen git de estrés (el tee) |
| Tanda 4b, PARADA de git no cuenta; línea `=== commit:` | Qué ejecución cuenta; Lectura de la consola |
| QA 4b, C-a (cableado de `comparar_head` en el `finally`) | Lectura de la consola (H-d); prueba `tests/estres/test_lanzar.py:7864-7869`, con control |
| QA 4b, C-b (mutante de `PATRON_CODIGO`) | Discrepancias, 10; prueba `tests/produccion/test_lanzar.py:1448-1453` (`{7}` por `{6}`) |
| QA 4b, C-c (tee a `$env:TEMP` en el README) | Puerta de origen git de estrés (el tee); `tests/estres/README.md`, l.54 |
| Seg v3, C1 (línea final exacta) | Mitigada (condición 2); Regla de parada; decisión 8 |
| Seg v3, C2 (anti-fuga del texto, Ctrl+C y excepciones tras las líneas finales) | Lectura de la consola (líneas prohibidas); decisión 8 |
| Seg v3, C3 (el HEAD dentro de las reglas; `resumen.json` de P0 y P6) | Lectura de la consola (commit); Qué se mide (regla de `resumen.json`); decisión 10 |
| Seg v3, C4 (qué ejecución cuenta) | Qué ejecución cuenta; decisión 9 |
| Seg v3, C5 (a), (b) y (c) (`fetch`, ningún commit, sin parada no hay producción) | Avance de `main`, pasos 3 y 6; Regla de parada; decisión 11 |
| Seg v3, C6 (ignorados fuera de `.gitignore`; `.py` ignorado junto a los lanzadores) | Lo que se declara |
| Seg v3, pregunta 3 (hora del push de C) | Avance de `main`, paso 1 |
| Seg v3, discrepancias 16, 17 y L7 | Discrepancias, 16 y 17; Ventana de inicio del día 1 |
| QA v3, 1 (literales ambiguos) | Mitigada (condición 2); Regla de parada; decisión 8 |
| QA v3, 2 (número de repeticiones) | Mitigada (condición 1); Qué ejecución cuenta (órdenes); decisión 9 |
| QA v3, 3 (anti-fuga del texto; consola con fuga; FALLA de la limpieza) | Lectura de la consola; decisión 8 |
| QA v3, 4 (fallo del instrumento, repetición; precisión de `NO OK (PARADA)`) | Qué ejecución cuenta; Mitigada (corrección de la v3); decisión 9 |
| QA v3, 5 (unitarias sobre C; tee no ASCII; P3 previa) | Precondiciones; Puerta de origen git de estrés (dónde se leen los literales); decisión 12 |
| QA v3, 6 (desfase que no publica la consola) | Ventana de inicio del día 1 (hora del motor) |
| QA v3, 7 (la ventana es de planificación; L7 otro día) | Ventana de inicio del día 1 (límites) |
| QA v3, 8 (16 y 17 con fecha) | Discrepancias, 16 y 17; decisión 13 |
| QA v3, 9 (C-a, C-b y C-c en la trazabilidad) | Esta tabla |
| QA v3, §7 (estilo: sin `####` en el informe; dictámenes fuera del repo) | Dónde va |
| Seg v3.1, 1 (copia de otra ejecución; nombres fijos) | Puerta de origen git de estrés (el tee y la copia; dónde se leen los literales); decisión 15 |
| Seg v3.1, 2 (ejecución completa con una línea prohibida) | Lectura de la consola (cualquier otro incumplimiento); Qué ejecución cuenta; decisión 17 |
| Seg v3.1, supuesto (ninguna unitaria escribe el `verificacion_estres.txt` real) | Cubierto por el `Remove-Item` de la decisión 15 |
| QA v3.1, N1 (C fijo frente a las erratas) | Qué se mide (nombres); Cadena de erratas; Lectura de la consola; Regla de parada; Avance de `main`; decisiones 10 y 14 |
| QA v3.1, N2 (copia de la ejecución anterior; lo que no pasa por `p`) | Puerta de origen git de estrés; decisión 15 |
| QA v3.1, N3 (redacción de sembrados no ejecutable) | Lectura de la consola; Qué ejecución cuenta; decisión 16 |
| QA v3.1, N4 (`no se pudo guardar resultados.json`, `:8730`) | Lectura de la consola |
| QA v3.1, recomendación (`print` en cp1252) | Lo que se declara |
| Redacción v3.2: consola de `f3bf89e` anterior a la congelación | Cadena de erratas (comprobación 1) |
| Seg v3.2, aceptación de la comprobación 1 y su límite (ascendencia no prueba el push) | Cadena de erratas (límite declarado); Push antes de medir o de repetir |
| Seg v3.2, 1 y QA v3.2, 1 (L6 y L7 posteriores a P6 frente a la cadena) | Medidas posteriores a P6; Reglas de lectura; Ventana (L7 otro día); Avance de `main`, pasos 7 y 8; decisión 18 |
| Seg v3.2, 1, cosmético (l.468, C_último) | Decisión 7 (motivo) |
| Seg v3.2, 2 y QA v3.2, 2 (push antes de repetir; "posterior a su errata") | Push antes de medir o de repetir; Cadena de erratas; Avance de `main`, paso 1; decisión 19 |
| Seg v3.2, 3 y QA v3.2, 4 (motivo de la decisión 16) | Decisión 16 (motivo) |
| QA v3.2, 3 (unitarias tras cada errata y sobre C_último antes de P0) | Precondiciones |
| QA v3.2, precisión (mismo número de líneas en copia y tee) | Puerta de origen git de estrés (la copia vale solo si) |
| QA v3.2, supuesto de stderr comprobado por lectura | Puerta de origen git de estrés (supuesto) |
| Seg v3.3, 1 y QA v3.3, 1 (`ls-remote` obligatorio también el día 1) | Push antes de medir o de repetir; decisión 20 |
| Tanda 4b, O1 (H4 con huecos, cambia B4) | Qué cambia (H4 y B4); L7; decisión 3 |
| Tanda 4b, O2 y C4 (7 líneas, motivos, P0) | C4; decisión 7 |
| Tanda 4b, `CONTROL_HASH_APP` no autentica | Lo que se declara |
| Tanda 4b, venv e imagen del proxy | Lo que se declara |
| Tanda 4b, `secrets/`, `.env`, `COMPOSE_*`, `BASE` y `spa/` | Lo que se declara |
| Tanda 4b, `docker exec` | Lo que se declara |
| Tanda 4b, skip informativo del enlace real | Lo que se declara |
| Tanda 4b, la puerta no cubre los `diag_*` | Lo que se declara |
| Tanda 4b, IP internas en la línea `CMD` | Lo que se declara |
| Tanda 4b, `ignorados_git` y `etiquetas_git` sin `-z` | Lo que se declara |
| Tanda 4b, citas por línea fuera de alcance | Lo que se declara |
| Tanda 4b, precondiciones (ensayo de C4, `--p4-control`) | Precondiciones de la campaña |
| Tanda 4b, discrepancia 10 (copias) | Discrepancias, 10 |
| Tanda 4b, fila de L7 del README | Discrepancias, 11 |
| Ensayos del 01/12 | Precondiciones de la campaña (cumplidas) |
| Comentarios de C4 desfasados en `tests/produccion/lanzar.py` | Discrepancias, 16 |
| README de producción, `compose config` sin daemon | Discrepancias, 17 |
| Errata L7-1 (seguridad y QA, 06/12/2026) | Errata L7-1; Discrepancias, 18; Franja de L7; Ventana de inicio del día 1 |
| Errata L6-1 (seguridad y QA, 07/12/2026) | Errata L6-1; P-L6; Avance de `main`, pasos 2, 7 y 8; Discrepancias, 11 y 19 |
| Decisión 2 (threat-model l.782) | Texto nuevo de threat-model l.782; Mitigada |
| v2: QA h1 a h11, seguridad h1 a h8, C1 a C15 | Igual que en la v2, en los apartados del mismo nombre; C4, sustituido por el bloque C4 |

### Errata L7-1 (06/12/2026, escrita antes de repetir L7)

Sigue la "Cadena de erratas" (decisión 14): solo toca `docs/informe-pruebas.md`, y entre `40e1b88` y su commit `git diff --name-only 40e1b88 <E> -- . ':(exclude)docs/'` sale vacío. La dictaminaron seguridad y QA (opción B: errata con la deuda declarada, sin tocar `tests/`).

- **Consola que no cuenta.** L7, orden n=1 (`canario_l7_1`, `canario_l7_1_salida.txt`, `=== commit: 40e1b8869adb5cd9971abd3e85224dea38daf9e3`), lanzada el 06/12/2026 antes de las 12:58:45 UTC (`t_ini`); la hora exacta de lanzamiento no está registrada. Las tres repeticiones dan PASA, pero el final es, literal: `SIN CONCLUSION l7: SIN CONCLUSION (franja de L7 (P-L7): empieza a las 12:58:45 UTC y termina a las 13:23:07 UTC (fuera de la franja: empezar entre las 13:00:00 y las 17:00:00 UTC y terminar antes de las 18:00:00 UTC))` (línea 149 de la copia).
- **Causa.** El literal de "Ventana de inicio del día 1" permitía lanzar L7 desde las 12:55:00. Ese literal sale de la previa (`tests/estres/lanzar.py:8625-8627`), que suma 300 s a la hora del motor, mientras que la final (`:8710`) usa el `t_ini` de la repetición 1, leído en `:7007` unos segundos después del lanzamiento. El fallo está en el literal, no en Canario ni en la final. Deuda del código: discrepancia 18.
- **Se publica** (l.848, "Se publican todas las ejecuciones") con su causa. Su PASA × 3 no se usa como indicio de nada: L7 no entra en la regla de parada ni en Mitigada.
- **Se repite.** Cuenta la primera ejecución completa posterior a E: `canario_l7_2`, o la siguiente si n=2 acaba en PARADA antes de la pila. Una sola ejecución completa cuenta, con la orden de su apartado (`python tests\estres\lanzar.py --l7 --t 0.0196`) y los pasos del tee y la copia (decisión 15).
- **Antes de la orden repetida**, en este orden: el commit de esta errata (E) y su push; la captura de la actividad en GitHub con la rama, el SHA de E y la hora; `python -m unittest tests.estres.test_lanzar` sobre E, con su resultado publicado (lee este informe); la evidencia de push de la decisión 19 en `canario_l7_<n>_push.txt` (`ls-remote` = `rev-parse HEAD` = E); y la lectura de `docker info --format "{{.SystemTime}}"` en `canario_l7_<n>_motor.txt`, con el mismo `<n>` que la orden, que tiene que estar entre las 13:00:00 y las 16:55:00 UTC (si no, no se lanza). Conviene lanzar lejos de las 16:55:00: el hueco entre la previa y `t_ini` no está medido como cota.
- **Oráculos de la consola que cuenta**, leídos en la copia:
  - `=== commit: <H>` con `git merge-base --is-ancestor <E> <H>` (código 0) y las tres comprobaciones de "Cadena de erratas";
  - la línea de la franja, por prefijo y sufijo (lleva las horas medidas): empieza por `   franja de L7 (P-L7): empieza a las ` y acaba exactamente en `(dentro de la franja: empezar entre las 13:00:00 y las 17:00:00 UTC y terminar antes de las 18:00:00 UTC)` (`evaluar_franja_l7`, `:5785-5787`; impresa en `:8711`);
  - la línea final de L7 por igualdad de línea entera: `PASA  l7: PASA` (`emitir`, `:2604-2610`, con el prefijo de `pasa`, `:553`; emitida en `:8716-8722`; un PASA no lleva motivos, `veredicto_con_validez`, `:3908`). Una línea que empiece por `FALLA l7: ` es una FALLA final y no se repite ("Qué ejecución cuenta"); una que empiece por `SIN CONCLUSION l7: ` solo se repite con otra errata;
  - las dos líneas de H-d y ninguna línea prohibida ("Lectura de la consola").
- **Una PARADA antes de la pila** (sin ninguna línea `=== arranque de la pila (`), incluida la de la previa, se repite libremente con n=3 y siguientes, cada una con su `_push.txt` y su `_motor.txt`, sin otra errata, y se publica (l.848).
- **Fuera de esta errata.** L3 y L3b-b (SIN CONCLUSION del día 1) no se nombran aquí y siguen contando como están; repetirlas necesitaría su propia errata. Las consolas del día 1 y la L6 × 3 (decisión 18) no cambian: E solo toca `docs/`.

### Errata L6-1 (07/12/2026, escrita antes de medir la L6 × 3)

Solo toca `docs/informe-pruebas.md`, y `git diff --name-only 40e1b88 <E> -- . ':(exclude)docs/'` sale vacío. No repite ninguna consola ni cambia ningún oráculo, umbral, constante o literal de L6 (J1, H5, B2 y R siguen igual). La dictaminaron seguridad y QA (los dos, CON CONDICIONES) y la decidió Eduardo.

- **Motivo.** La hora de P-L6 (09:00-09:30 UTC) no tiene motivo escrito ni en este informe ni en el plan del bloque 1 (v4, §5, l.211, revisado por QA el 07/12/2026), y no es compatible con la disponibilidad de Eduardo. La sustituye una franja de lanzamiento entre las 11:00:00 y las 16:55:00 UTC (P-L6).
- **Aritmética.** Peor caso del estimador: `estimar_total_s("l6", 3)` = 3 × 6000 + `SOBRECOSTE_CONTROLES_S` 240 = 18 240 s (`:6942-6944`, `:231`, `:4928`). 16:55:00 + 18 240 s = 21:59:00 UTC, y 16:30:00 + 18 240 s = 21:34:00 UTC. La repetición 3 empieza como tarde hacia las 20:15:00 (16:55:00 + 2 × 6000 s), antes de las 22:20:00 (00:00:00 − 6000 s), así que `espera_por_medianoche` (`:4784-4796`, llamada antes de cada repetición en `:7888`) devuelve 0. El estimador es un margen, no una cota: no cuenta la puerta de git, las comprobaciones previas ni el anti-fuga sobre los CSV (unos 1,1 GB por repetición, l.435). Referencia: la L6 del 26/11 midió unos 4351 s de fases 1 y 2 en tiempo relativo (fase 2 a los 3548,6 s y 4348 sondas de `/salud`; sección 7, Estrés, párrafo "L6, PASA en 1 de 3 repeticiones"); su duración de pared no está registrada.
- **Sin P6.** La regla de parada no se cumplió (subpunto del paso 2 de "Avance de `main`"), así que la L6 × 3 se mide sin esperar a P6 y no se lanza ninguna prueba de producción. Las discrepancias 16, 17 y 18 y la decisión 13, que dicen "después de P6 y de la L6 × 3", pasan a "después de la L6 × 3"; la 19 ya lo dice así.
- **Antes de la orden** `python tests\estres\lanzar.py --l6 --repeticiones 3`, en este orden:
  1. el commit de esta errata (E) y su push, con la captura de la actividad en GitHub (rama, SHA de E y hora);
  2. `python -m unittest tests.estres.test_lanzar` sobre E, con su resultado publicado (lee este informe);
  3. la evidencia de push de la decisión 19 en `canario_l6_<n>_push.txt` (`ls-remote` = `rev-parse HEAD` = E) y `git status --short -uall` vacío;
  4. `canario_l6_<n>_entorno.txt` con: `docker ps -a` vacío (ningún contenedor, tampoco ajeno ni parado) y `docker network ls` sin redes 10.88.x.0/28 (l.406); `docker info --format "{{.NCPU}} {{.MemTotal}}"`; los procesos que más CPU usan (`Get-Process | Sort-Object CPU -Descending | Select-Object -First 15`), sin ningún proceso de Ollama (`Get-Process ollama*` sin resultado), el RAG de otro proyecto, Autopsy ni el navegador; `powercfg /getactivescheme` y la suspensión y la hibernación con corriente en "nunca", con el cargador conectado; Windows Update en pausa y sin reinicio pendiente; y al menos 10 GB libres en C:;
  5. la lectura de `docker info --format "{{.SystemTime}}"` en `canario_l6_<n>_motor.txt`, con el mismo `<n>`, entre las 11:00:00 y las 16:55:00 UTC (si no, no se lanza).
- **Ese día**, ni L7 ni ninguna otra prueba con Docker, y ningún uso del PC hasta que acabe la consola. El mantenimiento automático y los análisis de Defender pueden dispararse con el PC inactivo: si aparecen en la ventana, se declaran.
- **Qué ejecución cuenta.** La primera ejecución completa posterior a E, con su tee y su copia (decisión 15). Una PARADA antes de la pila (sin ninguna línea `=== arranque de la pila (`) se repite libremente con n+1, cada una con su `_push.txt`, su `_entorno.txt` y su `_motor.txt`, y se publica ("Se publican todas las ejecuciones").
- **Al terminar** se publica que las tres ventanas UTC (`:8287`) acaban antes de las 22:00:00 y que ninguna cruza las 00:00 UTC. Es información y no cambia la validez: la que decide es `:8104-8106`.
- **Fuera de esta errata.** Los oráculos y las constantes de L6, las consolas del día 1 y la de L7 n=2, y `tests/estres/README.md` (discrepancia 19).

## 4. Por qué Playwright y no Selenium

| Criterio | Playwright | Selenium |
|---|---|---|
| Ya en el proyecto | Sí: imagen 1.63.0 fijada por digest y paquete con hashes en `verificar_spa.py` | No: dependencias nuevas que verificar y fijar |
| Varios motores | Chromium, Firefox y WebKit con la misma API y los navegadores dentro de la imagen fijada | Un driver por navegador. Selenium Manager los descarga al ejecutar, lo que choca con fijar versiones |
| Dos actores a la vez | Contextos aislados en el mismo navegador, cada uno con sus cookies | Una sesión de navegador por actor |
| JavaScript desactivado por contexto | Una opción del contexto | Depende del navegador y del driver |
| Interceptar la red (control de F3) | `page.route` | No en WebDriver clásico; WebDriver BiDi, según navegador |
| Esperas | Automáticas en cada acción | Explícitas, a mano |
| Diagnóstico de un fallo | Traza con capturas, DOM y red | Capturas a mano |

Selenium sigue siendo la referencia histórica y el estándar W3C (WebDriver). Aquí no aporta nada que falte y obligaría a fijar y verificar otra cadena de dependencias.

## 5. Lo que no se prueba y los límites aceptados

- Ataques volumétricos de red (T1498): los absorbe, o no, el proveedor del VPS, no la aplicación. Ninguna prueba de esta tarea demuestra que Canario "resiste un DDoS".
- El punto de rotura de producción: no se busca ni se publica.
- Conexiones lentas contra el Traefik compartido en producción.
- El login con cuentas reales en producción.
- IPv6 en producción: un atacante con un /48 tendría 65 536 contadores /64. Se anota si producción atiende por IPv6.
- Accesibilidad automática y móvil. La integración continua sí existe desde la Actividad 2: ver el README, "Qué se automatiza".
- Los fallos esperados de WebKit, con su motivo, si los hay.

## 6. Evidencia

- Informe HTML de pytest de la ejecución limpia final.
- Exportado HTML del panel de k6 de cada prueba de estrés.
- Salidas de las pruebas de producción.
- GIF de 10 a 15 s con el circuito en dos navegadores y vídeo de 2 a 3 minutos.
- Los dos commits de congelación con su push, y el tag de Git de la versión entregada.

No se publican trazas de Playwright, HAR ni scripts con producción como destino por defecto.

## 7. Resultados (del 23 al 26/11/2026)

Esta sección se añade después de medir. No toca nada de lo anterior: los criterios siguen siendo los congelados, con sus erratas. Las pruebas de estrés usan `--t 0.0196` y la segunda congelación (`d1432c1`). Cada cifra está contada en la salida guardada de su ejecución, salvo el máximo deslizante de L3 (ver abajo). Commits medidos: L1 × 3 en `0a04158`, L3b en `c7791e6`, y L4 y los funcionales finales en `5e23535` (la consola de estos dos no imprime el commit; es el `HEAD` en el que se lanzaron, con el árbol limpio). L2 y L3, del 24/11, no dejaron el commit en lo que se guardó: la consola de L2 no lo imprime y la de L3 no se conservó.

**Referencias de E15 al threat model.** E15 cita `docs/threat-model.md` §8 por líneas que se han movido al crecer el documento: "l.693" es hoy la entrada "El límite es por cliente, no global" (l.705), y "l.760-764" es hoy "Agotar los hilos de la API con logins" (l.773-782). El texto de E15 no se toca.

### Funcionales

Ejecución limpia final del 25/11, sobre el commit `5e23535`: `RESULTADO GLOBAL: OK`. Chromium pasa 3 de 3 (F1, F2 y F3), Firefox 3 de 3 y WebKit 2 de 2 (F2 y F3; F1 se deselecciona por diseño, sin `skip`). Pasan también el control de que ningún secreto de la ejecución aparece en los informes publicables y el de que el repositorio no ha cambiado.

### Estrés

| Prueba | Resultado | Lo que dice |
|---|---|---|
| L1 × 3 (23/11, `0a04158`) | OK | Codos estables en las 3 repeticiones: `login_email` en 0,75 × 2/t (76,53/s), `login_empresa` en 1,0 × 2/t y seguimiento en 400/s. Denuncia solo tiene codo (200/s) en la repetición 2. H1, REFUTADA en las 3: el codo cae en 0,75 × 2/t, fuera de 1,0 o 1,25 (E2); `hashes_saturados` en el codo: 1, 0 y 0, así que en la repetición 1 la refutación se apoya solo en dónde cae el codo. H2 de seguimiento, REFUTADA en las 3 (primera señal `limitador_no_disponible`). H2 de denuncia, REFUTADA en la repetición 2 y NO EVALUABLE en la 1 y la 3. La puerta de memoria R1, en PASA (peor caso de 140 693 504 B frente a 167 772 160 B) |
| L1 × 1 (24/11, diagnóstica) | OK | Solo para H7 y con la imagen de PostgreSQL 18.7: no sustituye a la L1 × 3. `recrear_api`, de 7,8 a 8,1 s |
| H7 | SIN CONCLUSION | Ver abajo |
| L2 | FALLA (NO OK) | B1 FALLA en las tres víctimas. Cifras y mecanismo en threat-model §8 |
| L3 | SIN CONCLUSION en las 3 repeticiones | Ver abajo |
| L3b-a | PASA en las 3 | El ataque repartido no recibe ningún 429 |
| L3b-b | FALLA en las 3 (NO OK) | La salida la da como esperada por el diseño (E15): la misma amenaza que L2, con los límites de producción |
| L4 (25/11, `5e23535`) | OK | F3 PASA en las 3 repeticiones. Recuperación en 4, 5 y 5 s (mediana 5, frente a menos de 60): H6 se cumple. Sin muertes ni reinicios, con el humo previo y el posterior correctos en las 3 |
| L5 × 3 (25/11, `481397c`) | OK | PASA en las 3 repeticiones: las 10 primeras denuncias dan 201 y la 11.ª, 429 con `Retry-After` de 3599, 3537 y 3478 s. Es el coste asumido de `docs/threat-model.md` §8. Sin muertes ni reinicios. La 12.ª denuncia, desde otra IP, da 201 (información, en la consola). La primera ejecución, sobre `dc7a4c1`, no se publica (E20) |
| L6 × 1 (26/11, `4ec7d90`, el código de `481397c`) | PASA, NO OK GLOBAL por J1 | Ver abajo |
| L7 | No medida | Fuera de esta entrega (tercera congelación): su franja ya pasó |
| D2 (26/11, `52d0fce`) | A2 (fila 4), OK | Diagnóstico de la sección 3, no una prueba de la matriz. Ver abajo |

**H7, SIN CONCLUSION por el paso 3 del criterio (escrito el 23/11, antes de medir).** El paso 1 no decide: los campos de validez están a 0, `arranques_redis_vistos` es 1 y no hay nada dentro de la ventana de arranque. El paso 2 tampoco: `limitador_permiso` es 0 y no hay ninguna línea `murio redis`. En el paso 3 solo cuenta un escalón, seguimiento e6, con N = 7, por debajo de los 20 que pide la muestra mínima. El criterio para en ese paso.

**L3, SIN CONCLUSION en las 3 repeticiones (C1).** 0 FALLA, 0 muertes y 0 reinicios. De 1000 pares IP-ventana, 1, 1 y 2 pares solo pasan de 60 si se cuentan las peticiones ambiguas. El máximo de aceptadas por IP en un tramo deslizante de 60 s (información, no oráculo) no está en la salida guardada, porque la consola de L3 no se conservó. Se recalculó el 25/11, sin volver a medir, a partir de los `k6.csv` conservados, con un script aparte que reproduce `maximo_deslizante` de `tests/estres/lanzar.py` sin importarlo: 61, 62 y 61 por repetición, frente a los 120 que se esperan como mucho. Recalcularlo no reinterpreta C1. Tratar las ambiguas de otra forma solo se puede hacer después de la entrega, con revisión y antes de volver a medir, nunca a la vista de este resultado.

**L3b.** Además de lo que recoge el threat model (§8):
- En la repetición 1, las víctimas tuvieron 41 descartes con el aviso `Insufficient VUs` cada una (0 en las repeticiones 2 y 3), que salen en los motivos de la mediana.
- El ataque de la repetición 1 tuvo 481 errores con estado 0 (plazo de 15 s agotado, `error_code` 1050) y 4 líneas `EVENTO` sin su 503 (H14, información).
- La limpieza y el `git status` dan PASA.

**L4 del 24/11, inválida.** El "FALLA" lo produjeron dos fallos del lanzador, no Canario:
- el humo no traía el nombre de cada check en el CSV;
- un contenedor de la imagen de la API, con un id que no era el de la API real, se contó como una muerte de Canario: era el servidor de la sonda de descartes, que hereda de la imagen las etiquetas de compose.

Sin la muerte, esa ejecución habría dado `SIN CONCLUSION`. La corrección (commit `5e23535`, con el visto bueno de dos revisores en cada vuelta y 350 pruebas del lanzador en verde) añade el check al CSV, clasifica la sonda como clase propia y guarda los eventos de Docker de cada repetición. Antes de repetir se comprobó que `docker events` da el nombre del contenedor sin barra inicial, que es el literal del que depende el control C5.

**L4 del 25/11, válida.** Además del veredicto, se comprobó en la salida cada condición de validez del arreglo: la cabecera del CSV lleva la columna del check; hay 8 checks con nombre en cada repetición (4 del humo previo y 4 del posterior) y 0 filas ilegibles; "control C5: PASA" en la repetición 1, con la sonda clasificada como sonda; el humo previo termina unos 9,9 s antes de la carga; el control de la BASE se cumple en el 100 % de sus ventanas; y no muere ningún servicio de Canario durante la prueba (los 4 cierres de las repeticiones 2 y 3 son los contenedores de la repetición anterior, con otros ids y antes del primer arranque). Cifras de la repetición 1: p95 de la BASE de 28 ms en denuncia, 10 ms en seguimiento, 7 ms en `GET /web/seguimiento` y 29 ms en login; durante el PICO, de unos 3,8 s (4,4 s en login), con entre un 1,9 y un 2,6 % de 503 y descartes que solo se informan (E14); en la RECUPERACIÓN, de 30, 11, 9 y 30 ms.

**L6, PASA en 1 de 3 repeticiones.** La salida da `NO OK GLOBAL`, como estaba congelado: J1 exige 3 repeticiones para la evidencia completa. Pasan todos los controles: los del arranque, los dos controles positivos de memoria (inicial y final), los tres de configuración, el anti-fuga y la limpieza. Además, no muere ni se reinicia ningún servicio. La CPU máxima de k6 es del 70 % (umbral del 320 %). El relleno hizo 531 732 peticiones (529 330 × 422 y 2402 × 503) y llenó los 64 MiB de Redis con 529 330 claves, unos 126,8 B por clave. La primera línea OOM, `EVENTO limitador_no_disponible: OutOfMemoryError causa=otra espera=<0.25`, aparece a los 3528,6 s del inicio, y el relleno se para por `RELLENO_PARADO` (F1 − T_RP = 0,758 s). La conciliación da 2440 líneas OOM: C1, 2108, todas con su 503; C2, 303, con 1 sin pareja (solo se publica); C3, 303; C4a, C4b y C4c, 0; C5, 29, todas con su 503. Ninguna línea queda sin pareja en C1 ni en C5. El tráfico legítimo recibe 503 con `Retry-After: 5`: 8 en la fase 1 (con 1795 × 404) y 29 en la fase 2 (con 343 × 404). Con Redis lleno, el limitador cierra en vez de dejar pasar sin contar, y el cliente recibe un 503 con reintento, nunca un 500. `salud_l6` (información): `/salud` da 200 en las 4348 sondas, con un hueco de 3,2 s entre fases. H5 (información, no cambia `l6`): `SIN CONCLUSION`, porque la fase 2 empezó a los 3548,6 s, después del plazo de 3478 s, y la vigilancia llegó tarde. El llenado sí ocurrió antes de los 3600 s. Salida: `canario_estres_salida_qy9dpqs_`.

**D2, A2 (fila 4 de la tabla).** Diagnóstico de la sección 3 ("D2: dónde espera el login"), ejecutado el 26/11/2026. Fuente: la consola de D2 (copia del tee); la carpeta de salida no se conservó. Nada de lo que sigue sale de `resultados.json`: las l.66 y l.71 de la consola nombran ese fichero y la carpeta `canario_estres_salida_crkzyuex`, que ya no existen. La consola no imprime el commit ni la orden lanzada: que se midió sobre `52d0fce` con `python tests\estres\lanzar.py --d2 --t 0.0196` se cita de la nota de engram #3557 (escrita el 26/11, después de comprobar el tee) y del commit de D2 (`52d0fce`). La imagen de la API sí está en la consola (l.12): `sha256:7c688bd73aa99e4a4e3e51b786055c410706975d060e83e9bd7956462a834896`.
- Controles: los 9 en PASA (`limitador_41`, `pool_5_mas_1`, `pg_sleep_bd_activa`, `ejecutor_lento_argon2`, `semaforo`, `retraso_bucle`, `cpu_hilo`, `centinela` y `booleano_proxy`), con 920 líneas `DIAG2` y 0 ilegibles. Ventana válida de 12:05:41 a 12:07:06 UTC, con 170 muestras de 170 y 0 perdidas. λ, el middleware y k6 cuentan 5948, 5950 y 5944 en la ventana, dentro de ±1 %. Los controles positivos de memoria inicial y final, el anti-fuga, la limpieza y el `git status` dan PASA.
- Reproducción: la consola da `repeticion 1, l2: FALLA` (l.48), con las tres víctimas fuera del SLO en la INUNDACIÓN. Esa FALLA es la reproducción que D2 exige, no un fallo de D2: p95 de 11 862 ms en denuncia (SLO de 1000 ms), 11 833 ms en seguimiento (500 ms) y 11 835 ms en `web_seguimiento` (300 ms), 0 × 429 y el booleano de proxy en False (l.62). Por eso no deja SIN CONCLUSION, y la ejecución termina con `RESULTADO GLOBAL: OK` (l.72), como fija la sección 3 para un diagnóstico válido.
- Filas 1 a 3, no se cumplen: ningún control falla y no se pierde ninguna muestra; el p95 del retraso del bucle es de 0,009 s (fila 2, 1 s); la mediana de la CPU del proceso es de 1,72, por debajo del 1,8 de la fila 3, y la del hilo principal, de 0,16 (umbral 0,9).
- Fila 4, se cumple: 40 hilos prestados en 170 de 170 muestras, W_AnyIO de 10,00 s (λ de 70,4/s y una mediana de 704 peticiones en espera en el limitador), mediana de `requests_waiting` de 0 y fracción semáforo + Argon2 de 0,975 (la del pool, 0,0).

El login espera en los hilos de AnyIO, ocupados por el semáforo de los hashes y Argon2, no en el pool de la base de datos ni en el bucle de eventos. Es lo que llevó al mamparo global del login (A2).

### Producción

Producción en `e2bd349` con PostgreSQL 18.7, desplegada el 25/11/2026 a las 18:49 UTC. Cada prueba guarda el commit desde el que se lanzó (`head` de `resumen.json`): `e2bd349` de P0 a P5 y `4ec7d90` en P6, con el `git status` vacío. Ninguna prueba crea datos ni busca el punto de rotura.

| Prueba (25/11, UTC) | Resultado | Lo que dice |
|---|---|---|
| P0 (19:03) | OK | Las dos redes salen por IP públicas distintas, `/salud` da 200 literal y el desfase con el `Date` de Caddy está en [-0,222; -0,042] s al empezar y en [-0,178; -0,001] s al terminar. Traefik v3.6.25 sin `rateLimit` ni `forwardedHeaders`, `canario.yml` igual al del repositorio y el panel 8080 sin publicar (revisión del autor) |
| P4 (19:10) | PASA | La línea `LIMITES` del arranque es igual al literal |
| P3 (19:12) | PASA | 413 literal de Caddy, sin `Via`, en 0,045 s |
| P1 (19:13) | PASA | El limitador separa por la IP real: en la ventana en la que A recibe 429, B recibe 5 × 404 |
| P1b (19:14) | PASA | Control: 60 × 404 y 10 × 429 sin `X-Forwarded-For`. De la 61.ª a la 70.ª, con `X-Forwarded-For` distintos, todas 429: A no puede inventarse IP |
| P2 (19:18) | PASA | 10 × 422 y la 11.ª, 429 con `Retry-After` de 2475 s |
| Q-12 (19:31) | PASA | Ningún evento `limitador_no_disponible` durante P3, P1, P1b y P2 |
| P5 (19:32) | PASA | Línea base desde B: 300 respuestas, 0 errores, p50 de 428,0 ms, p95 de 634,4 ms y máximo de 961,7 ms. Son las cifras congeladas en `5bd462a` |
| P6 (22:03) | SIN CONCLUSION (NO OK) | Ver abajo |
| Q-12 de P6 (22:20) | PASA | Ningún evento `limitador_no_disponible` durante P6 |

**P6, SIN CONCLUSION.** Lo que funcionó: B, 60 respuestas de 60 (58 × 404 y 2 ambiguas, también 404) con p50 de 401 ms frente al umbral congelado de 856 ms; las 5 vecinas, 1295 sondas, todas 200; sin descartes y con el control de retraso correcto. A lanzó 1785 peticiones: 1665 × 429 y 120 × 404, y la guarda D10 omitió 45 llegadas. Lo que decide el veredicto: 2 de las aceptadas (404) de A son ambiguas, porque su intervalo cruza una frontera de minuto, y 1 par de ventanas solo pasa de 60 si se cuentan. La regla congelada dice `SIN CONCLUSION`, y así se publica. El máximo deslizante de A, 115, es información (la guarda evita a propósito el caso de 120 de l.100). No se repite P6 sin una regla nueva: la causa de las ambiguas está sin verificar (la hipótesis es que D10 usa el desfase inicial y el rango se ensanchó durante la prueba), y su arreglo, con pruebas y una congelación nueva, va después de la entrega, igual que el criterio de las ambiguas de L3, con el que está relacionado.

**Lo que no se publica.** La sal y el fichero de las vecinas, y las salidas privadas del modo manual (P4, Q-12 y la relectura), se quedan fuera del repositorio; quien evalúe puede pedírselos al autor para recalcular el HMAC.

### Severidad del hallazgo

El hallazgo de L2 y L3b, "Agotar los hilos de la API con logins", queda en `docs/threat-model.md` §8 con severidad OWASP **ALTA**, en estado ABIERTO, como manda la sección 3. Se aplica E13: no hay información de negocio, así que se usa el impacto técnico. Los factores y la revisión están en esa entrada.

## 8. Resultados del bloque 1 (del 04 al 07/12/2026)

Esta sección se añade después de medir. No toca nada de lo anterior: los criterios son los de la cuarta congelación, con las erratas L7-1 y L6-1. Cada cifra está contada en la copia de su consola (`canario_<x>_salida.txt`) y se cita con su línea ("l2 l.150" es la línea 150 de la copia de `canario_l2_1`); las que no salen de una copia dicen de dónde salen. Commits medidos: `40e1b88` (día 1, el 04/12, y L7 n=1), `525f1f8` (L7 n=2) y `11d8ab3` (L6 × 3). Las copias, los tees convertidos y la evidencia de push están en `docs/consolas-bloque1/` (apartado "Evidencia del bloque 1", abajo).

| Prueba | Resultado | Commit | Consola | Lo que dice |
|---|---|---|---|---|
| L2 (04/12) | FALLA (NO OK) | `40e1b88` | `canario_l2_1` | Repeticiones PASA, FALLA y FALLA (l2 l.150-152); final `FALLA l2: FALLA` (l2 l.158). Ver "L2" |
| L4 pico (04/12) | PASA | `40e1b88` | `canario_pico_1` | PASA en las 3 repeticiones (pico l.128-130) y `PASA  pico: PASA` (pico l.132); recuperación en 2, 2 y 3 s, mediana 2 (pico l.131). Información: en el PICO de la repetición 3, 503 en las víctimas: 460 de 1502 en denuncia, 424 de 1503 en seguimiento y 387 de 1501 en `web_seguimiento` (pico l.103, 106 y 109) |
| L3 (04/12) | SIN CONCLUSION | `40e1b88` | `canario_l3_1` | SIN CONCLUSION, SIN CONCLUSION y PASA (l3 l.118-120), final en l3 l.121: en las repeticiones 1 y 2, 1 y 2 pares solo pasan de 60 contando peticiones ambiguas (l3 l.37 y 67). Máximo deslizante (información): 62, 61 y 68 (l3 l.40, 70 y 101) |
| L3b-a (04/12) | PASA | `40e1b88` | `canario_l3b_1` | 0 respuestas 429 en 3402 pares en las 3 repeticiones (l3b l.39, 86 y 133); `PASA  l3b-a: PASA` (l3b l.179) |
| L3b-b (04/12) | SIN CONCLUSION | `40e1b88` | `canario_l3b_1` | Final en l3b l.180. Ver "L3b-b" |
| L7 n=1 (06/12) | SIN CONCLUSION; no cuenta | `40e1b88` | `canario_l7_1` | Empieza a las 12:58:45 UTC, fuera de la franja (l7_1 l.140; final en l7_1 l.149). Ya publicada en la errata L7-1 |
| L7 n=2 (06/12) | PASA | `525f1f8` | `canario_l7_2` | Franja de 13:38:17 a 14:02:07 UTC, dentro (l7_2 l.140); 18368 respuestas 200 de `/salud` en cada repetición, con un mínimo de 17449 (l7_2 l.45, 83 y 121); `PASA  l7: PASA` (l7_2 l.149). H4 (información): NO EVALUADA, 18 % (l7_2 l.148) |
| L6 × 3 (07/12) | PASA, con las precondiciones de l.1190 y l.1192 incumplidas | `11d8ab3` | `canario_l6_1` | `PASA  l6: PASA (3 de 3 repeticiones, J1)` (l6 l.116). Ver "L6 × 3" |
| P0, P4, C4 y P6 | No medidas | - | - | La regla de parada no se cumple (l.906 y l.939) |

**L2, FALLA de H3′ (decisión 4, l.1027).** Las medianas de los p95 de las víctimas, 293, 263 y 249 ms (l2 l.154-156), están POR DEBAJO de sus SLO de 1000, 500 y 300 ms (l.606). La FALLA viene de la degradación de B1 (l.605), con las bases de l2 l.154-156: en denuncia, 293 > max(2 × 28, 28 + 100) = 128; en seguimiento, 263 > max(2 × 17, 17 + 100) = 117; en `web_seguimiento`, 249 > max(2 × 13, 13 + 100) = 113. Además, denuncia y `web_seguimiento` tienen la mediana de errores en 1,00 % (l2 l.154 y 156), que no es "menos del 1 %" (l.607). B2 se cumple en las 3 repeticiones (l2 l.40, 81 y 122). M1: "sin hallazgo de CPU", mediana del 140 % (l2 l.157). Sonda del login de B (información): 11 de 72 admitidas, 0,15, frente a c/λ = 0,43 (l2 l.153). Señales del log en la carga: ningún `limitador_no_disponible` en la repetición 1 (l2 l.45); 155 en la 2, con `ConnectionError` 118 y `TimeoutError` 37 (l2 l.86); 299 en la 3, con `TimeoutError` 14 y `ConnectionError` 285 (l2 l.127). H14 de hash (información): "NO CUADRA" en la repetición 2 (l2 l.93). Es una FALLA final y no se repite (l.851). El recálculo de esas señales está en "Recálculo declarado".

**L3, SIN CONCLUSION.** Respuestas 503 de k6 en seguimiento: `503: 78` en la repetición 1 (l3 l.39), ninguna en la 2 (l3 l.69 no la trae) y `503: 663` en la 3 (l3 l.100). Señales del log: `limitador_no_disponible=78 {'ConnectionError': 78}` (l3 l.41), "ninguna" en la 2 (l3 l.71) y `limitador_no_disponible=663 {'ConnectionError': 663}` (l3 l.102). No se atribuye causa. La SIN CONCLUSION de la repetición 2 se da sin ningún 503.

**L3b-b, SIN CONCLUSION.** La repetición 1 no es válida porque la BASE de denuncia no cumple el SLO: p95 de 1166 ms y p99 de 1805 ms (l3b l.41), frente a 1000 ms (l3b l.62 y final en l3b l.180). En esa misma BASE, seguimiento da un p95 de 159 ms y un p99 de 811 ms (l3b l.44), frente a su SLO de 500 ms (l.606). Las repeticiones 2 y 3 dan PASA (l3b l.109 y 156) y las medianas de las víctimas, PASA (l3b l.175-177): eso NO es un PASA de L3b-b, porque el final es SIN CONCLUSION y "No dan PASA" incluye SIN CONCLUSION (l.905). M1: SIN CONCLUSION, 163 % (l3b l.178).

**L3 y L3b-b no se repiten en este bloque.** Una SIN CONCLUSION solo se repite con una errata con push (l.852). La errata L7-1 las deja "como están", y repetirlas necesitaría su propia errata (l.1177). No hay ninguna.

**L6 × 3, PASA con las precondiciones de l.1190 y l.1192 incumplidas.** Es un INCUMPLIMIENTO de las precondiciones, no una interferencia. Cifras: `repeticion N, l6: PASA` en las 3 (l6 l.104, 108 y 112); H5 (información) CONFIRMADA, con R = 3614,2, 3606,9 y 3609,9 s (l6 l.106, 110 y 114); `/salud` da 200 en 4349 de 4349 sondas en cada repetición (l6 l.105, 109 y 113); ventanas UTC de 16:11:02 a 17:23:34, de 17:26:02 a 18:38:35 y de 18:41:02 a 19:53:34 (l6 l.107, 111 y 115). Las tres acaban antes de las 22:00:00 y ninguna cruza las 00:00 UTC, como pide l.1194. Lo incumplido, con su prueba:
- El navegador: un proceso `chrome` en la lista de procesos de `canario_l6_1_entorno.txt` (línea 25 de ese fichero, 36,94 s de CPU acumulada). Prueba que estaba abierto, no que trabajara.
- Greenshot abierto, declarado (línea 65 de ese fichero; también en la lista de procesos, línea 26).
- Uso del PC durante la ejecución, confirmado por Eduardo: hubo sesiones de Claude Code registradas en los logs locales (marcas de tiempo, sin leer su contenido) entre las 16:13:11 y las 19:41:39 UTC del 07/12, en las tres repeticiones (ventanas de las l.107, 111 y 115). Una de ellas es la sesión de este proyecto, usada para seguir el avance de la consola.
- Límites de la evidencia: la lista son los 15 procesos con más CPU acumulada (línea 13 de ese fichero), así que no prueba que no hubiera Autopsy ni el RAG de otro proyecto. El cargador conectado y Windows Update en pausa solo están declarados (línea 65); "sin reinicio pendiente" no consta. Ollama: `ollama: 0 procesos` (línea 32).

La congelación no fija qué pasa si una precondición no se cumple (l.1190-1192), y reclasificar a la vista del resultado está prohibido: el veredicto se publica tal cual, con el incumplimiento. **Lección:** cada precondición tiene que decir qué pasa si no se cumple. La errata que lo arregla y la repetición de la L6 × 3 van después de la entrega del CI; no se redactan en este bloque.

`canario_l6_1_entorno.txt` no se publica, porque trae otros proyectos y el software instalado (sha256 `16b81e22062dbc61ccb26ff56272716d75b8e4be8286f9ae87f872841e5dde64`). Extracto transcrito de lo que comprueba l.1190, por línea de ese fichero decodificado de UTF-16: línea 1, la cabecera de `docker ps -a` sin filas; líneas 3 a 10, 8 redes, ninguna con el prefijo de Canario (nombres omitidos); línea 11, `16 8229421056` (NCPU 16 y MemTotal 8 229 421 056 B); línea 32, `ollama: 0 procesos`; líneas 43 y 55, suspensión e hibernación en corriente alterna a `0x00000000`; línea 61, 100,85 GB libres en C:; línea 64, `git status:` sin salida; línea 65, la línea "Declarado". Se transcribe y no se copia porque algunas líneas traen caracteres mal decodificados (`powercfg` en cp850).

**Redes 10.88 de la L6.** FALTA la prueba directa de "ninguna red 10.88.x.0/28" (l.406): `docker network ls` no muestra subredes. Prueba indirecta, declarada: `tests/estres/lanzar.py:156` fija `SUBREDES = ("10.88.0.0/28", "10.88.1.0/28", "10.88.2.0/28", "10.88.4.0/28")`; `comprobaciones_previas` llama a `subredes_ocupadas` (`:600-609`, que inspecciona el `Subnet` de cada red) y da `PARADA: las subredes ...` (`:1525-1529`) si alguna está ocupada. La consola de L6 no tiene ninguna línea `PARADA:` y llega a `=== arranque de la pila` con `-> codigo 0` (l6 l.8-9, 43-44 y 69-70). Cubre las subredes de Canario al arrancar, no cualquier 10.88.x.

**Regla de parada y producción.** Fallan la condición 1 (L2, `FALLA l2: FALLA`, l2 l.158) y la 2 (L3b-b en SIN CONCLUSION, l3b l.180; "No dan PASA" incluye SIN CONCLUSION, l.905); la 3 se cumple (`PASA  pico: PASA`, pico l.132). La errata L6-1 (l.938) solo nombra L2; esta sección nombra las dos. Tampoco se cumple la regla Mitigada (condición 1 de l.635). No hay avance de `main`, ni despliegue, ni P0, P4, C4 ni P6: `git ls-remote origin refs/heads/main` da `677104a08fc42b5ac1d9d1cd9fd9a0eb1b78acf7` el 08/12/2026. Sin P6 no tienen aplicación `verificar-congelacion` (l.966) ni la P3 previa (l.967): no se ejecutaron por eso. Las discrepancias 16 a 19 quedan desbloqueadas tras la L6 × 3 (l.1185), pero no se tocan en este bloque.

**Recálculo declarado (precedente: el máximo deslizante de L3 en la sección 7).** Sin volver a medir, se contaron con un script de solo lectura las líneas `EVENTO limitador_no_disponible` del `log_api.txt` de cada repetición de L2, en la carpeta de salida `canario_estres_salida_lai61g7a` (fuera del repo), y el literal `causa=` que la aplicación imprime en cada una. sha256 de los ficheros: repetición 1, `3e80366269bc4a23212c27168f8c57cb97f1bd94287a387d3f2982d491990a4c`; repetición 2, `07e3600c2b2099ad1b882df8647b8c83619c4d713befd57ae19992986bb6618f`; repetición 3, `ef72adef0bdb226a743e76c4b58cf906fdc24a5b3d008b310590f8810a787cd7`. El recuento cubre la repetición entera, mientras que la consola dice "en la carga" (l2 l.86 y l.127); aquí coinciden: 0, 155 y 299. Los 454 eventos (155 + 299) y los 51 `TimeoutError` (37 + 14) ya salen de la consola. El recálculo solo añade el literal `causa=pool_agotado`: 0 en la repetición 1, 118 de 155 en la 2 y 285 de 299 en la 3, 403 en total, todos en líneas `ConnectionError`; las `TimeoutError` llevan `causa=plazo` (37 y 14). `causa=pool_agotado` es el texto que imprime la aplicación en el log, no la causa de la FALLA, que no se atribuye. Los dictámenes H7-L2 no entran.

**Interferencias.** Se citan por su artefacto original; donde solo hay una nota del autor (engram), se dice.
- L3, repetición 3, Autopsy. Copia conservada fuera del repo de `solr.log.3` (el `solr.log` de Autopsy ya había rotado; sha256 `8099cb355afad0261846a3aad06548935f7ea7de6bc198d69ba126b52f3faef2`, igual al del original): línea 1, `2026-12-04 13:19:21.523` (arranque), y línea 98, la última, `2026-12-04 13:31:08.000` (`ShutdownMonitor`, parada). El log no marca la zona horaria. Apoyo declarado para leerla como UTC: la hora de modificación del fichero, 14:31:08 +0100 (13:31:08 UTC), coincide con su última línea; las dos vienen del reloj del PC. La carga de la repetición 3 empieza a las 13:19:00 UTC (l3 l.93).
- L3b-b, repetición 1, RAG de otro proyecto. Ficheros de otro proyecto modificados a las 13:39:13 UTC, dentro de la BASE (la carga empieza a las 13:40:00, l3b l.34; la BASE, de 13:37:30 a 13:39:30, sale del código, no de la consola). La hora no se ha vuelto a comprobar en esta redacción: fuente, nota del autor #4142. Correlación, no causa.
- L2, repetición 3. Órdenes ligeras de Claude hacia las 11:47:20 UTC, en la calibración o la BASE; la repetición 2 ya había fallado. Fuente: nota del autor #4090, sin artefacto original localizado.
- L3b, repetición 1, carga. Dos `mem_save` de Claude a las 13:41:50 y las 13:42:21 UTC. Fuente: nota del autor #4107 (su hora de creación en engram es 14:42:21 hora local, 13:42:21 UTC).
- La L6 no va aquí: es un incumplimiento (párrafo "L6 × 3").

**Ejecuciones que no cuentan** (decisión 9). Solo `canario_l7_1`, ya publicada con su causa en la errata L7-1. En `%TEMP%` no hay ninguna consola de PARADA antes de la pila ni otra numeración. Hay 7 carpetas `canario_estres_salida_*` con fecha del 04 al 07/12, y cada una la nombra exactamente una de las 7 consolas publicadas. Límite: una PARADA de argumentos, de la puerta de git o de `comprobaciones_previas` (`tests/estres/lanzar.py:8866-8918`) ocurre antes de crear la carpeta de salida (`:8929`) y no deja rastro; las de `ejecutar_modo` sí dejarían carpeta, y no hay ninguna más. El autor no recuerda si hubo alguna de las primeras, así que la ausencia de otras ejecuciones se apoya en esos ficheros, no en una confirmación.

**Estado de la amenaza.** "Agotar los hilos de la API con logins" sigue ABIERTA, con severidad ALTA. No se ha vuelto a puntuar con A2, y se declara: los factores son anteriores a A2. Los factores están en threat-model l.781 (la l.780 es "Qué queda en el log"). La repuntuación va a /amenazas, fuera de este bloque. El texto de threat-model l.782 pasa de "pendiente de medir" a lo medido.

**Precondiciones ejecutadas.** Unitarias sobre C, el 02/12/2026: `unitarias_estres_C_tee.txt`, `Ran 601 tests` y `OK` (líneas 17 y 19); `unitarias_produccion_C_tee.txt`, `Ran 154 tests` y `OK (skipped=1)` (líneas 293 y 295); `unitarias_b1_C_tee.txt`, `Ran 23 tests` y `OK` (líneas 10 y 12). Sobre E de L7-1, el 06/12: `test_lanzar_525f1f8_tee.txt`, `Ran 553 tests` y `OK` (líneas 17 y 19). Sobre E de L6-1, el 07/12: `canario_l6_unitarias_tee.txt`, `Ran 553 tests` y `OK` (líneas 16 y 18). Ningún tee registra el HEAD sobre el que se ejecutó: se declara.

**Commits medidos y push.** Las horas son la fecha de autor de git, que sale del reloj del PC, no la hora del push: C `40e1b88`, 02/12/2026 11:58:51 UTC; E de L7-1 `525f1f8`, 06/12/2026 13:34:47 UTC; E de L6-1 `11d8ab3`, 07/12/2026 13:12:55 UTC. El push lo prueba el `ls-remote` de cada `_push.txt` (decisión 19), con `ls-remote` = `rev-parse` = H: `40e1b88` en `l2_1`, `pico_1`, `l3_1`, `l3b_1` y `l7_1`; `525f1f8` en `l7_2`; `11d8ab3` en `l6_1`. Hora del motor: `2026-12-06T13:37:48.982060493Z` en `canario_l7_2_motor.txt` y `2026-12-07T16:07:22.334963795Z` en `canario_l6_1_motor.txt`; `l7_1` no tiene `_motor` (l.1166). Las capturas de GitHub no se suben al repo; la de E de L7-1 no está confirmada: FALTA.

**Cadena.** C_último es `525f1f8` (l.555). Para H = `40e1b88` y H = `525f1f8`: `git merge-base --is-ancestor 40e1b88 H` y `git merge-base --is-ancestor H 525f1f8` dan código 0, y `git diff --name-only H 525f1f8 -- . ':(exclude)docs/'` sale vacío. Decisión 18 (L6): `git merge-base --is-ancestor 40e1b88 11d8ab3` da código 0 y `git diff --name-only 40e1b88 11d8ab3 -- . ':(exclude)docs/'` sale vacío. Comprobado el 08/12/2026.

**Evidencia del bloque 1** (`docs/consolas-bloque1/`). Por cada consola, la copia (`canario_<x>_salida.txt`) y el tee convertido (`canario_<x>_utf8.txt`), los dos (decisión 15, l.823). Son idénticos byte a byte, UTF-8 sin BOM, con LF y sin ningún carácter no ASCII, y se publican tal cual. La primera línea es `=== commit: <H>` y la última empieza por `RESULTADO GLOBAL:` (l2 l.166, pico l.140, l3 l.129, l3b l.188, l7_1 y l7_2 l.157, l6 l.124). sha256 de cada par:

| Consola | Líneas | sha256 (copia = tee convertido) |
|---|---|---|
| `l2_1` | 166 | `e9d9b5a2bc27234e1097ba5ae6490cea68b45f828a2f3d9badf2f2598487c713` |
| `pico_1` | 140 | `58c66bfe2937b7339e32a190df3e72572bac1d34d60bbaff4128a69ad8c2cb05` |
| `l3_1` | 129 | `be9643770ffdc3ab7d2992f5d644deac7f05c205fe49c3be9c72cf310aa359d5` |
| `l3b_1` | 188 | `d99e1194b6b4d626b5d72bf557f62d0854c2d5ae1ec2c9a9882279f0965d0888` |
| `l7_1` | 157 | `873a6463f5bebac8878b6e35401f841266c60f76abac6146445f232711dd6a5b` |
| `l7_2` | 157 | `f801a503c52a0ba132eeacdf54d1b2df142fb2ef21bac105afe6edf223528211` |
| `l6_1` | 124 | `b28af454c653c55cf18a68ac0c4da0415dc12e3f6bf4dd4393d1926adddb10b4` |

Los `_push.txt` y `_motor.txt` se convirtieron de UTF-16 a UTF-8 sin BOM y con LF con un script de Python (lectura en UTF-16, `\r\n` a `\n`, escritura en UTF-8), no con la orden de PowerShell de l.816. sha256 del original y del convertido:

| Fichero | Original (UTF-16) | Convertido (UTF-8, LF) |
|---|---|---|
| `canario_l2_1_push.txt`, `canario_pico_1_push.txt`, `canario_l3_1_push.txt`, `canario_l3b_1_push.txt` y `canario_l7_1_push.txt` (iguales) | `ae33812490e2659511c243c46bbf29a685d1dbb56ab1396291db91bf9c21c67f` | `71866c58a490caa81885dd8feed722e7d7f2839ab57200d6378484f1fee7871f` |
| `canario_l7_2_push.txt` | `85b330dc4eb4d276cedd9103942454f10da02bf4579702767664f347f5baddfc` | `d1c531907b3db5e166fb17bf1a6331f9f470a1c4db3169acba68c68623578976` |
| `canario_l6_1_push.txt` | `4efd67ec28306bb13873c675f40d09cee02a1e5c21ecef03ad29163b6b332de5` | `ff85967042e69fc9f26eb50ef80792e407c3316d5350ab4b9f6e864515dedab7` |
| `canario_l7_2_motor.txt` | `796574bb18ae0fce436c0efbb25283ab1cf1e3556b2a3afd866065d9759df678` | `209af373bb0b0ec061c8fee4d4d95c6e9207281bdf258a00e82f51c28344ef10` |
| `canario_l6_1_motor.txt` | `7c39e883acbd42306dcdb15abc5dbdd5651229ddf8191d651882d00c5322385b` | `39a39c707cda3e3537cb5458ac692e0a03de5ac0cc1d0ec042c93bd8bb5c4974` |

**Valores sembrados.** La decisión 16 no aplica: ninguna consola trae una línea que empiece por `SIN CONCLUSION anti-fuga`, y todas traen `anti-fuga: PASA: ningun valor sembrado en los ficheros guardados` (l2 l.148, pico l.126, l3 l.116, l3b l.167, l6 l.103, l7_1 l.139 y l7_2 l.139).

**Secretos.** No se abrió `secrets/`. Búsqueda con `rg -i` en los 23 ficheros de `docs/consolas-bloque1/` (incluidos los `_push.txt` y `_motor.txt` convertidos) de `contrasena`, `password`, `secret`, `BEGIN`, `token`, `@` y `CANARIO_`: 0 coincidencias de las seis primeras. `CANARIO_` sin distinguir mayúsculas solo coincide con `canario_estres` (prefijo de los contenedores, los lectores, la sonda y las carpetas de salida); en mayúsculas, 0. Se publica, y no es secreto: rutas `C:\Users\ASUS\AppData\Local\Temp\...`, ids de imagen y de cgroup, y las IP de laboratorio `198.18.x`, `198.19.x` y `10.88.1.3`.

## 9. Erratas posteriores a los resultados

Van al final del informe a propósito: así no se desplaza ninguna línea citada desde otros sitios (l.330, l.939, l.947, l.1312, l.1326, l.1359 y l.1363-1377 siguen en su sitio y con el mismo texto). Por eso no se añaden tampoco a la tabla de dictámenes de la sección 3 (l.1157-1158), que también desplazaría todo lo posterior.

### Errata main-1 (10/12/2026, escrita antes de crear la etiqueta `produccion`)

No repite ninguna consola ni cambia ningún oráculo, umbral, constante o literal de estrés ni de producción. No es una errata de la "Cadena de erratas" (decisión 14): no repite ninguna medida, y su commit toca además `README.md`, fuera de `docs/`, así que tampoco vale como `<H>` de la decisión 18 sin una errata propia (la repetición de la L6 × 3 ya iba después de la entrega del CI, con su errata, l.1340). Sale del plan de la actividad 2 (integración continua), v3.1, §2.3, con el visto bueno de seguridad y de QA, y la decide Eduardo.

- **Qué corrige.** Los pasos 3 y 4 de "Avance de `main`" (l.939 y l.940) atan el avance de `main` al despliegue: `main` avanza "antes de desplegar" y el VPS despliega "desde `main`", con `git pull --ff-only` (`docs/operacion.md`, "Actualizar"). Desde esta errata son dos cosas separadas:
  - `main` avanza con la fusión del CI (PR #1, con merge commit), y eso no despliega nada;
  - producción despliega una etiqueta anotada fija, `produccion`, en `677104a` (`677104a08fc42b5ac1d9d1cd9fd9a0eb1b78acf7`, el `origin/main` del 08/12/2026, l.1346). El VPS trae solo esa etiqueta, siempre con la misma orden (`git fetch origin '+refs/tags/produccion:refs/tags/produccion'`, con código de salida 0), y hace `git checkout --detach produccion`, nunca un `pull` de `main`.
- **Por qué.** Con el CI, `main` va a recibir código que no ha pasado por las pruebas de producción ni por el procedimiento de imágenes del VPS. Si desplegar fuera "lo que haya en `main`", cada fusión dejaría producción a un `git pull` de cambiar sin que nadie lo decida. Con la etiqueta, lo desplegado es un commit con nombre que solo cambia cuando alguien la mueve a propósito.
- **Commit esperado, literal.** El que decide Eduardo, escrito aquí y en el registro de despliegues de `docs/operacion.md`: `677104a08fc42b5ac1d9d1cd9fd9a0eb1b78acf7`. Se copia a mano y nunca se lee del remoto: si lo esperado saliera de GitHub, quien moviera la etiqueta (T1195.002) movería también lo esperado. En cada despliegue futuro, el SHA nuevo se escribe antes en ese registro, en un commit con push.
- **Oráculo.** `git ls-remote origin 'refs/tags/produccion^{}'` en el PC y `git rev-parse HEAD` en el VPS (en `~/apps/canario`) dan, cada uno, el commit esperado literal, copiado de la copia local del registro en el PC, en el commit que hizo Eduardo, y nunca de la que se ve en GitHub ni de la del VPS (quien pueda mover la etiqueta también puede editar la tabla en el remoto). Que coincidan entre sí no basta, porque los dos salen de la etiqueta remota. La línea `^{}` solo existe si la etiqueta es anotada, así que el mismo oráculo prueba que lo es. Defensa en profundidad: un ruleset de etiquetas en GitHub sobre `refs/tags/produccion`, con las reglas `update` (`update_allows_fetch_and_merge` en `false`) y `deletion`, creado desde la web con "Repository admin" como bypass y su `actor_id` leído del JSON real, y su oráculo con `gh api repos/EduuMR73/Canario/rulesets`. La firma con `git tag -s` se menciona como alternativa más fuerte y no se adopta. El procedimiento, con la forma de mover la etiqueta, está en `docs/operacion.md`, "Etiqueta `produccion`".
- **`comprobar_push` sin adaptar. Declarado.** `comprobar_push` (`tests/produccion/lanzar.py:1856-1867`, citado en l.947) compara `git ls-remote origin refs/heads/main` con el `git rev-parse HEAD` local. Con la etiqueta, lo desplegado deja de ser `origin/main`: **antes de cualquier prueba de producción hay que adaptarlo** para que compare `refs/tags/produccion^{}` con el commit esperado literal, con su prueba y su control positivo. Esta errata no toca `tests/`, y hasta ese cambio no se lanza ninguna prueba de producción (como ya fijaba la errata L6-1, l.938). Información para el mismo cambio: C4 compara el HEAD del VPS con el HEAD local (`:2509-2510`, llamado en `:2653`), así que con la etiqueta el PC tiene que lanzar desde el commit de `produccion`.
- **Límite de "Revertir". Declarado.** Hoy revertir (`docs/operacion.md`, "Revertir") solo cambia las imágenes: el código y el compose del VPS se quedan en la versión nueva. `up -d` lee del árbol del VPS `docker-compose.yml`, `compose.produccion.yaml` y `db/init/`, así que las imágenes viejas arrancan con la configuración nueva, y los `cmp` del reconciliador y de las copias comparan con la versión nueva. Si la versión nueva cambió esos ficheros, la vuelta atrás no es completa. El arreglo (la revisión del repositorio en cada imagen, etiquetas fijas por despliegue y un oráculo de HEAD igual a esa revisión) va en un bloque aparte y está pendiente.
- **Fuera de esta errata.** El texto de l.939 y l.940 no se reescribe: es la congelación, y esta errata lo sustituye para cualquier despliegue posterior. La etiqueta la crean Eduardo y el VPS a mano, después del commit de esta errata.

## 10. Ensayo de la construcción única y del brazo de control (declaración previa)

Escrita el 26/12/2026, antes de ejecutarlo. **No hay ningún resultado en esta sección**: dice qué se va a hacer, qué tiene que dar y qué lo suspende. El commit que la contiene lleva push antes de la primera orden del ensayo.

**Declaración.** "El ensayo de I13 no cuenta como primera ejecución de Q13. Sus consolas se publican. Ningún umbral, orden ni regla cambia por sus cifras." Excepción: si el anti-fuga no da PASA, o la consola no llega a `RESULTADO GLOBAL`, no se publica hasta revisarla. Si lleva valores sembrados no se publica nunca: se publica en su lugar la declaración de la decisión 16 (l.842).

I13 es el bloque que añade `tests/estres/imagenes.py` y las opciones `--imagenes`, `--brazo` y `--evidencia`. Q13 es la campaña de medida que decidirá si el candidato se despliega, y tendrá su propia congelación.

**Qué se ensaya.** Que las imágenes que se escanean, se miden y se despliegan son las mismas, y que se puede medir el `app/` de producción (`e2bd349`) sobre la plataforma del candidato como control ("el brazo"). Qué comprueba cada herramienta está en [tests/estres/README.md](../tests/estres/README.md#medir-con-imágenes-ya-construidas---imagenes) y en [operacion.md](operacion.md#escanear-medir-y-desplegar-las-mismas-imágenes), con lo que está prohibido mientras existan las imágenes. Lo lanza Eduardo, desde `main` con I13 fusionado. Hasta hoy el código nuevo solo se ha probado sin Docker, y las órdenes de esta sección que usan Docker, git o el VPS no se han ejecutado.

### Pasos y lo que tiene que dar cada uno

Todo va en el PC, en PowerShell 5, desde la raíz del repo y en la misma ventana, salvo lo marcado "en el VPS (bash)". Las consolas se guardan fuera del repo y de `%TEMP%`. Antes de empezar: Docker en marcha, internet, los secretos generados, espacio libre en el disco y la pila local parada con `docker compose -p canario down`, sin `-v` y sin `--rmi`.

**1. Unitarias**, sin Docker:

```powershell
New-Item -ItemType Directory -Force "C:\canario-ensayo\consolas", "C:\canario-ensayo\evidencia" | Out-Null
icacls "C:\canario-ensayo" /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)F"
cmd /c "python -m unittest tests.estres.test_lanzar 2>&1" | Tee-Object -FilePath "C:\canario-ensayo\consolas\unitarias_lanzar.txt"
cmd /c "python -m unittest tests.estres.test_imagenes 2>&1" | Tee-Object -FilePath "C:\canario-ensayo\consolas\unitarias_imagenes.txt"
cmd /c "python -m unittest tests.produccion.test_lanzar 2>&1" | Tee-Object -FilePath "C:\canario-ensayo\consolas\unitarias_produccion.txt"
```

La orden `icacls` deja la carpeta solo para Eduardo: una carpeta creada en `C:\` hereda permiso de modificación para cualquier usuario autentificado. Se conserva hasta que los resultados de Q13 estén publicados en `main`; después la borra Eduardo.

Las unitarias tienen que terminar en `OK` (el tercero puede decir `OK (skipped=1)`, como el 02/12/2026) con este recuento, contado sin ejecutarlas sobre el árbol en que se escribe esta sección. Se recuentan sobre el árbol final justo antes del push; si cambian, se corrige la tabla:

| Módulo | Pruebas |
|---|---|
| `tests.estres.test_lanzar` | 640 |
| `tests.estres.test_imagenes` | 89 |
| `tests.produccion.test_lanzar` | 154 |

**2. Construir los dos y escanear.** Dos ramas, y ninguna se fusiona en `main`: `ensayo/i13-e2bd349`, la del brazo, y `ensayo/i13-docs`, un commit que solo toca `docs/` sobre el candidato, que hace el papel de una congelación escrita después de construir.

El candidato, desde `main`, y el brazo, seguido:

```powershell
git switch main
git pull --ff-only
git status --short -uall
$candidato = git rev-parse HEAD
python tests\estres\imagenes.py construir --destino "C:\canario-ensayo\candidato" 2>&1 | Tee-Object -FilePath "C:\canario-ensayo\consolas\construir_candidato.txt"
git switch -c ensayo/i13-e2bd349 $candidato; if ($LASTEXITCODE -eq 0) { git checkout e2bd349 -- app; git commit -m "chore: app de e2bd349 para el brazo del ensayo"; git push -u origin ensayo/i13-e2bd349 } else { "PARAR: la rama ya existe" }
git rev-parse HEAD:app
$brazo = git rev-parse HEAD
python tests\estres\imagenes.py construir --destino "C:\canario-ensayo\brazo" --brazo --base "C:\canario-ensayo\candidato\imagenes.json" 2>&1 | Tee-Object -FilePath "C:\canario-ensayo\consolas\construir_brazo.txt"
```

`git status` no dice nada. Las dos construcciones terminan con su `imagenes.json` escrito, los seis digests y el SHA-256 del JSON. `git rev-parse HEAD:app` da (`0c3188380bfb29f2eb37fde2663e97aeec4c30d6`), y el hash de `/srv/app` dentro de la imagen del brazo es (`35 aceff36b0911fdc356321d58876e47cf8af4f6b4bd9580c375b2050c21a3f3dd`): 35 ficheros y su SHA-256.

El commit de `docs/`, con la identidad de las dos construcciones copiada de sus consolas:

```powershell
$lineas = Select-String -Path "C:\canario-ensayo\consolas\construir_candidato.txt", "C:\canario-ensayo\consolas\construir_brazo.txt" -Pattern "^=== identidad", "^   \w+ \(sha256:", "^   SHA-256 de" | ForEach-Object { "- " + $_.Line.Trim() }
$lineas.Count
git switch -c ensayo/i13-docs $candidato; if ($LASTEXITCODE -eq 0) { [IO.File]::WriteAllText("$PWD\docs\ensayo-i13.md", "# Identidad de las imagenes del ensayo de I13`n`n" + ($lineas -join "`n") + "`n", (New-Object Text.UTF8Encoding $false)); git add docs/ensayo-i13.md; git commit -m "docs: identidad de las imagenes del ensayo de i13"; git push -u origin ensayo/i13-docs } else { "PARAR: la rama ya existe" }
```

El recuento es 16: por cada construcción, la cabecera, seis digests y el SHA-256 del JSON. En esa misma rama, que es el candidato con solo `docs/` de diferencia, los escaneos con y sin la opción:

```powershell
python tests\security\verificar_escaneos.py --imagenes "C:\canario-ensayo\candidato\imagenes.json" 2>&1 | Tee-Object -FilePath "C:\canario-ensayo\consolas\escaneos_con_imagenes.txt"
python tests\security\verificar_escaneos.py 2>&1 | Tee-Object -FilePath "C:\canario-ensayo\consolas\escaneos_sin_imagenes.txt"
```

Qué tienen que dar está en la regla de los escaneos, más abajo.

**3. Estrés.** El brazo se mide en la fusión del commit de `docs/` en su rama; el candidato, en `ensayo/i13-docs`:

```powershell
git switch ensayo/i13-e2bd349
git merge --no-ff -m "docs: identidad del ensayo en la rama del brazo" ensayo/i13-docs
git push
python tests\estres\lanzar.py --l2 --t 0.0196 --repeticiones 1 --imagenes "C:\canario-ensayo\brazo\imagenes.json" --brazo --evidencia "C:\canario-ensayo\evidencia" 2>&1 | Tee-Object -FilePath "C:\canario-ensayo\consolas\brazo_l2_1.txt"
python tests\estres\lanzar.py --l3b --t 0.0196 --repeticiones 2 --imagenes "C:\canario-ensayo\brazo\imagenes.json" --brazo --evidencia "C:\canario-ensayo\evidencia" 2>&1 | Tee-Object -FilePath "C:\canario-ensayo\consolas\brazo_l3b_1.txt"
python tests\estres\lanzar.py --pico --t 0.0196 --repeticiones 1 --imagenes "C:\canario-ensayo\brazo\imagenes.json" --brazo --evidencia "C:\canario-ensayo\evidencia" 2>&1 | Tee-Object -FilePath "C:\canario-ensayo\consolas\brazo_pico_1.txt"
git switch ensayo/i13-docs
python tests\estres\lanzar.py --l2 --t 0.0196 --repeticiones 2 --imagenes "C:\canario-ensayo\candidato\imagenes.json" --evidencia "C:\canario-ensayo\evidencia" 2>&1 | Tee-Object -FilePath "C:\canario-ensayo\consolas\candidato_l2_1.txt"
```

Una orden repetida cambia el número final del nombre de su consola, para no pisar la anterior. Las duraciones son el peor caso que calcula el estimador del lanzador (`estimar_total_s`), no una medida, y no incluyen construir, exportar ni copiar: 915 s la L2 del brazo, 3331 s la L3b, 935 s el pico y 1590 s la L2 del candidato. **Total, 6771 s (1 h 53 min).** Con dos repeticiones se recorren los dos caminos: bajar la pila entre repeticiones (L2) y recrear solo la API (L3b).

**4. Controles reales**, en la misma rama `ensayo/i13-docs`. Cada orden tiene que dar `PARADA` con su motivo y sin ninguna línea `=== arranque de la pila (`.

El JSON del candidato con `--brazo`. Motivo: `--brazo con el JSON del candidato: tiene que ser el del brazo`.

```powershell
python tests\estres\lanzar.py --l2 --t 0.0196 --repeticiones 1 --imagenes "C:\canario-ensayo\candidato\imagenes.json" --brazo --evidencia "C:\canario-ensayo\evidencia" 2>&1 | Tee-Object -FilePath "C:\canario-ensayo\consolas\control_brazo.txt"
```

Un carácter del digest de redis cambiado en una copia del JSON. Tiene que ser otro hexadecimal en minúscula: con cualquier otro, la PARADA sería por el formato y no por la comparación. Motivo: `digests distintos de los anotados en ['redis']`.

```powershell
$texto = [IO.File]::ReadAllText("C:\canario-ensayo\candidato\imagenes.json")
$digest = ($texto | ConvertFrom-Json).servicios.redis.digest
$otro = if ($digest.EndsWith("0")) { "1" } else { "0" }
[IO.File]::WriteAllText("C:\canario-ensayo\imagenes-alterado.json", $texto.Replace($digest, $digest.Substring(0, 70) + $otro), (New-Object Text.UTF8Encoding $false))
python tests\estres\lanzar.py --l2 --t 0.0196 --repeticiones 1 --imagenes "C:\canario-ensayo\imagenes-alterado.json" --evidencia "C:\canario-ensayo\evidencia" 2>&1 | Tee-Object -FilePath "C:\canario-ensayo\consolas\control_digest.txt"
```

El nombre de broker puesto a la imagen de Caddy, y después devuelto a la de la API. Motivo: `digests leidos: api, broker y gestion no son la misma imagen`.

```powershell
$v = $candidato.Substring(0, 12)
docker tag "canario_q13-caddy:$v" "canario_q13-broker:$v"
python tests\estres\lanzar.py --l2 --t 0.0196 --repeticiones 1 --imagenes "C:\canario-ensayo\candidato\imagenes.json" --evidencia "C:\canario-ensayo\evidencia" 2>&1 | Tee-Object -FilePath "C:\canario-ensayo\consolas\control_broker.txt"
docker tag "canario_q13-api:$v" "canario_q13-broker:$v"
docker image inspect --format "{{.Id}}" "canario_q13-broker:$v"
(Get-Content -Raw "C:\canario-ensayo\candidato\imagenes.json" | ConvertFrom-Json).servicios.broker.id
```

Las dos últimas líneas tienen que ser iguales: el nombre vuelve a tener su `.Id` anotado.

**5. Identidad en marcha y supervivencia**, con el almacén de imágenes containerd de Docker Desktop.

```powershell
Select-String -Path "C:\canario-ensayo\consolas\brazo_*.txt", "C:\canario-ensayo\consolas\candidato_*.txt" -Pattern "corren las imagenes anotadas en el JSON"
Select-String -Path "C:\canario-ensayo\consolas\brazo_*.txt", "C:\canario-ensayo\consolas\candidato_*.txt", "C:\canario-ensayo\consolas\escaneos_con_imagenes.txt" -Pattern "los seis nombres de imagen siguen con su .Id" -SimpleMatch
```

- La primera da 5 líneas, todas PASA: una en la L2 del brazo, una en la L3b (su repetición 2 no baja la pila; la API recreada sale en `la API recreada tiene la imagen de la repeticion 1`), una en el pico y dos en la L2 del candidato.
- La segunda da otras 5, todas PASA: las cuatro órdenes de estrés y los escaneos con `--imagenes`.
- Si se repitió alguna orden, los recuentos son los de la consola que vale de cada una.

Después, cuando no quede ninguna orden por repetir, se contesta la primera pregunta abierta con redis, que tiene un solo nombre. Los dos `.Id` se anotan, sean iguales o no. El `docker image inspect` que va justo detrás de `docker image rm` tiene que fallar: el nombre ya no existe. Solo vale si `docker image rm` imprime alguna línea `Deleted:`: con solo `Untagged:`, la imagen seguía en Docker con otro nombre, la recarga no prueba nada, la pregunta queda sin contestar y no suspende:

```powershell
docker image inspect --format "{{.Id}}" "canario_q13-redis:$v"
docker image rm "canario_q13-redis:$v"
docker image inspect --format "{{.Id}}" "canario_q13-redis:$v"
docker load -i "C:\canario-ensayo\candidato\redis.tar"
docker image inspect --format "{{.Id}}" "canario_q13-redis:$v"
```

**6. VPS, sin tocar lo que corre.** No es un despliegue: no se toca `:latest`, `:anterior`, la etiqueta `produccion` ni ningún contenedor. El tar se llama `canario-ensayo-i13.tar`, nunca `canario-imagenes*.tar`: esos son la versión que corre y la vuelta atrás.

En el PC, etiquetar, guardar y ver cuánto ocupa (en GB):

```powershell
foreach ($s in "redis", "postgres", "api", "broker", "gestion", "caddy") { docker tag "canario_q13-${s}:$v" "canario_ensayo-${s}:i13" }
docker save -o "C:\canario-ensayo\canario-ensayo-i13.tar" canario_ensayo-redis:i13 canario_ensayo-postgres:i13 canario_ensayo-api:i13 canario_ensayo-broker:i13 canario_ensayo-gestion:i13 canario_ensayo-caddy:i13
[math]::Round((Get-Item "C:\canario-ensayo\canario-ensayo-i13.tar").Length / 1GB, 2)
```

En el VPS (bash), **antes de copiarlo**, el espacio en el directorio personal, en el de datos de Docker y en el de containerd. Si no caben el tar y las imágenes cargadas con margen, no se carga:

```bash
df -h ~ "$(sudo docker info --format '{{.DockerRootDir}}')" /var/lib/containerd
```

En el PC, copiar e imprimir la orden de comprobación:

```powershell
scp "C:\canario-ensayo\canario-ensayo-i13.tar" ovh:canario-ensayo-i13.tar
python tests\estres\imagenes.py orden-vps --imagenes "C:\canario-ensayo\candidato\imagenes.json" --nombres "canario_ensayo-*:i13" 2>&1 | Tee-Object -FilePath "C:\canario-ensayo\consolas\orden_vps.txt"
```

En el VPS (bash), cargar y pegar la orden impresa:

```bash
sudo docker load -i ~/canario-ensayo-i13.tar
```

La orden tiene que dar `IGUALES 6`. La misma, pegada otra vez con un carácter del digest de redis cambiado por otro hexadecimal en minúscula, `DISTINTO`. La salida de las dos se guarda.

Al acabar se borran los seis nombres `canario_ensayo-*:i13`, uno a uno, y ese tar. Ningún `prune`. En el VPS (bash):

```bash
for s in redis postgres api broker gestion caddy; do sudo docker image rm "canario_ensayo-${s}:i13"; done
rm ~/canario-ensayo-i13.tar
sudo docker image ls --format '{{.Repository}}:{{.Tag}}' | grep '^canario_ensayo-'
```

La última no tiene que imprimir nada.

**7. Limpieza final en el PC**, con las consolas ya publicadas o revisadas, sin ninguna `INCOMPLETA.txt` pendiente y sin ninguna orden por repetir. Hace falta aunque el ensayo salga bien: `construir` no sobrescribe nombres, y el candidato de la campaña puede ser el mismo commit. Antes de borrar las ramas se anotan en los resultados los commits que imprimen las consolas. Se conservan las consolas, la evidencia y los `imagenes.json`.

```powershell
foreach ($s in "redis", "postgres", "api", "broker", "gestion", "caddy") { docker image rm "canario_ensayo-${s}:i13" }
foreach ($s in "redis", "postgres", "api", "broker", "gestion", "caddy") { docker image rm "canario_q13-${s}:$v" }
$b = $brazo.Substring(0, 12)
foreach ($s in "api", "broker", "gestion") { docker image rm "canario_q13-${s}:$b" }
docker image ls --format "{{.Repository}}:{{.Tag}}" | Select-String "^canario_(q13|ensayo)-"
Remove-Item "C:\canario-ensayo\canario-ensayo-i13.tar", "C:\canario-ensayo\candidato\*.tar", "C:\canario-ensayo\brazo\*.tar"
git switch main
git branch -D ensayo/i13-e2bd349 ensayo/i13-docs
```

La orden `docker image ls` no tiene que imprimir nada. Las ramas remotas se borran después de subir los resultados a `main`, para no dejar antes sin referencia los commits que citan:

```powershell
git push origin --delete ensayo/i13-e2bd349 ensayo/i13-docs
```

**Tiempos.** Se anota la hora de inicio y de fin (`Get-Date`) de las construcciones, los `docker save` y las copias de evidencia. Ninguno tiene hoy una medida, y la hora límite de la campaña depende de ellos.

### Qué se espera y qué lo suspende

Suspender es un resultado del ensayo y se publica igual. No cambia ningún umbral. Estado de estas reglas: las de la muerte de un servicio, la evidencia y los escaneos las aprobó Eduardo el 26/12/2026, antes de subir esta sección.

- **SIN CONCLUSION esperada.** Con menos de 3 repeticiones, las cuatro órdenes del paso 3 terminan en SIN CONCLUSION por diseño, salvo que muera un servicio de Canario, que termina en FALLA. Si todas las muertes son `OOM global de la VM`, termina en SIN CONCLUSION con ese motivo, que oculta los demás motivos de validez: se buscan en el resto de la consola. El motivo esperado es `solo <N> repeticiones (A1 exige 3)`, con `<N>` 1 o 2 según la orden. Su `RESULTADO GLOBAL` es NO OK, y eso no suspende.
- **La BASE.** "Un motivo `la BASE no cumple el SLO` se anota y no suspende el ensayo. Cualquier otro motivo de validez, sí." La única excepción es `OOM global de la VM`, que sigue la regla siguiente.
- **Muere un servicio de Canario** (`murio un servicio de Canario` u `OOM global de la VM`) en el paso 3: "Se publica y no suspende si la orden completa sus repeticiones sin PARADA ni ERROR INESPERADO, cumple el paso 5 y la causa, escrita a partir de la consola y de `log_api.txt`, es la carga. Si la causa es la imagen, el arranque o el lanzador, o no se puede determinar, suspende. La orden no se repite para obtener una consola sin muerte. Si muere en el candidato, además, Q13 no se congela hasta escribir la causa y la decisión, con los revisores."
- **`FALLA evidencia`** en el paso 3, antes o después de `RESULTADO GLOBAL`: "Suspende ese paso y no invalida lo medido. Se resuelve a mano con el [README](../tests/estres/README.md#resolver-a-mano-una-incompletatxt), se escribe la causa, se corrige y se repite solo esa orden, entera; las demás siguen valiendo. Q13 no se congela hasta que termine sin `FALLA evidencia` y sin `INCOMPLETA.txt`. Si la corrección cambia código, se repiten las unitarias del paso 1 y el paso 3 entero desde el commit nuevo." El lanzador no admite imágenes de un commit con cambios posteriores fuera de `docs/`, así que en ese caso también hay que repetir antes el paso 2. Antes de repetir el paso 2 se borran las dos ramas, como en el paso 7.
- **Escaneos en NO OK por los rojos declarados.** "El paso se supera si las dos ejecuciones llegan al final sin PARADA, ERROR INESPERADO ni SIN CONCLUSION, sus líneas `FALLA` son exactamente las declaradas en ['Rojos abiertos del CI'](../README.md#rojos-abiertos-del-ci) del README de ese commit y, con `--imagenes`, dan PASA las comprobaciones de identidad, las cuatro de Trivy, los seis nombres y el commit final. Una línea de más o de menos que salga igual en las dos no suspende el ensayo, pero se estudia y se declara en el README, con push, antes de congelar Q13. Una que salga solo en una de las dos lo suspende hasta explicarla."
  - Las declaradas son las de la batería `escaneos`, la lista literal del README. Las que añade el lanzador del CI no salen al ejecutarla a mano.
  - Las comprobaciones con `--imagenes`, por su texto: `las seis imagenes tienen el digest de configuracion y el .Id anotados en el JSON`, `la imagen que ha escaneado Trivy es la anotada en el JSON` (api, caddy, postgres y redis), `los seis nombres de imagen siguen con su .Id` y `el commit no cambia durante la prueba`.
- **PARADA o ERROR INESPERADO en el paso 2.** "Una PARADA o un ERROR INESPERADO en el paso 2 suspende. Excepción: si `construir --brazo` da PARADA porque las capas anteriores a `COPY app/` no son iguales, se reconstruyen las dos una vez y se publican las consolas; si se repite, suspende." Antes de reconstruir se borran las dos carpetas y los nombres `canario_q13-*` de las dos, como en el paso 7; las ramas no cambian. Primero se reconstruye el candidato, tras `git switch main`, y luego el brazo, tras `git switch ensayo/i13-e2bd349`. Las consolas nuevas llevan otro nombre.
- **PARADA en el paso 3.** "Una PARADA anterior a `=== arranque de la pila (` por un argumento, la carpeta de evidencia, el árbol de git o la hora se anota, se corrige y se repite; no suspende. Una por la identidad de las imágenes, o posterior a esa línea, sí." Un `ERROR INESPERADO` en el paso 3 suspende siempre.
- **Pasos 1 y 4.** Suspenden un fallo o un recuento distinto en las unitarias, y un control que no pare, que pare por otro motivo o que pare después de arrancar la pila.
- **Pasos 5 y 6.** Si falla uno, se para y se rediseña: sin ellos no hay forma de comprobar que lo desplegado es lo medido. La respuesta sobre el `.Id` recargado no es un fallo del paso 5.
- **Todo lo demás.** "Cualquier otra línea `FALLA` o `SIN CONCLUSION` final del paso 3 que no esté en estas reglas suspende hasta explicarla por escrito. Las FALLA por repetición y por víctima que solo dicen que una víctima va degradada son cifras y no suspenden; en el brazo son lo esperable." Son cifras solo estas, y todas van sangradas:
  - la de una víctima en la carga, que acaba en `-> FALLA [...]` con su p95, sus errores o sus descartes;
  - `repeticion <n>, <prueba>: FALLA` sin motivo entre paréntesis;
  - `victima <ruta> (mediana de los p95): FALLA [...]`;
  - las de M1, que llevan `informacion` y citan el veredicto de la prueba.

### Criterio propuesto para los escaneos de la campaña

No es del ensayo. Se deja escrito para que su resultado no lo condicione; el texto que vale será el de la congelación de Q13. Q17 es el bloque que pone los escaneos en verde ([README](../README.md#rojos-abiertos-del-ci)).

"Solo cuenta la ejecución con `--imagenes` sobre el JSON congelado, posterior al push de la congelación. Vale aunque su `RESULTADO GLOBAL` sea NO OK solo si sus líneas `FALLA` son exactamente las copiadas una a una en la congelación, todas de caddy o mailpit, dentro de su fecha límite, con la referencia a Q17 y el triaje escrito de las CVE de Caddy. Una `FALLA` en api, postgres o redis, una línea distinta, una PARADA o un SIN CONCLUSION: no se lanza la primera medida. Una CVE nueva se decide por escrito, con errata y push, antes de esa medida; si es CRITICAL, o HIGH alcanzable sin autenticar desde una red expuesta, deciden los revisores. Las de mailpit no se despliegan: cuentan para comprobar que la lista está completa."

### Preguntas abiertas que el ensayo tiene que contestar

Hoy no hay respuesta para ninguna:

- ¿Se conserva el `.Id` de una imagen tras `docker save`, borrarla y `docker load`? Si no, recargar un tar no sirve para seguir midiendo, porque el lanzador exige el `.Id` anotado. Se mira al final del paso 5.
- ¿Sobrevive el digest de configuración a guardar en el PC, cargar en el VPS y volver a guardar allí? Es el supuesto del que depende el paso 6.
- ¿Comparten las dos imágenes de la API las capas anteriores a la copia de `app/`? Lo da la caché de Docker, sin garantía.
- ¿Trae la configuración de la imagen la entrada de `COPY app/` con el texto que busca `imagenes.py`? Si no, `construir --brazo` da `PARADA`.
- ¿Cuánto tardan las construcciones, los `docker save` y las copias, y cuánto disco ocupan en el PC y en el VPS?
