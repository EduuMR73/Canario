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
- Accesibilidad automática, móvil e integración continua.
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
