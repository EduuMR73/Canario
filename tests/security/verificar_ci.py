"""Verificación estática del CI de Canario, sin Docker ni red.

Comprueba con una lista blanca .github/ (los tres workflows y dependabot.yml)
y lo que el CI exige del código de tests/ (C1, el modo hostil, el detalle de
negativo(), la cadena prohibida del mecanismo de desactivar C1 y K5, lo que
puede llegar a una línea que publica el filtro, y C5: el RUN chmod literal
tras los COPY del contexto de las imágenes, y la única invocación de ruff
sobre app, tests y scripts sin exclusiones, y las líneas MEDIDA de las
baterías: nombre y claves de las listas de ejecutar_ci.py y copias iguales de
sus funciones, y C3:
.gitleaksignore como lista literal con sus huellas atadas, y cómo lo usa b) de
verificar_escaneos.py, y la auditoría de dependencias: solo por
ejecutar_ci.py, con C1 y en modo hostil, y literales_dependencias.py solo con
constantes literales, y el plazo global de la auditoría con sus literales, y
los jobs pip_audit y npm_audit con lo que llega a ejecutarse en ellos, y
que ningún .py de app, tests o scripts lleva shebang, y ruff.toml con
exactamente sus claves y valores, sin otra configuración de ruff en app,
tests o scripts ni exenciones de fichero en sus .py, y C4: los paquetes de apk
y apt de los Dockerfiles contra VERSIONES_EXACTAS de verificar_escaneos.py, la
orden de apt como doble literal, redis en producción, las formas cerradas de e)
y los pares de su comparador), y B: los overrides de spa/package.json con la
copia literal de su criterio en verificar_escaneos.py, comparada por AST, y
C7 + SBOM: las subidas de artefactos (upload-artifact por SHA, un junit por
job en los 19 jobs de JOBS_JUNIT, el SBOM en escaneos y la cobertura en
unitarios, cada campo literal, ninguna en vigilancia.yml ni en
control-token.yml y ninguna descarga) y las copias de DIR_SBOM y de IMAGENES
más spa en ejecutar_ci.py; el Caddy propio: los tres ficheros de proxy/caddy
sellados por sha256, la etapa que lo compila como literal, que la imagen lleva
ese binario y que e) y h) de verificar_escaneos.py lo comprueban; y la
cobertura de verificar_unitarios.py b2): el suelo, el Dockerfile, el guion y
cómo se compara la medida, y ningún .py de app con una exclusión de coverage.
También, .github/dependabot.yml entero, ya leído, contra su literal.
Después aplica 513 mutantes, cada
uno sobre una copia en memoria, y exige que salga
su motivo literal entre los motivos (o entre los SIN CONCLUSION, en los
mutantes de la firma y de los prefijos) (plan del CI, v3 §5.1 a v9, y oleada 1). Los de ejecución (MUTANTES_EJECUCION) se miden con
la autoprueba de la copia mutada de ejecutar_ci.py, lanzada en un subproceso;
entre ellos, 207 a 209 y 214 a 216 rompen la forma cerrada de las líneas
MEDIDA o sus funciones (plan v3.1, §3.1, C2a). 217 a 230 son los de
gitleaks (plan v3.1, §3.3, C3, con las condiciones de seguridad y QA). 231 a
237 son los de la auditoría de dependencias (plan de dependencias v3, §3, C5,
commit 1, con las condiciones de seguridad y QA); 234 y 235 se miden con la
autoprueba de la copia mutada de auditar_dependencias.py, sin Docker ni red.
238 a 246 son los del plazo global de la auditoría (plan C5.3 v4.1, §2 y §4,
C5.3a): 238 es estático y 239 a 246 se miden, como 234 y 235, con la
autoprueba de la copia mutada de auditar_dependencias.py (R6 (a) y el plazo).
247 a 261 son los de los jobs pip_audit y npm_audit (plan C5.3 v4.1, §3 y
§4, C5.3b), todos estáticos: el veredicto con los dos jobs, el registro de
npm, las opciones y los ficheros de pip-audit, el guion de pip y dónde se
leen y se llaman las órdenes (R2 a R6). 262 a 265 son los de PENDIENTE en las
líneas publicables (plan C5.4 v2.1, §2 y §4): 262, K5a con pendiente(); 263,
de ejecución, rompe la lista publicada exacta; 264 (los prefijos) y 265 (la
firma de pendiente()) dan SIN CONCLUSION. 201 a 206 son los de la única
invocación de ruff (plan C-ruff v2, §5; reutilizan los números de la
oleada 1c) y 266, el de la regla de los shebang. 267 a 269, los de ruff.toml
y las configuraciones anidadas (plan C-ruff v2.1, commit 3). 270, la copia
del detector de forma en verificar_spa.py distinta de la de ejecutar_ci.py
(plan diez v3.6, commit 1). 271 a 311, los de C2b, registro P1 y P2
(plan diez v3.6, commit 2, con la numeración +1 de la errata): forma del
brazo, literales sellados, P1, cupo, control, IC del 99 %, parada,
TCP_NODELAY, el control viejo y las reglas de uso (302 y 303, condición
Q2 de QA: un literal de P1 y el uso de condicion_fin; 304 a 307, las copias
del cupo del cartero y de leer_token y el correo por sección; 308 y 309, el
día UTC del cartero en r) y su margen; 310 y 311, la tanda del relleno de r)
como copia de CORREOS_SIMULTANEOS de app/correo.py); 281, 282 y 290 a 296 se
miden con la autoprueba de la copia mutada de ejecutar_ci.py, y 297, 298
y 306 (MUTANTES_REGISTRO) con la de la copia mutada de verificar_registro.py, sin
Docker. 312 a 333, los de C2c, n) de verificar_personal.py por hechos (plan
diez v3.6, commit 3, con la numeración +11 sobre su tabla): el disparo de 3 y
4 por el hecho 1, el sondeo en el contenedor de postgres, los plazos y las
condiciones de los hechos, los literales sellados, las pruebas sin la cola
del mamparo, la vigilancia en su propia sesión y antes de la tanda 1, la
línea FIFO con el orden válido y el uso de evaluar_vigilancia (estáticos); y
320 a 325, 329, 330, 332 y 333, que se miden con la autoprueba de la copia
mutada de ejecutar_ci.py (clasificar_orden_n y evaluar_vigilancia). 334 a
344, los de la segunda vuelta de C2c (seguridad y QA, con árbitro): las
asignaciones que deciden en seccion_n enteras (el orden, la llamada a
evaluar_vigilancia y su cobertura, el ctid final, el suelo, el techo y "3 y
4 con turno" del FIFO y la retención de las 4 filas), ESPERA_TURNO_MS como
copia de ESPERA_HASH de app/personal.py y, de ejecución, 341, la rama de dos
tuplas en una sesión; 330 se rehízo (el máximo detrás del hueco). 345 a 350,
los de C2d, spa (plan diez v3.6, commit 4, con la numeración corrida desde
el 345): estáticos, una navegación del inventario sin su marca_antes antes
(345), el inventario que no casa con las 33 marcas (347) y la ventana que no
sale de ventana_navegacion (350, la regla de uso Q5 de la v3.5); de
ejecución, con la autoprueba de la copia mutada de ejecutar_ci.py, un GET de
más que ventana_navegacion acepta (346), la ventana sin la comprobación de la
red en reposo (348) y un requestfailed que no cierra su petición (349). 351
a 358, los de la segunda vuelta de C2d (seguridad y QA): la puerta del
reposo con sus formas literales en marca_antes, en_reposo y api_desde (351,
355, 357 y 358), un oráculo de marca sin en_reposo (352), la marca tomada
con len(eventos), como en el fallo original (353), las navegaciones del
inventario selladas aquí (354) y, de ejecución, un fallo corriente que
ventana_navegacion ignora como si fuera un fallo_cuerpo (356, rehecho en la
tercera vuelta). 359 a 373, los de C4 (plan C4 v2 y enmienda v2.1, Trivy e),
todos estáticos y de _reglas_c4: apk add sin >= o con = (359 y 360), apk
upgrade (361), otro repositorio (362), apt fuera de ORDEN_APT_API o con -t
(363 y 364), un paquete del Dockerfile sin fila en VERSIONES_EXACTAS y una
fila sin su paquete (365 y 366), redis_imagen/Dockerfile fuera de FROM_ESPERADOS
(367), redis sin !reset en producción (368), una forma cerrada de e) distinta
de su copia (369), los pares del comparador cambiados (370; el comparador
invertido en la imagen lo mata en ejecución el control (a) de e)), una fila
sin fecha literal (371), ORDEN_APT_API de la batería relajado (372) y una
marca de excepción de los 14 días con el motivo vacío (373), y 374, la lista
blanca de escritores de log de f) neutralizada (tercera vuelta de C4). 375 a
390, los de C6 (plan C6 v2, §3, con la numeración +1), todos estáticos: la
concurrency de ci.yml sin queue, con cancel-in-progress: true o con
queue: single (375 a 377); y vigilancia.yml ausente, con pull_request, con un
job más, con otro cron, con una batería sin filtro, con permisos de escritura
o distintos de contents: read, con otra concurrency, sin timeout, con el
checkout sin SHA o con persist-credentials: true, y con inputs en
workflow_dispatch (378 a 390). 391 a 397, los de la segunda vuelta de C6
(seguridad y QA): un if: false en un job y una clave de raíz fuera de la
lista blanca (391 y 392), una expresión en el name de un paso, el timeout de
escaneos a 91, sin el job pip_audit, escaneos sin fetch-depth: 0 y npm_audit
con la orden de pip (393 a 397). 398 a 407, los de B (plan semver B v1.2,
§3), todos estáticos y de _reglas_overrides, con su control (b): con solo
@angular/build arreglado no sale ningún motivo; si falla, son SIN
CONCLUSION. Son package.json sin el override de semver (398), los dos
padres arreglados (399), dos copias de semver en el lock (400), un padre en
rango y un padre sin semver (401 y 406), la copia del criterio cambiada en
la batería (402 a 404), el override sin regenerar el lock (405) y una
entrada de OVERRIDES_MOTIVO sin su override (407). 408 a 411, los de shadow
en la imagen de la API (plan api shadow v1.1, §4, DSA-6714-1), estáticos y
de _reglas_c4: el Dockerfile sin passwd en la orden de apt (408), la fila de
passwd renombrada (409), la excepción de login.defs sin motivo (410) y la
fila de passwd sin fecha (411). 412 a 419, los de QV (plan QV v2.1, §4,
GHSA-p4f5-76q4-ffq7), estáticos y de _reglas_overrides: el lock con vite
8.3.4 (412), la arreglada de vite bajada a la 8.3.3 en la batería (413),
@angular/build declarando ya vite 8.3.7 (414, con su control de frontera:
con la 8.3.6 no sale ningún motivo; si falla, es SIN CONCLUSION), la
rolldown anidada en vite en la 1.2.13 (415), sin ella, con lo que vite cae
en la rolldown 1.2.8 de nivel superior (416), @angular/build declarando
rolldown 1.2.9 (417), el umbral ROLLDOWN_ARREGLADA bajado a la 1.2.13 en la
batería (418) y @rolldown/binding-linux-x64-musl anidado en la 1.2.13 con
la rolldown en la 1.2.19 (419). 420 a 465, los de C7 y el SBOM (plan C7 +
SBOM v2.2, §3): 420 a 433 y 440 a 450, estáticos (cada campo de las
subidas, su sitio, download-artifact, gh run download, el if de un paso y
las dos copias por AST); 434 a 439 y 451 a 465, de ejecución, con la
autoprueba de la copia mutada de ejecutar_ci.py (el junit, el resumen y el
saneado del SBOM). El 463 rompe la comprobación de tipos del saneado, no
parse_constant (desviación declarada). El 9 cambia de motivo: upload-artifact
ya está en la lista blanca y ruff no sube nada, así que da "subida fuera de
su sitio: ruff". 466 a 472, los de la ronda 2: 466 a 469, estáticos (overwrite
e include-hidden-files en with, env en el paso de subida y otro name de
paso); 470 a 472, de ejecución, la exención de la línea del filtro en el
junit (por prefijo, cualquier SIN CONCLUSION o sin el filtro saltado). 473,
de ejecución, el saneado sin el literal de metadata.component.name. 474 a
477, los de la lista de versiones arregladas de e) (plan Q4 v2.1, §4),
estáticos y de _reglas_c4, por la copia de FORMAS_C4 comparada por AST:
PATRON_ARREGLADAS relajado (474), la arreglada con la forma de una sola versión
(475), la instalada con la forma de la lista (476) y campo_cerrado con match
en vez de fullmatch (477). 478 a 489, los del Caddy propio (plan de Mailpit y
Caddy v1 con sus correcciones), estáticos y de _reglas_caddy: go.mod, go.sum
y main.go distintos de su sello (478 a 480), sin go.sum (481), la etapa de Go
con -mod=mod, con GOTOOLCHAIN=auto o con GOSUMDB=off (482 a 484), la imagen
sin el COPY del binario (485), e) sin el control del binario de Go o sin
comprobar el propio (486 y 487), h) sin sus componentes (488) y un fichero de
más en proxy/caddy (489). 490 a 497, los de su revisión de QA, también
estáticos y de _reglas_caddy: el negativo del VEX y el de vulnerabilidades sin
su control (490 y 491), una función y una constante distintas de la copia de
FORMAS_CADDY (492 y 493), una constante asignada dos veces (494), un return
antes de comprobar el binario (495), esa llamada dentro de una rama (496) y un
CMD en la etapa final de proxy/Dockerfile (497). 498 y 499, de la misma regla:
con_arreglo vaciada antes de su negativo y suprimidas_total con &= en vez de |=.
500 a 510, los de la cobertura de las pruebas
unitarias (plan de cobertura v1, §1, con sus correcciones): 500 a 508,
estáticos (el suelo rebajado, el Dockerfile sin --require-hashes, el guion con
--omit, la medida comparada con 0, una exclusión en app, la subida que falta u
otra ruta, ORIGEN_COBERTURA distinta y FICHEROS_PIP sin coverage); 509 y 510,
de ejecución, con la autoprueba de la copia mutada de ejecutar_ci.py (publicar
sin detectores y con el filtro saltado). Con el segundo artefacto de unitarios,
420, 423, 425, 466 y 467 pasan al job web: su texto original dejó de salir una
sola vez en unitarios. 511 y 512, estáticos, los de Dependabot:
dependabot.yml sin el bloque de docker y pip sin su espera de 14 días. 513,
estático y de _reglas_caddy: los componentes de Go de mailpit distintos de su
copia.
Además, 6 casos de YAML fuera del subconjunto que se admite tienen que dar SIN
CONCLUSION.

Control: los ficheros reales tienen que dar 0 motivos. Si no, todos los
mutantes son SIN CONCLUSION (un mutante solo prueba algo si el original está
limpio). Un mutante que da SIN CONCLUSION es un defecto del mutante y el
resultado global es NO OK.

Control del índice de ligaduras (plan verificar-ci-rapido v3.1, paso 1):
_valor_unico cuenta las ligaduras con un índice por contenido en vez de un
ast.walk por llamada, y control_ligaduras lo prueba en cada ejecución con
módulos literales y oráculos escritos a mano. Si no pasa, todos los mutantes
y los casos de YAML son SIN CONCLUSION, como con el control de arriba.

Control del índice de _reglas_medida (paso 2): los recorridos y los volcados
de la regla salen de un índice por contenido, y control_medida lo prueba en
cada ejecución con módulos literales y oráculos escritos a mano, con las
mismas consecuencias si no pasa.

Control del índice de _reglas_spa_marcas (paso 3): las extracciones de la
regla salen de un índice por el contenido de verificar_spa.py, sin motivos ni
comparaciones con las formas selladas, que se hacen en cada revisar(); y
control_indice_spa lo prueba en cada ejecución con módulos literales y
oráculos escritos a mano, comprueba que el índice solo tiene sus campos, tipos
inmutables y los nombres globales de su lista, con las mismas consecuencias si
no pasa.

El YAML se lee con un lector propio de un subconjunto pequeño (mapas y
secuencias de bloque, escalares simples y entre comillas, bloques "|" y el
flujo vacío "{}"): sin dependencias, y todo lo que no entiende (anclas,
"<<:", claves duplicadas, tabuladores, flujo) es SIN CONCLUSION, nunca una
interpretación a medias.

Uso (desde la raíz del repositorio): python3 tests/security/verificar_ci.py
"""

import ast
import contextlib
import hashlib
import inspect
import io
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import tomllib
import types

RAIZ = pathlib.Path(__file__).resolve().parent.parent.parent

CI = ".github/workflows/ci.yml"
CONTROL = ".github/workflows/control-token.yml"
# C6 (plan C6 v2, §1): el tercer workflow, la vigilancia diaria.
VIGILANCIA = ".github/workflows/vigilancia.yml"
DEPENDABOT = ".github/dependabot.yml"
# El fichero entero, ya leído: un ecosistema que falta, una espera más corta o
# un ignore de más no dan ningún error en GitHub, solo dejan de avisar.
DEPENDABOT_LITERAL = {
    "version": 2,
    "updates": [
        {"package-ecosystem": "github-actions", "directory": "/", "schedule": {"interval": "weekly"},
         "cooldown": {"default-days": 14}},
        {"package-ecosystem": "pip", "directories": ["/", "/tests/security", "/tests/funcionales"],
         "schedule": {"interval": "weekly", "day": "tuesday"}, "cooldown": {"default-days": 14},
         "open-pull-requests-limit": 2,
         "groups": {"pip": {"patterns": ["*"], "update-types": ["minor", "patch"]}}},
        {"package-ecosystem": "npm", "directory": "/spa",
         "schedule": {"interval": "weekly", "day": "tuesday"}, "cooldown": {"default-days": 14},
         "open-pull-requests-limit": 2,
         "groups": {"npm": {"patterns": ["*"], "update-types": ["minor", "patch"]}}},
        {"package-ecosystem": "docker", "directories": ["/", "/db", "/proxy", "/redis_imagen", "/mailpit"],
         "schedule": {"interval": "weekly", "day": "tuesday"}, "cooldown": {"default-days": 14},
         "open-pull-requests-limit": 1,
         "ignore": [{"dependency-name": "python", "versions": [">=3.13"]},
                    {"dependency-name": "postgres", "versions": [">=19"]}]},
        {"package-ecosystem": "gomod", "directory": "/proxy/caddy",
         "schedule": {"interval": "weekly", "day": "tuesday"}, "cooldown": {"default-days": 14},
         "open-pull-requests-limit": 1},
    ],
}
# El bloque de pip hasta su espera, para el mutante 512: "default-days: 14" sale
# una vez por ecosistema.
PIP_DEPENDABOT = ("  - package-ecosystem: pip\n"
                  "    directories:\n"
                  "      - /\n"
                  "      - /tests/security\n"
                  "      - /tests/funcionales\n"
                  "    schedule:\n"
                  "      interval: weekly\n"
                  "      day: tuesday\n"
                  "    cooldown:\n"
                  "      default-days: 14\n")
SHA_CHECKOUT = "3d3c42e5aac5ba805825da76410c181273ba90b1"
# C7 + SBOM (plan C7 + SBOM v2.2, §1.1 y §1.6): upload-artifact v7.0.2, por
# SHA como checkout (el ajuste del repositorio exige SHA y su lista de
# patrones lleva exactamente estos dos). download-artifact nunca entra:
# ningún workflow descarga artefactos.
SHA_UPLOAD = "cf430e030ddbb5b0abf93d22962f4752f3646cd9"
ACCIONES_PERMITIDAS = ("actions/checkout", "actions/upload-artifact")
RUNNER = "ubuntu-24.04"

BATERIAS = ("arranque", "copias", "denuncia", "despliegue", "escaneos", "esqueleto", "esquema", "externo",
            "inyeccion", "login_externo", "personal", "registro", "sesion", "spa", "unitarios", "web")
# Orden fijo de R en veredicto (v6 §1).
ORDEN_R = ("workflows", "ruff", "vitest", "c5", "pip_audit", "npm_audit", "arranque", "copias", "denuncia",
           "despliegue", "escaneos", "esqueleto", "esquema", "externo", "inyeccion", "login_externo", "personal",
           "registro", "sesion", "spa", "unitarios", "web", "funcionales")
JOBS_CI = (*ORDEN_R, "veredicto")
# C7 (plan C7 + SBOM v2.2, §1.5): los 19 jobs que publican con
# publicar_y_comprobar de ejecutar_ci.py, y solo ellos, suben su junit como
# último paso; escaneos sube además el SBOM y unitarios, la cobertura, como
# último paso (el junit, penúltimo). Los literales de cada subida, escritos a
# mano: el path del
# junit lleva el nombre del job (el de la auditoría en ejecutar_ci.py lleva un
# espacio y no vale), y el del SBOM, las seis rutas exactas, nunca un
# directorio, un comodín ni el temporal del sistema.
JOBS_JUNIT = (*BATERIAS, "funcionales", "pip_audit", "npm_audit")
CLAVES_PASO_SUBIDA = ("name", "if", "uses", "with")
RUTA_SBOM_LITERAL = ("${{ runner.temp }}/sbom/api.cdx.json\n${{ runner.temp }}/sbom/caddy.cdx.json\n"
                     "${{ runner.temp }}/sbom/postgres.cdx.json\n${{ runner.temp }}/sbom/redis.cdx.json\n"
                     "${{ runner.temp }}/sbom/mailpit.cdx.json\n${{ runner.temp }}/sbom/spa.cdx.json\n")
SUBIDA_SBOM = {"name": "sbom", "path": RUTA_SBOM_LITERAL, "retention-days": 14, "if-no-files-found": "error"}
SUBIDA_COBERTURA = {"name": "cobertura", "path": "${{ runner.temp }}/cobertura/cobertura.xml", "retention-days": 14,
                    "if-no-files-found": "error"}
# La segunda subida, por job. En cualquier otro, su clase está fuera de sitio.
SUBIDAS_EXTRA = {"escaneos": ("sbom", SUBIDA_SBOM), "unitarios": ("cobertura", SUBIDA_COBERTURA)}


def subida_junit(job):
    """El with literal de la subida del junit de un job."""
    return {"name": f"junit-{job}", "path": f"${{{{ runner.temp }}}}/informes/{job}.xml", "retention-days": 7,
            "if-no-files-found": "error"}


# Las únicas líneas de ci.yml con una expresión, además del grupo y de R: el
# path del junit de cada job, las seis rutas del SBOM (plan v2.2, §1.6) y el
# path de la cobertura.
EXPRESIONES_SUBIDA = (*(f"path: {subida_junit(job)['path']}" for job in JOBS_JUNIT),
                      *RUTA_SBOM_LITERAL.splitlines(), "path: ${{ runner.temp }}/cobertura/cobertura.xml")
# K3: literal entero, escrito a mano y no construido con join: así no se
# deriva de ORDEN_R, que es lo que se compara.
R_LITERAL = (
    "${{ needs.workflows.result }},${{ needs.ruff.result }},${{ needs.vitest.result }},${{ needs.c5.resul"
    "t }},${{ needs.pip_audit.result }},${{ needs.npm_audit.result }},${{ needs.arranque.result }},${{ ne"
    "eds.copias.result }},${{ needs.denuncia.result }},${{ needs.despliegue.result }},${{ needs.escaneos."
    "result }},${{ needs.esqueleto.result }},${{ needs.esquema.result }},${{ needs.externo.result }},${{ "
    "needs.inyeccion.result }},${{ needs.login_externo.result }},${{ needs.personal.result }},${{ needs.r"
    "egistro.result }},${{ needs.sesion.result }},${{ needs.spa.result }},${{ needs.unitarios.result }},$"
    "{{ needs.web.result }},${{ needs.funcionales.result }}"
)
# K2: los timeouts de ci.yml, provisionales hasta medir R0 (v5 §2). Los dos
# de la auditoría (C5.3b) cubren su plazo y su limpieza: lo comprueba
# _reglas_timeout_auditoria entre literales de este fichero.
TIMEOUTS = {"workflows": 10, "ruff": 10, "vitest": 30, "c5": 45, "pip_audit": 45, "npm_audit": 45, "arranque": 45,
            "copias": 45, "denuncia": 60, "despliegue": 45, "escaneos": 90, "esqueleto": 45, "esquema": 60,
            "externo": 45, "inyeccion": 45, "login_externo": 60, "personal": 120, "registro": 60, "sesion": 45,
            "spa": 120, "unitarios": 60, "web": 45, "funcionales": 120, "veredicto": 5}
# K3 (C5.3b): literal entero escrito a mano, con sus 23 "success", y no
# construido con join: así no se deriva de un número que también podría estar
# mal.
TEST_LITERAL = ('test "$R" = "success,success,success,success,success,success,success,success,success,success,'
                'success,success,success,success,success,success,success,success,success,success,success,success,'
                'success"')
GRUPO_LITERAL = "${{ github.workflow }}-${{ github.ref }}"
# C6 (plan C6 v2, §1): la concurrency de ci.yml y de vigilancia.yml, literal
# escrito a mano. Sin cancelar y con la cola máxima: cada commit tiene su
# veredicto completo, y queue: single (por defecto) cancelaría el pendiente.
CONCURRENCIA_LITERAL = {"group": GRUPO_LITERAL, "cancel-in-progress": False, "queue": "max"}
# C6: los jobs de vigilancia.yml, exactamente estos; sus órdenes son las de
# ORDENES y sus timeouts los de TIMEOUTS (los mismos literales que ci.yml, así
# que _reglas_timeout_auditoria cubre también los suyos), y el cron diario es
# este literal.
JOBS_VIGILANCIA = ("escaneos", "pip_audit", "npm_audit")
CRON_VIGILANCIA = "17 5 * * *"
# C6, segunda vuelta (seguridad): las claves admitidas en la raíz y en cada
# job de vigilancia.yml, literales escritos a mano. vigilancia no tiene
# veredicto, así que un if: false, un strategy o un defaults en un job la
# apagarían o la cambiarían sin dejar nada en rojo: todo lo que no está en
# la lista es motivo.
CLAVES_RAIZ_VIGILANCIA = ("name", "on", "permissions", "concurrency", "jobs")
CLAVES_JOB_VIGILANCIA = ("runs-on", "timeout-minutes", "permissions", "steps")
PASO_IMAGEN = 'echo "ImageOS=$ImageOS ImageVersion=$ImageVersion"\ntest -n "$ImageVersion"\n'
ORDENES = {"workflows": ["python3 tests/security/verificar_ci.py", "python3 tests/security/ejecutar_ci.py autoprueba"],
           "ruff": ["python3 tests/security/ejecutar_ci.py ruff"],
           "vitest": ["python3 tests/security/ejecutar_ci.py vitest"],
           "c5": ["python3 tests/security/ejecutar_ci.py c5"],
           "funcionales": ["python3 tests/security/ejecutar_ci.py funcionales"],
           # C5.3b: una orden por job, cada una con su lenguaje: dos llamadas
           # independientes, como pide el enunciado.
           "pip_audit": ["python3 tests/security/ejecutar_ci.py auditoria pip"],
           "npm_audit": ["python3 tests/security/ejecutar_ci.py auditoria npm"]}
for _b in BATERIAS:
    ORDENES[_b] = [f"python3 tests/security/ejecutar_ci.py bateria {_b}"]

DISPARADORES = {CI: ("pull_request", "push", "workflow_dispatch", "schedule"), CONTROL: ("workflow_dispatch",),
                VIGILANCIA: ("schedule", "workflow_dispatch")}
RUTAS_PROHIBIDAS = ("tests/produccion", "tests/estres", "verificar_google_real", "trazas/", "informe_bruto",
                    "datos.json", "secretos.json")
# Las rutas de la única invocación de ruff en suborden_ruff, literales
# escritos a mano: todo el código, sin exclusiones (plan C-ruff v2, §5).
RUTAS_RUFF = ("app", "tests", "scripts")
LINEA_TOKEN = "GH_TOKEN: ${{ github.token }}"

# Los 19 ficheros con llamadas a fijar_modos: una justo antes de cada
# montaje, así que puede haber varias por fichero (v6 §4, v8 enmienda E). El
# 19.º es la auditoría de dependencias (C5, commit 1), que monta lo que
# audita en contenedores de nobody.
OBLIGADOS_C1 = {f"tests/security/verificar_{b}.py": b for b in BATERIAS}
OBLIGADOS_C1["tests/funcionales/lanzar.py"] = "funcionales"
OBLIGADOS_C1["tests/security/ejecutar_ci.py"] = "ruff"
AUDITAR = "tests/security/auditar_dependencias.py"
OBLIGADOS_C1[AUDITAR] = "auditoria"
# K6: por fichero, el primer argumento (el árbol) de cada llamada a
# fijar_modos, en el orden del fichero (línea y columna), tal como lo da
# ast.unparse. Literales escritos a mano (plan v8); C8a desactiva exactamente
# estas llamadas.
TABLA_C1 = {
    "tests/security/verificar_arranque.py": [
        "[RAIZ / 'db', RAIZ / 'secrets']",
        "[fichero, TEMPORAL / 'claves_falsas']",
    ],
    "tests/security/verificar_copias.py": [
        "[CLAVES]",
        "[CLAVES]",
        "[RAIZ / 'db', TEMPORAL / 'secretos']",
        "[TEMPORAL / 'solo_roles', TEMPORAL / 'copia']",
    ],
    "tests/security/verificar_denuncia.py": [
        "[RAIZ / 'secrets', maestra]",
        "[RAIZ / 'db', RAIZ / 'secrets', DIRECTORIO_CLAVES]",
        "[d]",
        "[d]",
        "[fichero]",
        "[TEMPORAL / 'eco_procesos']",
        "[d]",
        "[d]",
    ],
    "tests/security/verificar_despliegue.py": [
        "[TEMPORAL]",
        "[RAIZ / 'db', RAIZ / 'secrets', RAIZ / 'despliegue' / 'traefik' / 'canario.yml']",
    ],
    "tests/security/verificar_escaneos.py": [
        "[fichero]",
        "[espejo]",
        "[copia]",
        "[fuente]",
        "[candidatos]",
        ("[guion.parent, control, RAIZ / 'requirements.txt', RAIZ / 'tests' / 'security' / 'requisitos_escaneos.txt', "
         "RAIZ / 'app']"),
        "[TEMPORAL / 'imagenes' if rootfs is None else rootfs, *([vex] if vex is not None else [])]",
        "[rfs]",
        # Los binarios de Caddy, el propio y el oficial, que lee go version -m.
        "[TEMPORAL / 'binarios']",
        "[caddyfile.parent]",
        "[control_h2.parent]",
        "[cliente.parent]",
        "[cfg]",
        "[directorio, *([vex] if vex is not None else [])]",
        "[TEMPORAL / 'imagenes']",
        # h), SBOM de la SPA (plan C7 + SBOM v2.2, §1.4): sbom_lock, justo
        # antes de montar el lock (el real y el de control).
        "[directorio]",
    ],
    "tests/security/verificar_esqueleto.py": [
        "[TEMPORAL]",
        "[RAIZ / 'db', RAIZ / 'secrets']",
        "[TEMPORAL / 'control_autosave' / 'Caddyfile']",
        "[TEMPORAL]",
        "[TEMPORAL / 'control_log' / 'Caddyfile']",
        "[TEMPORAL / 'eco', RAIZ / 'db', RAIZ / 'secrets']",
        "[TEMPORAL / 'control_escucha' / 'Caddyfile']",
        "[TEMPORAL / 'api_falsa']",
        "[TEMPORAL]",
    ],
    "tests/security/verificar_esquema.py": [
        "[RAIZ / 'db', RAIZ / 'secrets']",
        "[RAIZ / 'secrets']",
    ],
    "tests/security/verificar_externo.py": [
        "[TEMPORAL]",
        "[TEMPORAL]",
        "[TEMPORAL / 'certificados' / 'ca_bateria.pem', TEMPORAL / 'client_id', TEMPORAL / 'client_secret']",
        "[TEMPORAL / 'certificados.py', TEMPORAL / 'certificados']",
    ],
    "tests/security/verificar_inyeccion.py": [
        "[RAIZ / 'db', RAIZ / 'secrets', TEMPORAL / 'secretos_compose']",
    ],
    "tests/security/verificar_login_externo.py": [
        "[PRUEBA]",
        "[SECRETOS / 'contrasena_redis', SECRETOS / 'redis_acl']",
        "[PRUEBA / 'certificados.py', PRUEBA / 'certificados']",
        ("[RAIZ / 'db', RAIZ / 'secrets', SECRETOS, PRUEBA / 'certificados' / 'ca_bateria.pem', "
         "PRUEBA / 'certificados' / 'correo_ca.pem', PRUEBA / 'certificados' / 'mailpit_certificado.pem', "
         "PRUEBA / 'certificados' / 'mailpit_clave.pem']"),
    ],
    "tests/security/verificar_personal.py": [
        "[guion]",
        "[RAIZ / 'db', RAIZ / 'secrets', TEMPORAL / 'secretos_compose', TEMPORAL / 'ca_cartero']",
    ],
    "tests/security/verificar_registro.py": [
        "[guion]",
        ("[RAIZ / 'db', RAIZ / 'secrets', TEMPORAL / 'secretos_compose', PRUEBA / 'correo_ca.pem', "
         "PRUEBA / 'mailpit_certificado.pem', PRUEBA / 'mailpit_clave.pem']"),
        "[d]",
        "[PRUEBA / 'ca_ajena.pem']",
    ],
    "tests/security/verificar_sesion.py": [
        "[RAIZ / 'db', RAIZ / 'secrets']",
    ],
    "tests/security/verificar_spa.py": [
        "[directorio]",
        "[RAIZ / 'db', RAIZ / 'secrets', TEMPORAL / 'secretos_google', TEMPORAL / 'correo']",
    ],
    "tests/security/verificar_unitarios.py": [
        "[pruebas, *([app] if app is not None else [])]",
    ],
    "tests/security/verificar_web.py": [
        "[RAIZ / 'db', RAIZ / 'secrets', TEMPORAL / 'eco']",
    ],
    "tests/funcionales/lanzar.py": [
        "[RAIZ / 'db', RAIZ / 'secrets', temporal / 'secretos_google', temporal / 'correo']",
        "[DIR_PRUEBAS, salida]",
    ],
    "tests/security/ejecutar_ci.py": [
        "[RAIZ / 'app', RAIZ / 'tests', RAIZ / 'scripts', RAIZ / 'ruff.toml']",
    ],
    "tests/security/auditar_dependencias.py": [
        ("[guion.parent, control, RAIZ / 'requirements.txt', RAIZ / 'tests' / 'security' / 'requisitos_escaneos.txt', "
         "RAIZ / 'tests' / 'funcionales' / 'requisitos.txt', "
         "RAIZ / 'tests' / 'security' / 'requisitos_cobertura.txt']"),
        "[directorio]",
    ],
}
# K6 (plan v8, decisión 5): llamadas de los ficheros reales con IfExp o
# Starred, que tienen que pasar la gramática cerrada (control del mutante 79).
LLAMADAS_C1_CONDICIONALES = 3
# K5 (plan v9): lo que llega a una línea que el filtro del CI publica.
# Formas de la salida de una orden: un atributo o nombre de ATRIBUTOS_SALIDA,
# una llamada a logs_*() y la clave "cuerpo" de una respuesta HTTP.
ATRIBUTOS_SALIDA = ("err", "out", "todo", "stdout", "stderr")
PREFIJO_LOGS = "logs_"
CLAVE_CUERPO = "cuerpo"
# Prefijos de las líneas que publica el filtro: PREFIJOS_PUBLICABLES,
# CABECERA_SECCION y el comienzo de CABECERA_ERROR de ejecutar_ci.py. Se copian
# a mano y se comparan con los de ejecutar_ci.py (si no coinciden, SIN
# CONCLUSION: la tabla de K5 hablaría de otro filtro). "MEDIDA " (plan v3.1,
# §3.1, C2a) está aquí para que K5 vigile también lo que llega a esas líneas.
# "PENDIENTE " y "PENDIENTES (" (plan C5.4 v2.1), por lo mismo: el filtro ya
# las publica, así que K5 tiene que vigilar lo que llega a ellas. Mismo orden
# que en ejecutar_ci.py, porque la comparación es de tuplas.
PREFIJOS_PUBLICABLES = ("PASA  ", "FALLA ", "SIN CONCLUSION", "PARADA: ", "RESULTADO GLOBAL: ", "MEDIDA ",
                        "PENDIENTE ", "PENDIENTES (")
CABECERA_SECCION = "=== "
CABECERA_ERROR = "ERROR INESPERADO:"
PREFIJOS_RESULTADO = (*PREFIJOS_PUBLICABLES, CABECERA_SECCION, "ERROR INESPERADO")
# K5a: los argumentos que son mensaje de resultado, por posición. Además, todos
# los argumentos de cualquier raise <llamada>, las claves texto= y nombre= de
# estas llamadas y todos los argumentos de un p() o print() cuyo primer literal
# empieza por un prefijo de PREFIJOS_RESULTADO. Las condiciones (pasa[0]) no.
# pendiente[0] (plan C5.4 v2.1): su texto va a una línea PENDIENTE, que el
# filtro publica.
ARGUMENTOS_RESULTADO = {"pasa": (1,), "sinc": (0,), "falla": (0,), "negativo": (0,), "pendiente": (0,)}
ARGUMENTOS_POR_FICHERO = {
    "tests/security/verificar_esquema.py": {"negativo": (0, 2, 4)},
    "tests/security/ejecutar_ci.py": {"negativo": (2,), "caso": (1,)},
    "tests/security/modos_montaje.py": {"negativo": (2,), "caso": (1,)},
}
CLAVES_RESULTADO = ("texto", "nombre")
# Firmas literales, por fichero, de los ayudantes que imprimen: las posiciones
# de arriba solo valen si los parámetros son estos. Si no coinciden, SIN
# CONCLUSION. Ningún fichero del alcance queda fuera.
AYUDANTES = ("pasa", "sinc", "falla", "negativo", "caso", "p", "solo_terminal", "pendiente")
_FIRMAS_BATERIA = {"p": ("texto",), "pasa": ("cond", "texto"), "sinc": ("texto",),
                   "negativo": ("nombre", "cond", "control_ok", "detalle")}
FIRMAS_K5 = {
    "tests/security/auditar_dependencias.py": _FIRMAS_BATERIA,
    "tests/security/ejecutar_ci.py": {"p": ("texto",), "caso": ("cond", "texto"),
                                      "negativo": ("cond", "control", "texto")},
    # Solo constantes: ningún ayudante que imprima.
    "tests/security/literales_dependencias.py": {},
    "tests/security/modos_montaje.py": {"p": ("texto",), "caso": ("cond", "texto"),
                                        "negativo": ("cond", "control", "texto")},
    "tests/security/verificar_arranque.py": _FIRMAS_BATERIA,
    "tests/security/verificar_ci.py": {"p": ("texto",)},
    "tests/security/verificar_copias.py": _FIRMAS_BATERIA,
    "tests/security/verificar_denuncia.py": _FIRMAS_BATERIA,
    "tests/security/verificar_despliegue.py": _FIRMAS_BATERIA,
    # pendiente() solo existe aquí (plan C5.4 v2.1); en _FIRMAS_BATERIA haría
    # que las demás baterías dieran SIN CONCLUSION por una firma que no tienen.
    "tests/security/verificar_escaneos.py": {**_FIRMAS_BATERIA, "pendiente": ("texto",)},
    "tests/security/verificar_esqueleto.py": _FIRMAS_BATERIA,
    "tests/security/verificar_esquema.py": {"p": ("texto",), "pasa": ("cond", "texto"), "sinc": ("texto",),
                                            "negativo": ("nombre", "r", "texto", "control_ok", "no_texto")},
    "tests/security/verificar_externo.py": _FIRMAS_BATERIA,
    "tests/security/verificar_github.py": {"p": ("texto",)},
    "tests/security/verificar_google_real.py": {**_FIRMAS_BATERIA, "solo_terminal": ("texto",)},
    "tests/security/verificar_inyeccion.py": _FIRMAS_BATERIA,
    "tests/security/verificar_login_externo.py": _FIRMAS_BATERIA,
    "tests/security/verificar_personal.py": _FIRMAS_BATERIA,
    "tests/security/verificar_registro.py": _FIRMAS_BATERIA,
    "tests/security/verificar_sesion.py": _FIRMAS_BATERIA,
    "tests/security/verificar_spa.py": _FIRMAS_BATERIA,
    "tests/security/verificar_unitarios.py": _FIRMAS_BATERIA,
    "tests/security/verificar_web.py": _FIRMAS_BATERIA,
    "tests/funcionales/lanzar.py": {"p": ("texto",), "pasa": ("cond", "texto"), "sinc": ("texto",),
                                    "negativo": ("nombre", "cond", "control_ok")},
}
# K5c: los dos cuerpos canónicos de p() (sin y con lineas_salida); el de
# solo_terminal() es el primero. Empiezan por el escape: un salto o un retorno
# de carro dentro de texto no puede crear otra línea en el log, que el filtro
# lee línea a línea. Solo p() y solo_terminal() llaman a print().
CUERPO_P = ('texto = texto.replace("\\r", "\\\\r").replace("\\n", "\\\\n")\n'
            "print(texto, flush=True)\n")
CUERPO_P_SALIDA = CUERPO_P + "lineas_salida.append(texto)\n"
CON_PRINT = ("p", "solo_terminal")
# C-b: otras formas de escribir en la salida, prohibidas fuera de p() y
# solo_terminal(): cualquier uso de sys.stdout o sys.stderr, os.write,
# builtins.print, las funciones de traceback que imprimen y logging.
ESCRITURAS_PROHIBIDAS = {("sys", "stdout"), ("sys", "stderr"), ("sys", "__stdout__"), ("sys", "__stderr__"),
                         ("os", "write"), ("builtins", "print"), ("traceback", "print_exc"),
                         ("traceback", "print_exception"), ("traceback", "print_stack")}
# warnings también: warnings.warn escribe en stderr sin pasar por p().
MODULOS_PROHIBIDOS = ("logging", "warnings")
# Pasada mínima de la oleada 0: los módulos con escrituras de la tabla de
# arriba. Un alias suyo (import sys as s, s = sys, from sys import ...) o un
# getattr no constante esquivarían la comparación por nombre literal, así que
# fuera de la forma <módulo>.<atributo> dan motivo. Medido por AST en los 22
# ficheros del alcance: ningún alias, ningún from-import de estos módulos y
# solo un uso desnudo, getattr(os, "O_NOFOLLOW", 0) en modos_montaje.
MODULOS_SALIDA = ("builtins", "os", "sys", "traceback")
# Salidas indirectas: exit() y quit() (de site) y sys.exit con un argumento que
# no es entero imprimen ese argumento en stderr sin escapar. Se tratan como
# escrituras también cuando llegan por getattr o por builtins.
SALIDAS_INDIRECTAS = {("sys", "exit"), ("builtins", "exit"), ("builtins", "quit")}
# 2.ª vuelta: lista blanca de atributos de sys, los únicos que usan los 22
# ficheros (medido por AST: argv, executable y exit). Cualquier otro da
# motivo: cierra sys.modules["sys"].stdout, sys.__dict__["stdout"] y
# sys.excepthook = h, que llegan a la salida sin nombrar stdout.
ATRIBUTOS_SYS = ("argv", "executable", "exit")
# Nombres prohibidos en cualquier uso: exit y quit imprimen su argumento,
# __builtins__ es builtins con otro nombre, __import__ cargaría un módulo sin
# import (y sin la regla de alias) e input escribe su texto en stdout. Ninguno
# se usa en el alcance (medido por AST).
NOMBRES_PROHIBIDOS = ("exit", "quit", "__builtins__", "__import__", "input")
# Límite declarado para la condición C (siguiente oleada): open(1, "w"),
# os.fdopen, os.system y subprocess sin captura siguen escribiendo en la
# salida sin pasar por p(); también la ligadura de main desde otro fichero,
# gc (gc.get_referrers) y lo que haga el código que ejecuta un exec (por eso
# un exec en el fichero invalida main). K5 lee formas, no sigue descriptores
# ni datos.
# K5d: el primer trozo del argumento de p() es literal de texto, salvo estas
# excepciones, con su cuenta exacta (el texto del argumento, ast.unparse). En
# ejecutar_ci.py, linea son las líneas ya filtradas y USO el texto de uso.
EXCEPCIONES_K5D = {"tests/security/ejecutar_ci.py": {"linea": 5, "USO": 2}}
# Límite declarado (plan v9): K5 lee formas, no sigue datos. Con K5d cada p()
# empieza por un literal, así que el límite queda en los valores que pasan por
# una variable, una excepción capturada o un valor derivado y acaban DENTRO de
# un mensaje de resultado (por ejemplo, un diccionario de respuesta entero en
# una línea PASA, externo l.833 "({lista})"): eso no se detecta aquí. Lo cubren los detectores exacto y de forma de
# ejecutar_ci.py para los secretos reales; queda el residuo de los secretos
# sintéticos de TEMPORAL (el client_secret de externo). La causa raíz (registrar
# lo capturado y que p() lo sustituya) es la condición C de la siguiente oleada.
LANZAR = "tests/funcionales/lanzar.py"
EXCLUSIONES_PERMITIDAS = ("secrets",)
EJECUTAR_CI = "tests/security/ejecutar_ci.py"
ESPERADO_PRECONTROL = {"umask": "0077", "checkout": "700", "app/cripto.py": "600", "fichero_nuevo": "600"}
# Regla de up (oleada 1b, §5.3): las opciones de "docker compose up" que usa
# hoy el árbol, en dos conjuntos literales cerrados.
OPCIONES_CON_VALOR_UP = ("--wait-timeout",)
OPCIONES_SIN_VALOR_UP = ("-d", "--build", "--wait", "--force-recreate", "--no-deps")
# Construida por partes para que este fichero no se detecte a sí mismo.
CADENA_SIN_C1 = ("CANARIO_" + "SIN_C1").encode()
# C5 (plan de la oleada 1b, §2): cada COPY o ADD del contexto de las dos
# imágenes es de la tabla, sin --chmod y seguido de su RUN con ORDEN_C5 sobre
# su destino (ficheros 644 y directorios 755 de root, sea cual sea el modo del
# anfitrión), o está en la lista de exentos con su porqué. Un COPY nuevo que
# no está en ninguna de las dos da motivo: si no, entraría con el modo del
# anfitrión sin que nadie lo decida. Sin --chmod: con a=r,u+w,a+X un fichero
# en 755 salió 755 en el run 2 (BuildKit da x con X si ya tenía alguna).
# Desde el plan C4 son los cinco Dockerfiles del repositorio (los de redis y
# mailpit son nuevos; db/Dockerfile entra también, para que la lista sea la de
# todos los Dockerfiles: lo exige _reglas_c4). Los tres sin COPY tienen sus
# entradas vacías en las tablas: un COPY nuevo en ellos da motivo, y la regla
# de "# syntax=" también los cubre.
DOCKERFILES_C5 = ("Dockerfile", "proxy/Dockerfile", "db/Dockerfile", "redis_imagen/Dockerfile", "mailpit/Dockerfile")
# Literal propio, escrito a mano; DESTINO es el destino de cada COPY.
ORDEN_C5 = "find DESTINO -type d -exec chmod 0755 {} + && find DESTINO -type f -exec chmod 0644 {} +"
# Origen y destino de cada COPY de la tabla, y el destino de su RUN.
TABLA_C5 = {
    "Dockerfile": {"app/ /srv/app/": "/srv/app"},
    "proxy/Dockerfile": {"Caddyfile Caddyfile.produccion global.caddy servidor.caddy comun.caddy /etc/caddy/":
                         "/etc/caddy",
                         "estatico/ /srv/estatico/": "/srv/estatico"},
    "db/Dockerfile": {},
    "redis_imagen/Dockerfile": {},
    "mailpit/Dockerfile": {},
}
# El control de C5 de ejecutar_ci.py (BASES_CONTROL_C5) se construye sobre la
# base final de cada imagen: la última etapa de su Dockerfile.
DOCKERFILE_DE_BASE_C5 = {"api": "Dockerfile", "proxy": "proxy/Dockerfile"}
# Fuera de la tabla, la línea entera y literal:
# - Dockerfile, requirements.txt: lo lee root en la etapa de construcción
#   (pip install), y esa etapa no llega a la imagen final.
# - proxy/Dockerfile, los tres COPY --from=spa: --chown=node, y quien los lee
#   (npm y ng build, como node) es su dueño. Tampoco llegan a la imagen final.
#   Y el de caddy/, igual: lo lee nobody, su dueño, en la etapa que compila.
EXENTOS_C5 = {
    "Dockerfile": ("COPY requirements.txt /tmp/requirements.txt",),
    "proxy/Dockerfile": ("COPY --from=spa --chown=node:node package.json package-lock.json .npmrc ./",
                         ("COPY --from=spa --chown=node:node angular.json tsconfig.json tsconfig.app.json "
                          "tsconfig.spec.json ./"),
                         "COPY --from=spa --chown=node:node src/ src/",
                         "COPY --chown=65534:65534 caddy/go.mod caddy/go.sum caddy/main.go ./"),
    "db/Dockerfile": (),
    "redis_imagen/Dockerfile": (),
    "mailpit/Dockerfile": (),
}
# COPY --from=<etapa>: copian de otra etapa de la misma imagen, no del
# contexto, así que no son de C5.
ETAPAS_C5 = {"Dockerfile": ("construccion",), "proxy/Dockerfile": ("compilacion", "compilacion_caddy"),
             "db/Dockerfile": (), "redis_imagen/Dockerfile": (), "mailpit/Dockerfile": ()}


def p(texto=""):
    # Un salto de línea o un retorno de carro dentro de texto no puede crear
    # otra línea en el log: el filtro del CI publica línea a línea (K5c).
    texto = texto.replace("\r", "\\r").replace("\n", "\\n")
    print(texto, flush=True)


# ---------------------------------------------------------------------------
# Lector del subconjunto de YAML
# ---------------------------------------------------------------------------

class FueraDelSubconjunto(Exception):
    pass


PATRON_CLAVE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
PATRON_ENTERO = re.compile(r"-?[0-9]+")


def _escalar(texto):
    t = texto.strip()
    if t == "":
        return None
    if t[0] in "&*":
        raise FueraDelSubconjunto("ancla o alias")
    if t[0] == "{":
        if t == "{}" or re.fullmatch(r"\{\}\s+#.*", t):
            return {}
        raise FueraDelSubconjunto("flujo {...}")
    if t[0] == "[":
        raise FueraDelSubconjunto("flujo [...]")
    if t[0] in "|>!%@`?":
        raise FueraDelSubconjunto(f"escalar que empieza por {t[0]}")
    if t[0] == "'":
        valor, i = [], 1
        while True:
            if i >= len(t):
                raise FueraDelSubconjunto("comilla simple sin cerrar")
            if t[i] == "'":
                if t[i + 1:i + 2] == "'":
                    valor.append("'")
                    i += 2
                    continue
                break
            valor.append(t[i])
            i += 1
        resto = t[i + 1:].strip()
        if resto and not resto.startswith("#"):
            raise FueraDelSubconjunto("texto detras de una comilla")
        return "".join(valor)
    if t[0] == '"':
        valor, i = [], 1
        while True:
            if i >= len(t):
                raise FueraDelSubconjunto("comilla doble sin cerrar")
            c = t[i]
            if c == "\\":
                siguiente = t[i + 1:i + 2]
                if siguiente not in ('"', "\\"):
                    raise FueraDelSubconjunto("escape no admitido")
                valor.append(siguiente)
                i += 2
                continue
            if c == '"':
                break
            valor.append(c)
            i += 1
        resto = t[i + 1:].strip()
        if resto and not resto.startswith("#"):
            raise FueraDelSubconjunto("texto detras de una comilla")
        return "".join(valor)
    corte = t.find(" #")
    if corte != -1:
        t = t[:corte].rstrip()
    if ": " in t or t.endswith(":"):
        raise FueraDelSubconjunto("escalar con dos puntos")
    if t in ("true", "false"):
        return t == "true"
    if t in ("null", "~"):
        return None
    if PATRON_ENTERO.fullmatch(t):
        return int(t)
    return t


class _Lector:
    def __init__(self, texto):
        if "\t" in texto:
            raise FueraDelSubconjunto("tabulador")
        self.lineas = texto.split("\n")
        self.i = 0
        self.virtuales = {}

    def _actual(self):
        while self.i < len(self.lineas):
            if self.i in self.virtuales:
                return self.virtuales[self.i]
            cruda = self.lineas[self.i]
            contenido = cruda.strip()
            if not contenido or contenido.startswith("#"):
                self.i += 1
                continue
            if contenido in ("---", "...") or cruda.startswith("%"):
                raise FueraDelSubconjunto("varios documentos o directivas")
            return len(cruda) - len(cruda.lstrip(" ")), contenido
        return None

    def _avanzar(self):
        self.virtuales.pop(self.i, None)
        self.i += 1

    def documento(self):
        valor = self._nodo(0)
        if self._actual() is not None:
            raise FueraDelSubconjunto(f"sangria inesperada en la linea {self.i + 1}")
        return valor

    def _nodo(self, minimo):
        actual = self._actual()
        if actual is None or actual[0] < minimo:
            return None
        sangria, contenido = actual
        if contenido == "-" or contenido.startswith("- "):
            return self._secuencia(sangria)
        return self._mapa(sangria)

    def _mapa(self, sangria):
        resultado = {}
        while True:
            actual = self._actual()
            if actual is None or actual[0] < sangria:
                return resultado
            if actual[0] > sangria:
                raise FueraDelSubconjunto(f"sangria inesperada en la linea {self.i + 1}")
            contenido = actual[1]
            if contenido == "-" or contenido.startswith("- "):
                raise FueraDelSubconjunto(f"secuencia dentro de un mapa en la linea {self.i + 1}")
            if contenido.startswith("<<"):
                raise FueraDelSubconjunto("fusion <<:")
            if contenido.endswith(":") and ": " not in contenido:
                clave, resto = contenido[:-1], ""
            elif ": " in contenido:
                clave, resto = contenido.split(": ", 1)
            else:
                raise FueraDelSubconjunto(f"linea sin clave en la linea {self.i + 1}")
            if not PATRON_CLAVE.fullmatch(clave):
                raise FueraDelSubconjunto(f"clave fuera del subconjunto: {clave!r}")
            if clave in resultado:
                raise FueraDelSubconjunto(f"clave duplicada: {clave}")
            resto = resto.strip()
            if resto.startswith("#"):
                resto = ""
            self._avanzar()
            if resto == "":
                resultado[clave] = self._nodo(sangria + 1)
            elif resto in ("|", "|-"):
                resultado[clave] = self._bloque(sangria, resto)
            else:
                resultado[clave] = _escalar(resto)

    def _secuencia(self, sangria):
        resultado = []
        while True:
            actual = self._actual()
            if actual is None or actual[0] < sangria:
                return resultado
            if actual[0] > sangria:
                raise FueraDelSubconjunto(f"sangria inesperada en la linea {self.i + 1}")
            contenido = actual[1]
            if not (contenido == "-" or contenido.startswith("- ")):
                return resultado
            elemento = contenido[1:].lstrip(" ")
            if elemento == "":
                self._avanzar()
                resultado.append(self._nodo(sangria + 1))
            elif elemento.startswith("-"):
                raise FueraDelSubconjunto("secuencia anidada en una linea")
            elif elemento[0] not in "'\"" and (": " in elemento or elemento.endswith(":")):
                interior = sangria + len(contenido) - len(elemento)
                self.virtuales[self.i] = (interior, elemento)
                resultado.append(self._mapa(interior))
            else:
                self._avanzar()
                resultado.append(_escalar(elemento))

    def _bloque(self, sangria, indicador):
        contenido, sangria_bloque = [], None
        while self.i < len(self.lineas):
            cruda = self.lineas[self.i]
            if cruda.strip() == "":
                contenido.append("")
                self.i += 1
                continue
            propia = len(cruda) - len(cruda.lstrip(" "))
            if propia <= sangria:
                break
            if sangria_bloque is None:
                sangria_bloque = propia
            if propia < sangria_bloque:
                raise FueraDelSubconjunto("bloque mal sangrado")
            contenido.append(cruda[sangria_bloque:])
            self.i += 1
        while contenido and contenido[-1] == "":
            contenido.pop()
        return "\n".join(contenido) + ("\n" if indicador == "|" and contenido else "")


def cargar_yaml(texto):
    return _Lector(texto).documento()


# ---------------------------------------------------------------------------
# Reglas
# ---------------------------------------------------------------------------

def _texto(arbol, ruta):
    return arbol[ruta].decode("utf-8", "replace")


def _reglas_github(arbol, motivos):
    for ruta in sorted(r for r in arbol if r.startswith(".github/")):
        resto = ruta[len(".github/"):]
        if resto == "dependabot.yml":
            continue
        if resto.startswith("workflows/"):
            if ruta not in (CI, CONTROL, VIGILANCIA):
                motivos.append(f"fichero fuera de la lista blanca: {ruta}")
        elif "/" in resto:
            motivos.append(f"directorio fuera de la lista blanca: .github/{resto.split('/')[0]}/")
        else:
            motivos.append(f"fichero fuera de la lista blanca: {ruta}")
    # Los tres workflows son obligatorios: sin vigilancia.yml nadie repetiría
    # los escaneos entre los cron semanales de ci.yml, y nada lo diría.
    for ruta in (CI, CONTROL, VIGILANCIA, DEPENDABOT):
        if ruta not in arbol:
            motivos.append(f"falta {ruta}")


def _permisos(valor, motivos):
    if isinstance(valor, str):
        motivos.append(f"permisos globales: {valor}")
    elif isinstance(valor, dict):
        for permiso, nivel in valor.items():
            if nivel not in ("read", "none"):
                motivos.append(f"permiso de escritura: {permiso}")
    elif valor is not None:
        motivos.append("permisos con una forma no admitida")


def _expresiones(texto):
    return [m.group(1).strip() for m in re.finditer(r"\$\{\{(.*?)\}\}", texto)]


def _reglas_run(run, motivos):
    if "|| true" in run:
        motivos.append("|| true en run")
    if "set +e" in run:
        motivos.append("set +e en run")
    if re.search(r"\bsudo\b", run):
        motivos.append("sudo en run")
    if "--privileged" in run or "/var/run/docker.sock" in run or "docker login" in run:
        motivos.append("docker privilegiado, socket o login en run")
    if "--conservar" in run:
        motivos.append("opcion --conservar en el CI")
    for bateria in re.findall(r"verificar_[a-z_]+\.py", run):
        if bateria != "verificar_ci.py":
            motivos.append(f"bateria sin filtro: {bateria}")
    if "tests/funcionales/lanzar.py" in run:
        motivos.append("lanzador sin filtro: tests/funcionales/lanzar.py")
    # C5 de dependencias, commit 1: la auditoría solo entra por
    # ejecutar_ci.py auditoria pip|npm, que filtra el log. Lanzada a mano en un
    # run, sus líneas sangradas (los avisos y los paquetes) irían al log
    # público sin filtro.
    if "auditar_dependencias.py" in run:
        motivos.append("auditoria sin filtro: auditar_dependencias.py")
    # C7 + SBOM: ningún workflow descarga artefactos (plan v2.2, §1.6). Un
    # run que los bajara metería en el runner algo que no viene del checkout
    # ni de ninguna orden revisada.
    if "gh run download" in run or "/artifacts" in run:
        motivos.append("descarga de artefactos en un run")
    for expresion in _expresiones(run):
        if "github.event" in expresion:
            motivos.append("expresion prohibida en run: github.event")
        elif "github.head_ref" in expresion:
            motivos.append("expresion prohibida en run: github.head_ref")
        else:
            motivos.append(f"expresion prohibida en run: {expresion}")


def _reglas_uses(uses, paso, motivos):
    if not isinstance(uses, str):
        motivos.append("uses con una forma no admitida")
        return
    if uses.startswith("./"):
        motivos.append("accion local: ./")
        return
    if uses.startswith("docker://"):
        motivos.append("accion docker://")
        return
    nombre, _, referencia = uses.partition("@")
    if not re.fullmatch(r"[0-9a-f]{40}", referencia):
        motivos.append(f"accion sin SHA de 40 hex: {uses}")
    if nombre not in ACCIONES_PERMITIDAS:
        motivos.append(f"accion fuera de la lista blanca: {nombre}")
        return
    if nombre == "actions/upload-artifact":
        # Sus campos y su sitio los mira _reglas_subida; aquí, el SHA.
        if re.fullmatch(r"[0-9a-f]{40}", referencia) and referencia != SHA_UPLOAD:
            motivos.append("SHA de upload-artifact distinto del literal")
        return
    if re.fullmatch(r"[0-9a-f]{40}", referencia) and referencia != SHA_CHECKOUT:
        motivos.append("SHA de checkout distinto del literal")
    con = paso.get("with") if isinstance(paso.get("with"), dict) else {}
    if con.get("persist-credentials") is not False:
        motivos.append("checkout sin persist-credentials: false")


def _reglas_comunes(ruta, doc, texto, motivos):
    if not isinstance(doc, dict):
        motivos.append(f"{ruta} no es un mapa")
        return
    disparadores = doc.get("on")
    if isinstance(disparadores, dict):
        nombres = list(disparadores)
    elif isinstance(disparadores, list):
        nombres = [d if isinstance(d, str) else repr(d) for d in disparadores]
    else:
        nombres = [str(disparadores)]
    for nombre in nombres:
        if nombre not in DISPARADORES[ruta]:
            motivos.append(f"disparador prohibido: {nombre}")
    if isinstance(disparadores, dict):
        if isinstance(disparadores.get("pull_request"), dict):
            for filtro in disparadores["pull_request"]:
                motivos.append(f"filtro en pull_request: {filtro}")
        elif disparadores.get("pull_request") is not None:
            motivos.append("pull_request con una forma no admitida")
        manual = disparadores.get("workflow_dispatch")
        if isinstance(manual, dict) and "inputs" in manual:
            motivos.append("workflow_dispatch con inputs")
    if doc.get("permissions") != {}:
        motivos.append("falta permissions: {} en la raiz")
    _permisos(doc.get("permissions"), motivos)
    if "env" in doc:
        motivos.append("env en la raiz del workflow")
    if "ACTIONS_ALLOW_UNSECURE_COMMANDS" in texto:
        motivos.append("ACTIONS_ALLOW_UNSECURE_COMMANDS")
    if "secrets." in texto:
        motivos.append("referencia a secrets.")
    for prohibida in RUTAS_PROHIBIDAS:
        if prohibida in texto:
            motivos.append(f"ruta prohibida en el CI: {prohibida}")
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        motivos.append("jobs ausente o con una forma no admitida")
        return
    for nombre, job in jobs.items():
        if not isinstance(job, dict):
            motivos.append(f"job con una forma no admitida: {nombre}")
            continue
        if "uses" in job:
            motivos.append("workflow reutilizable a nivel de job")
        if "container" in job:
            motivos.append("container en un job")
        if "services" in job:
            motivos.append("services en un job")
        if "continue-on-error" in job:
            motivos.append("continue-on-error en un job")
        if not isinstance(job.get("timeout-minutes"), int) or isinstance(job.get("timeout-minutes"), bool):
            motivos.append(f"job sin timeout-minutes: {nombre}")
        elif ruta == CI and job.get("timeout-minutes") != TIMEOUTS.get(nombre):
            motivos.append(f"timeout distinto del literal: {nombre}")
        if "uses" not in job and job.get("runs-on") != RUNNER:
            motivos.append(f"runner no permitido: {job.get('runs-on')}")
        _permisos(job.get("permissions"), motivos)
        if "env" in job:
            motivos.append(f"env a nivel de job: {nombre}")
        pasos = job.get("steps")
        if "uses" in job:
            continue
        if not isinstance(pasos, list) or not pasos:
            motivos.append(f"job sin pasos: {nombre}")
            continue
        primero = pasos[0] if isinstance(pasos[0], dict) else {}
        if primero.get("name") == "ImageOS e ImageVersion":
            if 'test -n "$ImageVersion"' not in str(primero.get("run")):
                motivos.append("paso de ImageVersion sin comprobar que no este vacia")
            elif primero.get("run") != PASO_IMAGEN:
                motivos.append(f"paso de ImageVersion distinto del literal: {nombre}")
        else:
            motivos.append(f"job sin paso de ImageVersion: {nombre}")
        for paso in pasos:
            if not isinstance(paso, dict):
                motivos.append(f"paso con una forma no admitida en {nombre}")
                continue
            if "continue-on-error" in paso:
                motivos.append("continue-on-error en un paso")
            # La única excepción: el if de las subidas de ci.yml, que
            # _reglas_subida exige que sea exactamente always().
            if "if" in paso and not (ruta == CI and _es_subida(paso)):
                motivos.append("if de paso fuera de la lista blanca")
            if "uses" in paso:
                _reglas_uses(paso["uses"], paso, motivos)
            if "run" in paso:
                _reglas_run(str(paso["run"]), motivos)


def _es_subida(paso):
    return isinstance(paso, dict) and str(paso.get("uses", "")).startswith("actions/upload-artifact@")


def _con_de(paso):
    return paso.get("with") if isinstance(paso.get("with"), dict) else {}


def _reglas_subida(ruta, doc, motivos):
    """C7 + SBOM (plan v2.2, §1.5 y §1.6), una regla por campo: en ci.yml, los
    19 jobs de JOBS_JUNIT suben su junit como último paso (escaneos y
    unitarios, como penúltimo, y el SBOM o la cobertura como último:
    SUBIDAS_EXTRA) y ningún otro job sube nada; cada
    subida, con su if, su name, su path, su retention-days y su
    if-no-files-found literales y sin otras claves (el SHA lo mira
    _reglas_uses). En vigilancia.yml y control-token.yml, ninguna subida:
    vigilancia genera y sanea el SBOM, pero no lo sube."""
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
        return
    for nombre, job in doc["jobs"].items():
        if not isinstance(job, dict) or not isinstance(job.get("steps"), list):
            continue
        pasos = job["steps"]
        subidas = [i for i, paso in enumerate(pasos) if _es_subida(paso)]
        if ruta != CI:
            if subidas:
                motivos.append(f"subida en {ruta.rsplit('/', 1)[1]}: {nombre}")
            continue
        extra = [SUBIDAS_EXTRA[nombre][0]] if nombre in SUBIDAS_EXTRA else []
        esperadas = ["junit", *extra] if nombre in JOBS_JUNIT else []
        # La clase la da el name del artefacto; cualquier otro name cuenta como
        # junit y falla en su literal.
        nombres = [_con_de(pasos[i]).get("name") for i in subidas]
        clases = [n if n in ("sbom", "cobertura") else "junit" for n in nombres]
        for clase in esperadas:
            if clase not in clases:
                motivos.append(f"subida ausente: {nombre}")
        # Sitio: exactamente las esperadas, sin repetir, en su orden y como
        # últimos pasos (en un job que no está en JOBS_JUNIT, ninguna).
        if clases and (clases != esperadas or subidas != list(range(len(pasos) - len(esperadas), len(pasos)))):
            motivos.append(f"subida fuera de su sitio: {nombre}")
        for i, clase in zip(subidas, clases):
            if clase not in esperadas:
                continue
            paso, con = pasos[i], _con_de(pasos[i])
            literal = subida_junit(nombre) if clase == "junit" else SUBIDAS_EXTRA[nombre][1]
            if paso.get("if") != "always()":
                motivos.append(f"subida: if distinto de always(): {nombre}")
            for campo in ("name", "path", "retention-days", "if-no-files-found"):
                if con.get(campo) != literal[campo]:
                    motivos.append(f"subida: {campo} distinto del literal: {nombre}")
            # Ninguna otra entrada de with (overwrite, include-hidden-files,
            # archive...) ni otra clave del paso (env, working-directory...):
            # cambiarían lo que sale del runner sin tocar ningún campo vigilado.
            if set(con) != set(literal):
                motivos.append(f"subida: with con claves distintas de las literales: {nombre}")
            if set(paso) != set(CLAVES_PASO_SUBIDA) or paso.get("name") != clase:
                motivos.append(f"subida: paso con claves o nombre distintos de los literales: {nombre}")


def _pasos_run(job):
    return [p["run"].strip() for p in job.get("steps") or [] if isinstance(p, dict) and isinstance(p.get("run"), str)]


def _reglas_ordenes(nombre, job, motivos):
    """El checkout como segundo paso, el clon entero en escaneos y las órdenes
    iguales a ORDENES, en un job de ci.yml o de vigilancia.yml (C6: la misma
    comprobación en los dos, para que una copia no se aparte del original)."""
    if nombre not in ORDENES or "uses" in job:
        return
    pasos = job.get("steps") or []
    checkout = pasos[1] if len(pasos) > 1 and isinstance(pasos[1], dict) else {}
    if not str(checkout.get("uses", "")).startswith("actions/checkout@"):
        motivos.append(f"el segundo paso no es el checkout: {nombre}")
    con = checkout.get("with") if isinstance(checkout.get("with"), dict) else {}
    if nombre == "escaneos" and con.get("fetch-depth") != 0:
        motivos.append("escaneos con clon superficial")
    ordenes = _pasos_run(job)[1:]
    if ordenes != ORDENES[nombre]:
        otra = [re.fullmatch(r"python3 tests/security/ejecutar_ci\.py bateria (\S+)", o) for o in ordenes]
        if nombre in BATERIAS and any(m and m.group(1) != nombre for m in otra):
            motivos.append(f"job y bateria no coinciden: {nombre}")
        else:
            motivos.append(f"ordenes distintas del literal en {nombre}")


def _reglas_ci(doc, texto, motivos):
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
        return
    if "github.token" in texto:
        motivos.append("github.token en ci.yml")
    disparadores = doc.get("on") if isinstance(doc.get("on"), dict) else {}
    if "push" in disparadores and disparadores.get("push") != {"branches": ["main"]}:
        motivos.append("push distinto del literal (solo main)")
    if "schedule" in disparadores and disparadores.get("schedule") != [{"cron": "17 6 * * 1"}]:
        motivos.append("schedule distinto del literal")
    if doc.get("concurrency") != CONCURRENCIA_LITERAL:
        motivos.append("concurrency distinta del literal")
    for linea in texto.splitlines():
        limpia = linea.strip()
        if ("${{" in limpia and limpia != f"group: {GRUPO_LITERAL}" and not limpia.startswith("R: ")
                and limpia not in EXPRESIONES_SUBIDA):
            motivos.append("expresion fuera de la lista blanca en ci.yml")
    jobs = doc["jobs"]
    for nombre in jobs:
        if nombre not in JOBS_CI:
            motivos.append(f"job fuera de la lista blanca: {nombre}")
    for nombre in JOBS_CI:
        if nombre not in jobs:
            motivos.append(f"job ausente: {nombre}")
    for nombre, job in jobs.items():
        if not isinstance(job, dict):
            continue
        for paso in job.get("steps") or []:
            if not isinstance(paso, dict) or not isinstance(paso.get("env"), dict):
                continue
            for clave, valor in paso["env"].items():
                if "${{" in str(valor) and not (nombre == "veredicto" and clave == "R"):
                    motivos.append("expresion no permitida en el env de veredicto" if nombre == "veredicto"
                                   else "expresion en env de ci.yml")
        _reglas_ordenes(nombre, job, motivos)
    veredicto = jobs.get("veredicto")
    if not isinstance(veredicto, dict):
        return
    if veredicto.get("if") != "always()":
        motivos.append("veredicto sin if: always()")
    necesita = veredicto.get("needs")
    if not isinstance(necesita, list) or sorted(map(str, necesita)) != sorted(ORDEN_R) or len(necesita) != 23:
        motivos.append("veredicto no depende de los 23 jobs")
    pasos = [p for p in veredicto.get("steps") or [] if isinstance(p, dict)]
    if len(pasos) != 2 or not isinstance(pasos[-1].get("env"), dict):
        motivos.append("veredicto con pasos distintos de los literales")
        return
    r = str(pasos[-1]["env"].get("R"))
    if "success" in r.split(","):
        motivos.append("veredicto con un resultado fijo")
    if r != R_LITERAL:
        motivos.append("veredicto: R distinta del literal")
    if str(pasos[-1].get("run")).strip() != TEST_LITERAL:
        motivos.append("veredicto: cadena de test distinta del literal")


def _reglas_vigilancia(doc, texto, motivos):
    """C6 (plan C6 v2, §1): vigilancia.yml, además de _reglas_comunes (que ya
    exige permissions: {} en la raíz, workflow_dispatch sin inputs, un
    timeout en cada job, el checkout por SHA y persist-credentials: false).
    Los jobs, exactamente los de JOBS_VIGILANCIA: uno más ampliaría lo que
    corre cada día sin revisión. Los permisos de cada job, exactamente
    contents: read, ni más ni menos. Las órdenes, las de ORDENES (todo pasa
    por el filtro de ejecutar_ci.py), los timeouts, los de TIMEOUTS, el cron,
    CRON_VIGILANCIA, la concurrency, CONCURRENCIA_LITERAL, y ninguna expresión
    salvo la línea del grupo: nada del evento llega a un run ni a un env."""
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
        return
    for clave in doc:
        if clave not in CLAVES_RAIZ_VIGILANCIA:
            motivos.append(f"clave de raiz fuera de la lista blanca en vigilancia.yml: {clave}")
    disparadores = doc.get("on") if isinstance(doc.get("on"), dict) else {}
    if disparadores.get("schedule") != [{"cron": CRON_VIGILANCIA}]:
        motivos.append("schedule distinto del literal en vigilancia.yml")
    if doc.get("concurrency") != CONCURRENCIA_LITERAL:
        motivos.append("concurrency distinta del literal en vigilancia.yml")
    for linea in texto.splitlines():
        limpia = linea.strip()
        if "${{" in limpia and limpia != f"group: {GRUPO_LITERAL}":
            motivos.append("expresion fuera de la lista blanca en vigilancia.yml")
    jobs = doc["jobs"]
    for nombre in jobs:
        if nombre not in JOBS_VIGILANCIA:
            motivos.append(f"job fuera de la lista blanca en vigilancia.yml: {nombre}")
    for nombre in JOBS_VIGILANCIA:
        if nombre not in jobs:
            motivos.append(f"job ausente en vigilancia.yml: {nombre}")
    for nombre, job in jobs.items():
        if not isinstance(job, dict):
            continue
        for clave in job:
            if clave not in CLAVES_JOB_VIGILANCIA:
                motivos.append(f"clave de job fuera de la lista blanca en vigilancia.yml: {nombre}: {clave}")
        if job.get("permissions") != {"contents": "read"}:
            motivos.append(f"permisos distintos de contents: read en vigilancia.yml: {nombre}")
        # Sin timeout ya lo dice _reglas_comunes; aquí solo el valor.
        minutos = job.get("timeout-minutes")
        if isinstance(minutos, int) and not isinstance(minutos, bool) and minutos != TIMEOUTS.get(nombre):
            motivos.append(f"timeout distinto del literal en vigilancia.yml: {nombre}")
        _reglas_ordenes(nombre, job, motivos)


def _reglas_control(doc, texto, motivos):
    con_expresion = [linea.strip() for linea in texto.splitlines() if "${{" in linea]
    if con_expresion != [LINEA_TOKEN]:
        motivos.append("expresion no permitida en control-token.yml")


def _llamadas(arbol_ast, nombre):
    return [n for n in ast.walk(arbol_ast) if isinstance(n, ast.Call)
            and ((isinstance(n.func, ast.Name) and n.func.id == nombre)
                 or (isinstance(n.func, ast.Attribute) and n.func.attr == nombre))]


_CACHE_AST = {}
_CACHE_K5 = {}
# Vuelta final: _llamadas y llamadas_c1 sobre un fichero entero recorrían su
# árbol en cada revisar (el 86 % del tiempo con cProfile). Caché con la misma
# clave que _analizar, el contenido en bytes, más el nombre buscado: nunca la
# ruta ni id(), que no cambian cuando un mutante cambia el fichero. El valor
# es una tupla, para que nadie pueda modificar lo guardado.
_CACHE_LLAMADAS = {}
_CACHE_C1 = {}
# Regla de up (oleada 1b, §5.3), con la misma caché por fichero y contenido.
_CACHE_UP = {}
# Paso 1 del plan verificar-ci-rapido v3.1: con cProfile, revisar() era el 99 %
# del tiempo y ast.walk el 76 %; _valor_unico recorría el módulo entero por
# cada nombre, 18 veces por revisar y en cada mutante, aunque el mutante no
# hubiera tocado esos bytes. La causa raíz es repetir el recorrido sobre el
# mismo contenido, así que el índice de ligaduras se calcula con un solo
# recorrido por contenido. Clave, el contenido en bytes, como _CACHE_AST:
# nunca la ruta (no cambia cuando un mutante cambia el fichero) ni id()
# (_modulo crea un módulo vacío nuevo cuando falta el fichero o no se analiza,
# y el id de uno ya liberado se reutiliza). Cada valor es un mapeo de solo
# lectura de tuplas, para que nadie pueda modificar lo guardado.
_CACHE_LIGADURAS = {}
_INDICE_VACIO = types.MappingProxyType({})
# Paso 2 del plan verificar-ci-rapido v3.1: _reglas_medida recorría con
# ast.walk el árbol entero de cada batería, y hacía ast.dump de cada copia y
# de su referencia, en cada revisar y en cada mutante, aunque el mutante no
# hubiera tocado esos bytes. El índice de _indice_medida se calcula una vez
# por contenido. Clave, el contenido en bytes, como _CACHE_AST y
# _CACHE_LIGADURAS: nunca la ruta (no cambia cuando un mutante cambia el
# fichero) ni id(). Es un dict para que el arnés lo vacíe con las demás
# cachés _CACHE*. El valor es una tupla de tuplas, para que nadie pueda
# modificar lo guardado, y solo lleva nodos, el bool "dentro" y los volcados:
# nunca motivos ni el resultado de comparar una copia con su referencia, que
# dependen de los dos contenidos y se calculan en cada revisar().
_CACHE_MEDIDA = {}
# Paso 3 del plan verificar-ci-rapido v3.1: _reglas_spa_marcas hacía cuatro
# ast.walk del módulo entero de verificar_spa.py y, en cada navegación, cuatro
# recorridos de su función con ast.unparse de cada llamada, en cada revisar()
# y en cada mutante, aunque solo 11 de los 513 tocan ese fichero. El índice de
# _indice_spa (y la parte de las navegaciones, _navegaciones_spa, que solo se
# calcula con el inventario bien formado) se calcula una vez por contenido.
# Clave, el contenido en bytes, como _CACHE_AST: nunca la ruta (no cambia
# cuando un mutante cambia el fichero) ni id(). Son dicts para que el arnés
# los vacíe con las demás cachés _CACHE*. Los valores solo llevan nodos de
# _CACHE_AST, cadenas, números, None, tuplas y mapeos de solo lectura: nunca
# un motivo ni una comparación con una constante o una forma sellada, que se
# hacen en cada revisar() (una constante cacheada no la vería el diferencial
# contra la referencia; la ve control_indice_spa).
_CACHE_SPA = {}
# Cobertura: si un .py de app/ lleva una exclusión de coverage, por contenido,
# como _CACHE_AST: cada mutante cambia como mucho un fichero.
_CACHE_EXCLUSION = {}
_CACHE_SPA_NAV = {}


def _condicion_literal(nodo):
    """La condición de un IfExp admitida: un nombre, o "x is None" / "x is
    not None"."""
    if isinstance(nodo, ast.Name):
        return True
    return (isinstance(nodo, ast.Compare) and isinstance(nodo.left, ast.Name) and len(nodo.ops) == 1
            and isinstance(nodo.ops[0], (ast.Is, ast.IsNot)) and len(nodo.comparators) == 1
            and isinstance(nodo.comparators[0], ast.Constant) and nodo.comparators[0].value is None)


def _elemento_literal(nodo):
    """Gramática cerrada de un elemento del árbol de C1 (K6): nombre,
    atributo de un nombre, constante de cadena, ruta con / y expresión
    condicional entre dos elementos. Nada que se calcule en tiempo de
    ejecución (comprensiones, llamadas, índices)."""
    if isinstance(nodo, ast.Constant):
        return isinstance(nodo.value, str)
    if isinstance(nodo, ast.Name):
        return True
    if isinstance(nodo, ast.Attribute):
        return isinstance(nodo.value, (ast.Name, ast.Attribute)) and _elemento_literal(nodo.value)
    if isinstance(nodo, ast.BinOp):
        return isinstance(nodo.op, ast.Div) and _elemento_literal(nodo.left) and _elemento_literal(nodo.right)
    if isinstance(nodo, ast.IfExp):
        return _condicion_literal(nodo.test) and _elemento_literal(nodo.body) and _elemento_literal(nodo.orelse)
    return False


def _lista_literal(nodo):
    return isinstance(nodo, ast.List) and all(_elemento_literal(e) for e in nodo.elts)


def arbol_literal(nodo):
    """El primer argumento de fijar_modos: una lista cuyos elementos son de la
    gramática cerrada o un *(lista if condición else lista)."""
    if not isinstance(nodo, ast.List):
        return False
    for elemento in nodo.elts:
        if isinstance(elemento, ast.Starred):
            valor = elemento.value
            if not (isinstance(valor, ast.IfExp) and _condicion_literal(valor.test)
                    and _lista_literal(valor.body) and _lista_literal(valor.orelse)):
                return False
        elif not _elemento_literal(elemento):
            return False
    return True


def _con_git(nodo):
    """Una constante de cadena del árbol con un componente .git."""
    return any(isinstance(n, ast.Constant) and isinstance(n.value, str)
               and ".git" in re.split(r"[/\\]", n.value) for n in ast.walk(nodo))


def llamadas_c1(arbol_ast):
    """Las llamadas a fijar_modos en el orden del fichero (ast.walk no lo da)."""
    return sorted(_llamadas(arbol_ast, "fijar_modos"), key=lambda c: (c.lineno, c.col_offset))


def _llamadas_fichero(contenido, nombre):
    """_llamadas sobre el árbol entero de un fichero, con caché por contenido y
    nombre. El árbol es el de _analizar, el mismo que ve el resto de reglas."""
    clave = (contenido, nombre)
    if clave not in _CACHE_LLAMADAS:
        _CACHE_LLAMADAS[clave] = tuple(_llamadas(_analizar(contenido), nombre))
    return _CACHE_LLAMADAS[clave]


def llamadas_c1_fichero(contenido):
    """llamadas_c1 sobre el árbol entero de un fichero, con caché por
    contenido (el nombre es siempre fijar_modos)."""
    clave = (contenido, "fijar_modos")
    if clave not in _CACHE_C1:
        _CACHE_C1[clave] = tuple(llamadas_c1(_analizar(contenido)))
    return _CACHE_C1[clave]


def _analizar(contenido):
    """ast.parse con caché por contenido: cada mutante cambia como mucho un
    fichero y el resto se reutiliza (el árbol no se modifica nunca)."""
    if contenido not in _CACHE_AST:
        _CACHE_AST[contenido] = ast.parse(contenido.decode("utf-8"))
    return _CACHE_AST[contenido]


def _indice_ligaduras(contenido):
    """Nombre -> tupla de los ast.Name que lo ligan (ctx distinto de Load),
    con caché por contenido. Un solo ast.walk sobre el árbol de _analizar, el
    mismo que ve el resto de reglas (los nodos son los mismos objetos). Se
    conservan el orden de ast.walk y la multiplicidad: _valor_unico cuenta
    ligaduras, y dos asignaciones al mismo nombre son dos, no una. Si el
    contenido no se analiza, el índice vacío, como el módulo vacío de
    _modulo (mismas excepciones)."""
    if contenido not in _CACHE_LIGADURAS:
        try:
            arbol_ast = _analizar(contenido)
        except (SyntaxError, UnicodeDecodeError):
            indice = _INDICE_VACIO
        else:
            listas = {}
            for nodo in ast.walk(arbol_ast):
                if isinstance(nodo, ast.Name) and not isinstance(nodo.ctx, ast.Load):
                    listas.setdefault(nodo.id, []).append(nodo)
            indice = types.MappingProxyType({nombre: tuple(nodos) for nombre, nodos in listas.items()})
        _CACHE_LIGADURAS[contenido] = indice
    return _CACHE_LIGADURAS[contenido]


def _ligaduras_fichero(arbol, ruta):
    """El índice de ligaduras de un fichero del árbol, o el vacío si falta."""
    return _indice_ligaduras(arbol[ruta]) if ruta in arbol else _INDICE_VACIO


def _nombre_llamada(llamada):
    funcion = llamada.func
    return (funcion.id if isinstance(funcion, ast.Name) else
            funcion.attr if isinstance(funcion, ast.Attribute) else None)


def _forma_salida(nodo):
    """La forma de la salida de una orden que es el nodo (K5), o None."""
    if isinstance(nodo, ast.Attribute) and nodo.attr in ATRIBUTOS_SALIDA:
        return nodo.attr
    if isinstance(nodo, ast.Name) and nodo.id in ATRIBUTOS_SALIDA:
        return nodo.id
    if isinstance(nodo, ast.Call) and (_nombre_llamada(nodo) or "").startswith(PREFIJO_LOGS):
        return f"{_nombre_llamada(nodo)}()"
    if isinstance(nodo, ast.Constant) and nodo.value == CLAVE_CUERPO:
        return CLAVE_CUERPO
    return None


def _primeros_literales(nodo):
    """Los literales con que puede empezar el texto, a través de JoinedStr,
    BinOp e IfExp (las dos ramas). La concatenación implícita ya es un solo
    Constant o JoinedStr en el árbol."""
    if isinstance(nodo, ast.Constant):
        return [nodo.value] if isinstance(nodo.value, str) else []
    if isinstance(nodo, ast.JoinedStr):
        return [v.value for v in nodo.values if isinstance(v, ast.Constant)][:1]
    if isinstance(nodo, ast.BinOp):
        return _primeros_literales(nodo.left) or _primeros_literales(nodo.right)
    if isinstance(nodo, ast.IfExp):
        return _primeros_literales(nodo.body) + _primeros_literales(nodo.orelse)
    return []


def _trozo_literal(nodo):
    """K5d: el primer trozo es literal de texto NO vacío (una constante, un
    f-string que empieza por texto, el lado izquierdo de una concatenación con
    + o las dos ramas de un IfExp). Un "" delante o un "%s" % x no fijan el
    comienzo de la línea (plan v9, C-a)."""
    if isinstance(nodo, ast.Constant):
        return isinstance(nodo.value, str) and nodo.value != ""
    if isinstance(nodo, ast.JoinedStr):
        return bool(nodo.values) and isinstance(nodo.values[0], ast.Constant) and nodo.values[0].value != ""
    if isinstance(nodo, ast.BinOp):
        return isinstance(nodo.op, ast.Add) and _trozo_literal(nodo.left)
    if isinstance(nodo, ast.IfExp):
        return _trozo_literal(nodo.body) and _trozo_literal(nodo.orelse)
    return False


def _entero(nodo, main_entero):
    """El argumento de sys.exit es seguro: una constante entera, un IfExp con
    las dos ramas así, o main(...) si todos los return de main lo son (el
    intérprete solo imprime el código de salida cuando no es un entero)."""
    if isinstance(nodo, ast.Constant):
        return type(nodo.value) is int
    if isinstance(nodo, ast.IfExp):
        return _entero(nodo.body, main_entero) and _entero(nodo.orelse, main_entero)
    if isinstance(nodo, ast.Call) and isinstance(nodo.func, ast.Name) and nodo.func.id == "main":
        return main_entero
    return False


def _liga_main(nodo):
    """El nodo liga el nombre main (2.ª vuelta, S1): def o class, una
    asignación de cualquier tipo (Name en Store o Del: =, anotada, +=, for,
    with, walrus, comprensiones, del), un import, un parámetro, global o
    nonlocal, except ... as main o un patrón de match."""
    if isinstance(nodo, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return nodo.name == "main"
    if isinstance(nodo, ast.Name):
        return nodo.id == "main" and not isinstance(nodo.ctx, ast.Load)
    if isinstance(nodo, (ast.Import, ast.ImportFrom)):
        # import * puede traer un main: cuenta como ligadura.
        return any(a.name == "*" or (a.asname or a.name.split(".")[0]) == "main" for a in nodo.names)
    if isinstance(nodo, ast.arg):
        return nodo.arg == "main"
    if isinstance(nodo, (ast.Global, ast.Nonlocal)):
        return "main" in nodo.names
    if isinstance(nodo, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
        return nodo.name == "main"
    if isinstance(nodo, ast.MatchMapping):
        return nodo.rest == "main"
    return False


def _liga_dinamica(nodo, padres):
    """Una vía que puede ligar main sin un nodo de ligadura (vuelta final):
    globals(), locals(), vars() sin argumentos, exec, eval (puede llamar a
    exec o a setattr), setattr, delattr, import_module, un import de __main__
    o la constante "__main__" fuera de __name__ == "__main__" (el módulo
    principal por otro camino). Medido por AST: en el alcance solo hay
    globals() en modos_montaje y exec en verificar_ci, que no usan
    sys.exit(main())."""
    padre = padres.get(nodo)
    if isinstance(nodo, ast.Name):
        if nodo.id in ("globals", "locals", "exec", "eval", "setattr", "delattr", "import_module"):
            return True
        if nodo.id == "vars":
            # vars(objeto) solo lee; vars() es locals(), y vars sin llamar
            # puede acabar llamándose sin argumentos.
            return not (isinstance(padre, ast.Call) and padre.func is nodo and padre.args)
    if isinstance(nodo, ast.Attribute) and nodo.attr == "import_module":
        return True
    if isinstance(nodo, ast.Import):
        return any(a.name.split(".")[0] == "__main__" for a in nodo.names)
    if isinstance(nodo, ast.ImportFrom):
        return (nodo.module or "").split(".")[0] == "__main__"
    if isinstance(nodo, ast.Constant) and nodo.value == "__main__":
        return not (isinstance(padre, ast.Compare) and isinstance(padre.left, ast.Name)
                    and padre.left.id == "__name__" and len(padre.ops) == 1 and isinstance(padre.ops[0], ast.Eq)
                    and len(padre.comparators) == 1 and padre.comparators[0] is nodo)
    return False


def _main_entero(arbol_ast):
    """La función main de nivel superior, única, sin decoradores, solo
    devuelve enteros literales (o nada, que es None y no imprime). Ningún otro
    nodo del fichero, a cualquier nivel, liga el nombre main (un decorador,
    main = otra, main = lambda, un def dentro de un if o un import cambiarían
    lo que llama sys.exit(main())), ni aparece una vía dinámica que podría
    ligarlo sin que se vea (_liga_dinamica). Sin main, False."""
    mains = [f for f in arbol_ast.body if isinstance(f, ast.FunctionDef) and f.name == "main"]
    if len(mains) != 1 or mains[0].decorator_list:
        return False
    padres = {hijo: nodo for nodo in ast.walk(arbol_ast) for hijo in ast.iter_child_nodes(nodo)}
    for nodo in ast.walk(arbol_ast):
        if nodo is not mains[0] and _liga_main(nodo):
            return False
        if _liga_dinamica(nodo, padres):
            return False
    return all(r.value is None or _entero(r.value, False) for r in ast.walk(mains[0]) if isinstance(r, ast.Return))


def _escritura(nodo, padres, main_entero=False):
    """C-b: una forma de escribir en la salida que no pasa por p(), o None."""
    padre = padres.get(nodo)
    if isinstance(nodo, ast.Attribute) and isinstance(nodo.value, ast.Name):
        if (nodo.value.id, nodo.attr) in ESCRITURAS_PROHIBIDAS:
            return f"{nodo.value.id}.{nodo.attr}"
        if (nodo.value.id, nodo.attr) in SALIDAS_INDIRECTAS and nodo.value.id != "sys":
            return f"{nodo.value.id}.{nodo.attr}"
        if nodo.value.id == "sys" and nodo.attr not in ATRIBUTOS_SYS:
            return f"sys.{nodo.attr} fuera de la lista blanca"
        if (nodo.value.id, nodo.attr) == ("sys", "exit"):
            # Solo llamada, sin argumentos o con un entero: con otro valor,
            # el intérprete lo imprime en stderr al salir.
            if not (isinstance(padre, ast.Call) and padre.func is nodo):
                return "sys.exit sin llamar (alias)"
            if padre.keywords or len(padre.args) > 1 or (padre.args and not _entero(padre.args[0], main_entero)):
                return "sys.exit con argumento no entero"
    if isinstance(nodo, ast.Name) and nodo.id in MODULOS_PROHIBIDOS:
        return nodo.id
    if isinstance(nodo, ast.Name) and nodo.id in NOMBRES_PROHIBIDOS:
        return nodo.id
    if isinstance(nodo, ast.Name) and nodo.id in MODULOS_SALIDA:
        # El módulo solo como base de un atributo (sys.argv) o como primer
        # argumento de getattr, que se mira abajo; asignarlo o pasarlo es un
        # alias que esquivaría la tabla.
        base = isinstance(padre, ast.Attribute) and padre.value is nodo
        de_getattr = (isinstance(padre, ast.Call) and isinstance(padre.func, ast.Name)
                      and padre.func.id == "getattr" and padre.args[:1] == [nodo])
        if not (base or de_getattr):
            return f"{nodo.id} sin atributo (alias)"
    if (isinstance(nodo, ast.Call) and isinstance(nodo.func, ast.Name) and nodo.func.id == "getattr"
            and nodo.args and isinstance(nodo.args[0], ast.Name) and nodo.args[0].id in MODULOS_SALIDA):
        modulo = nodo.args[0].id
        # getattr(sys, "stdout") es sys.stdout sin llamar; con un nombre que no
        # es constante no se puede saber qué lee.
        if len(nodo.args) < 2 or not isinstance(nodo.args[1], ast.Constant):
            return f"getattr({modulo}, no constante)"
        # Para sys, además, la misma lista blanca que en sys.<atributo>.
        if (modulo, nodo.args[1].value) in ESCRITURAS_PROHIBIDAS | SALIDAS_INDIRECTAS or (
                modulo == "sys" and nodo.args[1].value not in ATRIBUTOS_SYS):
            return f"getattr({modulo}, {nodo.args[1].value!r})"
    if isinstance(nodo, ast.Import):
        for alias in nodo.names:
            if alias.name.split(".")[0] in MODULOS_PROHIBIDOS:
                return f"import {alias.name}"
            if alias.name.split(".")[0] in MODULOS_SALIDA and alias.asname:
                return f"import {alias.name} as {alias.asname}"
    if isinstance(nodo, ast.ImportFrom) and nodo.module:
        if nodo.module.split(".")[0] in MODULOS_PROHIBIDOS:
            return f"from {nodo.module} import"
        # Cualquier from-import de estos módulos (from sys import stdout,
        # from os import write as w, from sys import *): el nombre local ya no
        # es <módulo>.<atributo> y la tabla no lo vería.
        if nodo.module.split(".")[0] in MODULOS_SALIDA:
            return f"from {nodo.module} import {nodo.names[0].name}"
    if isinstance(nodo, ast.Assert) and nodo.msg is not None:
        # Un AssertionError sin capturar imprime el mensaje sin escapar. Los
        # dos assert del alcance (esquema) no llevan mensaje (medido por AST).
        return "assert con mensaje"
    if isinstance(nodo, ast.Name) and nodo.id == "print":
        # print solo como función llamada; asignarlo o pasarlo es un alias.
        padre = padres.get(nodo)
        if not (isinstance(padre, ast.Call) and padre.func is nodo):
            return "print sin llamar (alias)"
    return None


def _cuerpo(texto):
    return [ast.dump(s) for s in ast.parse(texto).body]


def _firma(funcion):
    a = funcion.args
    return (tuple(x.arg for x in a.posonlyargs + a.args + a.kwonlyargs)
            + ((f"*{a.vararg.arg}",) if a.vararg else ()) + ((f"**{a.kwarg.arg}",) if a.kwarg else ()))


def _reglas_prefijos(arbol_ast, sin_conclusion):
    """Los prefijos de K5 son los del filtro de ejecutar_ci.py."""
    valores = {}
    for nodo in ast.walk(arbol_ast):
        if isinstance(nodo, ast.Assign):
            for objetivo in nodo.targets:
                if isinstance(objetivo, ast.Name) and objetivo.id in ("PREFIJOS_PUBLICABLES", "CABECERA_SECCION",
                                                                      "CABECERA_ERROR"):
                    try:
                        valores[objetivo.id] = ast.literal_eval(nodo.value)
                    except ValueError:
                        valores[objetivo.id] = None
    if valores != {"PREFIJOS_PUBLICABLES": PREFIJOS_PUBLICABLES, "CABECERA_SECCION": CABECERA_SECCION,
                   "CABECERA_ERROR": CABECERA_ERROR}:
        sin_conclusion.append("prefijos del filtro distintos de los de K5")


def _reglas_k5(ruta, arbol_ast, motivos, sin_conclusion):
    """K5a a K5d en un fichero del alcance."""
    funciones = [f for f in ast.walk(arbol_ast) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))]
    # Firmas: las posiciones de ARGUMENTOS_RESULTADO solo valen con estas.
    firmas = sorted((f.name, _firma(f)) for f in funciones if f.name in AYUDANTES)
    if ruta not in FIRMAS_K5 or firmas != sorted(FIRMAS_K5[ruta].items()):
        sin_conclusion.append(f"firma distinta de la tabla K5: {ruta}")
    # K5c: el cuerpo de p() y de solo_terminal() es el literal.
    for f in funciones:
        cuerpo = [ast.dump(s) for s in f.body]
        if f.name == "p" and cuerpo not in (_cuerpo(CUERPO_P), _cuerpo(CUERPO_P_SALIDA)):
            motivos.append(f"p() distinto del literal: {ruta}")
        if f.name == "solo_terminal" and cuerpo != _cuerpo(CUERPO_P):
            motivos.append(f"solo_terminal() distinto del literal: {ruta}")
    dentro_ayudante = {id(n) for f in funciones if f.name in AYUDANTES for n in ast.walk(f)}
    dentro_con_print = {id(n) for f in funciones if f.name in CON_PRINT for n in ast.walk(f)}
    padres = {hijo: nodo for nodo in ast.walk(arbol_ast) for hijo in ast.iter_child_nodes(nodo)}
    tabla = {**ARGUMENTOS_RESULTADO, **ARGUMENTOS_POR_FICHERO.get(ruta, {})}
    no_literales = {}
    main_entero = _main_entero(arbol_ast)
    for nodo in ast.walk(arbol_ast):
        # C-b: nada escribe en la salida sin pasar por p() o solo_terminal().
        if id(nodo) not in dentro_con_print:
            forma = _escritura(nodo, padres, main_entero)
            if forma:
                motivos.append(f"escritura fuera de p() ({forma}): {ruta}")
        # C-b: una excepción ya construida (raise e) puede llevar cualquier
        # cosa en su mensaje y K5a no la ve; solo se admite el re-raise desnudo.
        if isinstance(nodo, ast.Raise) and nodo.exc is not None and not isinstance(nodo.exc, ast.Call):
            motivos.append(f"raise de una excepcion ya construida: {ruta}")
        resultado = []
        if isinstance(nodo, ast.Raise) and isinstance(nodo.exc, ast.Call):
            # Cualquier excepción puede acabar en una línea publicada (una
            # PARADA, o una SIN CONCLUSION como SinRed en escaneos).
            resultado = [*nodo.exc.args, *(k.value for k in nodo.exc.keywords)]
        imprime = (isinstance(nodo, ast.Call) and isinstance(nodo.func, ast.Name)
                   and nodo.func.id in ("p", "print", "solo_terminal"))
        if isinstance(nodo, ast.Call) and _nombre_llamada(nodo) in tabla:
            resultado = ([nodo.args[i] for i in tabla[_nombre_llamada(nodo)] if i < len(nodo.args)]
                         + [k.value for k in nodo.keywords if k.arg in CLAVES_RESULTADO])
        if imprime and nodo.args and any(t.startswith(PREFIJOS_RESULTADO) for t in _primeros_literales(nodo.args[0])):
            resultado = list(nodo.args)
        # K5a: en un mensaje de resultado ninguna forma, ni siquiera con !r.
        for argumento in resultado:
            for n in ast.walk(argumento):
                forma = _forma_salida(n)
                if forma:
                    motivos.append(f"salida de orden en una linea de resultado ({forma}): {ruta}")
        if not imprime:
            continue
        for argumento in [*nodo.args, *(k.value for k in nodo.keywords)]:
            for n in ast.walk(argumento):
                # K5b: cada forma dentro de un {...!r} o {...!a}: repr escapa
                # los saltos y la línea sangrada no se puede partir.
                forma = _forma_salida(n)
                if forma:
                    m = padres.get(n)
                    while m is not None and m is not nodo and not isinstance(m, ast.FormattedValue):
                        m = padres.get(m)
                    if not (isinstance(m, ast.FormattedValue) and m.conversion in (ord("r"), ord("a"))):
                        motivos.append(f"salida de orden sin !r en un print ({forma}): {ruta}")
                # K5c: una línea por p(); un salto literal la juntaría con la
                # siguiente (y una cabecera ERROR INESPERADO dejaría de publicarse).
                if isinstance(n, ast.Constant) and isinstance(n.value, str) and ("\n" in n.value or "\r" in n.value):
                    motivos.append(f"p() con un salto de linea literal: {ruta}")
        if nodo.func.id == "print" and id(nodo) not in dentro_con_print:
            motivos.append(f"print() fuera de p(): {ruta}")
        if nodo.func.id == "p" and id(nodo) not in dentro_ayudante and nodo.args and not _trozo_literal(nodo.args[0]):
            texto = ast.unparse(nodo.args[0])
            no_literales[texto] = no_literales.get(texto, 0) + 1
    # K5d: el primer trozo literal, salvo las excepciones de la tabla, con su cuenta exacta.
    if no_literales != EXCEPCIONES_K5D.get(ruta, {}):
        motivos.append(f"p() con un primer trozo no literal: {ruta}")


def _reglas_up(ruta, arbol_ast):
    """199 y 200: en toda llamada o lista con la constante "up", los
    elementos posicionales que la siguen nombran al menos un servicio. Un up
    sin servicios levanta todo el compose, también lo que monta ficheros que
    el CI no tiene (el cartero y secrets/correo_ca.pem). Servicio es una
    constante de texto que no empieza por "-" y no es el valor de una opción
    de OPCIONES_CON_VALOR_UP. Falla cerrada: una opción fuera de los dos
    conjuntos literales da motivo (si no, su valor pasaría por servicio), y
    un elemento que no es constante ni *NOMBRE de una lista de constantes de
    módulo también. Los argumentos con nombre no cuentan. Límite declarado: un
    up construido sin la constante "up" en la llamada o en su lista (una
    variable con la orden) no lo ve esta regla."""
    listas = {}
    for nodo in arbol_ast.body:
        if (isinstance(nodo, ast.Assign) and len(nodo.targets) == 1 and isinstance(nodo.targets[0], ast.Name)
                and isinstance(nodo.value, (ast.List, ast.Tuple))):
            constantes = all(isinstance(e, ast.Constant) and isinstance(e.value, str) and not e.value.startswith("-")
                             for e in nodo.value.elts)
            listas[nodo.targets[0].id] = len(nodo.value.elts) if constantes else 0
    motivos = []
    for nodo in ast.walk(arbol_ast):
        if isinstance(nodo, ast.Call):
            elementos = nodo.args
        elif isinstance(nodo, ast.List):
            elementos = nodo.elts
        else:
            continue
        posiciones = [i for i, e in enumerate(elementos) if isinstance(e, ast.Constant) and e.value == "up"]
        if not posiciones:
            continue
        servicios, cerrada, i = 0, False, posiciones[0] + 1
        while i < len(elementos):
            elemento = elementos[i]
            i += 1
            if isinstance(elemento, ast.Constant) and isinstance(elemento.value, str):
                if not elemento.value.startswith("-"):
                    servicios += 1
                elif elemento.value in OPCIONES_CON_VALOR_UP:
                    i += 1
                elif elemento.value not in OPCIONES_SIN_VALOR_UP:
                    motivos.append(f"up con una opcion desconocida: {ruta}:{nodo.lineno}: {elemento.value}")
            elif (isinstance(elemento, ast.Starred) and isinstance(elemento.value, ast.Name)
                  and listas.get(elemento.value.id)):
                servicios += listas[elemento.value.id]
            else:
                cerrada = True
        if servicios == 0 or cerrada:
            motivos.append(f"up sin lista de servicios: {ruta}:{nodo.lineno}")
    return motivos


def _leer_ruff(lista):
    """Las rutas de la invocación de ruff (la lista literal que recibe
    ejecutar() en suborden_ruff), o None si no tiene exactamente su forma:
    delante de IMAGEN_RUFF exactamente [*montajes, "-w", "/io"] (los mismos
    montajes y el mismo ruff.toml: un --mount, un -w, un -e o un --entrypoint
    de más cambiarían lo que ve ruff), IMAGEN_RUFF una vez, "check",
    --no-cache, --output-format concise y después solo rutas. Cualquier otra
    opción que empiece por "-" (--extend-exclude, --exclude, --force-exclude,
    --config, --isolated...) cambiaría lo que se analiza o con qué
    configuración, y la invocación deja de reconocerse: así una exclusión no
    puede volver a entrar sin que salga un motivo."""
    elementos = lista.elts
    imagen = [i for i, e in enumerate(elementos) if isinstance(e, ast.Name) and e.id == "IMAGEN_RUFF"]
    if len(imagen) != 1:
        return None
    delante = elementos[:imagen[0]]
    if not (len(delante) == 3 and isinstance(delante[0], ast.Starred) and isinstance(delante[0].value, ast.Name)
            and delante[0].value.id == "montajes"
            and all(isinstance(e, ast.Constant) for e in delante[1:])
            and [e.value for e in delante[1:]] == ["-w", "/io"]):
        return None
    resto = elementos[imagen[0] + 1:]
    if not all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in resto):
        return None
    valores = [e.value for e in resto]
    if valores[:4] != ["check", "--no-cache", "--output-format", "concise"]:
        return None
    rutas = valores[4:]
    if any(ruta.startswith("-") for ruta in rutas):
        return None
    return rutas


def _reglas_ruff(funcion, motivos):
    """Plan C-ruff v2, §5: ruff en UNA sola invocación, sobre exactamente
    RUTAS_RUFF (app, tests y scripts enteros) y sin exclusiones. Sustituye a
    las dos invocaciones de la oleada 1c, que existían solo para la deuda de
    tests/estres y tests/produccion, ya saldada. Una segunda invocación, una
    invocación con otra forma, una ruta de menos o una de más dan motivo."""
    llamadas = sorted((c for c in _llamadas(funcion, "ejecutar") if c.args and isinstance(c.args[0], ast.List)
                       and any(isinstance(e, ast.Name) and e.id == "IMAGEN_RUFF" for e in c.args[0].elts)),
                      key=lambda c: (c.lineno, c.col_offset)) if funcion else []
    if len(llamadas) != 1:
        motivos.append(f"ruff con {len(llamadas)} invocaciones, se espera 1")
        return
    rutas = _leer_ruff(llamadas[0].args[0])
    if rutas is None:
        motivos.append("ruff con una invocacion no reconocida")
        return
    propios = [f"ruff con un hueco: {ruta}" for ruta in RUTAS_RUFF if ruta not in rutas]
    propios += [f"ruff con otra ruta: {ruta}" for ruta in rutas if ruta not in RUTAS_RUFF]
    # Las mismas rutas pero repetidas o en otro orden: no abren un hueco, pero
    # ya no son exactamente el literal, y la regla no admite variantes.
    if not propios and tuple(rutas) != RUTAS_RUFF:
        propios.append("ruff con rutas distintas de RUTAS_RUFF")
    motivos.extend(propios)


# Regla (d) del plan C-ruff v2, §5: ningún .py de app, tests o scripts con
# "#!" en la línea 1. Precedentes: ruff.toml desactiva EXE002 y no EXE001
# (ruff.toml:18), y los ficheros van en git como 100644. Un shebang en un
# fichero no ejecutable es EXE001, pero solo en el runner: montado desde
# Windows todo parece ejecutable y ruff no lo marca, así que en el PC pasaría
# y en el CI daría FALLA. Esta regla lo ve igual en los dos sitios.
PREFIJOS_SHEBANG = ("app/", "tests/", "scripts/")


def _reglas_shebang(arbol, motivos):
    for ruta, contenido in sorted(arbol.items()):
        if ruta.endswith(".py") and ruta.startswith(PREFIJOS_SHEBANG) and contenido.startswith(b"#!"):
            motivos.append(f"shebang en la linea 1: {ruta}")


# Reglas (a), (b) y (c) del plan C-ruff v2, §5 (commit 3 de la v2.1): lo que
# ruff analiza no depende solo de la invocación (_reglas_ruff), también de su
# configuración. (a) ruff.toml, leído con tomllib, tiene exactamente las
# claves y los valores de hoy, con su tipo: una clave de más (extend-exclude,
# per-file-ignores, un ignore más largo...) abriría un hueco sin tocar la
# invocación. Si falta o no se puede leer, también es motivo, nunca una
# excepción. El literal es el oráculo: no se deriva del fichero.
RUFF_TOML = "ruff.toml"
RUFF_TOML_ESPERADO = {"target-version": "py312", "line-length": 120, "lint": {"ignore": ["EXE002"]}}
# (b) Ruff busca su configuración por directorios: un ruff.toml, .ruff.toml o
# pyproject.toml dentro de app, tests o scripts sustituiría al de la raíz para
# los ficheros de debajo. Se compara el nombre exacto del fichero (el último
# componente de la ruta), a cualquier profundidad, con los mismos prefijos
# que la regla (d). En la raíz no hace falta: la invocación solo monta app,
# tests, scripts y ruff.toml (_reglas_ruff y el mutante 206).
NOMBRES_CONFIG_RUFF = ("ruff.toml", ".ruff.toml", "pyproject.toml")
# (c) Una exención de fichero deja un .py entero sin analizar aunque esté en
# RUTAS_RUFF. Atrapa, en cualquier línea de un .py de app, tests o scripts:
# la almohadilla, la palabra ruff o flake8, los dos puntos (o el igual, que
# flake8 también admite) y la palabra noqa, con o sin códigos detrás, con
# cualquier espacio en blanco que no sea un salto de línea entre las piezas
# (o ninguno) y sin distinguir mayúsculas. Es un superconjunto de lo que
# reconocen ruff y flake8: también salta si la forma está dentro de una
# cadena, un falso positivo aceptable (hoy no hay ninguno). El noqa de línea
# normal (la almohadilla seguida de noqa y sus códigos, como el de PERF101)
# no salta, porque entre la almohadilla y noqa tiene que estar ruff o
# flake8. Las formas no se escriben aquí con su almohadilla porque este
# fichero está en tests/: ruff las leería como una exención de verdad y la
# regla saltaría sobre sí misma.
PATRON_NOQA_FICHERO = re.compile(r"#[^\S\r\n]*(?:ruff|flake8)[^\S\r\n]*[:=][^\S\r\n]*noqa", re.IGNORECASE)


def _igual_estricto(valor, esperado):
    """Igualdad que exige también el mismo tipo en cada nivel: en Python
    120.0 == 120 y True == 1, pero line-length = 120.0 no es el ruff.toml de
    hoy."""
    if type(valor) is not type(esperado):
        return False
    if isinstance(esperado, dict):
        return valor.keys() == esperado.keys() and all(_igual_estricto(valor[k], esperado[k]) for k in esperado)
    if isinstance(esperado, list):
        return len(valor) == len(esperado) and all(
            _igual_estricto(v, e) for v, e in zip(valor, esperado, strict=True))
    return valor == esperado


def _reglas_ruff_toml(arbol, motivos):
    if RUFF_TOML not in arbol:
        motivos.append("ruff.toml ausente")
        return
    try:
        leido = tomllib.loads(arbol[RUFF_TOML].decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        motivos.append("ruff.toml no se puede leer con tomllib")
        return
    if not _igual_estricto(leido, RUFF_TOML_ESPERADO):
        motivos.append("ruff.toml distinto de RUFF_TOML_ESPERADO")


def _reglas_ruff_anidado(arbol, motivos):
    for ruta in sorted(arbol):
        if ruta.startswith(PREFIJOS_SHEBANG) and ruta.rsplit("/", 1)[-1] in NOMBRES_CONFIG_RUFF:
            motivos.append(f"configuracion de ruff anidada: {ruta}")


def _reglas_noqa_fichero(arbol, motivos):
    for ruta, contenido in sorted(arbol.items()):
        if ruta.endswith(".py") and ruta.startswith(PREFIJOS_SHEBANG):
            texto = contenido.decode("utf-8", "replace")
            for encontrado in PATRON_NOQA_FICHERO.finditer(texto):
                linea = texto.count("\n", 0, encontrado.start()) + 1
                motivos.append(f"noqa de fichero en la linea {linea}: {ruta}")


def _reglas_codigo(arbol, motivos, sin_conclusion):
    # 65: el mecanismo para desactivar C1 no existe en ningún fichero.
    for ruta, contenido in sorted(arbol.items()):
        if CADENA_SIN_C1 in contenido:
            motivos.append(f"{CADENA_SIN_C1.decode()} prohibido: {ruta}")
    arboles = {}
    for ruta in sorted(arbol):
        if ruta.endswith(".py") and (ruta.startswith("tests/security/") and ruta.count("/") == 2
                                     or ruta in OBLIGADOS_C1 or ruta == LANZAR):
            try:
                arboles[ruta] = _analizar(arbol[ruta])
            except (SyntaxError, UnicodeDecodeError) as error:
                sin_conclusion.append(f"{ruta} no se puede analizar: {type(error).__name__}")
    # 66: negativo() no arrastra el detalle a la línea SIN CONCLUSION.
    for ruta, arbol_ast in arboles.items():
        if not (ruta.startswith("tests/security/") and ruta.count("/") == 2):
            continue
        for llamada in _llamadas_fichero(arbol[ruta], "sinc"):
            for arg in llamada.args:
                textos = [n.value for n in ast.walk(arg) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
                nombres = [n.id for n in ast.walk(arg) if isinstance(n, ast.Name)]
                if any("el control positivo fallo" in t for t in textos) and "detalle" in nombres:
                    motivos.append("negativo con detalle en la linea SIN CONCLUSION")
    # K5: lo que puede llegar a una línea que el filtro publica (plan v9).
    if EJECUTAR_CI in arboles:
        _reglas_prefijos(arboles[EJECUTAR_CI], sin_conclusion)
    for ruta, arbol_ast in arboles.items():
        if (ruta.startswith("tests/security/") and ruta.count("/") == 2) or ruta == LANZAR:
            # Caché por fichero y contenido, como la de ast.parse: cada
            # mutante cambia como mucho un fichero (el job workflows tiene un
            # timeout de 10 minutos).
            clave = (ruta, arbol[ruta])
            if clave not in _CACHE_K5:
                motivos_k5, sin_k5 = [], []
                _reglas_k5(ruta, arbol_ast, motivos_k5, sin_k5)
                _CACHE_K5[clave] = (motivos_k5, sin_k5)
            motivos.extend(_CACHE_K5[clave][0])
            sin_conclusion.extend(_CACHE_K5[clave][1])
    # 199 y 200: todo up de compose nombra sus servicios (oleada 1b, §5.3).
    for ruta, arbol_ast in arboles.items():
        if (ruta.startswith("tests/security/") and ruta.count("/") == 2) or ruta == LANZAR:
            clave = (ruta, arbol[ruta])
            if clave not in _CACHE_UP:
                _CACHE_UP[clave] = tuple(_reglas_up(ruta, arbol_ast))
            motivos.extend(_CACHE_UP[clave])
    # 67, 69, 78, 79, 80 y K6: las llamadas a fijar_modos de la tabla literal.
    for ruta, nombre in OBLIGADOS_C1.items():
        if ruta not in arboles:
            motivos.append(f"C1 ausente o duplicado: {nombre}")
            continue
        llamadas = llamadas_c1_fichero(arbol[ruta])
        esperado = TABLA_C1.get(ruta) or []
        arboles_c1 = [ast.unparse(c.args[0]) if c.args else "<sin arbol>" for c in llamadas]
        # Cada entrada de la tabla tiene que estar tantas veces como en la
        # tabla: si falta o sobra una, la llamada está ausente o duplicada.
        if not esperado or any(arboles_c1.count(e) != esperado.count(e) for e in esperado):
            motivos.append(f"C1 ausente o duplicado: {nombre}")
        # Una llamada que no está en la tabla, o el orden cambiado.
        if any(a not in esperado for a in arboles_c1) or (sorted(arboles_c1) == sorted(esperado)
                                                         and arboles_c1 != esperado):
            motivos.append(f"C1 con un arbol distinto del literal: {nombre}")
        for llamada in llamadas:
            primero = llamada.args[0] if llamada.args else None
            if primero is None or not arbol_literal(primero):
                motivos.append(f"C1 con un arbol no literal: {nombre}")
            if primero is not None and _con_git(primero):
                motivos.append(f"C1 sobre .git: {ruta}")
            elementos = primero.elts if isinstance(primero, (ast.List, ast.Tuple)) else [primero]
            if any(isinstance(e, ast.Name) and e.id == "RAIZ" for e in elementos):
                motivos.append(f"C1 sobre RAIZ entero: {ruta}")
            for clave in llamada.keywords:
                if clave.arg != "excluir":
                    continue
                try:
                    valor = ast.literal_eval(clave.value)
                except ValueError:
                    valor = None
                if not isinstance(clave.value, ast.Tuple) or valor != EXCLUSIONES_PERMITIDAS:
                    motivos.append(f"excluir fuera de la lista literal: {ruta}")
    # 58, 59 y 68: el modo hostil de ejecutar_ci.py.
    if EJECUTAR_CI not in arboles:
        motivos.append("modo hostil ausente")
        return
    funciones = {n.name: n for n in ast.walk(arboles[EJECUTAR_CI]) if isinstance(n, ast.FunctionDef)}
    hostil = funciones.get("modo_hostil")
    umask = hostil and [c for c in _llamadas(hostil, "umask")
                        if c.args and isinstance(c.args[0], ast.Constant) and c.args[0].value == 0o077]
    if not hostil or not umask or not _llamadas(hostil, "cerrar_checkout") or not _llamadas(hostil, "evaluar_precontrol"):
        motivos.append("modo hostil ausente")
    for suborden in ("suborden_pila", "suborden_ruff", "suborden_vitest", "suborden_c5", "suborden_auditoria"):
        if suborden not in funciones or not _llamadas(funciones[suborden], "modo_hostil"):
            # El motivo general y el que nombra la suborden (mutante 233).
            motivos.append("modo hostil ausente")
            motivos.append(f"modo hostil ausente: {suborden}")
    _reglas_ruff(funciones.get("suborden_ruff"), motivos)
    # C5: suborden_c5 usa el resultado del control temporal antes de informar
    # de las imágenes. Por forma, no basta con que la llamada exista: un if
    # cuya condición es exactamente "not control_c5(...)" (UnaryOp(Not,
    # Call(Name("control_c5")))), con return False en su cuerpo y antes de la
    # primera llamada a informar_c5. Así un control ignorado o neutralizado
    # ("if not (control_c5(t) or True)") da motivo. Límite declarado: ningún
    # caso sin Docker ejecuta suborden_c5; esto lo cubre la forma, no la
    # ejecución.
    c5 = funciones.get("suborden_c5")
    informes = [c.lineno for c in _llamadas(c5, "informar_c5")] if c5 else []
    guardas = [n for n in ast.walk(c5) if isinstance(n, ast.If)
               and isinstance(n.test, ast.UnaryOp) and isinstance(n.test.op, ast.Not)
               and isinstance(n.test.operand, ast.Call) and isinstance(n.test.operand.func, ast.Name)
               and n.test.operand.func.id == "control_c5"
               and any(isinstance(s, ast.Return) and isinstance(s.value, ast.Constant) and s.value.value is False
                       for s in n.body)
               and all(n.lineno < linea for linea in informes)] if c5 else []
    if not guardas:
        motivos.append("C5 sin control positivo en suborden_c5")
    # C5: el control de ejecutar_ci.py prueba la misma orden que los
    # Dockerfile, sobre la misma base final de cada imagen; si no, su PASA no
    # diría nada de las imágenes.
    constantes = {}
    for nodo in ast.walk(arboles[EJECUTAR_CI]):
        if isinstance(nodo, ast.Assign):
            for objetivo in nodo.targets:
                if isinstance(objetivo, ast.Name) and objetivo.id in ("ORDEN_CHMOD_C5", "BASES_CONTROL_C5"):
                    try:
                        constantes[objetivo.id] = ast.literal_eval(nodo.value)
                    except ValueError:
                        constantes[objetivo.id] = None
    if constantes.get("ORDEN_CHMOD_C5") != ORDEN_C5:
        motivos.append("C5 control con una orden distinta de la de los Dockerfile")
    bases = constantes.get("BASES_CONTROL_C5")
    for imagen, dockerfile in DOCKERFILE_DE_BASE_C5.items():
        froms = [linea.split()[1] for linea in _texto(arbol, dockerfile).split("\n")
                 if len(linea.split()) > 1 and linea.split()[0].upper() == "FROM"] if dockerfile in arbol else []
        if not isinstance(bases, dict) or not froms or bases.get(imagen) != froms[-1]:
            motivos.append(f"C5 control sobre una base distinta de la imagen: {imagen}")
    literal = None
    for nodo in ast.walk(arboles[EJECUTAR_CI]):
        if isinstance(nodo, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "ESPERADO_PRECONTROL"
                                                for t in nodo.targets):
            literal = ast.literal_eval(nodo.value)
    if literal != ESPERADO_PRECONTROL:
        motivos.append("precontrol con literal distinto")


def _reglas_c5(arbol, motivos, sin_conclusion):
    """C5: los COPY y ADD de los dos Dockerfile, contra TABLA_C5, EXENTOS_C5 y
    ETAPAS_C5. El motivo lleva la ruta y la línea del fichero."""
    for ruta in DOCKERFILES_C5:
        if ruta not in arbol:
            motivos.append(f"C5 falta {ruta}")
            continue
        vistos = []
        lineas = _texto(arbol, ruta).split("\n")
        for numero, cruda in enumerate(lineas, 1):
            # Sin "# syntax=": traería el frontend de Dockerfile de Docker Hub
            # en cada build. Más estricta que BuildKit, que solo la lee al
            # principio: aquí cuenta en cualquier línea. Hueco de la oleada 2:
            # BUILDKIT_SYNTAX por --build-arg o por build.args del compose.
            if re.match(r"\s*#\s*syntax\s*=", cruda, re.IGNORECASE):
                motivos.append(f"C5 con # syntax=: {ruta}")
            linea = cruda.strip()
            palabras = linea.split()
            if not palabras or palabras[0].upper() not in ("COPY", "ADD"):
                continue
            if linea.endswith("\\"):
                # Una instrucción partida no se lee a medias.
                sin_conclusion.append(f"C5 COPY en varias lineas: {ruta}:{numero}")
                continue
            inicio = 1
            while inicio < len(palabras) and palabras[inicio].startswith("--"):
                inicio += 1
            opciones, resto = palabras[1:inicio], " ".join(palabras[inicio:])
            etapas = [o[len("--from="):] for o in opciones if o.startswith("--from=")]
            if palabras[0].upper() == "COPY" and len(etapas) == 1 and etapas[0] in ETAPAS_C5[ruta]:
                continue
            if linea in EXENTOS_C5[ruta]:
                continue
            if palabras[0].upper() == "COPY" and not etapas and resto in TABLA_C5[ruta]:
                vistos.append(resto)
                if any(o.startswith("--chmod") for o in opciones):
                    motivos.append(f"C5 COPY de la tabla con --chmod: {ruta}:{numero}")
                # La primera línea no vacía y no comentario tras el COPY tiene
                # que ser su RUN literal: entre los dos no cabe nada que lea
                # los ficheros con el modo del anfitrión.
                siguiente = next((x.strip() for x in lineas[numero:] if x.strip() and not x.strip().startswith("#")),
                                 None)
                if siguiente != "RUN " + ORDEN_C5.replace("DESTINO", TABLA_C5[ruta][resto]):
                    motivos.append(f"C5 sin RUN chmod literal tras el COPY: {ruta}:{numero}")
                continue
            motivos.append(f"C5 COPY del contexto fuera de la tabla: {ruta}")
        for resto in TABLA_C5[ruta]:
            if vistos.count(resto) != 1:
                motivos.append(f"C5 COPY de la tabla ausente o duplicado: {ruta}: {resto}")


# C2a (plan v3.1, §3.1; condición A de QA): las funciones MEDIDA de las
# baterías son copias de las de ejecutar_ci.py, y cada llamada a
# publicar_medida usa un nombre y unas claves literales de sus listas.
FUNCIONES_MEDIDA = ("publicar_medida", "resumen_muestras", "intervalo_mediana", "resumen_pareado",
                    "intervalo_mediana_99", "resumen_pareado_99")
# Los resúmenes cuyas claves se comprueban en su copia de referencia.
RESUMENES_MEDIDA = ("resumen_muestras", "resumen_pareado", "resumen_pareado_99")
# Plan diez v3.4, §3.5 (C2b): los veredictos de registro d) y p), con la
# misma regla de copia igual por AST que las funciones MEDIDA.
# C2d (plan diez v3.6, commit 4): la red en reposo y la ventana de spa.
FUNCIONES_COPIA = ("veredicto_entre_caminos", "veredicto_camino_422", "veredicto_control", "decidir_parada",
                   "clasificar_colgada", "condicion_fin", "clasificar_orden_n", "evaluar_vigilancia",
                   "peticiones_abiertas", "ventana_navegacion")


def _claves_resumen(funcion):
    """Las claves que escribe un resumen de referencia: las de sus Dict y las
    de sus asignaciones resumen["x"] = ...; None si alguna no es literal."""
    claves = []
    for n in ast.walk(funcion):
        if isinstance(n, ast.Dict):
            claves += [k.value if isinstance(k, ast.Constant) and isinstance(k.value, str) else None for k in n.keys]
        if isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Store):
            s = n.slice
            claves.append(s.value if isinstance(s, ast.Constant) and isinstance(s.value, str) else None)
    return claves


# Las llamadas que mira _reglas_medida: las que imprimen y publicar_medida.
LLAMADAS_MEDIDA = ("p", "print", "solo_terminal", "publicar_medida")


def _indice_medida(contenido):
    """(copias, llamadas) de un fichero, con caché por contenido (_CACHE_MEDIDA).
    copias: tupla de (nombre, ast.dump) de las ast.FunctionDef del cuerpo del
    módulo (solo el cuerpo: ni las de una clase ni las anidadas ni las async)
    con nombre de FUNCIONES_MEDIDA o FUNCIONES_COPIA, en el orden del cuerpo y
    con las repetidas. llamadas: tupla de (nodo, dentro) de los ast.Call cuya
    func es un ast.Name (no un atributo) de LLAMADAS_MEDIDA, en el orden de
    ast.walk y con su multiplicidad; dentro dice si el nodo está en el ast.walk
    de alguna copia de publicar_medida. Un solo ast.walk sobre el árbol de
    _analizar, el mismo que ve el resto de reglas. No captura nada: un
    contenido que no se analiza propaga su excepción, como _analizar, y la
    regla decide qué hacer con ella. id() solo se usa mientras se construye el
    índice, con los nodos vivos; no se guarda."""
    if contenido not in _CACHE_MEDIDA:
        arbol_ast = _analizar(contenido)
        funciones = [f for f in arbol_ast.body
                     if isinstance(f, ast.FunctionDef) and f.name in FUNCIONES_MEDIDA + FUNCIONES_COPIA]
        dentro = set()
        for f in funciones:
            if f.name == "publicar_medida":
                dentro |= {id(n) for n in ast.walk(f)}
        copias = tuple((f.name, ast.dump(f)) for f in funciones)
        llamadas = tuple((n, id(n) in dentro) for n in ast.walk(arbol_ast)
                         if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in LLAMADAS_MEDIDA)
        _CACHE_MEDIDA[contenido] = (copias, llamadas)
    return _CACHE_MEDIDA[contenido]


def _reglas_medida(arbol, motivos, sin_conclusion):
    """Condición A de QA sobre C2a. Lo que sale en una línea MEDIDA tiene que
    estar en NOMBRES_MEDIDA y CLAVES_MEDIDA de ejecutar_ci.py: si no, en el
    runner el filtro taparía la batería entera, y esto lo dice antes y sin
    Docker. Por eso cada llamada a publicar_medida lleva el nombre literal y,
    como valores, un Dict de claves literales o un resumen de referencia
    (cuyas claves se comprueban aquí); ninguna línea MEDIDA se imprime fuera
    de publicar_medida; y las copias de FUNCIONES_MEDIDA de las baterías son
    iguales por AST a las de ejecutar_ci.py, que prueba su autoprueba.
    Los recorridos y los volcados salen de _indice_medida, por contenido; las
    comparaciones y los motivos se calculan aquí en cada llamada (control_medida
    lo prueba en cada ejecución)."""
    try:
        referencia = _analizar(arbol[EJECUTAR_CI])
        # Dentro del try: un ejecutar_ci.py que falta o no se analiza sigue
        # siendo SIN CONCLUSION, con las mismas excepciones de siempre.
        copias_referencia, _ = _indice_medida(arbol[EJECUTAR_CI])
    except (KeyError, SyntaxError, UnicodeDecodeError):
        sin_conclusion.append("MEDIDA: ejecutar_ci.py no se puede leer")
        return
    listas = {}
    for nodo in referencia.body:
        if (isinstance(nodo, ast.Assign) and len(nodo.targets) == 1 and isinstance(nodo.targets[0], ast.Name)
                and nodo.targets[0].id in ("NOMBRES_MEDIDA", "CLAVES_MEDIDA")):
            try:
                listas[nodo.targets[0].id] = set(ast.literal_eval(nodo.value))
            except ValueError:
                pass
    funciones = {f.name: f for f in referencia.body
                 if isinstance(f, ast.FunctionDef) and f.name in FUNCIONES_MEDIDA + FUNCIONES_COPIA}
    if set(listas) != {"NOMBRES_MEDIDA", "CLAVES_MEDIDA"} or set(funciones) != set(FUNCIONES_MEDIDA + FUNCIONES_COPIA):
        sin_conclusion.append("MEDIDA: faltan las listas literales o las funciones de referencia en ejecutar_ci.py")
        return
    nombres, claves = listas["NOMBRES_MEDIDA"], listas["CLAVES_MEDIDA"]
    # Los volcados de referencia por nombre; con un nombre repetido gana la
    # última definición, como en el dict de funciones de arriba.
    volcados_referencia = {nombre: volcado for nombre, volcado in copias_referencia}
    for nombre in RESUMENES_MEDIDA:
        for clave in _claves_resumen(funciones[nombre]):
            if clave not in claves:
                motivos.append(f"MEDIDA con una clave fuera de CLAVES_MEDIDA: {EJECUTAR_CI}: {clave}")
    for ruta in sorted(arbol):
        if not (ruta.startswith("tests/security/") and ruta.count("/") == 2 and ruta.endswith(".py")):
            continue
        if ruta == EJECUTAR_CI:
            continue
        try:
            copias, llamadas = _indice_medida(arbol[ruta])
        except (SyntaxError, UnicodeDecodeError):
            continue  # Lo informa _reglas_codigo como SIN CONCLUSION.
        # La comparación con la referencia se hace aquí, en cada revisar(): un
        # mutante puede cambiar la batería o ejecutar_ci.py, y el resultado
        # depende de los dos contenidos.
        for nombre_copia, volcado in copias:
            if volcado != volcados_referencia[nombre_copia]:
                tipo = "MEDIDA con una copia" if nombre_copia in FUNCIONES_MEDIDA else "copia de un veredicto"
                motivos.append(f"{tipo} distinta de ejecutar_ci.py: {nombre_copia}: {ruta}")
        for nodo, dentro in llamadas:
            if (nodo.func.id in ("p", "print", "solo_terminal") and not dentro and nodo.args
                    and any(x.startswith("MEDIDA") for x in _primeros_literales(nodo.args[0]))):
                motivos.append(f"MEDIDA fuera de publicar_medida: {ruta}")
            if nodo.func.id != "publicar_medida":
                continue
            if len(nodo.args) != 2 or nodo.keywords:
                motivos.append(f"MEDIDA con una llamada fuera de forma: {ruta}:{nodo.lineno}")
                continue
            nombre, valores = nodo.args
            if not (isinstance(nombre, ast.Constant) and isinstance(nombre.value, str)):
                motivos.append(f"MEDIDA con un nombre no literal: {ruta}:{nodo.lineno}")
            elif nombre.value not in nombres:
                motivos.append(f"MEDIDA con un nombre fuera de NOMBRES_MEDIDA: {ruta}: {nombre.value}")
            if isinstance(valores, ast.Dict):
                for k in valores.keys:
                    if not (isinstance(k, ast.Constant) and isinstance(k.value, str)):
                        motivos.append(f"MEDIDA con una clave no literal: {ruta}:{nodo.lineno}")
                    elif k.value not in claves:
                        motivos.append(f"MEDIDA con una clave fuera de CLAVES_MEDIDA: {ruta}: {k.value}")
            elif not (isinstance(valores, ast.Call) and isinstance(valores.func, ast.Name)
                      and valores.func.id in RESUMENES_MEDIDA):
                motivos.append(f"MEDIDA con unas claves no literales: {ruta}:{nodo.lineno}")


# Plan diez v3.6, commit 1 (condición de seguridad): verificar_spa.py lleva una
# copia del detector de forma de ejecutar_ci.py para el diagnóstico de un corte
# de l). Como con las funciones MEDIDA, la copia tiene que ser igual por AST a
# la de referencia; aquí además las constantes que usa y la copia es
# obligatoria: sin ella el diagnóstico no pasaría por el detector.
COPIAS_FILTRO = {"tests/security/verificar_spa.py": (
    "_tras_digest", "detector_forma", "SUBCADENAS_SECRETO", "PATRON_URLSAFE", "PATRON_HEX", "PATRON_BASE32",
    "PATRON_DIGEST", "PREFIJO_DIGEST")}


def _definiciones(arbol_ast, nombres):
    """{nombre: ast.dump} de las funciones y asignaciones de nivel de módulo
    con esos nombres. Una asignación a varios nombres o repetida da None."""
    vistas = {}
    for nodo in arbol_ast.body:
        if isinstance(nodo, ast.FunctionDef) and nodo.name in nombres:
            vistas[nodo.name] = None if nodo.name in vistas else ast.dump(nodo)
        elif isinstance(nodo, ast.Assign) and any(isinstance(o, ast.Name) and o.id in nombres for o in nodo.targets):
            nombre = next(o.id for o in nodo.targets if isinstance(o, ast.Name) and o.id in nombres)
            vistas[nombre] = None if (nombre in vistas or len(nodo.targets) != 1) else ast.dump(nodo)
    return vistas


def _reglas_copias_filtro(arbol, motivos, sin_conclusion):
    """Cada nombre de COPIAS_FILTRO está una vez en ejecutar_ci.py y en la
    batería, con el mismo AST."""
    try:
        referencia = _definiciones(_analizar(arbol[EJECUTAR_CI]),
                                   {n for nombres in COPIAS_FILTRO.values() for n in nombres})
    except (KeyError, SyntaxError, UnicodeDecodeError):
        sin_conclusion.append("copia del filtro: ejecutar_ci.py no se puede leer")
        return
    for ruta, nombres in COPIAS_FILTRO.items():
        try:
            copia = _definiciones(_analizar(arbol[ruta]), set(nombres))
        except (KeyError, SyntaxError, UnicodeDecodeError):
            sin_conclusion.append(f"copia del filtro: {ruta} no se puede leer")
            continue
        for nombre in nombres:
            if referencia.get(nombre) is None:
                sin_conclusion.append(f"copia del filtro: falta la referencia en ejecutar_ci.py: {nombre}")
            elif copia.get(nombre) != referencia[nombre]:
                motivos.append(f"copia del filtro distinta de ejecutar_ci.py: {nombre}: {ruta}")


# C2b (plan diez v3.2, §3.6; v3.3, §3.7; v3.4, §1, §3.3 y §3.4; v3.5, §2 y
# §4; v3.6, commit 2): registro P1 y P2, sin Docker. Literales sellados
# escritos a mano aquí, nunca leídos de la batería, y comparados con su tipo;
# la forma del brazo dentro de CLIENTE_HTTP; y las reglas de uso de las
# funciones de referencia (sin ellas, los mutantes de ejecución sobre esas
# funciones no protegerían la batería: bastaría con no llamarlas).
LITERALES_P2 = {
    "CONTROL_TIEMPO_MS": 2.0, "SUELO_CONTROL_US": 1500, "COTA_CONTROL_US": 2500, "PARADA_EFECTO_US": 2300,
    "BANDA_CAMINOS_US": 500, "TOLERANCIA_TIEMPO_US": 1000, "ANCHURA_PARADA_US": 200, "TANDA_MUESTRAS": 20,
    "MIRADAS": (40, 60, 80), "PAUSA_TIEMPOS": 0.2,
    "COMPARACIONES_D": ("inexistente_sin_bd", "cuenta_sin_bd", "nuevo_sin_bd", "inexistente_cuenta",
                        "inexistente_nuevo", "cuenta_nuevo", "control"),
    "POR_SECCION": {"seccion_a": 0, "seccion_b": 0, "seccion_c": 1, "seccion_d": 3, "seccion_e": 3, "seccion_f": 5,
                    "seccion_m": 1, "seccion_g": 6, "seccion_h": 10, "seccion_n": 2, "seccion_o": 0, "seccion_q": 2,
                    "seccion_l": 1, "seccion_i": 2, "seccion_j": 0, "seccion_k": 2, "seccion_r": 2},
    "POR_MUESTRA": 8, "POR_P1": 5,
    "CONDICIONALES": {"seccion_f_tras_preparar": 3, "seccion_m_repetido": 1, "seccion_q_ajeno": 1,
                      "seccion_r_relleno": 150},
    "CUPO_CORREO_REGISTRO": 150, "MARGEN_MEDIANOCHE_S": 600, "TANDA_RELLENO": 4,
    "CORREOS_POR_SECCION": {"seccion_c": 2, "seccion_d": 2, "seccion_e": 3, "seccion_f": 7, "seccion_m": 3,
                            "seccion_g": 1, "seccion_h": 7, "seccion_n": 2, "seccion_o": 0, "seccion_q": 3,
                            "seccion_l": 1, "seccion_i": 2, "seccion_j": 0, "seccion_p": 4, "seccion_k": 2},
}
# Las copias del producto en la batería (QA, causas 1 y 2 del run de C2b): el
# cupo diario de registro del cartero y la lectura canónica de un token. Y
# la tanda del relleno de r), que es CORREOS_SIMULTANEOS de la API.
CARTERO = "app/cartero.py"
CORREO = "app/correo.py"
CRIPTO = "app/cripto.py"
COPIAS_CRIPTO = ("leer_token", "PATRON_TOKEN")
LITERALES_P1 = {"MAXIMO_SIN_BD_MS": 1000, "PLAZO_CLIENTE_SIN_BD_MS": 1500, "PLAZO_FIN_SIN_BD_S": 60,
                "ESTABLE_FIN_S": 15}
# La semilla de P2 cabe en NUMERO_MEDIDA de ejecutar_ci.py (7 cifras enteras).
MAXIMO_SEMILLA = 10**7
# Las líneas de seccion_d que deciden, tal como las devuelve ast.unparse.
CONTROL_BRAZO = ("control_brazo = veredicto_control(ic_us['control'], SUELO_CONTROL_US, COTA_CONTROL_US) == 'PASA' "
                 "and nodelay_ok")
NODELAY_OK = "nodelay_ok = nodelay['conexiones'] > 0 and nodelay['activas'] == nodelay['conexiones']"
INTERVALOS_PARADA = "[ic_us[c] for c in COMPARACIONES_D]"
VEREDICTOS_D = ("veredicto_entre_caminos", "veredicto_camino_422", "veredicto_control", "decidir_parada")
# Detalle de la línea del control viejo de d) (la consulta frente al 422).
DETALLE_CONTROL_VIEJO = "una consulta a la base de datos no se distingue de un 422"


def _llamada_a(nodo, nombre):
    return isinstance(nodo, ast.Call) and _nombre_llamada(nodo) == nombre


def _constantes(llamada):
    return [a.value if isinstance(a, ast.Constant) else None for a in llamada.args]


def _valor_entero(nodo):
    """Un entero escrito como constante o como potencia de dos constantes."""
    if isinstance(nodo, ast.Constant) and type(nodo.value) is int:
        return nodo.value
    if (isinstance(nodo, ast.BinOp) and isinstance(nodo.op, ast.Pow) and isinstance(nodo.left, ast.Constant)
            and isinstance(nodo.right, ast.Constant) and type(nodo.left.value) is int
            and type(nodo.right.value) is int and 0 <= nodo.right.value <= 20):
        return nodo.left.value ** nodo.right.value
    return None


def _asignaciones(funcion, nombre):
    return [n for n in ast.walk(funcion) if isinstance(n, ast.Assign) and len(n.targets) == 1
            and isinstance(n.targets[0], ast.Name) and n.targets[0].id == nombre]


def _envia_registro(nodo):
    """Una petición a la regla registro: registro(...) o pt(metodo, ruta) con
    la ruta literal o RUTA_REGLA_REGISTRO."""
    for n in ast.walk(nodo):
        if _llamada_a(n, "registro"):
            return True
        if _llamada_a(n, "pt") and len(n.args) > 1 and (
                (isinstance(n.args[1], ast.Constant) and n.args[1].value == "/v1/personal/registro")
                or (isinstance(n.args[1], ast.Name) and n.args[1].id == "RUTA_REGLA_REGISTRO")):
            return True
    return False


def _reglas_registro_p2(arbol, motivos):
    """Mutantes 271 a 289, 299 a 301, 304, 305 y 307 a 311 (los estáticos de C2b)."""
    try:
        modulo = _analizar(arbol[REGISTRO])
    except (KeyError, SyntaxError, UnicodeDecodeError):
        motivos.append(f"registro P2: no se puede leer {REGISTRO}")
        return
    valores = {}
    for nodo in modulo.body:
        if isinstance(nodo, ast.Assign) and len(nodo.targets) == 1 and isinstance(nodo.targets[0], ast.Name):
            nombre = nodo.targets[0].id
            try:
                valor = ast.literal_eval(nodo.value)
            except ValueError:
                valor = None
            valores[nombre] = None if nombre in valores else valor
    for parte, literales in (("P2", LITERALES_P2), ("P1", LITERALES_P1)):
        for nombre, esperado in literales.items():
            if not _igual_estricto(valores.get(nombre), esperado):
                motivos.append(f"registro {parte}: literal sellado distinto: {nombre}")
    funciones = {f.name: f for f in modulo.body if isinstance(f, ast.FunctionDef)}
    # Copias del producto: el cupo de registro del cartero y leer_token.
    try:
        cupos = next(ast.literal_eval(n.value) for n in _analizar(arbol[CARTERO]).body
                     if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) == "CUPO_DIARIO")
        referencia = _definiciones(_analizar(arbol[CRIPTO]), set(COPIAS_CRIPTO))
    except (KeyError, StopIteration, SyntaxError, UnicodeDecodeError, ValueError):
        cupos, referencia = {}, {}
    if not isinstance(cupos, dict) or cupos.get("registro") != valores.get("CUPO_CORREO_REGISTRO"):
        motivos.append("registro: el cupo de correo de registro de la bateria no es el de app/cartero.py")
    # La tanda del relleno de r) es CORREOS_SIMULTANEOS de la API: más grande,
    # la API descarta correos antes del cartero (motivo=envios_simultaneos).
    try:
        simultaneos = next(ast.literal_eval(n.value) for n in _analizar(arbol[CORREO]).body
                           if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) == "CORREOS_SIMULTANEOS")
    except (KeyError, StopIteration, SyntaxError, UnicodeDecodeError, ValueError):
        simultaneos = None
    if type(simultaneos) is not int or not _igual_estricto(valores.get("TANDA_RELLENO"), simultaneos):
        motivos.append("registro: la tanda del relleno de r) no es CORREOS_SIMULTANEOS de app/correo.py")
    copia = _definiciones(modulo, set(COPIAS_CRIPTO))
    for nombre in COPIAS_CRIPTO:
        if referencia.get(nombre) is None or copia.get(nombre) != referencia[nombre]:
            motivos.append(f"registro P1: copia de {nombre} distinta de app/cripto.py")
    # r) lee el día UTC del cartero al empezar y al acabar (seguridad, 1).
    seccion_r = funciones.get("seccion_r")
    if seccion_r is None or sum(_llamada_a(n, "reloj_cartero") for n in ast.walk(seccion_r)) < 2:
        motivos.append("registro: r) sin el dia UTC del cartero al empezar y al acabar")
    # La forma del brazo, dentro del código de CLIENTE_HTTP.
    try:
        cliente = ast.parse(valores.get("CLIENTE_HTTP") or "")
    except SyntaxError:
        cliente = ast.parse("")
    del_cliente = {f.name: f for f in cliente.body if isinstance(f, ast.FunctionDef)}
    brazo, una = del_cliente.get("brazo"), del_cliente.get("una")
    if (brazo is None or not any(_llamada_a(n, "partir_mensaje") for n in ast.walk(brazo))
            or any(_llamada_a(n, "endheaders") for n in ast.walk(cliente))):
        motivos.append("registro P2: el brazo envia la linea en blanco antes de la espera")
    if una is None or not any(_llamada_a(n, "getsockopt") and [ast.unparse(a) for a in n.args]
                              == ["socket.IPPROTO_TCP", "socket.TCP_NODELAY"] for n in ast.walk(una)):
        motivos.append("registro P2: una conexion medida no comprueba TCP_NODELAY con getsockopt")
    pasos = [ast.unparse(s) for s in brazo.body] if brazo else []
    envio = "conexion.sock.sendall(parte1)"
    if not (envio in pasos and pasos[pasos.index(envio) + 1:pasos.index(envio) + 3]
            == ["time.sleep(espera / 1000)", "conexion.sock.sendall(parte2)"]):
        motivos.append("registro P2: el brazo no espera entre las dos partes")
    for n in ast.walk(modulo):
        if _llamada_a(n, "randbelow") and (len(n.args) != 1 or _valor_entero(n.args[0]) is None
                                           or _valor_entero(n.args[0]) > MAXIMO_SEMILLA):
            motivos.append("registro P2: la semilla no cabe en NUMERO_MEDIDA")
    seccion_d, seccion_p = funciones.get("seccion_d"), funciones.get("seccion_p")
    if seccion_d is None or seccion_p is None:
        motivos.append("registro P2: falta seccion_d o seccion_p")
        return
    # P1: docker pause con su unpause en el finally del mismo try, y los
    # controles por sus funciones de referencia.
    pausas = [t for t in ast.walk(seccion_p) if isinstance(t, ast.Try)
              and any(_llamada_a(n, "dc") and _constantes(n) == ["pause", "postgres"] for s in t.body
                      for n in ast.walk(s))]
    if not pausas or not all(any(_llamada_a(n, "dc") and _constantes(n) == ["unpause", "postgres"]
                                 for s in t.finalbody for n in ast.walk(s)) for t in pausas):
        motivos.append("registro P1: docker pause sin unpause en finally")
    colgadas = _asignaciones(seccion_p, "colgada")
    if not (len(colgadas) == 1 and isinstance(colgadas[0].value, ast.Compare)
            and _llamada_a(colgadas[0].value.left, "clasificar_colgada")
            and [type(o) for o in colgadas[0].value.ops] == [ast.Eq]
            and [ast.unparse(c) for c in colgadas[0].value.comparators] == ["'colgada'"]):
        motivos.append("registro P1: el control de colgada no usa clasificar_colgada")
    if not any(_llamada_a(n, "condicion_fin") for n in ast.walk(seccion_p)):
        motivos.append("registro P1: la condicion de fin no usa condicion_fin")
    # P2: cupo, control, IC del 99 %, parada y veredictos.
    if not any(_llamada_a(n, "comprobar_cupo_previo") for n in ast.walk(seccion_d)):
        motivos.append("registro P2: sin la precondicion del cupo")
    salidas = [n for n in ast.walk(seccion_d) if _llamada_a(n, "tres_salidas")]
    control = _asignaciones(seccion_d, "control_brazo")
    if (not salidas or any(len(n.args) != 3 or ast.unparse(n.args[2]) != "control_brazo" for n in salidas)
            or [ast.unparse(a) for a in control] != [CONTROL_BRAZO]):
        motivos.append("registro P2: una linea de d) no depende del control del brazo")
    if any(_llamada_a(n, "intervalo_mediana") or _llamada_a(n, "resumen_pareado") for n in ast.walk(seccion_d)):
        motivos.append("registro P2: un veredicto de d) no usa el IC del 99 %")
    if any(_llamada_a(n, "decidir_parada") and (not n.args or ast.unparse(n.args[0]) != INTERVALOS_PARADA)
           for n in ast.walk(seccion_d)):
        motivos.append("registro P2: la parada no mira el IC del control")
    if [ast.unparse(a) for a in _asignaciones(seccion_d, "nodelay_ok")] != [NODELAY_OK]:
        motivos.append("registro P2: nodelay 0 no deja el control en SIN CONCLUSION")
    if DETALLE_CONTROL_VIEJO in arbol[REGISTRO].decode("utf-8") or any(
            isinstance(n, ast.Compare) and any(isinstance(x, ast.Name) and x.id == "CONTROL_TIEMPO_MS"
                                               for x in [n.left, *n.comparators]) for n in ast.walk(modulo)):
        motivos.append("registro P2: vuelve el control viejo de la consulta a la base de datos")
    if not all(any(_llamada_a(n, nombre) for n in ast.walk(seccion_d)) for nombre in VEREDICTOS_D):
        motivos.append("registro P2: un veredicto de d) no sale de su funcion de referencia")
    # Cupo (v3.5, §2): un envío a la regla registro dentro de un if de una
    # sección lleva su entrada en CUPO_CONDICIONAL en ese mismo if.
    for nombre, funcion in funciones.items():
        if not nombre.startswith("seccion_"):
            continue
        for nodo in ast.walk(funcion):
            if not isinstance(nodo, ast.If):
                continue
            for rama in (nodo.body, nodo.orelse):
                envia = any(_envia_registro(s) for s in rama)
                anotado = any(isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "add"
                              and ast.unparse(n.func.value) == "CUPO_CONDICIONAL" and len(n.args) == 1
                              and isinstance(n.args[0], ast.Constant)
                              and n.args[0].value in LITERALES_P2["CONDICIONALES"]
                              for s in rama for n in ast.walk(s))
                if envia and not anotado:
                    motivos.append(f"registro P2: envio condicional sin su entrada en el cupo: {nombre}")


# C2c (plan diez v3.3, §4; v3.4, §4; v3.5, §1; v3.6, §2, §3 y commit 3): n)
# de verificar_personal.py por hechos, sin Docker. Literales sellados y
# condiciones de los hechos escritos a mano aquí, nunca leídos de la batería;
# y las reglas de forma y de uso (sin las de uso, los mutantes de ejecución
# de evaluar_vigilancia no protegerían la batería: bastaría con no llamarla).
LITERALES_N = {"PLAZO_HECHO_1_MS": 500, "PLAZO_HECHO_34_MS": 500, "VENTANA_34_REL_MS": 2500, "SUELO_34_MS": 4000,
               "PLAZO_VIGILANCIA_MS": 7000, "HUECO_MAXIMO_US": 50000, "RETRASO_34_S": 0.5,
               "INTERVALO_PRUEBAS_S": 0.5, "M_ORDEN_MS": 100, "M_TARDIO_MS": 100, "M_TEMPRANO_MS": 100,
               "ESPERA_TURNO_MS": 2000}
# Cada condición con el motivo de su mutante: la del hecho 1 no puede ser el
# oráculo (2 en transactionid y 0 en tuple), el detector se dispara con 2
# sesiones y "3 y 4 con turno" filtra por query_start.
CONDICIONES_N = {
    "CONDICION_HECHO_1": ("json_array_length($1) >= 2", "personal n): la condicion del hecho 1 es el propio oraculo"),
    "CONDICION_DETECTOR": ("json_array_length($1) >= 2", "personal n): el detector se dispara con 1 sesion"),
    "CONDICION_HECHO_34": (("(select count(*) from json_array_elements($1) s where (s->>'tx')::boolean "
                            "and (s->>'qs')::bigint > $2) = 2"),
                           "personal n): 3 y 4 con turno sin el filtro de query_start"),
}
# Las formas que deciden, tal como las devuelve ast.unparse.
ARGV_PSQL_N = ("[*BASE, 'exec', '-T', 'postgres', 'psql', '-U', 'postgres', '-d', 'canario', '-X', '-q', '-A', "
               "'-t', '-v', 'ON_ERROR_STOP=1', '-f', '-']")
PLAZO_SQL_HECHO = "if cumple or clock_timestamp() - inicio >= plazo_ms * interval '1 millisecond' then"
PLAZO_SQL_VIGILANCIA = "while clock_timestamp() - inicio < plazo_ms * interval '1 millisecond' loop"
PLAZOS_HECHO = ("PLAZO_HECHO_1_MS", "PLAZO_HECHO_34_MS")
TANDA_2_N = "hecho_1['marca'] + RETRASO_34_S"
CONTROL_PRUEBAS_N = ("control_pruebas = visto and detector_ok and requisitos and hecho_1_ok and retencion_ok "
                     "and orden_valido and control_cuenta")
CONTROL_BYTES_N = ("control_bytes = visto and detector_ok and requisitos and hecho_1_ok and retencion_ok "
                   "and orden_valido")
LINEAS_PRUEBAS_N = {"n) sin turno en 2 s": "control_pruebas", "n) el 503 sin turno es igual": "control_bytes"}
VIGILANCIA_N = ("veredicto_vigilancia == 'PASA'", "veredicto_vigilancia != 'SIN CONCLUSION'")
# Segunda vuelta de C2c (seguridad y QA, con árbitro): las asignaciones que
# deciden en seccion_n, enteras, con su motivo. Así mueren las que QA midió
# como supervivientes (el orden a True, un margen o el hueco cambiados en la
# llamada, la cobertura a True, el mapa final sin releer, el techo de 3 y 4
# desde t0) y las de la retención y de "3 y 4 con turno".
APP_PERSONAL = "app/personal.py"
FORMAS_N = {
    "personal n): el orden no sale de clasificar_orden_n": {
        "(veredicto_orden, margenes)": "veredicto_orden, margenes = clasificar_orden_n(marcas, ESPERA_TURNO_MS, "
                                       "M_ORDEN_MS, M_TARDIO_MS, M_TEMPRANO_MS)",
        "orden_valido": "orden_valido = veredicto_orden == 'valido'"},
    "personal n): el oraculo de la vigilancia no usa evaluar_vigilancia": {
        "(veredicto_vigilancia, datos_vigilancia)": "veredicto_vigilancia, datos_vigilancia = evaluar_vigilancia("
                                                    "medida.get('muestras') or [], medida.get('mapa') or {}, "
                                                    "medida.get('mapa_final'), cobertura, HUECO_MAXIMO_US)",
        "cobertura": "cobertura = [medida.get('nota') is not None and medida.get('tanda_2') is not None and "
                     "(medida['nota'] < medida['tanda_2']), None not in horas_34 and llegada_vigilancia is not None "
                     "and (max(horas_34) < llegada_vigilancia), retencion_ok]"},
    "personal n): el ctid final no se vuelve a leer": {
        "(mapa_final, retenidas_final)": "mapa_final, retenidas_final = mapa_ctid(propias)"},
    "personal n): la condicion FIFO no es la sellada": {
        "t0": "t0 = None if None in inicios_12 else min(inicios_12)",
        "ultima_12": "ultima_12 = None if None in respuestas_12 else max(respuestas_12)",
        "desde_t0": "desde_t0 = [resta(r.get('respuesta'), t0) for r in de_ocupan]",
        "distancias": "distancias = [resta(r.get('respuesta'), ultima_12) for r in de_ocupan[2:]]",
        "hecho_34_concluyente": "hecho_34_concluyente = hecho_34['ok'] or (hecho_34['enviado'] is not None and None "
                                "not in horas_34 and (hecho_34['marca'] < min(horas_34)))",
        "fifo": "fifo = hecho_34['ok'] and all((r.get('estado') == 503 and r.get('cuerpo') == CUERPO_503_OCUPADO "
                "for r in de_ocupan)) and all((ms is not None and 2000 <= ms <= 2500 for ms in ms_ocupan[:2])) and "
                "all((ms is not None and ms >= SUELO_34_MS for ms in desde_t0[2:])) and all((ms is not None and ms "
                "<= VENTANA_34_REL_MS for ms in distancias))"},
    "personal n): la retencion de las 4 filas no es un control literal": {
        "retencion_ok": "retencion_ok = visto and retenidas == 4"},
}
CONTROL_FIFO_N = "orden_valido and visto and requisitos and hecho_1_ok and retencion_ok and hecho_34_concluyente"


def _llamadas_resultado(funcion, prefijo):
    """Las llamadas a pasa() y negativo() de funcion cuyo texto empieza por
    prefijo: {nombre de la función: [llamadas]}."""
    llamadas = {"pasa": [], "negativo": []}
    for n in ast.walk(funcion):
        for nombre, indice in (("pasa", 1), ("negativo", 0)):
            if (_llamada_a(n, nombre) and len(n.args) > indice
                    and any(t.startswith(prefijo) for t in _primeros_literales(n.args[indice]))):
                llamadas[nombre].append(n)
    return llamadas


def _orden_de(nodo):
    """La orden de texto de una llamada x.orden("..."), o None."""
    if (isinstance(nodo, ast.Call) and isinstance(nodo.func, ast.Attribute) and nodo.func.attr == "orden"
            and nodo.args and isinstance(nodo.args[0], ast.Constant) and isinstance(nodo.args[0].value, str)):
        return nodo.args[0].value
    return None


def _reglas_personal_n(arbol, motivos):
    """Mutantes 312 a 319, 326 a 328, 331 y 334 a 344 salvo 341 (los
    estáticos de C2c). El árbol viene de la caché de _analizar y aquí solo se
    lee (ast.walk y ast.unparse no lo modifican)."""
    try:
        texto = arbol[PERSONAL].decode("utf-8")
        modulo = _analizar(arbol[PERSONAL])
        producto = _analizar(arbol[APP_PERSONAL])
    except (KeyError, SyntaxError, UnicodeDecodeError):
        motivos.append(f"personal n): no se puede leer {PERSONAL} o {APP_PERSONAL}")
        return
    valores = {}
    for nodo in modulo.body:
        if isinstance(nodo, ast.Assign) and len(nodo.targets) == 1 and isinstance(nodo.targets[0], ast.Name):
            nombre = nodo.targets[0].id
            try:
                valor = ast.literal_eval(nodo.value)
            except ValueError:
                valor = None
            valores[nombre] = None if nombre in valores else valor
    for nombre, esperado in LITERALES_N.items():
        if not _igual_estricto(valores.get(nombre), esperado):
            motivos.append(f"personal n): literal sellado distinto: {nombre}")
    for nombre, (esperado, motivo) in CONDICIONES_N.items():
        if not _igual_estricto(valores.get(nombre), esperado):
            motivos.append(motivo)
    # ESPERA_TURNO_MS es la copia, en ms, de ESPERA_HASH del producto (como
    # 310 y 311 con CORREOS_SIMULTANEOS).
    try:
        espera = next(ast.literal_eval(n.value) for n in producto.body
                      if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) == "ESPERA_HASH")
    except (StopIteration, ValueError):
        espera = None
    if type(espera) is not float or espera * 1000 != valores.get("ESPERA_TURNO_MS"):
        motivos.append("personal n): ESPERA_TURNO_MS no es ESPERA_HASH de app/personal.py")
    funciones = {f.name: f for f in modulo.body if isinstance(f, ast.FunctionDef)}
    seccion, abrir = funciones.get("seccion_n"), funciones.get("abrir_psql")
    if seccion is None or abrir is None:
        motivos.append("personal n): falta seccion_n o abrir_psql")
        return
    # 313: las dos sesiones (sondeo y vigilancia) son psql en el contenedor de
    # postgres, no peticiones por la API.
    if (sum(_llamada_a(n, "abrir_psql") for n in ast.walk(seccion)) != 2
            or [ast.unparse(n.args[0]) for n in ast.walk(abrir) if _llamada_a(n, "Proceso") and n.args]
            != [ARGV_PSQL_N]):
        motivos.append("personal n): el sondeo no corre en el contenedor de postgres")
    # 312: ningún diccionario de n) lleva el reloj de antes, y la tanda 2 sale
    # anclada al hecho 1.
    reloj = any(isinstance(n, ast.Dict) and any(isinstance(k, ast.Constant) and k.value in ("retraso", "inicio")
                                                for k in n.keys) for n in ast.walk(seccion))
    tandas_2 = [n for n in ast.walk(seccion) if _orden_de(n) == "tanda 2"]
    if reloj or len(tandas_2) != 1 or [ast.unparse(a) for a in tandas_2[0].args[1:]] != [TANDA_2_N]:
        motivos.append("personal n): los ocupantes 3 y 4 no se disparan con el hecho 1")
    # 314: cada hecho con su plazo sellado, también dentro del SQL.
    hechos = [n for n in ast.walk(modulo) if _llamada_a(n, "esperar_hecho")]
    vigilancias = [n for n in ast.walk(modulo) if _llamada_a(n, "vigilar")]
    if (not hechos or any(len(n.args) < 3 or not isinstance(n.args[2], ast.Name) or n.args[2].id not in PLAZOS_HECHO
                          for n in hechos)
            or not vigilancias or any(len(n.args) < 2 or ast.unparse(n.args[1]) != "PLAZO_VIGILANCIA_MS"
                                      for n in vigilancias)
            or PLAZO_SQL_HECHO not in texto or PLAZO_SQL_VIGILANCIA not in texto):
        motivos.append("personal n): un hecho sin plazo literal")
    # 326: la vigilancia va en otra sesión que el sondeo y empieza antes de la
    # tanda 1.
    sesiones_hecho = {ast.unparse(n.args[0]) for n in ast.walk(seccion) if _llamada_a(n, "esperar_hecho") and n.args}
    sesiones_vigilancia = [ast.unparse(n.args[0]) for n in ast.walk(seccion) if _llamada_a(n, "vigilar") and n.args]
    tandas_1 = [n.lineno for n in ast.walk(seccion) if _orden_de(n) == "tanda 1" and "detector" not in
                ast.unparse(n.func)]
    lineas_vigilar = [n.lineno for n in ast.walk(seccion) if _llamada_a(n, "vigilar")]
    if (len(sesiones_vigilancia) != 1 or sesiones_vigilancia[0] in sesiones_hecho or len(tandas_1) != 1
            or lineas_vigilar[0] >= tandas_1[0]):
        motivos.append("personal n): la vigilancia no es continua ni empieza antes de 3 y 4")
    # 319: las pruebas no dependen de la cola del mamparo.
    controles = [ast.unparse(a) for nombre in ("control_pruebas", "control_bytes")
                 for a in _asignaciones(seccion, nombre)]
    lineas_pruebas = [ast.unparse(n.args[2]) if len(n.args) > 2 else None
                      for prefijo in LINEAS_PRUEBAS_N
                      for n in _llamadas_resultado(seccion, prefijo)["negativo"]]
    if controles != [CONTROL_PRUEBAS_N, CONTROL_BYTES_N] or lineas_pruebas != list(LINEAS_PRUEBAS_N.values()):
        motivos.append("personal n): las pruebas dependen del control de la cola")
    # 328: la línea FIFO es un negativo que depende del orden válido.
    fifo = _llamadas_resultado(seccion, "n) el mamparo es FIFO")
    unica = fifo["negativo"][0] if len(fifo["negativo"]) == 1 else None
    control_fifo = unica.args[2] if unica is not None and len(unica.args) > 2 else None
    if (fifo["pasa"] or control_fifo is None
            or not any(isinstance(n, ast.Name) and n.id == "orden_valido" for n in ast.walk(control_fifo))):
        motivos.append("personal n): la linea FIFO no depende del orden valido")
    # 331: el oráculo de la vigilancia sale de evaluar_vigilancia.
    vigilancia = _llamadas_resultado(seccion, "n) nunca hay mas de 2 sesiones")["negativo"]
    evaluadas = [n for n in ast.walk(seccion) if isinstance(n, ast.Assign)
                 and _llamada_a(n.value, "evaluar_vigilancia")
                 and ast.unparse(n.targets[0]) == "(veredicto_vigilancia, datos_vigilancia)"]
    if (len(evaluadas) != 1 or len(vigilancia) != 1
            or tuple(ast.unparse(a) for a in vigilancia[0].args[1:3]) != VIGILANCIA_N):
        motivos.append("personal n): el oraculo de la vigilancia no usa evaluar_vigilancia")
    # 334 a 340, 343 y 344: las asignaciones que deciden, enteras y una sola
    # vez cada una.
    asignaciones = {}
    for n in ast.walk(seccion):
        if isinstance(n, ast.Assign) and len(n.targets) == 1:
            asignaciones.setdefault(ast.unparse(n.targets[0]), []).append(ast.unparse(n))
    for motivo, formas in FORMAS_N.items():
        if any(asignaciones.get(objetivo) != [forma] for objetivo, forma in formas.items()):
            motivos.append(motivo)
    # El mapa final que llega a evaluar_vigilancia es el releído al acabar.
    valores_mapa_final = [ast.unparse(v) for n in ast.walk(seccion) if isinstance(n, ast.Dict)
                          for k, v in zip(n.keys, n.values) if isinstance(k, ast.Constant) and k.value == "mapa_final"]
    if valores_mapa_final != ["mapa_final"]:
        motivos.append("personal n): el ctid final no se vuelve a leer")
    # La línea FIFO con su control entero, y la retención en el control del
    # oráculo del hecho 1 (las pruebas la llevan en CONTROL_PRUEBAS_N).
    if control_fifo is None or ast.unparse(control_fifo) != CONTROL_FIFO_N:
        motivos.append("personal n): la condicion FIFO no es la sellada")
    hecho_1 = _llamadas_resultado(seccion, "n) en el hecho 1 cada ocupante")["negativo"]
    if (len(hecho_1) != 1 or len(hecho_1[0].args) < 3
            or not any(isinstance(n, ast.Name) and n.id == "retencion_ok" for n in ast.walk(hecho_1[0].args[2]))):
        motivos.append("personal n): la retencion de las 4 filas no es un control literal")


# C2d (plan diez v3.3, §5.1, Q7; v3.4, §5.1; v3.5, §3 y §4 Q5; v3.6, commit
# 4): las marcas de los scripts del navegador de verificar_spa.py. Los
# scripts son texto (r'''...''') y se leen con _analizar, como un fichero más.
# El número de marcas, el plazo y las formas que deciden están escritos a mano
# aquí, nunca leídos de la batería.
SPA = "tests/security/verificar_spa.py"
MARCAS_SPA = 33
MOTIVO_MARCA_SPA = "spa l): marca sin esperar la carga de la pagina"
MOTIVO_INVENTARIO_SPA = "spa l): inventario de marcas distinto"
MOTIVO_VENTANA_SPA = "spa l): la ventana no sale de ventana_navegacion"
PLAZO_REPOSO_SPA = "PLAZO_REPOSO_S = 10"
VENTANA_SPA = "veredicto_ventana, vistos = ventana_navegacion(eventos_ventana or [], esperados)"
CONDICION_VENTANA_SPA = "veredicto_ventana == 'PASA'"
CONTROL_VENTANA_SPA = "veredicto_ventana != 'SIN CONCLUSION'"
# Segunda vuelta de C2d (seguridad 1 y 3, QA B1). La puerta del reposo, con
# sus formas literales: marca_antes espera mientras haya abiertas y no venza
# el plazo, solo calcula abiertas con peticiones_abiertas, guarda lo que vio y
# devuelve len(eventos); en_reposo exige la lista vacía de cada clave; y
# api_desde solo deja fuera el cuerpo abortado de una petición ya respondida
# (QA M1).
MOTIVO_PUERTA_SPA = "spa l): la puerta del reposo no es la sellada"
ESPERA_REPOSO_SPA = "abiertas and time.monotonic() < limite"
GUARDA_REPOSO_SPA = "res.setdefault('reposo', {})[clave] = abiertas"
ABIERTAS_SPA = "abiertas = peticiones_abiertas(eventos)"
CUERPO_EN_REPOSO_SPA = "reposo = res.get('reposo') or {}\nreturn all((reposo.get(clave) == [] for clave in claves))"
API_DESDE_SPA = "return [e for e in eventos[marca:] if e['ruta'].startswith('/v1/') and e['tipo'] != 'fallo_cuerpo']"
# Cada marca tiene que estar en algún en_reposo(res, "<marca>") del host (o
# "<marca>/<vuelta>"), o ser la clave de un codigo_malo_ok. Exentas, con su
# motivo:
EXENTAS_REPOSO_SPA = {
    "login_correcto": "marca sin oraculo: solo la lee marca_del_fallo si el recorrido se corta antes de renovacion",
}
MOTIVO_ORACULO_SPA = "spa l): oraculo sin en_reposo: "
# QA B1: las marcas con navegación, escritas a mano. Poner navegacion None en
# una fila navegada (o una navegación nueva) no puede pasar sin cambiar esto.
NAVEGACIONES_SPA = ("renovacion", "pestanas", "antes_del_boton", "sin_rol", "invitar_malo", "contrasena_mal",
                    "asignar", "cspt", "no_veraz", "posts_al_pulsar", "renovaciones_solas", "codigo", "pendiente",
                    "caida_entrar", "sin_empresa")
MOTIVO_NAVEGACIONES_SPA = "spa l): las navegaciones del inventario no son las selladas"


def _marca_antes(nodo):
    """El primer argumento, literal, de un "await marca_antes(...)"; None si
    el nodo no es eso."""
    if (isinstance(nodo, ast.Await) and _llamada_a(nodo.value, "marca_antes") and nodo.value.args
            and isinstance(nodo.value.args[0], ast.Constant) and isinstance(nodo.value.args[0].value, str)):
        return nodo.value.args[0].value
    return None


def _scripts_spa(modulo):
    """[(nombre, asignación, [árboles de sus trozos])] de los NAVEGADOR* de
    nivel de módulo de verificar_spa.py, en el orden del fichero. Los trozos
    son los literales de texto propios de cada script (lo que suma de otro
    script es un Name y se lee en el suyo), en orden; uno que no se puede
    leer es None."""
    scripts = []
    for nodo in modulo.body:
        if not (isinstance(nodo, ast.Assign) and len(nodo.targets) == 1 and isinstance(nodo.targets[0], ast.Name)
                and nodo.targets[0].id.startswith("NAVEGADOR")):
            continue
        literales = sorted((n for n in ast.walk(nodo.value)
                            if isinstance(n, ast.Constant) and isinstance(n.value, str)),
                           key=lambda n: (n.lineno, n.col_offset))
        trozos = []
        for literal in literales:
            try:
                trozos.append(_analizar(literal.value.encode("utf-8")))
            except (SyntaxError, UnicodeError):
                trozos.append(None)
        scripts.append((nodo.targets[0].id, nodo, trozos))
    return scripts


# Paso 3 del plan verificar-ci-rapido v3.1: los campos del índice de
# _indice_spa, en este orden. Un índice legible tiene exactamente estos; uno
# con un script ilegible, solo el primero (control_indice_spa lo comprueba).
CAMPOS_SPA = ("ilegible", "marcas", "nombres", "funciones", "comun", "llamadas_espera", "nombres_espera",
              "whiles_espera", "abiertas_espera", "ultima_espera", "plazos", "api_desde", "en_reposo",
              "exigidas_en_reposo", "codigo_malo", "exigidas_codigo", "host", "veredictos", "ventana_dentro",
              "negativos", "oraculos_llamados")


def _indice_spa(contenido):
    """Lo que _reglas_spa_marcas extrae de verificar_spa.py, con caché por
    contenido (_CACHE_SPA): un mapeo de solo lectura con las claves de
    CAMPOS_SPA, o solo {"ilegible": True} si algún trozo de un script no se
    analiza. Solo extrae (nodos, ast.unparse, nombres y valores literales, en
    el orden de los recorridos de la regla y con su multiplicidad); no lee
    ninguna constante global ni forma sellada, y no decide nada: los motivos y
    las comparaciones se hacen en la regla, en cada revisar(). Por eso solo
    usa los auxiliares sin estado de GLOBALES_INDICE_SPA, que control_indice_spa
    comprueba. Primera o última definición, como la regla de antes:
    NAVEGADOR_COMUN, en_reposo y codigo_malo_ok, la primera; funciones, host y
    oraculos_ventana, la última. No captura nada: el contenido ya lo analizó
    la regla, y una excepción de una extracción sale de revisar() (fallo
    cerrado). id() solo se usa mientras se construye el índice; no se
    guarda."""
    if contenido not in _CACHE_SPA:
        modulo = _analizar(contenido)
        scripts = _scripts_spa(modulo)
        if any(trozo is None for _, _, trozos in scripts for trozo in trozos):
            # El motivo lo pone la regla: aquí solo el hecho.
            indice = {"ilegible": True}
        else:
            # Una marca es cualquier asignación a marca, salvo la de
            # diagnostico_corte, que no toma una marca: lee la última del
            # recorrido (marca_del_fallo). En el dict gana la última
            # definición de cada (script, función), como en la regla de antes.
            funciones, marcas = {}, []
            for nombre, _, trozos in scripts:
                for trozo in trozos:
                    for f in trozo.body:
                        if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            funciones[(nombre, f.name)] = f
                            marcas += [(nombre, f.name, n)
                                       for n in sorted(_asignaciones(f, "marca"), key=lambda n: n.lineno)
                                       if not _llamada_a(n.value, "marca_del_fallo")]
            comun = next((nodo for nombre, nodo, _ in scripts if nombre == "NAVEGADOR_COMUN"), None)
            espera = funciones.get(("NAVEGADOR_COMUN", "marca_antes"))
            api_desde = funciones.get(("NAVEGADOR_COMUN", "api_desde"))
            en_reposo = next((f for f in modulo.body if isinstance(f, ast.FunctionDef) and f.name == "en_reposo"),
                             None)
            codigo_malo = next((f for f in modulo.body
                                if isinstance(f, ast.FunctionDef) and f.name == "codigo_malo_ok"), None)
            # La última oraculos_ventana del cuerpo, como el dict de la regla
            # de antes. "ventana_dentro" guarda, por cada llamada a
            # ventana_navegacion del módulo, si está dentro de ella: el bool,
            # no el id().
            oraculos = {f.name: f for f in modulo.body if isinstance(f, ast.FunctionDef)}.get("oraculos_ventana")
            if oraculos is None:
                veredictos = ventana_dentro = negativos = None
            else:
                dentro = {id(n) for n in ast.walk(oraculos)}
                veredictos = tuple(ast.unparse(n) for n in ast.walk(oraculos) if isinstance(n, ast.Assign)
                                   and "veredicto_ventana" in ast.unparse(n.targets[0]))
                ventana_dentro = tuple(id(n) in dentro for n in ast.walk(modulo)
                                       if _llamada_a(n, "ventana_navegacion"))
                negativos = tuple((len(n.args), ast.unparse(n.args[1]) if len(n.args) >= 3 else None,
                                   tuple(ast.unparse(x) for x in ast.walk(n.args[2])) if len(n.args) >= 3 else None)
                                  for n in ast.walk(oraculos) if _llamada_a(n, "negativo"))
            indice = {
                "ilegible": False,
                "marcas": tuple(marcas),
                "nombres": tuple(_marca_antes(n.value) for _, _, n in marcas),
                "funciones": types.MappingProxyType(funciones),
                "comun": None if comun is None else tuple(ast.unparse(n) for n in ast.walk(comun.value)),
                "llamadas_espera": None if espera is None else tuple(
                    _nombre_llamada(n) for n in ast.walk(espera) if isinstance(n, ast.Call)),
                "nombres_espera": None if espera is None else tuple(
                    n.id for n in ast.walk(espera) if isinstance(n, ast.Name)),
                "whiles_espera": None if espera is None else tuple(
                    ast.unparse(n.test) for n in ast.walk(espera) if isinstance(n, ast.While)),
                "abiertas_espera": None if espera is None else tuple(
                    ast.unparse(n) for n in sorted(ast.walk(espera), key=lambda n: getattr(n, "lineno", 0))
                    if isinstance(n, ast.Assign) and "abiertas" in ast.unparse(n)),
                "ultima_espera": None if espera is None else ast.unparse(espera.body[-1]),
                "plazos": tuple(ast.unparse(n) for _, _, trozos in scripts for t in trozos for n in t.body
                                if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) == "PLAZO_REPOSO_S"),
                "api_desde": None if api_desde is None else tuple(
                    ast.unparse(n) for n in api_desde.body if not isinstance(n, ast.Expr)),
                "en_reposo": None if en_reposo is None else ast.unparse(
                    [n for n in en_reposo.body if not isinstance(n, ast.Expr)]),
                # Secuencias en orden de ast.walk y con repetidos: los sets
                # se construyen en la regla (S7 del plan).
                "exigidas_en_reposo": tuple(a.value for n in ast.walk(modulo) if _llamada_a(n, "en_reposo")
                                            for a in n.args[1:]
                                            if isinstance(a, ast.Constant) and isinstance(a.value, str)),
                "codigo_malo": None if codigo_malo is None else tuple(
                    ast.unparse(n) for n in ast.walk(codigo_malo)),
                "exigidas_codigo": tuple(n.args[2].value for n in ast.walk(modulo)
                                         if _llamada_a(n, "codigo_malo_ok")
                                         and len(n.args) > 2 and isinstance(n.args[2], ast.Constant)),
                "host": tuple(f.name for f in modulo.body if isinstance(f, ast.FunctionDef)),
                "veredictos": veredictos,
                "ventana_dentro": ventana_dentro,
                "negativos": negativos,
                "oraculos_llamados": tuple(n.args[0].value for n in ast.walk(modulo)
                                           if _llamada_a(n, "oraculos_ventana")
                                           and n.args and isinstance(n.args[0], ast.Constant)),
            }
        _CACHE_SPA[contenido] = types.MappingProxyType(indice)
    return _CACHE_SPA[contenido]


def _navegaciones_spa(contenido):
    """La parte perezosa del índice, con caché por contenido (_CACHE_SPA_NAV):
    por cada fila del inventario con navegación, en el orden de
    zip(inventario, marcas), la tupla (linea_marca, siguiente, navega,
    esperas, guardadas) que la regla compara. Solo se llama con el inventario
    bien formado (filas_ok): con otro, una fila mal escrita lanzaría aquí, y
    la regla de antes no la llegaba a leer. Los selectores de la fila
    (fila["marca"] + "_nav", "marca_nav" y ["marca_nav", "marca"]) eligen
    nodos y van en línea a propósito; no se compara nada con una constante
    global. No captura nada."""
    if contenido not in _CACHE_SPA_NAV:
        modulo = _analizar(contenido)
        indice = _indice_spa(contenido)
        marcas, funciones = indice["marcas"], indice["funciones"]
        inventario = next(ast.literal_eval(n.value) for n in modulo.body
                          if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) == "INVENTARIO_MARCAS")
        filas = []
        for fila, (script, funcion, nodo_marca) in [(f, m) for f, m in zip(inventario, marcas)
                                                     if f.get("navegacion") is not None]:
            cuerpo = funciones[(script, funcion)]
            linea_marca = nodo_marca.lineno
            lineas_marcas = [n.lineno for s, fn, n in marcas if (s, fn) == (script, funcion)]
            anterior = max((n for n in lineas_marcas if n < linea_marca), default=0)
            siguiente = min((n for n in lineas_marcas if n > linea_marca), default=float("inf"))
            antes = [n.lineno for n in _asignaciones(cuerpo, "marca_nav")
                     if _marca_antes(n.value) == fila["marca"] + "_nav"]
            inicio = antes[0] if len(antes) == 1 and anterior < antes[0] < linea_marca else None
            navega = min((n.lineno for n in ast.walk(cuerpo) if isinstance(n, ast.Call)
                          and ast.unparse(n) == fila["navegacion"] and inicio is not None and n.lineno > inicio),
                         default=None)
            esperas = tuple(n.lineno for n in ast.walk(cuerpo) if _llamada_a(n, "esperar_respuestas") and n.args
                            and ast.unparse(n.args[0]) == "marca_nav")
            guardadas = tuple(n.lineno for n in ast.walk(cuerpo) if _llamada_a(n, "guardar_ventana")
                              and len(n.args) >= 3 and isinstance(n.args[0], ast.Constant)
                              and n.args[0].value == fila["marca"]
                              and [ast.unparse(a) for a in n.args[1:3]] == ["marca_nav", "marca"])
            filas.append((linea_marca, siguiente, navega, esperas, guardadas))
        _CACHE_SPA_NAV[contenido] = tuple(filas)
    return _CACHE_SPA_NAV[contenido]


def _reglas_spa_marcas(arbol, motivos):
    """Mutantes 345, 347 y 350 (los estáticos de C2d). Cada marca de los
    scripts espera la red /v1/ en reposo (marca_antes, con PLAZO_REPOSO_S
    literal y la peticiones_abiertas del host); el inventario de la batería
    casa fila a fila con las marcas; cada navegación del inventario va
    después de su marca_nav, con la espera de su pareja antes de la marca y
    su ventana guardada; y la línea de cada ventana sale de
    ventana_navegacion (la regla de uso de la v3.5, Q5: sin ella, los
    mutantes de ejecución de ventana_navegacion no protegerían la batería).
    Las extracciones salen de _indice_spa y _navegaciones_spa, por contenido;
    el inventario, las comparaciones con las formas selladas y los motivos se
    calculan aquí en cada llamada (control_indice_spa lo prueba en cada
    ejecución). Los campos del índice son tuplas: toda comparación con una
    lista literal se hace con list(campo)."""
    try:
        modulo = _analizar(arbol[SPA])
    except (KeyError, SyntaxError, UnicodeDecodeError):
        motivos.append(f"spa l): no se puede leer {SPA}")
        return
    # Fuera del try: dentro, un KeyError propio del índice se tragaría como
    # "no se puede leer".
    indice = _indice_spa(arbol[SPA])
    if indice["ilegible"]:
        motivos.append("spa l): un script del navegador no se puede leer")
        return
    # El inventario se lee en cada llamada: literal_eval da dicts mutables, que
    # no se guardan en ninguna caché.
    try:
        inventario = next(ast.literal_eval(n.value) for n in modulo.body
                          if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) == "INVENTARIO_MARCAS")
    except (StopIteration, ValueError):
        inventario = None
    marcas, nombres, funciones = indice["marcas"], indice["nombres"], indice["funciones"]
    # 345: toda marca espera el reposo, con su nombre literal; marca_antes
    # mira peticiones_abiertas con el plazo literal; la copia la pone el host
    # (inspect.getsource) y ningún script lleva otra.
    if (None in nombres or indice["comun"] is None or indice["llamadas_espera"] is None
            or list(indice["plazos"]) != [PLAZO_REPOSO_SPA]
            or "peticiones_abiertas" not in indice["llamadas_espera"]
            or "PLAZO_REPOSO_S" not in indice["nombres_espera"]
            or "inspect.getsource(peticiones_abiertas)" not in indice["comun"]
            or any(nombre in ("peticiones_abiertas", "ventana_navegacion") for _, nombre in funciones)):
        motivos.append(MOTIVO_MARCA_SPA)
    # 347: el inventario casa, fila a fila y en el orden del fichero, con las
    # MARCAS_SPA marcas (nombre, script y función), sin nombres repetidos.
    filas_ok = (isinstance(inventario, tuple) and all(isinstance(f, dict) for f in inventario)
                and len(inventario) == len(marcas) == MARCAS_SPA
                and len({f.get("marca") for f in inventario}) == MARCAS_SPA
                and [(f.get("marca"), f.get("script"), f.get("funcion")) for f in inventario]
                == [(nombre, script, funcion) for (script, funcion, _), nombre in zip(marcas, nombres)])
    if not filas_ok:
        motivos.append(MOTIVO_INVENTARIO_SPA)
    # QA B1: las filas con navegación son exactamente las selladas.
    if not (filas_ok and tuple(f["marca"] for f in inventario if f.get("navegacion") is not None)
            == NAVEGACIONES_SPA):
        motivos.append(MOTIVO_NAVEGACIONES_SPA)
    # Seguridad 1: la puerta del reposo, con sus formas literales.
    if (indice["llamadas_espera"] is None or indice["api_desde"] is None or indice["en_reposo"] is None
            or list(indice["whiles_espera"]) != [ESPERA_REPOSO_SPA]
            or list(indice["abiertas_espera"]) != [ABIERTAS_SPA, ABIERTAS_SPA, GUARDA_REPOSO_SPA]
            or indice["ultima_espera"] != "return len(eventos)"
            or list(indice["api_desde"]) != [API_DESDE_SPA]
            or indice["en_reposo"] != CUERPO_EN_REPOSO_SPA):
        motivos.append(MOTIVO_PUERTA_SPA)
    # Seguridad 1: cada marca (salvo las exentas) la exige algún oráculo. Los
    # sets se construyen aquí, a partir de las secuencias del índice.
    exigidas = set(indice["exigidas_en_reposo"])
    if indice["codigo_malo"] is not None and "en_reposo(res, clave)" in indice["codigo_malo"]:
        exigidas |= set(indice["exigidas_codigo"])
    for nombre in nombres:
        if (nombre is not None and nombre not in EXENTAS_REPOSO_SPA and nombre not in exigidas
                and not any(e.startswith(nombre + "/") for e in exigidas)):
            motivos.append(MOTIVO_ORACULO_SPA + nombre)
    # 345: cada navegación del inventario va después de su marca_nav (y esta,
    # después de la marca anterior de la función); entre la navegación y la
    # marca se espera la pareja, y después de la marca se guarda la ventana.
    # _navegaciones_spa solo se llama con filas_ok: con otro inventario puede
    # lanzar, y la regla de antes no llegaba a leer esas filas.
    if filas_ok:
        for linea_marca, siguiente, navega, esperas, guardadas in _navegaciones_spa(arbol[SPA]):
            if (navega is None or not navega < linea_marca or not any(navega <= n < linea_marca for n in esperas)
                    or not any(linea_marca <= n < siguiente for n in guardadas)):
                motivos.append(MOTIVO_MARCA_SPA)
    # 350: la línea de cada ventana sale de ventana_navegacion, en
    # oraculos_ventana y en ningún otro sitio, con su veredicto como condición
    # y como control; cada script con navegaciones llama a oraculos_ventana; y
    # el host tiene las dos copias (las compara _reglas_medida).
    host = indice["host"]
    uso = "oraculos_ventana" in host and "peticiones_abiertas" in host and "ventana_navegacion" in host
    if uso:
        negativos = indice["negativos"]
        uso = (list(indice["veredictos"]) == [VENTANA_SPA] and len(indice["ventana_dentro"]) == 1
               and indice["ventana_dentro"][0] and len(negativos) == 1 and negativos[0][0] >= 3
               and negativos[0][1] == CONDICION_VENTANA_SPA and CONTROL_VENTANA_SPA in negativos[0][2])
    if uso and isinstance(inventario, tuple):
        llamados = set(indice["oraculos_llamados"])
        uso = all(f.get("script") in llamados for f in inventario
                  if isinstance(f, dict) and f.get("navegacion") is not None)
    if not uso:
        motivos.append(MOTIVO_VENTANA_SPA)


# C3 (plan v3.1, §3.3): .gitleaksignore y la parte de b) de
# verificar_escaneos.py que lo usa, sin Docker. La batería comprueba lo mismo
# al ejecutarse (y además que cada huella casa con un hallazgo real); esto lo
# dice antes y es lo que miden los mutantes 217 a 230. Literales escritos a
# mano, no leídos de la batería.
IGNORE_GITLEAKS = ".gitleaksignore"
CONFIG_GITLEAKS = ".gitleaks.toml"
INFORME = "docs/informe-pruebas.md"
LISTA_IGNORE = (
    "053146a1d82e76b48d8e94fd07188b1bdc08fc5e:docs/consolas-bloque1/canario_l2_1_salida.txt:generic-api-key:13\n"
    "053146a1d82e76b48d8e94fd07188b1bdc08fc5e:docs/consolas-bloque1/canario_l2_1_utf8.txt:generic-api-key:13\n"
    "053146a1d82e76b48d8e94fd07188b1bdc08fc5e:docs/consolas-bloque1/canario_l3_1_salida.txt:generic-api-key:13\n"
    "053146a1d82e76b48d8e94fd07188b1bdc08fc5e:docs/consolas-bloque1/canario_l3_1_utf8.txt:generic-api-key:13\n"
    "053146a1d82e76b48d8e94fd07188b1bdc08fc5e:docs/consolas-bloque1/canario_l3b_1_salida.txt:generic-api-key:13\n"
    "053146a1d82e76b48d8e94fd07188b1bdc08fc5e:docs/consolas-bloque1/canario_l3b_1_utf8.txt:generic-api-key:13\n"
    "053146a1d82e76b48d8e94fd07188b1bdc08fc5e:docs/consolas-bloque1/canario_l6_1_salida.txt:generic-api-key:13\n"
    "053146a1d82e76b48d8e94fd07188b1bdc08fc5e:docs/consolas-bloque1/canario_l6_1_utf8.txt:generic-api-key:13\n"
    "053146a1d82e76b48d8e94fd07188b1bdc08fc5e:docs/consolas-bloque1/canario_l7_1_salida.txt:generic-api-key:13\n"
    "053146a1d82e76b48d8e94fd07188b1bdc08fc5e:docs/consolas-bloque1/canario_l7_1_utf8.txt:generic-api-key:13\n"
    "053146a1d82e76b48d8e94fd07188b1bdc08fc5e:docs/consolas-bloque1/canario_l7_2_salida.txt:generic-api-key:13\n"
    "053146a1d82e76b48d8e94fd07188b1bdc08fc5e:docs/consolas-bloque1/canario_l7_2_utf8.txt:generic-api-key:13\n"
    "053146a1d82e76b48d8e94fd07188b1bdc08fc5e:docs/consolas-bloque1/canario_pico_1_salida.txt:generic-api-key:13\n"
    "053146a1d82e76b48d8e94fd07188b1bdc08fc5e:docs/consolas-bloque1/canario_pico_1_utf8.txt:generic-api-key:13\n"
    "eaae74463585272ca87a8053571cffe666a10e31:docs/informe-pruebas.md:generic-api-key:330\n"
    "4ce49e0589768bbcaa29124a2157f29602be2a83:tests/security/verificar_copias.py:generic-api-key:1146\n"
    "64550ed258615f982ad2de78d03f29ad15e6860c:docs/consolas-f4/canario_f4_control_salida.txt:generic-api-key:13\n"
    "64550ed258615f982ad2de78d03f29ad15e6860c:docs/consolas-f4/canario_f4_control_utf8.txt:generic-api-key:13\n"
    "64550ed258615f982ad2de78d03f29ad15e6860c:docs/consolas-f4/canario_f4_l2_salida.txt:generic-api-key:13\n"
    "64550ed258615f982ad2de78d03f29ad15e6860c:docs/consolas-f4/canario_f4_l2_utf8.txt:generic-api-key:13\n"
    "64550ed258615f982ad2de78d03f29ad15e6860c:docs/consolas-f4/canario_f4_l3_salida.txt:generic-api-key:13\n"
    "64550ed258615f982ad2de78d03f29ad15e6860c:docs/consolas-f4/canario_f4_l3_utf8.txt:generic-api-key:13\n"
    "/c/docs/consolas-bloque1/canario_l2_1_salida.txt:generic-api-key:13\n"
    "/c/docs/consolas-bloque1/canario_l2_1_utf8.txt:generic-api-key:13\n"
    "/c/docs/consolas-bloque1/canario_l3_1_salida.txt:generic-api-key:13\n"
    "/c/docs/consolas-bloque1/canario_l3_1_utf8.txt:generic-api-key:13\n"
    "/c/docs/consolas-bloque1/canario_l3b_1_salida.txt:generic-api-key:13\n"
    "/c/docs/consolas-bloque1/canario_l3b_1_utf8.txt:generic-api-key:13\n"
    "/c/docs/consolas-bloque1/canario_l6_1_salida.txt:generic-api-key:13\n"
    "/c/docs/consolas-bloque1/canario_l6_1_utf8.txt:generic-api-key:13\n"
    "/c/docs/consolas-bloque1/canario_l7_1_salida.txt:generic-api-key:13\n"
    "/c/docs/consolas-bloque1/canario_l7_1_utf8.txt:generic-api-key:13\n"
    "/c/docs/consolas-bloque1/canario_l7_2_salida.txt:generic-api-key:13\n"
    "/c/docs/consolas-bloque1/canario_l7_2_utf8.txt:generic-api-key:13\n"
    "/c/docs/consolas-bloque1/canario_pico_1_salida.txt:generic-api-key:13\n"
    "/c/docs/consolas-bloque1/canario_pico_1_utf8.txt:generic-api-key:13\n"
    "/c/docs/informe-pruebas.md:generic-api-key:330\n"
)
HUELLA_4 = re.compile(r"[0-9a-f]{40}:[^:]+:[a-z0-9-]+:[0-9]+")
HUELLA_3 = re.compile(r"[^:]+:[a-z0-9-]+:[0-9]+")
# Las consolas selladas (informe-pruebas, l.1371-1377): la copia y el tee
# convertido, con el mismo sha256.
SHA256_CONSOLAS = {
    "l2_1": "e9d9b5a2bc27234e1097ba5ae6490cea68b45f828a2f3d9badf2f2598487c713",
    "pico_1": "58c66bfe2937b7339e32a190df3e72572bac1d34d60bbaff4128a69ad8c2cb05",
    "l3_1": "be9643770ffdc3ab7d2992f5d644deac7f05c205fe49c3be9c72cf310aa359d5",
    "l3b_1": "d99e1194b6b4d626b5d72bf557f62d0854c2d5ae1ec2c9a9882279f0965d0888",
    "l7_1": "873a6463f5bebac8878b6e35401f841266c60f76abac6146445f232711dd6a5b",
    "l7_2": "f801a503c52a0ba132eeacdf54d1b2df142fb2ef21bac105afe6edf223528211",
    "l6_1": "b28af454c653c55cf18a68ac0c4da0415dc12e3f6bf4dd4393d1926adddb10b4",
}
SHA256_RUTAS = {f"docs/consolas-bloque1/canario_{c}_{tipo}.txt": sha
                for c, sha in SHA256_CONSOLAS.items() for tipo in ("salida", "utf8")}
# La l.330 de informe-pruebas, partida para que la regla generic-api-key no
# la encuentre en este fichero (como en la batería).
LINEA_330 = ("     repeticion 1: imagenes de referencia, api "
             "sha256:74c1cbee7b2fb474348b67edaaac75599a845c297322e81b0e511fa0eec890e6 y caddy "
             "sha256:e7bf10a352168a760df9006f9e0318ae26681013bee23cbac21f02e92e786ad9")
# Lo que la copia de candidatos de b) no lleva, y las dos líneas de la batería
# que hacen que el ignore entre solo por --gitleaks-ignore-path.
FUERA_DE_LA_COPIA = (IGNORE_GITLEAKS, CONFIG_GITLEAKS)
LINEA_EXCLUSION = '        if not ruta or ruta.startswith("secrets/") or ruta.split("/")[-1] in FUERA_DE_LA_COPIA:\n'
RETORNO_IGNORE = ('    return montaje(fichero, RUTA_IGNORE_CONTENEDOR), ["--gitleaks-ignore-path", '
                  'RUTA_IGNORE_CONTENEDOR]\n')
USO_IGNORE = "    montaje_ignore, opciones = opciones_ignore(ignore)\n"


COPIAS_SHUTIL = ("copy", "copy2", "copyfile", "copyfileobj", "copytree")


def _orden_gitleaks(funcion):
    """La lista de la orden de gitleaks de una función de la batería: la
    única List con la constante "--redact"; None si no hay una sola."""
    listas = [n for n in ast.walk(funcion) if isinstance(n, ast.List)
              and any(isinstance(e, ast.Constant) and e.value == "--redact" for e in n.elts)]
    return listas[0] if len(listas) == 1 else None


def _reglas_gitleaks(arbol, motivos):
    """C3: el .gitleaksignore es la lista literal; cada entrada tiene 3 o 4
    campos; las de 3 (globales en gitleaks v8.30.1) llevan el prefijo /c/ del
    modo dir y apuntan a una consola con su sha256 publicado o a la l.330
    literal de informe-pruebas; ningún .gitleaks.toml en el árbol (un
    allowlist por ruta); y en la batería, la copia de candidatos no lleva ni
    .gitleaksignore ni .gitleaks.toml y las dos órdenes de gitleaks pasan el
    ignore por --gitleaks-ignore-path, con --ignore-gitleaks-allow, y la
    copia de candidatos reales usa copiar_candidatos."""
    if IGNORE_GITLEAKS not in arbol:
        motivos.append(f"{IGNORE_GITLEAKS} ausente")
        entradas = []
    else:
        texto = arbol[IGNORE_GITLEAKS].decode("utf-8", "replace")
        if texto != LISTA_IGNORE:
            motivos.append(f"{IGNORE_GITLEAKS} distinto de la lista literal")
        entradas = texto.split("\n")
        entradas = entradas[:-1] if entradas[-1:] == [""] else entradas
    for numero, entrada in enumerate(entradas, 1):
        if not (HUELLA_4.fullmatch(entrada) or HUELLA_3.fullmatch(entrada)):
            motivos.append(f"{IGNORE_GITLEAKS} con una entrada mal formada (ni 3 ni 4 campos): linea {numero}")
            continue
        ruta, _, linea = entrada.split(":")[-3:]
        if entrada.count(":") == 3:
            continue
        if not ruta.startswith("/c/"):
            motivos.append(f"{IGNORE_GITLEAKS} con una huella del modo dir sin el prefijo /c/: {ruta}")
            continue
        relativa = ruta[len("/c/"):]
        if relativa in SHA256_RUTAS:
            if hashlib.sha256(arbol.get(relativa, b"")).hexdigest() != SHA256_RUTAS[relativa]:
                motivos.append(f"{IGNORE_GITLEAKS} con una huella sobre una consola con otro sha256: {relativa}")
        elif relativa != INFORME or linea != "330":
            motivos.append(f"{IGNORE_GITLEAKS} con una huella global sobre un fichero sin sha256 ni linea literal: "
                           f"{relativa}")
    # 3.ª vuelta de seguridad: la l.330 es la única guardiana de su huella.
    lineas = arbol.get(INFORME, b"").decode("utf-8", "replace").split("\n")
    if len(lineas) < 330 or lineas[329] != LINEA_330:
        motivos.append(f"{INFORME}:330 distinta de la linea literal de su huella")
    for ruta in sorted(arbol):
        if ruta.split("/")[-1] == CONFIG_GITLEAKS:
            motivos.append(f"gitleaks con configuracion propia en el arbol (allowlist): {ruta}")
    if ESCANEOS not in arbol:
        motivos.append(f"gitleaks sin la bateria: {ESCANEOS}")
        return
    fuente = arbol[ESCANEOS].decode("utf-8", "replace")
    valor = None
    try:
        cuerpo = ast.parse(fuente).body
    except SyntaxError:
        cuerpo = []  # Lo informa _reglas_codigo como SIN CONCLUSION.
    for nodo in cuerpo:
        if (isinstance(nodo, ast.Assign) and len(nodo.targets) == 1 and isinstance(nodo.targets[0], ast.Name)
                and nodo.targets[0].id == "FUERA_DE_LA_COPIA"):
            try:
                valor = ast.literal_eval(nodo.value)
            except ValueError:
                valor = None
    funciones = {n.name: n for n in cuerpo if isinstance(n, ast.FunctionDef)}
    # Condiciones de seguridad y QA sobre C3: cada orden de gitleaks lleva
    # --ignore-gitleaks-allow (si no, un comentario en línea de un candidato
    # taparía su hallazgo) y *opciones (el ignore por --gitleaks-ignore-path).
    for nombre in ("gitleaks", "gitleaks_git"):
        orden = _orden_gitleaks(funciones[nombre]) if nombre in funciones else None
        constantes = [e.value for e in orden.elts if isinstance(e, ast.Constant)] if orden else []
        estrellas = [ast.unparse(e) for e in orden.elts if isinstance(e, ast.Starred)] if orden else []
        if "--ignore-gitleaks-allow" not in constantes:
            motivos.append(f"gitleaks sin --ignore-gitleaks-allow en la orden: {nombre}")
        if "*opciones" not in estrellas:
            motivos.append(f"gitleaks sin *opciones en la orden: {nombre}")
    # La copia de candidatos reales pasa por copiar_candidatos (la misma
    # función que mide el control), y seccion_b no copia nada con shutil.
    # Residual declarado: un bucle propio que copie sin shutil
    # (read_bytes y write_bytes) no lo ve esta regla.
    seccion = funciones.get("seccion_b")
    llamadas = [c for c in ast.walk(seccion) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)
                and c.func.id == "copiar_candidatos" and c.args and isinstance(c.args[0], ast.Name)
                and c.args[0].id == "RAIZ"] if seccion else []
    copias = [c for c in ast.walk(seccion) if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)
              and c.func.attr in COPIAS_SHUTIL] if seccion else []
    if len(llamadas) != 1 or copias:
        motivos.append(f"la copia de candidatos de b) no usa copiar_candidatos: {ESCANEOS}")
    for nombre in FUERA_DE_LA_COPIA:
        if not isinstance(valor, tuple) or nombre not in valor or fuente.count(LINEA_EXCLUSION) != 1:
            motivos.append(f"la copia de candidatos de b) no excluye {nombre}: {ESCANEOS}")
    if fuente.count(RETORNO_IGNORE) != 1 or fuente.count(USO_IGNORE) != 2:
        motivos.append(f"gitleaks sin --gitleaks-ignore-path en la orden: {ESCANEOS}")


# C4 (plan C4 v2 y enmienda v2.1, Trivy e): los paquetes que suben los
# Dockerfiles con apk o apt, estáticos. verificar_ci.py no tiene Docker ni red,
# así que no compara versiones: lo que se ejecuta lo mide e) de
# verificar_escaneos.py (igualdad exacta, el comparador con sus pares y la base
# sin actualizar). Aquí, literales escritos a mano y comparados con lo que hay:
# - cada Dockerfile del repositorio con su imagen de VERSIONES_EXACTAS;
DOCKERFILES_C4 = {"Dockerfile": "api", "proxy/Dockerfile": "caddy", "db/Dockerfile": "postgres",
                  "redis_imagen/Dockerfile": "redis", "mailpit/Dockerfile": "mailpit"}
# - la orden de apt de la API, doble literal: tiene que ser igual a
#   ORDEN_APT_API de la batería y a la única línea RUN con apt del Dockerfile;
ORDEN_APT_API_C4 = ("apt-get update && apt-get install -y --no-install-recommends --only-upgrade libc6 libc-bin login.defs passwd "
                    "libssl3t64 openssl openssl-provider-legacy libzstd1 && rm -rf /var/lib/apt/lists/*")
# - apk add solo con --no-cache y cada paquete como 'nombre>=versión' (>=: ni
#   sin versión, ni > ni =); sin apk upgrade, sin otros repositorios y sin
#   paquetes sin firma;
OPCIONES_APK_C4 = ["--no-cache"]
PATRON_APK_C4 = re.compile(r"'([a-z0-9][a-z0-9_.+-]*)>=([0-9][A-Za-z0-9._+~-]*)'")
OPCIONES_APK_PROHIBIDAS = ("-X", "--repository", "--repositories-file", "--allow-untrusted", "--keys-dir")
# - redis en producción, construido en el PC y nunca en el VPS;
COMPOSE_PRODUCCION = "compose.produccion.yaml"
REDIS_PRODUCCION_C4 = "  redis:\n    build: !reset null\n    image: canario-redis\n    pull_policy: never\n"
# - copias literales de las formas cerradas de las líneas publicables de e),
#   comparadas por AST (como las del filtro, mutante 270), con las dos
#   funciones que las aplican enteras: un patrón intacto no protege nada si la
#   función usa otro o si solo mira el principio del campo;
NOMBRES_FORMAS_C4 = ("PATRON_ID_AVISO", "PATRON_PAQUETE", "PATRON_VERSION", "PATRON_ARREGLADAS", "FORMA_DESCONOCIDA_E",
                     "campo_cerrado", "linea_tupla")
FORMAS_C4 = r'''PATRON_ID_AVISO = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}")
PATRON_PAQUETE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+/-]{0,127}")
PATRON_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,63}")
PATRON_ARREGLADAS = re.compile(r"v?[0-9][A-Za-z0-9.+~:_-]{0,63}(, v?[0-9][A-Za-z0-9.+~:_-]{0,63}){0,7}")
FORMA_DESCONOCIDA_E = "forma desconocida"


def campo_cerrado(patron, valor):
    """El valor si casa entero con su forma cerrada; si no, FORMA_DESCONOCIDA_E.
    Así solo llega al log publicado lo que tiene la forma esperada."""
    return valor if isinstance(valor, str) and patron.fullmatch(valor) else FORMA_DESCONOCIDA_E


def linea_tupla(nombre, tupla):
    """El texto de la línea FALLA de una vulnerabilidad con arreglo sin
    declarar: '<imagen>: <CVE o GHSA> <paquete> <instalada> -> <arreglada>',
    cada campo por su forma cerrada. nombre es una de IMAGENES (literal)."""
    aviso, paquete, instalada, arreglada = tupla
    return (f"e) {nombre}: {campo_cerrado(PATRON_ID_AVISO, aviso)} {campo_cerrado(PATRON_PAQUETE, paquete)} "
            f"{campo_cerrado(PATRON_VERSION, instalada)} -> {campo_cerrado(PATRON_ARREGLADAS, arreglada)}")
'''
# - los pares de control del comparador de e), copia literal, y que e) los usa;
CONTROL_COMPARADOR_C4 = {
    "alpine": (("1.37.0-r31", "1.37.0-r32", "<"), ("1.37.0-r32", "1.37.0-r31", ">"),
               ("3.5.9-r2", "3.5.10-r0", "<"), ("3.5.10-r0", "3.5.9-r2", ">"),
               ("3.5.10-r0", "3.5.10-r0", "=")),
    "debian": (("1.5.7+dfsg-1", "1.5.7+dfsg-1+deb13u1", "<"), ("1.5.7+dfsg-1+deb13u1", "1.5.7+dfsg-1", ">"),
               ("3.5.9-1~deb13u1", "3.5.10-1~deb13u1", "<"), ("3.5.10-1~deb13u1", "3.5.9-1~deb13u1", ">"),
               ("3.5.10-1~deb13u1", "3.5.10-1~deb13u1", "=")),
}
# - cada fila de VERSIONES_EXACTAS con su fecha literal de publicación (UTC) y,
#   si lleva la marca de excepción de los 14 días, con un motivo literal no
#   vacío.
# - la lista blanca de escritores de log de f) (tercera vuelta): ESCRITOR_LOG
#   es el literal stderr y seccion_f compara con él, en local y en producción,
#   con su control. Las condiciones, como las da ast.unparse.
ESCRITOR_LOG_C4 = "stderr"
CONDICIONES_LOG_C4 = ("all((x == ESCRITOR_LOG for x in real['escritores_log']))",
                      "all((x == ESCRITOR_LOG for x in produccion['escritores_log']))")
PATRON_FECHA_C4 = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
PATRON_APT_C4 = re.compile(r"\b(apt|apt-get|aptitude|dpkg)\b")
PATRON_APT_DESTINO_C4 = re.compile(r"(^|\s)(-t|--target-release|--default-release)(\s|=|$)")


def _logicas_dockerfile(texto):
    """Las instrucciones de un Dockerfile, una por elemento, sin comentarios y
    con las líneas partidas con barra invertida unidas (como lineas_logicas de
    verificar_escaneos.py)."""
    logicas, actual = [], ""
    for linea in texto.splitlines():
        if linea.lstrip().startswith("#"):
            continue
        actual += linea.rstrip()
        if actual.endswith("\\"):
            actual = actual[:-1] + " "
            continue
        if actual.strip():
            logicas.append(actual.strip())
        actual = ""
    if actual.strip():
        logicas.append(actual.strip())
    return logicas


def _apk_de(ruta, logicas, motivos):
    """Los paquetes de los apk add de un Dockerfile, con los motivos de C4 de
    cada orden apk (separadas por && o ;)."""
    paquetes = []
    for linea in logicas:
        if not linea.upper().startswith("RUN "):
            continue
        for orden in re.split(r"&&|;", linea[4:]):
            palabras = orden.split()
            if not palabras or palabras[0] != "apk":
                continue
            if any(x in OPCIONES_APK_PROHIBIDAS or x.startswith(("--repository=", "--repositories-file=",
                                                                  "--keys-dir="))
                   for x in palabras):
                motivos.append(f"C4 apk con otro repositorio o sin firma: {ruta}")
            accion = next((x for x in palabras[1:] if not x.startswith("-")), None)
            # -u es --upgrade de apk add (sube también lo que ya está); -U es
            # otra cosa (--update-cache) y no cuenta.
            if accion == "upgrade" or "--upgrade" in palabras or "-u" in palabras:
                motivos.append(f"C4 apk upgrade: {ruta}")
            if accion != "add":
                continue
            resto = palabras[palabras.index("add") + 1:]
            if [x for x in resto if x.startswith("-")] != OPCIONES_APK_C4:
                motivos.append(f"C4 apk add con opciones distintas de --no-cache: {ruta}")
            for x in resto:
                if x.startswith("-"):
                    continue
                m = PATRON_APK_C4.fullmatch(x)
                if m is None:
                    motivos.append(f"C4 apk add sin >= en un paquete: {ruta}")
                else:
                    paquetes.append(m.group(1))
    return paquetes


def _reglas_c4(arbol, motivos):
    """C4: los paquetes de apk y apt de los Dockerfiles contra las tablas de
    e), el doble literal de apt, redis en producción, las formas cerradas y
    los pares del comparador. Cada motivo lleva la ruta o el nombre."""
    escaneos = _modulo(arbol, ESCANEOS)
    if _literal(_valor_unico(arbol, ESCANEOS, "ORDEN_APT_API")) != ORDEN_APT_API_C4:
        motivos.append(f"C4 ORDEN_APT_API de la bateria distinta del literal: {ESCANEOS}")
    del_repo = sorted(r for r in arbol if pathlib.PurePosixPath(r).name == "Dockerfile"
                      or pathlib.PurePosixPath(r).name.startswith("Dockerfile.")
                      or pathlib.PurePosixPath(r).name.endswith(".Dockerfile"))
    if del_repo != sorted(DOCKERFILES_C4) or sorted(DOCKERFILES_C5) != sorted(DOCKERFILES_C4):
        motivos.append(f"C4 los Dockerfiles del repositorio no son los de DOCKERFILES_C4 y DOCKERFILES_C5: {del_repo}")
    froms = _valor_unico(arbol, ESCANEOS, "FROM_ESPERADOS")
    claves = sorted(_literal(k) for k in froms.keys) if isinstance(froms, ast.Dict) and None not in froms.keys else None
    trivy = _literal(_valor_unico(arbol, ESCANEOS, "DOCKERFILES_TRIVY"))
    if claves != sorted(DOCKERFILES_C4) or not isinstance(trivy, dict) or sorted(trivy) != sorted(DOCKERFILES_C4):
        motivos.append(f"C4 FROM_ESPERADOS o DOCKERFILES_TRIVY no cubren exactamente los Dockerfiles: {ESCANEOS}")
    exactas = _literal(_valor_unico(arbol, ESCANEOS, "VERSIONES_EXACTAS"))
    if not isinstance(exactas, dict) or not all(isinstance(f, dict) for f in exactas.values()):
        motivos.append(f"C4 VERSIONES_EXACTAS no es un literal de imagen a paquetes: {ESCANEOS}")
        exactas = {}
    for imagen, filas in sorted(exactas.items()):
        for paquete, fila in sorted(filas.items()):
            if not (isinstance(fila, tuple) and len(fila) == 3 and isinstance(fila[0], str)):
                motivos.append(f"C4 fila de VERSIONES_EXACTAS sin la forma (version, fecha, excepcion): {imagen} {paquete}")
                continue
            _, fecha, excepcion = fila
            if not (isinstance(fecha, str) and PATRON_FECHA_C4.fullmatch(fecha)):
                motivos.append(f"C4 fila de VERSIONES_EXACTAS sin fecha literal: {imagen} {paquete}")
            if excepcion is not None and not (isinstance(excepcion, str) and excepcion.strip()):
                motivos.append(f"C4 fila de VERSIONES_EXACTAS con excepcion sin motivo literal: {imagen} {paquete}")
    for ruta, imagen in sorted(DOCKERFILES_C4.items()):
        if ruta not in arbol:
            motivos.append(f"C4 falta {ruta}")
            continue
        logicas = _logicas_dockerfile(_texto(arbol, ruta))
        apt = [x for x in logicas if x.upper().startswith("RUN ") and PATRON_APT_C4.search(x)]
        if imagen == "api":
            if apt != ["RUN " + ORDEN_APT_API_C4]:
                motivos.append(f"C4 apt fuera de ORDEN_APT_API: {ruta}")
            if any("sources.list" in x or "/etc/apt" in x or (PATRON_APT_C4.search(x) and PATRON_APT_DESTINO_C4.search(x))
                   for x in logicas):
                motivos.append(f"C4 apt con -t o con las fuentes de apt: {ruta}")
            paquetes = ORDEN_APT_API_C4.split("--only-upgrade ", 1)[1].split(" && ", 1)[0].split()
        else:
            if apt:
                motivos.append(f"C4 apt en un Dockerfile de Alpine: {ruta}")
            paquetes = _apk_de(ruta, logicas, motivos)
        tabla = set(exactas.get(imagen) or {})
        if len(paquetes) != len(set(paquetes)) or set(paquetes) - tabla:
            motivos.append(f"C4 paquete del Dockerfile sin fila en VERSIONES_EXACTAS: {ruta}")
        if tabla - set(paquetes):
            motivos.append(f"C4 fila de VERSIONES_EXACTAS sin su paquete en el Dockerfile: {ruta}")
    produccion = _texto(arbol, COMPOSE_PRODUCCION) if COMPOSE_PRODUCCION in arbol else ""
    if produccion.count(REDIS_PRODUCCION_C4) != 1:
        motivos.append(f"C4 redis sin build !reset null, image canario-redis y pull_policy never: {COMPOSE_PRODUCCION}")
    copia = _definiciones(ast.parse(FORMAS_C4), set(NOMBRES_FORMAS_C4))
    reales = _definiciones(escaneos, set(NOMBRES_FORMAS_C4))
    for nombre in NOMBRES_FORMAS_C4:
        if reales.get(nombre) is None or reales[nombre] != copia[nombre]:
            motivos.append(f"C4 forma cerrada de e) distinta de la copia: {nombre}")
    if _literal(_valor_unico(arbol, ESCANEOS, "CONTROL_COMPARADOR")) != CONTROL_COMPARADOR_C4:
        motivos.append(f"C4 pares del comparador de e) distintos de la copia: {ESCANEOS}")
    funciones = [n for n in escaneos.body if isinstance(n, ast.FunctionDef) and n.name == "comprobar_versiones_exactas"]
    if (len(funciones) != 1 or not _lecturas(funciones[0], "CONTROL_COMPARADOR")
            or not any(_nombre_llamada(c) == "comparar_en_imagen" for c in ast.walk(funciones[0])
                       if isinstance(c, ast.Call))
            or not any(isinstance(c, ast.Call) and _nombre_llamada(c) == "comprobar_versiones_exactas"
                       for f in escaneos.body if isinstance(f, ast.FunctionDef) and f.name == "seccion_e"
                       for c in ast.walk(f))):
        motivos.append(f"C4 e) no compara con los pares de CONTROL_COMPARADOR: {ESCANEOS}")
    seccion_f = [n for n in escaneos.body if isinstance(n, ast.FunctionDef) and n.name == "seccion_f"]
    condiciones = sorted(ast.unparse(c.args[1]) for f in seccion_f for c in ast.walk(f)
                         if isinstance(c, ast.Call) and _nombre_llamada(c) == "negativo" and len(c.args) >= 3
                         and ast.unparse(c.args[2]) == "control_escritores")
    if (_literal(_valor_unico(arbol, ESCANEOS, "ESCRITOR_LOG")) != ESCRITOR_LOG_C4
            or condiciones != sorted(CONDICIONES_LOG_C4)):
        motivos.append(f"C4 f) sin la lista blanca literal de escritores de log: {ESCANEOS}")


# Caddy propio (plan de Mailpit y Caddy v1 y sus correcciones): proxy/Dockerfile
# compila Caddy con un Go y unas dependencias que elegimos nosotros. Lo que
# entra se fija aquí con literales escritos a mano, sin Docker ni red; lo que
# sale lo miden e) y h) de verificar_escaneos.py.
# - Los tres ficheros de proxy/caddy, sellados: go.mod elige las versiones,
#   go.sum es lo único que comprueba lo que se descarga en cada build (con él
#   completo, Go no consulta sum.golang.org) y main.go decide qué módulos lleva.
#   Cambiar uno exige cambiar su sello, después de revisarlo.
DIR_CADDY = "proxy/caddy/"
SELLOS_CADDY = {
    "proxy/caddy/go.mod": "7ca68e2ca0e3e6c1b0528f57af58ccec9227a142b28a918718adf5784ea8a5cb",
    "proxy/caddy/go.sum": "6791fb834bf5aac655b47a06794b34738056b58a9c421c3e7d2a6c7a6275fbe3",
    "proxy/caddy/main.go": "ac320c3ac47ad8abed7a0d2595639d78f9ff55cf1dba8494a66cd8851c5d076e",
}
# - La etapa que compila, instrucción a instrucción. Una opción cambiada
#   (-mod=mod, otro GOPROXY, GOTOOLCHAIN=auto) metería otro código sin tocar
#   los ficheros sellados.
ETAPA_CADDY = (
    ("FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 "
     "AS compilacion_caddy"),
    ("ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOPATH=/tmp/go "
     "GOCACHE=/tmp/cache"),
    "WORKDIR /caddy",
    "RUN chown 65534:65534 /caddy",
    "USER 65534:65534",
    "COPY --chown=65534:65534 caddy/go.mod caddy/go.sum caddy/main.go ./",
    ("RUN go build -mod=readonly -trimpath -buildvcs=false -tags nobadger,nomysql,nopgx -ldflags '-s -w' "
     "-o /tmp/caddy ."),
)
# - El binario de la imagen final sale de esa etapa, y nada lo toca después.
COPY_CADDY = "COPY --from=compilacion_caddy --chown=0:0 /tmp/caddy /usr/bin/caddy"
# - Nadie cambia con qué arranca: la orden es la que hereda de la oficial, y un
#   CMD o un ENTRYPOINT en la etapa final arrancaría otra cosa.
ARRANQUE_PROHIBIDO_CADDY = ("CMD", "ENTRYPOINT")
# - e) exige el control del binario de Go en las imágenes que lo llevan y
#   comprueba el binario propio;
CONTROL_GRAVE_CADDY = "control_vuln and control_so and so_ok and (control_go or nombre not in IMAGENES_GO)"
ASIGNACION_CONTROL_GO = "control_go, control_vex_go = controles_go()"
LLAMADA_E_CADDY = "comprobar_binario_caddy()"
# - y h) comprueba en el SBOM los componentes de ese binario y los del de mailpit.
LLAMADA_H_CADDY = "comprobar_componentes_go(sboms, volumen)"
# - Los controles se usan: las dos sentencias de e) que dependen de ellos,
#   enteras. Con True en su sitio, el control se calcularía para nada.
NEGATIVO_GRAVE_CADDY = r'''
negativo(f"e) {nombre}: ninguna vulnerabilidad {SEVERIDADES} con arreglo sin declarar en el VEX",
         not con_arreglo, control_grave,
         str(con_arreglo) if control_grave else
         f"(control Jinja2: {control_vuln}; control de sistema {esperado_so}: {control_so}; "
         f"familia y version informadas como se espera: {so_ok}; control del binario de Go: {control_go})")'''
NEGATIVO_VEX_CADDY = r'''
negativo("e) VEX: no suprime nada fuera de CVES_VEX en ninguna imagen", not suprimidas_total - esperadas_sup,
         control_sobrante and control_vex_go, f"sobran {sorted(suprimidas_total - esperadas_sup)}")'''
# - Y lo que miden esos dos negativos: cada nombre, con su única asignación
#   literal (suprimidas_total, además, con la que lo inicia). Una lista vaciada
#   antes del negativo daría PASA con el control cumplido.
ASIGNACION_ARREGLO_CADDY = "con_arreglo = sorted(graves_con_arreglo(vulns))"
INICIO_SUPRIMIDAS_CADDY = "suprimidas_total = set()"
SUMA_SUPRIMIDAS_CADDY = "suprimidas_total |= {(nombre, cve) for cve, _, _ in suprimidas_por(suprimidas, VEX)}"
# - Y sirven: copia literal, comparada por AST como la de C4, de las constantes
#   que deciden y de las funciones que comprueban el binario, su SBOM y el VEX
#   sintético. Una llamada intacta no protege nada si la función devuelve
#   siempre True. Lo que no está aquí (hallazgos, graves_con_arreglo,
#   coincide_componente) pasa por esos mismos controles: roto, no se cumplen.
CONSTANTES_CADDY = ("IMG_CADDY_BASE", "IMG_GO", "SEVERIDADES", "ETIQUETA_CONTROL_GO", "CONTROL_GO", "IMAGENES_GO",
                    "DETECCION_GO", "SUPRESION_GO", "GO_BINARIO", "RUTA_BINARIO", "DEPENDENCIAS_BINARIO",
                    "DIFERENCIAS_BINARIO", "AUSENTES_BINARIO", "OPCIONES_BINARIO", "GO_BINARIO_BASE",
                    "DEPENDENCIAS_BINARIO_BASE", "VERSION_CADDY", "MODULO_CADDY_CONTROL", "EJECUTABLE_CADDY",
                    "ARRANQUE_CADDY", "BUILDINFO_CONTROL", "BUILDINFO_CONTROL_LEIDO", "BUILDINFO_ILEGIBLES",
                    "COMPONENTES_CADDY", "COMPONENTES_CADDY_BASE", "COMPONENTES_CADDY_NUEVOS",
                    "COMPONENTES_MAILPIT")
FUNCIONES_CADDY = ("suprimidas_por", "leer_buildinfo", "copiar_binario", "leer_binario", "en_caddy", "arranque_de",
                   "comparar_binarios", "comprobar_binario_caddy", "vex_control_go", "controles_go", "sbom_imagen",
                   "comprobar_componentes_go")
FORMAS_CADDY = r'''
IMG_CADDY_BASE = "caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0"
IMG_GO = "golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868"
SEVERIDADES = "HIGH,CRITICAL"
ETIQUETA_CONTROL_GO = f"{PROYECTO}-control_go"
CONTROL_GO = "control_go"
IMAGENES_GO = ("caddy", "mailpit")
DETECCION_GO = (
    ("golang.org/x/net", "v0.60.0", ("CVE-2026-78661", "CVE-2026-97044")),
    ("stdlib", "v1.27.3", ("CVE-2026-97044", "CVE-2026-97048", "CVE-2026-97049", "CVE-2026-97050",
                           "CVE-2026-97053")),
)
SUPRESION_GO = (
    ("CVE-2026-78661", "golang.org/x/net", "v0.60.0", "v0.62.0"),
    ("CVE-2026-116591", "github.com/klauspost/compress", "v1.20.1", "v1.20.2"),
)
GO_BINARIO = "go1.27.5"
RUTA_BINARIO = "caddy"
DEPENDENCIAS_BINARIO = {
    "github.com/caddyserver/caddy/v2": ("v2.11.9", "h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE="),
    "github.com/klauspost/compress": ("v1.20.2", "h1:v5tiZvm1KGLyg5d5oXdXe3lsSPrbEUiKoXGia//I7Qo="),
    "golang.org/x/net": ("v0.64.0", "h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM="),
    "golang.org/x/crypto": ("v0.60.0", "h1:ZZMKc4TJTB73XU6H3cfAlI5bOWTnn47DUwAop52Vv/I="),
}
DIFERENCIAS_BINARIO = {
    "github.com/klauspost/compress": ("v1.20.1", "v1.20.2"),
    "golang.org/x/crypto": ("v0.57.0", "v0.60.0"),
    "golang.org/x/net": ("v0.60.0", "v0.64.0"),
    "golang.org/x/sync": ("v0.23.0", "v0.25.0"),
    "golang.org/x/sys": ("v0.48.0", "v0.50.0"),
    "golang.org/x/term": ("v0.46.0", "v0.48.0"),
    "golang.org/x/text": ("v0.42.0", "v0.44.0"),
}
AUSENTES_BINARIO = ("golang.org/x/mod", "golang.org/x/tools")
OPCIONES_BINARIO = ("-tags=nobadger,nomysql,nopgx", "-trimpath=true", "CGO_ENABLED=0")
GO_BINARIO_BASE = "go1.27.3"
DEPENDENCIAS_BINARIO_BASE = {"golang.org/x/net": "v0.60.0", "github.com/klauspost/compress": "v1.20.1"}
VERSION_CADDY = "v2.11.9 h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE="
MODULO_CADDY_CONTROL = "http.handlers.reverse_proxy"
EJECUTABLE_CADDY = "/usr/bin/caddy"
ARRANQUE_CADDY = [[], ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]]
BUILDINFO_CONTROL = ("/b/x: go1.2.3\n\tpath\tejemplo\n\tmod\tejemplo\t(devel)\t\n\tdep\ta.test/uno\tv1.0.0\th1:uno=\n"
                     "\tdep\ta.test/dos\tv2.0.0\n\t=>\tb.test/dos\tv2.0.1\th1:dos=\n\tbuild\t-trimpath=true\n")
BUILDINFO_CONTROL_LEIDO = {
    "go": "go1.2.3", "path": "ejemplo",
    "dependencias": {"a.test/uno": ("v1.0.0", "h1:uno="), "a.test/dos": ("v2.0.0", "")},
    "sustituidas": ["b.test/dos"], "build": ["-trimpath=true"]}
BUILDINFO_ILEGIBLES = (
    "", "/b/x: go1.2.3\n", "/b/x: could not read Go build info from /b/x: unrecognized file format\n",
    "/b/x: go1.2.3\n\tpath\tejemplo\n\tbuild\t-trimpath=true\n",
    "/b/x: go1.2.3\n\tpath\tejemplo\n\tdep\ta.test/uno\tv1.0.0\th1:uno=\n",
    BUILDINFO_CONTROL + "\totra\tcosa\n", BUILDINFO_CONTROL + "\tdep\ta.test/uno\tv1.0.0\th1:uno=\n")
COMPONENTES_CADDY = (
    {"name": "github.com/caddyserver/caddy/v2", "version": "v2.11.9"},
    {"name": "golang.org/x/net", "version": "v0.64.0"},
    {"name": "github.com/klauspost/compress", "version": "v1.20.2"},
    {"name": "stdlib", "version": "v1.27.5"},
)
COMPONENTES_CADDY_BASE = ({"name": "golang.org/x/net", "version": "v0.60.0"}, {"name": "stdlib", "version": "v1.27.3"})
COMPONENTES_CADDY_NUEVOS = (
    {"name": "golang.org/x/net", "version": "v0.64.0"},
    {"name": "github.com/klauspost/compress", "version": "v1.20.2"},
    {"name": "stdlib", "version": "v1.27.5"},
)
COMPONENTES_MAILPIT = (
    {"name": "golang.org/x/net", "version": "v0.65.0"},
    {"name": "stdlib", "version": "v1.27.5"},
)


def suprimidas_por(suprimidas, vex):
    """{(CVE, componente, versión)} de lo que ha suprimido ese fichero VEX, de
    lo que devuelve hallazgos. Lo usan igual las imágenes y el control del VEX
    sintético, para que el control pase por el mismo filtro de Source."""
    return {(m["Finding"]["VulnerabilityID"], m["Finding"].get("PkgName"), m["Finding"].get("InstalledVersion"))
            for m in suprimidas
            if m.get("Status") == "not_affected" and str(m.get("Source", "")).endswith(vex.name)}


def leer_buildinfo(texto):
    """Lo que dice go version -m de un binario: la versión de Go, el paquete
    principal, {dependencia: (versión, suma)}, las sustituidas ("=>") y las
    opciones de compilación. None si algo no tiene la forma esperada o falta:
    lo que no se sabe leer es SIN CONCLUSION, nunca una lista vacía."""
    lineas = texto.splitlines()
    cabecera = re.fullmatch(r"\S+: (go[0-9]+(?:\.[0-9]+)+)", lineas[0]) if lineas else None
    if cabecera is None:
        return None
    leido = {"go": cabecera.group(1), "path": None, "dependencias": {}, "sustituidas": [], "build": []}
    for linea in lineas[1:]:
        if not linea.startswith("\t"):
            return None
        clave, *campos = linea[1:].split("\t")
        if clave == "path" and len(campos) == 1 and campos[0] and leido["path"] is None:
            leido["path"] = campos[0]
        elif clave == "mod" and len(campos) in (2, 3):
            continue
        elif clave == "dep" and len(campos) in (2, 3) and campos[0] not in leido["dependencias"]:
            # Una dependencia sustituida sale sin suma: la lleva su línea "=>".
            leido["dependencias"][campos[0]] = (campos[1], campos[2] if len(campos) == 3 else "")
        elif clave == "=>" and len(campos) in (2, 3):
            leido["sustituidas"].append(campos[0])
        elif clave == "build" and len(campos) == 1 and campos[0]:
            leido["build"].append(campos[0])
        else:
            return None
    return leido if leido["path"] and leido["dependencias"] and leido["build"] else None


def copiar_binario(imagen, alias):
    """EJECUTABLE_CADDY de una imagen, copiado a TEMPORAL/binarios/<alias> con
    docker create y docker cp: el contenedor nunca arranca. Devuelve si se ha
    copiado."""
    contenedor = f"{PROYECTO}_binario_{alias}"
    destino = TEMPORAL / "binarios" / alias
    r = ejecutar(["docker", "create", "--name", contenedor, "--network", "none", "--read-only", "--cap-drop", "ALL",
                  "--security-opt", "no-new-privileges", imagen])
    if r.rc == 0:
        r = ejecutar(["docker", "cp", f"{contenedor}:{EJECUTABLE_CADDY}", str(destino)])
    if r.rc != 0:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-200:]!r}")
    ejecutar(["docker", "rm", "-f", contenedor])
    return r.rc == 0 and destino.is_file()


def leer_binario(alias):
    """leer_buildinfo de un binario ya copiado, con el Go fijado y sin red: go
    version -m lee el fichero, no lo ejecuta. None si falla."""
    r = herramienta(IMG_GO, ["version", "-m", f"/b/{alias}"], montajes=[montaje(TEMPORAL / "binarios", "/b")],
                    entrypoint="go")
    if r.rc != 0:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-200:]!r}")
        return None
    return leer_buildinfo(r.out)


def en_caddy(imagen, entrypoint, *args):
    """La salida de una orden en una imagen de Caddy, sin privilegios ni red, o
    None si falla."""
    r = ejecutar(["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
                  "--security-opt", "no-new-privileges", "--user", "65534:65534", "--entrypoint", entrypoint,
                  imagen, *args], timeout=120)
    return r.out.strip() if r.rc == 0 else None


def arranque_de(imagen):
    """[Entrypoint, Cmd] de la configuración de una imagen, o None si no se
    puede leer. Sin declarar sale null, que aquí es una lista vacía."""
    r = ejecutar(["docker", "image", "inspect",
                  "--format", "[{{json .Config.Entrypoint}},{{json .Config.Cmd}}]", imagen])
    leido = json_de_texto(r.out) if r.rc == 0 else None
    return [x or [] for x in leido] if isinstance(leido, list) and len(leido) == 2 else None


def comparar_binarios(propio, base):
    """El binario de la imagen contra los literales y contra el oficial, los dos
    ya leídos. Las líneas no llevan ninguna suma: el filtro del CI podría
    tomarla por un secreto y taparía la batería entera. Los detalles van
    sangrados y con !r, que no se publican."""
    control = (base["go"] == GO_BINARIO_BASE
               and all(base["dependencias"].get(d, ("",))[0] == v for d, v in DEPENDENCIAS_BINARIO_BASE.items()))
    texto = "e) control: el binario oficial de Caddy da go1.27.3, x/net v0.60.0 y compress v1.20.1 con go version -m"
    if control:
        pasa(True, texto)
    else:
        sinc(texto + " (no los da)")
    negativo(f"e) caddy: el binario esta compilado con {GO_BINARIO} y su paquete principal es {RUTA_BINARIO}",
             (propio["go"], propio["path"]) == (GO_BINARIO, RUTA_BINARIO), control,
             repr((propio["go"], propio["path"])))
    for dependencia, (numero, suma) in sorted(DEPENDENCIAS_BINARIO.items()):
        leida = propio["dependencias"].get(dependencia)
        negativo(f"e) caddy: el binario lleva {dependencia} {numero} con la suma de go.sum", leida == (numero, suma),
                 control, repr(leida))
    # Versión y suma de todas, no solo de las cuatro de arriba: una dependencia
    # de más, de menos o con el mismo número y otro contenido sale aquí.
    distintas = {d: (base["dependencias"].get(d, (None,))[0], propio["dependencias"].get(d, (None,))[0])
                 for d in {**base["dependencias"], **propio["dependencias"]}
                 if base["dependencias"].get(d) != propio["dependencias"].get(d)}
    negativo("e) caddy: las dependencias que difieren del binario oficial (version o suma) son exactamente las siete "
             "de DIFERENCIAS_BINARIO", distintas == DIFERENCIAS_BINARIO, control, repr(sorted(distintas.items())))
    negativo("e) caddy: el binario no lleva ninguna dependencia sustituida (=>)", propio["sustituidas"] == [], control,
             repr(propio["sustituidas"]))
    presentes = [d for d in AUSENTES_BINARIO if d in propio["dependencias"]]
    negativo("e) caddy: el binario no lleva golang.org/x/mod ni golang.org/x/tools", presentes == [], control,
             repr(presentes))
    # vcs.* dice de qué commit salió el oficial; aquí se compila sin git.
    opciones, opciones_base = (sorted(b for b in x["build"] if not b.startswith("vcs")) for x in (propio, base))
    negativo("e) caddy: las opciones de compilacion (sin vcs) son las del binario oficial, con sus etiquetas, "
             "-trimpath y CGO_ENABLED=0", opciones == opciones_base and all(x in opciones for x in OPCIONES_BINARIO),
             control, repr(sorted(set(opciones) ^ set(opciones_base))))


def comprobar_binario_caddy():
    """e) Que lo que ejecuta la imagen de caddy es el binario que compila
    proxy/Dockerfile, y que solo se separa del oficial en lo revisado. Si no se
    puede sacar o leer alguno de los dos binarios, SIN CONCLUSION."""
    control_lectura = (leer_buildinfo(BUILDINFO_CONTROL) == BUILDINFO_CONTROL_LEIDO
                       and all(leer_buildinfo(x) is None for x in BUILDINFO_ILEGIBLES))
    pasa(control_lectura, "e) control: la lectura de go version -m ve una dependencia sustituida y no da por buena "
                          "una salida incompleta o con otra forma")
    (TEMPORAL / "binarios").mkdir()
    copiados = [copiar_binario(NOMBRES["caddy"], "propio"), copiar_binario(IMG_CADDY_BASE, "oficial")]
    propio = base = None
    if control_lectura and all(copiados):
        # C1: modos de los dos binarios copiados.
        fijar_modos([TEMPORAL / "binarios"])
        propio, base = leer_binario("propio"), leer_binario("oficial")
    if propio is None or base is None:
        sinc("e) caddy: no se pudo sacar o leer con go version -m el binario de la imagen o el oficial: no se sabe "
             "que binario se ejecuta")
    else:
        comparar_binarios(propio, base)
    # Que ese fichero es el que arranca, y que se comporta como el oficial: la
    # misma versión de Caddy, con su suma, y los mismos módulos. Control: el
    # oficial contesta a las mismas órdenes con lo que se espera de él.
    rutas = [en_caddy(x, "sh", "-c", "command -v caddy") for x in (NOMBRES["caddy"], IMG_CADDY_BASE)]
    negativo(f"e) caddy: la orden caddy de la imagen es {EJECUTABLE_CADDY}", rutas[0] == EJECUTABLE_CADDY,
             rutas[1] == EJECUTABLE_CADDY, repr(rutas))
    # Y que la imagen arranca con esa orden: con otro Entrypoint o Cmd correría
    # otra cosa y todo lo demás de esta función seguiría en PASA.
    arranques = [arranque_de(x) for x in (NOMBRES["caddy"], IMG_CADDY_BASE)]
    negativo("e) caddy: la imagen arranca con la orden de la oficial, caddy run con su Caddyfile y sin Entrypoint",
             arranques[0] == ARRANQUE_CADDY, arranques[0] is not None and arranques[1] == ARRANQUE_CADDY,
             repr(arranques))
    versiones = [en_caddy(x, "caddy", "version") for x in (NOMBRES["caddy"], IMG_CADDY_BASE)]
    negativo("e) caddy: caddy version da la v2.11.9 con la suma del modulo, como el oficial",
             versiones[0] == VERSION_CADDY, versiones[1] == VERSION_CADDY, repr(versiones))
    modulos = [en_caddy(x, "caddy", "list-modules") for x in (NOMBRES["caddy"], IMG_CADDY_BASE)]
    negativo("e) caddy: caddy list-modules da lo mismo que el oficial", modulos[0] == modulos[1],
             MODULO_CADDY_CONTROL in (modulos[1] or "").split(),
             repr(sorted(set((modulos[0] or "").split()) ^ set((modulos[1] or "").split()))))


def vex_control_go(nombre, movido):
    """Un VEX sintético con las dos declaraciones que se retiraron de caddy, en
    la versión afectada o, con movido, en la siguiente. Otro nombre de fichero
    que el real: Trivy lo escribe en Source."""
    declaraciones = [{"vulnerability": {"name": cve}, "timestamp": "2026-12-15T13:01:26Z",
                      "products": [{"@id": "pkg:golang/caddy", "subcomponents": [
                          {"@id": f"pkg:golang/{componente}@{siguiente if movido else afectada}"}]}],
                      "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
                      "impact_statement": "Control sintetico de la bateria de escaneos: no declara nada de Canario."}
                     for cve, componente, afectada, siguiente in SUPRESION_GO]
    documento = {"@context": "https://openvex.dev/ns/v0.2.0", "@id": f"urn:canario:vex:{nombre}", "author": "Canario",
                 "role": "Control de la bateria", "timestamp": "2026-12-15T13:01:26Z", "version": 1,
                 "statements": declaraciones}
    return escribir(TEMPORAL / "vex_control_go" / f"{nombre}.openvex.json", json.dumps(documento))


def controles_go():
    """Los dos controles sobre la imagen oficial de Caddy sin tocar, que lleva
    un binario de Go con vulnerabilidades conocidas. Pasan por escanear y por
    los mismos filtros que las imágenes. Devuelve (detección, VEX):
      - detección: Trivy ve las de DETECCION_GO. Sin ella, "ninguna
        vulnerabilidad" en caddy y mailpit no diría nada de su binario;
      - VEX: uno sintético suprime las de SUPRESION_GO y solo esas, y movido a
        otra versión, ninguna. Solo condiciona las líneas del VEX.
    Van aparte para que un cambio en los avisos del segundo no deje sin
    conclusión las vulnerabilidades de las imágenes."""
    # docker save con el nombre fijado por digest dejaría el tar sin etiqueta.
    # La de aquí lleva el prefijo del proyecto y se borra en limpiar().
    r = ejecutar(["docker", "tag", IMG_CADDY_BASE, ETIQUETA_CONTROL_GO])
    if r.rc == 0:
        r = ejecutar(["docker", "save", "-o", str(TEMPORAL / "imagenes" / f"{CONTROL_GO}.tar"), ETIQUETA_CONTROL_GO])
    if r.rc != 0:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-200:]!r}")
        sinc("e) control del binario de Go: no se pudo exportar la imagen oficial de Caddy")
        return False, False
    vulns = hallazgos(escanear(CONTROL_GO)[1])[0]
    graves = {(cve, paquete, instalada) for cve, paquete, instalada, _ in graves_con_arreglo(vulns)}
    detecta = all(any((cve, componente, numero) in graves for cve in cves) for componente, numero, cves in DETECCION_GO)
    texto = (f"e) control: en el binario oficial de Caddy, Trivy detecta vulnerabilidades {SEVERIDADES} con arreglo de "
             "x/net v0.60.0 y de stdlib v1.27.3")
    if detecta:
        pasa(True, texto)
    else:
        sinc(texto + " (no las detecta)")
    esperadas = {(cve, componente, afectada) for cve, componente, afectada, _ in SUPRESION_GO}
    resultados = {}
    for nombre, movido in (("sintetico", False), ("movido", True)):
        vex = vex_control_go(nombre, movido)
        quedan, suprimidas, _ = hallazgos(escanear(CONTROL_GO, vex=vex)[1])
        resultados[nombre] = (suprimidas_por(suprimidas, vex),
                              {(v["VulnerabilityID"], v["PkgName"], v.get("InstalledVersion")) for _, v in quedan})
    suprime = (esperadas <= {(v["VulnerabilityID"], v["PkgName"], v.get("InstalledVersion")) for _, v in vulns}
               and resultados["sintetico"][0] == esperadas and not esperadas & resultados["sintetico"][1]
               and resultados["movido"][0] == set() and esperadas <= resultados["movido"][1])
    texto = ("e) control: en el binario oficial de Caddy, un VEX sintetico suprime CVE-2026-78661 y CVE-2026-116591 y "
             "solo esas, y con otra version del componente no suprime ninguna")
    if suprime:
        pasa(True, texto)
    else:
        p(f"   {[sorted(x[0], key=repr) for x in resultados.values()]!r}")
        sinc(texto + " (no se comporta asi)")
    return detecta, suprime


def sbom_imagen(nombre, volumen):
    """Trivy en CycloneDX sobre el tar exportado de una imagen. Devuelve
    (código, texto, JSON o None)."""
    r = trivy(["image", "--input", f"/img/{nombre}.tar", "--format", "cyclonedx", "--output", f"/out/{nombre}.cdx.json",
               "--skip-db-update", "--offline-scan", "--skip-version-check", "--no-progress", "-q"],
              montajes=[montaje(TEMPORAL / "imagenes", "/img"), ["-v", f"{volumen}:/out"]])
    texto = leer_volumen(volumen, f"{nombre}.cdx.json")
    return r.rc, texto, json_de_texto(texto)


def comprobar_componentes_go(sboms, volumen):
    """h) El SBOM de caddy describe nuestro binario: lleva COMPONENTES_CADDY y
    ninguno de COMPONENTES_CADDY_BASE, que son los del oficial tapado debajo.
    El de mailpit lleva COMPONENTES_MAILPIT. Control de los dos: el de la imagen
    oficial de Caddy, hecho igual, lleva los suyos y ninguno de los nuevos; si
    no, SIN CONCLUSION. El de control no se guarda ni se publica."""
    rc, _, oficial = sbom_imagen(CONTROL_GO, volumen)
    de_control = (oficial or {}).get("components") or []

    def lleva(componentes, literal):
        return any(coincide_componente(c, literal) for c in componentes)

    control = (rc == 0 and all(lleva(de_control, x) for x in COMPONENTES_CADDY_BASE)
               and not any(lleva(de_control, x) for x in (*COMPONENTES_CADDY_NUEVOS, *COMPONENTES_MAILPIT)))
    texto = ("h) control: el SBOM de la imagen oficial de Caddy lleva x/net v0.60.0 y stdlib v1.27.3 y no las "
             "versiones de nuestro binario ni las de mailpit")
    if control:
        pasa(True, texto)
    else:
        sinc(texto + " (no es asi)")
    for nombre, literales in (("caddy", COMPONENTES_CADDY), ("mailpit", COMPONENTES_MAILPIT)):
        componentes = (sboms[nombre] or {}).get("components") or []
        for literal in literales:
            negativo(f"h) {nombre}: el SBOM contiene {literal['name']} {literal['version']}",
                     lleva(componentes, literal), control)
    componentes = (sboms["caddy"] or {}).get("components") or []
    for literal in COMPONENTES_CADDY_BASE:
        # Con componentes: de un SBOM vacío también se podría decir que no lo lleva.
        negativo(f"h) caddy: el SBOM no contiene {literal['name']} {literal['version']}, el del binario oficial",
                 bool(componentes) and not lleva(componentes, literal), control)
'''


def _liga_nombre(funcion, nombre):
    """Las veces que una función liga un nombre, de cualquier forma (asignación,
    tupla, for, with...)."""
    return [n for n in ast.walk(funcion) if isinstance(n, ast.Name) and n.id == nombre
            and isinstance(n.ctx, (ast.Store, ast.Del))]


def _modifica_nombre(funcion, nombre):
    """Si la función cambia el objeto de un nombre sin asignarlo: un método o un
    atributo suyo (.clear(), .append()) o escribir o borrar con índice. Se
    rechaza cualquier atributo, también los que solo leen: hoy no hay ninguno."""
    return any(isinstance(n.value, ast.Name) and n.value.id == nombre
               and (isinstance(n, ast.Attribute) or not isinstance(n.ctx, ast.Load))
               for n in ast.walk(funcion) if isinstance(n, (ast.Attribute, ast.Subscript)))


def _cuerpo_unico(modulo, nombre):
    """Las sentencias del primer nivel de la función del módulo; ninguna si
    falta o está repetida."""
    funciones = [n for n in modulo.body if isinstance(n, ast.FunctionDef) and n.name == nombre]
    return funciones[0].body if len(funciones) == 1 else []


def _puede_salir(nodo, en_bucle=False):
    """La sentencia puede dejar sin ejecutar las que la siguen en su mismo
    nivel sin que se vea: un return, un continue o un break del bucle de fuera,
    o terminar() y las variantes de exit, a cualquier profundidad. Un raise
    dentro de un if no cuenta: es una PARADA, que ya da NO OK."""
    if isinstance(nodo, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
        return False
    if isinstance(nodo, ast.Return) or (isinstance(nodo, (ast.Continue, ast.Break)) and not en_bucle):
        return True
    if isinstance(nodo, ast.Call) and _nombre_llamada(nodo) in ("terminar", "exit", "_exit"):
        return True
    dentro = en_bucle or isinstance(nodo, (ast.For, ast.While))
    return any(_puede_salir(hijo, dentro) for hijo in ast.iter_child_nodes(nodo))


def _estado_sentencia(cuerpo, sentencia):
    """(está una sola vez en ese nivel, nada de lo anterior puede salir antes).
    Se compara con ast.dump, porque ast.unparse escribe una tupla con o sin
    paréntesis según la versión de Python. Solo cuenta ese nivel: dentro de un
    if podría no ejecutarse nunca."""
    literal = ast.dump(ast.parse(sentencia).body[0])
    donde = [i for i, s in enumerate(cuerpo) if ast.dump(s) == literal]
    if len(donde) != 1:
        return False, True
    return True, not any(isinstance(s, ast.Raise) or _puede_salir(s) for s in cuerpo[:donde[0]])


_CACHE_COPIA_CADDY = {}


def _copia_caddy(contenido):
    """_definiciones de las constantes y funciones del Caddy propio, con caché
    por contenido: la copia es siempre la misma y casi ningún mutante cambia la
    batería."""
    if contenido not in _CACHE_COPIA_CADDY:
        try:
            modulo = _analizar(contenido)
        except (SyntaxError, UnicodeDecodeError):
            modulo = ast.Module(body=[], type_ignores=[])
        _CACHE_COPIA_CADDY[contenido] = types.MappingProxyType(
            _definiciones(modulo, {*CONSTANTES_CADDY, *FUNCIONES_CADDY}))
    return _CACHE_COPIA_CADDY[contenido]


def _reglas_caddy_bateria(arbol, motivos):
    """Lo del Caddy propio en verificar_escaneos.py: que e) y h) llaman a sus
    comprobaciones y siempre llegan a ellas, que usan sus controles y que las
    funciones y las constantes son las de la copia. Límite declarado: es la
    forma, no la ejecución; una función de la copia redefinida dentro de un if
    del módulo, o una constante cambiada sin asignarla, no se ven."""
    escaneos = _modulo(arbol, ESCANEOS)
    cuerpo_e, cuerpo_h = _cuerpo_unico(escaneos, "seccion_e"), _cuerpo_unico(escaneos, "seccion_h")
    seccion_e = ast.Module(body=cuerpo_e, type_ignores=[])
    # El bucle de las imágenes escaneadas con el VEX real.
    bucles = [s for s in cuerpo_e if isinstance(s, ast.For) and ast.unparse(s.target) == "nombre"
              and ast.unparse(s.iter) == "IMAGENES"]
    cuerpo_bucle = bucles[0].body if len(bucles) == 1 else []
    asignacion, sin_salida_go = _estado_sentencia(cuerpo_e, ASIGNACION_CONTROL_GO)
    if ([ast.unparse(a.value) for a in _asignaciones(seccion_e, "control_grave")] != [CONTROL_GRAVE_CADDY]
            or any(len(_liga_nombre(seccion_e, x)) != 1 for x in ("control_grave", "control_go", "control_vex_go"))
            or not asignacion):
        motivos.append(f"CADDY e) no exige el control del binario de Go: {ESCANEOS}")
    llegan_e, llegan_h = [sin_salida_go], []
    for cuerpo, sentencia, llegan, motivo in (
            (cuerpo_e, LLAMADA_E_CADDY, llegan_e, "e) no comprueba el binario propio"),
            (cuerpo_h, LLAMADA_H_CADDY, llegan_h, "h) no comprueba los componentes de los binarios de Go"),
            (cuerpo_bucle, NEGATIVO_GRAVE_CADDY, llegan_e, "e) el negativo de vulnerabilidades no exige control_grave"),
            (cuerpo_e, NEGATIVO_VEX_CADDY, llegan_e, "e) el negativo del VEX no exige sus dos controles")):
        esta, sin_salida = _estado_sentencia(cuerpo, sentencia)
        llegan.append(sin_salida)
        if not esta:
            motivos.append(f"CADDY {motivo}: {ESCANEOS}")
    # Lo que miden los dos negativos: sus sentencias literales, en su nivel, y
    # ninguna otra que cambie el nombre en toda la sección.
    for nombre, sentencias, motivo in (
            ("con_arreglo", ((cuerpo_bucle, ASIGNACION_ARREGLO_CADDY),),
             "e) con_arreglo no es solo lo que da graves_con_arreglo"),
            ("suprimidas_total", ((cuerpo_e, INICIO_SUPRIMIDAS_CADDY), (cuerpo_bucle, SUMA_SUPRIMIDAS_CADDY)),
             "e) suprimidas_total no es solo la suma de lo suprimido en cada imagen")):
        estados = [_estado_sentencia(cuerpo, sentencia) for cuerpo, sentencia in sentencias]
        llegan_e.extend(sin_salida for _, sin_salida in estados)
        if (not all(esta for esta, _ in estados) or len(_liga_nombre(seccion_e, nombre)) != len(sentencias)
                or _modifica_nombre(seccion_e, nombre)):
            motivos.append(f"CADDY {motivo}: {ESCANEOS}")
    for seccion, llegan in (("seccion_e", llegan_e), ("seccion_h", llegan_h)):
        if not all(llegan):
            motivos.append(f"CADDY {seccion} puede salir antes de sus comprobaciones: {ESCANEOS}")
    copia, reales = _copia_caddy(FORMAS_CADDY.encode()), _copia_caddy(arbol.get(ESCANEOS, b""))
    ligaduras = _ligaduras_fichero(arbol, ESCANEOS)
    for nombre in (*CONSTANTES_CADDY, *FUNCIONES_CADDY):
        if reales.get(nombre) is None or reales[nombre] != copia[nombre]:
            motivos.append(f"CADDY {nombre} distinta de la copia: {ESCANEOS}")
        elif nombre in CONSTANTES_CADDY and len(ligaduras.get(nombre, ())) != 1:
            # Un +=, un for o una asignación dentro de una función la cambian
            # sin tocar su línea.
            motivos.append(f"CADDY {nombre} se asigna mas de una vez: {ESCANEOS}")


def _reglas_caddy(arbol, motivos):
    """El Caddy propio: los ficheros sellados, la etapa literal, el binario de
    la imagen final y su arranque, y lo que comprueba la batería."""
    for ruta, sello in SELLOS_CADDY.items():
        if ruta not in arbol:
            motivos.append(f"CADDY falta {ruta}")
        elif hashlib.sha256(arbol[ruta]).hexdigest() != sello:
            motivos.append(f"CADDY fichero distinto del sellado: {ruta}")
    # go build compila todos los .go del directorio, y el COPY nombra tres: un
    # cuarto fichero no entraría hoy, pero ahí no pinta nada.
    de_mas = sorted(r for r in arbol if r.startswith(DIR_CADDY) and r not in SELLOS_CADDY)
    if de_mas:
        motivos.append(f"CADDY ficheros de mas en {DIR_CADDY}: {de_mas}")
    ruta = "proxy/Dockerfile"
    etapas = []
    for linea in _logicas_dockerfile(_texto(arbol, ruta)) if ruta in arbol else []:
        if linea.split()[0].upper() == "FROM":
            etapas.append([])
        if etapas:
            etapas[-1].append(linea)
    if [e for e in etapas if e[0].split()[-1] == "compilacion_caddy"] != [list(ETAPA_CADDY)]:
        motivos.append(f"CADDY etapa compilacion_caddy distinta del literal: {ruta}")
    final = etapas[-1] if etapas else []
    if final.count(COPY_CADDY) != 1:
        motivos.append(f"CADDY el binario final no sale de compilacion_caddy: {ruta}")
    elif any("/usr/bin/caddy" in linea for linea in final[final.index(COPY_CADDY) + 1:]):
        motivos.append(f"CADDY una linea posterior al COPY nombra /usr/bin/caddy: {ruta}")
    if any(linea.split()[0].upper() in ARRANQUE_PROHIBIDO_CADDY for linea in final):
        motivos.append(f"CADDY CMD o ENTRYPOINT en la etapa final: {ruta}")
    _reglas_caddy_bateria(arbol, motivos)


# B (plan semver B v1.2, §2 y §3): los overrides de spa/package.json. El
# criterio (qué override hace falta, cuál sobra y cuándo no se puede decidir)
# tiene una sola implementación, la de j) en verificar_escaneos.py. Aquí va
# una copia literal de sus definiciones, escrita a mano y comparada por AST
# (como las formas cerradas de C4): si la batería cambia el criterio sin
# cambiar la copia, sale un motivo. Con esa copia, y nunca con código del
# árbol, se evalúan el package.json y el lock reales, así que un lock que
# deja de necesitar un override (o que no permite decidirlo) da rojo aquí,
# sin Docker ni red, y no solo en escaneos. QV (plan QV v2.1, §3): la copia
# lleva también las definiciones de la rolldown que carga vite
# (GHSA-p4f5-76q4-ffq7): el umbral, el binding de musl, la rolldown que
# declara @angular/build, la función que localiza la rolldown de vite y las
# tres comprobaciones, que devuelven sus líneas con el texto de j).
PAQUETE_SPA = "spa/package.json"
LOCK_SPA = "spa/package-lock.json"
NOMBRES_OVERRIDES = ("OVERRIDES_SPA", "OVERRIDES_MOTIVO", "ROLLDOWN_ARREGLADA", "BINDING_MUSL", "ROLLDOWN_BUILD",
                     "version", "override_necesario", "rolldown_de_vite", "comprobar_rolldown",
                     "comprobar_bindings", "comprobar_tripwire")
FORMAS_OVERRIDES = r'''OVERRIDES_SPA = {"vite": "8.3.8", "zod": "4.6.6", "semver": "7.8.6"}
OVERRIDES_MOTIVO = {"vite": (("@angular/build",), (8, 3, 7), "8.3.8"),
                    "zod": (("@angular/cli",), (4, 6, 6), "4.6.6"),
                    "semver": (("@angular/build", "@angular/cli"), (7, 8, 6), "7.8.6")}
ROLLDOWN_ARREGLADA = (1, 2, 18)
BINDING_MUSL = "@rolldown/binding-linux-x64-musl"
ROLLDOWN_BUILD = "1.2.8"


def version(texto):
    """'8.3.0' -> (8, 3, 0); None si no es una versión exacta X.Y.Z."""
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", texto or "")
    return tuple(int(x) for x in m.groups()) if m else None


def override_necesario(lock, nombre):
    """True si alguno de los paquetes que fijan la dependencia declara una
    versión anterior a la arreglada: el override hace falta. False si todos
    la traen ya arreglada: el override sobra y se retira. None si el lock no
    permite decidirlo (falta un padre, o declara un rango en vez de una
    versión exacta X.Y.Z): las dos baterías lo dan como FALLA, nunca como
    PASA ni como "sobra"."""
    padres, arreglada, _ = OVERRIDES_MOTIVO[nombre]
    paquetes = lock.get("packages") or {}
    declaradas = [version((paquetes.get(f"node_modules/{padre}") or {}).get("dependencies", {}).get(nombre)) for padre in padres]
    if None in declaradas:
        return None
    return any(d < arreglada for d in declaradas)


def rolldown_de_vite(lock):
    """(prefijo, versión) de la rolldown que carga vite: exactamente
    node_modules/vite/node_modules/rolldown y, solo si esa entrada no existe,
    node_modules/rolldown. prefijo es el node_modules donde están sus
    bindings. (None, None) si no hay ninguna: no se decide."""
    paquetes = lock.get("packages") or {}
    for prefijo in ("node_modules/vite/node_modules/", "node_modules/"):
        if f"{prefijo}rolldown" in paquetes:
            return prefijo, (paquetes[f"{prefijo}rolldown"] or {}).get("version")
    return None, None


def comprobar_rolldown(lock):
    """(bien, texto) de la rolldown que carga vite: bien si es la
    ROLLDOWN_ARREGLADA o posterior. Sin rolldown, o sin versión exacta
    X.Y.Z, no se decide y es False, nunca True."""
    prefijo, numero = rolldown_de_vite(lock)
    texto_arreglada = ".".join(map(str, ROLLDOWN_ARREGLADA))
    if prefijo is None:
        return False, ("j) la rolldown que carga vite: el lock no permite decidirlo (sin rolldown anidada en vite "
                       "ni de nivel superior)")
    if version(numero) is None:
        return False, (f"j) la rolldown que carga vite: el lock no permite decidirlo (sin version exacta X.Y.Z: "
                       f"{numero})")
    if version(numero) < ROLLDOWN_ARREGLADA:
        return False, f"j) la rolldown que carga vite es anterior a la {texto_arreglada} ({numero})"
    return True, f"j) la rolldown que carga vite es la {texto_arreglada} o posterior ({numero})"


def comprobar_bindings(lock):
    """[(bien, texto)]: una línea por cada @rolldown/binding-linux-* del
    node_modules de la rolldown que carga vite, bien si tiene exactamente su
    versión, y una más que exige BINDING_MUSL entre ellos. Sin rolldown o
    sin ningún binding-linux-*, no se decide y es False."""
    prefijo, numero = rolldown_de_vite(lock)
    if prefijo is None:
        return [(False, "j) los bindings de la rolldown que carga vite: el lock no permite decidirlo (sin rolldown)")]
    patron = re.escape(prefijo) + r"@rolldown/binding-linux-[^/]+"
    bindings = {ruta[len(prefijo):]: (datos or {}).get("version")
                for ruta, datos in (lock.get("packages") or {}).items() if re.fullmatch(patron, ruta)}
    if not bindings:
        return [(False, (f"j) ningun @rolldown/binding-linux-* junto a la rolldown que carga vite ({numero}): "
                         "el lock no permite decidirlo"))]
    lineas = []
    for nombre, declarada in sorted(bindings.items()):
        relacion = "coincide" if declarada == numero else "no coincide"
        lineas.append((declarada == numero,
                       f"j) {nombre} {declarada} {relacion} con la rolldown que carga vite ({numero})"))
    lineas.append((BINDING_MUSL in bindings, f"j) el lock tiene {BINDING_MUSL} junto a la rolldown que carga vite"))
    return lineas


def comprobar_tripwire(lock):
    """[(bien, texto)]: @angular/build declara rolldown exactamente
    ROLLDOWN_BUILD y vite como versión exacta X.Y.Z, lo que supone el
    análisis de alcance de la rolldown de nivel superior."""
    dependencias = ((lock.get("packages") or {}).get("node_modules/@angular/build") or {}).get("dependencies") or {}
    rolldown, vite = dependencias.get("rolldown"), dependencias.get("vite")
    if rolldown == ROLLDOWN_BUILD:
        texto_rolldown = (f"j) @angular/build declara rolldown {rolldown}, la del analisis de alcance "
                          "(chunk-optimizer.js:243)")
    else:
        texto_rolldown = (f"j) @angular/build declara rolldown {rolldown}, no la {ROLLDOWN_BUILD} del analisis "
                          "de alcance (chunk-optimizer.js:243)")
    exacta = version(vite) is not None
    texto_vite = f"j) @angular/build declara vite {'con' if exacta else 'sin'} version exacta X.Y.Z ({vite})"
    return [(rolldown == ROLLDOWN_BUILD, texto_rolldown), (exacta, texto_vite)]
'''
# Anclas de los mutantes y del control (b) en el lock (8 espacios de
# sangría). "semver": "7.8.5" aparece dos veces, una por padre, así que cada
# ancla es el par con la línea anterior: sass-embedded solo está en el bloque
# de @angular/build, y parse5-html-rewriting-stream seguido de semver solo
# en el de @angular/cli.
ANCLA_BUILD_SPA = '        "sass-embedded": "1.104.1",\n        "semver": "7.8.5",'
ANCLA_CLI_SPA = '        "parse5-html-rewriting-stream": "8.0.1",\n        "semver": "7.8.5",'
# QV: la vite que declara @angular/build (la única "vite": "8.3.0" del lock),
# para el mutante 414 y su control de frontera.
ANCLA_VITE_BUILD_SPA = '        "vite": "8.3.0",'
# QV: el bloque entero de la rolldown anidada en vite, tal como está en el
# lock, para el mutante 416 (sin él, vite cae en la rolldown 1.2.8 de nivel
# superior). Una línea del lock por línea de código, concatenadas entre
# paréntesis (ruff FLY002 marca un join sobre literales).
BLOQUE_ROLLDOWN_VITE_SPA = (
    '    "node_modules/vite/node_modules/rolldown": {\n'
    '      "version": "1.2.19",\n'
    '      "resolved": "https://registry.npmjs.org/rolldown/-/rolldown-1.2.19.tgz",\n'
    '      "integrity": "sha512-QIiV1J9d0pzN4jeeTH4sjPy0AZ6cAy2cG0ExeoE1+U8Rvj+hR3gYkokx0YbeUNGlZqiQJJ2utcETe0oKXwzsuA==",\n'
    '      "dev": true,\n'
    '      "license": "MIT",\n'
    '      "dependencies": {\n'
    '        "@oxc-project/types": "=0.156.0",\n'
    '        "@rolldown/pluginutils": "^1.0.0"\n'
    '      },\n'
    '      "bin": {\n'
    '        "rolldown": "bin/cli.mjs"\n'
    '      },\n'
    '      "engines": {\n'
    '        "node": "^20.19.0 || >=22.12.0"\n'
    '      },\n'
    '      "optionalDependencies": {\n'
    '        "@rolldown/binding-android-arm-eabi": "1.2.19",\n'
    '        "@rolldown/binding-android-arm64": "1.2.19",\n'
    '        "@rolldown/binding-darwin-arm64": "1.2.19",\n'
    '        "@rolldown/binding-darwin-x64": "1.2.19",\n'
    '        "@rolldown/binding-freebsd-x64": "1.2.19",\n'
    '        "@rolldown/binding-linux-arm-gnueabihf": "1.2.19",\n'
    '        "@rolldown/binding-linux-arm64-gnu": "1.2.19",\n'
    '        "@rolldown/binding-linux-arm64-musl": "1.2.19",\n'
    '        "@rolldown/binding-linux-ppc64-gnu": "1.2.19",\n'
    '        "@rolldown/binding-linux-s390x-gnu": "1.2.19",\n'
    '        "@rolldown/binding-linux-x64-gnu": "1.2.19",\n'
    '        "@rolldown/binding-linux-x64-musl": "1.2.19",\n'
    '        "@rolldown/binding-openharmony-arm64": "1.2.19",\n'
    '        "@rolldown/binding-wasm32-wasi": "1.2.19",\n'
    '        "@rolldown/binding-win32-arm64-msvc": "1.2.19",\n'
    '        "@rolldown/binding-win32-x64-msvc": "1.2.19"\n'
    '      }\n'
    '    },\n'
)


def _json_del_arbol(arbol, ruta):
    """El JSON de un fichero del árbol, o {} si falta, no se puede leer o no
    es un objeto: así las reglas de abajo dan su motivo y nunca callan."""
    try:
        valor = json.loads(arbol[ruta].decode("utf-8"))
    except (KeyError, UnicodeDecodeError, ValueError):
        return {}
    return valor if isinstance(valor, dict) else {}


def _reglas_overrides(arbol, motivos):
    """B: la copia de FORMAS_OVERRIDES igual por AST a la de la batería, las
    mismas claves en OVERRIDES_SPA y OVERRIDES_MOTIVO, y, con la copia, los
    overrides de spa/package.json, una sola copia instalada en el lock, que
    cada override siga haciendo falta y la rolldown que carga vite (QV). Los
    motivos de j) son las líneas de escaneos sin el prefijo. None (el lock no permite decidir) es motivo,
    como en escaneos: no decidir no puede pasar por "hace falta"."""
    escaneos = _modulo(arbol, ESCANEOS)
    copia = _definiciones(ast.parse(FORMAS_OVERRIDES), set(NOMBRES_OVERRIDES))
    reales = _definiciones(escaneos, set(NOMBRES_OVERRIDES))
    for nombre in NOMBRES_OVERRIDES:
        if reales.get(nombre) is None or reales[nombre] != copia[nombre]:
            motivos.append(f"overrides: {nombre} distinta de la copia: {ESCANEOS}")
    # Las claves, sobre los literales del árbol: una entrada de
    # OVERRIDES_MOTIVO sin su override (o al revés) no se evaluaría nunca.
    spa_arbol = _literal(_valor_unico(arbol, ESCANEOS, "OVERRIDES_SPA"))
    motivo_arbol = _literal(_valor_unico(arbol, ESCANEOS, "OVERRIDES_MOTIVO"))
    if not isinstance(spa_arbol, dict) or not isinstance(motivo_arbol, dict) or set(spa_arbol) != set(motivo_arbol):
        motivos.append("overrides: claves de OVERRIDES_SPA y OVERRIDES_MOTIVO distintas")
    # La copia se ejecuta en un espacio de nombres con solo re (version lo
    # usa); Python añade los builtins al ejecutar. Es un literal de este
    # fichero: nunca se ejecuta código del árbol que se revisa.
    espacio = {"re": re}
    exec(compile(FORMAS_OVERRIDES, "FORMAS_OVERRIDES", "exec"), espacio)  # noqa: S102
    overrides_spa, overrides_motivo = espacio["OVERRIDES_SPA"], espacio["OVERRIDES_MOTIVO"]
    paquete = _json_del_arbol(arbol, PAQUETE_SPA)
    lock = _json_del_arbol(arbol, LOCK_SPA)
    if paquete.get("overrides") != overrides_spa:
        motivos.append(f"j) spa/package.json: overrides exactamente {overrides_spa}")
    for nombre, forzada in sorted(overrides_spa.items()):
        padres, arreglada, _ = overrides_motivo[nombre]
        copias = sorted({datos.get("version") for ruta, datos in (lock.get("packages") or {}).items()
                         if ruta == f"node_modules/{nombre}" or ruta.endswith(f"/node_modules/{nombre}")})
        if copias != [forzada]:
            motivos.append(f"j) el lock instala solo el {nombre} del override ({copias})")
        lista = list(padres)
        texto_arreglada = ".".join(map(str, arreglada))
        necesario = espacio["override_necesario"](lock, nombre)
        if necesario is False:
            motivos.append(f"j) el override de {nombre} sobra: {lista} declaran la {texto_arreglada} o posterior; "
                           f"retirar el override de {nombre} de spa/package.json")
        elif necesario is not True:
            motivos.append(f"j) el override de {nombre}: el lock no permite decidir si hace falta (algun padre de "
                           f"{lista} sin version exacta X.Y.Z)")
    # QV: la rolldown que carga vite, sus bindings linux y el tripwire de
    # @angular/build, con la copia. Cada línea que en escaneos daría FALLA es
    # un motivo con su mismo texto; no decidir también lo es.
    for bien, texto in [espacio["comprobar_rolldown"](lock), *espacio["comprobar_bindings"](lock),
                        *espacio["comprobar_tripwire"](lock)]:
        if not bien:
            motivos.append(texto)


def revisar(arbol):
    """Devuelve (motivos, sin_conclusion)."""
    motivos, sin_conclusion = [], []
    _reglas_github(arbol, motivos)
    _reglas_c5(arbol, motivos, sin_conclusion)
    _reglas_c4(arbol, motivos)
    _reglas_caddy(arbol, motivos)
    _reglas_overrides(arbol, motivos)
    for ruta in (CI, CONTROL, VIGILANCIA):
        if ruta not in arbol:
            continue
        texto = _texto(arbol, ruta)
        try:
            doc = cargar_yaml(texto)
        except FueraDelSubconjunto as error:
            sin_conclusion.append(f"yaml fuera del subconjunto en {ruta}: {error}")
            continue
        _reglas_comunes(ruta, doc, texto, motivos)
        _reglas_subida(ruta, doc, motivos)
        if ruta == CI:
            _reglas_ci(doc, texto, motivos)
        elif ruta == VIGILANCIA:
            _reglas_vigilancia(doc, texto, motivos)
        else:
            _reglas_control(doc, texto, motivos)
    if DEPENDABOT in arbol:
        try:
            if cargar_yaml(_texto(arbol, DEPENDABOT)) != DEPENDABOT_LITERAL:
                motivos.append("dependabot.yml distinto del literal")
        except FueraDelSubconjunto as error:
            sin_conclusion.append(f"yaml fuera del subconjunto en {DEPENDABOT}: {error}")
    _reglas_codigo(arbol, motivos, sin_conclusion)
    _reglas_medida(arbol, motivos, sin_conclusion)
    _reglas_copias_filtro(arbol, motivos, sin_conclusion)
    _reglas_registro_p2(arbol, motivos)
    _reglas_personal_n(arbol, motivos)
    _reglas_spa_marcas(arbol, motivos)
    _reglas_gitleaks(arbol, motivos)
    _reglas_literales(arbol, motivos)
    _reglas_plazo(arbol, motivos)
    _reglas_timeout_auditoria(motivos)
    _reglas_auditoria(arbol, motivos)
    _reglas_shebang(arbol, motivos)
    _reglas_ruff_toml(arbol, motivos)
    _reglas_ruff_anidado(arbol, motivos)
    _reglas_noqa_fichero(arbol, motivos)
    _reglas_sbom(arbol, motivos)
    _reglas_cobertura(arbol, motivos)
    return motivos, sin_conclusion


def _reglas_sbom(arbol, motivos):
    """C7 + SBOM (plan v2.2, §1.6), copias por AST: DIR_SBOM_ESCANEOS de
    ejecutar_ci.py es la misma expresión que DIR_SBOM de verificar_escaneos.py
    (si se separan, el CI publicaría otro directorio o ninguno) y
    SBOM_PUBLICABLES es IMAGENES de la batería más "spa" (una imagen nueva sin
    su SBOM, o uno de más, no pasa en silencio)."""
    dir_escaneos = _valor_unico(arbol, ESCANEOS, "DIR_SBOM")
    dir_ejecutor = _valor_unico(arbol, EJECUTAR_CI, "DIR_SBOM_ESCANEOS")
    if dir_escaneos is None or dir_ejecutor is None or ast.dump(dir_escaneos) != ast.dump(dir_ejecutor):
        motivos.append("copia distinta de verificar_escaneos.py: DIR_SBOM")
    imagenes = _literal(_valor_unico(arbol, ESCANEOS, "IMAGENES"))
    publicables = _literal(_valor_unico(arbol, EJECUTAR_CI, "SBOM_PUBLICABLES"))
    if not isinstance(imagenes, tuple) or publicables != (*imagenes, "spa"):
        motivos.append("SBOM_PUBLICABLES distinta de IMAGENES mas spa")


# Cobertura de las pruebas unitarias (plan de cobertura v1, §1, con sus
# correcciones): lo que decide la medida de verificar_unitarios.py b2),
# escrito a mano aquí y comparado con la batería. Rebajar el suelo, instalar
# coverage sin hashes o dejar fuera un fichero con --omit exige cambiar los dos
# sitios. SUELO_COBERTURA, en décimas de punto: se fija a mano con la medida.
UNITARIOS = "tests/security/verificar_unitarios.py"
COPIAS_COBERTURA = {
    "FICHEROS_APP": 28,
    # Medida del 27 de diciembre de 2026: 75,7 % (3208 de 4236).
    "SUELO_COBERTURA": 747,
    "DOCKERFILE_COBERTURA": (
        "FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS cobertura\n"
        "COPY requisitos_cobertura.txt /tmp/requisitos.txt\n"
        "RUN python -m pip install --no-cache-dir --require-hashes --only-binary :all: --no-deps --target /cov "
        "-r /tmp/requisitos.txt\n"
        "FROM canario_unitarios-api:prueba\n"
        "COPY --from=cobertura /cov /opt/cobertura\n"),
    "GUION_COBERTURA": '''import subprocess
import sys

COBERTURA = [sys.executable, "-m", "coverage"]
pruebas = subprocess.run([*COBERTURA, "run", "--rcfile=/dev/null", "--source", "/srv/app", "-m", "unittest", "discover",
                          "-s", "/pruebas", "-t", "/pruebas", "-v"], stdout=sys.stderr, check=False)
if pruebas.returncode != 0:
    sys.exit(pruebas.returncode)
sys.exit(subprocess.run([*COBERTURA, "xml", "--rcfile=/dev/null", "-o", "-"], check=False).returncode)
''',
}
# El comparador y su única llamada con la medida real, tal como los da
# ast.unparse. Las otras dos son las del control sintético.
CUERPO_CUMPLE_SUELO = "return cubiertas * 1000 // validas >= suelo"
LLAMADAS_CUMPLE_SUELO = ["cumple_suelo(*medida[:2], 500)", "cumple_suelo(*medida[:2], 501)",
                         "cumple_suelo(cubiertas, validas, SUELO_COBERTURA)"]
# Las exclusiones por defecto de coverage 7.18.0 (coverage/config.py,
# DEFAULT_EXCLUDE, l.154-158), copiadas tal cual: quitan líneas de la cuenta sin
# tocar la batería, y --rcfile=/dev/null no las desactiva. Se buscan como lo
# hace coverage, en el texto entero y con MULTILINE (parser.py,
# lines_matching). La primera admite la forma sin dos puntos.
EXCLUSIONES_COVERAGE = re.compile(
    r"(?:#\s*(pragma|PRAGMA)[:\s]?\s*(no|NO)\s*(cover|COVER))"
    r"|(?:^\s*(((async )?def .*?)?[\])]+(\s*->.*?)?:\s*)?\.\.\.\s*(#|$))"
    r"|(?:^\s*if (typing\.)?TYPE_CHECKING:)", re.MULTILINE)


def _excluye_cobertura(contenido):
    if contenido not in _CACHE_EXCLUSION:
        texto = contenido.decode("utf-8", "replace")
        _CACHE_EXCLUSION[contenido] = EXCLUSIONES_COVERAGE.search(texto) is not None
    return _CACHE_EXCLUSION[contenido]


def _reglas_cobertura(arbol, motivos):
    """La cobertura de verificar_unitarios.py b2): cada valor de
    COPIAS_COBERTURA igual (con su tipo) al de la batería; el primer FROM de
    DOCKERFILE_COBERTURA, el mismo que el primero del Dockerfile de la API (si
    la base cambia en uno solo, la rueda de coverage podría no ser la de ese
    Python); la medida real comparada con SUELO_COBERTURA y con el comparador
    literal; ninguna exclusión de coverage en app/; y ORIGEN_COBERTURA de
    ejecutar_ci.py, la misma expresión que COBERTURA_XML (si se separan, el CI
    publicaría otro fichero o ninguno)."""
    for nombre, copia in COPIAS_COBERTURA.items():
        valor = _literal(_valor_unico(arbol, UNITARIOS, nombre))
        if type(valor) is not type(copia) or valor != copia:
            motivos.append(f"cobertura: {nombre} distinta de la copia")
    bases = [re.findall(r"^FROM (\S+)", texto, re.MULTILINE)[:1]
             for texto in (COPIAS_COBERTURA["DOCKERFILE_COBERTURA"], _texto(arbol, DOCKERFILE))]
    if not bases[0] or bases[0] != bases[1]:
        motivos.append("cobertura: base distinta de la del Dockerfile de la API")
    unitarios = _modulo(arbol, UNITARIOS)
    comparador = _funcion_unica(unitarios, "cumple_suelo", motivos)
    cuerpo = [ast.unparse(n) for n in comparador.body if not isinstance(n, ast.Expr)]
    llamadas = sorted(ast.unparse(n) for n in _llamadas(unitarios, "cumple_suelo"))
    if cuerpo != [CUERPO_CUMPLE_SUELO] or llamadas != LLAMADAS_CUMPLE_SUELO:
        motivos.append("cobertura: comparacion del suelo distinta de la literal")
    motivos.extend(f"cobertura: exclusion en app: {ruta}" for ruta in sorted(arbol)
                   if ruta.startswith("app/") and ruta.endswith(".py") and _excluye_cobertura(arbol[ruta]))
    xml_bateria = _valor_unico(arbol, UNITARIOS, "COBERTURA_XML")
    xml_ejecutor = _valor_unico(arbol, EJECUTAR_CI, "ORIGEN_COBERTURA")
    if xml_bateria is None or xml_ejecutor is None or ast.dump(xml_bateria) != ast.dump(xml_ejecutor):
        motivos.append("copia distinta de verificar_unitarios.py: COBERTURA_XML")


# C5 de dependencias, commit 1: literales_dependencias.py lo cargan por ruta,
# y lo ejecutan, verificar_escaneos.py y auditar_dependencias.py. Solo puede
# tener su docstring y asignaciones NOMBRE = literal (ast.literal_eval): una
# llamada, un import o una función ahí se ejecutaría en las dos baterías sin
# que lo viera nadie, y un valor calculado dejaría de ser un oráculo literal.
LITERALES = "tests/security/literales_dependencias.py"
PATRON_CONSTANTE = re.compile(r"[A-Z][A-Z0-9_]*")


def _reglas_literales(arbol, motivos):
    if LITERALES not in arbol:
        motivos.append(f"falta {LITERALES}")
        return
    try:
        modulo = _analizar(arbol[LITERALES])
    except (SyntaxError, UnicodeDecodeError):
        motivos.append(f"{LITERALES} no se puede analizar")
        return
    for indice, nodo in enumerate(modulo.body):
        if (indice == 0 and isinstance(nodo, ast.Expr) and isinstance(nodo.value, ast.Constant)
                and isinstance(nodo.value.value, str)):
            continue
        nombre = type(nodo).__name__
        literal = False
        if (isinstance(nodo, ast.Assign) and len(nodo.targets) == 1 and isinstance(nodo.targets[0], ast.Name)
                and PATRON_CONSTANTE.fullmatch(nodo.targets[0].id)):
            nombre = nodo.targets[0].id
            try:
                ast.literal_eval(nodo.value)
                literal = True
            except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
                literal = False
        if not literal:
            motivos.append(f"{LITERALES} con algo distinto de una constante literal: {nombre}")


# C5.3a (plan C5.3 v4.1, §2): el plazo global de auditar_dependencias.py y el
# de su limpieza, literales escritos a mano aquí (no leídos del fichero que se
# prueba). Un plazo mayor dejaría que GitHub cortara el job antes de que la
# auditoría diera su veredicto; uno menor cortaría una ejecución normal. C5.3b
# compara su suma con el timeout de los jobs.
PLAZOS_AUDITORIA = {"PLAZO": 1200, "PLAZO_LIMPIEZA": 1020}


def _reglas_plazo(arbol, motivos):
    """Cada plazo se liga una sola vez en todo auditar_dependencias.py (una
    segunda asignación, un += o un for lo cambiarían sin tocar la línea), en
    el nivel del módulo, como NOMBRE = entero literal igual al de
    PLAZOS_AUDITORIA. Si no, motivo "plazo distinto del literal: <nombre>".
    Límite declarado: las lecturas o escrituras por getattr o globals(), como
    en R6."""
    try:
        modulo = _analizar(arbol[AUDITAR]) if AUDITAR in arbol else None
    except (SyntaxError, UnicodeDecodeError):
        modulo = None
    for nombre, literal in PLAZOS_AUDITORIA.items():
        ligaduras = [] if modulo is None else [
            n for n in ast.walk(modulo) if isinstance(n, ast.Name) and n.id == nombre and not isinstance(n.ctx, ast.Load)]
        asignaciones = [] if modulo is None else [
            n for n in modulo.body if isinstance(n, ast.Assign) and len(n.targets) == 1
            and isinstance(n.targets[0], ast.Name) and n.targets[0].id == nombre]
        valor = None
        if len(ligaduras) == 1 and len(asignaciones) == 1:
            try:
                valor = ast.literal_eval(asignaciones[0].value)
            except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
                valor = None
        # type() y no isinstance(): True es un int; 1200.0 == 1200 y no es el literal.
        if type(valor) is not int or valor != literal:
            motivos.append(f"plazo distinto del literal: {nombre}")


def _reglas_timeout_auditoria(motivos):
    """C5.3b (plan C5.3 v4.1, §3): el timeout de los dos jobs de auditoría
    tiene que ser mayor que el plazo más la limpieza, para que GitHub no los
    corte antes de que la auditoría dé su veredicto. Es una aserción entre
    literales de este fichero (TIMEOUTS, comparado con ci.yml, y
    PLAZOS_AUDITORIA, comparado con auditar_dependencias.py), sin mutante: la
    bajada del timeout en ci.yml ya la cubre la regla de TIMEOUTS (mutante
    70). Hoy 45 * 60 = 2700 > 1200 + 1020 = 2220. Si alguien cambia uno de
    los literales sin el otro, el motivo es visible."""
    suma = PLAZOS_AUDITORIA["PLAZO"] + PLAZOS_AUDITORIA["PLAZO_LIMPIEZA"]
    for job in ("pip_audit", "npm_audit"):
        if not TIMEOUTS[job] * 60 > suma:
            motivos.append(f"timeout del job menor que el plazo y la limpieza de la auditoria: {job}")


# C5.3b (plan C5.3 v4.1, §3; v3, §2; v2, §2): lo que llega a ejecutarse en los
# jobs pip_audit y npm_audit. Literales escritos a mano aquí, no leídos del
# fichero que se prueba. R1 (la orden de npm) y su duplicado los ve la
# autoprueba de auditar_dependencias.py, que compara el argv completo (R6 (a),
# mutantes 239 a 242); aquí va lo que esa autoprueba no ve.
# R2: el registro oficial de npm. REGISTRO_NPM también sirve para leer las
# fechas de publicación (metadatos_registro), así que un registro ajeno daría
# avisos y fechas de otro sitio.
REGISTRO_NPM_LITERAL = "https://registry.npmjs.org/"
ORIGEN_REGISTRO = "_literales.REGISTRO_NPM"
CARGA_LITERALES = "_cargar_por_ruta('literales_dependencias.py')"
# R3: --require-hashes exige que todo esté fijado con hash y --disable-pip
# impide que pip-audit resuelva o instale lo que audita.
OPCIONES_PIP_LITERAL = ("--require-hashes", "--disable-pip", "--vulnerability-service", "osv",
                        "--progress-spinner", "off", "--format", "json")
# R4: los cuatro ficheros de requisitos de Python; uno que desaparece dejaría de
# auditarse sin que nada fallara.
FICHEROS_PIP_LITERAL = (
    ("requirements.txt", "/repo/requirements.txt", "fastapi"),
    ("tests/security/requisitos_escaneos.txt", "/repo/requisitos_escaneos.txt", "bandit"),
    ("tests/funcionales/requisitos.txt", "/repo/requisitos_funcionales.txt", "pytest"),
    ("tests/security/requisitos_cobertura.txt", "/repo/requisitos_cobertura.txt", "coverage"),
)
# R5: GUION_PIP es código Python que corre dentro del contenedor. La
# instalación de pip-audit con hashes y solo ruedas (sin código de
# construcción), y la auditoría con las opciones de orden.json, tal como las da
# ast.unparse.
GUION_INSTALAR = ("[sys.executable, '-m', 'pip', '--python', '/tmp/v/bin/python', 'install', '-q', "
                  "'--require-hashes', '--only-binary', ':all:', '-r', orden['instalar']]")
GUION_AUDITAR = "{ruta: correr(['/tmp/v/bin/pip-audit', *orden['opciones'], '-r', ruta]) for ruta in orden['ficheros']}"
# R6 de pip: la orden de pip llega al contenedor por orden.json, y el contenedor
# solo ejecuta el guion.
OPCIONES_EN_ORDEN = "list(OPCIONES_PIP_AUDIT)"
LLAMADA_PIP = ("herramienta('pip', IMG_PYTHON, ['python', '/trabajo/guion.py'], montajes=montajes, red=True, "
               "tmp_exec=True, timeout=1200, plazo=plazo)")


def _modulo(arbol, ruta):
    """El AST de un fichero del árbol, o un módulo vacío si falta o no se
    puede analizar: así cada regla de abajo da su motivo ("ausente o
    duplicada" o "distinto del literal") y nunca calla."""
    try:
        return _analizar(arbol[ruta]) if ruta in arbol else ast.Module(body=[], type_ignores=[])
    except (SyntaxError, UnicodeDecodeError):
        return ast.Module(body=[], type_ignores=[])


def _valor_con_ligaduras(modulo, ligaduras, nombre):
    """La decisión de _valor_unico con las ligaduras del nombre ya reunidas.
    Aparte para que control_ligaduras la aplique también a un índice sin
    multiplicidad."""
    asignaciones = [n for n in modulo.body if isinstance(n, ast.Assign) and len(n.targets) == 1
                    and isinstance(n.targets[0], ast.Name) and n.targets[0].id == nombre]
    return asignaciones[0].value if len(ligaduras) == 1 and len(asignaciones) == 1 else None


def _valor_unico(arbol, ruta, nombre):
    """El valor de NOMBRE = ... si es la única ligadura del nombre en todo el
    módulo del fichero RUTA del árbol (una segunda asignación, un +=, un for o
    una asignación dentro de una función lo cambiarían sin tocar la línea) y
    está en el nivel del módulo. Si no, None. Las ligaduras salen del índice
    por contenido (_indice_ligaduras) y no de un ast.walk por llamada; por eso
    entra la ruta y no el módulo, que podría ser el vacío nuevo de _modulo.
    Las asignaciones se siguen leyendo de modulo.body."""
    return _valor_con_ligaduras(_modulo(arbol, ruta), _ligaduras_fichero(arbol, ruta).get(nombre, ()), nombre)


def _literal(nodo):
    try:
        return ast.literal_eval(nodo)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return None


def _funcion_unica(modulo, nombre, motivos):
    """La función del nivel del módulo, si hay exactamente una. Si no, motivo
    y un módulo vacío, para que las reglas que dependen de ella den también el
    suyo."""
    funciones = [n for n in modulo.body if isinstance(n, ast.FunctionDef) and n.name == nombre]
    if len(funciones) != 1:
        motivos.append(f"ausente o duplicada: {nombre}")
        return ast.Module(body=[], type_ignores=[])
    return funciones[0]


def _lecturas(nodo, nombre):
    return [n for n in ast.walk(nodo) if isinstance(n, ast.Name) and n.id == nombre and isinstance(n.ctx, ast.Load)]


def _lecturas_fuera(modulo, funcion, nombre):
    dentro = {id(n) for n in _lecturas(funcion, nombre)}
    return [n for n in _lecturas(modulo, nombre) if id(n) not in dentro]


def _reglas_auditoria(arbol, motivos):
    """R2 a R6 de la auditoría (C5.3b). Límite declarado, como en
    _reglas_plazo: las lecturas o escrituras por getattr, globals() o un
    atributo de _literales no las ve el AST."""
    auditar = _modulo(arbol, AUDITAR)
    # R2: el registro, literal en literales_dependencias.py, y en
    # auditar_dependencias.py sacado de ahí y de ningún otro sitio.
    valor = _valor_unico(arbol, LITERALES, "REGISTRO_NPM")
    if valor is None:
        motivos.append("ausente o duplicada: REGISTRO_NPM en literales_dependencias.py")
    elif _literal(valor) != REGISTRO_NPM_LITERAL:
        motivos.append(f"REGISTRO_NPM distinto del literal: {LITERALES}")
    valor = _valor_unico(arbol, AUDITAR, "REGISTRO_NPM")
    carga = _valor_unico(arbol, AUDITAR, "_literales")
    if valor is None:
        motivos.append("ausente o duplicada: REGISTRO_NPM")
    elif ast.unparse(valor) != ORIGEN_REGISTRO or carga is None or ast.unparse(carga) != CARGA_LITERALES:
        motivos.append(f"REGISTRO_NPM no viene de literales_dependencias.py: {AUDITAR}")
    # R3 y R4: las opciones de pip-audit y los cuatro ficheros, tuplas literales
    # enteras (type() y no ==: una lista con los mismos valores no es el
    # literal).
    for nombre, esperado in (("OPCIONES_PIP_AUDIT", OPCIONES_PIP_LITERAL), ("FICHEROS_PIP", FICHEROS_PIP_LITERAL)):
        valor = _valor_unico(arbol, AUDITAR, nombre)
        if valor is None:
            motivos.append(f"ausente o duplicada: {nombre}")
            continue
        obtenido = _literal(valor)
        if type(obtenido) is not tuple or obtenido != esperado:
            motivos.append(f"{nombre} distinta del literal: {AUDITAR}")
    # R5: GUION_PIP con ast.parse. La instalación es resultado["instalar"] y
    # la auditoría, resultado["auditorias"], una sola vez cada una.
    valor = _valor_unico(arbol, AUDITAR, "GUION_PIP")
    guion = ast.Module(body=[], type_ignores=[])
    if valor is None:
        motivos.append("ausente o duplicada: GUION_PIP")
    elif isinstance(valor, ast.Constant) and isinstance(valor.value, str):
        with contextlib.suppress(SyntaxError):
            guion = ast.parse(valor.value)
    asignadas = {}
    for n in ast.walk(guion):
        if (isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Subscript)
                and ast.unparse(n.targets[0].value) == "resultado" and isinstance(n.targets[0].slice, ast.Constant)):
            asignadas.setdefault(n.targets[0].slice.value, []).append(n.value)
    for clave, que in (("instalar", "instalar"), ("auditorias", "auditar")):
        valores = asignadas.get(clave, [])
        if len(valores) != 1:
            motivos.append(f"ausente o duplicada: resultado['{clave}'] en GUION_PIP")
        else:
            v = valores[0]
            if clave == "instalar":
                ok = (isinstance(v, ast.Call) and ast.unparse(v.func) == "correr" and len(v.args) == 1
                      and not v.keywords and ast.unparse(v.args[0]) == GUION_INSTALAR)
            else:
                ok = isinstance(v, ast.DictComp) and ast.unparse(v) == GUION_AUDITAR
            if not ok:
                motivos.append(f"GUION_PIP sin la orden literal de {que}")
    # R6 de pip: las opciones solo llegan al contenedor por orden.json.
    seccion_pip = _funcion_unica(auditar, "seccion_pip", motivos)
    opciones = [v for d in ast.walk(seccion_pip) if isinstance(d, ast.Dict)
                for k, v in zip(d.keys, d.values, strict=True) if isinstance(k, ast.Constant) and k.value == "opciones"]
    if len(opciones) != 1 or ast.unparse(opciones[0]) != OPCIONES_EN_ORDEN:
        motivos.append("orden.json de pip sin list(OPCIONES_PIP_AUDIT)")
    if _lecturas_fuera(auditar, seccion_pip, "OPCIONES_PIP_AUDIT"):
        motivos.append("OPCIONES_PIP_AUDIT leida fuera de seccion_pip")
    if len(_lecturas(seccion_pip, "OPCIONES_PIP_AUDIT")) != 1:
        motivos.append("ausente o duplicada: lectura de OPCIONES_PIP_AUDIT en seccion_pip")
    llamadas = [c for c in ast.walk(auditar) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)
                and c.func.id == "herramienta" and c.args and isinstance(c.args[0], ast.Constant)
                and c.args[0].value == "pip"]
    if len(llamadas) != 1:
        motivos.append("ausente o duplicada: herramienta('pip')")
    elif ast.unparse(llamadas[0]) != LLAMADA_PIP:
        motivos.append("llamada de pip distinta del literal")
    # R6 de npm, lo que no ve la autoprueba: la orden solo se lee en
    # npm_audit (un alias en otro sitio podría lanzarla con otros
    # argumentos), y seccion_npm audita el control y el lock real.
    npm_audit = _funcion_unica(auditar, "npm_audit", motivos)
    seccion_npm = _funcion_unica(auditar, "seccion_npm", motivos)
    if _lecturas_fuera(auditar, npm_audit, "ORDEN_NPM_AUDIT"):
        motivos.append("ORDEN_NPM_AUDIT leida fuera de npm_audit")
    if len(_lecturas(npm_audit, "ORDEN_NPM_AUDIT")) != 1:
        motivos.append("ausente o duplicada: lectura de ORDEN_NPM_AUDIT en npm_audit")
    if len([c for c in ast.walk(seccion_npm) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)
            and c.func.id == "npm_audit"]) != 2:
        motivos.append("seccion_npm no llama 2 veces a npm_audit")


# ---------------------------------------------------------------------------
# Mutantes
# ---------------------------------------------------------------------------

class MutanteDefectuoso(Exception):
    pass


def _reemplazar(texto, original, mutado):
    if texto.count(original) != 1:
        raise MutanteDefectuoso(f"el original aparece {texto.count(original)} veces: {original[:50]!r}")
    return texto.replace(original, mutado)


def _bloque_job(texto, job):
    inicio = texto.find(f"\n  {job}:\n")
    if inicio == -1 or texto.count(f"\n  {job}:\n") != 1:
        raise MutanteDefectuoso(f"job {job} no encontrado una sola vez")
    inicio += 1
    siguiente = re.search(r"\n  [A-Za-z#]", texto[inicio + 1:])
    fin = len(texto) if siguiente is None else inicio + 1 + siguiente.start() + 1
    return inicio, fin


def en_fichero(ruta, original, mutado):
    def aplicar(arbol):
        arbol[ruta] = _reemplazar(arbol[ruta].decode("utf-8"), original, mutado).encode("utf-8")
    return aplicar


def en_fichero_varios(ruta, pares):
    """Varios reemplazos en el mismo fichero, en orden, cada original una
    sola vez (para mover una sentencia de sitio)."""
    def aplicar(arbol):
        texto = arbol[ruta].decode("utf-8")
        for original, mutado in pares:
            texto = _reemplazar(texto, original, mutado)
        arbol[ruta] = texto.encode("utf-8")
    return aplicar


def en_job(job, original, mutado, ruta=CI):
    """El reemplazo dentro del bloque de un job de ci.yml (o de otro
    workflow, con ruta: los de C6 lo usan con vigilancia.yml)."""
    def aplicar(arbol):
        texto = arbol[ruta].decode("utf-8")
        inicio, fin = _bloque_job(texto, job)
        arbol[ruta] = (texto[:inicio] + _reemplazar(texto[inicio:fin], original, mutado) + texto[fin:]).encode("utf-8")
    return aplicar


def sin_fichero(ruta):
    def aplicar(arbol):
        if ruta not in arbol:
            raise MutanteDefectuoso(f"{ruta} no existe")
        del arbol[ruta]
    return aplicar


def sin_job(job, sustituto="", ruta=CI):
    """Sustituye el bloque entero de un job de ci.yml (o de otro workflow,
    con ruta: el mutante 395 lo usa con vigilancia.yml)."""
    def aplicar(arbol):
        texto = arbol[ruta].decode("utf-8")
        inicio, fin = _bloque_job(texto, job)
        arbol[ruta] = (texto[:inicio] + sustituto + texto[fin:]).encode("utf-8")
    return aplicar


def sin_bloque(ruta, principio, siguiente):
    """Quita desde principio hasta siguiente, sin incluirlo; los dos tienen que
    salir una sola vez y en ese orden."""
    def aplicar(arbol):
        texto = arbol[ruta].decode("utf-8")
        if texto.count(principio) != 1 or texto.count(siguiente) != 1:
            raise MutanteDefectuoso(f"{ruta}: el bloque no se encuentra una sola vez")
        inicio, fin = texto.index(principio), texto.index(siguiente)
        if inicio >= fin:
            raise MutanteDefectuoso(f"{ruta}: el bloque esta al reves")
        arbol[ruta] = (texto[:inicio] + texto[fin:]).encode("utf-8")
    return aplicar


def nuevo_al_final(ruta, texto):
    def aplicar(arbol):
        arbol[ruta] = arbol[ruta] + texto.encode("utf-8")
    return aplicar


def nuevo_fichero(ruta, contenido):
    def aplicar(arbol):
        if ruta in arbol:
            raise MutanteDefectuoso(f"{ruta} ya existe")
        arbol[ruta] = contenido
    return aplicar


# Árboles que ponen los mutantes de C1 en el primer argumento.
ARBOLES_MUTANTES = {"raiz": "[RAIZ]", "git": '[RAIZ / "db" / ".git"]', "comprension": '[x for x in [RAIZ / "db"]]'}


def c1(ruta, modo):
    """Mutantes de C1 sobre la primera sentencia con una llamada a fijar_modos
    (la que tenga excluir, en el modo "excluir"): "menos" la comenta (con un
    pass para que siga siendo Python; es la misma transformación que usa C8a
    en cada llamada), "mas" la duplica, "excluir" amplía la lista y "raiz",
    "git" y "comprension" cambian el árbol por el de ARBOLES_MUTANTES."""
    def aplicar(arbol):
        texto = arbol[ruta].decode("utf-8")
        lineas = texto.split("\n")
        sentencias = [n for n in ast.walk(ast.parse(texto)) if isinstance(n, ast.Expr)
                      and isinstance(n.value, ast.Call) and _llamadas(n, "fijar_modos")]
        if modo == "excluir":
            sentencias = [s for s in sentencias if any(k.arg == "excluir" for k in s.value.keywords)]
        if not sentencias:
            raise MutanteDefectuoso(f"{ruta} no tiene la llamada a fijar_modos que necesita el mutante")
        s = min(sentencias, key=lambda n: n.lineno)
        bloque = lineas[s.lineno - 1:s.end_lineno]
        sangria = bloque[0][:len(bloque[0]) - len(bloque[0].lstrip())]
        if modo == "menos":
            nuevo = [sangria + "pass  # " + bloque[0].lstrip()] + ["# " + linea for linea in bloque[1:]]
        elif modo == "mas":
            nuevo = bloque + bloque
        elif modo == "excluir":
            unido = "\n".join(bloque)
            nuevo = _reemplazar(unido, 'excluir=("secrets",)', 'excluir=("secrets", "app")').split("\n")
        else:
            arg = s.value.args[0]
            inicio = lineas[arg.lineno - 1].encode()[:arg.col_offset].decode()
            fin = lineas[arg.end_lineno - 1].encode()[arg.end_col_offset:].decode()
            lineas[arg.lineno - 1:arg.end_lineno] = [inicio + ARBOLES_MUTANTES[modo] + fin]
            arbol[ruta] = "\n".join(lineas).encode("utf-8")
            return
        lineas[s.lineno - 1:s.end_lineno] = nuevo
        arbol[ruta] = "\n".join(lineas).encode("utf-8")
    return aplicar


RUN_RUFF = "        run: python3 tests/security/ejecutar_ci.py ruff\n"
USES_CHECKOUT = f"actions/checkout@{SHA_CHECKOUT} # v7.0.1"
OTRO_SHA = "1" * 40
PERMISOS_RUFF = "    permissions:\n      contents: read\n"
BLOQUE_ON = ("on:\n  pull_request:\n  push:\n    branches:\n      - main\n  workflow_dispatch:\n  schedule:\n"
             "    - cron: '17 6 * * 1'\n")
NEG_NUEVO = ('        sinc(f"{nombre}: el control positivo fallo")\n'
             '        if detalle:\n'
             '            p(f"   {detalle}")\n')
NEG_VIEJO = '        sinc(f"{nombre}: el control positivo fallo {detalle}".rstrip())\n'
WEB = "tests/security/verificar_web.py"
# El arranque final de ejecutar_ci.py, para ligar main justo antes (S1).
FIN_EJECUTAR_CI = '\nif __name__ == "__main__":\n'
VERIFICAR_CI = "tests/security/verificar_ci.py"
ESCANEOS = "tests/security/verificar_escaneos.py"
ESQUEMA = "tests/security/verificar_esquema.py"
INYECCION = "tests/security/verificar_inyeccion.py"
UP_INYECCION = 'dc("up", "-d", "--build", "--wait", "postgres", "redis", "api", "caddy")'
GOOGLE_REAL = "tests/security/verificar_google_real.py"
REGISTRO = "tests/security/verificar_registro.py"
PERSONAL = "tests/security/verificar_personal.py"
MODOS = "tests/security/modos_montaje.py"
# El fichero de los mutantes 266 (regla (d)), que tenía shebang hasta
# bc7651e, y 269 (regla (c)).
B1_CAUSA_P6 = "tests/produccion/b1_causa_p6.py"
DOCKERFILE = "Dockerfile"
PROXY_DOCKERFILE = "proxy/Dockerfile"
GO_MOD_CADDY = "proxy/caddy/go.mod"
GO_SUM_CADDY = "proxy/caddy/go.sum"
MAIN_CADDY = "proxy/caddy/main.go"
# Las dos líneas de la etapa de Go que cambian los mutantes 482 a 484, enteras.
ENV_CADDY = ("ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org "
             "GOPATH=/tmp/go GOCACHE=/tmp/cache\n")
RUN_CADDY = ("RUN go build -mod=readonly -trimpath -buildvcs=false -tags nobadger,nomysql,nopgx -ldflags '-s -w' "
             "-o /tmp/caddy .\n")
DB_DOCKERFILE = "db/Dockerfile"
REDIS_DOCKERFILE = "redis_imagen/Dockerfile"
MAILPIT_DOCKERFILE = "mailpit/Dockerfile"
COPY_API = "COPY app/ /srv/app/\n"
# Las dos bases finales, para el mutante 198.
BASE_CADDY = "caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0"
BASE_PYTHON = "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
BASE_PROXY_CONTROL = f'    "proxy": "{BASE_CADDY}",\n'
RUN_API = "RUN find /srv/app -type d -exec chmod 0755 {} + && find /srv/app -type f -exec chmod 0644 {} +\n"
# C7 + SBOM (plan v2.2, §3): los pasos de subida de ci.yml, tal como están.
USES_UPLOAD = "        uses: actions/upload-artifact@" + SHA_UPLOAD + " # v7.0.2\n"
PASO_JUNIT_UNITARIOS = ("      - name: junit\n        if: always()\n" + USES_UPLOAD + "        with:\n"
                        "          name: junit-unitarios\n          path: ${{ runner.temp }}/informes/unitarios.xml\n"
                        "          retention-days: 7\n          if-no-files-found: error\n")
RUTAS_SBOM_YML = "".join("            ${{ runner.temp }}/sbom/" + n + ".cdx.json\n"
                         for n in ("api", "caddy", "postgres", "redis", "mailpit", "spa"))
PASO_SBOM = ("      - name: sbom\n        if: always()\n" + USES_UPLOAD + "        with:\n"
             "          name: sbom\n          path: |\n" + RUTAS_SBOM_YML
             + "          retention-days: 14\n          if-no-files-found: error\n")
PASO_COBERTURA = ("      - name: cobertura\n        if: always()\n" + USES_UPLOAD + "        with:\n"
                  "          name: cobertura\n          path: ${{ runner.temp }}/cobertura/cobertura.xml\n"
                  "          retention-days: 14\n          if-no-files-found: error\n")
RUN_UNITARIOS = "        run: python3 tests/security/ejecutar_ci.py bateria unitarios\n"
RUN_ESCANEOS = "        run: python3 tests/security/ejecutar_ci.py bateria escaneos\n"
# Motivos literales de K5a y K5b.
_K5A = "salida de orden en una linea de resultado ({forma}): {ruta}"
_K5B = "salida de orden sin !r en un print ({forma}): {ruta}"
_ESCRITURA = "escritura fuera de p() ({forma}): {ruta}"
# La línea del escape, tal como está en el cuerpo de p() (con sangría).
ESCAPE_P = '    texto = texto.replace("\\r", "\\\\r").replace("\\n", "\\\\n")\n'
# Control positivo estático de K5 (plan v9): una condición con r.out, un !r
# en una línea sangrada, un literal, una variable con !r, una concatenación
# con un literal no vacío delante y el re-raise desnudo no dan motivo. Pasada
# mínima: tampoco import sys sin alias, sys.argv, getattr con una constante
# que no escribe, sys.exit() sin argumento, con un entero, con un IfExp de
# enteros o con main() (web no tiene return en main), ni un assert sin
# mensaje. Si una regla nueva es demasiado amplia, este control lo nota.
# vars(x) con argumento solo lee: no invalida el sys.exit(main()) del control.
# pendiente("lit") (plan C5.4 v2.1): un literal en una línea PENDIENTE no da
# motivo; si la entrada nueva de ARGUMENTOS_RESULTADO fuera demasiado amplia,
# este control lo notaría.
CONTROL_K5 = ('\n\ndef _control_k5(r, x):\n    pasa(r.out == "x", "lit")\n    pendiente("lit")\n'
              '    p(f"   {r.err!r}")\n'
              '    p("literal")\n    p(f"   {x!r}")\n    p("PASA  " + x)\n'
              "    try:\n        pass\n    except ValueError:\n        raise\n"
              '    import sys\n    p(f"   {sys.argv!r}")\n    getattr(os, "O_NOFOLLOW", 0)\n    assert x\n'
              "    sys.exit()\n    sys.exit(1)\n    sys.exit(0 if x else 1)\n    sys.exit(main())\n"
              '    getattr(sys, "argv")\n    vars(x)\n')


def _run_ruff(mutado):
    return en_job("ruff", RUN_RUFF, f"        run: {mutado}\n")


def _k5(n, codigo, esperado, ruta=WEB):
    """Mutante de K5: una función nueva al final del fichero con la línea."""
    return n, nuevo_al_final(ruta, f"\n\ndef _mutante_k5(r, x, proceso, linea):\n    {codigo}\n"), esperado


def intercambiar(ruta, primera, segunda):
    """Intercambia dos líneas que aparecen una sola vez cada una."""
    def aplicar(arbol):
        texto = arbol[ruta].decode("utf-8")
        for linea in (primera, segunda):
            if texto.count(linea) != 1:
                raise MutanteDefectuoso(f"la linea aparece {texto.count(linea)} veces: {linea.strip()[:50]!r}")
        marca = "\0INTERCAMBIO\0"
        texto = texto.replace(primera, marca).replace(segunda, primera).replace(marca, segunda)
        arbol[ruta] = texto.encode("utf-8")
    return aplicar


MUTANTES = [
    (1, en_fichero(CI, "on:\n  pull_request:\n", "on:\n  pull_request_target:\n  pull_request:\n"),
     "disparador prohibido: pull_request_target"),
    (2, en_fichero(CI, "on:\n  pull_request:\n", "on:\n  workflow_run:\n  pull_request:\n"),
     "disparador prohibido: workflow_run"),
    (3, en_job("ruff", PERMISOS_RUFF, "    permissions:\n      contents: write\n"), "permiso de escritura: contents"),
    (4, en_fichero(CI, "\npermissions: {}\n", "\npermissions: write-all\n"), "permisos globales: write-all"),
    (5, en_job("ruff", USES_CHECKOUT, "actions/checkout@v7"), "accion sin SHA de 40 hex: actions/checkout@v7"),
    (6, en_job("ruff", RUN_RUFF, RUN_RUFF + f"      - uses: actions/cache@{OTRO_SHA}\n"),
     "accion fuera de la lista blanca: actions/cache"),
    (7, _run_ruff("python3 tests/security/ejecutar_ci.py ruff ${{ github.event.pull_request.title }}"),
     "expresion prohibida en run: github.event"),
    (8, _run_ruff("python3 tests/security/ejecutar_ci.py ruff secrets.X"), "referencia a secrets."),
    # 9: desde C7 + SBOM, upload-artifact está en la lista blanca, así que el
    # motivo ya no es el de la acción sino el del sitio (ruff no sube nada);
    # sigue rechazado.
    (9, en_job("ruff", RUN_RUFF, RUN_RUFF + f"      - uses: actions/upload-artifact@{OTRO_SHA}\n"),
     "subida fuera de su sitio: ruff"),
    *[(10 + i, _run_ruff(f"python3 tests/security/ejecutar_ci.py ruff {ruta}"), f"ruta prohibida en el CI: {ruta}")
      for i, ruta in enumerate(RUTAS_PROHIBIDAS)],
    (17, en_job("ruff", f"    runs-on: {RUNNER}\n", "    runs-on: self-hosted\n"), "runner no permitido: self-hosted"),
    (18, en_job("ruff", "    timeout-minutes: 10\n", ""), "job sin timeout-minutes: ruff"),
    (19, en_job("ruff", "          persist-credentials: false\n", "          persist-credentials: true\n"),
     "checkout sin persist-credentials: false"),
    (20, en_job("veredicto", "    if: always()\n", ""), "veredicto sin if: always()"),
    (21, en_fichero(CI, "  # veredicto corre siempre",
                    "  extra:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 5\n    permissions: {}\n    steps:\n"
                    "      - run: echo hola\n\n  # veredicto corre siempre"), "job fuera de la lista blanca: extra"),
    (22, en_job("ruff", "    timeout-minutes: 10\n", "    timeout-minutes: 10\n    continue-on-error: true\n"),
     "continue-on-error en un job"),
    (23, en_job("ruff", RUN_RUFF, RUN_RUFF + "        continue-on-error: true\n"), "continue-on-error en un paso"),
    (24, en_job("ruff", "      - name: ruff\n", "      - name: ruff\n        if: false\n"),
     "if de paso fuera de la lista blanca"),
    (25, _run_ruff("python3 tests/security/ejecutar_ci.py ruff || true"), "|| true en run"),
    (26, _run_ruff("set +e && python3 tests/security/ejecutar_ci.py ruff"), "set +e en run"),
    (27, en_fichero(CI, "\npermissions: {}\n", "\n"), "falta permissions: {} en la raiz"),
    (28, en_job("veredicto", "      - funcionales\n", ""), "veredicto no depende de los 23 jobs"),
    (29, en_job("veredicto", 'test "$R" = "success,', 'test "$R" = "'),
     "veredicto: cadena de test distinta del literal"),
    *[(30 + i, en_job("ruff", PERMISOS_RUFF, PERMISOS_RUFF + f"      {permiso}: write\n"),
       f"permiso de escritura: {permiso}") for i, permiso in enumerate(("id-token", "actions", "pull-requests", "checks"))],
    (34, en_job("ruff", USES_CHECKOUT, "./x"), "accion local: ./"),
    (35, en_job("ruff", USES_CHECKOUT, "docker://x"), "accion docker://"),
    (36, sin_job("ruff", f"  ruff:\n    uses: org/repo/.github/workflows/x.yml@{OTRO_SHA}\n\n"),
     "workflow reutilizable a nivel de job"),
    (37, en_job("ruff", "    timeout-minutes: 10\n", "    timeout-minutes: 10\n    container: ubuntu:24.04\n"),
     "container en un job"),
    (38, en_job("ruff", "    timeout-minutes: 10\n",
                "    timeout-minutes: 10\n    services:\n      bd:\n        image: postgres\n"), "services en un job"),
    (39, en_job("ruff", RUN_RUFF, "        env:\n          X: ${{ github.sha }}\n" + RUN_RUFF),
     "expresion en env de ci.yml"),
    (40, _run_ruff("python3 tests/security/ejecutar_ci.py ruff ${{ github.head_ref }}"),
     "expresion prohibida en run: github.head_ref"),
    (41, _run_ruff("python3 tests/security/ejecutar_ci.py ruff github.token"), "github.token en ci.yml"),
    (42, en_fichero(CI, BLOQUE_ON, "on:\n  - pull_request_target\n  - pull_request\n"),
     "disparador prohibido: pull_request_target"),
    (43, en_fichero(CI, "  pull_request:\n  push:\n", "  pull_request:\n    paths-ignore:\n      - docs\n  push:\n"),
     "filtro en pull_request: paths-ignore"),
    (44, en_fichero(CI, "  pull_request:\n  push:\n", "  pull_request:\n    branches:\n      - main\n  push:\n"),
     "filtro en pull_request: branches"),
    (45, en_job("ruff", RUN_RUFF, "        env:\n          ACTIONS_ALLOW_UNSECURE_COMMANDS: true\n" + RUN_RUFF),
     "ACTIONS_ALLOW_UNSECURE_COMMANDS"),
    (46, en_fichero(CI, "  workflow_dispatch:\n  schedule:\n",
                    "  workflow_dispatch:\n    inputs:\n      x:\n        type: string\n  schedule:\n"),
     "workflow_dispatch con inputs"),
    (47, en_job("ruff", f"    runs-on: {RUNNER}\n", "    runs-on: ubuntu-latest\n"),
     "runner no permitido: ubuntu-latest"),
    (48, nuevo_fichero(".github/workflows/extra.yaml", b"name: extra\n"),
     "fichero fuera de la lista blanca: .github/workflows/extra.yaml"),
    (49, nuevo_fichero(".github/actions/x/action.yml", b"name: x\n"),
     "directorio fuera de la lista blanca: .github/actions/"),
    (50, en_job("ruff", '          test -n "$ImageVersion"\n', ""),
     "paso de ImageVersion sin comprobar que no este vacia"),
    (51, en_job("ruff", USES_CHECKOUT, f"actions/checkout@{OTRO_SHA}"), "SHA de checkout distinto del literal"),
    (52, en_fichero(CONTROL, f"          {LINEA_TOKEN}\n", f"          {LINEA_TOKEN}\n          OTRO: ${{{{ github.sha }}}}\n"),
     "expresion no permitida en control-token.yml"),
    (53, _run_ruff("python3 tests/security/ejecutar_ci.py ruff --conservar"), "opcion --conservar en el CI"),
    (54, _run_ruff("python3 tests/security/verificar_web.py"), "bateria sin filtro: verificar_web.py"),
    (55, _run_ruff("python3 tests/funcionales/lanzar.py"), "lanzador sin filtro: tests/funcionales/lanzar.py"),
    (56, en_job("veredicto", "${{ needs.ruff.result }}", "success"), "veredicto con un resultado fijo"),
    (57, en_job("veredicto", '        run: test "$R"', '          S: ${{ github.sha }}\n        run: test "$R"'),
     "expresion no permitida en el env de veredicto"),
    (58, en_fichero(EJECUTAR_CI, "    cerrar_checkout(raiz)\n", ""), "modo hostil ausente"),
    (59, en_fichero(EJECUTAR_CI, '{"umask": "0077", "checkout"', '{"umask": "0022", "checkout"'),
     "precontrol con literal distinto"),
    (60, en_job("escaneos", "          fetch-depth: 0\n", ""), "escaneos con clon superficial"),
    (61, en_job("web", "bateria web", "bateria sesion"), "job y bateria no coinciden: web"),
    (62, sin_job("arranque"), "job ausente: arranque"),
    (63, _run_ruff("sudo python3 tests/security/ejecutar_ci.py ruff"), "sudo en run"),
    (64, _run_ruff("python3 tests/security/ejecutar_ci.py ruff --privileged"),
     "docker privilegiado, socket o login en run"),
    (65, nuevo_fichero("tests/nota.txt", CADENA_SIN_C1 + b"=1\n"), f"{CADENA_SIN_C1.decode()} prohibido: tests/nota.txt"),
    (66, en_fichero(WEB, NEG_NUEVO, NEG_VIEJO), "negativo con detalle en la linea SIN CONCLUSION"),
    # Comentada con su sangría y un pass delante, para que el fichero siga
    # siendo Python válido aunque la llamada sea la única sentencia del bloque.
    (67, c1(WEB, "menos"), "C1 ausente o duplicado: web"),
    (68, en_fichero(EJECUTAR_CI, '    p(f"   umask natural: {umask_actual()}")\n    os.umask(0o077)\n',
                    '    p(f"   umask natural: {umask_actual()}")\n'), "modo hostil ausente"),
    (69, c1(WEB, "excluir"), f"excluir fuera de la lista literal: {WEB}"),
    (70, en_job("ruff", "    timeout-minutes: 10\n", "    timeout-minutes: 11\n"), "timeout distinto del literal: ruff"),
    *[(71 + i, nuevo_al_final(WEB, f'\n\ndef _mutante_k5(r, proceso):\n    pasa(True, f"x {{{expresion}}}")\n'),
       f"salida de orden en una linea de resultado ({atributo}): {WEB}")
      for i, (atributo, expresion) in enumerate((("err", "r.err"), ("out", "r.out"), ("todo", "r.todo"),
                                                 ("stdout", "proceso.stdout"), ("stderr", "proceso.stderr")))],
    (76, c1(WEB, "mas"), "C1 ausente o duplicado: web"),
    (77, c1(WEB, "raiz"), f"C1 sobre RAIZ entero: {WEB}"),
    # Plan v8: un .git en el árbol (decisión 1), un árbol fuera de la
    # gramática cerrada (decisión 5) y datos/ de vuelta en C1 (decisión 3).
    (78, c1(WEB, "git"), f"C1 sobre .git: {WEB}"),
    (79, c1(WEB, "comprension"), "C1 con un arbol no literal: web"),
    (80, en_fichero(LANZAR, "fijar_modos([DIR_PRUEBAS, salida])", "fijar_modos([DIR_PRUEBAS, datos, salida])"),
     "C1 ausente o duplicado: funcionales"),
    # Plan v9, condición 5: dos llamadas C1 intercambiadas, el orden cambia.
    (81, intercambiar(ESCANEOS, "    fijar_modos([control_h2.parent])\n", "    fijar_modos([cliente.parent])\n"),
     "C1 con un arbol distinto del literal: escaneos"),
    # Plan v9, K5a y K5b: una forma por mutante.
    _k5(82, 'pasa(True, "x " + r.err)', _K5A.format(forma="err", ruta=WEB)),
    _k5(83, 'p(" ".join(x.err))', _K5B.format(forma="err", ruta=WEB)),
    _k5(84, 'raise Parada(f"x {logs_broker()}")', _K5A.format(forma="logs_broker()", ruta=WEB)),
    _k5(85, 'pasa(True, f"x {r.get(\'cuerpo\')}")', _K5A.format(forma="cuerpo", ruta=WEB)),
    _k5(86, 'p("PARADA: " f"{r.err}")', _K5A.format(forma="err", ruta=WEB)),
    _k5(87, 'p(f"FALLA {r.out}")', _K5A.format(forma="out", ruta=WEB)),
    _k5(88, 'negativo(f"x {r.out}", True, True)', _K5A.format(forma="out", ruta=WEB)),
    _k5(89, 'p(f"   {r.out}")', _K5B.format(forma="out", ruta=WEB)),
    _k5(90, 'p("   " + r.out)', _K5B.format(forma="out", ruta=WEB)),
    _k5(91, 'raise SinRed(f"{r.err}")', _K5A.format(forma="err", ruta=WEB)),
    _k5(92, "raise OtraExcepcion(r.out)", _K5A.format(forma="out", ruta=WEB)),
    # La firma de negativo cambiada: las posiciones de la tabla ya no valen,
    # SIN CONCLUSION (MUTANTES_SIN_CONCLUSION).
    (93, en_fichero(EJECUTAR_CI, "    def negativo(cond, control, texto):\n", "    def negativo(cond, texto, control):\n"),
     f"firma distinta de la tabla K5: {EJECUTAR_CI}"),
    _k5(94, 'negativo(True, True, f"x {r.out}")', _K5A.format(forma="out", ruta=MODOS), ruta=MODOS),
    # K5c: el cuerpo canónico, print() solo en p() y solo_terminal(), una
    # línea por p() (ERROR INESPERADO y esquema) y el cargador.
    (95, en_fichero(WEB, ESCAPE_P, ""), f"p() distinto del literal: {WEB}"),
    (96, en_fichero(GOOGLE_REAL, "    # Es la única función, además de p(), que puede llamar a print() (K5c).\n"
                    "    # Un salto de línea o un retorno de carro dentro de texto no puede crear\n"
                    "    # otra línea en el log: el filtro del CI publica línea a línea (K5c).\n" + ESCAPE_P, ""),
     f"solo_terminal() distinto del literal: {GOOGLE_REAL}"),
    _k5(97, 'print("hola")', f"print() fuera de p(): {WEB}"),
    (98, en_fichero(WEB, '        p("ERROR INESPERADO:")\n        p(f"   {traceback.format_exc()!r}")\n',
                    '        p("ERROR INESPERADO:\\n" + traceback.format_exc())\n'),
     f"p() con un salto de linea literal: {WEB}"),
    (99, en_fichero(ESQUEMA, '    p(f"salida: {r.lineas()}")\n    p(f"errores: {r.err.strip()[:400]!r}")\n',
                    '    p(f"salida: {r.lineas()}\\nerrores: {r.err.strip()[:400]!r}")\n'),
     f"p() con un salto de linea literal: {ESQUEMA}"),
    (100, en_fichero(WEB, '    raise SystemExit("PARADA: modos_montaje.py no existe o no es un fichero normal")\n',
                     '    raise SystemExit("PARADA: modos_montaje.py no existe: " + r.err)\n'),
     _K5A.format(forma="err", ruta=WEB)),
    # K5d: el primer trozo de p() literal, y la cuenta exacta de excepciones.
    _k5(101, "p(r.out)", f"p() con un primer trozo no literal: {WEB}"),
    _k5(102, "p(x)", f"p() con un primer trozo no literal: {WEB}"),
    _k5(103, "p(linea)", f"p() con un primer trozo no literal: {EJECUTAR_CI}", ruta=EJECUTAR_CI),
    # 5.ª pasada, C-a: un literal vacío delante o un % no fijan el comienzo.
    _k5(104, 'p("" + x)', f"p() con un primer trozo no literal: {WEB}"),
    _k5(105, 'p("%s" % x)', f"p() con un primer trozo no literal: {WEB}"),
    _k5(106, 'p(("" if x else "") + x)', f"p() con un primer trozo no literal: {WEB}"),
    # C-b: escrituras que no pasan por p(), una por forma, y raise de una
    # excepción ya construida.
    _k5(107, 'builtins.print("x")', _ESCRITURA.format(forma="builtins.print", ruta=WEB)),
    _k5(108, "escribir = print", _ESCRITURA.format(forma="print sin llamar (alias)", ruta=WEB)),
    _k5(109, 'sys.stdout.write("x")', _ESCRITURA.format(forma="sys.stdout", ruta=WEB)),
    _k5(110, 'sys.stderr.write("x")', _ESCRITURA.format(forma="sys.stderr", ruta=WEB)),
    _k5(111, 'os.write(1, b"x")', _ESCRITURA.format(forma="os.write", ruta=WEB)),
    _k5(112, "traceback.print_exc()", _ESCRITURA.format(forma="traceback.print_exc", ruta=WEB)),
    _k5(113, "traceback.print_exception(x)", _ESCRITURA.format(forma="traceback.print_exception", ruta=WEB)),
    _k5(114, "traceback.print_stack()", _ESCRITURA.format(forma="traceback.print_stack", ruta=WEB)),
    _k5(115, "import logging", _ESCRITURA.format(forma="import logging", ruta=WEB)),
    _k5(116, 'logging.warning("x")', _ESCRITURA.format(forma="logging", ruta=WEB)),
    _k5(117, "e = Parada(r.out)\n    raise e", f"raise de una excepcion ya construida: {WEB}"),
    # Q3: los huecos de cobertura de K5a, uno por posición, clave, rama y prefijo.
    _k5(118, 'sinc(f"x {r.err}")', _K5A.format(forma="err", ruta=WEB)),
    _k5(119, 'falla(f"x {r.err}")', _K5A.format(forma="err", ruta=WEB)),
    _k5(120, 'pasa(True, texto=f"x {r.out}")', _K5A.format(forma="out", ruta=WEB)),
    _k5(121, 'negativo(nombre=f"x {r.out}", cond=True, control_ok=True)', _K5A.format(forma="out", ruta=WEB)),
    _k5(122, 'caso(True, f"x {r.out}")', _K5A.format(forma="out", ruta=EJECUTAR_CI), ruta=EJECUTAR_CI),
    _k5(123, 'negativo("n", r, f"x {r.err}", True)', _K5A.format(forma="err", ruta=ESQUEMA), ruta=ESQUEMA),
    _k5(124, 'negativo("n", r, "t", True, f"x {r.err}")', _K5A.format(forma="err", ruta=ESQUEMA), ruta=ESQUEMA),
    _k5(125, 'p(("PASA  " if x else "FALLA ") + f"{r.out!r}")', _K5A.format(forma="out", ruta=WEB)),
    _k5(126, 'p(f"SIN CONCLUSION {r.out!r}")', _K5A.format(forma="out", ruta=WEB)),
    _k5(127, 'p(f"=== {r.out!r}")', _K5A.format(forma="out", ruta=WEB)),
    _k5(128, 'p(f"RESULTADO GLOBAL: {r.out!r}")', _K5A.format(forma="out", ruta=WEB)),
    _k5(129, 'p(f"ERROR INESPERADO: {r.out!r}")', _K5A.format(forma="out", ruta=WEB)),
    # Pasada mínima de la oleada 0: alias de los módulos que escriben,
    # getattr y salidas indirectas (exit, quit, warnings y assert con mensaje),
    # una forma por mutante.
    _k5(130, 'sys.__stdout__.write("x")', _ESCRITURA.format(forma="sys.__stdout__", ruta=WEB)),
    _k5(131, "from sys import stdout", _ESCRITURA.format(forma="from sys import stdout", ruta=WEB)),
    _k5(132, 'import sys as s\n    s.stdout.write("x")', _ESCRITURA.format(forma="import sys as s", ruta=WEB)),
    _k5(133, "s = sys", _ESCRITURA.format(forma="sys sin atributo (alias)", ruta=WEB)),
    _k5(134, 'getattr(sys, "stdout")', _ESCRITURA.format(forma="getattr(sys, 'stdout')", ruta=WEB)),
    _k5(135, "getattr(sys, x)", _ESCRITURA.format(forma="getattr(sys, no constante)", ruta=WEB)),
    _k5(136, "sys.exit(r.out)", _ESCRITURA.format(forma="sys.exit con argumento no entero", ruta=WEB)),
    _k5(137, "salir = sys.exit", _ESCRITURA.format(forma="sys.exit sin llamar (alias)", ruta=WEB)),
    _k5(138, "exit(r.out)", _ESCRITURA.format(forma="exit", ruta=WEB)),
    _k5(139, "quit(r.out)", _ESCRITURA.format(forma="quit", ruta=WEB)),
    _k5(140, "builtins.exit(r.out)", _ESCRITURA.format(forma="builtins.exit", ruta=WEB)),
    _k5(141, 'getattr(sys, "exit")(r.out)', _ESCRITURA.format(forma="getattr(sys, 'exit')", ruta=WEB)),
    _k5(142, '__builtins__.print("x")', _ESCRITURA.format(forma="__builtins__", ruta=WEB)),
    _k5(143, "import warnings", _ESCRITURA.format(forma="import warnings", ruta=WEB)),
    _k5(144, 'warnings.warn("x")', _ESCRITURA.format(forma="warnings", ruta=WEB)),
    _k5(145, "assert x, r.out", _ESCRITURA.format(forma="assert con mensaje", ruta=WEB)),
    _k5(146, 'assert x, "x"', _ESCRITURA.format(forma="assert con mensaje", ruta=WEB)),
    # sys.exit(main(...)) solo vale si main devuelve enteros: un return que no
    # lo es en el main de ejecutar_ci hace que su sys.exit dé motivo.
    (147, en_fichero(EJECUTAR_CI, "    return 0 if ok else 1\n", "    return 0 if ok else str(ok)\n"),
     _ESCRITURA.format(forma="sys.exit con argumento no entero", ruta=EJECUTAR_CI)),
    # 2.ª vuelta, Q1: el IfExp con una rama no entera en la llamada misma.
    _k5(148, "sys.exit(r.out if x else 0)", _ESCRITURA.format(forma="sys.exit con argumento no entero", ruta=WEB)),
    # S1: otra ligadura de main en ejecutar_ci (decorador, reasignación,
    # lambda, def dentro de un if e import) hace que su sys.exit(main(...))
    # dé motivo, aunque el def main siga devolviendo enteros.
    *[(149 + i, en_fichero(EJECUTAR_CI, original, mutado),
       _ESCRITURA.format(forma="sys.exit con argumento no entero", ruta=EJECUTAR_CI))
      for i, (original, mutado) in enumerate((
          ("\ndef main(argv):\n", "\n@decorar\ndef main(argv):\n"),
          (FIN_EJECUTAR_CI, "\nmain = str\n" + FIN_EJECUTAR_CI),
          (FIN_EJECUTAR_CI, '\nmain = lambda argv: "x"\n' + FIN_EJECUTAR_CI),
          (FIN_EJECUTAR_CI, '\nif True:\n    def main(argv):\n        return "x"\n' + FIN_EJECUTAR_CI),
          (FIN_EJECUTAR_CI, "\nfrom json import dumps as main\n" + FIN_EJECUTAR_CI)))],
    # S2: atributos de sys fuera de la lista blanca, __import__ e input.
    _k5(154, 'sys.modules["sys"].stdout.write("x")', _ESCRITURA.format(forma="sys.modules fuera de la lista blanca",
                                                                       ruta=WEB)),
    _k5(155, 'sys.__dict__["stdout"].write("x")', _ESCRITURA.format(forma="sys.__dict__ fuera de la lista blanca",
                                                                     ruta=WEB)),
    _k5(156, "sys.excepthook = x", _ESCRITURA.format(forma="sys.excepthook fuera de la lista blanca", ruta=WEB)),
    _k5(157, '__import__("sys")', _ESCRITURA.format(forma="__import__", ruta=WEB)),
    _k5(158, 'input("x")', _ESCRITURA.format(forma="input", ruta=WEB)),
    # Vuelta final: vías dinámicas (159-169) y una por rama de _liga_main
    # (170-177), todas en ejecutar_ci justo antes del arranque final.
    *[(159 + i, en_fichero(EJECUTAR_CI, FIN_EJECUTAR_CI, "\n" + codigo + "\n" + FIN_EJECUTAR_CI),
       _ESCRITURA.format(forma="sys.exit con argumento no entero", ruta=EJECUTAR_CI))
      for i, codigo in enumerate((
          'globals()["main"] = str',
          'locals()["main"] = str',
          'vars()["main"] = str',
          'ns = {}\nexec("x", ns)',
          'exec("x")',
          'eval("x")',
          "import __main__",
          'setattr(x, "main", str)',
          'delattr(x, "main")',
          'importlib.import_module("__main__").main = str',
          'y = "__main__"',
          "def f(main):\n    pass",
          "def f():\n    global main",
          "def f():\n    def g():\n        nonlocal main",
          "try:\n    pass\nexcept ValueError as main:\n    pass",
          "match x:\n    case main:\n        pass",
          "for main in []:\n    pass",
          "(main := str)",
          "del main"))],
    # La última línea de este fichero, devuelta a sys.exit(main()): como
    # verificar_ci usa exec, su main no vale y tiene que dar motivo. El
    # original va partido para que no aparezca dos veces en el fichero.
    (178, en_fichero(VERIFICAR_CI, "    sys.exit(0 if main() == 0 " + "else 1)\n", "    sys.exit(main())\n"),
     _ESCRITURA.format(forma="sys.exit con argumento no entero", ruta=VERIFICAR_CI)),
    # Ramas que faltaban, cada una sin la constante "__main__" para que salte
    # solo su regla: import_module como atributo y como nombre, vars sin
    # llamar, from __main__, class main, async def main, MatchStar y
    # MatchMapping.
    *[(179 + i, en_fichero(EJECUTAR_CI, FIN_EJECUTAR_CI, "\n" + codigo + "\n" + FIN_EJECUTAR_CI),
       _ESCRITURA.format(forma="sys.exit con argumento no entero", ruta=EJECUTAR_CI))
      for i, codigo in enumerate((
          "importlib.import_module(x).main = str",
          "from importlib import import_module\nimport_module(x)",
          "v = vars",
          "from __main__ import x",
          "class main:\n    pass",
          "async def main():\n    pass",
          "match x:\n    case [*main]:\n        pass",
          "match x:\n    case {**main}:\n        pass"))],
    # Oleada 1, C5 (§5), con los oráculos de la oleada 1b (§2.5): el RUN chmod
    # literal tras los COPY del contexto.
    # Oleada 1b (§2.5): 187 y 188 cambian de oráculo frente a la v6; las
    # líneas son las del COPY en cada Dockerfile (48 y 123).
    (187, en_fichero(DOCKERFILE, COPY_API + RUN_API, COPY_API), "C5 sin RUN chmod literal tras el COPY: Dockerfile:48"),
    (188, en_fichero(PROXY_DOCKERFILE, "\nCOPY Caddyfile ", "\nCOPY --chmod=a=r,u+w,a+X Caddyfile "),
     "C5 COPY de la tabla con --chmod: proxy/Dockerfile:123"),
    (189, nuevo_al_final(PROXY_DOCKERFILE, "COPY extra /x/\n"),
     "C5 COPY del contexto fuera de la tabla: proxy/Dockerfile"),
    # Oleada 1, de ejecución (MUTANTES_EJECUCION): el motivo es una línea de la
    # autoprueba de la copia mutada. 190 (S2): detector_forma devuelve el texto
    # que casó; la guarda lo publica como "fuera del conjunto" (lo comprueba
    # además guarda_publicada) y la autoprueba ve que el literal difiere. Si la
    # guarda se quitara, el literal seguiría difiriendo y el motivo saldría
    # igual. 191: lineas_ruff publica la ruta con el código.
    (190, en_fichero(EJECUTAR_CI, '            return "base64url de 43 o mas"\n', "            return m.group()\n"),
     "FALLA filtro: un token sintetico da la linea literal (forma: base64url de 43 o mas, linea 1)"),
    (191, en_fichero(EJECUTAR_CI, "clave = m.group(4) if", "clave = m.group(0) if"),
     "FALLA ruff: dos lineas EXE001 dan FALLA ruff: EXE001 x2, sin la ruta"),
    # Plan v6 §5: sin el job c5, C5 no se mide en el CI.
    (192, sin_job("c5"), "job ausente: c5"),
    # La llamada al control sigue, pero su resultado se ignora: la regla débil
    # de "la llamada existe" daría 0 motivos.
    (193, en_fichero(EJECUTAR_CI, "    if not control_c5(temporal):\n",
                     "    control_c5(temporal)\n    if not bool(temporal):\n"),
     "C5 sin control positivo en suborden_c5"),
    (194, en_fichero(DOCKERFILE, "# Imagen de la API de Canario.\n",
                     "# syntax=docker/dockerfile:1\n# Imagen de la API de Canario.\n"), "C5 con # syntax=: Dockerfile"),
    # Un COPY de la tabla repetido: la cuenta exacta de vistos.
    (195, nuevo_al_final(DOCKERFILE, COPY_API), "C5 COPY de la tabla ausente o duplicado: Dockerfile: app/ /srv/app/"),
    # Oleada 1b (§2.5): el RUN con otro modo, la orden del control distinta y
    # el control sobre otra base. 133 es la línea del COPY de estatico/.
    (196, en_fichero(PROXY_DOCKERFILE, "find /srv/estatico -type f -exec chmod 0644",
                     "find /srv/estatico -type f -exec chmod 0666"),
     "C5 sin RUN chmod literal tras el COPY: proxy/Dockerfile:133"),
    (197, en_fichero(EJECUTAR_CI, "find DESTINO -type f -exec chmod 0644 {} +\"\n",
                     "find DESTINO -type f -exec chmod 0640 {} +\"\n"),
     "C5 control con una orden distinta de la de los Dockerfile"),
    (198, en_fichero(EJECUTAR_CI, BASE_PROXY_CONTROL, BASE_PROXY_CONTROL.replace(BASE_CADDY, BASE_PYTHON)),
     "C5 control sobre una base distinta de la imagen: proxy"),
    # Oleada 1b (§5.3): el up de inyeccion sin servicios y con una opción
    # desconocida. 869 es la línea del up tras el commit 4b: era la 870 tras el
    # commit 3 y 4b quita el shebang de la línea 1 (EXE001).
    (199, en_fichero(INYECCION, UP_INYECCION, 'dc("up", "-d", "--build", "--wait")'),
     "up sin lista de servicios: tests/security/verificar_inyeccion.py:869"),
    (200, en_fichero(INYECCION, UP_INYECCION, UP_INYECCION.replace('"--wait", ', '"--wait", "--scale", "api=2", ')),
     "up con una opcion desconocida: tests/security/verificar_inyeccion.py:869: --scale"),
    # Plan C-ruff v2, §5 (y K3 de la v2.1): ruff en una sola invocación sobre
    # app, tests y scripts, sin exclusiones. Los mutantes 201 a 206 de la
    # oleada 1c (las dos invocaciones de la deuda) se retiraron con la deuda;
    # sus números se reutilizan porque la lista tiene que ser 1..N contigua
    # (bateria) y siguen en MUTANTES_K5, con el mismo control. 201, sin
    # scripts; 202 y 203, una exclusión reintroducida (--extend-exclude y
    # --exclude): cualquier otra opción con "-" hace que la invocación no se
    # reconozca, así que su motivo es ese y no uno de rutas; 204, una segunda
    # invocación; 205, una ruta de más; 206, otro ruff.toml montado encima
    # del del proyecto (un --mount de más delante de la imagen).
    (201, en_fichero(EJECUTAR_CI, '"app", "tests", "scripts"], timeout=600)', '"app", "tests"], timeout=600)'),
     "ruff con un hueco: scripts"),
    (202, en_fichero(EJECUTAR_CI, '"app", "tests", "scripts"], timeout=600)',
                     '"--extend-exclude", "tests/estres", "app", "tests", "scripts"], timeout=600)'),
     "ruff con una invocacion no reconocida"),
    (203, en_fichero(EJECUTAR_CI, '"app", "tests", "scripts"], timeout=600)',
                     '"--exclude", "tests/produccion", "app", "tests", "scripts"], timeout=600)'),
     "ruff con una invocacion no reconocida"),
    (204, en_fichero(EJECUTAR_CI, '    (temporal / "ruff.salida").write_text(salida, encoding="utf-8")\n',
                     '    (temporal / "ruff.salida").write_text(salida, encoding="utf-8")\n'
                     '    codigo_2, salida_2 = ejecutar([*montajes, "-w", "/io", IMAGEN_RUFF, "check", "--no-cache", '
                     '"--output-format", "concise", "app", "tests", "scripts"], timeout=600)\n'),
     "ruff con 2 invocaciones, se espera 1"),
    (205, en_fichero(EJECUTAR_CI, '"app", "tests", "scripts"], timeout=600)',
                     '"app", "tests", "scripts", "docs"], timeout=600)'),
     "ruff con otra ruta: docs"),
    (206, en_fichero(EJECUTAR_CI, 'ejecutar([*montajes, "-w", "/io", IMAGEN_RUFF,',
                     'ejecutar([*montajes, "--mount", "type=bind,src=/tmp/otro.toml,dst=/io/ruff.toml,readonly", '
                     '"-w", "/io", IMAGEN_RUFF,'),
     "ruff con una invocacion no reconocida"),
    # Plan v3.1, §3.1 (C2a, S3): la forma cerrada de las líneas MEDIDA, medida
    # con la autoprueba de la copia mutada. 207, MEDIDA con texto libre (sin la
    # comprobación de forma); 208, sin fullmatch (basta un comienzo válido);
    # 209, sin detectores (una MEDIDA con forma cerrada no pasa por ellos).
    (207, en_fichero(EJECUTAR_CI, "        if linea.startswith(PREFIJO_MEDIDA) and not medida_cerrada(linea):\n",
                     "        if False:\n"),
     "FALLA medida: una MEDIDA con texto libre da la linea del filtro"),
    (208, en_fichero(EJECUTAR_CI, "    return PATRON_MEDIDA.fullmatch(linea) is not None\n",
                     "    return PATRON_MEDIDA.match(linea) is not None\n"),
     "FALLA medida: una MEDIDA valida seguida de texto libre da la linea del filtro (fullmatch)"),
    (209, en_fichero(EJECUTAR_CI, "        if detector_exacto(linea, formas):\n",
                     "        if linea.startswith(PREFIJO_MEDIDA) and medida_cerrada(linea):\n"
                     "            continue\n"
                     "        if detector_exacto(linea, formas):\n"),
     "FALLA medida: una MEDIDA con forma cerrada y un secreto con forma de numero la para el detector exacto"),
    # Condiciones de seguridad y QA sobre C2a. 210 y 211 (A), un nombre y una
    # clave fuera de las listas en una batería; 212, la copia de una batería
    # distinta de la de referencia; 213, una MEDIDA impresa sin
    # publicar_medida. De ejecución: 214, el intervalo al 90 % en vez de al
    # 95 % (con n = 40 el rango pasa de 14 a 15); 215 (S2), publicar_medida
    # sin saltar los no finitos; 216 (S1), el número sin cota.
    (210, en_fichero(REGISTRO, 'publicar_medida("registro_d_sin_bd",', 'publicar_medida("registro_d_sinbd",'),
     "MEDIDA con un nombre fuera de NOMBRES_MEDIDA: tests/security/verificar_registro.py: registro_d_sinbd"),
    (211, en_fichero(PERSONAL, '"ocupante_1": ms_de', '"ocupante_uno": ms_de'),
     "MEDIDA con una clave fuera de CLAVES_MEDIDA: tests/security/verificar_personal.py: ocupante_uno"),
    # C2b retiró intervalo_mediana de verificar_registro.py; el 212 sigue
    # vigilando la copia de registro, ahora la de intervalo_mediana_99.
    (212, en_fichero(REGISTRO, "        if acumulada * 200 > 2 ** n:\n", "        if acumulada * 40 > 2 ** n:\n"),
     "MEDIDA con una copia distinta de ejecutar_ci.py: intervalo_mediana_99: tests/security/verificar_registro.py"),
    (213, nuevo_al_final(PERSONAL, '\n\ndef _mutante_medida(x):\n    p(f"MEDIDA personal_n_pruebas n={x}")\n'),
     "MEDIDA fuera de publicar_medida: tests/security/verificar_personal.py"),
    (214, en_fichero(EJECUTAR_CI, "        if acumulada * 40 > 2 ** n:\n", "        if acumulada * 20 > 2 ** n:\n"),
     "FALLA medida: intervalo de la mediana con n = 40 es (14, 27)"),
    (215, en_fichero(EJECUTAR_CI, "        elif isinstance(valor, float) and not math.isfinite(valor):\n"
                                  '            p(f"   MEDIDA {nombre}: sin {clave} (valor no finito)")\n', ""),
     "FALLA medida: publicar_medida salta inf, nan y None y los anota en lineas sangradas"),
    (216, en_fichero(EJECUTAR_CI, 'NUMERO_MEDIDA = r"[+-]?[0-9]{1,7}(?:\\.[0-9]{1,3})?"',
                     'NUMERO_MEDIDA = r"[+-]?[0-9]+(?:\\.[0-9]+)?"'),
     "FALLA medida: una MEDIDA con 8 cifras enteras da la linea del filtro"),
    # Plan v3.1, §3.3 (C3), gitleaks. 217, una huella global (3 campos) sobre
    # un fichero sin sha256; 218, una entrada mal formada; 219, una línea de
    # más, bien formada; 220, .gitleaksignore dentro de la copia de
    # candidatos; 221, la orden sin --gitleaks-ignore-path; 222, un allowlist
    # por ruta (un .gitleaks.toml en el árbol, que gitleaks dir cargaría como
    # configuración); 223, la huella del modo dir sin el prefijo /c/ (global
    # también en el modo git). 224 y 225 (3.ª vuelta de seguridad), la l.330
    # de informe-pruebas distinta del literal o desplazada una línea.
    (217, en_fichero(IGNORE_GITLEAKS, "/c/docs/informe-pruebas.md:generic-api-key:330\n",
                     "/c/docs/informe-pruebas.md:generic-api-key:330\n"
                     "/c/tests/security/verificar_copias.py:generic-api-key:1307\n"),
     (f"{IGNORE_GITLEAKS} con una huella global sobre un fichero sin sha256 ni linea literal: "
      "tests/security/verificar_copias.py")),
    (218, nuevo_al_final(IGNORE_GITLEAKS, "docs/informe-pruebas.md:330\n"),
     f"{IGNORE_GITLEAKS} con una entrada mal formada (ni 3 ni 4 campos): linea 38"),
    (219, nuevo_al_final(IGNORE_GITLEAKS, "4ce49e0589768bbcaa29124a2157f29602be2a83:"
                                          "tests/security/verificar_copias.py:generic-api-key:1173\n"),
     f"{IGNORE_GITLEAKS} distinto de la lista literal"),
    (220, en_fichero(ESCANEOS, 'FUERA_DE_LA_COPIA = (".gitleaksignore", ".gitleaks.toml")',
                     'FUERA_DE_LA_COPIA = (".gitleaks.toml",)'),
     f"la copia de candidatos de b) no excluye .gitleaksignore: {ESCANEOS}"),
    (221, en_fichero(ESCANEOS, RETORNO_IGNORE, "    return montaje(fichero, RUTA_IGNORE_CONTENEDOR), []\n"),
     f"gitleaks sin --gitleaks-ignore-path en la orden: {ESCANEOS}"),
    (222, nuevo_fichero(CONFIG_GITLEAKS, b'[extend]\nuseDefault = true\n\n[allowlist]\npaths = ["docs/"]\n'),
     f"gitleaks con configuracion propia en el arbol (allowlist): {CONFIG_GITLEAKS}"),
    (223, en_fichero(IGNORE_GITLEAKS, "/c/docs/informe-pruebas.md:generic-api-key:330\n",
                     "docs/informe-pruebas.md:generic-api-key:330\n"),
     f"{IGNORE_GITLEAKS} con una huella del modo dir sin el prefijo /c/: docs/informe-pruebas.md"),
    (224, en_fichero(INFORME, "     repeticion 1: imagenes de referencia, ",
                     "     repeticion 1: imagenes de referencia ; "),
     f"{INFORME}:330 distinta de la linea literal de su huella"),
    (225, en_fichero(INFORME, "La referencia de la repetición 1 (línea 16) es:\n",
                     "La referencia de la repetición 1 (línea 16) es:\n\n"),
     f"{INFORME}:330 distinta de la linea literal de su huella"),
    # Condiciones de seguridad y QA sobre C3. 226 y 227, una orden sin
    # --ignore-gitleaks-allow (git y dir); 228 y 229, una orden sin *opciones
    # (con USO_IGNORE solo, quitarlo de una sobrevivía); 230, la copia de
    # candidatos reales con un bucle propio en vez de copiar_candidatos.
    (226, en_fichero(ESCANEOS, '"/repo", "--redact", "--no-banner", "--ignore-gitleaks-allow",',
                     '"/repo", "--redact", "--no-banner",'),
     "gitleaks sin --ignore-gitleaks-allow en la orden: gitleaks_git"),
    (227, en_fichero(ESCANEOS, '[modo, origen, "--redact", "--no-banner", "--ignore-gitleaks-allow",',
                     '[modo, origen, "--redact", "--no-banner",'),
     "gitleaks sin --ignore-gitleaks-allow en la orden: gitleaks"),
    (228, en_fichero(ESCANEOS, 'f"/out/{informe}", *opciones]\n', 'f"/out/{informe}"]\n'),
     "gitleaks sin *opciones en la orden: gitleaks_git"),
    (229, en_fichero(ESCANEOS, 'f"/out/{informe}", *opciones],', 'f"/out/{informe}"],'),
     "gitleaks sin *opciones en la orden: gitleaks"),
    (230, en_fichero(ESCANEOS, '    copiados = copiar_candidatos(RAIZ, r.out.split("\\0"), candidatos)\n',
                     '    copiados = []\n'
                     '    for ruta in r.out.split("\\0"):\n'
                     '        if ruta and not ruta.startswith("secrets/") and (RAIZ / ruta).is_file():\n'
                     '            (candidatos / ruta).parent.mkdir(parents=True, exist_ok=True)\n'
                     '            shutil.copyfile(RAIZ / ruta, candidatos / ruta)\n'
                     '            copiados.append(ruta)\n'),
     f"la copia de candidatos de b) no usa copiar_candidatos: {ESCANEOS}"),
    # Plan de dependencias v3, §3 (C5, commit 1), auditoría de dependencias.
    # 231, auditar_dependencias.py lanzado en un run sin ejecutar_ci.py (sin
    # filtro); 232, su primera llamada a fijar_modos comentada (C1); 233,
    # suborden_auditoria sin el modo hostil.
    (231, _run_ruff("python3 tests/security/auditar_dependencias.py pip"),
     "auditoria sin filtro: auditar_dependencias.py"),
    (232, c1(AUDITAR, "menos"), "C1 ausente o duplicado: auditoria"),
    (233, en_fichero(EJECUTAR_CI, '    modo_hostil(RAIZ, temporal)\n    p(f"=== {nombre} [UTC {hora_utc()}]")\n',
                     '    p(f"=== {nombre} [UTC {hora_utc()}]")\n'),
     "modo hostil ausente: suborden_auditoria"),
    # Condiciones de seguridad y QA sobre el commit 1. 234 y 235 se miden con
    # la autoprueba de la copia mutada de auditar_dependencias.py
    # (MUTANTES_AUDITORIA): 234, pip-audit con un aviso deja de dar FALLA; 235,
    # npm audit ignora los avisos low. 236 y 237, literales_dependencias.py con
    # un valor calculado o con un import.
    (234, en_fichero(AUDITAR, "    if avisos:\n        afectadas", "    if avisos and False:\n        afectadas"),
     "FALLA a) control: pip-audit con un aviso da FALLA con su identificador en una linea sangrada"),
    (235, en_fichero(AUDITAR, '    if avisos is None:\n        return "SIN CONCLUSION", "informe de npm audit con una forma '
                              'desconocida", []\n',
                     '    if avisos is None:\n        return "SIN CONCLUSION", "informe de npm audit con una forma '
                     'desconocida", []\n    avisos = {k: v for k, v in avisos.items() if v["severity"] != "low"}\n'),
     "FALLA a) un aviso low con arreglo da FALLA (ninguna severidad se ignora)"),
    (236, nuevo_al_final(LITERALES, "\nDIAS_ESPERA = int('14')\n"),
     f"{LITERALES} con algo distinto de una constante literal: DIAS_ESPERA"),
    (237, nuevo_al_final(LITERALES, "\nimport os\n"),
     f"{LITERALES} con algo distinto de una constante literal: Import"),
    # Plan C5.3 v4.1, §2 y §4 (C5.3a), plazo global de la auditoría. 238, el
    # plazo cambiado (estático). 239 a 246 se miden con la autoprueba de la
    # copia mutada de auditar_dependencias.py (MUTANTES_AUDITORIA): 239 y 240,
    # npm audit con fix o sin --read-only rompen el argv literal de
    # npm_control; 241, sin --network none en npm_version; 242, npm_control
    # con timeout 6000; 243, ejecutar sin el min() con lo que queda; 244,
    # ejecutar sin la guarda del plazo agotado; 245, metadatos_registro sin
    # mirar el reloj entre trozos; 246, la limpieza con el plazo principal.
    (238, en_fichero(AUDITAR, "\nPLAZO = 1200\n", "\nPLAZO = 12000\n"), "plazo distinto del literal: PLAZO"),
    (239, en_fichero(AUDITAR, "list(ORDEN_NPM_AUDIT)", '[*ORDEN_NPM_AUDIT, "fix"]'),
     "FALLA a) R6: npm_audit lanza el argv literal completo de npm_control"),
    (240, en_fichero(AUDITAR, 'f"{PROYECTO}_{nombre}", "--read-only", ', 'f"{PROYECTO}_{nombre}", '),
     "FALLA a) R6: npm_audit lanza el argv literal completo de npm_control"),
    (241, en_fichero(AUDITAR, "    if not red:\n", "    if False:\n"),
     "FALLA a) R6: npm_version lanza el argv literal completo, con --network none, y timeout 120"),
    (242, en_fichero(AUDITAR, "red=True, timeout=600, montajes=", "red=True, timeout=6000, montajes="),
     "FALLA a) R6: npm_audit lanza npm_control con timeout 600"),
    (243, en_fichero(AUDITAR, "    timeout = min(timeout, restante)\n", "    timeout = timeout\n"),
     "FALLA a) plazo: con 30 s restantes el subprocess.run falso recibe timeout 30"),
    (244, en_fichero(AUDITAR, '    restante = plazo.restante()\n    if restante <= 0:\n        raise PlazoAgotado("plazo agotado")\n',
                     "    restante = plazo.restante()\n"),
     "FALLA a) plazo agotado: ninguna llamada y la linea literal SIN CONCLUSION npm: plazo agotado"),
    (245, en_fichero(AUDITAR, '                    if plazo.restante() <= 0:\n'
                              '                        raise PlazoAgotado("plazo agotado")\n', ""),
     "FALLA a) plazo: un goteo en metadatos_registro da la linea literal SIN CONCLUSION npm: plazo agotado"),
    (246, en_fichero(AUDITAR, "        limpieza = Plazo(PLAZO_LIMPIEZA)\n", "        limpieza = plazo\n"),
     "FALLA a) plazo: con el plazo principal agotado la limpieza lanza sus 5 docker rm"),
    # Plan C5.3 v4.1, §3 y §4 (C5.3b), los jobs pip_audit y npm_audit y lo que
    # llega a ejecutarse en ellos, todos estáticos: 247, R con pip_audit y
    # npm_audit cambiados de orden; 248, la orden de pip en el job npm_audit;
    # 249 y 250, otro registro de npm o uno que no viene de
    # literales_dependencias.py (R2); 251 y 252, pip-audit sin
    # --require-hashes o sin --disable-pip (R3); 253, un fichero de pip
    # quitado (R4); 254 y 255, el guion sin --only-binary :all: al instalar o
    # sin las opciones al auditar (R5); 256, una segunda asignación de las
    # opciones; 257 y 258, las opciones fuera de orden.json o leídas fuera de
    # seccion_pip; 259, un alias de la orden de npm fuera de npm_audit; 260,
    # otros argumentos en la llamada de pip; 261, seccion_npm sin auditar el
    # lock real (R6).
    (247, en_job("veredicto", "${{ needs.pip_audit.result }},${{ needs.npm_audit.result }}",
                 "${{ needs.npm_audit.result }},${{ needs.pip_audit.result }}"),
     "veredicto: R distinta del literal"),
    (248, en_job("npm_audit", "ejecutar_ci.py auditoria npm\n", "ejecutar_ci.py auditoria pip\n"),
     "ordenes distintas del literal en npm_audit"),
    (249, en_fichero(LITERALES, 'REGISTRO_NPM = "https://registry.npmjs.org/"\n',
                     'REGISTRO_NPM = "https://registry.npmjs.org.ejemplo.com/"\n'),
     f"REGISTRO_NPM distinto del literal: {LITERALES}"),
    (250, en_fichero(AUDITAR, "REGISTRO_NPM = _literales.REGISTRO_NPM\n", 'REGISTRO_NPM = "https://registry.npmjs.org/"\n'),
     f"REGISTRO_NPM no viene de literales_dependencias.py: {AUDITAR}"),
    (251, en_fichero(AUDITAR, 'OPCIONES_PIP_AUDIT = ("--require-hashes", "--disable-pip", ',
                     'OPCIONES_PIP_AUDIT = ("--disable-pip", '),
     f"OPCIONES_PIP_AUDIT distinta del literal: {AUDITAR}"),
    (252, en_fichero(AUDITAR, 'OPCIONES_PIP_AUDIT = ("--require-hashes", "--disable-pip", ',
                     'OPCIONES_PIP_AUDIT = ("--require-hashes", '),
     f"OPCIONES_PIP_AUDIT distinta del literal: {AUDITAR}"),
    (253, en_fichero(AUDITAR, '    ("tests/funcionales/requisitos.txt", "/repo/requisitos_funcionales.txt", "pytest"),\n',
                     ""),
     f"FICHEROS_PIP distinta del literal: {AUDITAR}"),
    (254, en_fichero(AUDITAR, '"--require-hashes", "--only-binary", ":all:", "-r", orden["instalar"]]',
                     '"--require-hashes", "-r", orden["instalar"]]'),
     "GUION_PIP sin la orden literal de instalar"),
    (255, en_fichero(AUDITAR, '"/tmp/v/bin/pip-audit", *orden["opciones"], "-r", ruta]',
                     '"/tmp/v/bin/pip-audit", "-r", ruta]'),
     "GUION_PIP sin la orden literal de auditar"),
    (256, en_fichero(AUDITAR, '"--progress-spinner", "off", "--format", "json")\n',
                     '"--progress-spinner", "off", "--format", "json")\nOPCIONES_PIP_AUDIT = ("--format", "json")\n'),
     "ausente o duplicada: OPCIONES_PIP_AUDIT"),
    (257, en_fichero(AUDITAR, '"opciones": list(OPCIONES_PIP_AUDIT),', '"opciones": [],'),
     "orden.json de pip sin list(OPCIONES_PIP_AUDIT)"),
    (258, en_fichero(AUDITAR, '    p("=== c) npm audit sobre spa/package-lock.json")\n',
                     '    p("=== c) npm audit sobre spa/package-lock.json")\n    opciones = list(OPCIONES_PIP_AUDIT)\n'),
     "OPCIONES_PIP_AUDIT leida fuera de seccion_pip"),
    (259, en_fichero(AUDITAR, '    p("=== c) npm audit sobre spa/package-lock.json")\n',
                     '    p("=== c) npm audit sobre spa/package-lock.json")\n    o = ORDEN_NPM_AUDIT\n'),
     "ORDEN_NPM_AUDIT leida fuera de npm_audit"),
    (260, en_fichero(AUDITAR, '["python", "/trabajo/guion.py"]', '["python", "/trabajo/guion.py", "--otro"]'),
     "llamada de pip distinta del literal"),
    (261, en_fichero(AUDITAR, '    r = npm_audit("npm_real", real_dir, plazo)\n', '    r = R(1, "", "")\n'),
     "seccion_npm no llama 2 veces a npm_audit"),
    # Plan C5.4 v2.1, §2 y §4, PENDIENTE en las líneas publicables, todos de
    # K5 o de su filtro: 262, la salida de una orden en el texto de
    # pendiente() (K5a con la entrada nueva de la tabla); 263, de ejecución,
    # filtrar deja fuera las líneas PENDIENTE sin tocar la tupla (rompe el caso
    # de la autoprueba con la lista publicada exacta); 264, "PENDIENTE " quitado
    # de la tupla de ejecutar_ci.py (SIN CONCLUSION de la regla de
    # sincronización de los prefijos, que hasta ahora no cubría ningún
    # mutante); 265, la firma de pendiente() cambiada (SIN CONCLUSION: la
    # posición de la tabla ya no vale).
    _k5(262, 'pendiente("x " + r.err)', _K5A.format(forma="err", ruta=ESCANEOS), ruta=ESCANEOS),
    (263, en_fichero(EJECUTAR_CI, "        elif linea.startswith(PREFIJOS_PUBLICABLES):\n",
                     "        elif linea.startswith(PREFIJOS_PUBLICABLES) and not linea.startswith(\"PENDIENTE\"):\n"),
     "FALLA filtro: la salida con PENDIENTE publica exactamente sus dos lineas"),
    (264, en_fichero(EJECUTAR_CI, '"PENDIENTE ", "PENDIENTES (")\n', '"PENDIENTES (")\n'),
     "prefijos del filtro distintos de los de K5"),
    (265, en_fichero(ESCANEOS, "def pendiente(texto):\n", "def pendiente(prefijo, texto):\n"),
     f"firma distinta de la tabla K5: {ESCANEOS}"),
    # Plan C-ruff v2, §5, regla (d): el shebang que quitó bc7651e, vuelto a
    # poner en la línea 1 de b1_causa_p6.py. Estático y fuera de MUTANTES_K5:
    # depende solo del control general (los ficheros reales no dan ningún
    # motivo, y entre ellos ninguno de la regla (d)).
    (266, en_fichero(B1_CAUSA_P6, '"""B1 del bloque 1: causa de las 2 aceptadas (404) ambiguas de A en P6.\n',
                     '#!/usr/bin/env python3\n'
                     '"""B1 del bloque 1: causa de las 2 aceptadas (404) ambiguas de A en P6.\n'),
     "shebang en la linea 1: tests/produccion/b1_causa_p6.py"),
    # Plan C-ruff v2.1, commit 3, reglas (a), (b) y (c) del §5 de la v2.
    # Estáticos y fuera de MUTANTES_K5: cada uno depende solo del control
    # general, y en concreto del control positivo de su propia regla sobre
    # los ficheros reales (que no dan ningún motivo de esa regla). 267, regla
    # (a): una exclusión en ruff.toml, el hueco que la invocación ya no
    # admite; 268, regla (b): un ruff.toml anidado en tests/estres, que ruff
    # usaría para esa carpeta en vez del de la raíz; 269, regla (c): la
    # exención de fichero de ruff en la línea 1 de b1_causa_p6.py ("\x23" es
    # la almohadilla, escrita así para que la forma no aparezca literal en
    # este fichero, que también revisan la regla (c) y ruff).
    (267, en_fichero(RUFF_TOML, "line-length = 120\n", 'line-length = 120\nextend-exclude = ["tests/estres"]\n'),
     "ruff.toml distinto de RUFF_TOML_ESPERADO"),
    (268, nuevo_fichero("tests/estres/ruff.toml", b'[lint]\nignore = ["ALL"]\n'),
     "configuracion de ruff anidada: tests/estres/ruff.toml"),
    (269, en_fichero(B1_CAUSA_P6, '"""B1 del bloque 1: causa de las 2 aceptadas (404) ambiguas de A en P6.\n',
                     '\x23 ruff: noqa\n"""B1 del bloque 1: causa de las 2 aceptadas (404) ambiguas de A en P6.\n'),
     "noqa de fichero en la linea 1: tests/produccion/b1_causa_p6.py"),
    # Plan diez v3.6, commit 1: la copia del detector de forma de verificar_spa
    # con la racha de base64url a 44 deja de ser la de ejecutar_ci.py.
    (270, en_fichero("tests/security/verificar_spa.py", 'PATRON_URLSAFE = re.compile(r"[A-Za-z0-9_-]{43,}")',
                     'PATRON_URLSAFE = re.compile(r"[A-Za-z0-9_-]{44,}")'),
     "copia del filtro distinta de ejecutar_ci.py: PATRON_URLSAFE: tests/security/verificar_spa.py"),
    # Plan diez v3.6, commit 2 (C2b, registro P1 y P2; con la errata de la
    # numeración, +1 sobre la tabla de la v3.6). Estáticos de forma del brazo
    # (271 a 273), de los literales sellados (274 a 279 y 284), de P1 (280),
    # del cupo (283 y 299), del control, el IC, la parada, TCP_NODELAY y el
    # control viejo (285 a 289) y de uso (300 y 301): dependen del control
    # general. 281, 282 y 290 a 296 son de ejecución (autoprueba de
    # ejecutar_ci.py) y 297 y 298, de la autoprueba de verificar_registro.py.
    (271, en_fichero(REGISTRO, "    parte1, parte2 = partir_mensaje(construir(pt))\n"
                               "    inicio = time.perf_counter()\n"
                               "    conexion.sock.sendall(parte1)\n"
                               "    time.sleep(espera / 1000)\n"
                               "    conexion.sock.sendall(parte2)\n",
                     "    inicio = time.perf_counter()\n"
                     '    conexion.putrequest(pt["metodo"], pt["ruta"])\n'
                     '    for clave, valor in pt.get("cabeceras", {}).items():\n'
                     "        conexion.putheader(clave, valor)\n"
                     "    conexion.endheaders()\n"
                     "    time.sleep(espera / 1000)\n"
                     "    conexion.send(cuerpo_de(pt))\n"),
     "registro P2: el brazo envia la linea en blanco antes de la espera"),
    (272, en_fichero(REGISTRO, "        nodelay = conexion.sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY)\n",
                     "        nodelay = 1\n"),
     "registro P2: una conexion medida no comprueba TCP_NODELAY con getsockopt"),
    (273, en_fichero(REGISTRO, "    conexion.sock.sendall(parte1)\n    time.sleep(espera / 1000)\n",
                     "    conexion.sock.sendall(parte1)\n"),
     "registro P2: el brazo no espera entre las dos partes"),
    (274, en_fichero(REGISTRO, "COTA_CONTROL_US = 2500\n", "COTA_CONTROL_US = 3000\n"),
     "registro P2: literal sellado distinto: COTA_CONTROL_US"),
    (275, en_fichero(REGISTRO, "SUELO_CONTROL_US = 1500\n", "SUELO_CONTROL_US = 1000\n"),
     "registro P2: literal sellado distinto: SUELO_CONTROL_US"),
    (276, en_fichero(REGISTRO, "BANDA_CAMINOS_US = 500\n", "BANDA_CAMINOS_US = 1000\n"),
     "registro P2: literal sellado distinto: BANDA_CAMINOS_US"),
    (277, en_fichero(REGISTRO, "MIRADAS = (40, 60, 80)\n", "MIRADAS = (20, 40, 60, 80)\n"),
     "registro P2: literal sellado distinto: MIRADAS"),
    (278, en_fichero(REGISTRO, "ANCHURA_PARADA_US = 200\n", "ANCHURA_PARADA_US = 300\n"),
     "registro P2: literal sellado distinto: ANCHURA_PARADA_US"),
    (279, en_fichero(REGISTRO, "    semilla = secrets.randbelow(10**7)\n    publicar_medida(",
                     "    semilla = secrets.randbelow(10**8)\n    publicar_medida("),
     "registro P2: la semilla no cabe en NUMERO_MEDIDA"),
    (280, en_fichero(REGISTRO, '        reanuda = dc("unpause", "postgres")\n', '        reanuda = R(0, "", "")\n'),
     "registro P1: docker pause sin unpause en finally"),
    (281, en_fichero(EJECUTAR_CI, '    if "estado" in respuesta:\n        return "responde"\n',
                     '    if "estado" in respuesta:\n        return "colgada"\n'),
     "FALLA colgada p: una respuesta 503 da responde, no colgada"),
    (282, en_fichero(EJECUTAR_CI, "    if not correo or activas != 0 or not recuentos:\n",
                     "    if not correo or not recuentos:\n"),
     "FALLA fin p: una consulta activa de canario-api da False"),
    (283, en_fichero(REGISTRO, "    comprobar_cupo_previo()\n    semilla", "    semilla"),
     "registro P2: sin la precondicion del cupo"),
    (284, en_fichero(REGISTRO, '"seccion_g": 6, "seccion_h": 10,', '"seccion_g": 6, "seccion_h": 9,'),
     "registro P2: literal sellado distinto: POR_SECCION"),
    (285, en_fichero(REGISTRO, '    control_brazo = veredicto_control(ic_us["control"], SUELO_CONTROL_US, '
                               'COTA_CONTROL_US) == "PASA" and nodelay_ok\n', "    control_brazo = nodelay_ok\n"),
     "registro P2: una linea de d) no depende del control del brazo"),
    (286, en_fichero(REGISTRO, "        ic_us = {comparacion: intervalo_mediana_99(difs[comparacion])",
                     "        ic_us = {comparacion: intervalo_mediana(difs[comparacion])"),
     "registro P2: un veredicto de d) no usa el IC del 99 %"),
    (287, en_fichero(REGISTRO, "decidir_parada([ic_us[c] for c in COMPARACIONES_D], ",
                     'decidir_parada([ic_us[c] for c in COMPARACIONES_D if c != "control"], '),
     "registro P2: la parada no mira el IC del control"),
    (288, en_fichero(REGISTRO, '    nodelay_ok = nodelay["conexiones"] > 0 '
                               'and nodelay["activas"] == nodelay["conexiones"]\n', "    nodelay_ok = True\n"),
     "registro P2: nodelay 0 no deja el control en SIN CONCLUSION"),
    (289, en_fichero(REGISTRO, "    nodelay_ok = nodelay[",
                     "    control_viejo = ic_us['verificacion'] >= CONTROL_TIEMPO_MS\n    nodelay_ok = nodelay["),
     "registro P2: vuelve el control viejo de la consulta a la base de datos"),
    (290, en_fichero(EJECUTAR_CI, "        if acumulada * 200 > 2 ** n:\n", "        if acumulada * 40 > 2 ** n:\n"),
     "FALLA medida: intervalo de la mediana al 99 % con n = 40 es (12, 29)"),
    (291, en_fichero(EJECUTAR_CI, "    if superior < tolerancia:\n", "    if superior <= tolerancia:\n"),
     "FALLA tiempos: camino menos 422 (800, 1000) us da SIN CONCLUSION"),
    (292, en_fichero(EJECUTAR_CI, "    if inferior >= suelo and superior <= cota:\n",
                     "    if inferior > suelo and superior <= cota:\n"),
     "FALLA tiempos: control (1500, 2000) us da PASA"),
    (293, en_fichero(EJECUTAR_CI, "    if inferior >= suelo and superior <= cota:\n", "    if inferior >= suelo:\n"),
     "FALLA tiempos: control (2001, 2501) us da SIN CONCLUSION"),
    (294, en_fichero(EJECUTAR_CI, "    if -banda < inferior and superior < banda:\n",
                     "    if -banda <= inferior and superior <= banda:\n"),
     "FALLA tiempos: entre caminos (-500, 100) us da SIN CONCLUSION"),
    (295, en_fichero(EJECUTAR_CI, "ic[1] - ic[0] < anchura_parada", "ic[1] - ic[0] <= anchura_parada"),
     "FALLA tiempos: una anchura de 200 us exacta sigue midiendo"),
    (296, en_fichero(EJECUTAR_CI, '    if n == miradas[-1]:\n        return "parar"\n',
                     '    if n == miradas[-1]:\n        return "maximo"\n'),
     "FALLA tiempos: a 80 muestras se decide con el IC"),
    (297, en_fichero(REGISTRO, "    return mensaje[:i + 2], mensaje[i + 2:]\n",
                     "    return mensaje[:i + 4], mensaje[i + 4:]\n"),
     "FALLA autoprueba: la primera parte del brazo no cierra las cabeceras"),
    (298, en_fichero(REGISTRO, 'HOST, PUERTO = "api", 8000\n', 'HOST, PUERTO = "api2", 8000\n'),
     "FALLA autoprueba: el brazo da los bytes literales del 422 y del registro"),
    (299, en_fichero(REGISTRO, '            CUPO_CONDICIONAL.add("seccion_q_ajeno")\n', ""),
     "registro P2: envio condicional sin su entrada en el cupo: seccion_q"),
    (300, en_fichero(REGISTRO, '    colgada = clasificar_colgada(sin_bd.get("verificacion", {})) == "colgada"\n',
                     '    colgada = "error" in sin_bd.get("verificacion", {})\n'),
     "registro P1: el control de colgada no usa clasificar_colgada"),
    (301, en_fichero(REGISTRO, "veredicto_entre_caminos(ic, BANDA_CAMINOS_US)", '"PASA"'),
     "registro P2: un veredicto de d) no sale de su funcion de referencia"),
    # Condición Q2 de QA: un literal de P1 y la regla de uso de condicion_fin.
    (302, en_fichero(REGISTRO, "PLAZO_CLIENTE_SIN_BD_MS = 1500\n", "PLAZO_CLIENTE_SIN_BD_MS = 3000\n"),
     "registro P1: literal sellado distinto: PLAZO_CLIENTE_SIN_BD_MS"),
    (303, en_fichero(REGISTRO, "        fin = condicion_fin(correo, int(activas) if activas.isdigit() else -1, "
                               "recuentos, ESTABLE_FIN_S)\n", "        fin = correo\n"),
     "registro P1: la condicion de fin no usa condicion_fin"),
    # Causas 1 y 2 del run de C2b (QA, con el visto bueno de seguridad): 304,
    # el cupo del cartero cambiado en el producto (la copia de la batería ya
    # no es la suya); 305, la copia de leer_token sin la comprobación de forma
    # canónica; 306 (MUTANTES_REGISTRO), el token de p) no canónico, que la
    # autoprueba del registro deja en SIN CONCLUSION; 307, el máximo de
    # correos de una sección cambiado.
    (304, en_fichero(CARTERO, 'CUPO_DIARIO = {"registro": 150, "avisos": 50}\n',
                     'CUPO_DIARIO = {"registro": 149, "avisos": 50}\n'),
     "registro: el cupo de correo de registro de la bateria no es el de app/cartero.py"),
    (305, en_fichero(REGISTRO, '    if base64.urlsafe_b64encode(crudo).decode("ascii").rstrip("=") != texto:\n'
                               "        return None\n", ""),
     "registro P1: copia de leer_token distinta de app/cripto.py"),
    (306, en_fichero(REGISTRO, 'TOKEN_P = "A" * 43\n', 'TOKEN_P = "B" * 43\n'),
     "SIN CONCLUSION autoprueba: el token desconocido de p) es canonico para leer_token"),
    (307, en_fichero(REGISTRO, '"seccion_f": 7, "seccion_m": 3, "seccion_g": 1,',
                     '"seccion_f": 6, "seccion_m": 3, "seccion_g": 1,'),
     "registro P2: literal sellado distinto: CORREOS_POR_SECCION"),
    # Condición 1 de seguridad: 308, r) sin la fecha del cartero al acabar;
    # 309, el margen de la medianoche cambiado.
    (308, en_fichero(REGISTRO, "        fecha_fin, _ = reloj_cartero()\n", "        fecha_fin = fecha_inicio\n"),
     "registro: r) sin el dia UTC del cartero al empezar y al acabar"),
    (309, en_fichero(REGISTRO, "MARGEN_MEDIANOCHE_S = 600\n", "MARGEN_MEDIANOCHE_S = 60\n"),
     "registro P2: literal sellado distinto: MARGEN_MEDIANOCHE_S"),
    # La tanda del relleno de r), copia de CORREOS_SIMULTANEOS: 310, el
    # semáforo de la API cambiado en el producto (la copia de la batería ya no
    # es la suya, como 304); 311, la tanda de la batería cambiada.
    (310, en_fichero(CORREO, "CORREOS_SIMULTANEOS = 4\n", "CORREOS_SIMULTANEOS = 5\n"),
     "registro: la tanda del relleno de r) no es CORREOS_SIMULTANEOS de app/correo.py"),
    (311, en_fichero(REGISTRO, "TANDA_RELLENO = 4\n", "TANDA_RELLENO = 25\n"),
     "registro P2: literal sellado distinto: TANDA_RELLENO"),
    # Plan diez v3.6, commit 3 (C2c, n) de personal por hechos), con la
    # numeración de la tabla de la v3.6 §8 más 11 (el commit 2 acabó en el
    # 311). Estáticos: 312 a 319, 326 a 328 y 331, que dependen del control
    # general. De ejecución (autoprueba de ejecutar_ci.py): 320 a 322, el orden
    # del grupo (clasificar_orden_n), y 323 a 325, 329, 330, 332 y 333, la
    # vigilancia (evaluar_vigilancia).
    (312, en_fichero(PERSONAL, '"2": ocupan[2:],', '"2": [{**peticion, "retraso": 0.5} for peticion in ocupan[2:]],'),
     "personal n): los ocupantes 3 y 4 no se disparan con el hecho 1"),
    (313, en_fichero(PERSONAL, '[*BASE, "exec", "-T", "postgres", "psql"', '[*BASE, "exec", "-T", "api", "psql"'),
     "personal n): el sondeo no corre en el contenedor de postgres"),
    (314, en_fichero(PERSONAL, "esperar_hecho(sondeo, CONDICION_HECHO_34, PLAZO_HECHO_34_MS, inicio_hecho_1)",
                     "esperar_hecho(sondeo, CONDICION_HECHO_34, None, inicio_hecho_1)"),
     "personal n): un hecho sin plazo literal"),
    (315, en_fichero(PERSONAL, 'CONDICION_HECHO_1 = "json_array_length($1) >= 2"\n',
                     "CONDICION_HECHO_1 = (\"(select count(*) from json_array_elements($1) s "
                     "where (s->>'tx')::boolean) = 2 and (select count(*) from json_array_elements($1) s "
                     "where (s->>'tupla')::boolean) = 0\")\n"),
     "personal n): la condicion del hecho 1 es el propio oraculo"),
    (316, en_fichero(PERSONAL, "PLAZO_HECHO_1_MS = 500\n", "PLAZO_HECHO_1_MS = 1500\n"),
     "personal n): literal sellado distinto: PLAZO_HECHO_1_MS"),
    (317, en_fichero(PERSONAL, "\"where (s->>'tx')::boolean and (s->>'qs')::bigint > $2) = 2\")",
                     "\"where (s->>'tx')::boolean) = 2\")"),
     "personal n): 3 y 4 con turno sin el filtro de query_start"),
    (318, en_fichero(PERSONAL, 'CONDICION_DETECTOR = "json_array_length($1) >= 2"\n',
                     'CONDICION_DETECTOR = "json_array_length($1) >= 1"\n'),
     "personal n): el detector se dispara con 1 sesion"),
    (319, en_fichero(PERSONAL, "                       and control_cuenta)\n",
                     "                       and control_cuenta and fifo)\n"),
     "personal n): las pruebas dependen del control de la cola"),
    (320, en_fichero(EJECUTAR_CI, "    if orden < m_orden:\n", "    if orden < 0:\n"),
     "FALLA orden n: pruebas pegadas a 3 y 4 dan SIN CONCLUSION"),
    (321, en_fichero(EJECUTAR_CI, '    if tardio < m_tardio:\n        return "SIN CONCLUSION", margenes\n', ""),
     "FALLA orden n: pruebas 1.6 s despues dan SIN CONCLUSION"),
    (322, en_fichero(EJECUTAR_CI, '    if temprano < m_temprano:\n        return "SIN CONCLUSION", margenes\n', ""),
     "FALLA orden n: 3 y 4 demasiado pronto dan SIN CONCLUSION"),
    (323, en_fichero(EJECUTAR_CI, '    if datos["maximo"] is not None and datos["maximo"] >= 3:\n',
                     '    if datos["maximo"] is not None and datos["maximo"] >= 4:\n'),
     "FALLA vigilancia n: un maximo de 3 da FALLA"),
    (324, en_fichero(EJECUTAR_CI, '    if min(datos["fase_antes"], datos["fase_despues"]) < 2:\n',
                     '    if min(datos["fase_antes"], datos["fase_despues"]) < 1:\n'),
     "FALLA vigilancia n: un maximo de 1 da SIN CONCLUSION"),
    (325, en_fichero(EJECUTAR_CI, '    if datos["hueco_us"] >= hueco_maximo_us:\n'
                                  '        return "SIN CONCLUSION", {**datos, "motivo": "hueco"}\n', ""),
     "FALLA vigilancia n: un hueco de 60 ms da SIN CONCLUSION"),
    (326, en_fichero(PERSONAL, "vigilar(vigia, PLAZO_VIGILANCIA_MS)", "vigilar(sondeo, PLAZO_VIGILANCIA_MS)"),
     "personal n): la vigilancia no es continua ni empieza antes de 3 y 4"),
    (327, en_fichero(PERSONAL, "VENTANA_34_REL_MS = 2500\n", "VENTANA_34_REL_MS = 4600\n"),
     "personal n): literal sellado distinto: VENTANA_34_REL_MS"),
    (328, en_fichero(PERSONAL, "fifo, orden_valido and visto and requisitos and hecho_1_ok and retencion_ok",
                     "fifo, visto and requisitos and hecho_1_ok and retencion_ok"),
     "personal n): la linea FIFO no depende del orden valido"),
    (329, en_fichero(EJECUTAR_CI, '    if datos["filas"] < 4:\n'
                                  '        return "SIN CONCLUSION", {**datos, "motivo": "filas"}\n', ""),
     "FALLA vigilancia n: solo 2 filas vistas da SIN CONCLUSION"),
    # 330, rehecho en la segunda vuelta: con el máximo delante de las
    # precondiciones, el de la v3.6 (una fase exactamente 2) ya no moría. Este
    # devuelve el máximo detrás del hueco.
    (330, en_fichero_varios(EJECUTAR_CI, (
        ('    if datos["maximo"] is not None and datos["maximo"] >= 3:\n        return "FALLA", datos\n', ""),
        ('        return "SIN CONCLUSION", {**datos, "motivo": "hueco"}\n',
         ('        return "SIN CONCLUSION", {**datos, "motivo": "hueco"}\n'
          '    if datos["maximo"] is not None and datos["maximo"] >= 3:\n        return "FALLA", datos\n')))),
     "FALLA vigilancia n: un maximo de 3 con un hueco de 60 ms da FALLA"),
    (331, en_fichero(PERSONAL, '             veredicto_vigilancia == "PASA", veredicto_vigilancia != "SIN CONCLUSION")',
                     '             datos_vigilancia["maximo"] == 2, visto)'),
     "personal n): el oraculo de la vigilancia no usa evaluar_vigilancia"),
    (332, en_fichero(EJECUTAR_CI, '            if len(tuplas) > 1 or any(t not in mapa for t in tuplas):\n'
                                  '                return "SIN CONCLUSION", '
                                  '{**datos, "motivo": "tupla fuera del mapa o mas de una por sesion"}\n', ""),
     "FALLA vigilancia n: una tupla fuera del mapa de ctid da SIN CONCLUSION"),
    (333, en_fichero(EJECUTAR_CI, '    if mapa_final != mapa:\n'
                                  '        return "SIN CONCLUSION", '
                                  '{**datos, "motivo": "ctid distinto al final"}\n', ""),
     "FALLA vigilancia n: un ctid distinto al final da SIN CONCLUSION"),
    # Segunda vuelta de C2c (seguridad y QA, con árbitro; numeración desde el
    # 334, aprobada por Eduardo): cada forma que QA midió como superviviente
    # con su mutante. 341 es de ejecución (la rama de dos tuplas); el resto,
    # estáticos.
    (334, en_fichero(PERSONAL, '    orden_valido = veredicto_orden == "valido"\n', "    orden_valido = True\n"),
     "personal n): el orden no sale de clasificar_orden_n"),
    (335, en_fichero(PERSONAL, "clasificar_orden_n(marcas, ESPERA_TURNO_MS, M_ORDEN_MS,",
                     "clasificar_orden_n(marcas, ESPERA_TURNO_MS, 0,"),
     "personal n): el orden no sale de clasificar_orden_n"),
    (336, en_fichero(PERSONAL, 'medida.get("mapa_final"), cobertura, HUECO_MAXIMO_US)',
                     'medida.get("mapa_final"), cobertura, 10**9)'),
     "personal n): el oraculo de la vigilancia no usa evaluar_vigilancia"),
    (337, en_fichero(PERSONAL, '    cobertura = [medida.get("nota") is not None',
                     '    cobertura = [True, True] or [medida.get("nota") is not None'),
     "personal n): el oraculo de la vigilancia no usa evaluar_vigilancia"),
    (338, en_fichero(PERSONAL, '"mapa_final": mapa_final,', '"mapa_final": mapa,'),
     "personal n): el ctid final no se vuelve a leer"),
    (339, en_fichero(PERSONAL, 'distancias = [resta(r.get("respuesta"), ultima_12)',
                     'distancias = [resta(r.get("respuesta"), t0)'),
     "personal n): la condicion FIFO no es la sellada"),
    (340, en_fichero(PERSONAL, "ms >= SUELO_34_MS for ms", "ms >= 0 for ms"),
     "personal n): la condicion FIFO no es la sellada"),
    (341, en_fichero(EJECUTAR_CI, "            if len(tuplas) > 1 or any(t not in mapa for t in tuplas):\n",
                     "            if any(t not in mapa for t in tuplas):\n"),
     "FALLA vigilancia n: dos tuplas en una sesion dan SIN CONCLUSION"),
    (342, en_fichero(APP_PERSONAL, "ESPERA_HASH = 2.0\n", "ESPERA_HASH = 3.0\n"),
     "personal n): ESPERA_TURNO_MS no es ESPERA_HASH de app/personal.py"),
    (343, en_fichero(PERSONAL, "retencion_ok = visto and retenidas == 4\n",
                     "retencion_ok = visto and retenidas == len(propias)\n"),
     "personal n): la retencion de las 4 filas no es un control literal"),
    (344, en_fichero(PERSONAL, '    hecho_34_concluyente = hecho_34["ok"] or (',
                     '    hecho_34_concluyente = True or ('),
     "personal n): la condicion FIFO no es la sellada"),
    # Plan diez v3.6, commit 4 (C2d, spa: ventanas de navegación), con la
    # numeración corrida desde el 345 (la tabla de la v3.6 §8 los numeraba 323
    # a 328). Estáticos: 345, 347 y 350, que dependen del control general. De
    # ejecución (autoprueba de ejecutar_ci.py): 346, 348 y 349.
    (345, en_fichero(SPA, '    marca_nav = await marca_antes("sin_rol_nav")\n'
                          '    res["h1_solicitudes"] = await ir_por_menu(admin, "Solicitudes")\n',
                     '    res["h1_solicitudes"] = await ir_por_menu(admin, "Solicitudes")\n'
                     '    marca_nav = await marca_antes("sin_rol_nav")\n'),
     MOTIVO_MARCA_SPA),
    (346, en_fichero(EJECUTAR_CI, "    if sorted(map(tuple, vistas), key=repr) != "
                                  "sorted(map(tuple, esperados), key=repr):\n",
                     "    if not set(map(tuple, esperados)) <= set(map(tuple, vistas)):\n"),
     "FALLA spa ventana: un GET de mas en la navegacion da FALLA"),
    (347, en_fichero(SPA, '    {"marca": "aprobada", "script": "NAVEGADOR_ROLES", "funcion": "pasos_roles", '
                          '"navegacion": None},\n', ""),
     MOTIVO_INVENTARIO_SPA),
    (348, en_fichero(EJECUTAR_CI, '    if peticiones_abiertas(api):\n        return "SIN CONCLUSION", []\n', ""),
     "FALLA spa ventana: una peticion sin respuesta antes de la marca da SIN CONCLUSION"),
    (349, en_fichero(EJECUTAR_CI, 'if e.get("tipo") in ("respuesta", "fallo")}', 'if e.get("tipo") == "respuesta"}'),
     "FALLA spa ventana: una peticion con requestfailed cierra su pareja"),
    (350, en_fichero(SPA, VENTANA_SPA, "veredicto_ventana, vistos = ('PASA' if len(eventos_ventana or []) == "
                                       "2 * len(esperados) else 'FALLA'), eventos_ventana"),
     MOTIVO_VENTANA_SPA),
    # Segunda vuelta de C2d (seguridad y QA), numeración corrida desde el 351.
    # Estáticos: la puerta del reposo (351, 355, 357 y 358), un oráculo sin
    # en_reposo (352), la marca del bug original (353, QA M3) y las
    # navegaciones selladas (354, QA B1). De ejecución: 356 (QA M1, rehecho
    # en la tercera vuelta).
    (351, en_fichero(SPA, '    res.setdefault("reposo", {})[clave] = abiertas\n',
                     '    res.setdefault("reposo", {})[clave] = []\n'),
     MOTIVO_PUERTA_SPA),
    (352, en_fichero(SPA, '             control_aprobar and en_reposo(res, "sin_rol"))\n',
                     '             control_aprobar)\n'),
     MOTIVO_ORACULO_SPA + "sin_rol"),
    (353, en_fichero(SPA, '    marca = await marca_antes("cierre")\n', "    marca = len(eventos)\n"), MOTIVO_MARCA_SPA),
    (354, en_fichero(SPA, '     "navegacion": "ir_por_menu(admin, \'Solicitudes\')", '
                          '"esperados": (("GET", "/v1/personal/solicitudes", 200),),\n',
                     '     "navegacion": None,\n'),
     MOTIVO_NAVEGACIONES_SPA),
    (355, en_fichero(SPA, "    return all(reposo.get(clave) == [] for clave in claves)\n", "    return True\n"),
     MOTIVO_PUERTA_SPA),
    # 356, rehecho en la tercera vuelta: ventana_navegacion ignora siempre el
    # fallo_cuerpo; el mutante ignora también el fallo corriente.
    (356, en_fichero(EJECUTAR_CI, '        elif e["tipo"] == "fallo_cuerpo":\n',
                     '        elif e["tipo"] in ("fallo_cuerpo", "fallo"):\n'),
     "FALLA spa ventana: una respuesta y un fallo del mismo id dan FALLA"),
    (357, en_fichero(SPA, 'and e["tipo"] != "fallo_cuerpo"]', 'and e["tipo"] not in ("fallo_cuerpo", "fallo")]'),
     MOTIVO_PUERTA_SPA),
    (358, en_fichero(SPA, "    while abiertas and time.monotonic() < limite:\n",
                     "    while abiertas and time.monotonic() < limite - PLAZO_REPOSO_S:\n"),
     MOTIVO_PUERTA_SPA),
    # Plan C4 (Trivy e), v2 y enmienda v2.1, numeración desde el 359. Todos
    # estáticos y los mata _reglas_c4 salvo que se diga otra cosa. No hay
    # mutante de "una exacta por debajo del mínimo del Dockerfile" (el 367 de
    # la v2, retirado en la v2.1): verificar_ci no tiene Docker ni red para
    # comparar versiones, y además sobra, porque el build instala una versión
    # >= que el mínimo y la igualdad exacta de e) (verificar_escaneos.py) da
    # FALLA con la versión real. "FROM fuera de la lista" ya lo mata g) en
    # ejecución.
    # 359: un paquete de apk add sin >= (proxy/Dockerfile, busybox sin versión).
    (359, en_fichero(PROXY_DOCKERFILE, "'busybox>=1.37.0-r35' 'busybox-binsh", "'busybox' 'busybox-binsh"),
     f"C4 apk add sin >= en un paquete: {PROXY_DOCKERFILE}"),
    # 360: = en lugar de >= (redis_imagen/Dockerfile).
    (360, en_fichero(REDIS_DOCKERFILE, "'libssl3>=3.5.10-r0'", "'libssl3=3.5.10-r0'"),
     f"C4 apk add sin >= en un paquete: {REDIS_DOCKERFILE}"),
    # 361: un apk upgrade (mailpit/Dockerfile), que subiría todo sin fijar.
    (361, en_fichero(MAILPIT_DOCKERFILE, "USER 10003:10003\n", "RUN apk upgrade --no-cache\nUSER 10003:10003\n"),
     f"C4 apk upgrade: {MAILPIT_DOCKERFILE}"),
    # 362: --repository a otro repositorio (db/Dockerfile).
    (362, en_fichero(DB_DOCKERFILE, "RUN apk add --no-cache 'busybox",
                     "RUN apk add --no-cache --repository https://dl-cdn.alpinelinux.org/alpine/edge/main 'busybox"),
     f"C4 apk con otro repositorio o sin firma: {DB_DOCKERFILE}"),
    # 363: la orden de apt sin --only-upgrade (instalaría lo que no está).
    (363, en_fichero(DOCKERFILE, "--only-upgrade libc6", "libc6"), f"C4 apt fuera de ORDEN_APT_API: {DOCKERFILE}"),
    # 364: apt con -t (otra rama de Debian).
    (364, en_fichero(DOCKERFILE, "apt-get install -y --no-install-recommends",
                     "apt-get install -y -t trixie-backports --no-install-recommends"),
     f"C4 apt con -t o con las fuentes de apt: {DOCKERFILE}"),
    # 365: un paquete en el Dockerfile sin fila en VERSIONES_EXACTAS.
    (365, en_fichero(PROXY_DOCKERFILE, "'libssl3>=3.5.10-r0'", "'libssl3>=3.5.10-r0' 'zlib>=1.3.2-r1'"),
     f"C4 paquete del Dockerfile sin fila en VERSIONES_EXACTAS: {PROXY_DOCKERFILE}"),
    # 366: una fila de la tabla sin su paquete en el Dockerfile (libxml2).
    (366, en_fichero(DB_DOCKERFILE, " 'libxml2>=2.13.9-r5'", ""),
     f"C4 fila de VERSIONES_EXACTAS sin su paquete en el Dockerfile: {DB_DOCKERFILE}"),
    # 367 (368 de la v2): redis_imagen/Dockerfile fuera de FROM_ESPERADOS. El de
    # DOCKERFILES_C5 es una constante de este fichero, que un mutante sobre el
    # árbol no puede cambiar; la regla la compara igual con los Dockerfiles
    # del repositorio.
    (367, en_fichero(ESCANEOS, '    "redis_imagen/Dockerfile": [IMG_REDIS_BASE],\n', ""),
     f"C4 FROM_ESPERADOS o DOCKERFILES_TRIVY no cubren exactamente los Dockerfiles: {ESCANEOS}"),
    # 368 (369 de la v2): redis sin build !reset null en producción.
    (368, en_fichero(COMPOSE_PRODUCCION, "  redis:\n    build: !reset null\n", "  redis:\n"),
     f"C4 redis sin build !reset null, image canario-redis y pull_policy never: {COMPOSE_PRODUCCION}"),
    # 369 (370 de la v2, QA K1): la forma cerrada de la versión relajada en
    # e); lo mata la comparación por AST con la copia de FORMAS_C4.
    (369, en_fichero(ESCANEOS, 'PATRON_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,63}")',
                     'PATRON_VERSION = re.compile(r".+")'),
     "C4 forma cerrada de e) distinta de la copia: PATRON_VERSION"),
    # 370 (371 de la v2, QA K1): el comparador invertido. Invertir el
    # comparador de la imagen lo mata en ejecución el control (a) de e), que
    # da SIN CONCLUSION (verificar_escaneos.py, con Docker); aquí solo se
    # comprueba de forma estática que los pares existen, que son la copia
    # literal y que e) los usa, y el mutante invierte el resultado de un par.
    (370, en_fichero(ESCANEOS, '("1.37.0-r31", "1.37.0-r32", "<"), ("1.37.0-r32", "1.37.0-r31", ">"),',
                     '("1.37.0-r31", "1.37.0-r32", ">"), ("1.37.0-r32", "1.37.0-r31", "<"),'),
     f"C4 pares del comparador de e) distintos de la copia: {ESCANEOS}"),
    # 371 (QA K5 y S4): una fila de VERSIONES_EXACTAS sin fecha literal.
    (371, en_fichero(ESCANEOS, '"libzstd1": ("1.5.7+dfsg-1+deb13u1", "2026-11-24T23:59:59Z", None)',
                     '"libzstd1": ("1.5.7+dfsg-1+deb13u1", None, None)'),
     "C4 fila de VERSIONES_EXACTAS sin fecha literal: api libzstd1"),
    # 372 (QA K3): ORDEN_APT_API de la batería relajado (con curl); lo mata
    # el doble literal ORDEN_APT_API_C4.
    (372, en_fichero(ESCANEOS, '"libssl3t64 openssl openssl-provider-legacy libzstd1 && rm',
                     '"libssl3t64 openssl openssl-provider-legacy libzstd1 curl && rm'),
     f"C4 ORDEN_APT_API de la bateria distinta del literal: {ESCANEOS}"),
    # 373 (revisores, confirmación final): la marca de excepción de los 14
    # días con el motivo vacío.
    (373, en_fichero(ESCANEOS, '        "libc6": ("2.41-12+deb13u6", "2026-12-08T23:59:59Z",\n'
                               '                  "DSA-6693-1 arregla CVE-2026-136270 (HIGH): excepcion de seguridad"),\n',
                     '        "libc6": ("2.41-12+deb13u6", "2026-12-08T23:59:59Z", ""),\n'),
     "C4 fila de VERSIONES_EXACTAS con excepcion sin motivo literal: api libc6"),
    # 374 (tercera vuelta de C4): la lista blanca de escritores de log de f)
    # neutralizada (la condición local siempre cierta); lo mata _reglas_c4.
    # Los mutantes de C6 empiezan en el 375.
    (374, en_fichero(ESCANEOS, "             all(x == ESCRITOR_LOG for x in real[\"escritores_log\"]), control_escritores)",
                     "             True, control_escritores)"),
     f"C4 f) sin la lista blanca literal de escritores de log: {ESCANEOS}"),
    # 375 a 390, los de C6 (plan C6 v2, §3, con la numeración +1 porque C4
    # usó el 374), todos estáticos. 375 a 377, la concurrency de ci.yml: sin
    # queue, queue: max con cancel-in-progress: true (error de validación en
    # GitHub) y queue: single (cancelaría el pendiente).
    (375, en_fichero(CI, "  cancel-in-progress: false\n  queue: max\n", "  cancel-in-progress: false\n"),
     "concurrency distinta del literal"),
    (376, en_fichero(CI, "  cancel-in-progress: false\n", "  cancel-in-progress: true\n"),
     "concurrency distinta del literal"),
    (377, en_fichero(CI, "  queue: max\n", "  queue: single\n"), "concurrency distinta del literal"),
    # 378 a 382, vigilancia.yml: el fichero ausente, un pull_request (correría
    # con cada PR, fuera de su papel), un job más, otro cron y una batería
    # lanzada sin el filtro de ejecutar_ci.py.
    (378, sin_fichero(VIGILANCIA), f"falta {VIGILANCIA}"),
    (379, en_fichero(VIGILANCIA, "on:\n  schedule:\n", "on:\n  pull_request:\n  schedule:\n"),
     "disparador prohibido: pull_request"),
    (380, nuevo_al_final(VIGILANCIA, "\n  personal:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 120\n"
                                     "    permissions:\n      contents: read\n    steps:\n"
                                     "      - name: ImageOS e ImageVersion\n        run: |\n"
                                     '          echo "ImageOS=$ImageOS ImageVersion=$ImageVersion"\n'
                                     '          test -n "$ImageVersion"\n      - name: checkout\n'
                                     f"        uses: {USES_CHECKOUT}\n        with:\n"
                                     "          persist-credentials: false\n      - name: bateria\n"
                                     "        run: python3 tests/security/ejecutar_ci.py bateria personal\n"),
     "job fuera de la lista blanca en vigilancia.yml: personal"),
    (381, en_fichero(VIGILANCIA, "    - cron: '17 5 * * *'\n", "    - cron: '17 5 * * 1'\n"),
     "schedule distinto del literal en vigilancia.yml"),
    (382, en_job("escaneos", "        run: python3 tests/security/ejecutar_ci.py bateria escaneos\n",
                 "        run: python3 tests/security/verificar_escaneos.py\n", ruta=VIGILANCIA),
     "bateria sin filtro: verificar_escaneos.py"),
    # 383 y 384, los permisos de un job de vigilancia: escritura, y uno de
    # lectura de más (que _permisos admite y solo ve la regla exacta).
    (383, en_job("pip_audit", PERMISOS_RUFF, "    permissions:\n      contents: write\n", ruta=VIGILANCIA),
     "permiso de escritura: contents"),
    (384, en_job("npm_audit", PERMISOS_RUFF, PERMISOS_RUFF + "      actions: read\n", ruta=VIGILANCIA),
     "permisos distintos de contents: read en vigilancia.yml: npm_audit"),
    # 385 y 386, la concurrency de vigilancia.yml: cancelando y con otro grupo.
    (385, en_fichero(VIGILANCIA, "  cancel-in-progress: false\n", "  cancel-in-progress: true\n"),
     "concurrency distinta del literal en vigilancia.yml"),
    (386, en_fichero(VIGILANCIA, f"  group: {GRUPO_LITERAL}\n", "  group: vigilancia\n"),
     "concurrency distinta del literal en vigilancia.yml"),
    # 387 a 390, lo que vigila _reglas_comunes, ahora también en vigilancia.yml:
    # un job sin timeout, el checkout sin SHA o con persist-credentials: true,
    # y workflow_dispatch con inputs.
    (387, en_job("pip_audit", "    timeout-minutes: 45\n", "", ruta=VIGILANCIA), "job sin timeout-minutes: pip_audit"),
    (388, en_job("npm_audit", USES_CHECKOUT, "actions/checkout@v7", ruta=VIGILANCIA),
     "accion sin SHA de 40 hex: actions/checkout@v7"),
    (389, en_job("escaneos", "          persist-credentials: false\n", "          persist-credentials: true\n",
                 ruta=VIGILANCIA), "checkout sin persist-credentials: false"),
    (390, en_fichero(VIGILANCIA, "  workflow_dispatch:\n",
                     "  workflow_dispatch:\n    inputs:\n      x:\n        type: string\n"),
     "workflow_dispatch con inputs"),
    # 391 y 392 (segunda vuelta de C6, seguridad): un if: false en un job, que
    # apagaría la vigilancia sin rojo, y una clave de raíz fuera de la lista.
    (391, en_job("escaneos", "    timeout-minutes: 90\n", "    timeout-minutes: 90\n    if: false\n", ruta=VIGILANCIA),
     "clave de job fuera de la lista blanca en vigilancia.yml: escaneos: if"),
    (392, en_fichero(VIGILANCIA, "\npermissions: {}\n", "\npermissions: {}\ndefaults:\n  run:\n    shell: bash\n"),
     "clave de raiz fuera de la lista blanca en vigilancia.yml: defaults"),
    # 393 a 397 (segunda vuelta de C6, QA): las reglas de _reglas_vigilancia
    # que aún no veía fallar ningún mutante. 393 pone la expresión en el
    # name de un paso, que solo ve la regla de expresiones (un env de job
    # caería antes por la lista de claves y por _reglas_comunes).
    (393, en_job("pip_audit", "      - name: pip-audit\n", "      - name: pip-audit ${{ github.sha }}\n",
                 ruta=VIGILANCIA), "expresion fuera de la lista blanca en vigilancia.yml"),
    (394, en_job("escaneos", "    timeout-minutes: 90\n", "    timeout-minutes: 91\n", ruta=VIGILANCIA),
     "timeout distinto del literal en vigilancia.yml: escaneos"),
    (395, sin_job("pip_audit", ruta=VIGILANCIA), "job ausente en vigilancia.yml: pip_audit"),
    (396, en_job("escaneos", "          fetch-depth: 0\n", "", ruta=VIGILANCIA), "escaneos con clon superficial"),
    (397, en_job("npm_audit", "ejecutar_ci.py auditoria npm\n", "ejecutar_ci.py auditoria pip\n", ruta=VIGILANCIA),
     "ordenes distintas del literal en npm_audit"),
    # 398 a 407 (plan semver B v1.2, §3), los de los overrides de la SPA,
    # todos estáticos y de _reglas_overrides. Dependen del control (b)
    # (MUTANTES_OVERRIDES): con solo @angular/build arreglado, el lock real no
    # da motivos. 398, package.json sin el override de semver; 399, los dos
    # padres arreglados (sobra); 400, una segunda copia de semver en el lock;
    # 401, un padre con un rango (no se decide); 402, any cambiado por all en
    # la batería; 403, semver con un solo padre en la batería; 404,
    # OVERRIDES_SPA sin semver en la batería; 405, el override sin regenerar
    # el lock; 406, @angular/cli sin semver (no se decide, por ausencia); 407,
    # una entrada de OVERRIDES_MOTIVO sin su override.
    (398, en_fichero(PAQUETE_SPA, ',\n    "semver": "7.8.6"', ""),
     "j) spa/package.json: overrides exactamente {'vite': '8.3.8', 'zod': '4.6.6', 'semver': '7.8.6'}"),
    (399, en_fichero_varios(LOCK_SPA, [
        (ANCLA_BUILD_SPA, '        "sass-embedded": "1.104.1",\n        "semver": "7.8.6",'),
        (ANCLA_CLI_SPA, '        "parse5-html-rewriting-stream": "8.0.1",\n        "semver": "7.8.6",')]),
     ("j) el override de semver sobra: ['@angular/build', '@angular/cli'] declaran la 7.8.6 o posterior; "
      "retirar el override de semver de spa/package.json")),
    (400, en_fichero(LOCK_SPA, '    "node_modules/semver": {\n',
                     '    "node_modules/@angular/cli/node_modules/semver": {\n      "version": "7.8.5",\n'
                     '      "dev": true\n    },\n    "node_modules/semver": {\n'),
     "j) el lock instala solo el semver del override (['7.8.5', '7.8.6'])"),
    (401, en_fichero(LOCK_SPA, ANCLA_BUILD_SPA, '        "sass-embedded": "1.104.1",\n        "semver": "^7.8.5",'),
     ("j) el override de semver: el lock no permite decidir si hace falta (algun padre de "
      "['@angular/build', '@angular/cli'] sin version exacta X.Y.Z)")),
    (402, en_fichero(ESCANEOS, "any(d < arreglada", "all(d < arreglada"),
     "overrides: override_necesario distinta de la copia: tests/security/verificar_escaneos.py"),
    (403, en_fichero(ESCANEOS, '"semver": (("@angular/build", "@angular/cli"), (7, 8, 6), "7.8.6")',
                     '"semver": (("@angular/build",), (7, 8, 6), "7.8.6")'),
     "overrides: OVERRIDES_MOTIVO distinta de la copia: tests/security/verificar_escaneos.py"),
    (404, en_fichero(ESCANEOS, 'OVERRIDES_SPA = {"vite": "8.3.8", "zod": "4.6.6", "semver": "7.8.6"}',
                     'OVERRIDES_SPA = {"vite": "8.3.8", "zod": "4.6.6"}'),
     "overrides: OVERRIDES_SPA distinta de la copia: tests/security/verificar_escaneos.py"),
    (405, en_fichero(LOCK_SPA, '    "node_modules/semver": {\n      "version": "7.8.6",\n',
                     '    "node_modules/semver": {\n      "version": "7.8.5",\n'),
     "j) el lock instala solo el semver del override (['7.8.5'])"),
    (406, en_fichero(LOCK_SPA, ANCLA_CLI_SPA, '        "parse5-html-rewriting-stream": "8.0.1",'),
     ("j) el override de semver: el lock no permite decidir si hace falta (algun padre de "
      "['@angular/build', '@angular/cli'] sin version exacta X.Y.Z)")),
    (407, en_fichero(ESCANEOS, 'OVERRIDES_MOTIVO = {"vite": ',
                     'OVERRIDES_MOTIVO = {"esbuild": (("@angular/build",), (0, 0, 0), "0.0.0"), "vite": '),
     "overrides: claves de OVERRIDES_SPA y OVERRIDES_MOTIVO distintas"),
    # 408 a 411 (plan api shadow v1.1, §4), los de shadow en la imagen de la
    # API (DSA-6714-1), estáticos y de _reglas_c4: el Dockerfile sin passwd en
    # la orden de apt (408; la copia de la batería ya la cubre el 372; login.defs
    # y passwd van tras libc-bin para no mover las anclas de 363 y 372), la fila
    # de passwd renombrada (409), la excepción de login.defs sin motivo (410)
    # y la fila de passwd sin fecha (411).
    (408, en_fichero(DOCKERFILE, " login.defs passwd libssl3t64", " login.defs libssl3t64"),
     "C4 apt fuera de ORDEN_APT_API: Dockerfile"),
    (409, en_fichero(ESCANEOS, '"passwd": ("1:4.17.5-0+deb13u1"', '"passwd_x": ("1:4.17.5-0+deb13u1"'),
     "C4 paquete del Dockerfile sin fila en VERSIONES_EXACTAS: Dockerfile"),
    (410, en_fichero(ESCANEOS, '"login.defs": ("1:4.17.5-0+deb13u1", "2026-12-15T23:59:59Z", "DSA-6714-1 arregla CVE-2026-150246 (HIGH): excepcion de seguridad"),', '"login.defs": ("1:4.17.5-0+deb13u1", "2026-12-15T23:59:59Z", ""),'),
     "C4 fila de VERSIONES_EXACTAS con excepcion sin motivo literal: api login.defs"),
    (411, en_fichero(ESCANEOS, '"passwd": ("1:4.17.5-0+deb13u1", "2026-12-15T23:59:59Z",', '"passwd": ("1:4.17.5-0+deb13u1", None,'),
     "C4 fila de VERSIONES_EXACTAS sin fecha literal: api passwd"),
    # 412 a 419 (plan QV v2.1, §4), los del override de vite 8.3.8 y la
    # rolldown que carga vite (GHSA-p4f5-76q4-ffq7), estáticos y de
    # _reglas_overrides: el lock con la vite de antes (412), la arreglada de
    # la batería bajada a la 8.3.3 (413), @angular/build ya en la 8.3.7, con
    # su control de frontera en la 8.3.6 (414), la rolldown anidada en la
    # 1.2.13 (415), sin la rolldown anidada, que cae en la 1.2.8 de nivel
    # superior (416), @angular/build declarando otra rolldown (417), el umbral
    # de la batería bajado a la 1.2.13 (418) y el binding de musl anidado en
    # otra versión que su rolldown (419).
    (412, en_fichero(LOCK_SPA, '    "node_modules/vite": {\n      "version": "8.3.8",\n',
                     '    "node_modules/vite": {\n      "version": "8.3.4",\n'),
     "j) el lock instala solo el vite del override (['8.3.4'])"),
    (413, en_fichero(ESCANEOS, '"vite": (("@angular/build",), (8, 3, 7), "8.3.8")',
                     '"vite": (("@angular/build",), (8, 3, 3), "8.3.8")'),
     "overrides: OVERRIDES_MOTIVO distinta de la copia: tests/security/verificar_escaneos.py"),
    (414, en_fichero(LOCK_SPA, ANCLA_VITE_BUILD_SPA, '        "vite": "8.3.7",'),
     ("j) el override de vite sobra: ['@angular/build'] declaran la 8.3.7 o posterior; "
      "retirar el override de vite de spa/package.json")),
    (415, en_fichero(LOCK_SPA, '    "node_modules/vite/node_modules/rolldown": {\n      "version": "1.2.19",\n',
                     '    "node_modules/vite/node_modules/rolldown": {\n      "version": "1.2.13",\n'),
     "j) la rolldown que carga vite es anterior a la 1.2.18 (1.2.13)"),
    (416, en_fichero(LOCK_SPA, BLOQUE_ROLLDOWN_VITE_SPA, ""),
     "j) la rolldown que carga vite es anterior a la 1.2.18 (1.2.8)"),
    (417, en_fichero(LOCK_SPA, '        "rolldown": "1.2.8",\n', '        "rolldown": "1.2.9",\n'),
     "j) @angular/build declara rolldown 1.2.9, no la 1.2.8 del analisis de alcance (chunk-optimizer.js:243)"),
    (418, en_fichero(ESCANEOS, "ROLLDOWN_ARREGLADA = (1, 2, 18)", "ROLLDOWN_ARREGLADA = (1, 2, 13)"),
     "overrides: ROLLDOWN_ARREGLADA distinta de la copia: tests/security/verificar_escaneos.py"),
    (419, en_fichero(LOCK_SPA, '    "node_modules/vite/node_modules/@rolldown/binding-linux-x64-musl": {\n'
                               '      "version": "1.2.19",\n',
                     '    "node_modules/vite/node_modules/@rolldown/binding-linux-x64-musl": {\n'
                     '      "version": "1.2.13",\n'),
     "j) @rolldown/binding-linux-x64-musl 1.2.13 no coincide con la rolldown que carga vite (1.2.19)"),
    # 420 a 465 (plan C7 + SBOM v2.2, §3), los de C7 y el SBOM. 420 a 433,
    # estáticos de C7: el SHA, cada campo de la subida del junit de unitarios
    # (o de web, en 420, 423 y 425: unitarios sube también la cobertura y ese
    # texto sale dos veces en su bloque; en 466 y 467, por lo mismo), la
    # expresión en un run, una subida fuera de su sitio, la subida que falta,
    # download-artifact, una subida en vigilancia.yml, gh run download en un
    # run, un if: always() fuera de una subida y otro name. 421 da además
    # "expresion fuera de la lista blanca en ci.yml" y 426 "ordenes distintas
    # del literal"; se espera el de la regla de subida y el de la l.831, el más
    # específico.
    (420, en_job("web", USES_UPLOAD, USES_UPLOAD.replace(SHA_UPLOAD, OTRO_SHA)),
     "SHA de upload-artifact distinto del literal"),
    (421, en_job("unitarios", "          path: ${{ runner.temp }}/informes/unitarios.xml\n",
                 "          path: ${{ runner.temp }}\n"), "subida: path distinto del literal: unitarios"),
    (422, en_job("unitarios", "          retention-days: 7\n", "          retention-days: 90\n"),
     "subida: retention-days distinto del literal: unitarios"),
    (423, en_job("web", "          if-no-files-found: error\n", "          if-no-files-found: warn\n"),
     "subida: if-no-files-found distinto del literal: web"),
    (424, en_job("unitarios", "      - name: junit\n        if: always()\n", "      - name: junit\n"),
     "subida: if distinto de always(): unitarios"),
    (425, en_job("web", "        if: always()\n", "        if: success()\n"),
     "subida: if distinto de always(): web"),
    (426, en_job("unitarios", RUN_UNITARIOS, RUN_UNITARIOS.replace("unitarios\n", "unitarios ${{ runner.temp }}\n")),
     "expresion prohibida en run: runner.temp"),
    (427, en_job("workflows", "        run: python3 tests/security/ejecutar_ci.py autoprueba\n",
                 "        run: python3 tests/security/ejecutar_ci.py autoprueba\n"
                 + PASO_JUNIT_UNITARIOS.replace("unitarios", "workflows")), "subida fuera de su sitio: workflows"),
    (428, en_job("unitarios", PASO_JUNIT_UNITARIOS, ""), "subida ausente: unitarios"),
    (429, en_job("ruff", RUN_RUFF, RUN_RUFF + f"      - uses: actions/download-artifact@{OTRO_SHA}\n"),
     "accion fuera de la lista blanca: actions/download-artifact"),
    (430, en_job("escaneos", RUN_ESCANEOS, RUN_ESCANEOS + PASO_JUNIT_UNITARIOS.replace("unitarios", "escaneos"),
                 ruta=VIGILANCIA), "subida en vigilancia.yml: escaneos"),
    (431, _run_ruff("python3 tests/security/ejecutar_ci.py ruff && gh run download 1"),
     "descarga de artefactos en un run"),
    (432, en_job("unitarios", "      - name: bateria\n", "      - name: bateria\n        if: always()\n"),
     "if de paso fuera de la lista blanca"),
    (433, en_job("unitarios", "          name: junit-unitarios\n", "          name: junit-ruff\n"),
     "subida: name distinto del literal: unitarios"),
    # 434 a 439, de ejecución (la autoprueba de la copia mutada de
    # ejecutar_ci.py no da OK): el SIN CONCLUSION como éxito, el junit con
    # filtrar(datos), el XML sin detectores, sin quitar lo que XML 1.0 no
    # admite, el resumen con filtrar(datos) y la valla fija de tres.
    (434, en_fichero(EJECUTAR_CI, '("SIN CONCLUSION", "error", "SIN CONCLUSION")', '("SIN CONCLUSION", None, "SIN CONCLUSION")'),
     "FALLA junit: un SIN CONCLUSION sale como error, nunca como exito"),
    (435, en_fichero(EJECUTAR_CI, '    fallo = escribir_junit(job, publicadas, formas, destinos["informes"], '
                                  'linea_exenta(lineas, filtrado))\n',
                     '    fallo = escribir_junit(job, filtrar(datos), formas, destinos["informes"], '
                     'linea_exenta(lineas, filtrado))\n'),
     "FALLA junit: con una linea secret= el junit solo lleva la linea del filtro"),
    (436, en_fichero_varios(EJECUTAR_CI, [
        ('        if detector_exacto(linea_xml, formas):\n            return "exacto", MOTIVO_FUERA, indice\n', ""),
        (('        motivo = detector_forma(linea_xml)\n        if motivo is not None:\n'
         '            return "forma", (motivo if motivo in MOTIVOS_FILTRO else MOTIVO_FUERA), indice\n'), "")]),
     "FALLA junit: una linea secret= que llegara al XML no se escribe y da su detector, su motivo y su linea"),
    (437, en_fichero(EJECUTAR_CI, '            nombre = escapar_xml(PATRON_NO_XML.sub("", linea))\n',
                     '            nombre = escapar_xml(linea)\n'),
     "FALLA junit: U+0001 y U+FFFE, que XML 1.0 no admite, se quitan y el resto se escapa"),
    (438, en_fichero(EJECUTAR_CI, "        resumen.write(resumen_de(publicadas + informe))\n",
                     "        resumen.write(resumen_de(filtrar(datos)))\n"),
     "FALLA resumen: con una linea secret= el resumen solo lleva la linea del filtro"),
    (439, en_fichero(EJECUTAR_CI, '    valla = "`" * max(3, max(tiras, default=0) + 1)\n', '    valla = "```"\n'),
     "FALLA resumen: tres comillas invertidas quedan dentro de una valla de cuatro"),
    # 440 a 450, estáticos del SBOM: el path de la subida (comodín,
    # directorio, otra ruta, una de más y una de menos), retention-days,
    # if-no-files-found, el SBOM en unitarios, sin if y las dos copias por
    # AST. 440 a 444 dan además "expresion fuera de la lista blanca en ci.yml".
    (440, en_job("escaneos", RUTAS_SBOM_YML, "            ${{ runner.temp }}/sbom/*.cdx.json\n"),
     "subida: path distinto del literal: escaneos"),
    (441, en_job("escaneos", "          path: |\n" + RUTAS_SBOM_YML, "          path: ${{ runner.temp }}/sbom\n"),
     "subida: path distinto del literal: escaneos"),
    (442, en_job("escaneos", "            ${{ runner.temp }}/sbom/api.cdx.json\n",
                 "            ${{ runner.temp }}/canario_sbom/api.cdx.json\n"),
     "subida: path distinto del literal: escaneos"),
    (443, en_job("escaneos", "            ${{ runner.temp }}/sbom/spa.cdx.json\n",
                 "            ${{ runner.temp }}/sbom/spa.cdx.json\n            ${{ runner.temp }}/sbom/otra.cdx.json\n"),
     "subida: path distinto del literal: escaneos"),
    (444, en_job("escaneos", "            ${{ runner.temp }}/sbom/mailpit.cdx.json\n", ""),
     "subida: path distinto del literal: escaneos"),
    (445, en_job("escaneos", "          retention-days: 14\n", "          retention-days: 90\n"),
     "subida: retention-days distinto del literal: escaneos"),
    (446, en_job("escaneos", "          retention-days: 14\n          if-no-files-found: error\n",
                 "          retention-days: 14\n          if-no-files-found: warn\n"),
     "subida: if-no-files-found distinto del literal: escaneos"),
    (447, en_job("unitarios", PASO_JUNIT_UNITARIOS, PASO_JUNIT_UNITARIOS + PASO_SBOM),
     "subida fuera de su sitio: unitarios"),
    (448, en_job("escaneos", "      - name: sbom\n        if: always()\n", "      - name: sbom\n"),
     "subida: if distinto de always(): escaneos"),
    (449, en_fichero(EJECUTAR_CI, 'DIR_SBOM_ESCANEOS = pathlib.Path(tempfile.gettempdir()) / "canario_sbom"\n',
                     'DIR_SBOM_ESCANEOS = pathlib.Path(tempfile.gettempdir()) / "canario_sbom2"\n'),
     "copia distinta de verificar_escaneos.py: DIR_SBOM"),
    (450, en_fichero(EJECUTAR_CI, 'SBOM_PUBLICABLES = ("api", "caddy", "postgres", "redis", "mailpit", "spa")\n',
                     'SBOM_PUBLICABLES = ("api", "caddy", "postgres", "redis", "spa")\n'),
     "SBOM_PUBLICABLES distinta de IMAGENES mas spa"),
    # 451 a 465, de ejecución del SBOM (la autoprueba de la copia mutada de
    # ejecutar_ci.py no da OK). 452 y 458 rompen el control (el SBOM limpio
    # deja de publicarse con su línea literal) y todos los negativos quedan
    # SIN CONCLUSION: muertos. 463 es la comprobación de tipos y no
    # parse_constant (desviación declarada: el saneado solo admite cadenas, y
    # el entero de version, así que NaN se rechaza por tipo y un mutante sin
    # parse_constant sobreviviría).
    (451, en_fichero(EJECUTAR_CI, "        motivo, componentes, imagen = sbom_publicable(datos, formas, nombre, "
                                  "CONFIG_SBOM[nombre])\n",
                     "        motivo, componentes, imagen = sbom_publicable(datos, formas, nombre, "
                     "CONFIG_SBOM[nombre])\n        motivo = None\n"),
     "FALLA sbom: una propiedad Labels:secreto da SIN CONCLUSION (propiedad fuera de la lista) y ningun fichero"),
    (452, en_fichero(EJECUTAR_CI, '    if doc.get("vulnerabilities", []) != []:\n', '    if "vulnerabilities" in doc:\n'),
     "FALLA sbom: el SBOM de control, limpio y completo, se publica con su linea literal y su sha256"),
    (453, en_fichero(EJECUTAR_CI, '    if doc.get("vulnerabilities", []) != []:\n'
                                  '        return "vulnerabilities no vacia", 0, None\n', ""),
     "FALLA sbom: una vulnerabilidad da SIN CONCLUSION (vulnerabilities no vacia) y ningun fichero"),
    (454, en_fichero(EJECUTAR_CI, '    if any(nombre_propiedad not in listas["propiedades"] for nombre_propiedad in nombres):\n',
                     '    if any(nombre_propiedad not in listas["propiedades"]\n'
                     '           and not nombre_propiedad.startswith("aquasecurity:trivy:Labels:")\n'
                     '           for nombre_propiedad in nombres):\n'),
     "FALLA sbom: una propiedad Labels:secreto da SIN CONCLUSION (propiedad fuera de la lista) y ningun fichero"),
    (455, en_fichero(EJECUTAR_CI, '    if not set(doc) <= set(raiz) or not set(raiz) - {"vulnerabilities"} <= set(doc):\n'
                                  '        return "clave de primer nivel fuera de la lista", 0, None\n', ""),
     ("FALLA sbom: una clave de primer nivel de mas da SIN CONCLUSION (clave de primer nivel fuera de la lista) y "
     "ningun fichero")),
    (456, en_fichero(EJECUTAR_CI, "    if any(subcadena in valor for valor in textos for subcadena in SUBCADENAS_SECRETO):\n"
                                  '        return "subcadena de secreto", 0, None\n', ""),
     "FALLA sbom: secret= en el nombre de un componente da SIN CONCLUSION (subcadena de secreto) y ningun fichero"),
    (457, en_fichero(EJECUTAR_CI, "    if rechazos:\n        return rechazos\n",
                     "    if not validos:\n        return rechazos\n"),
     "FALLA sbom: de dos SBOM, uno malo deja 0 ficheros (todo o nada)"),
    (458, en_fichero(EJECUTAR_CI, "fichero sha256:{hashlib.sha256(datos).hexdigest()}",
                     "fichero sha256:{hashlib.sha256(json.dumps(json.loads(datos)).encode()).hexdigest()}"),
     "FALLA sbom: el SBOM de control, limpio y completo, se publica con su linea literal y su sha256"),
    (459, en_fichero(EJECUTAR_CI, "    if (len(imagenes) != (1 if con_imagen else 0) or otras\n",
                     "    if (len(imagenes) > 1 or otras\n"),
     "FALLA sbom: un SBOM sin ImageID da SIN CONCLUSION (ImageID ausente, repetido o con otra forma) y ningun fichero"),
    (460, en_fichero(EJECUTAR_CI, '        (destino / f"{nombre}.cdx.json").write_bytes(datos)\n',
                     '        (destino / f"{nombre}.cdx.json").write_bytes((origen / f"{nombre}.cdx.json").read_bytes())\n'),
     "FALLA sbom: se publican los bytes leidos una vez aunque el origen cambie despues"),
    (461, en_fichero(EJECUTAR_CI, "    propias = []\n    if not filtrado:\n",
                     '    propias = []\n    if filtrado and nombre == "escaneos":\n'
                     '        publicar_sbom(destinos["origen_sbom"], destinos["sbom"], formas, destinos["nombres_sbom"])\n'
                     "    if not filtrado:\n"),
     "FALLA sbom: con el filtro de la bateria saltado no se publica ningun SBOM"),
    (462, en_fichero(EJECUTAR_CI, "        doc = json.loads(texto, object_pairs_hook=sin_duplicadas)\n",
                     "        doc = json.loads(texto)\n"),
     ("FALLA sbom: vulnerabilities duplicada, primero con contenido y despues vacia da SIN CONCLUSION (clave duplicada) "
     "y ningun fichero")),
    (463, en_fichero(EJECUTAR_CI, "    if not tipos_admitidos(doc):\n"
                                  '        return "valor de un tipo no admitido", 0, None\n', ""),
     ("FALLA sbom: NaN como valor de una propiedad permitida da SIN CONCLUSION (valor de un tipo no admitido) y "
     "ningun fichero")),
    (464, en_fichero(EJECUTAR_CI, "    if datos[:3] == BOM_UTF8:\n"
                                  '        return "BOM delante", 0, None\n', ""),
     "FALLA sbom: un BOM delante da SIN CONCLUSION (BOM delante) y ningun fichero"),
    (465, en_fichero(EJECUTAR_CI, '        texto = datos.decode("utf-8")\n',
                     '        texto = datos.decode("utf-8", "replace")\n'),
     ("FALLA sbom: un byte UTF-8 invalido dentro del nombre de un componente da SIN CONCLUSION (UTF-8 invalido) y "
     "ningun fichero")),
    # 466 a 472 (ronda 2 de C7 + SBOM, seguridad C1 a C3 y QA 2 y 4). 466 a
    # 469, estáticos, las dos reglas que no tenían mutante: overwrite: true y
    # include-hidden-files en with, un env en el paso de subida y el name del
    # paso cambiado. 470 a 472, de ejecución, la exención de la línea del
    # filtro en el junit: por prefijo en vez de por igualdad, cualquier línea
    # SIN CONCLUSION y sin la condición del filtro saltado.
    (466, en_job("web", "          if-no-files-found: error\n",
                 "          if-no-files-found: error\n          overwrite: true\n"),
     "subida: with con claves distintas de las literales: web"),
    (467, en_job("web", "          if-no-files-found: error\n",
                 "          if-no-files-found: error\n          include-hidden-files: true\n"),
     "subida: with con claves distintas de las literales: web"),
    (468, en_job("unitarios", "      - name: junit\n        if: always()\n",
                 "      - name: junit\n        if: always()\n        env:\n          X: uno\n"),
     "subida: paso con claves o nombre distintos de los literales: unitarios"),
    (469, en_job("unitarios", "      - name: junit\n", "      - name: subir\n"),
     "subida: paso con claves o nombre distintos de los literales: unitarios"),
    (470, en_fichero(EJECUTAR_CI, "        if exenta_xml is not None and linea_xml == exenta_xml:\n",
                     "        if exenta_xml is not None and linea_xml.startswith(exenta_xml.split('\"><error')[0]):\n"),
     "FALLA junit: una linea que empieza como la del filtro y sigue con texto no queda exenta"),
    (471, en_fichero(EJECUTAR_CI, "        if exenta_xml is not None and linea_xml == exenta_xml:\n",
                     "        if 'name=\"SIN CONCLUSION' in linea_xml:\n"),
     "FALLA junit: una linea que empieza como la del filtro y sigue con texto no queda exenta"),
    (472, en_fichero(EJECUTAR_CI, "    return lineas[0] if filtrado and len(lineas) == 1 else None\n",
                     "    return lineas[0] if len(lineas) == 1 else None\n"),
     "FALLA junit: sin el filtro saltado no hay ninguna linea exenta"),
    # 473 (cierre del paso 0, seguridad), de ejecución: sin el literal de
    # metadata.component.name, una ruta del anfitrión saldría en el artefacto.
    (473, en_fichero(EJECUTAR_CI, '    if componentes[0].get("name") != NOMBRE_METADATA_SBOM.get(nombre):\n'
                                  '        return "metadata.component.name distinto del literal", 0, None\n', ""),
     "FALLA sbom: una ruta del anfitrion en metadata.component.name da SIN CONCLUSION y ningun fichero"),
    # 474 a 477 (plan Q4 v2.1, §4), estáticos: la lista de versiones arregladas
    # de e). Los mata la comparación por AST con la copia de FORMAS_C4. 474: la
    # forma de la lista relajada, que publicaría cualquier texto.
    (474, en_fichero(ESCANEOS, 'PATRON_ARREGLADAS = re.compile(r"v?[0-9][A-Za-z0-9.+~:_-]{0,63}'
                               '(, v?[0-9][A-Za-z0-9.+~:_-]{0,63}){0,7}")',
                     'PATRON_ARREGLADAS = re.compile(r".+")'),
     "C4 forma cerrada de e) distinta de la copia: PATRON_ARREGLADAS"),
    # 475: la arreglada con la forma de una sola versión (el defecto de antes).
    (475, en_fichero(ESCANEOS, "{campo_cerrado(PATRON_ARREGLADAS, arreglada)}",
                     "{campo_cerrado(PATRON_VERSION, arreglada)}"),
     "C4 forma cerrada de e) distinta de la copia: linea_tupla"),
    # 476: la instalada con la forma de la lista. El original lleva las llaves
    # y la flecha porque la llamada sola sale también en la tabla exacta.
    (476, en_fichero(ESCANEOS, "{campo_cerrado(PATRON_VERSION, instalada)} -> ",
                     "{campo_cerrado(PATRON_ARREGLADAS, instalada)} -> "),
     "C4 forma cerrada de e) distinta de la copia: linea_tupla"),
    # 477: match en vez de fullmatch, con lo que bastaría un principio válido
    # para publicar el campo entero.
    (477, en_fichero(ESCANEOS, "patron.fullmatch(valor)", "patron.match(valor)"),
     "C4 forma cerrada de e) distinta de la copia: campo_cerrado"),
    # 478 a 489 (plan de Mailpit y Caddy v1 y sus correcciones), estáticos y de
    # _reglas_caddy: el Caddy propio. 478 a 481, los ficheros sellados: otra
    # versión de x/net, otra suma, un módulo de más en main.go y sin go.sum.
    (478, en_fichero(GO_MOD_CADDY, "golang.org/x/net v0.64.0", "golang.org/x/net v0.62.0"),
     "CADDY fichero distinto del sellado: proxy/caddy/go.mod"),
    (479, en_fichero(GO_SUM_CADDY, "golang.org/x/net v0.64.0 h1:5", "golang.org/x/net v0.64.0 h1:6"),
     "CADDY fichero distinto del sellado: proxy/caddy/go.sum"),
    (480, en_fichero(MAIN_CADDY, '\t_ "github.com/caddyserver/caddy/v2/modules/standard"\n',
                     '\t_ "github.com/caddyserver/caddy/v2/modules/standard"\n\t_ "example.com/otro"\n'),
     "CADDY fichero distinto del sellado: proxy/caddy/main.go"),
    (481, sin_fichero(GO_SUM_CADDY), "CADDY falta proxy/caddy/go.sum"),
    # 482 a 484, la etapa que compila: go.mod corregido solo, otro Go descargado
    # y la base de sumas apagada.
    (482, en_fichero(PROXY_DOCKERFILE, RUN_CADDY, RUN_CADDY.replace("-mod=readonly", "-mod=mod")),
     "CADDY etapa compilacion_caddy distinta del literal: proxy/Dockerfile"),
    (483, en_fichero(PROXY_DOCKERFILE, ENV_CADDY, ENV_CADDY.replace("GOTOOLCHAIN=local", "GOTOOLCHAIN=auto")),
     "CADDY etapa compilacion_caddy distinta del literal: proxy/Dockerfile"),
    (484, en_fichero(PROXY_DOCKERFILE, ENV_CADDY, ENV_CADDY.replace("GOSUMDB=sum.golang.org", "GOSUMDB=off")),
     "CADDY etapa compilacion_caddy distinta del literal: proxy/Dockerfile"),
    # 485: sin el COPY, la imagen llevaría el binario oficial sin que se viera
    # al construir.
    (485, en_fichero(PROXY_DOCKERFILE, "COPY --from=compilacion_caddy --chown=0:0 /tmp/caddy /usr/bin/caddy\n", ""),
     "CADDY el binario final no sale de compilacion_caddy: proxy/Dockerfile"),
    # 486 a 488, la batería: el negativo de caddy y mailpit sin el control del
    # binario de Go, e) sin mirar el binario y h) sin mirar sus componentes.
    (486, en_fichero(ESCANEOS, " and so_ok and (control_go or nombre not in IMAGENES_GO)\n", " and so_ok\n"),
     "CADDY e) no exige el control del binario de Go: tests/security/verificar_escaneos.py"),
    (487, en_fichero(ESCANEOS, "\n    comprobar_binario_caddy()\n", "\n"),
     "CADDY e) no comprueba el binario propio: tests/security/verificar_escaneos.py"),
    (488, en_fichero(ESCANEOS, "\n    comprobar_componentes_go(sboms, volumen)\n", "\n"),
     "CADDY h) no comprueba los componentes de los binarios de Go: tests/security/verificar_escaneos.py"),
    # 489: un cuarto fichero junto a los sellados.
    (489, nuevo_fichero("proxy/caddy/otro.go", b"package main\n"),
     "CADDY ficheros de mas en proxy/caddy/: ['proxy/caddy/otro.go']"),
    # 490 a 497 (revisión de QA), estáticos: los controles de 486 a 488 no solo
    # se llaman, también se usan y sirven. 490 y 491: los dos negativos sin su
    # control. 492 y 493: una función y una constante distintas de la copia.
    (490, en_fichero(ESCANEOS, "control_sobrante and control_vex_go, f", "control_sobrante, f"),
     "CADDY e) el negativo del VEX no exige sus dos controles: tests/security/verificar_escaneos.py"),
    (491, en_fichero(ESCANEOS, "                 not con_arreglo, control_grave,\n",
                     "                 not con_arreglo, True,\n"),
     "CADDY e) el negativo de vulnerabilidades no exige control_grave: tests/security/verificar_escaneos.py"),
    (492, en_fichero(ESCANEOS, "    return detecta, suprime\n", "    return True, True\n"),
     "CADDY controles_go distinta de la copia: tests/security/verificar_escaneos.py"),
    (493, en_fichero(ESCANEOS, '    "golang.org/x/text": ("v0.42.0", "v0.44.0"),\n', ""),
     "CADDY DIFERENCIAS_BINARIO distinta de la copia: tests/security/verificar_escaneos.py"),
    # 494: una constante cambiada más abajo, sin tocar su línea.
    (494, nuevo_al_final(ESCANEOS, "\nDETECCION_GO += ()\n"),
     "CADDY DETECCION_GO se asigna mas de una vez: tests/security/verificar_escaneos.py"),
    # 495 y 496: la llamada sigue escrita, pero no se llega a ella (un return
    # delante) o queda dentro de una rama.
    (495, en_fichero(ESCANEOS, "\n    comprobar_binario_caddy()\n", "\n    return\n    comprobar_binario_caddy()\n"),
     "CADDY seccion_e puede salir antes de sus comprobaciones: tests/security/verificar_escaneos.py"),
    (496, en_fichero(ESCANEOS, "\n    comprobar_binario_caddy()\n",
                     "\n    if FIJADAS is None:\n        comprobar_binario_caddy()\n"),
     "CADDY e) no comprueba el binario propio: tests/security/verificar_escaneos.py"),
    # 497: la imagen con el binario bueno y arrancando otra cosa.
    (497, nuevo_al_final(PROXY_DOCKERFILE, 'CMD ["sh"]\n'),
     "CADDY CMD o ENTRYPOINT en la etapa final: proxy/Dockerfile"),
    # 498 y 499 (segunda revisión de QA), estáticos: los negativos enteros y con
    # su control, pero midiendo otra cosa: la lista vaciada justo antes y las
    # supresiones que se cruzan en vez de sumarse (siempre vacías).
    (498, en_fichero(ESCANEOS, '        negativo(f"e) {nombre}: ninguna vulnerabilidad {SEVERIDADES} con arreglo',
                     '        con_arreglo = []\n'
                     '        negativo(f"e) {nombre}: ninguna vulnerabilidad {SEVERIDADES} con arreglo'),
     "CADDY e) con_arreglo no es solo lo que da graves_con_arreglo: tests/security/verificar_escaneos.py"),
    (499, en_fichero(ESCANEOS, "suprimidas_total |= {", "suprimidas_total &= {"),
     ("CADDY e) suprimidas_total no es solo la suma de lo suprimido en cada imagen: "
      "tests/security/verificar_escaneos.py")),
    # 500 a 510 (plan de cobertura v1, §1, con sus correcciones), la cobertura
    # de las pruebas unitarias. 500 a 508, estáticos.
    # 500: el original sale de la copia de este fichero, para que al fijar el
    # suelo solo haya que cambiarlo en los dos sitios.
    (500, en_fichero(UNITARIOS, f"\nSUELO_COBERTURA = {COPIAS_COBERTURA['SUELO_COBERTURA']}\n",
                     "\nSUELO_COBERTURA = 1\n"),
     "cobertura: SUELO_COBERTURA distinta de la copia"),
    (501, en_fichero(UNITARIOS, "--no-cache-dir --require-hashes --only-binary :all: --no-deps --target /cov ",
                     "--no-cache-dir --only-binary :all: --no-deps --target /cov "),
     "cobertura: DOCKERFILE_COBERTURA distinta de la copia"),
    # 502: un fichero que baja la cifra, fuera de la cuenta.
    (502, en_fichero(UNITARIOS, '"--source", "/srv/app", "-m", "unittest"',
                     '"--source", "/srv/app", "--omit", "*/gestion.py", "-m", "unittest"'),
     "cobertura: GUION_COBERTURA distinta de la copia"),
    # 503: el suelo sigue escrito y nadie lo usa.
    (503, en_fichero(UNITARIOS, "cumple_suelo(cubiertas, validas, SUELO_COBERTURA)",
                     "cumple_suelo(cubiertas, validas, 0)"),
     "cobertura: comparacion del suelo distinta de la literal"),
    # 504: la forma sin dos puntos, que coverage 7.18.0 también admite.
    (504, en_fichero("app/gestion.py", "\ndef main(argv=None):\n", "\ndef main(argv=None):  # pragma no cover\n"),
     "cobertura: exclusion en app: app/gestion.py"),
    (505, en_job("unitarios", PASO_COBERTURA, ""), "subida ausente: unitarios"),
    (506, en_job("unitarios", "          path: ${{ runner.temp }}/cobertura/cobertura.xml\n",
                 "          path: ${{ runner.temp }}/cobertura\n"), "subida: path distinto del literal: unitarios"),
    (507, en_fichero(EJECUTAR_CI, 'ORIGEN_COBERTURA = pathlib.Path(tempfile.gettempdir()) / "canario_cobertura.xml"\n',
                     'ORIGEN_COBERTURA = pathlib.Path(tempfile.gettempdir()) / "canario_cobertura2.xml"\n'),
     "copia distinta de verificar_unitarios.py: COBERTURA_XML"),
    (508, en_fichero(AUDITAR, '    ("tests/security/requisitos_cobertura.txt", "/repo/requisitos_cobertura.txt", '
                              '"coverage"),\n', ""),
     f"FICHEROS_PIP distinta del literal: {AUDITAR}"),
    # 509 y 510, de ejecución: el XML publicado sin pasar por los detectores y
    # publicado con el filtro de la batería saltado.
    (509, en_fichero(EJECUTAR_CI, '    for indice, renglon in enumerate(informe.split("\\n")):\n'
                                  "        if detector_exacto(renglon, formas):\n"
                                  '            return f"posible secreto, detector exacto, linea {indice}"\n'
                                  "        if detector_forma(renglon) is not None:\n"
                                  '            return f"posible secreto, detector de forma, linea {indice}"\n', ""),
     "FALLA cobertura: una linea secret= da SIN CONCLUSION y ningun fichero"),
    (510, en_fichero(EJECUTAR_CI, "    propias = []\n    if not filtrado:\n",
                     '    propias = []\n    if filtrado and nombre == "unitarios":\n'
                     '        publicar_cobertura(destinos["origen_cobertura"], destinos["cobertura"], formas)\n'
                     "    if not filtrado:\n"),
     "FALLA cobertura: con el filtro de la bateria saltado no se publica"),
    # 511 y 512 (plan de cobertura y Dependabot v1, §2, con sus correcciones),
    # estáticos: dependabot.yml sin el bloque de docker y pip sin espera.
    (511, sin_bloque(DEPENDABOT, "  - package-ecosystem: docker\n", "  # Solo mira las dependencias directas"),
     "dependabot.yml distinto del literal"),
    (512, en_fichero(DEPENDABOT, PIP_DEPENDABOT, PIP_DEPENDABOT.replace("default-days: 14", "default-days: 0")),
     "dependabot.yml distinto del literal"),
    # 513 (plan de Mailpit y Caddy v1, corrección 3), estático: h) aceptaría un
    # mailpit compilado con el Go anterior, el de las vulnerabilidades HIGH.
    (513, en_fichero(ESCANEOS, '    {"name": "golang.org/x/net", "version": "v0.65.0"},\n'
                               '    {"name": "stdlib", "version": "v1.27.5"},\n',
                     '    {"name": "golang.org/x/net", "version": "v0.65.0"},\n'
                     '    {"name": "stdlib", "version": "v1.27.4"},\n'),
     "CADDY COMPONENTES_MAILPIT distinta de la copia: tests/security/verificar_escaneos.py"),
]
# Los mutantes cuyo motivo esperado sale como SIN CONCLUSION, no como motivo.
MUTANTES_SIN_CONCLUSION = {93, 264, 265}
# Los de K5, que dependen del control positivo de K5 (estático y de ejecución).
MUTANTES_K5 = {*range(71, 76), *range(82, 238), *range(262, 266)}
# Los que se miden también con la autoprueba de la copia mutada de
# ejecutar_ci.py; dependen del control de ejecución.
MUTANTES_EJECUCION = {190, 191, 207, 208, 209, 214, 215, 216, 263, 281, 282, *range(290, 297), *range(320, 326),
                      329, 330, 332, 333, 341, 346, 348, 349, 356, *range(434, 440), *range(451, 466),
                      *range(470, 474), 509, 510}
# Los que se miden con la autoprueba de la copia mutada de verificar_registro.py
# (plan diez v3.6, §5); dependen del control del registro.
MUTANTES_REGISTRO = {297, 298, 306}
# Control del registro: su autoprueba real tiene que dar OK y contener estas
# líneas, las de los casos que rompen los mutantes 297, 298 y 306.
LINEAS_CONTROL_REGISTRO = (
    "PASA  autoprueba: el brazo da los bytes literales del 422 y del registro",
    "PASA  autoprueba: la primera parte del brazo no cierra las cabeceras",
    "PASA  autoprueba: el token desconocido de p) es canonico para leer_token",
)
# Los que se miden con la autoprueba de la copia mutada de
# auditar_dependencias.py; dependen del control de la auditoría.
MUTANTES_AUDITORIA = {234, 235, *range(239, 247)}
# Los de los overrides de la SPA (plan semver B v1.2, §3); dependen del
# control (b) de los overrides.
MUTANTES_OVERRIDES = set(range(398, 408))
# QV (plan QV v2.1, §3): el 414 (@angular/build ya en la vite 8.3.7) depende
# del control de frontera: con la 8.3.6, justo antes de la arreglada, no sale
# ningún motivo.
MUTANTES_FRONTERA = {414}
# Control de la auditoría: su autoprueba real tiene que dar OK y contener
# estas líneas, las de los casos que rompen los mutantes 234, 235 y 239 a 246.
LINEAS_CONTROL_AUDITORIA = (
    "PASA  a) control: pip-audit con un aviso da FALLA con su identificador en una linea sangrada",
    "PASA  a) un aviso low con arreglo da FALLA (ninguna severidad se ignora)",
    "PASA  a) R6: npm_audit lanza el argv literal completo de npm_control",
    "PASA  a) R6: npm_audit lanza npm_control con timeout 600",
    "PASA  a) R6: npm_version lanza el argv literal completo, con --network none, y timeout 120",
    "PASA  a) plazo, control: con el plazo amplio el subprocess.run falso recibe timeout 600",
    "PASA  a) plazo: con 30 s restantes el subprocess.run falso recibe timeout 30",
    "PASA  a) plazo agotado: ninguna llamada y la linea literal SIN CONCLUSION npm: plazo agotado",
    "PASA  a) plazo: con el plazo principal agotado la limpieza lanza sus 5 docker rm",
    "PASA  a) plazo: un goteo en metadatos_registro da la linea literal SIN CONCLUSION npm: plazo agotado",
)
# Control de ejecución: la autoprueba real tiene que dar OK y contener estas
# líneas, las de los casos que los mutantes de ejecución tienen que romper.
LINEAS_CONTROL_EJECUCION = (
    "PASA  filtro: un token sintetico da la linea literal (forma: base64url de 43 o mas, linea 1)",
    "PASA  filtro: el token sintetico no sale en la linea del filtro",
    "PASA  ruff: dos lineas EXE001 dan FALLA ruff: EXE001 x2, sin la ruta",
    "PASA  medida: una MEDIDA valida se publica intacta y su linea sangrada no",
    "PASA  medida: una MEDIDA con texto libre da la linea del filtro",
    "PASA  medida: una MEDIDA valida seguida de texto libre da la linea del filtro (fullmatch)",
    "PASA  medida: una MEDIDA con forma cerrada y un secreto con forma de numero la para el detector exacto",
    "PASA  medida: una MEDIDA con 8 cifras enteras da la linea del filtro",
    "PASA  medida: publicar_medida salta inf, nan y None y los anota en lineas sangradas",
    "PASA  medida: intervalo de la mediana con n = 40 es (14, 27)",
    "PASA  filtro: la salida con PENDIENTE publica exactamente sus dos lineas",
    "PASA  filtro: la linea sangrada del resumen de PENDIENTES no se publica",
    "PASA  colgada p: una respuesta 503 da responde, no colgada",
    "PASA  fin p: una consulta activa de canario-api da False",
    "PASA  medida: intervalo de la mediana al 99 % con n = 40 es (12, 29)",
    "PASA  tiempos: camino menos 422 (800, 1000) us da SIN CONCLUSION",
    "PASA  tiempos: control (1500, 2000) us da PASA",
    "PASA  tiempos: control (2001, 2501) us da SIN CONCLUSION",
    "PASA  tiempos: entre caminos (-500, 100) us da SIN CONCLUSION",
    "PASA  tiempos: una anchura de 200 us exacta sigue midiendo",
    "PASA  tiempos: a 80 muestras se decide con el IC",
    "PASA  orden n: 3 y 4 a 520 ms y las pruebas a 1021 ms dan valido con margenes 500, 988 y 508 ms",
    "PASA  orden n: pruebas pegadas a 3 y 4 dan SIN CONCLUSION",
    "PASA  orden n: pruebas 1.6 s despues dan SIN CONCLUSION",
    "PASA  orden n: 3 y 4 demasiado pronto dan SIN CONCLUSION",
    "PASA  vigilancia n: dos fases de 2 sesiones sobre las 4 filas dan PASA (maximo 2, hueco 10 ms)",
    "PASA  vigilancia n: un maximo de 3 da FALLA",
    "PASA  vigilancia n: un maximo de 1 da SIN CONCLUSION",
    "PASA  vigilancia n: un hueco de 60 ms da SIN CONCLUSION",
    "PASA  vigilancia n: solo 2 filas vistas da SIN CONCLUSION",
    "PASA  vigilancia n: una fase con 3 da FALLA",
    "PASA  vigilancia n: una tupla fuera del mapa de ctid da SIN CONCLUSION",
    "PASA  vigilancia n: un ctid distinto al final da SIN CONCLUSION",
    "PASA  vigilancia n: un maximo de 3 con un hueco de 60 ms da FALLA",
    "PASA  vigilancia n: dos tuplas en una sesion dan SIN CONCLUSION",
    "PASA  vigilancia n: una cobertura incompleta da SIN CONCLUSION",
    "PASA  orden n: una marca que falta da SIN CONCLUSION",
    "PASA  spa ventana: la pareja GET 200 de la lista da PASA",
    "PASA  spa ventana: un GET de mas en la navegacion da FALLA",
    "PASA  spa ventana: una peticion sin respuesta antes de la marca da SIN CONCLUSION",
    "PASA  spa reposo: una peticion sin cierre sigue abierta",
    "PASA  spa ventana: una peticion con requestfailed cierra su pareja",
    "PASA  spa ventana: el cuerpo abortado de una peticion ya respondida no es un evento de mas",
    "PASA  spa ventana: un fallo_cuerpo sin su respuesta en la ventana se ignora",
    "PASA  spa ventana: un fallo de una peticion sin respuesta cierra su pareja como fallo y da FALLA",
    "PASA  spa ventana: una respuesta y un fallo del mismo id dan FALLA",
    "PASA  spa ventana: con esperados vacios, un evento en la ventana da FALLA",
    # C7 + SBOM (plan v2.2, §2.2 a §2.4): los casos que rompen 434 a 439 y
    # 451 a 465.
    "PASA  junit: un SIN CONCLUSION sale como error, nunca como exito",
    "PASA  junit: con una linea secret= el junit solo lleva la linea del filtro",
    "PASA  junit: una linea secret= que llegara al XML no se escribe y da su detector, su motivo y su linea",
    "PASA  junit: U+0001 y U+FFFE, que XML 1.0 no admite, se quitan y el resto se escapa",
    "PASA  resumen: con una linea secret= el resumen solo lleva la linea del filtro",
    "PASA  resumen: tres comillas invertidas quedan dentro de una valla de cuatro",
    "PASA  sbom: el SBOM de control, limpio y completo, se publica con su linea literal y su sha256",
    "PASA  sbom: una propiedad Labels:secreto da SIN CONCLUSION (propiedad fuera de la lista) y ningun fichero",
    "PASA  sbom: una vulnerabilidad da SIN CONCLUSION (vulnerabilities no vacia) y ningun fichero",
    ("PASA  sbom: una clave de primer nivel de mas da SIN CONCLUSION (clave de primer nivel fuera de la lista) y "
     "ningun fichero"),
    "PASA  sbom: secret= en el nombre de un componente da SIN CONCLUSION (subcadena de secreto) y ningun fichero",
    "PASA  sbom: de dos SBOM, uno malo deja 0 ficheros (todo o nada)",
    "PASA  sbom: un SBOM sin ImageID da SIN CONCLUSION (ImageID ausente, repetido o con otra forma) y ningun fichero",
    "PASA  sbom: se publican los bytes leidos una vez aunque el origen cambie despues",
    "PASA  sbom: con el filtro de la bateria saltado no se publica ningun SBOM",
    ("PASA  sbom: vulnerabilities duplicada, primero con contenido y despues vacia da SIN CONCLUSION (clave duplicada) "
     "y ningun fichero"),
    ("PASA  sbom: NaN como valor de una propiedad permitida da SIN CONCLUSION (valor de un tipo no admitido) y "
     "ningun fichero"),
    "PASA  sbom: un BOM delante da SIN CONCLUSION (BOM delante) y ningun fichero",
    "PASA  junit: una linea que empieza como la del filtro y sigue con texto no queda exenta",
    "PASA  junit: sin el filtro saltado no hay ninguna linea exenta",
    "PASA  sbom: una ruta del anfitrion en metadata.component.name da SIN CONCLUSION y ningun fichero",
    ("PASA  sbom: un byte UTF-8 invalido dentro del nombre de un componente da SIN CONCLUSION (UTF-8 invalido) y "
     "ningun fichero"),
    # Cobertura: el control de su bloque y los casos que rompen 509 y 510.
    "PASA  cobertura: el XML de control se publica con su linea literal y su sha256",
    "PASA  cobertura: una linea secret= da SIN CONCLUSION y ningun fichero",
    "PASA  cobertura: con el filtro de la bateria saltado no se publica",
)
# S2: lo que publica el filtro con el token sintético, con el original (el
# control) y con el mutante 190 (la guarda). Literales escritos a mano.
TOKEN_SINTETICO = "AbC-_" * 8 + "xyz"
LINEA_TOKEN_ORIGINAL = ("SIN CONCLUSION filtro: posible secreto en la salida de prueba "
                        "(forma: base64url de 43 o mas, linea 1)")
LINEA_TOKEN_GUARDA = ("SIN CONCLUSION filtro: posible secreto en la salida de prueba "
                      "(forma: fuera del conjunto, linea 1)")
LINEA_TOKEN_NO_SALE = "PASA  filtro: el token sintetico no sale en la linea del filtro"

FUERA_DEL_SUBCONJUNTO = [
    ("ancla", en_fichero(CI, "\npermissions: {}\n", "\npermissions: &p {}\n")),
    ("<<:", en_job("ruff", "    timeout-minutes: 10\n", "    timeout-minutes: 10\n    <<: {}\n")),
    ("clave duplicada", en_job("ruff", "    timeout-minutes: 10\n", "    timeout-minutes: 10\n    timeout-minutes: 10\n")),
    ("tabulador", en_fichero(CI, "\npermissions: {}\n", "\npermissions:\t{}\n")),
    ("flujo {...}", en_fichero(CI, "\npermissions: {}\n", "\npermissions: {contents: read}\n")),
    ("flujo [...]", en_fichero(CI, "    branches:\n      - main\n", "    branches: [main]\n")),
]


# ---------------------------------------------------------------------------

def cargar_arbol(raiz):
    """Los ficheros versionados y los nuevos no ignorados (git ls-files), como
    bytes. Los ignorados (secrets/*.txt, node_modules) no entran."""
    r = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=raiz,
                       capture_output=True, timeout=120, check=False)
    if r.returncode != 0:
        raise SystemExit("PARADA: git ls-files fallo")
    arbol = {}
    for ruta in sorted(set(r.stdout.decode("utf-8").split("\0")) - {""}):
        fichero = raiz / ruta
        if fichero.is_file() and not fichero.is_symlink():
            arbol[ruta] = fichero.read_bytes()
    return arbol


def control_k5_estatico(arbol):
    """Control positivo de K5 (plan v9): pasa(r.out == "x", "lit"),
    pendiente("lit") (plan C5.4 v2.1), p(f"   {r.err!r}"), p("literal") y
    p(f"   {x!r}") no dan ningún motivo, ni las formas permitidas de la pasada
    mínima (las de CONTROL_K5)."""
    copia = dict(arbol)
    nuevo_al_final(WEB, CONTROL_K5)(copia)
    motivos, sin_conclusion = revisar(copia)
    ok = not motivos and not sin_conclusion
    p(("PASA  " if ok else "SIN CONCLUSION ") + "control K5: una condicion con r.out, un literal en pendiente(), un !r "
      "sangrado, un literal, una variable con !r, un literal no vacio + x, el re-raise desnudo, sys.exit con enteros, "
      "getattr de una constante que no escribe (tambien sys.argv) y un assert sin mensaje no dan motivo")
    return ok


def _funcion_de(fuente, nombre):
    """El código de la función nombre de un fichero del árbol, solo ella."""
    arbol_ast = ast.parse(fuente)
    funciones = [f for f in arbol_ast.body if isinstance(f, ast.FunctionDef) and f.name == nombre]
    if len(funciones) != 1:
        return None
    return compile(ast.Module(body=funciones, type_ignores=[]), nombre, "exec")


def control_k5_ejecucion(arbol):
    """Control de ejecución de K5c (plan v9): la p() real de web (con
    lineas_salida) y la de ejecutar_ci.py (sin ella) imprimen
    p("PASA  a\\nPASA  b") como UNA sola línea con el \\n literal, y la cabecera
    ERROR INESPERADO, partida como en las baterías, la sigue publicando el
    filtrar() real de ejecutar_ci.py. Literales escritos a mano."""
    codigo_web = _funcion_de(arbol[WEB].decode("utf-8"), "p")
    codigo_ci = _funcion_de(arbol[EJECUTAR_CI].decode("utf-8"), "p")
    codigo_filtro = _funcion_de(arbol[EJECUTAR_CI].decode("utf-8"), "filtrar")
    codigo_imprimible = _funcion_de(arbol[EJECUTAR_CI].decode("utf-8"), "imprimible")
    if None in (codigo_web, codigo_ci, codigo_filtro, codigo_imprimible):
        p("SIN CONCLUSION control K5 (ejecucion): falta p(), filtrar() o imprimible()")
        return False
    web = {"lineas_salida": []}
    exec(codigo_web, web)  # noqa: S102 - solo la función p() del fichero, para medirla
    ci = {}
    exec(codigo_ci, ci)  # noqa: S102
    filtro = {"CABECERA_SECCION": CABECERA_SECCION, "PREFIJOS_PUBLICABLES": PREFIJOS_PUBLICABLES,
              "CABECERA_ERROR": CABECERA_ERROR}
    exec(codigo_imprimible, filtro)  # noqa: S102
    exec(codigo_filtro, filtro)  # noqa: S102
    salida = io.StringIO()
    with contextlib.redirect_stdout(salida):
        web["p"]("PASA  a\nPASA  b")
        ci["p"]("PASA  a\nPASA  b")
    una_linea = salida.getvalue() == "PASA  a\\nPASA  b\nPASA  a\\nPASA  b\n" and web["lineas_salida"] == [
        "PASA  a\\nPASA  b"]
    cabecera = io.StringIO()
    with contextlib.redirect_stdout(cabecera):
        web["p"]("ERROR INESPERADO:")
        web["p"](f"   {'Traceback (most recent call last):' + chr(10) + 'PASA  falsa'!r}")
    publicadas = filtro["filtrar"](cabecera.getvalue().encode("utf-8"))
    ok = una_linea and publicadas == ["ERROR INESPERADO:"]
    p(("PASA  " if ok else "SIN CONCLUSION ") + "control K5 (ejecucion): p() imprime un salto como \\n en una sola "
      "linea y la cabecera ERROR INESPERADO se publica sola")
    return ok


def autoprueba_de(arbol):
    """La autoprueba de la copia de ejecutar_ci.py del árbol, en un subproceso
    con -I y con su modos_montaje.py al lado (lo carga desde la ruta de
    ejecutar_ci.py). Devuelve (código, líneas). Nunca se imprime la salida."""
    with tempfile.TemporaryDirectory() as temporal:
        base = pathlib.Path(temporal)
        (base / "ejecutar_ci.py").write_bytes(arbol[EJECUTAR_CI])
        (base / "modos_montaje.py").write_bytes(arbol[MODOS])
        r = subprocess.run([sys.executable, "-I", str(base / "ejecutar_ci.py"), "autoprueba"], capture_output=True,
                           timeout=600, check=False)
    return r.returncode, r.stdout.decode("utf-8", "replace").splitlines()


def autoprueba_auditoria_de(arbol):
    """La autoprueba de la copia de auditar_dependencias.py del árbol, sin
    Docker ni red, en un subproceso con -I y en un temporal con sus dos
    módulos al lado (los carga desde su propia ruta). Devuelve (código,
    líneas). Nunca se imprime la salida. Deja auditoria_autoprueba.txt en el
    directorio temporal del sistema, como cualquier ejecución de la
    autoprueba."""
    with tempfile.TemporaryDirectory() as temporal:
        base = pathlib.Path(temporal)
        for ruta in (AUDITAR, LITERALES, MODOS):
            (base / ruta.rsplit("/", 1)[1]).write_bytes(arbol[ruta])
        r = subprocess.run([sys.executable, "-I", str(base / "auditar_dependencias.py"), "autoprueba"], cwd=base,
                           capture_output=True, timeout=600, check=False)
    return r.returncode, r.stdout.decode("utf-8", "replace").splitlines()


def control_auditoria(arbol):
    """Control de los mutantes 234, 235 y 239 a 246: la autoprueba real de la
    auditoría da OK y contiene los casos que esos mutantes rompen."""
    try:
        codigo, lineas = autoprueba_auditoria_de(arbol)
    except Exception:  # noqa: BLE001
        # Cualquier fallo del propio control: SIN CONCLUSION, no un PASA.
        codigo, lineas = None, []
    ok = (codigo == 0 and lineas[-1:] == ["RESULTADO GLOBAL: OK"]
          and all(linea in lineas for linea in LINEAS_CONTROL_AUDITORIA))
    p(("PASA  " if ok else "SIN CONCLUSION ") + "control de la auditoria: la autoprueba real de auditar_dependencias "
      "da OK con su caso de pip-audit, el de un aviso low y los de R6 y el plazo")
    return ok


def autoprueba_registro_de(arbol):
    """La autoprueba de la copia de verificar_registro.py del árbol (la del
    brazo, sin Docker), en un subproceso con -I y con su modos_montaje.py al
    lado (lo carga desde su propia ruta). Devuelve (código, líneas). Nunca se
    imprime la salida."""
    with tempfile.TemporaryDirectory() as temporal:
        base = pathlib.Path(temporal)
        (base / "verificar_registro.py").write_bytes(arbol[REGISTRO])
        (base / "modos_montaje.py").write_bytes(arbol[MODOS])
        r = subprocess.run([sys.executable, "-I", str(base / "verificar_registro.py"), "autoprueba"], cwd=base,
                           capture_output=True, timeout=600, check=False)
    return r.returncode, r.stdout.decode("utf-8", "replace").splitlines()


def control_registro(arbol):
    """Control de los mutantes 297, 298 y 306: la autoprueba real del registro da
    OK y contiene los casos que esos mutantes rompen."""
    try:
        codigo, lineas = autoprueba_registro_de(arbol)
    except Exception:  # noqa: BLE001
        # Cualquier fallo del propio control: SIN CONCLUSION, no un PASA.
        codigo, lineas = None, []
    ok = (codigo == 0 and lineas[-1:] == ["RESULTADO GLOBAL: OK"]
          and all(linea in lineas for linea in LINEAS_CONTROL_REGISTRO))
    p(("PASA  " if ok else "SIN CONCLUSION ") + "control del registro: la autoprueba real del brazo de "
      "verificar_registro da OK con sus bytes literales y la primera parte sin cerrar las cabeceras")
    return ok


def control_overrides(arbol):
    """Control (b) de los mutantes 398 a 407: con solo @angular/build en la
    semver 7.8.6, el override sigue haciendo falta, así que el árbol no da
    ningún motivo ni SIN CONCLUSION. Si la regla diera rojo también aquí, un
    mutante que la hace saltar no probaría nada."""
    copia = dict(arbol)
    try:
        en_fichero(LOCK_SPA, ANCLA_BUILD_SPA, '        "sass-embedded": "1.104.1",\n        "semver": "7.8.6",')(copia)
        motivos, sin_conclusion = revisar(copia)
        ok = not motivos and not sin_conclusion
    except (MutanteDefectuoso, KeyError, UnicodeDecodeError):
        # El ancla no está una sola vez o falta el lock: SIN CONCLUSION, no un PASA.
        ok = False
    p(("PASA  " if ok else "SIN CONCLUSION ") + "control de los overrides: con solo @angular/build en la semver "
      "7.8.6 el override sigue haciendo falta y no sale ningun motivo")
    return ok


def control_frontera(arbol):
    """Control de frontera del mutante 414: con @angular/build declarando
    vite 8.3.6, la última anterior a la arreglada (8.3.7), el override sigue
    haciendo falta y el árbol no da ningún motivo ni SIN CONCLUSION. Si
    diera rojo, el 414 no probaría que el umbral está justo en la 8.3.7."""
    copia = dict(arbol)
    try:
        en_fichero(LOCK_SPA, ANCLA_VITE_BUILD_SPA, '        "vite": "8.3.6",')(copia)
        motivos, sin_conclusion = revisar(copia)
        ok = not motivos and not sin_conclusion
    except (MutanteDefectuoso, KeyError, UnicodeDecodeError):
        # El ancla no está una sola vez o falta el lock: SIN CONCLUSION, no un PASA.
        ok = False
    p(("PASA  " if ok else "SIN CONCLUSION ") + "control de frontera de vite: con @angular/build en la vite 8.3.6 "
      "el override sigue haciendo falta y no sale ningun motivo")
    return ok


# Autoprueba del índice de ligaduras (paso 1 del plan verificar-ci-rapido
# v3.1), en cada ejecución. Módulo literal escrito a mano: UNICO tiene una
# sola ligadura (la lectura de LECTURA es Load y no cuenta); DOBLE, dos
# asignaciones; AUMENTADO, EN_FOR y EN_FUNCION, una asignación de nivel de
# módulo y otra ligadura (un +=, un for, una asignación dentro de una
# función). En esos tres solo la multiplicidad del índice decide el None.
RUTA_LIGADURAS = "autoprueba/ligaduras.py"
MODULO_LIGADURAS = (b"UNICO = 'valor unico'\n"
                    b"LECTURA = UNICO\n"
                    b"DOBLE = 'primera'\n"
                    b"DOBLE = 'segunda'\n"
                    b"AUMENTADO = 'base'\n"
                    b"AUMENTADO += 'resto'\n"
                    b"EN_FOR = 'antes del for'\n"
                    b"for EN_FOR in ('a', 'b'):\n"
                    b"    pass\n"
                    b"EN_FUNCION = 'nivel de modulo'\n"
                    b"\n"
                    b"\n"
                    b"def cambia():\n"
                    b"    global EN_FUNCION\n"
                    b"    EN_FUNCION = 'dentro de la funcion'\n")
# Oráculo literal, escrito a mano: no sale del código que se prueba.
ESPERADO_LIGADURAS = (("UNICO", "valor unico"), ("DOBLE", None), ("AUMENTADO", None), ("EN_FOR", None),
                      ("EN_FUNCION", None))
NOMBRES_MULTIPLICIDAD = ("AUMENTADO", "EN_FOR", "EN_FUNCION")
# T y T': la misma ruta y solo una ligadura distinta (el for liga OTRO o
# VALOR). Con la misma ruta, una caché con la ruta como clave los cruzaría.
LIGADURAS_T = (b"VALOR = 'a'\n"
               b"for OTRO in ():\n"
               b"    pass\n")
LIGADURAS_T_PRIMA = (b"VALOR = 'a'\n"
                     b"for VALOR in ():\n"
                     b"    pass\n")
ESPERADO_T = ("a", None, "a", None)
# Fichero ausente del árbol y contenidos que no se analizan (sintaxis rota y
# bytes que no son UTF-8): para cualquier nombre, None y el índice vacío
# constante, como el módulo vacío de _modulo.
NO_ANALIZABLES = (b"UNICO = (\n", b"\xff\xfe")


def _valor_directo(modulo, nombre):
    """El _valor_unico de antes del índice, con su ast.walk por llamada. Solo
    para el control de control_ligaduras: comprueba que el oráculo literal
    describe de verdad los módulos de prueba."""
    ligaduras = [n for n in ast.walk(modulo) if isinstance(n, ast.Name) and n.id == nombre
                 and not isinstance(n.ctx, ast.Load)]
    asignaciones = [n for n in modulo.body if isinstance(n, ast.Assign) and len(n.targets) == 1
                    and isinstance(n.targets[0], ast.Name) and n.targets[0].id == nombre]
    return asignaciones[0].value if len(ligaduras) == 1 and len(asignaciones) == 1 else None


def control_ligaduras():
    """Autoprueba del índice de ligaduras de _valor_unico, sin el árbol real.
    Control: el recorrido directo de antes da los valores literales en los
    tres módulos de prueba; si no, el oráculo no los describe y la prueba no
    dice nada (SIN CONCLUSION). Sensibilidad: el oráculo distingue un índice
    sin multiplicidad (con una ligadura por nombre, AUMENTADO, EN_FOR y
    EN_FUNCION darían su valor y no None); si no, la prueba no vería ese
    defecto (SIN CONCLUSION). Prueba: _valor_unico con el índice real da los
    valores literales, T y T' no se cruzan aunque se alternen con la misma
    ruta (es lo que detecta una caché con la ruta como clave), y un fichero
    ausente o no analizable da None con el índice vacío; si no, FALLA (es un
    defecto demostrado del código, no una prueba sin valor). Devuelve True
    solo si todo PASA: si no, bateria() no da por buenos los mutantes ni los
    casos de YAML."""
    nombres = tuple(nombre for nombre, _ in ESPERADO_LIGADURAS)
    esperado = dict(ESPERADO_LIGADURAS)
    try:
        # Control, con ast.parse propio y no el de la caché.
        directo = tuple((nombre, _literal(_valor_directo(ast.parse(MODULO_LIGADURAS.decode("utf-8")), nombre)))
                        for nombre in nombres)
        directo_t = tuple(_literal(_valor_directo(ast.parse(c.decode("utf-8")), "VALOR"))
                          for c in (LIGADURAS_T, LIGADURAS_T_PRIMA, LIGADURAS_T, LIGADURAS_T_PRIMA))
        control = directo == ESPERADO_LIGADURAS and directo_t == ESPERADO_T
        # Prueba, con el índice real.
        arbol = {RUTA_LIGADURAS: MODULO_LIGADURAS}
        con_indice = tuple((nombre, _literal(_valor_unico(arbol, RUTA_LIGADURAS, nombre))) for nombre in nombres)
        arbol_t, arbol_t_prima = {RUTA_LIGADURAS: LIGADURAS_T}, {RUTA_LIGADURAS: LIGADURAS_T_PRIMA}
        con_indice_t = tuple(_literal(_valor_unico(a, RUTA_LIGADURAS, "VALOR"))
                             for a in (arbol_t, arbol_t_prima, arbol_t, arbol_t_prima))
        vacios = [({}, RUTA_LIGADURAS)] + [({RUTA_LIGADURAS: c}, RUTA_LIGADURAS) for c in NO_ANALIZABLES]
        sin_indice = all(_valor_unico(a, r, "UNICO") is None and _ligaduras_fichero(a, r) is _INDICE_VACIO
                         for a, r in vacios)
        prueba = con_indice == ESPERADO_LIGADURAS and con_indice_t == ESPERADO_T and sin_indice
        # Sensibilidad: un índice sin multiplicidad (una ligadura por
        # nombre) sobre el mismo módulo. Se construye aparte, con ast.parse
        # y ast.walk propios: si saliera del índice real, un defecto de la
        # caché estropearía también la variante y la prueba no lo vería.
        modulo = ast.parse(MODULO_LIGADURAS.decode("utf-8"))
        completo = {}
        for nodo in ast.walk(modulo):
            if isinstance(nodo, ast.Name) and not isinstance(nodo.ctx, ast.Load):
                completo.setdefault(nodo.id, []).append(nodo)
        variante = {nombre: _literal(_valor_con_ligaduras(modulo, completo.get(nombre, [])[:1], nombre))
                    for nombre in NOMBRES_MULTIPLICIDAD}
        sensible = all(variante[nombre] != esperado[nombre] for nombre in NOMBRES_MULTIPLICIDAD)
    except Exception:  # noqa: BLE001
        # Cualquier fallo de la propia autoprueba: SIN CONCLUSION, no un PASA.
        control, sensible, prueba = False, False, False
    p(("PASA  " if control else "SIN CONCLUSION ") + "control del indice de ligaduras: el recorrido directo da los "
      "valores literales del modulo de prueba y de T y T'")
    p(("PASA  " if sensible else "SIN CONCLUSION ") + "sensibilidad del indice de ligaduras: el oraculo distingue "
      "un indice sin multiplicidad")
    if not (control and sensible):
        p("SIN CONCLUSION indice de ligaduras: el control o la sensibilidad fallo")
        return False
    p(("PASA  " if prueba else "FALLA ") + "indice de ligaduras: _valor_unico da los valores literales, T y T' "
      "no se cruzan en la cache y un fichero ausente o no analizable da None")
    return prueba


# Autoprueba del índice de _reglas_medida (paso 2 del plan verificar-ci-rapido
# v3.1), en cada ejecución. Los módulos de prueba son bytes literales escritos
# a mano: así verificar_ci.py no tiene ningún def de nivel de módulo con un
# nombre de FUNCIONES_MEDIDA o FUNCIONES_COPIA ni ningún p() que empiece por
# MEDIDA, que la propia regla le reprocharía. La ruta está en tests/security/
# (una fuera la filtraría la regla) y no existe en el árbol real.
RUTA_MEDIDA = "tests/security/medida_prueba.py"
# Una sentencia por línea y sin líneas en blanco: los números de línea de los
# motivos son los de esta lista. La clase C va antes que g, porque solo así un
# índice ordenado por línea da otro orden que ast.walk (sus llamadas están un
# nivel más abajo y ast.walk las da después de las de g).
MODULO_MEDIDA = (b'def publicar_medida(nombre, valores):\n'
                 b'    p(f"MEDIDA {nombre} " + "x")\n'
                 b'def intervalo_mediana(m):\n'
                 b'    return 1\n'
                 b'def intervalo_mediana(m):\n'
                 b'    return 1\n'
                 b'def veredicto_control(a):\n'
                 b'    return 0\n'
                 b'def resumen_muestras(m):\n'
                 b'    return {"k_ok": m}\n'
                 b'class C:\n'
                 b'    def publicar_medida(self):\n'
                 b'        p("MEDIDA en clase")\n'
                 b'        publicar_medida("n_ok", x)\n'
                 b'def g():\n'
                 b'    p("MEDIDA fuera")\n'
                 b'    p("MEDIDA fuera")\n'
                 b'    print("   MEDIDA sangrada")\n'
                 b'    solo_terminal("MEDIDA" if x else "y")\n'
                 b'    x.p("MEDIDA atributo")\n'
                 b'    publicar_medida("n_ok", {"k_ok": 1})\n'
                 b'    publicar_medida("n_mal", {"k_ok": 1})\n'
                 b'    publicar_medida(n, {"k_ok": 1})\n'
                 b'    publicar_medida("n_ok", {"k_mal": 1})\n'
                 b'    publicar_medida("n_ok", x)\n'
                 b'    publicar_medida("n_ok")\n'
                 b'    x.publicar_medida("n_mal", {})\n')
# La referencia de prueba: las listas literales y las 16 funciones, con la
# misma firma que en el módulo. intervalo_mediana está dos veces y la última
# decide: con "return 1" las dos copias del módulo son iguales y con
# "return 2" son distintas. Es el par de REFERENCIA con la batería fija: una
# caché de volcados de referencia con la ruta como clave los cruzaría.
REFERENCIA_MEDIDA_COMUN = (b'NOMBRES_MEDIDA = ["n_ok"]\n'
                           b'CLAVES_MEDIDA = ["k_ok"]\n'
                           b'def publicar_medida(nombre, valores):\n'
                           b'    p(f"MEDIDA {nombre} " + "x")\n'
                           b'def resumen_muestras(m):\n'
                           b'    return {"k_ok": m}\n'
                           b'def intervalo_mediana(m):\n'
                           b'    return 1\n'
                           b'def resumen_pareado(m):\n'
                           b'    return {"k_ok": m}\n'
                           b'def intervalo_mediana_99(a):\n'
                           b'    return 0\n'
                           b'def resumen_pareado_99(m):\n'
                           b'    return {"k_ok": m}\n'
                           b'def veredicto_entre_caminos(a):\n'
                           b'    return 0\n'
                           b'def veredicto_camino_422(a):\n'
                           b'    return 0\n'
                           b'def veredicto_control(a):\n'
                           b'    return 1\n'
                           b'def decidir_parada(a):\n'
                           b'    return 0\n'
                           b'def clasificar_colgada(a):\n'
                           b'    return 0\n'
                           b'def condicion_fin(a):\n'
                           b'    return 0\n'
                           b'def clasificar_orden_n(a):\n'
                           b'    return 0\n'
                           b'def evaluar_vigilancia(a):\n'
                           b'    return 0\n'
                           b'def peticiones_abiertas(a):\n'
                           b'    return 0\n'
                           b'def ventana_navegacion(a):\n'
                           b'    return 0\n')
REFERENCIA_MEDIDA_1 = REFERENCIA_MEDIDA_COMUN + (b'def intervalo_mediana(m):\n'
                                                 b'    return 1\n')
REFERENCIA_MEDIDA_2 = REFERENCIA_MEDIDA_COMUN + (b'def intervalo_mediana(m):\n'
                                                 b'    return 2\n')
# Oráculos literales, escritos a mano a partir de los textos de los motivos:
# no salen del código que se prueba. Con la referencia que termina en
# "return 2", 13 motivos: primero las copias en el orden del cuerpo; después
# las llamadas en el orden de ast.walk (las de g, y luego las de la clase C,
# un nivel más abajo). La llamada de la línea 2 está dentro de publicar_medida;
# la de la 18 empieza por espacios; las de las líneas 20 y 27 son atributos.
ESPERADO_MEDIDA_2 = (
    "MEDIDA con una copia distinta de ejecutar_ci.py: intervalo_mediana: tests/security/medida_prueba.py",
    "MEDIDA con una copia distinta de ejecutar_ci.py: intervalo_mediana: tests/security/medida_prueba.py",
    "copia de un veredicto distinta de ejecutar_ci.py: veredicto_control: tests/security/medida_prueba.py",
    "MEDIDA fuera de publicar_medida: tests/security/medida_prueba.py",
    "MEDIDA fuera de publicar_medida: tests/security/medida_prueba.py",
    "MEDIDA fuera de publicar_medida: tests/security/medida_prueba.py",
    "MEDIDA con un nombre fuera de NOMBRES_MEDIDA: tests/security/medida_prueba.py: n_mal",
    "MEDIDA con un nombre no literal: tests/security/medida_prueba.py:23",
    "MEDIDA con una clave fuera de CLAVES_MEDIDA: tests/security/medida_prueba.py: k_mal",
    "MEDIDA con unas claves no literales: tests/security/medida_prueba.py:25",
    "MEDIDA con una llamada fuera de forma: tests/security/medida_prueba.py:26",
    "MEDIDA fuera de publicar_medida: tests/security/medida_prueba.py",
    "MEDIDA con unas claves no literales: tests/security/medida_prueba.py:14",
)
# Con la referencia que termina en "return 1", los mismos sin las dos copias
# de intervalo_mediana.
ESPERADO_MEDIDA_1 = (
    "copia de un veredicto distinta de ejecutar_ci.py: veredicto_control: tests/security/medida_prueba.py",
    "MEDIDA fuera de publicar_medida: tests/security/medida_prueba.py",
    "MEDIDA fuera de publicar_medida: tests/security/medida_prueba.py",
    "MEDIDA fuera de publicar_medida: tests/security/medida_prueba.py",
    "MEDIDA con un nombre fuera de NOMBRES_MEDIDA: tests/security/medida_prueba.py: n_mal",
    "MEDIDA con un nombre no literal: tests/security/medida_prueba.py:23",
    "MEDIDA con una clave fuera de CLAVES_MEDIDA: tests/security/medida_prueba.py: k_mal",
    "MEDIDA con unas claves no literales: tests/security/medida_prueba.py:25",
    "MEDIDA con una llamada fuera de forma: tests/security/medida_prueba.py:26",
    "MEDIDA fuera de publicar_medida: tests/security/medida_prueba.py",
    "MEDIDA con unas claves no literales: tests/security/medida_prueba.py:14",
)
# T y T' (la batería cambia y la referencia no): la misma ruta, y el p() pasa
# de g a publicar_medida. Con la misma ruta, una caché del índice con la ruta
# como clave los cruzaría.
MEDIDA_T = (b'def publicar_medida(nombre, valores):\n'
            b'    pass\n'
            b'def g():\n'
            b'    p("MEDIDA t")\n')
MEDIDA_T_PRIMA = (b'def publicar_medida(nombre, valores):\n'
                  b'    p("MEDIDA t")\n'
                  b'def g():\n'
                  b'    pass\n')
ESPERADO_MEDIDA_T = (
    "MEDIDA con una copia distinta de ejecutar_ci.py: publicar_medida: tests/security/medida_prueba.py",
    "MEDIDA fuera de publicar_medida: tests/security/medida_prueba.py",
)
ESPERADO_MEDIDA_T_PRIMA = (
    "MEDIDA con una copia distinta de ejecutar_ci.py: publicar_medida: tests/security/medida_prueba.py",
)
# Un publicar_medida async no es una copia (ast.AsyncFunctionDef) ni hace que
# su p() esté "dentro". Lo anidado en otra función no se cubre aquí.
MODULO_MEDIDA_ASYNC = (b'async def publicar_medida(nombre, valores):\n'
                       b'    p("MEDIDA a")\n')
ESPERADO_MEDIDA_ASYNC = ("MEDIDA fuera de publicar_medida: tests/security/medida_prueba.py",)
# Sintaxis rota y bytes que no son UTF-8: ningún motivo (los informa
# _reglas_codigo). Sin ejecutar_ci.py en el árbol: SIN CONCLUSION.
NO_ANALIZABLES_MEDIDA = (b"def g(:\n", b"\xff\xfe")
SIN_REFERENCIA_MEDIDA = ("MEDIDA: ejecutar_ci.py no se puede leer",)
# Defectos de índice que el oráculo de 13 motivos tiene que distinguir, cada
# uno por separado: "dentro" siempre False (uno más, la línea 2); copias en un
# dict por nombre (uno menos); llamadas también por atributo (dos más);
# llamadas en orden de línea (la clase C pasa delante de g); copias por
# ast.walk y no por el cuerpo (cambian dos: la copia de la clase C y su p());
# llamadas sin motivos repetidos por ruta.
VARIANTES_MEDIDA = ("dentro_falso", "copias_dict", "atributo", "orden_linea", "copias_walk", "sin_repetidos")


def _medida_directa(arbol, variante=""):
    """La regla de _reglas_medida de antes del índice, con ast.parse y ast.walk
    propios en cada llamada y sin ninguna caché. Solo para control_medida: con
    variante "" es el control (comprueba que los oráculos literales describen
    de verdad los módulos de prueba); con una de VARIANTES_MEDIDA es ese
    defecto, construido aparte del índice real para la sensibilidad: si
    saliera del índice real, un defecto de la caché estropearía también la
    variante y la prueba no lo vería. Devuelve (motivos, sin_conclusion) como
    tuplas."""
    motivos, sin_conclusion = [], []
    try:
        referencia = ast.parse(arbol[EJECUTAR_CI].decode("utf-8"))
    except (KeyError, SyntaxError, UnicodeDecodeError):
        sin_conclusion.append("MEDIDA: ejecutar_ci.py no se puede leer")
        return tuple(motivos), tuple(sin_conclusion)
    listas = {}
    for nodo in referencia.body:
        if (isinstance(nodo, ast.Assign) and len(nodo.targets) == 1 and isinstance(nodo.targets[0], ast.Name)
                and nodo.targets[0].id in ("NOMBRES_MEDIDA", "CLAVES_MEDIDA")):
            try:
                listas[nodo.targets[0].id] = set(ast.literal_eval(nodo.value))
            except ValueError:
                pass
    funciones = {f.name: f for f in referencia.body
                 if isinstance(f, ast.FunctionDef) and f.name in FUNCIONES_MEDIDA + FUNCIONES_COPIA}
    if set(listas) != {"NOMBRES_MEDIDA", "CLAVES_MEDIDA"} or set(funciones) != set(FUNCIONES_MEDIDA + FUNCIONES_COPIA):
        sin_conclusion.append("MEDIDA: faltan las listas literales o las funciones de referencia en ejecutar_ci.py")
        return tuple(motivos), tuple(sin_conclusion)
    nombres, claves = listas["NOMBRES_MEDIDA"], listas["CLAVES_MEDIDA"]
    for nombre in RESUMENES_MEDIDA:
        for clave in _claves_resumen(funciones[nombre]):
            if clave not in claves:
                motivos.append(f"MEDIDA con una clave fuera de CLAVES_MEDIDA: {EJECUTAR_CI}: {clave}")
    for ruta in sorted(arbol):
        if not (ruta.startswith("tests/security/") and ruta.count("/") == 2 and ruta.endswith(".py")):
            continue
        if ruta == EJECUTAR_CI:
            continue
        try:
            arbol_ast = ast.parse(arbol[ruta].decode("utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        origen = ast.walk(arbol_ast) if variante == "copias_walk" else arbol_ast.body
        copias = [f for f in origen if isinstance(f, ast.FunctionDef) and f.name in FUNCIONES_MEDIDA + FUNCIONES_COPIA]
        if variante == "copias_dict":
            copias = list({f.name: f for f in copias}.values())
        dentro = set()
        for f in copias:
            if ast.dump(f) != ast.dump(funciones[f.name]):
                tipo = "MEDIDA con una copia" if f.name in FUNCIONES_MEDIDA else "copia de un veredicto"
                motivos.append(f"{tipo} distinta de ejecutar_ci.py: {f.name}: {ruta}")
            if f.name == "publicar_medida" and variante != "dentro_falso":
                dentro |= {id(n) for n in ast.walk(f)}
        llamadas = [n for n in ast.walk(arbol_ast) if isinstance(n, ast.Call)]
        if variante == "orden_linea":
            llamadas.sort(key=lambda n: (n.lineno, n.col_offset))
        de_llamadas = []
        for nodo in llamadas:
            if isinstance(nodo.func, ast.Name):
                llamada = nodo.func.id
            elif variante == "atributo" and isinstance(nodo.func, ast.Attribute):
                llamada = nodo.func.attr
            else:
                continue
            if (llamada in ("p", "print", "solo_terminal") and id(nodo) not in dentro and nodo.args
                    and any(x.startswith("MEDIDA") for x in _primeros_literales(nodo.args[0]))):
                de_llamadas.append(f"MEDIDA fuera de publicar_medida: {ruta}")
            if llamada != "publicar_medida":
                continue
            if len(nodo.args) != 2 or nodo.keywords:
                de_llamadas.append(f"MEDIDA con una llamada fuera de forma: {ruta}:{nodo.lineno}")
                continue
            nombre, valores = nodo.args
            if not (isinstance(nombre, ast.Constant) and isinstance(nombre.value, str)):
                de_llamadas.append(f"MEDIDA con un nombre no literal: {ruta}:{nodo.lineno}")
            elif nombre.value not in nombres:
                de_llamadas.append(f"MEDIDA con un nombre fuera de NOMBRES_MEDIDA: {ruta}: {nombre.value}")
            if isinstance(valores, ast.Dict):
                for k in valores.keys:
                    if not (isinstance(k, ast.Constant) and isinstance(k.value, str)):
                        de_llamadas.append(f"MEDIDA con una clave no literal: {ruta}:{nodo.lineno}")
                    elif k.value not in claves:
                        de_llamadas.append(f"MEDIDA con una clave fuera de CLAVES_MEDIDA: {ruta}: {k.value}")
            elif not (isinstance(valores, ast.Call) and isinstance(valores.func, ast.Name)
                      and valores.func.id in RESUMENES_MEDIDA):
                de_llamadas.append(f"MEDIDA con unas claves no literales: {ruta}:{nodo.lineno}")
        if variante == "sin_repetidos":
            de_llamadas = list(dict.fromkeys(de_llamadas))
        motivos.extend(de_llamadas)
    return tuple(motivos), tuple(sin_conclusion)


def control_medida():
    """Autoprueba del índice de _reglas_medida, sin el árbol real. Control: la
    regla directa de antes del índice (_medida_directa) da los oráculos
    literales en todos los casos, y los oráculos del par de referencias y de T
    y T' son distintos entre sí; si no, el oráculo no describe los módulos de
    prueba y la prueba no dice nada (SIN CONCLUSION). Sensibilidad: el oráculo
    de 13 motivos distingue cada defecto de VARIANTES_MEDIDA por separado; si
    alguno no, la prueba no lo vería (SIN CONCLUSION). Prueba: _reglas_medida
    con el índice real da los oráculos literales, con el par de referencias y
    T y T' alternados sobre las mismas rutas (es lo que detecta una caché con
    la ruta como clave), el módulo async, los no analizables y el árbol sin
    ejecutar_ci.py; si no, FALLA (es un defecto demostrado del código, no una
    prueba sin valor). Devuelve True solo si todo PASA: si no, bateria() no da
    por buenos los mutantes ni los casos de YAML."""
    try:
        principal_2 = {EJECUTAR_CI: REFERENCIA_MEDIDA_2, RUTA_MEDIDA: MODULO_MEDIDA}
        principal_1 = {EJECUTAR_CI: REFERENCIA_MEDIDA_1, RUTA_MEDIDA: MODULO_MEDIDA}
        arbol_t = {EJECUTAR_CI: REFERENCIA_MEDIDA_2, RUTA_MEDIDA: MEDIDA_T}
        arbol_t_prima = {EJECUTAR_CI: REFERENCIA_MEDIDA_2, RUTA_MEDIDA: MEDIDA_T_PRIMA}
        # (árbol, motivos esperados, sin conclusión esperados), en este orden:
        # los pares alternados son los que cruzaría una caché por ruta.
        casos = [(principal_2, ESPERADO_MEDIDA_2, ()), (principal_1, ESPERADO_MEDIDA_1, ()),
                 (principal_2, ESPERADO_MEDIDA_2, ()), (principal_1, ESPERADO_MEDIDA_1, ()),
                 (arbol_t, ESPERADO_MEDIDA_T, ()), (arbol_t_prima, ESPERADO_MEDIDA_T_PRIMA, ()),
                 (arbol_t, ESPERADO_MEDIDA_T, ()), (arbol_t_prima, ESPERADO_MEDIDA_T_PRIMA, ()),
                 ({EJECUTAR_CI: REFERENCIA_MEDIDA_2, RUTA_MEDIDA: MODULO_MEDIDA_ASYNC}, ESPERADO_MEDIDA_ASYNC, ())]
        casos += [({EJECUTAR_CI: REFERENCIA_MEDIDA_2, RUTA_MEDIDA: c}, (), ()) for c in NO_ANALIZABLES_MEDIDA]
        casos.append(({RUTA_MEDIDA: MODULO_MEDIDA}, (), SIN_REFERENCIA_MEDIDA))
        # Control, con la regla directa (ast.parse propio, no el de la caché).
        control = (all(_medida_directa(a) == (m, s) for a, m, s in casos)
                   and ESPERADO_MEDIDA_T != ESPERADO_MEDIDA_T_PRIMA and ESPERADO_MEDIDA_2 != ESPERADO_MEDIDA_1)
        # Sensibilidad: cada variante por separado contra el oráculo principal.
        sensible = all(_medida_directa(principal_2, v) != (ESPERADO_MEDIDA_2, ()) for v in VARIANTES_MEDIDA)
        # Prueba, con el índice real y en el orden de la lista.
        resultados = []
        for a, m, s in casos:
            motivos, sin_conclusion = [], []
            _reglas_medida(a, motivos, sin_conclusion)
            resultados.append((tuple(motivos), tuple(sin_conclusion)) == (m, s))
        prueba = all(resultados)
    except Exception:  # noqa: BLE001
        # Cualquier fallo de la propia autoprueba: SIN CONCLUSION, no un PASA.
        control, sensible, prueba = False, False, False
    p(("PASA  " if control else "SIN CONCLUSION ") + "control del indice de medida: la regla directa da los "
      "motivos literales del modulo de prueba, del par de referencias, de T y T', del modulo async, de los no "
      "analizables y sin ejecutar_ci.py")
    p(("PASA  " if sensible else "SIN CONCLUSION ") + "sensibilidad del indice de medida: el oraculo distingue "
      "cada una de las seis variantes por separado")
    if not (control and sensible):
        p("SIN CONCLUSION indice de medida: el control o la sensibilidad fallo")
        return False
    p(("PASA  " if prueba else "FALLA ") + "indice de medida: _reglas_medida da los motivos literales, el par de "
      "referencias y T y T' no se cruzan en la cache, y los no analizables y la falta de ejecutar_ci.py dan lo "
      "de siempre")
    return prueba


# Autoprueba del índice de _reglas_spa_marcas (paso 3 del plan
# verificar-ci-rapido v3.1), en cada ejecución. Los módulos de prueba son
# bytes literales escritos a mano (su sha256 es parte del oráculo y está en
# el plan): el oráculo no puede salir del fichero real, que cambia. B es
# grande porque MARCAS_SPA = 33 obliga a 33 marcas para que corra el bucle de
# las navegaciones.
#
# Los nombres globales que _indice_spa y _navegaciones_spa pueden leer: los
# auxiliares sin estado, _analizar y sus propias cachés (S2(c) del plan). Una
# constante o una forma sellada leída en el índice quedaría cacheada con el
# contenido, y el diferencial contra la referencia no la vería. Los
# auxiliares se dan por buenos porque hoy no leen constantes: S2(c) mira un
# solo nivel.
GLOBALES_INDICE_SPA = ("ast", "types", "_analizar", "_scripts_spa", "_marca_antes", "_asignaciones", "_llamada_a",
                       "_nombre_llamada", "_indice_spa", "_CACHE_SPA", "_CACHE_SPA_NAV", "tuple", "list", "dict",
                       "set", "len", "isinstance", "next", "sorted", "any", "all", "id", "min", "max", "float",
                       "getattr", "zip", "reversed", "str")
# Refuerzo para los nombres en minúscula que dan acceso a los globales; las
# constantes (mayúsculas) y los MOTIVO_* se rechazan además por su forma.
PROHIBIDOS_INDICE_SPA = ("SPA", "MARCAS_SPA", "PLAZO_REPOSO_SPA", "VENTANA_SPA", "CONDICION_VENTANA_SPA",
                         "CONTROL_VENTANA_SPA", "ESPERA_REPOSO_SPA", "GUARDA_REPOSO_SPA", "ABIERTAS_SPA",
                         "CUERPO_EN_REPOSO_SPA", "API_DESDE_SPA", "EXENTAS_REPOSO_SPA", "NAVEGACIONES_SPA", "globals",
                         "locals", "vars", "eval", "exec", "__import__")
# COMUN, 19 líneas: NAVEGADOR_COMUN con la puerta sellada, y el host con
# peticiones_abiertas, ventana_navegacion y la oraculos_ventana sellada.
# A, COMUN y 22 líneas: una sola fila de inventario, con 'marca': None y
# navegación, y una marca_nav, para que calcular las navegaciones fuera de la
# guarda filas_ok lance TypeError (fila["marca"] + "_nav"); en_reposo dentro
# de una clase (el host se busca en el cuerpo del módulo, no por ast.walk);
# la marca b dos veces; c dentro de un if (el orden de ast.walk no es el de
# línea); e solo la exige codigo_malo_ok; y la última asignación es la de
# marca_del_fallo, que no es una marca.
# B, una oraculos_ventana vacía delante (la buena es la última), COMUN y 44
# líneas: 33 marcas que casan con el inventario, dos navegaciones bien
# hechas (n1 y n2, en NAVEGADOR_Y) y las 31 de NAVEGADOR_Z en sus líneas 3 a
# 6, que se cruzarían con las de nav si las líneas de marcas no fueran por
# función; y una segunda en_reposo que siempre da True (la buena es la
# primera).
SPA_PRUEBA_COMUN = (
    b"NAVEGADOR_COMUN = r'''\n"
    b"PLAZO_REPOSO_S = 10\n"
    b"async def marca_antes(nombre):\n"
    b"    limite = time.monotonic() + PLAZO_REPOSO_S\n"
    b"    abiertas = peticiones_abiertas(eventos)\n"
    b"    while abiertas and time.monotonic() < limite:\n"
    b"        abiertas = peticiones_abiertas(eventos)\n"
    b"    res.setdefault('reposo', {})[clave] = abiertas\n"
    b"    return len(eventos)\n"
    b"def api_desde(marca):\n"
    b"    return [e for e in eventos[marca:] if e['ruta'].startswith('/v1/') and e['tipo'] != "
    b"'fallo_cuerpo']\n"
    b"''' + inspect.getsource(peticiones_abiertas)\n"
    b"def peticiones_abiertas(eventos):\n"
    b"    return []\n"
    b"def ventana_navegacion(eventos, esperados):\n"
    b"    return 0\n"
    b"def oraculos_ventana(script, res):\n"
    b"    veredicto_ventana, vistos = ventana_navegacion(eventos_ventana or [], esperados)\n"
    b"    negativo(t, veredicto_ventana == 'PASA', veredicto_ventana != 'SIN CONCLUSION')\n")
SPA_PRUEBA_A = SPA_PRUEBA_COMUN + (
    b"NAVEGADOR_X = NAVEGADOR_COMUN + r'''\n"
    b"async def pasos(p):\n"
    b"    marca_nav = await marca_antes('a_nav')\n"
    b"    marca = await marca_antes('a')\n"
    b"    if p:\n"
    b"        marca = await marca_antes('c')\n"
    b"    marca = await marca_antes('d')\n"
    b"    marca = await marca_antes('b')\n"
    b"    marca = await marca_antes('b')\n"
    b"    marca = await marca_antes('e')\n"
    b"    marca = marca_del_fallo(p)\n"
    b"'''\n"
    b"INVENTARIO_MARCAS = ({'marca': None, 'script': 'NAVEGADOR_X', 'funcion': 'pasos', 'navegacion': "
    b"'ir(p)'},)\n"
    b"class K:\n"
    b"    def en_reposo(res, *claves):\n"
    b"        reposo = res.get('reposo') or {}\n"
    b"        return all(reposo.get(clave) == [] for clave in claves)\n"
    b"def codigo_malo_ok(nombre, res, clave):\n"
    b"    return en_reposo(res, clave)\n"
    b"def g(res):\n"
    b"    en_reposo(res, 'a')\n"
    b"    codigo_malo_ok('x', res, 'e')\n")
SPA_PRUEBA_B = b"def oraculos_ventana(script, res): pass\n" + SPA_PRUEBA_COMUN + (
    b"NAVEGADOR_Y = NAVEGADOR_COMUN + r'''\n"
    b"async def nav(p):\n"
    b"    marca_nav = await marca_antes('n1_nav')\n"
    b"    await ir(p)\n"
    b"    await esperar_respuestas(marca_nav, [])\n"
    b"    marca = await marca_antes('n1')\n"
    b"    guardar_ventana('n1', marca_nav, marca)\n"
    b"    marca_nav = await marca_antes('n2_nav')\n"
    b"    await ir(p)\n"
    b"    await esperar_respuestas(marca_nav, [])\n"
    b"    marca = await marca_antes('n2')\n"
    b"    guardar_ventana('n2', marca_nav, marca)\n"
    b"'''\n"
    b"NAVEGADOR_Z = NAVEGADOR_COMUN + r'''\n"
    b"async def pasos(p):\n"
    b"    marca = await marca_antes('m01'); marca = await marca_antes('m02'); marca = await "
    b"marca_antes('m03'); marca = await marca_antes('m04'); marca = await marca_antes('m05'); marca = "
    b"await marca_antes('m06'); marca = await marca_antes('m07'); marca = await marca_antes('m08')\n"
    b"    marca = await marca_antes('m09'); marca = await marca_antes('m10'); marca = await "
    b"marca_antes('m11'); marca = await marca_antes('m12'); marca = await marca_antes('m13'); marca = "
    b"await marca_antes('m14'); marca = await marca_antes('m15'); marca = await marca_antes('m16')\n"
    b"    marca = await marca_antes('m17'); marca = await marca_antes('m18'); marca = await "
    b"marca_antes('m19'); marca = await marca_antes('m20'); marca = await marca_antes('m21'); marca = "
    b"await marca_antes('m22'); marca = await marca_antes('m23'); marca = await marca_antes('m24')\n"
    b"    marca = await marca_antes('m25'); marca = await marca_antes('m26'); marca = await "
    b"marca_antes('m27'); marca = await marca_antes('m28'); marca = await marca_antes('m29'); marca = "
    b"await marca_antes('m30'); marca = await marca_antes('m31')\n"
    b"'''\n"
    b"INVENTARIO_MARCAS = (\n"
    b"    {'marca': 'n1', 'script': 'NAVEGADOR_Y', 'funcion': 'nav', 'navegacion': 'ir(p)'}, {'marca': "
    b"'n2', 'script': 'NAVEGADOR_Y', 'funcion': 'nav', 'navegacion': 'ir(p)'}, {'marca': 'm01', 'script': "
    b"'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None},\n"
    b"    {'marca': 'm02', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': "
    b"'m03', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': 'm04', 'script': "
    b"'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None},\n"
    b"    {'marca': 'm05', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': "
    b"'m06', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': 'm07', 'script': "
    b"'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None},\n"
    b"    {'marca': 'm08', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': "
    b"'m09', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': 'm10', 'script': "
    b"'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None},\n"
    b"    {'marca': 'm11', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': "
    b"'m12', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': 'm13', 'script': "
    b"'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None},\n"
    b"    {'marca': 'm14', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': "
    b"'m15', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': 'm16', 'script': "
    b"'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None},\n"
    b"    {'marca': 'm17', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': "
    b"'m18', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': 'm19', 'script': "
    b"'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None},\n"
    b"    {'marca': 'm20', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': "
    b"'m21', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': 'm22', 'script': "
    b"'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None},\n"
    b"    {'marca': 'm23', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': "
    b"'m24', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': 'm25', 'script': "
    b"'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None},\n"
    b"    {'marca': 'm26', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': "
    b"'m27', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': 'm28', 'script': "
    b"'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None},\n"
    b"    {'marca': 'm29', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': "
    b"'m30', 'script': 'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None}, {'marca': 'm31', 'script': "
    b"'NAVEGADOR_Z', 'funcion': 'pasos', 'navegacion': None},\n"
    b")\n"
    b"def en_reposo(res, *claves):\n"
    b"    reposo = res.get('reposo') or {}\n"
    b"    return all(reposo.get(clave) == [] for clave in claves)\n"
    b"def en_reposo(res, *claves): return True\n"
    b"def h(res):\n"
    b"    en_reposo(res, 'n1', 'n2',\n"
    b"              'm01', 'm02', 'm03', 'm04', 'm05', 'm06', 'm07', 'm08',\n"
    b"              'm09', 'm10', 'm11', 'm12', 'm13', 'm14', 'm15', 'm16',\n"
    b"              'm17', 'm18', 'm19', 'm20', 'm21', 'm22', 'm23', 'm24',\n"
    b"              'm25', 'm26', 'm27', 'm28', 'm29', 'm30', 'm31')\n"
    b"    oraculos_ventana('NAVEGADOR_Y', res)\n")
ILEGIBLE_SPA = b"NAVEGADOR_X = r'''\ndef f(:\n'''\n"
# Sintaxis rota y bytes que no son UTF-8: "no se puede leer", como sin
# verificar_spa.py en el árbol.
NO_ANALIZABLES_SPA = (b"def g(:\n", b"\xff\xfe")
# Los demás módulos, cada uno un cambio sobre otro con su texto original una
# sola vez: (nombre, base, cambios). A' solo cambia nombres (la última
# asignación pasa a ser una marca); B' y B'' solo la parte perezosa (la
# marca_nav después de la navegación, en n2 y luego también en n1). Los diez
# siguientes son el poder negativo de cada campo del índice (S1 del plan).
CAMBIOS_SPA = (
    ("A'", "A", ((b"    marca = marca_del_fallo(p)\n", b"    marca = len(eventos)\n"),)),
    ("B'", "B", ((b"    marca_nav = await marca_antes('n2_nav')\n    await ir(p)\n",
                  b"    await ir(p)\n    marca_nav = await marca_antes('n2_nav')\n"),)),
    ("B''", "B'", ((b"    marca_nav = await marca_antes('n1_nav')\n    await ir(p)\n",
                    b"    await ir(p)\n    marca_nav = await marca_antes('n1_nav')\n"),)),
    ("A_PLAZO", "A", ((b"PLAZO_REPOSO_S = 10\n", b"PLAZO_REPOSO_S = 11\n"),)),
    ("A_SIN_LLAMADA", "A", ((b"    abiertas = peticiones_abiertas(eventos)\n    while",
                             b"    abiertas = otra(eventos)\n    while"),
                            (b"        abiertas = peticiones_abiertas(eventos)\n",
                             b"        abiertas = otra(eventos)\n"))),
    ("A_SIN_NOMBRE_PLAZO", "A", ((b"time.monotonic() + PLAZO_REPOSO_S\n", b"time.monotonic() + 10\n"),)),
    ("A_SIN_GETSOURCE", "A", ((b"''' + inspect.getsource(peticiones_abiertas)\n", b"'''\n"),)),
    ("A_FUNCION_PROHIBIDA", "A", ((b"async def pasos(p):\n",
                                   b"def ventana_navegacion(e):\n    return 0\nasync def pasos(p):\n"),)),
    ("B_ULTIMA", "B", ((b"    return len(eventos)\n", b"    return 0\n"),)),
    ("B_CONTROL", "B", ((b"veredicto_ventana != 'SIN CONCLUSION')", b"True)"),)),
    ("B_CONDICION", "B", ((b"veredicto_ventana == 'PASA',", b"True,"),)),
    ("B_DOS_LLAMADAS", "B", ((b"    oraculos_ventana('NAVEGADOR_Y', res)\n",
                              b"    oraculos_ventana('NAVEGADOR_Y', res)\n    ventana_navegacion([], [])\n"),)),
    ("B_DOS_NEGATIVOS", "B", ((b"    negativo(t, veredicto_ventana == 'PASA',",
                               b"    negativo(t, 1, 2)\n    negativo(t, veredicto_ventana == 'PASA',"),)),
)
# Oráculos literales, escritos a mano a partir de los textos de los motivos:
# no salen del código que se prueba. A: el inventario no casa (una fila para
# siete marcas), sin las navegaciones selladas, la puerta falla (en_reposo
# está en una clase), c, d y las dos b sin oráculo, y sin la ventana (A no
# llama a oraculos_ventana desde ningún sitio).
ESPERADO_SPA_A = (
    "spa l): inventario de marcas distinto",
    "spa l): las navegaciones del inventario no son las selladas",
    "spa l): la puerta del reposo no es la sellada",
    "spa l): oraculo sin en_reposo: c",
    "spa l): oraculo sin en_reposo: d",
    "spa l): oraculo sin en_reposo: b",
    "spa l): oraculo sin en_reposo: b",
    "spa l): la ventana no sale de ventana_navegacion",
)
# A' y los cinco cambios de campo sobre A: la marca sin esperar, delante.
ESPERADO_SPA_A_PRIMA = (
    "spa l): marca sin esperar la carga de la pagina",
    "spa l): inventario de marcas distinto",
    "spa l): las navegaciones del inventario no son las selladas",
    "spa l): la puerta del reposo no es la sellada",
    "spa l): oraculo sin en_reposo: c",
    "spa l): oraculo sin en_reposo: d",
    "spa l): oraculo sin en_reposo: b",
    "spa l): oraculo sin en_reposo: b",
    "spa l): la ventana no sale de ventana_navegacion",
)
# B: solo las navegaciones, que no son las selladas (n1 y n2); B', la marca
# de n2; B'', la de n1 y la de n2.
ESPERADO_SPA_B = ("spa l): las navegaciones del inventario no son las selladas",)
ESPERADO_SPA_B_PRIMA = (
    "spa l): las navegaciones del inventario no son las selladas",
    "spa l): marca sin esperar la carga de la pagina",
)
ESPERADO_SPA_B_DOBLE = (
    "spa l): las navegaciones del inventario no son las selladas",
    "spa l): marca sin esperar la carga de la pagina",
    "spa l): marca sin esperar la carga de la pagina",
)
ESPERADO_SPA_PUERTA = (
    "spa l): las navegaciones del inventario no son las selladas",
    "spa l): la puerta del reposo no es la sellada",
)
ESPERADO_SPA_VENTANA = (
    "spa l): las navegaciones del inventario no son las selladas",
    "spa l): la ventana no sale de ventana_navegacion",
)
ESPERADO_SPA_ILEGIBLE = ("spa l): un script del navegador no se puede leer",)
ESPERADO_SPA_SIN_LEER = ("spa l): no se puede leer tests/security/verificar_spa.py",)
# Los casos analizables, en el orden de la prueba, con su oráculo. Los pares
# alternados (A, A' y B, B') son los que cruzaría una caché con la ruta como
# clave.
CASOS_SPA = (
    ("A", ESPERADO_SPA_A), ("A'", ESPERADO_SPA_A_PRIMA), ("A", ESPERADO_SPA_A), ("A'", ESPERADO_SPA_A_PRIMA),
    ("B", ESPERADO_SPA_B), ("B'", ESPERADO_SPA_B_PRIMA), ("B", ESPERADO_SPA_B), ("B'", ESPERADO_SPA_B_PRIMA),
    ("B''", ESPERADO_SPA_B_DOBLE),
    ("A_PLAZO", ESPERADO_SPA_A_PRIMA), ("A_SIN_LLAMADA", ESPERADO_SPA_A_PRIMA),
    ("A_SIN_NOMBRE_PLAZO", ESPERADO_SPA_A_PRIMA), ("A_SIN_GETSOURCE", ESPERADO_SPA_A_PRIMA),
    ("A_FUNCION_PROHIBIDA", ESPERADO_SPA_A_PRIMA),
    ("B_ULTIMA", ESPERADO_SPA_PUERTA), ("B_CONTROL", ESPERADO_SPA_VENTANA), ("B_CONDICION", ESPERADO_SPA_VENTANA),
    ("B_DOS_LLAMADAS", ESPERADO_SPA_VENTANA), ("B_DOS_NEGATIVOS", ESPERADO_SPA_VENTANA),
    ("ILEGIBLE", ESPERADO_SPA_ILEGIBLE),
)
# Defectos de índice que los oráculos tienen que distinguir, cada uno por
# separado, con el módulo sobre el que se ven: nombres sin repetidos (A: una
# b menos); marcas sin ordenar por línea (A: la c pasa al final); en_reposo,
# codigo_malo_ok y host por ast.walk (A: sin la puerta); con la marca de
# marca_del_fallo (A: la marca sin esperar de más); sin la unión de
# codigo_malo_ok (A: la e de más); líneas de marcas de todas las funciones
# (B: una marca sin esperar de más); y en_reposo y codigo_malo_ok tomando la
# última y host la primera (B: la puerta y la ventana de más).
VARIANTES_SPA = (("sin_repetidos", "A"), ("sin_ordenar", "A"), ("host_por_walk", "A"), ("con_fallo", "A"),
                 ("sin_codigo_malo", "A"), ("marcas_globales", "B"), ("primero_ultimo", "B"))


def _modulos_spa():
    """Los 16 contenidos analizables de la autoprueba, por nombre: A, B, los
    de CAMBIOS_SPA y ILEGIBLE. Cada cambio exige su texto original una sola
    vez en la base; si no, MutanteDefectuoso (el control lo convierte en SIN
    CONCLUSION)."""
    modulos = {"A": SPA_PRUEBA_A, "B": SPA_PRUEBA_B}
    for nombre, base, cambios in CAMBIOS_SPA:
        contenido = modulos[base]
        for original, mutado in cambios:
            if contenido.count(original) != 1:
                raise MutanteDefectuoso(f"{nombre}: el original aparece {contenido.count(original)} veces")
            contenido = contenido.replace(original, mutado)
        modulos[nombre] = contenido
    modulos["ILEGIBLE"] = ILEGIBLE_SPA
    return modulos


def _tipos_spa(valor):
    """S2(b) del plan: solo nodos (sin entrar en ellos), valores inmutables
    con su tipo exacto, tuplas y mapeos de solo lectura (entrando en sus
    elementos, claves y valores). Ni list ni dict ni set, ni una subclase de
    los tipos admitidos, que podría ser mutable."""
    if isinstance(valor, ast.AST):
        return True
    if type(valor) in (str, int, float, bool, type(None), bytes, complex, type(Ellipsis)):
        return True
    if type(valor) is tuple:
        return all(_tipos_spa(v) for v in valor)
    if type(valor) is types.MappingProxyType:
        return all(_tipos_spa(k) and _tipos_spa(v) for k, v in valor.items())
    return False


def _nombres_spa(funcion):
    """S2(c) del plan sobre el código fuente de una función del índice: todo
    nombre que se lee es una ligadura local suya (un argumento, también de
    sus lambdas, o un nombre que se asigna o se borra dentro) o está en
    GLOBALES_INDICE_SPA; ningún nombre ni argumento es de
    PROHIBIDOS_INDICE_SPA, empieza por MOTIVO_ o tiene forma de constante
    (mayúsculas: también el destino de una comprensión, que fuera de ella lee
    el global); y no hay atributos ni cadenas que empiecen por "__" (por
    ejemplo __globals__). Lee el fichero del disco (inspect.getsource): si no
    puede, lanza, y la autoprueba da SIN CONCLUSION."""
    arbol_ast = ast.parse(inspect.getsource(funcion))
    locales = ({n.arg for n in ast.walk(arbol_ast) if isinstance(n, ast.arg)}
               | {n.id for n in ast.walk(arbol_ast) if isinstance(n, ast.Name) and not isinstance(n.ctx, ast.Load)})
    for n in ast.walk(arbol_ast):
        nombre = n.id if isinstance(n, ast.Name) else n.arg if isinstance(n, ast.arg) else None
        if nombre is not None and (nombre in PROHIBIDOS_INDICE_SPA or nombre.startswith("MOTIVO_")
                                   or re.fullmatch(r"[A-Z][A-Z0-9_]*", nombre)):
            return False
        if (isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id not in locales
                and n.id not in GLOBALES_INDICE_SPA):
            return False
        if isinstance(n, ast.Attribute) and n.attr.startswith("__"):
            return False
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.startswith("__"):
            return False
    return True


def _spa_directa(arbol, variante=""):
    """La regla de _reglas_spa_marcas de antes del índice, con ast.parse
    propio para el módulo y para cada trozo de los scripts (sin _analizar ni
    _scripts_spa) y sin ninguna caché. Solo para control_indice_spa: con
    variante "" es el control (comprueba que los oráculos literales describen
    de verdad los módulos de prueba); con una de VARIANTES_SPA es ese
    defecto, construido aparte del índice real para la sensibilidad: si
    saliera del índice real, un defecto de la caché estropearía también la
    variante y la prueba no lo vería. Devuelve los motivos como tupla."""
    motivos = []
    try:
        modulo = ast.parse(arbol[SPA].decode("utf-8"))
    except (KeyError, SyntaxError, UnicodeDecodeError):
        motivos.append(f"spa l): no se puede leer {SPA}")
        return tuple(motivos)
    scripts = []
    for nodo in modulo.body:
        if not (isinstance(nodo, ast.Assign) and len(nodo.targets) == 1 and isinstance(nodo.targets[0], ast.Name)
                and nodo.targets[0].id.startswith("NAVEGADOR")):
            continue
        literales = sorted((n for n in ast.walk(nodo.value)
                            if isinstance(n, ast.Constant) and isinstance(n.value, str)),
                           key=lambda n: (n.lineno, n.col_offset))
        trozos = []
        for literal in literales:
            try:
                trozos.append(ast.parse(literal.value.encode("utf-8").decode("utf-8")))
            except (SyntaxError, UnicodeError):
                trozos.append(None)
        scripts.append((nodo.targets[0].id, nodo, trozos))
    if any(trozo is None for _, _, trozos in scripts for trozo in trozos):
        motivos.append("spa l): un script del navegador no se puede leer")
        return tuple(motivos)
    try:
        inventario = next(ast.literal_eval(n.value) for n in modulo.body
                          if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) == "INVENTARIO_MARCAS")
    except (StopIteration, ValueError):
        inventario = None
    funciones, marcas = {}, []
    for nombre, _, trozos in scripts:
        for trozo in trozos:
            for f in trozo.body:
                if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    funciones[(nombre, f.name)] = f
                    asignadas = _asignaciones(f, "marca")
                    if variante != "sin_ordenar":
                        asignadas = sorted(asignadas, key=lambda n: n.lineno)
                    marcas += [(nombre, f.name, n) for n in asignadas
                               if variante == "con_fallo" or not _llamada_a(n.value, "marca_del_fallo")]
    nombres = [_marca_antes(n.value) for _, _, n in marcas]
    if variante == "sin_repetidos":
        nombres = list(dict.fromkeys(nombres))
    comun = next(((nodo, trozos) for nombre, nodo, trozos in scripts if nombre == "NAVEGADOR_COMUN"), None)
    espera = next((f for nombre, f in funciones.items() if nombre == ("NAVEGADOR_COMUN", "marca_antes")), None)
    plazos = [ast.unparse(n) for _, _, trozos in scripts for t in trozos for n in t.body
              if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) == "PLAZO_REPOSO_S"]
    if (None in nombres or comun is None or espera is None or plazos != [PLAZO_REPOSO_SPA]
            or not any(_llamada_a(n, "peticiones_abiertas") for n in ast.walk(espera))
            or not any(isinstance(n, ast.Name) and n.id == "PLAZO_REPOSO_S" for n in ast.walk(espera))
            or "inspect.getsource(peticiones_abiertas)" not in [ast.unparse(n) for n in ast.walk(comun[0].value)]
            or any(nombre in ("peticiones_abiertas", "ventana_navegacion") for _, nombre in funciones)):
        motivos.append(MOTIVO_MARCA_SPA)
    filas_ok = (isinstance(inventario, tuple) and all(isinstance(f, dict) for f in inventario)
                and len(inventario) == len(marcas) == MARCAS_SPA
                and len({f.get("marca") for f in inventario}) == MARCAS_SPA
                and [(f.get("marca"), f.get("script"), f.get("funcion")) for f in inventario]
                == [(nombre, script, funcion) for (script, funcion, _), nombre in zip(marcas, nombres)])
    if not filas_ok:
        motivos.append(MOTIVO_INVENTARIO_SPA)
    if not (filas_ok and tuple(f["marca"] for f in inventario if f.get("navegacion") is not None)
            == NAVEGACIONES_SPA):
        motivos.append(MOTIVO_NAVEGACIONES_SPA)
    # El host (en_reposo, codigo_malo_ok y las funciones de nivel de módulo):
    # el cuerpo del módulo, o ast.walk en la variante host_por_walk; y la
    # primera definición de en_reposo y codigo_malo_ok y la última de las
    # funciones, o al revés en la variante primero_ultimo.
    cuerpo_host = list(ast.walk(modulo)) if variante == "host_por_walk" else modulo.body
    en_orden = list(reversed(cuerpo_host)) if variante == "primero_ultimo" else cuerpo_host
    api_desde = next((f for nombre, f in funciones.items() if nombre == ("NAVEGADOR_COMUN", "api_desde")), None)
    en_reposo = next((f for f in en_orden if isinstance(f, ast.FunctionDef) and f.name == "en_reposo"), None)
    if (espera is None or api_desde is None or en_reposo is None
            or [ast.unparse(n.test) for n in ast.walk(espera) if isinstance(n, ast.While)] != [ESPERA_REPOSO_SPA]
            or [ast.unparse(n) for n in sorted(ast.walk(espera), key=lambda n: getattr(n, "lineno", 0))
                if isinstance(n, ast.Assign) and "abiertas" in ast.unparse(n)]
            != [ABIERTAS_SPA, ABIERTAS_SPA, GUARDA_REPOSO_SPA]
            or ast.unparse(espera.body[-1]) != "return len(eventos)"
            or [ast.unparse(n) for n in api_desde.body if not isinstance(n, ast.Expr)] != [API_DESDE_SPA]
            or ast.unparse([n for n in en_reposo.body if not isinstance(n, ast.Expr)]) != CUERPO_EN_REPOSO_SPA):
        motivos.append(MOTIVO_PUERTA_SPA)
    exigidas = {a.value for n in ast.walk(modulo) if _llamada_a(n, "en_reposo")
                for a in n.args[1:] if isinstance(a, ast.Constant) and isinstance(a.value, str)}
    codigo_malo = next((f for f in en_orden if isinstance(f, ast.FunctionDef) and f.name == "codigo_malo_ok"), None)
    if (variante != "sin_codigo_malo" and codigo_malo is not None
            and "en_reposo(res, clave)" in [ast.unparse(n) for n in ast.walk(codigo_malo)]):
        exigidas |= {n.args[2].value for n in ast.walk(modulo) if _llamada_a(n, "codigo_malo_ok")
                     and len(n.args) > 2 and isinstance(n.args[2], ast.Constant)}
    for nombre in nombres:
        if (nombre is not None and nombre not in EXENTAS_REPOSO_SPA and nombre not in exigidas
                and not any(e.startswith(nombre + "/") for e in exigidas)):
            motivos.append(MOTIVO_ORACULO_SPA + nombre)
    navegaciones = [(f, m) for f, m in zip(inventario, marcas) if f.get("navegacion") is not None] if filas_ok else []
    for fila, (script, funcion, nodo_marca) in navegaciones:
        cuerpo = funciones[(script, funcion)]
        linea_marca = nodo_marca.lineno
        lineas_marcas = [n.lineno for s, fn, n in marcas
                         if variante == "marcas_globales" or (s, fn) == (script, funcion)]
        anterior = max((n for n in lineas_marcas if n < linea_marca), default=0)
        siguiente = min((n for n in lineas_marcas if n > linea_marca), default=float("inf"))
        antes = [n.lineno for n in _asignaciones(cuerpo, "marca_nav")
                 if _marca_antes(n.value) == fila["marca"] + "_nav"]
        inicio = antes[0] if len(antes) == 1 and anterior < antes[0] < linea_marca else None
        navega = min((n.lineno for n in ast.walk(cuerpo) if isinstance(n, ast.Call)
                      and ast.unparse(n) == fila["navegacion"] and inicio is not None and n.lineno > inicio),
                     default=None)
        esperas = [n.lineno for n in ast.walk(cuerpo) if _llamada_a(n, "esperar_respuestas") and n.args
                   and ast.unparse(n.args[0]) == "marca_nav"]
        guardadas = [n.lineno for n in ast.walk(cuerpo) if _llamada_a(n, "guardar_ventana") and len(n.args) >= 3
                     and isinstance(n.args[0], ast.Constant) and n.args[0].value == fila["marca"]
                     and [ast.unparse(a) for a in n.args[1:3]] == ["marca_nav", "marca"]]
        if (navega is None or not navega < linea_marca or not any(navega <= n < linea_marca for n in esperas)
                or not any(linea_marca <= n < siguiente for n in guardadas)):
            motivos.append(MOTIVO_MARCA_SPA)
    host = {}
    for f in cuerpo_host:
        if isinstance(f, ast.FunctionDef):
            if variante == "primero_ultimo":
                host.setdefault(f.name, f)
            else:
                host[f.name] = f
    oraculos = host.get("oraculos_ventana")
    uso = oraculos is not None and "peticiones_abiertas" in host and "ventana_navegacion" in host
    if uso:
        veredictos = [ast.unparse(n) for n in ast.walk(oraculos) if isinstance(n, ast.Assign)
                      and "veredicto_ventana" in ast.unparse(n.targets[0])]
        llamadas = [n for n in ast.walk(modulo) if _llamada_a(n, "ventana_navegacion")]
        dentro = {id(n) for n in ast.walk(oraculos)}
        lineas = [n for n in ast.walk(oraculos) if _llamada_a(n, "negativo")]
        uso = (veredictos == [VENTANA_SPA] and len(llamadas) == 1 and id(llamadas[0]) in dentro
               and len(lineas) == 1 and len(lineas[0].args) >= 3
               and ast.unparse(lineas[0].args[1]) == CONDICION_VENTANA_SPA
               and CONTROL_VENTANA_SPA in [ast.unparse(n) for n in ast.walk(lineas[0].args[2])])
    if uso and isinstance(inventario, tuple):
        llamados = {n.args[0].value for n in ast.walk(modulo) if _llamada_a(n, "oraculos_ventana") and n.args
                    and isinstance(n.args[0], ast.Constant)}
        uso = all(f.get("script") in llamados for f in inventario
                  if isinstance(f, dict) and f.get("navegacion") is not None)
    if not uso:
        motivos.append(MOTIVO_VENTANA_SPA)
    return tuple(motivos)


def control_indice_spa():
    """Autoprueba del índice de _reglas_spa_marcas, sin el árbol real.
    Control: la regla directa de antes del índice (_spa_directa) da los
    oráculos literales en los 23 casos, y los de A y A', B y B', B' y B'' y B
    y B'' son distintos entre sí; si no, el oráculo no describe los módulos de
    prueba y la prueba no dice nada (SIN CONCLUSION). Sensibilidad: el
    oráculo de su módulo distingue cada defecto de VARIANTES_SPA por
    separado; si alguno no, la prueba no lo vería (SIN CONCLUSION). Prueba:
    _reglas_spa_marcas con el índice real da los oráculos literales, con A y
    A' y B y B' alternados en la misma ruta (es lo que detecta una caché con
    la ruta como clave), los diez cambios de campo, el script ilegible, los no
    analizables y el árbol sin verificar_spa.py; y el índice solo tiene sus
    campos (S2(a)), tipos inmutables (S2(b)) y los nombres globales de su
    lista (S2(c)). Si no, FALLA (es un defecto demostrado del código, no una
    prueba sin valor). Devuelve True solo si todo PASA: si no, bateria() no da
    por buenos los mutantes ni los casos de YAML."""
    try:
        modulos = _modulos_spa()
        casos = [({SPA: modulos[nombre]}, esperado) for nombre, esperado in CASOS_SPA]
        casos += [({SPA: c}, ESPERADO_SPA_SIN_LEER) for c in NO_ANALIZABLES_SPA]
        casos.append(({}, ESPERADO_SPA_SIN_LEER))
        # Control, con la regla directa (ast.parse propio, no el de la caché).
        control = (all(_spa_directa(a) == e for a, e in casos)
                   and ESPERADO_SPA_A != ESPERADO_SPA_A_PRIMA and ESPERADO_SPA_B != ESPERADO_SPA_B_PRIMA
                   and ESPERADO_SPA_B_PRIMA != ESPERADO_SPA_B_DOBLE and ESPERADO_SPA_B != ESPERADO_SPA_B_DOBLE)
        # Sensibilidad: cada variante por separado contra el oráculo de su
        # módulo.
        oraculos_base = {"A": ESPERADO_SPA_A, "B": ESPERADO_SPA_B}
        sensible = all(_spa_directa({SPA: modulos[base]}, v) != oraculos_base[base] for v, base in VARIANTES_SPA)
        # Prueba, con el índice real y en el orden de la lista.
        resultados = []
        for a, e in casos:
            motivos = []
            _reglas_spa_marcas(a, motivos)
            resultados.append(tuple(motivos) == e)
        # S2(a) y S2(b): los campos y los tipos del índice de los 16
        # contenidos analizables, y los de la parte perezosa de los 8 B (los
        # que tienen filas_ok).
        for nombre, contenido in modulos.items():
            indice = _indice_spa(contenido)
            resultados.append(tuple(indice) == (("ilegible",) if nombre == "ILEGIBLE" else CAMPOS_SPA))
            resultados.append(type(indice) is types.MappingProxyType and _tipos_spa(indice))
            if nombre.startswith("B"):
                navegaciones = _navegaciones_spa(contenido)
                resultados.append(type(navegaciones) is tuple and _tipos_spa(navegaciones))
        # S2(c): los nombres del código de las dos funciones del índice.
        resultados += [_nombres_spa(_indice_spa), _nombres_spa(_navegaciones_spa),
                       not set(GLOBALES_INDICE_SPA) & set(PROHIBIDOS_INDICE_SPA)]
        prueba = all(resultados)
    except Exception:  # noqa: BLE001
        # Cualquier fallo de la propia autoprueba: SIN CONCLUSION, no un PASA.
        control, sensible, prueba = False, False, False
    p(("PASA  " if control else "SIN CONCLUSION ") + "control del indice de marcas de la spa: la regla directa da los "
      "motivos literales de A, A', B, B', B'', de las diez variantes de campo, del script ilegible, de los no "
      "analizables y sin verificar_spa.py")
    p(("PASA  " if sensible else "SIN CONCLUSION ") + "sensibilidad del indice de marcas de la spa: el oraculo "
      "distingue cada una de las siete variantes por separado")
    if not (control and sensible):
        p("SIN CONCLUSION indice de marcas de la spa: el control o la sensibilidad fallo")
        return False
    p(("PASA  " if prueba else "FALLA ") + "indice de marcas de la spa: _reglas_spa_marcas da los motivos literales, "
      "A y A' y B y B' no se cruzan en la cache, los no analizables y la falta de verificar_spa.py dan lo de "
      "siempre, y el indice solo tiene los campos, los tipos y los nombres de sus listas")
    return prueba


def guarda_publicada(arbol):
    """S2: lo que publica publicar_bateria de la copia de ejecutar_ci.py del
    árbol con el token sintético en la línea 1. El módulo se ejecuta solo
    para definir sus funciones (no es __main__)."""
    espacio = {"__name__": "ejecutar_ci_bajo_prueba", "__file__": str(RAIZ / EJECUTAR_CI)}
    exec(compile(arbol[EJECUTAR_CI].decode("utf-8"), EJECUTAR_CI, "exec"), espacio)  # noqa: S102
    return espacio["publicar_bateria"]("prueba", ["PASA  x", "PASA  y " + TOKEN_SINTETICO], frozenset())


def control_ejecucion(arbol):
    """Control de los mutantes de ejecución: la autoprueba real da OK y
    contiene los casos que esos mutantes rompen, y el filtro real publica la
    línea literal del token."""
    try:
        codigo, lineas = autoprueba_de(arbol)
        guarda = guarda_publicada(arbol)
    except Exception:  # noqa: BLE001
        # Cualquier fallo del propio control: SIN CONCLUSION, no un PASA.
        codigo, lineas, guarda = None, [], None
    ok = (codigo == 0 and lineas[-1:] == ["RESULTADO GLOBAL: OK"]
          and all(linea in lineas for linea in LINEAS_CONTROL_EJECUCION)
          and guarda == ([LINEA_TOKEN_ORIGINAL], True))
    p(("PASA  " if ok else "SIN CONCLUSION ") + "control de ejecucion: la autoprueba real de ejecutar_ci da OK con "
      "sus casos de filtro y de ruff, y el filtro real publica la linea literal del token")
    return ok


def bateria(arbol):
    """Imprime el resultado de cada comprobación y devuelve True si todo OK."""
    mal = False
    motivos, sin_conclusion = revisar(arbol)
    control = not motivos and not sin_conclusion
    if control:
        p("PASA  control: los ficheros reales no dan ningun motivo")
    else:
        mal = True
        for motivo in motivos:
            p(f"FALLA control: {motivo}")
        for motivo in sin_conclusion:
            p(f"SIN CONCLUSION control: {motivo}")
    numeros = [n for n, _, _ in MUTANTES]
    if numeros != list(range(1, 514)):
        p(f"FALLA la lista de mutantes no es 1-513: {numeros}")
        mal = True
    control_k5 = control_k5_estatico(arbol) and control_k5_ejecucion(arbol)
    if not control_k5:
        mal = True
    # Control de K6 (mutante 79): las llamadas reales con IfExp o Starred
    # pasan la gramática cerrada, y son las del literal.
    condicionales = [c for ruta in OBLIGADOS_C1 if ruta in arbol for c in llamadas_c1_fichero(arbol[ruta])
                     if c.args and any(isinstance(n, (ast.IfExp, ast.Starred)) for n in ast.walk(c.args[0]))
                     and arbol_literal(c.args[0])]
    control_k6 = len(condicionales) == LLAMADAS_C1_CONDICIONALES
    p(("PASA  " if control_k6 else "SIN CONCLUSION ")
      + f"control K6: {len(condicionales)} llamadas reales con IfExp o Starred pasan la gramatica cerrada "
        f"(se esperan {LLAMADAS_C1_CONDICIONALES})")
    if not control_k6:
        mal = True
    control_ej = control_ejecucion(arbol)
    if not control_ej:
        mal = True
    control_aud = control_auditoria(arbol)
    if not control_aud:
        mal = True
    control_reg = control_registro(arbol)
    if not control_reg:
        mal = True
    control_ov = control_overrides(arbol)
    if not control_ov:
        mal = True
    control_fr = control_frontera(arbol)
    if not control_fr:
        mal = True
    # El índice de ligaduras lo usa _valor_unico dentro de revisar(), por el
    # que pasa cada mutante. No hay una lista de los mutantes que dependen de
    # esas reglas (y sacarla del código sería derivar el oráculo de lo que se
    # prueba), así que, si su autoprueba no pasa, ninguno se da por bueno, ni
    # tampoco los casos de YAML, que también pasan por revisar().
    control_lig = control_ligaduras()
    if not control_lig:
        mal = True
    # Lo mismo con el índice de _reglas_medida (paso 2), que también se usa
    # dentro de revisar() en cada mutante y en cada caso de YAML.
    control_med = control_medida()
    if not control_med:
        mal = True
    # Y con el índice de _reglas_spa_marcas (paso 3): también se usa dentro de
    # revisar() en cada mutante y en cada caso de YAML.
    control_spa = control_indice_spa()
    if not control_spa:
        mal = True
    for n, aplicar, esperado in MUTANTES:
        if (not control or not control_lig or not control_med or not control_spa or (n == 79 and not control_k6)
                or (n in MUTANTES_K5 and not control_k5)
                or (n in MUTANTES_EJECUCION and not control_ej) or (n in MUTANTES_AUDITORIA and not control_aud)
                or (n in MUTANTES_REGISTRO and not control_reg) or (n in MUTANTES_OVERRIDES and not control_ov)
                or (n in MUTANTES_FRONTERA and not control_fr)):
            # mal ya es True: lo marcó el control que falló.
            p(f"SIN CONCLUSION mutante {n}: el control positivo fallo")
            continue
        copia = dict(arbol)
        try:
            aplicar(copia)
        except MutanteDefectuoso as error:
            p(f"SIN CONCLUSION mutante {n}: {error}")
            mal = True
            continue
        motivos_m, sin_m = revisar(copia)
        if n in MUTANTES_EJECUCION:
            try:
                _, lineas_m = autoprueba_de(copia)
                guarda = guarda_publicada(copia) if n == 190 else None
            except Exception as error:  # noqa: BLE001
                p(f"SIN CONCLUSION mutante {n}: la copia mutada no se pudo ejecutar ({type(error).__name__})")
                mal = True
                continue
            # Los motivos de un mutante de ejecución son las líneas FALLA y
            # SIN CONCLUSION de la autoprueba de la copia mutada.
            motivos_m = motivos_m + [linea for linea in lineas_m if linea.startswith(("FALLA ", "SIN CONCLUSION"))]
            if n == 190 and not (guarda == ([LINEA_TOKEN_GUARDA], True) and LINEA_TOKEN_NO_SALE in lineas_m):
                # S2: el mutante tiene que demostrar la guarda, no solo romper
                # el literal. La línea obtenida no se imprime.
                p(f"FALLA mutante {n}: la guarda no publica {LINEA_TOKEN_GUARDA!r} o el token sale")
                mal = True
                continue
        if n in MUTANTES_AUDITORIA:
            try:
                _, lineas_m = autoprueba_auditoria_de(copia)
            except Exception as error:  # noqa: BLE001
                p(f"SIN CONCLUSION mutante {n}: la copia mutada no se pudo ejecutar ({type(error).__name__})")
                mal = True
                continue
            # Como en los de ejecución: sus motivos son las líneas FALLA y SIN
            # CONCLUSION de la autoprueba de la copia mutada.
            motivos_m = motivos_m + [linea for linea in lineas_m if linea.startswith(("FALLA ", "SIN CONCLUSION"))]
        if n in MUTANTES_REGISTRO:
            try:
                _, lineas_m = autoprueba_registro_de(copia)
            except Exception as error:  # noqa: BLE001
                p(f"SIN CONCLUSION mutante {n}: la copia mutada no se pudo ejecutar ({type(error).__name__})")
                mal = True
                continue
            motivos_m = motivos_m + [linea for linea in lineas_m if linea.startswith(("FALLA ", "SIN CONCLUSION"))]
        if n in MUTANTES_SIN_CONCLUSION:
            # Su resultado esperado es justamente un SIN CONCLUSION literal, y
            # solo ese: otro SIN CONCLUSION o un motivo de más lo enmascararían.
            if sin_m == [esperado] and not motivos_m:
                p(f"PASA  mutante {n}: SIN CONCLUSION ({esperado})")
            else:
                p(f"FALLA mutante {n}: no sale {esperado!r} como SIN CONCLUSION (salen {motivos_m} y {sin_m})")
                mal = True
        elif sin_m:
            p(f"SIN CONCLUSION mutante {n}: {sin_m[0]}")
            mal = True
        elif esperado in motivos_m:
            p(f"PASA  mutante {n}: {esperado}")
        else:
            p(f"FALLA mutante {n}: no sale {esperado!r} (salen {motivos_m})")
            mal = True
    for nombre, aplicar in FUERA_DEL_SUBCONJUNTO:
        if not control or not control_lig or not control_med or not control_spa:
            p(f"SIN CONCLUSION yaml {nombre}: el control positivo fallo")
            continue
        copia = dict(arbol)
        try:
            aplicar(copia)
        except MutanteDefectuoso as error:
            p(f"SIN CONCLUSION yaml {nombre}: {error}")
            mal = True
            continue
        _, sin_m = revisar(copia)
        if sin_m:
            p(f"PASA  yaml {nombre}: SIN CONCLUSION ({sin_m[0]})")
        else:
            p(f"FALLA yaml {nombre}: se interpreto en vez de dar SIN CONCLUSION")
            mal = True
    return not mal


def arnes_ejecutor(arbol):
    """K1 (v3 §5.3): una copia de ejecutar_ci.py que siempre sale con 0 se
    lanza en un subproceso con `comprobar <entrada mala> 0` y tiene que
    detectarse (el arnés exige rc != 0). Controles: el original con la entrada
    mala da rc != 0 y con la buena da 0. Devuelve True si OK."""
    original = arbol[EJECUTAR_CI].decode("utf-8")
    try:
        mutado = _reemplazar(original, "    sys.exit(main(sys.argv[1:]))", "    main(sys.argv[1:])\n    sys.exit(0)")
    except MutanteDefectuoso as error:
        p(f"SIN CONCLUSION K1: {error}")
        return False
    with tempfile.TemporaryDirectory() as temporal:
        base = pathlib.Path(temporal)
        (base / "original.py").write_text(original, encoding="utf-8")
        (base / "mutado.py").write_text(mutado, encoding="utf-8")
        (base / "mala.txt").write_bytes(b"RESULTADO GLOBAL: NO OK (PARADA)" + bytes([10]))
        (base / "buena.txt").write_bytes(b"RESULTADO GLOBAL: OK" + bytes([10]))

        def rc(guion, entrada):
            return subprocess.run([sys.executable, "-I", str(base / guion), "comprobar", str(base / entrada), "0"],
                                  capture_output=True, timeout=60, check=False).returncode

        control = rc("original.py", "mala.txt") != 0 and rc("original.py", "buena.txt") == 0
        if not control:
            p("SIN CONCLUSION K1: el control positivo fallo")
            return False
        detectado = rc("mutado.py", "mala.txt") == 0
    p(("PASA  " if detectado else "FALLA ") + "K1: la copia del ejecutor que siempre sale con 0 se detecta")
    return detectado


def main():
    arbol = cargar_arbol(RAIZ)
    ok = bateria(arbol)
    ok = arnes_ejecutor(arbol) and ok
    p("RESULTADO GLOBAL: " + ("OK" if ok else "NO OK"))
    return 0 if ok else 1


if __name__ == "__main__":
    # Con un IfExp de enteros y no sys.exit(main()): este fichero usa exec
    # (control_k5_ejecucion), así que su main no vale para C-b (_main_entero),
    # aunque solo devuelva "0 if ok else 1" (comprobado por AST). Así el
    # código de salida es siempre un entero y nunca se imprime nada al salir.
    sys.exit(0 if main() == 0 else 1)
