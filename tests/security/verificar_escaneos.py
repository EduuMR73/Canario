"""Batería de escaneos de seguridad: secretos en Git, dependencias de Python,
análisis estático, vulnerabilidades y secretos de las imágenes, configuración
de los Dockerfiles, dependencias de npm de la SPA y SBOM.

Qué prueba:
  a) que las herramientas son las fijadas (versión y digest) y responden;
  b) gitleaks sobre el historial de Git y sobre lo que se podría commitear (lo
     seguido más lo nuevo no ignorado, sin secrets/), con el secreto
     enmascarado en la salida, y que en secrets/ Git solo sigue .gitkeep y
     README.md; los falsos positivos conocidos se ignoran por huella exacta
     con .gitleaksignore, que tiene que ser una lista literal atada a commits,
     a sha256 publicados o a una línea literal, y entra solo por
     --gitleaks-ignore-path (nunca desde la copia de candidatos);
  c) pip-audit sobre requirements.txt (sin vulnerabilidades conocidas) y que
     sus hashes coinciden con los ficheros que publica PyPI;
  d) bandit sobre app/ (sin hallazgos de severidad media o alta y sin # nosec);
  e) Trivy sobre las cinco imágenes (api, caddy, postgres, redis y mailpit, la del
     correo de desarrollo): ninguna
     vulnerabilidad HIGH o CRITICAL con arreglo publicado que no esté declarada
     como no explotable en tests/security/canario.openvex.json, ningún secreto,
     declaraciones VEX vigentes (30 días como máximo), con efecto, atadas a la
     versión exacta del componente y sin suprimir nada más en ninguna imagen;
     postgres sin gosu y sin root por defecto;
     postgres con PG_VERSION y PG_SHA256 literales en la imagen construida, y su
     versión menor frente a la de docker-library (versions.json): una menor
     nueva con menos de 14 días es PENDIENTE (sale en el resumen y no cambia el
     resultado global), con 14 o más es FALLA;
     caddy sin curl, libcurl ni brotli-libs;
     caddy con nuestro binario (proxy/Dockerfile lo compila con Go 1.27.5): go
     version -m sobre el de la imagen y el de la base oficial, contra literales
     (Go, dependencias con su suma, opciones de compilación) y con exactamente
     siete dependencias distintas de las de la oficial; la misma versión y los
     mismos módulos de Caddy. Control: la lectura de la base da sus literales;
     si algo no se puede leer, SIN CONCLUSION;
     las cinco con el índice de la imagen base fijado cuyo manifiesto
     linux/amd64 es el literal esperado (la plataforma que se ejecuta, la que
     cuenta para la espera de 14 días), y lo mismo la imagen de Go que compila
     Caddy;
     las cinco con la VERSIÓN EXACTA de cada paquete subido con apk o apt
     (VERSIONES_EXACTAS, leída sin privilegios de la base de datos de paquetes
     de la imagen construida): una revisión nueva es FALLA visible, se mira su
     fecha y se actualiza el literal; cada fila con su fecha de publicación
     literal (14 días o la excepción de seguridad, publicada en su línea);
     controles: el comparador de versiones de la imagen con pares literales y
     la base sin actualizar (BASE_CONTROL) con versiones anteriores
     (INSTALADAS_BASE); redis con USER 999:1000 (el usuario redis de su
     /etc/passwd) y mailpit con USER 10003:10003 (sin cuenta en /etc/passwd);
     cada vulnerabilidad con arreglo sin declarar, en su propia línea FALLA
     publicable, con cada campo validado por una forma cerrada (la versión
     arreglada puede ser una lista de una a ocho, como la da Trivy); control:
     la línea con listas válidas y no válidas y oráculos literales, y si
     falla, el detalle por CVE no se publica (SIN CONCLUSION);
     que Trivy informa para cada imagen la familia y la versión del sistema
     operativo de una tabla literal y que esa versión tiene soporte (EOSL);
     el control de "ninguna HIGH o CRITICAL con arreglo sin declarar" de cada
     imagen se elige por esa tabla, no por lo que diga Trivy, y es el del
     sistema de esa familia y versión (un rootfs sintético con zlib 1.2.12 y
     CVE-2022-37434: Alpine 3.23, 3.24 y 3.25 y Debian 13) más el de Jinja2.
     Esos controles pasan por la misma función de escaneo y los mismos flags
     que las imágenes, VEX real incluido; lo único que cambia es "rootfs"
     frente a "image --input". Residual: las capas, los whiteouts y la
     configuración de la imagen solo existen en modo imagen, así que el
     control no los ejerce;
     en caddy y mailpit, que llevan un binario de Go, se suma otro control: con
     la imagen oficial de Caddy sin tocar, Trivy tiene que ver las de x/net
     0.60.0 y las de la biblioteca estándar de Go 1.27.3. Sobre esa misma imagen,
     un VEX sintético suprime dos y solo esas, y movido a otra versión, ninguna:
     es el control de "el VEX no suprime nada fuera" ahora que el real no
     declara nada;
     las vulnerabilidades sin arreglo se listan (riesgo residual, sección 8 del
     modelo de amenazas);
  f) que lo que el VEX declara no alcanzable no lo es, y las invariantes de
     configuración que reducen superficie: Caddy solo con HTTP/1.1
     (configuración adaptada y ALPN real en los tres puertos), sin ECH, sin el
     servidor ACME (acme_server, que es la barrera frente a go-jose/v3 3.0.5,
     sin arreglo), sin verificar nunca el certificado de otro (lista blanca
     sobre la configuración adaptada) y con cada escritor de log exactamente
     stderr (lista blanca; un log a fichero lo escribe timberjack con zstd,
     camino de CVE-2026-116591; control: un Caddyfile con output file);
     mailpit solo con la configuración de TLS de servidor (lista blanca) y solo
     en su red interna; y en la API, que la única orden RUN con apt, apt-get o
     dpkg es exactamente ORDEN_APT_API (--only-upgrade de una lista, sin -t ni
     fuentes nuevas), con USER propio y servicios en solo lectura: en
     ejecución apt nunca se ejecuta.
     La invariante de XInclude de postgres (CVE-2026-86144, libxml2 2.13.9-r2:
     xml.c, los ELF que enlazan libxml2 y los ficheros con los símbolos de
     XInclude, con docker export) se retiró el 15 de diciembre de 2026 con su
     declaración del VEX: db/Dockerfile instala libxml2 2.13.9-r5, que la
     arregla. Se recupera del historial de git si vuelve a hacer falta.
     Las comprobaciones de alcanzabilidad de postgres (libcurl enlazada solo
     por el módulo OAuth de libpq, pg_hba.conf sin el método oauth, gzprintf y
     gzvprintf solo en la libz) se retiraron el 23 de noviembre de 2026 al
     adoptar la imagen de postgres con libcurl 8.23.0, brotli-libs 1.2.1 y zlib
     1.3.2-r1: ya no sostienen ninguna declaración del VEX. pg_hba.conf ya lo
     vigila con lista blanca exacta verificar_esquema.py (au), y el resto ya no
     respalda ninguna afirmación;
  g) Trivy sobre los Dockerfiles (sin fallos HIGH o CRITICAL) y los FROM de
     los cinco Dockerfiles contra una lista blanca literal, ordenada y por
     fichero (imagen y digest; sin --platform, ARG ni variables), que tiene
     que cubrir exactamente los Dockerfiles del repositorio (git ls-files):
     uno nuevo no queda fuera;
  h) un SBOM CycloneDX por imagen y otro de la SPA (Trivy fs sobre una copia
     de spa/package-lock.json, con las dependencias de desarrollo), que se
     dejan en el directorio temporal del sistema (canario_sbom); en el CI,
     tests/security/ejecutar_ci.py los sanea y los publica como el artefacto
     sbom. Cada SBOM de imagen está atado a la imagen escaneada: su ImageID es
     el Config del manifest.json del tar exportado (control: api con su tar;
     negativo: api con el tar de redis). El de caddy lleva Caddy, x/net,
     compress y la biblioteca estándar de Go en las versiones de nuestro
     binario (control: el de la imagen oficial lleva las suyas y no las
     nuestras). El de la SPA, con su control literal
     (@angular/core 22.2.2) y el lock de control de j) como negativo;
  i) versiones de las herramientas y fecha de la base de datos de Trivy, para
     poder reproducir el resultado;
  j) Trivy sobre spa/package-lock.json, con las dependencias de desarrollo:
     ninguna vulnerabilidad HIGH o CRITICAL con arreglo publicado que no esté
     declarada en el mismo VEX (con su control y su atadura a la versión,
     como en las imágenes). La imagen de Caddy solo lleva el JavaScript
     compilado, sin package.json: Trivy no sabría de qué paquetes viene, así
     que se escanea el lock. Las de desarrollo cuentan porque se ejecutan al
     compilar (proxy/Dockerfile). Además: cada override de spa/package.json
     (vite, zod y semver) es el que está en el lock y sigue haciendo falta
     (falla cuando todos los paquetes que lo fijan ya traen una versión
     arreglada, para retirarlo, y cuando el lock no permite decidirlo), y
     cada entrada del lock que cambia respecto a HEAD se lista con su fecha
     de publicación y tiene al menos 14 días (la consulta al registro de npm
     es solo de metadatos, en JSON).
Cada prueba negativa lleva su control positivo con datos sintéticos: si el
control falla, el resultado es SIN CONCLUSION, nunca PASA. Los oráculos son
literales.

Cómo se ejecuta (desde la raíz del repositorio, en PowerShell, con Docker en
marcha y conexión a internet):

    python tests/security/verificar_escaneos.py

Con --imagenes <imagenes.json> (I13) escanea las imágenes que ya construyó
tests/estres/imagenes.py, que son las que se miden y se despliegan, en vez de
construir otras:

    python tests/security/verificar_escaneos.py --imagenes <imagenes.json>

Antes de escanear nada comprueba el commit, el digest de configuración y el
.Id de las seis, y al terminar, que siguen ahí. Solo construye mailpit, que es
de desarrollo y no se mide. En el CI no se usa: sin la opción, todo es igual.

Necesita red para descargar las imágenes de las herramientas, los paquetes de
pip-audit y bandit (con hashes), la base de datos de Trivy, los avisos de OSV
y las fechas de publicación del registro de npm.
Si falla algo de eso, el resultado es SIN CONCLUSION. Los escaneos de Trivy y
de gitleaks se ejecutan después sin red (--network none).

Usa un proyecto de Docker propio (canario_escaneos): construye las imágenes de
redis, postgres, api, caddy y mailpit con docker-compose.yml y no levanta
ningún servicio. Construirlas descarga paquetes de los espejos de Debian y de
Alpine: si fallan, SIN CONCLUSION, nunca PASA. Los
contenedores de las herramientas no reciben el socket de Docker (las imágenes
se les pasan exportadas con docker save), ni secretos, ni el directorio
secrets/: el historial de Git se monta en solo lectura como un espejo propio
(git clone --mirror --no-local en el temporal, nunca el .git del checkout) y
lo demás es una copia temporal sin secrets/. Los informes de gitleaks,
pip-audit, bandit y los SBOM (los de las imágenes y el de la SPA) se escriben
en volúmenes con nombre del proyecto,
como 65534, y se leen con un contenedor de solo lectura. Todos corren con el
sistema de ficheros de solo lectura, sin capacidades, sin escalada de
privilegios y sin root. Al terminar lo borra todo (imágenes construidas,
volúmenes de caché y de salida, red y contenedores). No lee ningún secreto: solo comprueba que los ficheros de
secrets/ existen.

Los ficheros auxiliares van a un directorio temporal del sistema, nunca dentro
del repositorio. La salida completa se guarda en verificacion_escaneos.txt
dentro del directorio temporal del sistema. El código de salida es 0 solo si
el resultado global es OK.

Solo usa la biblioteca estándar.
"""
import argparse
import collections
import datetime
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import secrets
import shutil
import stat
import string
import subprocess
import sys
import tarfile
import tempfile
import traceback
import urllib.error
import urllib.parse
import urllib.request

RAIZ = pathlib.Path.cwd()

# C1: fija y comprueba con stat los modos de lo que se monta en los
# contenedores (tests/security/modos_montaje.py). Se carga desde la ruta de
# este mismo fichero, y no con un import normal, para que funcione también con
# python -I (que no añade el directorio del script a sys.path) y no dependa del
# directorio actual. Se enlaza por atributo, no por import. Si la ruta es un
# enlace simbólico o no es un fichero normal, se para: se ejecutaría código de
# otro sitio.
_RUTA_MODOS = pathlib.Path(__file__).resolve().parent / "modos_montaje.py"
try:
    _MODO_RUTA_MODOS = os.lstat(_RUTA_MODOS).st_mode
except OSError:
    _MODO_RUTA_MODOS = 0
if not stat.S_ISREG(_MODO_RUTA_MODOS):
    # Aún no existe p(): SystemExit escribe el mensaje en stderr, que
    # ejecutar_ci.py junta con stdout, y sale con 1 (K5c).
    raise SystemExit("PARADA: modos_montaje.py no existe o no es un fichero normal")
_espec = importlib.util.spec_from_file_location("modos_montaje", _RUTA_MODOS)
_modulo = importlib.util.module_from_spec(_espec)
_espec.loader.exec_module(_modulo)
fijar_modos = _modulo.fijar_modos
# Literales compartidos con tests/security/auditar_dependencias.py (C5,
# commit 1): las imágenes de Python y de Node, pip-audit, sus controles (el de
# npm con el identificador de Trivy), el mensaje de pip ante un hash distinto,
# el registro de npm y la espera de 14 días tienen una sola fuente,
# tests/security/literales_dependencias.py. Se carga igual que modos_montaje y
# por lo mismo (python -I y la ruta de este fichero, no el directorio actual),
# y con la misma parada si la ruta no es un fichero normal.
_RUTA_LITERALES = pathlib.Path(__file__).resolve().parent / "literales_dependencias.py"
try:
    _MODO_RUTA_LITERALES = os.lstat(_RUTA_LITERALES).st_mode
except OSError:
    _MODO_RUTA_LITERALES = 0
if not stat.S_ISREG(_MODO_RUTA_LITERALES):
    raise SystemExit("PARADA: literales_dependencias.py no existe o no es un fichero normal")
_espec_literales = importlib.util.spec_from_file_location("literales_dependencias", _RUTA_LITERALES)
_literales = importlib.util.module_from_spec(_espec_literales)
_espec_literales.loader.exec_module(_literales)
PROYECTO = "canario_escaneos"
SALIDA = pathlib.Path(tempfile.gettempdir()) / "verificacion_escaneos.txt"
DIR_SBOM = pathlib.Path(tempfile.gettempdir()) / "canario_sbom"
BASE = ["docker", "compose", "-p", PROYECTO, "-f", "docker-compose.yml"]

lineas_salida = []
estado = {"falla": False, "sin_conclusion": False}
# Estado nuevo, PENDIENTE: algo que todavía no se puede exigir (una versión menor
# nueva con menos de 14 días). Sale en el resumen para que se vea, pero no es
# FALLA ni SIN CONCLUSION y no cambia el resultado global.
pendientes = []

# ---------------------------------------------------------------------------
# Oráculos literales
# ---------------------------------------------------------------------------
# Herramientas fijadas por versión y digest (índice multiarquitectura).
# Trivy 0.74.0: release inmutable del 14 de agosto de 2026, posterior al
# compromiso de marzo (GHSA-69fq-xp46-6x23); el mismo digest en Docker Hub y
# GHCR; firma cosign verificada al fijarlo con la identidad
# reusable-release.yaml@refs/tags/v0.74.0. gitleaks 8.30.1: el mismo digest en
# Docker Hub y GHCR; no publica firma. Ninguna tenía menos de 14 días.
IMG_TRIVY = "aquasec/trivy:0.74.0@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969"
IMG_GITLEAKS = "ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"
# El mismo Python que la imagen de la API (literales_dependencias.py).
IMG_PYTHON = _literales.IMG_PYTHON
VERSION_TRIVY = "Version: 0.74.0"
VERSION_GITLEAKS = "v8.30.1"
VERSION_PIP_AUDIT = _literales.VERSION_PIP_AUDIT
VERSION_BANDIT = "bandit 1.9.4"
# Repositorio de la base de datos explícito: el oficial, no un espejo.
DB_TRIVY = "ghcr.io/aquasecurity/trivy-db:2"

# Controles
REGLA_GITLEAKS = "github-pat"
REGLA_SECRETO_TRIVY = "github-pat"
AVISO_CONTROL_PIP = _literales.AVISO_CONTROL_PIP  # Jinja2 2.10, CVE-2019-10906
CVE_CONTROL_TRIVY = "CVE-2019-10906"
REQUISITO_VULNERABLE = _literales.REQUISITO_VULNERABLE
MENSAJE_HASH = _literales.MENSAJE_HASH
PAQUETE_ALTERADO = "fastapi"
TEST_BANDIT_CONTROL = "B602"
CODIGO_BANDIT_CONTROL = "import subprocess\n\n\ndef f(orden):\n    return subprocess.call(orden, shell=True)\n"
CHECK_CONTROL_DOCKERFILE = "DS-0002"
# Control de j): un lock con @angular/common 22.0.0, que tiene este aviso HIGH
# con arreglo en la 22.0.1 (Trivy 0.74.0 lo informa por su CVE, comprobado).
# Es el mismo aviso que GHSA-39pv-4j6c-2g6v, el control de npm audit; aquí
# va el CVE porque es lo que da Trivy (literales_dependencias.py).
AVISO_CONTROL_NPM = _literales.AVISO_CONTROL_NPM_TRIVY
LOCK_CONTROL = _literales.LOCK_CONTROL
# Overrides de spa/package.json: (tupla de paquetes que fijan la versión
# vulnerable, primera versión arreglada, versión que declararía un padre ya
# arreglado, para el control en rango). Es una tupla porque una dependencia
# puede estar fijada por varios padres, y el override hace falta mientras
# alguno de ellos declare una versión anterior a la arreglada. vite:
# @angular/build 22.2.x fija vite 8.3.0 exacta, con dos avisos:
# CVE-2026-112942, arreglada en la 8.3.3, y GHSA-p4f5-76q4-ffq7
# (CVE-2026-140097, CRITICAL y en el catálogo KEV de CISA; afectadas
# [8.3.0, 8.3.7)). La arreglada es el máximo de las dos, la 8.3.7. Se fuerza
# la 8.3.8, con más de 14 días al fijarla (lock regenerado con
# --before=2026-12-03T00:00:00Z). En vite 8 el código vulnerable del segundo
# aviso está en el plugin de resolución de vite, que va dentro de rolldown:
# por eso no basta con la versión de vite y j) comprueba también la rolldown
# que carga vite (ROLLDOWN_ARREGLADA y siguientes). zod (CVE-2023-54404, arreglada en la 4.6.6):
# @angular/cli 22.2.x fija zod 4.6.5 exacta; la 4.6.6 se publicó el 11 de
# octubre de 2026. semver (GHSA-rfgr-cjwv-66j6, CVE-2026-137201, ReDoS,
# arreglada en la 7.8.6): @angular/build y @angular/cli 22.2.2 fijan semver
# 7.8.5 exacta; la 7.8.6 se publicó el 2 de noviembre de 2026. Estas
# definiciones (OVERRIDES_SPA, OVERRIDES_MOTIVO, version,
# override_necesario y las de la rolldown de vite, de ROLLDOWN_ARREGLADA a
# comprobar_tripwire) tienen una copia literal en verificar_ci.py, que las
# compara por AST y evalúa el lock con su copia: un cambio aquí sin cambiar
# allí es un rojo visible, no un criterio distinto en cada batería.
OVERRIDES_SPA = {"vite": "8.3.8", "zod": "4.6.6", "semver": "7.8.6"}
OVERRIDES_MOTIVO = {"vite": (("@angular/build",), (8, 3, 7), "8.3.8"),
                    "zod": (("@angular/cli",), (4, 6, 6), "4.6.6"),
                    "semver": (("@angular/build", "@angular/cli"), (7, 8, 6), "7.8.6")}
# La rolldown que carga vite (GHSA-p4f5-76q4-ffq7). vite 8.3.7 y 8.3.8 piden
# rolldown ~1.2.18, la primera arreglada que se puede instalar desde npm.
# Cuenta la rolldown que carga vite: la anidada en node_modules/vite y, solo
# si no existe, la de nivel superior (como resuelve Node). El código nativo
# va en los @rolldown/binding-*, así que cada binding tiene que llevar
# exactamente la versión de esa rolldown: uno de otra versión ejecutaría el
# código viejo. Solo los binding-linux-*, porque la imagen de compilación es
# Linux (node:24.20.0-alpine3.23, musl): el lock tiene en el nivel superior
# @rolldown/binding-wasm32-wasi 1.2.19 junto a la rolldown 1.2.8, y mirar
# todos los binding-* daría un FALLA falso. BINDING_MUSL es el binario de esa
# imagen en x86_64 (la arquitectura del runner del CI es un supuesto): se
# exige que esté, para que el que se ejecuta pase por la comprobación.
ROLLDOWN_ARREGLADA = (1, 2, 18)
BINDING_MUSL = "@rolldown/binding-linux-x64-musl"
# Tripwire: la rolldown 1.2.8 de nivel superior, que fija @angular/build
# 22.2.2, lleva el código vulnerable, pero Angular no lo alcanza según la
# lectura de su código (solo llama a rolldown({input, plugins}) en
# chunk-optimizer.js:243-244, sin rolldown/experimental ni viteResolvePlugin;
# no es una prueba ejecutada). Ese análisis vale solo para esa versión y con
# vite exacta: si @angular/build declara otra rolldown o un rango de vite, j)
# falla para que se repita.
ROLLDOWN_BUILD = "1.2.8"
# Regla de los 14 días (docs/threat-model.md, 6.17) sobre lo que cambia en el
# lock. Control: vite 8.3.4 (publicada el 8 de octubre) evaluada como si
# hoy fuera el 9 de octubre tiene menos de 14 días.
DIAS_ESPERA = _literales.DIAS_ESPERA
CONTROL_RECIENTE = ("vite", "8.3.4", datetime.datetime(2026, 10, 9, tzinfo=datetime.UTC))
REGISTRO_NPM = _literales.REGISTRO_NPM
DOCKERFILE_CONTROL = "FROM alpine:3.20\nRUN echo hola\n"
SEGUIDOS_EN_SECRETS = ["secrets/.gitkeep", "secrets/README.md"]
SBOM_API_CONTROL = ("fastapi", "0.143.0")
# h), SBOM de la SPA (plan C7 + SBOM v2.2, §1.4, Q1): @angular/core 22.2.2,
# fijado desde spa/package-lock.json (l.349-350 de main en 3884459), y
# @angular/common 22.0.0, el de LOCK_CONTROL, como control positivo de que el
# lock de control sí se describe. El bloque futuro "Angular 22.3.x" tiene que
# actualizar el primero.
# La forma es la del spa.cdx.json real de Trivy 0.74.0 (paso 0, 18/12/2026):
# el scope de npm va en group y el resto en name. Por group, name y version,
# nunca solo por name: en ese SBOM hay 7 componentes "core" de otros scopes
# (@angular-devkit, @babel, @emnapi, @inquirer, @modelcontextprotocol).
SBOM_SPA_CONTROL = {"group": "@angular", "name": "core", "version": "22.2.2"}
SBOM_SPA_CONTROL_COMUN = {"group": "@angular", "name": "common", "version": "22.0.0"}

# b), C3 (plan v3.1, §3.3): .gitleaksignore de la raíz. Los 22 hallazgos
# generic-api-key del historial son falsos positivos leídos uno a uno: la
# palabra api seguida del digest sha256 de una imagen (las 14 consolas selladas
# de 053146a, la l.330 de informe-pruebas, de eaae744, y las 6 consolas de F4 de
# 64550ed, que solo está en diag/h7-l2: esa rama no se borra ni se reescribe
# hasta que llegue a main con un merge) y una llamada sin literales
# (verificar_copias.py en 4ce49e0, que ya no está en el árbol). En gitleaks v8.30.1
# (detect/detect.go) una huella de 4 campos (commit:ruta:regla:línea) solo vale
# en ese commit, y una de 3 (ruta:regla:línea) es global: vale en cualquier
# commit y en el modo dir. Por eso las de 3 solo se escriben con el prefijo del
# montaje del modo dir (/c/, que el modo git nunca da) y solo sobre lo que no
# puede cambiar sin que b) lo vea: una consola con su sha256 publicado o la
# línea 330 literal de informe-pruebas. Lista literal, escrita a mano: el
# fichero tiene que ser exactamente esto, sin comentarios ni líneas vacías.
FICHERO_IGNORE = ".gitleaksignore"
IGNORE_GITLEAKS = (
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
# Forma de una entrada: 4 campos con un commit de 40 hex, o 3 campos.
PATRON_HUELLA_4 = re.compile(r"[0-9a-f]{40}:[^:]+:[a-z0-9-]+:[0-9]+")
PATRON_HUELLA_3 = re.compile(r"[^:]+:[a-z0-9-]+:[0-9]+")
# Prefijo de las rutas en el modo dir: la copia de candidatos se monta en /c
# (lista cerrada de escaneos v2, l.73: '/c/docs/informe-pruebas.md').
PREFIJO_DIR = "/c/"
# sha256 publicados de las consolas del bloque 1 (informe-pruebas, l.1371-1377;
# la copia y el tee convertido son idénticos byte a byte). Tabla literal.
SHA256_CONSOLAS = {
    "l2_1": "e9d9b5a2bc27234e1097ba5ae6490cea68b45f828a2f3d9badf2f2598487c713",
    "pico_1": "58c66bfe2937b7339e32a190df3e72572bac1d34d60bbaff4128a69ad8c2cb05",
    "l3_1": "be9643770ffdc3ab7d2992f5d644deac7f05c205fe49c3be9c72cf310aa359d5",
    "l3b_1": "d99e1194b6b4d626b5d72bf557f62d0854c2d5ae1ec2c9a9882279f0965d0888",
    "l7_1": "873a6463f5bebac8878b6e35401f841266c60f76abac6146445f232711dd6a5b",
    "l7_2": "f801a503c52a0ba132eeacdf54d1b2df142fb2ef21bac105afe6edf223528211",
    "l6_1": "b28af454c653c55cf18a68ac0c4da0415dc12e3f6bf4dd4393d1926adddb10b4",
}
SHA256_RUTAS_CONSOLAS = {f"docs/consolas-bloque1/canario_{consola}_{tipo}.txt": sha
                         for consola, sha in SHA256_CONSOLAS.items() for tipo in ("salida", "utf8")}
# La línea 330 de informe-pruebas, literal (S1): informe-pruebas cambia en cada
# errata, así que su huella de 3 campos no se ata al sha256 del fichero sino a
# esta línea. Si cambia o se desplaza, la huella deja de casar o taparía otra
# cosa, y b) da FALLA: es la única guardiana de esa huella. Va partida en dos
# trozos a propósito: entera, la regla generic-api-key la encontraría también
# en este fichero (la palabra api seguida de un digest) y los candidatos de b)
# darían FALLA.
RUTA_INFORME = "docs/informe-pruebas.md"
LINEA_INFORME = 330
TEXTO_LINEA_330 = ("     repeticion 1: imagenes de referencia, api "
                   "sha256:74c1cbee7b2fb474348b67edaaac75599a845c297322e81b0e511fa0eec890e6 y caddy "
                   "sha256:e7bf10a352168a760df9006f9e0318ae26681013bee23cbac21f02e92e786ad9")
# Ruta propia del ignore dentro del contenedor (§3.3, punto 4): fuera de lo que
# se escanea, de solo lectura, y pasada con --gitleaks-ignore-path.
RUTA_IGNORE_CONTENEDOR = "/ignorar/gitleaksignore"
# Lo que la copia de candidatos no lleva nunca. gitleaks v8.30.1 (cmd/root.go)
# carga por su cuenta <origen>/.gitleaksignore y, si no hay --config ni
# GITLEAKS_CONFIG ni GITLEAKS_CONFIG_TOML, <origen>/.gitleaks.toml como
# configuración: un candidato podría taparse a sí mismo con una huella o con
# un allowlist por ruta (lo primero lo mide un control de seccion_b). El ignore válido entra solo por --gitleaks-ignore-path, después de
# compararlo con la lista literal.
FUERA_DE_LA_COPIA = (".gitleaksignore", ".gitleaks.toml")
# Controles de C3 en el modo dir: la huella exacta del token sintético en la
# copia de control (config.py, línea 1, con el prefijo /c/).
HUELLA_CONTROL = "/c/config.py:github-pat:1"
# Comentario en línea con el que gitleaks salta un hallazgo de esa línea.
# gitleaks v8.30.1 lo respeta salvo con --ignore-gitleaks-allow (cmd/root.go,
# por defecto false): sin la opción, un candidato podría taparse a sí mismo
# con él. Va partido para que este fichero no lo lleve entero.
COMENTARIO_PERMITIR = "gitleaks" + ":allow"
REGLA_GENERICA = "generic-api-key"

# Postgres
GOSU = "/usr/local/bin/gosu"
USUARIO_POSTGRES = "70:70"
IMG_POSTGRES_BASE = "postgres:18.7-alpine@sha256:0115267ab5a509022df9319c77be365cef335adb71556c75f60f5360ee247e71"
# Versión de PostgreSQL de esa imagen (Config.Env de la imagen construida):
# PG_VERSION y el sha256 del código fuente que descarga la imagen oficial, igual
# al de ftp.postgresql.org (postgresql-18.7.tar.bz2.sha256), comprobado el 23 de
# noviembre de 2026. Literales, no derivados de la imagen que se prueba.
PG_VERSION = "18.7"
PG_SHA256 = "441dfae4280cae3e0425e5f876f80559fb0731c140f1aae22b3e5a54d0411bfd"
VERSION_POSTGRES = (18, 7)
# Etiqueta de la imagen de docker-library para su fecha de subida en Docker Hub:
# "<mayor>.<menor>-alpine3.24" (Alpine 3.24 es el de SO_ESPERADO["postgres"]).
SUFIJO_ETIQUETA_POSTGRES = "alpine3.24"
URL_VERSIONS_POSTGRES = "https://raw.githubusercontent.com/docker-library/postgres/master/versions.json"
URL_HUB_POSTGRES = "https://hub.docker.com/v2/repositories/library/postgres/tags/"
# Nota de recuperación: libpq-oauth y libcurl siguen en la imagen de postgres.
# Si llega otra CVE de libcurl, el análisis de alcanzabilidad (ldd y pg_hba) y
# sus pruebas se recuperan del historial de git (commit anterior al del 23 de
# noviembre de 2026).

# apt en la API, invariante permanente (f): apt solo hace algo si se ejecuta,
# y para instalar hace falta root y escribir en el sistema de ficheros. Ya no
# respalda ninguna declaración del VEX (la de CVE-2026-109518 se retiró el 8
# de diciembre de 2026 con la imagen de Python del 24 de noviembre), pero se
# sigue comprobando: una CVE futura de apt quedaría cubierta igual. Los
# servicios que usan la imagen de la API y el usuario que declara la imagen
# (Dockerfile, USER). Literales.
SERVICIOS_IMAGEN_API = ("api", "broker", "cartero", "gestion")
USUARIO_API = "10001:10001"
DOCKERFILE_API = RAIZ / "Dockerfile"
# Desde el plan C4 el Dockerfile sí ejecuta apt al CONSTRUIR, una vez y como
# root, para subir los paquetes de Debian con arreglos de seguridad que la
# imagen base no trae. La invariante pasa a ser: la única orden RUN que llama
# a apt, apt-get o dpkg es exactamente este literal, y ninguna línea toca las
# fuentes de apt (sources.list o /etc/apt). --only-upgrade: solo sube lo ya
# instalado; sin -t ni fuentes nuevas, lo que entra es lo firmado por Debian
# en las fuentes de la imagen. Literal escrito a mano; verificar_ci.py guarda
# otra copia y la compara con esta y con la línea del Dockerfile.
ORDEN_APT_API = ("apt-get update && apt-get install -y --no-install-recommends --only-upgrade libc6 libc-bin login.defs passwd "
                 "libssl3t64 openssl openssl-provider-legacy libzstd1 && rm -rf /var/lib/apt/lists/*")
# Controles de f): uno con otra orden de apt (tiene que fallar), otro con el
# literal y una fuente de apt nueva (tiene que fallar) y otro con exactamente
# el literal (tiene que pasar).
DOCKERFILE_API_CONTROL = "FROM python:3.12-slim\nRUN apt-get update \\\n && apt-get install -y curl\nUSER 10001:10001\n"
DOCKERFILE_API_CONTROL_FUENTE = ("FROM python:3.12-slim\nCOPY extra.list /etc/apt/sources.list.d/extra.list\n"
                                 f"RUN {ORDEN_APT_API}\nUSER 10001:10001\n")
DOCKERFILE_API_CONTROL_LITERAL = f"FROM python:3.12-slim\nRUN {ORDEN_APT_API}\nUSER 10001:10001\n"
# Control del compose: la API con usuario root y sin solo lectura.
COMPOSE_CONTROL_API = """services:
  api:
    user: "0"
    read_only: false
"""

# Caddy sin curl (proxy/Dockerfile): ni curl ni lo que solo él necesitaba, con
# sus CVE (CVE-2026-92392 y CVE-2026-111497). Control: la imagen base los trae.
IMG_CADDY_BASE = "caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0"
PAQUETES_SIN_CURL = ("curl", "libcurl", "brotli-libs")
# Bases de redis y mailpit (redis_imagen/Dockerfile y mailpit/Dockerfile desde el plan
# C4; antes se usaban tal cual desde docker-compose.yml).
IMG_REDIS_BASE = "redis:8.10.2-alpine@sha256:9f8d2d789b9a1d1e3f283f979aa9cbf393373806472e1ccd460e2f9c869b833b"
IMG_MAILPIT_BASE = ("axllent/mailpit:v1.35.1"
                    "@sha256:1f1a10999bb1ff72519f4d2693b1e08d878dd90f3beeb6abb5ecf1889f960721")
# Usuarios que declaran sus Dockerfile, numéricos (plan C4). redis: el usuario
# redis de la imagen oficial, con la línea de /etc/passwd que lo define
# (adduser -u 999 y addgroup -g 1000 en el Dockerfile de alpine de
# redis/docker-library-redis, etiqueta v8.10.2). mailpit: el user del compose,
# sin ninguna cuenta con ese uid en /etc/passwd (Mailpit no la necesita).
# Control de las dos lecturas de /etc/passwd: la línea de root.
USUARIO_REDIS = "999:1000"
PASSWD_REDIS = "redis:x:999:1000:"
USUARIO_MAILPIT = "10003:10003"
UID_MAILPIT = "10003"
PASSWD_ROOT = "root:x:0:0:"
# Node de la etapa de compilación de la SPA (proxy/Dockerfile, FROM de la
# etapa "compilacion"), de literales_dependencias.py. Duplica IMG_NODE de
# verificar_spa.py, que es donde se prueba la SPA: si una cambia, la otra
# también.
IMG_NODE = _literales.IMG_NODE
# Go que compila Caddy (proxy/Dockerfile, etapa "compilacion_caddy"). La misma
# imagen lee aquí los binarios con go version -m, sin red.
IMG_GO = "golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868"
# Regla de los 14 días (docs/threat-model.md, 6.17): para una imagen cuenta la
# subida del manifiesto de la plataforma que se ejecuta, no la del índice, que
# se puede re-publicar sin cambiar lo que se ejecuta. Si el índice fijado
# apuntase a otro amd64, la fecha de la espera ya no valdría. Literales, no
# derivados de la imagen que se prueba.
PLATAFORMA_AMD64 = {"os": "linux", "architecture": "amd64"}
MANIFIESTOS_AMD64 = {
    # Docker Hub, comprobado el 19 de noviembre de 2026. El índice de 2.11.9 se
    # re-publicó el 13 de noviembre de 2026 solo para añadir riscv64; el
    # manifiesto linux/amd64 es del 5 de noviembre (20:52 UTC).
    "caddy": (IMG_CADDY_BASE, "sha256:fc9cbc100585871d18d4e451cca7021785c90a7006087427ae5ceb3e4efe6424"),
    # Docker Hub, comprobado el 23 de noviembre de 2026 (digest completo leído
    # del índice en registry-1.docker.io el 24 de noviembre). El manifiesto
    # amd64 de postgres 18.7 se subió el 2026-11-18T22:13:57Z, con 5 días cumplidos el 24
    # de noviembre: se adopta con la excepción de los 14 días (docs/threat-model.md,
    # 6.17; elegible sin excepción el 2 de diciembre a las 22:13 UTC). El índice
    # se re-publicó el 21 de noviembre solo para añadir riscv64.
    "postgres": (IMG_POSTGRES_BASE, "sha256:68e33adb18d9962952f00d5e3b8644305e10e375f98dd652bf6ee6a1836314ba"),
    # Docker Hub (last_pushed de las etiquetas 3.12-slim y 3.12.16-slim) y el
    # índice leído en registry-1.docker.io, comprobados el 8 de diciembre de
    # 2026: el manifiesto amd64 de python:3.12-slim se subió el
    # 2026-11-24T08:07:47Z y es elegible desde el 2026-12-08T08:07:47Z (14 días,
    # sin excepción). El índice se re-publicó el 24 de noviembre a las 19:03 UTC
    # y el 28 de noviembre (repo-info abe9d0133c7e y fd077aad1d24).
    "api": (IMG_PYTHON, "sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217"),
    # Docker Hub (API v2 de la etiqueta 8.10.2-alpine), comprobado el 15 de
    # diciembre de 2026: el manifiesto amd64 se subió el
    # 2026-10-22T00:06:42Z; el índice se re-publicó el 26 de octubre solo para
    # añadir riscv64. Desde el plan C4 redis se construye (redis_imagen/Dockerfile).
    "redis": (IMG_REDIS_BASE, "sha256:16b124a2d3eacd620d917ead6fd26cbf1f1d7117fa94122398971931cfe2d403"),
    # Docker Hub (API v2 de la etiqueta v1.35.1), comprobado el 29 de
    # diciembre de 2026: el manifiesto amd64 se subió el
    # 2026-12-13T07:30:54Z (14 días cumplidos el 27 de diciembre). Desde el
    # plan C4 mailpit se construye (mailpit/Dockerfile).
    "mailpit": (IMG_MAILPIT_BASE, "sha256:c77114b22db59fa1ce39612a85f000fd078fc518d8f75283310b7b08a54ade77"),
    # Docker Hub (etiqueta 1.27.5-alpine3.24), comprobado el 27 de diciembre de
    # 2026: el manifiesto amd64 se subió el 2026-12-08T18:26:03Z (14 días
    # cumplidos el 22 de diciembre). No es la base de ninguna imagen, pero de
    # ella sale el binario de Caddy que se ejecuta: cuenta igual.
    "compilador_go": (IMG_GO, "sha256:36cfc34f83827376c65008785f9be4be7928cfc9ac6c211f891b5380c15e4f5c"),
}
# Lista blanca de los FROM de cada Dockerfile (g): la imagen con su digest, en
# orden, una por etapa. Se comparan con las constantes de esta batería, no con
# copias: cambiar una base obliga a cambiar aquí a propósito.
FROM_ESPERADOS = {
    "Dockerfile": [IMG_PYTHON, IMG_PYTHON],
    "proxy/Dockerfile": [IMG_NODE, IMG_GO, IMG_CADDY_BASE],
    "db/Dockerfile": [IMG_POSTGRES_BASE],
    "redis_imagen/Dockerfile": [IMG_REDIS_BASE],
    "mailpit/Dockerfile": [IMG_MAILPIT_BASE],
}
# El nombre de cada Dockerfile en el escaneo de configuración de g) (Trivy
# config, cada uno en su directorio de la copia). Las mismas claves que
# FROM_ESPERADOS: lo comprueba g).
DOCKERFILES_TRIVY = {"Dockerfile": "api", "proxy/Dockerfile": "proxy", "db/Dockerfile": "db",
                     "redis_imagen/Dockerfile": "redis", "mailpit/Dockerfile": "mailpit"}
# Otro digest, sintético, para los controles de FROM.
IMG_PYTHON_OTRO_DIGEST = "python:3.12-slim@sha256:" + "0" * 64

# VEX
VEX = RAIZ / "tests" / "security" / "canario.openvex.json"
MAX_DIAS_VEX = 30
JUSTIFICACIONES_OPENVEX = {"component_not_present", "vulnerable_code_not_present",
                           "vulnerable_code_not_in_execute_path",
                           "vulnerable_code_cannot_be_controlled_by_adversary",
                           "inline_mitigations_already_exist"}
# Lo que el VEX declara no explotable en cada imagen: hoy, nada (al final de
# este comentario). Lo que sigue es por qué entró y salió cada declaración.
# Las de caddy (CVE-2026-78667, CVE-2026-78669, CVE-2026-97031, CVE-2026-111943
# y CVE-2026-116587) se retiraron el 19 de noviembre de 2026 al adoptar Caddy
# 2.11.9 (Go 1.27.3, go-jose v4 4.1.6), que las arregla, cumplidos los 14 días
# de su manifiesto amd64. Si Trivy reportara en 2.11.9 go-jose/v3 3.0.5
# (CVE-2026-116587, sin arreglo en v3), se vería en e) y se declararía con su
# propio análisis; no se anticipa aquí, porque e) exige que cada declaración
# suprima algo.
# CVE-2026-78661 (x/net/html 0.60.0, caddy) entró el 20 de noviembre de 2026:
# Trivy la reporta en 2.11.9, pero html.Parse solo lo alcanza un comando de
# ayuda de urfave/cli que Caddy nunca ejecuta (govulncheck en modo fuente para
# linux/amd64 con las etiquetas del release, sin ningún camino de llamada). Se
# retira al adoptar una Caddy oficial con x/net 0.62.0, cumplidos los 14 días.
# La de mailpit (CVE-2026-111943, Go 1.27.2) se retiró el 6 de noviembre de
# 2026 al adoptar mailpit 1.32.0, que la arregla, cumplidos los 14 días.
# CVE-2026-109518 (apt, api) entró el 6 de noviembre de 2026 y se retiró el 8
# de diciembre de 2026 al adoptar la imagen de Python del 24 de noviembre
# (apt 3.0.4), cumplidos los 14 días de su manifiesto amd64. Las de postgres
# (libcurl, brotli-libs y zlib) se retiraron el 23 de noviembre de 2026 al
# adoptar su imagen del 5 de noviembre, que las arregla.
# CVE-2026-86144 (libxml2 2.13.9-r2, postgres) entró el 24 de noviembre de 2026
# con la imagen 18.7 y se retiró el 15 de diciembre de 2026 (plan C4):
# db/Dockerfile instala libxml2 2.13.9-r5, que la arregla (VEX versión 15). Su
# invariante de XInclude de f) se retiró con ella.
# CVE-2026-116591 (klauspost/compress v1.20.1, caddy; alias de GO-2026-6865)
# entró el 15 de diciembre de 2026: en el modelo de govulncheck se alcanza por
# encode y por el log a fichero (timberjack), los dos prohibidos en f) con
# control, y por caddy file-server export-template, una arista de tipos que
# midió govulncheck_caddy.py el 15 de diciembre de 2026 (todo PASA;
# docs/threat-model.md, 6.17). Se
# retira al adoptar una Caddy oficial con compress 1.20.2 o posterior,
# cumplidos los 14 días.
# Las dos se retiraron el 27 de diciembre de 2026 (VEX versión 16) con el Caddy
# compilado en proxy/Dockerfile, que lleva x/net 0.64.0 y compress 1.20.2. El
# VEX se queda como fichero con "statements": [], a propósito fuera del esquema
# de OpenVEX (pide al menos una): así el escaneo de cada imagen sigue pasando
# --vex y una declaración nueva solo hay que escribirla. Con ellas se iba
# también el control de que Trivy ve un binario de Go y de que el VEX suprime
# en él justo lo declarado: lo sustituyen los de controles_go, sobre la imagen
# oficial de Caddy, que conserva las versiones vulnerables.
CVES_VEX = {}
# Lo que el mismo VEX declara no explotable en spa/package-lock.json (j).
# CVE-2026-109869 (undici 8.11.2) se retiró el 29 de octubre de 2026 al
# adoptar undici 8.12.2, que la arregla, cumplidos los 14 días.
CVES_VEX_LOCK = set()
# Para el control de atadura a la versión: las mismas declaraciones con la
# versión siguiente del componente no deben suprimir nada. Vacío, como
# CVES_VEX: una clave que no está en el VEX es una PARADA (escribir_vex_movido).
VERSIONES_VEX = {}

# Control del binario de Go (e y h): la imagen oficial de Caddy sin tocar, con
# esta etiqueta para docker save y con este nombre de tar.
ETIQUETA_CONTROL_GO = f"{PROYECTO}-control_go"
CONTROL_GO = "control_go"
# Las imágenes con un binario de Go: su negativo de e) exige además este control.
IMAGENES_GO = ("caddy", "mailpit")
# Lo que Trivy tiene que ver en ese binario: por componente, al menos una de
# estas CVE, para que la retirada de un aviso no deje sin control las demás.
DETECCION_GO = (
    ("golang.org/x/net", "v0.60.0", ("CVE-2026-78661", "CVE-2026-97044")),
    ("stdlib", "v1.27.3", ("CVE-2026-97044", "CVE-2026-97048", "CVE-2026-97049", "CVE-2026-97050",
                           "CVE-2026-97053")),
)
# Lo que suprime el VEX sintético: las dos declaraciones retiradas, cada una
# (CVE, componente, versión afectada, versión a la que se mueve). Con las
# versiones movidas no tiene que suprimir ninguna.
SUPRESION_GO = (
    ("CVE-2026-78661", "golang.org/x/net", "v0.60.0", "v0.62.0"),
    ("CVE-2026-116591", "github.com/klauspost/compress", "v1.20.1", "v1.20.2"),
)

# El binario de Caddy de proxy/Dockerfile según go version -m (e). Literales
# escritos el 27 de diciembre de 2026, ANTES de compilarlo por primera vez: las
# versiones, de proxy/caddy/go.mod, y las sumas, de su go.sum. Si el binario no
# cuadra, se busca la causa; el literal no se ajusta a lo que salga.
GO_BINARIO = "go1.27.5"
RUTA_BINARIO = "caddy"
DEPENDENCIAS_BINARIO = {
    "github.com/caddyserver/caddy/v2": ("v2.11.9", "h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE="),
    "github.com/klauspost/compress": ("v1.20.2", "h1:v5tiZvm1KGLyg5d5oXdXe3lsSPrbEUiKoXGia//I7Qo="),
    "golang.org/x/net": ("v0.64.0", "h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM="),
    "golang.org/x/crypto": ("v0.60.0", "h1:ZZMKc4TJTB73XU6H3cfAlI5bOWTnn47DUwAop52Vv/I="),
}
# Las únicas dependencias que cambian frente a la oficial: (allí, aquí).
DIFERENCIAS_BINARIO = {
    "github.com/klauspost/compress": ("v1.20.1", "v1.20.2"),
    "golang.org/x/crypto": ("v0.57.0", "v0.60.0"),
    "golang.org/x/net": ("v0.60.0", "v0.64.0"),
    "golang.org/x/sync": ("v0.23.0", "v0.25.0"),
    "golang.org/x/sys": ("v0.48.0", "v0.50.0"),
    "golang.org/x/term": ("v0.46.0", "v0.48.0"),
    "golang.org/x/text": ("v0.42.0", "v0.44.0"),
}
# No están en proxy/caddy/go.mod: en el binario querrían decir que el grafo de
# dependencias no es el revisado.
AUSENTES_BINARIO = ("golang.org/x/mod", "golang.org/x/tools")
OPCIONES_BINARIO = ("-tags=nobadger,nomysql,nopgx", "-trimpath=true", "CGO_ENABLED=0")
# Control: lo que la misma lectura tiene que dar en el binario oficial.
GO_BINARIO_BASE = "go1.27.3"
DEPENDENCIAS_BINARIO_BASE = {"golang.org/x/net": "v0.60.0", "github.com/klauspost/compress": "v1.20.1"}
# caddy version: la versión de Caddy con su suma, igual en los dos binarios.
VERSION_CADDY = "v2.11.9 h1:bhZtcRKQOq0fuLvEgCdPYvUxXyGn9kzjG4lh2332DTE="
MODULO_CADDY_CONTROL = "http.handlers.reverse_proxy"
EJECUTABLE_CADDY = "/usr/bin/caddy"
# Con qué arranca la imagen: [Entrypoint, Cmd] de su configuración. Los de la
# oficial, leídos el 27 de diciembre de 2026 en registry-1.docker.io (el blob
# sha256:5813f7eb9b94... de su manifiesto amd64, con la suma comprobada): sin
# Entrypoint y con esta orden. proxy/Dockerfile no los cambia, los hereda.
ARRANQUE_CADDY = [[], ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]]
# Control de leer_buildinfo: una salida sintética de go version -m con una
# dependencia sustituida ("=>"), lo que se tiene que leer de ella, y salidas
# que no se pueden interpretar y tienen que dar None, nunca una lista vacía.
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

# h), SBOM de los binarios de Go, por name y version. caddy: el nuestro, con la forma del
# caddy.cdx.json real de Trivy 0.74.0 (run 52006444382): el módulo entero en
# name, sin group, y la versión con su "v", también la de stdlib.
COMPONENTES_CADDY = (
    {"name": "github.com/caddyserver/caddy/v2", "version": "v2.11.9"},
    {"name": "golang.org/x/net", "version": "v0.64.0"},
    {"name": "github.com/klauspost/compress", "version": "v1.20.2"},
    {"name": "stdlib", "version": "v1.27.5"},
)
# Control: el de la imagen oficial lleva estos y ninguno de los nuevos. Caddy
# no está entre los nuevos porque su versión es la misma en las dos.
COMPONENTES_CADDY_BASE = ({"name": "golang.org/x/net", "version": "v0.60.0"}, {"name": "stdlib", "version": "v1.27.3"})
COMPONENTES_CADDY_NUEVOS = (
    {"name": "golang.org/x/net", "version": "v0.64.0"},
    {"name": "github.com/klauspost/compress", "version": "v1.20.2"},
    {"name": "stdlib", "version": "v1.27.5"},
)
# mailpit: el binario de la imagen de upstream, que no compilamos. Que Trivy no
# dé ninguna HIGH dice que hoy no hay avisos; esto dice con qué está hecho.
COMPONENTES_MAILPIT = (
    {"name": "golang.org/x/net", "version": "v0.65.0"},
    {"name": "stdlib", "version": "v1.27.5"},
)

# Caddy
PROTOCOLOS_CADDY = ["h1"]
ALPN_REAL = "http/1.1"
ALPN_CONTROL = "h2"

IMAGENES = ("api", "caddy", "postgres", "redis", "mailpit")
SEVERIDADES = "HIGH,CRITICAL"
# Sistema operativo que debe informar Trivy de cada imagen: (familia, versión),
# con la versión según la familia (alpine: mayor.menor de Metadata.OS.Name;
# debian: mayor). Literal, sin valor por defecto: una imagen de IMAGENES que no
# esté aquí es una PARADA, y el control del escaneo de cada imagen se elige por
# esta tabla, nunca por lo que diga Trivy (que sería la propia respuesta que se
# quiere comprobar).
SO_ESPERADO = {
    "api": ("debian", "13"),
    "caddy": ("alpine", "3.24"),
    "postgres": ("alpine", "3.24"),
    "redis": ("alpine", "3.23"),
    "mailpit": ("alpine", "3.25"),
}
# Controles sintéticos de sistema operativo: un rootfs mínimo por (familia,
# versión) con zlib 1.2.12 (antes de su arreglo), que Trivy tiene que
# informar como CVE-2022-37434 (CRITICAL, arreglada en la 1.2.12-r2 de Alpine
# 3.23, 3.24 y 3.25 según su secdb y en 1:1.2.11.dfsg-4.1 de Debian, y trixie
# figura como arreglada). Oráculo literal, no derivado de las imágenes.
CVE_CONTROL_SO = "CVE-2022-37434"
APK_ZLIB_CONTROL = ("P:zlib\n"
                    "V:1.2.12-r1\n"
                    "A:x86_64\n"
                    "o:zlib\n"
                    "L:Zlib\n"
                    "\n")
OS_RELEASE_DEBIAN_13 = ('PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n'
                        'NAME="Debian GNU/Linux"\n'
                        'VERSION_ID="13"\n'
                        'VERSION="13 (trixie)"\n'
                        "VERSION_CODENAME=trixie\n"
                        "ID=debian\n")
DPKG_ZLIB_CONTROL = ("Package: zlib1g\n"
                     "Status: install ok installed\n"
                     "Architecture: amd64\n"
                     "Source: zlib\n"
                     "Version: 1:1.2.11.dfsg-2\n"
                     "\n")
CONTROLES_SO = {
    ("alpine", "3.23"): {"etc/alpine-release": "3.23.0\n", "lib/apk/db/installed": APK_ZLIB_CONTROL},
    ("alpine", "3.24"): {"etc/alpine-release": "3.24.0\n", "lib/apk/db/installed": APK_ZLIB_CONTROL},
    ("alpine", "3.25"): {"etc/alpine-release": "3.25.0\n", "lib/apk/db/installed": APK_ZLIB_CONTROL},
    ("debian", "13"): {"etc/os-release": OS_RELEASE_DEBIAN_13, "etc/debian_version": "13.0\n",
                       "var/lib/dpkg/status": DPKG_ZLIB_CONTROL},
}

# Control de la comprobación de soporte (EOSL), uno por familia de SO_ESPERADO:
# sin él, "el sistema tiene soporte" sería un PASA aunque Trivy no informase
# nunca el campo, y Trivy calcula el fin de soporte con una tabla por familia,
# así que el control de una familia no ejerce la de otra. Alpine 3.10 dejó de
# tener soporte el 1 de mayo de 2021 y Debian 9 (stretch) el 30 de junio de
# 2022 (fin de su LTS), así que Trivy tiene que marcar Metadata.OS.EOSL en los
# dos rootfs. Literales, no derivados de las imágenes.
OS_RELEASE_DEBIAN_9 = ('PRETTY_NAME="Debian GNU/Linux 9 (stretch)"\n'
                       'NAME="Debian GNU/Linux"\n'
                       'VERSION_ID="9"\n'
                       'VERSION="9 (stretch)"\n'
                       "VERSION_CODENAME=stretch\n"
                       "ID=debian\n")
CONTROLES_EOSL = {
    "alpine": ("3.10", {"etc/alpine-release": "3.10.0\n", "lib/apk/db/installed": APK_ZLIB_CONTROL}),
    "debian": ("9", {"etc/os-release": OS_RELEASE_DEBIAN_9, "etc/debian_version": "9.13\n",
                     "var/lib/dpkg/status": DPKG_ZLIB_CONTROL}),
}


# Versión EXACTA de cada paquete que suben los Dockerfiles con apk o apt (plan
# C4): {imagen: {paquete: (versión, publicación, excepción)}}. En el
# Dockerfile va el mínimo arreglado (>=, porque Alpine retira revisiones
# antiguas, o --only-upgrade en Debian, que no admite >=); aquí, la versión
# que instala el build, con igualdad exacta: una revisión nueva da FALLA
# visible con la versión real, se mira su fecha y se actualiza el literal. Así
# la regla de los 14 días se aplica también a los paquetes del sistema
# (docs/threat-model.md, 6.17): la publicación es la compilación del paquete
# en Alpine (pkgs.alpinelinux.org, x86_64; sobreestima la edad frente a la
# llegada a los espejos, declarado) y el aviso de seguridad en Debian (la
# fecha del DSA en data/DSA/list del security-tracker, al final de ese día en
# UTC, que es lo prudente). Con menos de 14 días y sin excepción, FALLA; con
# la excepción de seguridad, PASA y su motivo literal sale en la línea. Los
# subpaquetes (busybox-binsh, ssl_client, libcrypto3 y libssl3) salen de la
# misma compilación que su origen (busybox u openssl), y login.defs y passwd
# de la de shadow. Leído el 15 de diciembre de 2026: cada versión es la
# última de su rama ese día (shadow, DSA-6714-1, leído el 16 de diciembre en
# data/DSA/list; entra con la excepción de seguridad), salvo busybox (con sus
# subpaquetes) y krb5-libs, leídos el 24 de diciembre (plan PD; entran con la
# excepción). Las filas de shadow van en una sola línea cada una: los mutantes
# 410 y 411 de verificar_ci.py las anclan por línea. Literal,
# solo con literales (verificar_ci.py lo lee con ast.literal_eval y exige que
# sus paquetes sean exactamente los de cada Dockerfile).
VERSIONES_EXACTAS = {
    "api": {
        # glibc: DSA-6693-1, 8 de diciembre de 2026.
        "libc6": ("2.41-12+deb13u6", "2026-12-08T23:59:59Z",
                  "DSA-6693-1 arregla CVE-2026-136270 (HIGH): excepcion de seguridad"),
        "libc-bin": ("2.41-12+deb13u6", "2026-12-08T23:59:59Z",
                     "DSA-6693-1 arregla CVE-2026-136270 (HIGH): excepcion de seguridad"),
        # shadow (login.defs y passwd): DSA-6714-1, 15 de diciembre de 2026.
        "login.defs": ("1:4.17.5-0+deb13u1", "2026-12-15T23:59:59Z", "DSA-6714-1 arregla CVE-2026-150246 (HIGH): excepcion de seguridad"),
        "passwd": ("1:4.17.5-0+deb13u1", "2026-12-15T23:59:59Z", "DSA-6714-1 arregla CVE-2026-150246 (HIGH): excepcion de seguridad"),
        # openssl: DSA-6682-1, 4 de diciembre de 2026.
        "libssl3t64": ("3.5.10-1~deb13u1", "2026-12-04T23:59:59Z",
                       "DSA-6682-1 arregla CVE-2026-107494 y CVE-2026-124709 (HIGH): excepcion de seguridad"),
        "openssl": ("3.5.10-1~deb13u1", "2026-12-04T23:59:59Z",
                    "DSA-6682-1 arregla CVE-2026-107494 y CVE-2026-124709 (HIGH): excepcion de seguridad"),
        "openssl-provider-legacy": (
            "3.5.10-1~deb13u1", "2026-12-04T23:59:59Z",
            "DSA-6682-1 arregla CVE-2026-107494 y CVE-2026-124709 (HIGH): excepcion de seguridad"),
        # libzstd: DSA-6657-1, 24 de noviembre de 2026 (14 días cumplidos).
        "libzstd1": ("1.5.7+dfsg-1+deb13u1", "2026-11-24T23:59:59Z", None),
    },
    "caddy": {
        # Alpine 3.24: busybox 1.37.0-r35 compilado el 2026-12-17 16:15:48 y
        # openssl 3.5.10-r0 el 2026-12-01 15:27:55.
        "busybox": (
            "1.37.0-r35", "2026-12-17T16:15:48Z",
            ("CVE-2026-124747, HIGH segun el CNA (Red Hat). No se conoce via de explotacion en Canario: no se usa "
             "wget con FTP. Excepcion por la regla de PD.")),
        "busybox-binsh": (
            "1.37.0-r35", "2026-12-17T16:15:48Z",
            ("CVE-2026-124747, HIGH segun el CNA (Red Hat). No se conoce via de explotacion en Canario: no se usa "
             "wget con FTP. Excepcion por la regla de PD.")),
        "ssl_client": (
            "1.37.0-r35", "2026-12-17T16:15:48Z",
            ("CVE-2026-124747, HIGH segun el CNA (Red Hat). No se conoce via de explotacion en Canario: no se usa "
             "wget con FTP. Excepcion por la regla de PD.")),
        "libcrypto3": ("3.5.10-r0", "2026-12-01T15:27:55Z", None),
        "libssl3": ("3.5.10-r0", "2026-12-01T15:27:55Z", None),
    },
    "postgres": {
        # Alpine 3.24, como caddy, más libxml2 2.13.9-r5, compilado el
        # 2026-11-26 14:14:38, y krb5-libs 1.22.5-r0, el 2026-12-19 17:14:32.
        "busybox": (
            "1.37.0-r35", "2026-12-17T16:15:48Z",
            ("CVE-2026-124747, HIGH segun el CNA (Red Hat). No se conoce via de explotacion en Canario: no se usa "
             "wget con FTP. Excepcion por la regla de PD.")),
        "busybox-binsh": (
            "1.37.0-r35", "2026-12-17T16:15:48Z",
            ("CVE-2026-124747, HIGH segun el CNA (Red Hat). No se conoce via de explotacion en Canario: no se usa "
             "wget con FTP. Excepcion por la regla de PD.")),
        "ssl_client": (
            "1.37.0-r35", "2026-12-17T16:15:48Z",
            ("CVE-2026-124747, HIGH segun el CNA (Red Hat). No se conoce via de explotacion en Canario: no se usa "
             "wget con FTP. Excepcion por la regla de PD.")),
        "libcrypto3": ("3.5.10-r0", "2026-12-01T15:27:55Z", None),
        "libssl3": ("3.5.10-r0", "2026-12-01T15:27:55Z", None),
        "libxml2": ("2.13.9-r5", "2026-11-26T14:14:38Z", None),
        "krb5-libs": (
            "1.22.5-r0", "2026-12-19T17:14:32Z",
            ("CVE-2026-137717, CVE-2026-144713 y CVE-2026-144714, HIGH segun el CNA (MITRE). No se conoce via de "
             "explotacion en Canario: sin KDC ni metodo gss en pg_hba. Se aplica por mantener al dia la superficie GSS "
             "previa a la autenticacion (threat-model, Superficie GSS permanente). Se instala 1.22.5 porque 1.22.4 "
             "introduce CVE-2026-155441 (CRITICAL segun el CNA).")),
    },
    "redis": {
        # Alpine 3.23: busybox 1.37.0-r34 compilado el 2026-12-17 16:23:36 y
        # openssl 3.5.10-r0 el 2026-12-01 15:32:57.
        "busybox": (
            "1.37.0-r34", "2026-12-17T16:23:36Z",
            ("CVE-2026-124747, HIGH segun el CNA (Red Hat). No se conoce via de explotacion en Canario: no se usa "
             "wget con FTP. Excepcion por la regla de PD.")),
        "busybox-binsh": (
            "1.37.0-r34", "2026-12-17T16:23:36Z",
            ("CVE-2026-124747, HIGH segun el CNA (Red Hat). No se conoce via de explotacion en Canario: no se usa "
             "wget con FTP. Excepcion por la regla de PD.")),
        "ssl_client": (
            "1.37.0-r34", "2026-12-17T16:23:36Z",
            ("CVE-2026-124747, HIGH segun el CNA (Red Hat). No se conoce via de explotacion en Canario: no se usa "
             "wget con FTP. Excepcion por la regla de PD.")),
        "libcrypto3": ("3.5.10-r0", "2026-12-01T15:32:57Z", None),
        "libssl3": ("3.5.10-r0", "2026-12-01T15:32:57Z", None),
    },
    "mailpit": {
        # Alpine 3.25, leído el 29 de diciembre de 2026 en su APKINDEX. busybox
        # va sin excepción a propósito: Mailpit es solo de desarrollo y puede
        # esperar a los 14 días, que cumple el 31 de diciembre a las 16:06:55
        # UTC. Antes de esa hora, sus tres filas dan FALLA.
        "busybox": ("1.38.0-r13", "2026-12-17T16:06:55Z", None),
        "busybox-binsh": ("1.38.0-r13", "2026-12-17T16:06:55Z", None),
        "ssl_client": ("1.38.0-r13", "2026-12-17T16:06:55Z", None),
        "libcrypto3": ("3.5.10-r0", "2026-12-01T15:26:36Z", None),
        "libssl3": ("3.5.10-r0", "2026-12-01T15:26:36Z", None),
    },
}
# Control (b) de la tabla: las mismas imágenes base SIN actualizar, fijadas por
# digest como constantes propias (no FROM_ESPERADOS: cuando cambie un FROM,
# este control sigue sobre la base vieja), y lo que tienen instalado según el
# escaneo del 15 de diciembre de 2026 (diag_c4, columna instalada). La lectura
# de la base tiene que dar exactamente esto y cada fila tiene que ser anterior
# ("<", por el comparador de la propia imagen) a la exacta: así se demuestra
# que la lectura y la comparación distinguen una imagen sin actualizar. Si no,
# SIN CONCLUSION, nunca PASA.
BASE_CONTROL = {
    "api": "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016",
    "caddy": "caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0",
    "postgres": "postgres:18.7-alpine@sha256:0115267ab5a509022df9319c77be365cef335adb71556c75f60f5360ee247e71",
    "redis": "redis:8.10.2-alpine@sha256:9f8d2d789b9a1d1e3f283f979aa9cbf393373806472e1ccd460e2f9c869b833b",
    "mailpit": "axllent/mailpit:v1.34.0@sha256:23a2ef85bc50853ab3093645d1d64679afd8887e89da5e48a88940c172591a4e",
}
INSTALADAS_BASE = {
    "api": {"libc6": "2.41-12+deb13u5", "libc-bin": "2.41-12+deb13u5", "libssl3t64": "3.5.9-1~deb13u1",
            "openssl": "3.5.9-1~deb13u1", "openssl-provider-legacy": "3.5.9-1~deb13u1", "libzstd1": "1.5.7+dfsg-1",
            "login.defs": "1:4.17.4-2", "passwd": "1:4.17.4-2"},
    "caddy": {"busybox": "1.37.0-r31", "busybox-binsh": "1.37.0-r31", "ssl_client": "1.37.0-r31",
              "libcrypto3": "3.5.9-r0", "libssl3": "3.5.9-r0"},
    "postgres": {"busybox": "1.37.0-r31", "busybox-binsh": "1.37.0-r31", "ssl_client": "1.37.0-r31",
                 "libcrypto3": "3.5.9-r0", "libssl3": "3.5.9-r0", "libxml2": "2.13.9-r2",
                 "krb5-libs": "1.22.3-r0"},
    "redis": {"busybox": "1.37.0-r30", "busybox-binsh": "1.37.0-r30", "ssl_client": "1.37.0-r30",
              "libcrypto3": "3.5.9-r0", "libssl3": "3.5.9-r0"},
    "mailpit": {"busybox": "1.37.0-r31", "busybox-binsh": "1.37.0-r31", "ssl_client": "1.37.0-r31",
                "libcrypto3": "3.5.9-r0", "libssl3": "3.5.9-r0"},
}
# Control (a): el comparador de versiones de cada familia (apk version -t en
# Alpine, dpkg --compare-versions en Debian), ejecutado como nobody en la
# propia imagen, con pares literales y su resultado escrito a mano, en los dos
# sentidos y con una igualdad: un comparador invertido, o que siempre diga
# "<", no cuadra y el control da SIN CONCLUSION.
CONTROL_COMPARADOR = {
    "alpine": (("1.37.0-r31", "1.37.0-r32", "<"), ("1.37.0-r32", "1.37.0-r31", ">"),
               ("3.5.9-r2", "3.5.10-r0", "<"), ("3.5.10-r0", "3.5.9-r2", ">"),
               ("3.5.10-r0", "3.5.10-r0", "=")),
    "debian": (("1.5.7+dfsg-1", "1.5.7+dfsg-1+deb13u1", "<"), ("1.5.7+dfsg-1+deb13u1", "1.5.7+dfsg-1", ">"),
               ("3.5.9-1~deb13u1", "3.5.10-1~deb13u1", "<"), ("3.5.10-1~deb13u1", "3.5.9-1~deb13u1", ">"),
               ("3.5.10-1~deb13u1", "3.5.10-1~deb13u1", "=")),
}
# Base de datos de paquetes de cada familia, que se lee con cat como nobody,
# sin red y con la raíz de solo lectura.
BD_PAQUETES = {"alpine": "/lib/apk/db/installed", "debian": "/var/lib/dpkg/status"}
# El comparador dentro de la imagen: los pares van como argumentos
# posicionales de sh (nunca dentro del texto de la orden), una línea por par.
ORDEN_COMPARADOR = {
    "alpine": 'while [ "$#" -gt 1 ]; do apk version -t "$1" "$2" || echo ERROR; shift 2; done',
    "debian": ('while [ "$#" -gt 1 ]; do if dpkg --compare-versions "$1" lt "$2"; then echo "<"; '
               'elif dpkg --compare-versions "$1" eq "$2"; then echo "="; '
               'elif dpkg --compare-versions "$1" gt "$2"; then echo ">"; else echo ERROR; fi; shift 2; done'),
}
# Formas cerradas de los campos de cada línea FALLA de e) que se publica (una
# por vulnerabilidad con arreglo sin declarar, y la versión instalada en la
# tabla exacta): lo que no casa sale como FORMA_DESCONOCIDA_E, como los
# códigos de ruff en ejecutar_ci.py. Así ninguna cadena libre de Trivy o de la
# imagen llega al log publicado. verificar_ci.py guarda copias literales de
# estas formas, de campo_cerrado y de linea_tupla, y las compara por AST.
PATRON_ID_AVISO = re.compile(r"CVE-[0-9]{4}-[0-9]{4,7}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}")
PATRON_PAQUETE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+/-]{0,127}")
PATRON_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,63}")
# La versión arreglada tiene su propia forma: Trivy une con ", " las de cada
# rama con arreglo ("1.26.12, 1.27.5" en stdlib de Go), y con la forma de una
# sola versión se perdía el dato. De una a ocho (el máximo visto en una salida
# real es cinco), separadas exactamente por coma y un espacio, y cada una
# empieza por cifra, con v opcional, para que una palabra suelta no llegue al
# log público. La versión instalada sigue con PATRON_VERSION: es una sola, y
# ahí una lista no tiene sentido.
PATRON_ARREGLADAS = re.compile(r"v?[0-9][A-Za-z0-9.+~:_-]{0,63}(, v?[0-9][A-Za-z0-9.+~:_-]{0,63}){0,7}")
FORMA_DESCONOCIDA_E = "forma desconocida"

TEMPORAL = None
ESTADO_GIT_ARRANQUE = None
# Con --imagenes, lo leído del JSON y ya comprobado (fijar_imagenes). None: la
# batería construye sus cinco imágenes, como en el CI.
FIJADAS = None
NOMBRES = {}


# ---------------------------------------------------------------------------
# Utilidades de ejecución y de informe
# ---------------------------------------------------------------------------
class R:
    def __init__(self, rc, out, err):
        self.rc, self.out, self.err = rc, out, err

    @property
    def todo(self):
        return self.out + self.err


class Parada(Exception):
    pass


class SinRed(Exception):
    """Un paso que necesita red falló: lo que depende de él queda SIN CONCLUSION."""


class SinLectura(Exception):
    """Un volumen de salida no devuelve su centinela: lo que escriba ahí una
    herramienta no se puede leer, y lo que dependa de ello queda SIN
    CONCLUSION (S29 sin verificar)."""


def p(texto=""):
    # Un salto de línea o un retorno de carro dentro de texto no puede crear
    # otra línea en el log: el filtro del CI publica línea a línea (K5c).
    texto = texto.replace("\r", "\\r").replace("\n", "\\n")
    print(texto, flush=True)
    lineas_salida.append(texto)


def ejecutar(args, entrada=None, timeout=900, cwd=None, entorno=None):
    # check=False explícito: el código de salida lo revisa cada prueba.
    r = subprocess.run(args, input=entrada, capture_output=True, timeout=timeout, check=False, cwd=cwd, env=entorno)
    return R(r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace"))


def dc(*args):
    return ejecutar(BASE + list(args))


def pasa(cond, texto):
    p(("PASA  " if cond else "FALLA ") + texto)
    if not cond:
        estado["falla"] = True


def sinc(texto):
    p("SIN CONCLUSION " + texto)
    estado["sin_conclusion"] = True


def pendiente(texto):
    p("PENDIENTE " + texto)
    pendientes.append(texto)


def negativo(nombre, cond, control_ok, detalle=""):
    if not control_ok:
        # El detalle va en una línea sangrada aparte, como en pasa(): el
        # filtro del CI publica la línea SIN CONCLUSION y el detalle puede
        # arrastrar la salida de una orden (tests/security/ejecutar_ci.py).
        sinc(f"{nombre}: el control positivo fallo")
        if detalle:
            p(f"   {detalle}")
        return
    pasa(cond, nombre)
    if not cond and detalle:
        p(f"   {detalle}")


def montaje(origen, destino, escritura=False):
    return ["--mount", f"type=bind,src={origen},dst={destino}" + ("" if escritura else ",readonly")]


def herramienta(imagen, args, montajes=(), red=False, entrypoint=None, timeout=900, tmp_exec=False):
    """Contenedor desechable con mínimo privilegio: raíz de solo lectura, sin
    capacidades, sin escalada, usuario nobody, /tmp en memoria y sin red salvo
    que la necesite."""
    orden = ["docker", "run", "--rm", "--read-only", "--cap-drop", "ALL",
             "--security-opt", "no-new-privileges", "--user", "65534:65534", "-e", "HOME=/tmp",
             "--tmpfs", "/tmp:size=1g" + (",exec" if tmp_exec else "")]
    if not red:
        orden += ["--network", "none"]
    if entrypoint:
        orden += ["--entrypoint", entrypoint]
    for m in montajes:
        orden += m
    return ejecutar(orden + [imagen] + list(args), timeout=timeout)


def token_sintetico():
    """Token con la forma de un PAT de GitHub, aleatorio en cada ejecución: no
    es de nadie y nunca se imprime."""
    alfabeto = string.ascii_letters + string.digits
    return "ghp_" + "".join(secrets.choice(alfabeto) for _ in range(36))


def clave_generica_sintetica():
    """Valor para la regla generic-api-key (control de C3), aleatorio en cada
    ejecución y nunca impreso: una permutación de 20 símbolos distintos, así
    que su entropía de Shannon es siempre log2(20) = 4,32 bits. Sin verificar
    en la configuración de v8.30.1 (de memoria): el umbral de la regla es 3,5,
    descarta los valores de solo letras y los que contienen una palabra de su
    lista; por eso lleva cifras y letras sin vocales. Si la regla no lo
    encuentra, el control falla y lo que depende de él queda SIN CONCLUSION."""
    simbolos = list("0123456789QXZJVKWPGH")
    secrets.SystemRandom().shuffle(simbolos)
    return "".join(simbolos)


def json_de(ruta):
    try:
        return json.loads(pathlib.Path(ruta).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def escribir(ruta, texto):
    ruta = pathlib.Path(ruta)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_text(texto, encoding="utf-8", newline="\n")
    return ruta


# Salidas de las herramientas (D14, plan v6 §5 y v8, decisión 2): lo que
# escribe un contenedor como 65534 va a un volumen con nombre del proyecto, no
# a un directorio del anfitrión. Así ningún fichero del temporal es de otro
# uid (C1 para ante un dueño ajeno) y no hace falta ningún directorio en 777.
# El anfitrión lo lee con un contenedor de solo lectura, también como 65534,
# un fichero por orden con cat (docker cp sobre un volumen no está verificado).
CENTINELA_VOLUMEN = {"centinela": "canario_escaneos"}
TEXTO_CENTINELA = '{"centinela": "canario_escaneos"}\n'


def leer_volumen(volumen, fichero):
    r = ejecutar(["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
                  "--security-opt", "no-new-privileges", "--user", "65534:65534", "-v", f"{volumen}:/x:ro",
                  "--entrypoint", "cat", IMG_PYTHON, f"/x/{fichero}"])
    return r.out if r.rc == 0 else ""


def json_volumen(volumen, fichero):
    return json_de_texto(leer_volumen(volumen, fichero))


def volumen_salida(clave):
    """Crea el volumen NOMBRES[clave], se lo da a 65534 (el único paso como
    root, con solo la capacidad CHOWN, como el de la caché de Trivy) y
    comprueba que se lee: escribe por stdin un centinela JSON como 65534 y lo
    relee por el mismo camino que los informes. Si no vuelve el JSON literal,
    SinLectura (SIN CONCLUSION de la sección)."""
    volumen = NOMBRES[clave]
    if ejecutar(["docker", "volume", "create", volumen]).rc != 0:
        raise Parada(f"no se pudo crear el volumen {volumen}")
    # Raíz de solo lectura y sin escalada: chown solo escribe en el volumen montado.
    r = ejecutar(["docker", "run", "--rm", "--network", "none", "--read-only", "--security-opt", "no-new-privileges",
                  "--user", "0", "--cap-drop", "ALL", "--cap-add", "CHOWN",
                  "--entrypoint", "chown", "-v", f"{volumen}:/out", IMG_PYTHON, "65534:65534", "/out"])
    if r.rc != 0:
        raise Parada(f"no se pudo preparar el volumen {volumen}")
    r = ejecutar(["docker", "run", "--rm", "-i", "--network", "none", "--read-only", "--cap-drop", "ALL",
                  "--security-opt", "no-new-privileges", "--user", "65534:65534", "-v", f"{volumen}:/out",
                  "--entrypoint", "sh", IMG_PYTHON, "-c", "cat > /out/centinela.json"],
                 entrada=TEXTO_CENTINELA.encode("utf-8"))
    if r.rc != 0 or json_volumen(volumen, "centinela.json") != CENTINELA_VOLUMEN:
        raise SinLectura(f"el volumen {volumen} no devuelve su centinela JSON")
    return volumen


# ---------------------------------------------------------------------------
# a) Herramientas
# ---------------------------------------------------------------------------
def seccion_a():
    p("=== a) herramientas fijadas")
    for imagen in (IMG_TRIVY, IMG_GITLEAKS, IMG_PYTHON, IMG_GO):
        r = ejecutar(["docker", "pull", "-q", imagen], timeout=600)
        if r.rc != 0:
            # La salida de la orden va aparte, sangrada y con !r; la SIN CONCLUSION lleva solo literal (K5a).
            p(f"   {r.err.strip()[-200:]!r}")
            raise SinRed(f"no se pudo descargar {imagen}")
        digest = imagen.split("@", 1)[1]
        repo_digests = ejecutar(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", imagen]).out
        pasa(digest in repo_digests, f"a) {imagen.split('@')[0]} tiene el digest fijado")
    r = herramienta(IMG_TRIVY, ["--version"])
    pasa(VERSION_TRIVY in r.out, f"a) trivy --version contiene '{VERSION_TRIVY}'")
    r = herramienta(IMG_GITLEAKS, ["version"])
    pasa(r.out.strip() == VERSION_GITLEAKS, f"a) gitleaks version es '{VERSION_GITLEAKS}'")


# ---------------------------------------------------------------------------
# b) Secretos en Git (gitleaks)
# ---------------------------------------------------------------------------
# Atributos fijos (plan v9, 5.ª pasada): un .gitattributes del repositorio o
# un fichero de atributos del entorno (core.attributesFile, que por defecto es
# $XDG_CONFIG_HOME/git/attributes aunque GIT_CONFIG_GLOBAL apunte a nulo)
# pueden marcar un fichero como binario y cambiar lo que gitleaks escanea y lo
# que cuenta el oráculo. Medido con git 2.53: un "dos.txt binary" en XDG baja N
# de 3 a 2, y core.attributesFile nulo lo deja en 3. attr.tree con una
# referencia que no existe: según la documentación de git config (2.53), se usa
# un árbol vacío en lugar del .gitattributes; la orden no falla (medido), pero
# su efecto sobre un .gitattributes versionado no está medido, ni el de
# $GIT_DIR/info/attributes del espejo, ni la versión de git de la imagen de
# gitleaks (una versión sin attr.tree ignora la clave).
ARBOL_SIN_ATRIBUTOS = "refs/canario/sin-atributos"
ATRIBUTOS_NEUTROS = ["-c", f"attr.tree={ARBOL_SIN_ATRIBUTOS}", "-c", f"core.attributesFile={os.devnull}"]
# Dentro del contenedor, git tampoco lee la configuración del sistema ni la
# global, como en el anfitrión (entorno_git): el /etc/gitconfig de la imagen o
# un .gitconfig en el HOME de 65534 podrían cambiar los renombrados, los
# atributos o qué commits ve gitleaks. GIT_CONFIG_GLOBAL=/dev/null sustituye
# a la vez $HOME/.gitconfig y $XDG_CONFIG_HOME/git/config; las claves de
# GIT_CONFIG_COUNT pesan más que cualquier fichero, pero no tapan las que no
# fijan. Sin medir: la versión de git de la imagen (GIT_CONFIG_GLOBAL exige
# git 2.32 o posterior; una anterior ignora la variable sin fallar).
GIT_SEGURO = ["-e", "GIT_CONFIG_NOSYSTEM=1", "-e", "GIT_CONFIG_GLOBAL=/dev/null",
              "-e", "GIT_CONFIG_COUNT=3", "-e", "GIT_CONFIG_KEY_0=safe.directory", "-e", "GIT_CONFIG_VALUE_0=*",
              "-e", "GIT_CONFIG_KEY_1=attr.tree", "-e", f"GIT_CONFIG_VALUE_1={ARBOL_SIN_ATRIBUTOS}",
              "-e", "GIT_CONFIG_KEY_2=core.attributesFile", "-e", "GIT_CONFIG_VALUE_2=/dev/null"]


def entorno_git():
    """Entorno de git aislado del runner: sin ninguna variable GIT_* heredada
    (GIT_ATTR_SOURCE anularía attr.tree; GIT_DIR o GIT_CONFIG_* cambiarían el
    repositorio o la configuración), sin la configuración del sistema ni la
    global, y con XDG_CONFIG_HOME en un directorio vacío propio."""
    vacio = TEMPORAL / "xdg_vacio"
    vacio.mkdir(exist_ok=True)
    entorno = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    entorno.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, XDG_CONFIG_HOME=str(vacio))
    return entorno


def preparar_ignore(contenido, nombre):
    """Copia de un ignore (bytes) en un directorio propio del temporal, para
    montarla sola (§3.3, punto 4). Nunca se monta el fichero del checkout:
    C1 tendría que cambiarle el modo."""
    fichero = TEMPORAL / "ignores" / nombre / "gitleaksignore"
    fichero.parent.mkdir(parents=True)
    fichero.write_bytes(contenido)
    return fichero


def opciones_ignore(fichero):
    """Montaje y opciones de gitleaks para un ignore: el fichero en solo
    lectura, en RUTA_IGNORE_CONTENEDOR (fuera de lo que se escanea), y
    --gitleaks-ignore-path a esa ruta. Sin fichero, nada. Es el único camino
    por el que un ignore llega a gitleaks, igual en el modo git y en el dir."""
    if fichero is None:
        return [], []
    # C1: modos del ignore que se monta.
    fijar_modos([fichero])
    return montaje(fichero, RUTA_IGNORE_CONTENEDOR), ["--gitleaks-ignore-path", RUTA_IGNORE_CONTENEDOR]


def gitleaks(modo, origen, informe, montaje_origen, ignore=None):
    """gitleaks sin red, con el secreto enmascarado (--redact) y el informe en
    JSON, escrito en el volumen de salida de gitleaks (D14). Con ignore, el
    fichero se pasa por opciones_ignore."""
    volumen = NOMBRES["salida_gitleaks"]
    montaje_ignore, opciones = opciones_ignore(ignore)
    # --ignore-gitleaks-allow: el comentario COMENTARIO_PERMITIR no tapa nada.
    r = herramienta(IMG_GITLEAKS, [modo, origen, "--redact", "--no-banner", "--ignore-gitleaks-allow",
                                   "--report-format", "json", "--report-path", f"/out/{informe}", *opciones],
                    montajes=[montaje_origen, ["-v", f"{volumen}:/out"], *([montaje_ignore] if montaje_ignore else [])])
    return r, json_volumen(volumen, informe)


def espejo_git(origen, nombre):
    """Decisión 1 del plan v8: gitleaks no recibe nunca el .git de un
    checkout, sino un espejo propio en el temporal. Así C1 no cambia ningún
    modo dentro de un .git real, y --no-local copia los objetos en vez de
    enlazarlos con enlaces duros (C1 para ante un st_nlink > 1). El real y el
    control pasan por esta misma función. Si el espejo no tiene exactamente
    los commits del origen (git rev-list --all), PARADA: escanearía otra cosa.
    Devuelve (ruta del espejo, commits que gitleaks tiene que contar según
    commits_con_diff, commits del espejo según git rev-list --all --count)."""
    destino = TEMPORAL / "espejos" / f"{nombre}.git"
    destino.parent.mkdir(exist_ok=True)
    r = git_control("clone", "--mirror", "--no-local", "-q", str(origen), str(destino), cwd=TEMPORAL)
    if r.rc != 0:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-200:]!r}")
        raise Parada(f"git clone --mirror --no-local de {nombre} falla")
    del_origen = git_control("rev-list", "--all", cwd=origen)
    del_espejo = git_control("--git-dir", str(destino), "rev-list", "--all", cwd=TEMPORAL)
    cuenta = git_control("--git-dir", str(destino), "rev-list", "--all", "--count", cwd=TEMPORAL)
    commits_origen = sorted(del_origen.out.split())
    if (del_origen.rc != 0 or del_espejo.rc != 0 or cuenta.rc != 0 or not commits_origen
            or commits_origen != sorted(del_espejo.out.split()) or not cuenta.out.strip().isdigit()):
        raise Parada(f"el espejo de {nombre} no tiene los mismos commits que el origen (git rev-list --all)")
    return destino, commits_con_diff(destino), int(cuenta.out.strip())


# Oráculo de "N commits scanned" (plan v9, condición 4). gitleaks v8.30.1 lee
# el historial con git log -p -U0 --full-history --all --diff-filter=tuxdb, sin
# -m: los merges salen sin diff. Cuenta un commit (addCommit) al leer su
# primer fichero, antes de filtrar nada, pero salta los ficheros borrados
# (IsDelete) y los binarios. Así, un commit cuenta si tiene al menos un
# fichero no binario, no borrado, con alguna línea añadida o quitada: no los
# merges, ni un git rm, ni un git mv puro. rev-list --all --count no sirve. La
# orden de abajo lo reproduce con --numstat (un "-" es binario) y sin la
# configuración del sistema ni la global, que podrían cambiar los renombrados.
# Sin verificar: la rama isArchive de gitleaks (ficheros comprimidos).
MARCADOR_COMMIT = "@@canario_commit@@"
PATRON_NUMSTAT = re.compile(r"(\d+|-)\t(\d+|-)\t(.*)", re.DOTALL)


def commits_con_diff(espejo):
    r = ejecutar(["git", "-C", str(espejo), "-c", "diff.renames=true", *ATRIBUTOS_NEUTROS,
                  "log", "--all", "--full-history",
                  "--diff-filter=tuxdb", "--no-diff-merges", "--numstat", "-z",
                  # tformat: explícito; sin un %, git leería el marcador como
                  # el nombre de un formato y la orden fallaría.
                  f"--format=tformat:{MARCADOR_COMMIT}"],
                 entorno=entorno_git())
    if r.rc != 0:
        # La salida de la orden va aparte, sangrada y con !r (K5).
        p(f"   {r.err.strip()[-200:]!r}")
        raise Parada("git log --numstat del espejo falla")
    n = 0
    for bloque in r.out.split(MARCADOR_COMMIT)[1:]:
        trozos = bloque.split("\0")
        i, con_cambios = 0, False
        while i < len(trozos):
            m = PATRON_NUMSTAT.fullmatch(trozos[i].lstrip("\n"))
            if m:
                if "-" not in (m.group(1), m.group(2)) and int(m.group(1)) + int(m.group(2)) > 0:
                    con_cambios = True
                if m.group(3) == "":
                    i += 2  # renombrado con -z: siguen la ruta de origen y la de destino
            i += 1
        n += con_cambios
    return n


def crear_control_git(ctl, token, token_permitido):
    """Repositorio de control de 6 commits (plan v9): (1) config.py con el
    token sintético, permitido.py con otro token y el comentario
    COMENTARIO_PERMITIR (C3), dos.txt y borrar.txt; (2) rama.txt en una rama; (3)
    dos.txt pierde una línea sin añadir nada; (4) git rm borrar.txt; (5) git mv
    puro; (6) merge --no-ff de la rama. gitleaks cuenta 3 (1, 2 y 3), la orden
    de commits_con_diff también y rev-list --all --count da 6."""
    def git(*args):
        if git_control(*args, cwd=ctl).rc != 0:
            raise Parada("no se pudo crear el repositorio de control con git")
    escribir(ctl / "config.py", f'token = "{token}"\n')
    escribir(ctl / "permitido.py", f'valor = "{token_permitido}"  # {COMENTARIO_PERMITIR}\n')
    escribir(ctl / "dos.txt", "uno\ndos\n")
    escribir(ctl / "borrar.txt", "borrar\n")
    git("init", "-q", "-b", "principal")
    git("add", "config.py", "permitido.py", "dos.txt", "borrar.txt")
    git("commit", "-qm", "control 1: config.py, permitido.py, dos.txt y borrar.txt")
    git("switch", "-q", "-c", "rama")
    escribir(ctl / "rama.txt", "rama\n")
    git("add", "rama.txt")
    git("commit", "-qm", "control 2: rama.txt en una rama")
    git("switch", "-q", "principal")
    escribir(ctl / "dos.txt", "uno\n")
    git("commit", "-qam", "control 3: dos.txt pierde una linea")
    git("rm", "-q", "borrar.txt")
    git("commit", "-qm", "control 4: git rm borrar.txt")
    git("mv", "dos.txt", "movido.txt")
    git("commit", "-qm", "control 5: git mv puro")
    git("merge", "-q", "--no-ff", "-m", "control 6: merge --no-ff", "rama")


def gitleaks_git(origen, nombre, ignore=None):
    """gitleaks git sobre el espejo de origen, montado de solo lectura y como
    65534; con ignore, el fichero se pasa por opciones_ignore (en el modo git
    solo se monta /repo/.git, así que no hay ningún /repo/.gitleaksignore).
    Devuelve (resultado, informe, commits que tiene que contar gitleaks,
    commits del espejo)."""
    espejo, commits, total = espejo_git(origen, nombre)
    volumen = NOMBRES["salida_gitleaks"]
    informe = f"{nombre}.json"
    montaje_ignore, opciones = opciones_ignore(ignore)
    orden = ["docker", "run", "--rm", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
             "--user", "65534:65534", "--network", "none", *GIT_SEGURO,
             *montaje(espejo, "/repo/.git"), "-v", f"{volumen}:/out", *montaje_ignore,
             IMG_GITLEAKS, "git", "/repo", "--redact", "--no-banner", "--ignore-gitleaks-allow",
             "--report-format", "json", "--report-path", f"/out/{informe}", *opciones]
    # C1: modos del espejo que se escanea (el informe va al volumen de salida).
    fijar_modos([espejo])
    r = ejecutar(orden)
    return r, json_volumen(volumen, informe), commits, total


def git_control(*args, cwd):
    """git en el repositorio de control y en los espejos: sin hooks, con los
    atributos fijos y el mismo entorno aislado que commits_con_diff."""
    ganchos = TEMPORAL / "sin_ganchos"
    ganchos.mkdir(exist_ok=True)
    base = ["git", "-c", "user.name=control", "-c", "user.email=control@canario.invalid",
            "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "-c", f"core.hooksPath={ganchos}",
            *ATRIBUTOS_NEUTROS]
    return ejecutar(base + list(args), cwd=cwd, entorno=entorno_git())


def copiar_candidatos(origen, rutas, destino):
    """Copia a destino las rutas (relativas a origen) que existen como
    fichero, salvo secrets/ (no se abre nada de ese directorio) y lo de
    FUERA_DE_LA_COPIA en cualquier nivel. La usan los candidatos reales y el
    control de C3, para que el control pruebe esta misma función. Devuelve
    las rutas copiadas."""
    copiados = []
    for ruta in rutas:
        if not ruta or ruta.startswith("secrets/") or ruta.split("/")[-1] in FUERA_DE_LA_COPIA:
            continue
        fichero = origen / ruta
        if not fichero.is_file():  # borrado en el árbol de trabajo
            continue
        copia = destino / ruta
        copia.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(fichero, copia)
        copiados.append(ruta)
    return copiados


def fuera_de_la_copia(destino):
    """Lo de FUERA_DE_LA_COPIA que haya en destino, en cualquier nivel."""
    return sorted(c.relative_to(destino).as_posix() for c in destino.rglob("*") if c.name in FUERA_DE_LA_COPIA)


def entradas_ignore(contenido):
    """Las líneas de un .gitleaksignore (bytes), sin el salto final."""
    lineas = contenido.decode("utf-8", "replace").split("\n")
    return lineas[:-1] if lineas[-1:] == [""] else lineas


def linea_literal_informe(fichero):
    """True si la línea LINEA_INFORME de fichero es exactamente TEXTO_LINEA_330."""
    try:
        lineas = fichero.read_bytes().decode("utf-8").split("\n")
    except (OSError, UnicodeDecodeError):
        return False
    return len(lineas) >= LINEA_INFORME and lineas[LINEA_INFORME - 1] == TEXTO_LINEA_330


def consolas_selladas(candidatos):
    """Las consolas de SHA256_RUTAS_CONSOLAS cuyo sha256 en la copia de
    candidatos no es el publicado (o que no están)."""
    malas = []
    for ruta, sha in sorted(SHA256_RUTAS_CONSOLAS.items()):
        fichero = candidatos / ruta
        if not fichero.is_file() or hashlib.sha256(fichero.read_bytes()).hexdigest() != sha:
            malas.append(ruta)
    return malas


def oraculos_ignore(contenido, candidatos):
    """Oráculos de .gitleaksignore sobre la copia de candidatos (§3.3, punto
    5): el contenido es la lista literal, solo hay entradas de 3 o de 4
    campos, y cada huella de 3 campos lleva el prefijo del modo dir y apunta a
    una consola con su sha256 publicado o a la línea 330 literal de
    informe-pruebas. Que cada huella case con un hallazgo real y que con el
    ignore no quede ninguno lo comprueban los escaneos de seccion_b."""
    pasa(contenido == IGNORE_GITLEAKS.encode("utf-8"),
         "b) .gitleaksignore es exactamente la lista literal (22 huellas de 4 campos y 15 de 3)")
    entradas = entradas_ignore(contenido)
    malformadas = [n for n, e in enumerate(entradas, 1)
                   if not (PATRON_HUELLA_4.fullmatch(e) or PATRON_HUELLA_3.fullmatch(e))]
    pasa(bool(entradas) and not malformadas,
         "b) .gitleaksignore: solo entradas de 3 campos o de 4 con un commit de 40 hex")
    if malformadas:
        p(f"   lineas mal formadas: {malformadas!r}")
    malas = consolas_selladas(candidatos)
    pasa(not malas, "b) las 14 consolas de docs/consolas-bloque1 tienen el sha256 publicado en informe-pruebas")
    if malas:
        p(f"   {malas!r}")
    # 3.ª vuelta de seguridad: la única guardiana de la huella de la l.330.
    linea_ok = linea_literal_informe(candidatos / RUTA_INFORME)
    pasa(linea_ok, "b) docs/informe-pruebas.md:330 es la linea literal que ata su huella")
    sueltas = []
    for entrada in entradas:
        campos = entrada.split(":")
        if len(campos) != 3:
            continue
        ruta, _, linea = campos
        relativa = ruta[len(PREFIJO_DIR):] if ruta.startswith(PREFIJO_DIR) else None
        if relativa in SHA256_RUTAS_CONSOLAS:
            atada = relativa not in malas
        elif relativa == RUTA_INFORME and linea == str(LINEA_INFORME):
            atada = linea_ok
        else:
            atada = False
        if not atada:
            sueltas.append(ruta)
    pasa(not sueltas, "b) cada huella de 3 campos lleva el prefijo /c/ y apunta a una consola con su sha256 "
                      "publicado o a la linea 330 literal de informe-pruebas")
    if sueltas:
        p(f"   {sueltas!r}")


def reglas_y_ficheros(rep):
    """(RuleID, File) de cada hallazgo de un informe de gitleaks."""
    return sorted((x.get("RuleID"), x.get("File")) for x in rep or [])


def huellas(rep):
    """Fingerprint de cada hallazgo de un informe de gitleaks."""
    return sorted(str(x.get("Fingerprint")) for x in rep or [])


def seccion_b():
    p("=== b) secretos en Git (gitleaks)")
    # Control: un repositorio temporal, fuera del proyecto, con un token
    # sintético commiteado. gitleaks debe encontrarlo en el historial y en el
    # directorio, y la salida no debe contener el token.
    token = token_sintetico()
    # C3: otro token, en una línea con COMENTARIO_PERMITIR. Con
    # --ignore-gitleaks-allow tiene que salir en los dos modos.
    token_permitido = token_sintetico()
    generica = clave_generica_sintetica()
    ctl = TEMPORAL / "control_git"
    ctl.mkdir()
    crear_control_git(ctl, token, token_permitido)
    # Los informes de gitleaks van a un volumen con nombre como 65534 (D14),
    # no a un directorio del anfitrión.
    volumen_salida("salida_gitleaks")
    # C3: el .gitleaksignore real, copiado al temporal. Los controles pasan
    # con él, por el mismo camino que los escaneos reales: así se ve que no
    # tapa un token sintético (§3.3, punto 6). Si no existe, uno vacío: los
    # escaneos siguen y los oráculos de abajo dan FALLA.
    origen_ignore = RAIZ / FICHERO_IGNORE
    contenido_ignore = origen_ignore.read_bytes() if origen_ignore.is_file() else b""
    ignore_real = preparar_ignore(contenido_ignore, "real")
    r_ch, rep_ch, commits_ch, total_ch = gitleaks_git(ctl, "control_historial", ignore_real)
    hallazgos_ch = reglas_y_ficheros(rep_ch)
    control_historial = r_ch.rc == 1 and (REGLA_GITLEAKS, "config.py") in hallazgos_ch
    pasa(control_historial, f"b) control: gitleaks git encuentra el token sintetico con la regla {REGLA_GITLEAKS}")
    permitido_git = r_ch.rc == 1 and (REGLA_GITLEAKS, "permitido.py") in hallazgos_ch
    pasa(permitido_git, "b) control: gitleaks git encuentra un token sintetico con el comentario de permitir "
                        "(--ignore-gitleaks-allow)")
    # Control del oráculo de commits, con literales: en el repositorio de
    # control de 6 commits, gitleaks dice "3 commits scanned", la orden de
    # commits_con_diff da 3 y rev-list --all --count da 6. Si falla
    # cualquiera, el oráculo no está probado: SIN CONCLUSION.
    escaneados_ch = re.findall(r"(\d+) commits scanned", r_ch.todo)
    control_commits = escaneados_ch == ["3"] and commits_ch == 3 and total_ch == 6
    if control_commits:
        pasa(True, "b) control: en el repositorio de control, gitleaks informa '3 commits scanned', "
                   "git log --numstat da 3 y rev-list --all --count da 6")
    else:
        sinc(f"b) control del oraculo de commits: gitleaks informa {escaneados_ch}, git log --numstat da "
             f"{commits_ch} y rev-list --all --count da {total_ch} (se esperan 3, 3 y 6)")
    # Control del modo dir (C3, §3.3, punto 6): una fuente con el token
    # sintético (sin palabra clave delante, para que solo lo vea github-pat),
    # el token con COMENTARIO_PERMITIR, una clave genérica sintética y su
    # propio .gitleaksignore, que tapa el token con su huella exacta. Se
    # copia con copiar_candidatos, la misma función que los candidatos reales.
    fuente = TEMPORAL / "control_candidato"
    escribir(fuente / "config.py", f'valor = "{token}"\n')
    escribir(fuente / "permitido.py", f'valor = "{token_permitido}"  # {COMENTARIO_PERMITIR}\n')
    escribir(fuente / "generico.py", f'clave_api = "{generica}"\n')
    escribir(fuente / FICHERO_IGNORE, HUELLA_CONTROL + "\n")
    copia = TEMPORAL / "control_dir"
    copia.mkdir()
    copiar_candidatos(fuente, ["config.py", "permitido.py", "generico.py", FICHERO_IGNORE], copia)
    # C1: modos de la copia de control (el informe va al volumen de salida).
    fijar_modos([copia])
    # Con el ignore real: salen los dos tokens y la clave genérica.
    r_cd, rep_cd = gitleaks("dir", "/c", "control_dir.json", montaje(copia, "/c"), ignore_real)
    hallazgos_cd = reglas_y_ficheros(rep_cd)
    control_dir = r_cd.rc == 1 and (REGLA_GITLEAKS, "/c/config.py") in hallazgos_cd
    pasa(control_dir, f"b) control: gitleaks dir encuentra el token sintetico con la regla {REGLA_GITLEAKS}")
    permitido_dir = r_cd.rc == 1 and (REGLA_GITLEAKS, "/c/permitido.py") in hallazgos_cd
    pasa(permitido_dir, "b) control: gitleaks dir encuentra un token sintetico con el comentario de permitir "
                        "(--ignore-gitleaks-allow)")
    # Lo que tiene que quedar cuando solo se tapa el token de config.py.
    sin_el_token = sorted([(REGLA_GENERICA, "/c/generico.py"), (REGLA_GITLEAKS, "/c/permitido.py")])
    # Control del mecanismo: la huella del candidato, pasada por
    # --gitleaks-ignore-path, tapa el token y nada más. Prueba que el camino
    # del ignore funciona con huellas del modo dir con el prefijo /c/, y que
    # esa huella habría tapado el token si el .gitleaksignore del candidato
    # hubiera llegado a la copia.
    ignore_control = preparar_ignore((HUELLA_CONTROL + "\n").encode("utf-8"), "control")
    r_cm, rep_cm = gitleaks("dir", "/c", "control_mecanismo.json", montaje(copia, "/c"), ignore_control)
    control_mecanismo = r_cm.rc == 1 and reglas_y_ficheros(rep_cm) == sin_el_token
    pasa(control_mecanismo, f"b) control: por --gitleaks-ignore-path, la huella {HUELLA_CONTROL} tapa el token "
                            "sintetico y solo ese hallazgo")
    # Control de por qué la copia excluye .gitleaksignore: gitleaks dir lo
    # carga por su cuenta desde la raíz de lo que escanea. La fuente, que sí
    # lo lleva, escaneada sin --gitleaks-ignore-path, tapa el token.
    # C1: modos de la fuente de control (el informe va al volumen de salida).
    fijar_modos([fuente])
    r_ca, rep_ca = gitleaks("dir", "/c", "control_autocarga.json", montaje(fuente, "/c"))
    control_autocarga = r_ca.rc == 1 and reglas_y_ficheros(rep_ca) == sin_el_token
    pasa(control_autocarga, "b) control: gitleaks dir carga por su cuenta el .gitleaksignore de lo que escanea: "
                            "en una fuente que lo lleva, tapa el token sintetico")
    negativo("b) un candidato con su propio .gitleaksignore no se tapa: la copia no lo lleva y el token sigue saliendo",
             control_dir and fuera_de_la_copia(copia) == [] and (fuente / FICHERO_IGNORE).is_file(),
             control_mecanismo and control_autocarga)
    negativo(f"b) con el .gitleaksignore real, por el mismo camino, una huella ajena no tapa un {REGLA_GENERICA} "
             "sintetico", r_cd.rc == 1 and (REGLA_GENERICA, "/c/generico.py") in hallazgos_cd, control_mecanismo,
             f"rc={r_cd.rc} hallazgos={hallazgos_cd}")
    informes_control = (rep_ch or []) + (rep_cd or []) + (rep_cm or []) + (rep_ca or [])
    textos = r_ch.todo + r_cd.todo + r_cm.todo + r_ca.todo + json.dumps(informes_control)
    negativo("b) --redact: el token no aparece en la salida ni en los informes (Secret y Match = REDACTED)",
             token not in textos and token_permitido not in textos and generica not in textos
             and all(x.get("Secret") == "REDACTED" for x in informes_control),
             control_historial and control_dir and control_mecanismo and permitido_git and permitido_dir)

    # Historial real: un espejo propio del repositorio, en solo lectura. Primero
    # sin el ignore: cada huella de 4 campos tiene que casar con un hallazgo
    # real, y no puede haber otros (§3.3, punto 5). Es además el control del
    # escaneo con el ignore: ve los hallazgos que el ignore tiene que tapar.
    r_sin, rep_sin, commits_sin, _ = gitleaks_git(RAIZ, "historial_sin_ignore")
    cobertura_sin = control_commits and re.findall(r"(\d+) commits scanned", r_sin.todo) == [str(commits_sin)]
    # Las huellas esperadas salen de la lista literal, no del fichero que se prueba.
    huellas_4 = sorted(e for e in entradas_ignore(IGNORE_GITLEAKS.encode("utf-8")) if e.count(":") == 3)
    huellas_git = huellas(rep_sin)
    negativo("b) historial sin el ignore: los hallazgos son exactamente las huellas de 4 campos de .gitleaksignore",
             r_sin.rc == 1 and huellas_git == huellas_4, control_historial and cobertura_sin and permitido_git,
             f"sobran={sorted(set(huellas_git) - set(huellas_4))} faltan={sorted(set(huellas_4) - set(huellas_git))}")
    r, rep, commits, total = gitleaks_git(RAIZ, "historial", ignore_real)
    # Oráculo de cobertura: gitleaks tiene que decir que escaneó los commits
    # con diff del espejo (commits_con_diff). Si dice otra cosa (o nada),
    # "ningún hallazgo" no prueba nada: SIN CONCLUSION, nunca PASA.
    escaneados = re.findall(r"(\d+) commits scanned", r.todo)
    cobertura = control_commits and escaneados == [str(commits)]
    if not control_commits:
        sinc("b) commits escaneados del historial: el control positivo fallo")
    elif not cobertura:
        sinc(f"b) gitleaks no informa los {commits} commits con diff del espejo (informa {escaneados})")
    else:
        pasa(True, f"b) gitleaks escanea los {commits} commits con diff del espejo, de {total} (git log --numstat)")
    negativo("b) historial de Git: ningun hallazgo", r.rc == 0 and rep == [],
             control_historial and cobertura and control_mecanismo and permitido_git,
             f"rc={r.rc} reglas={[x.get('RuleID') for x in rep or []]} ficheros={[x.get('File') for x in rep or []]}")

    # Candidatos a commit: lo seguido y lo nuevo no ignorado, copiado a un
    # directorio temporal SIN secrets/ (no se abre nada de ese directorio) y
    # sin FUERA_DE_LA_COPIA.
    r = ejecutar(["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=RAIZ)
    if r.rc != 0:
        raise Parada("git ls-files falla")
    candidatos = TEMPORAL / "candidatos"
    copiados = copiar_candidatos(RAIZ, r.out.split("\0"), candidatos)
    en_secrets = [c.relative_to(candidatos).as_posix() for c in candidatos.rglob("*")
                  if c.relative_to(candidatos).as_posix().startswith("secrets")]
    pasa(copiados and not en_secrets, f"b) copia de candidatos: {len(copiados)} ficheros, ninguno bajo secrets/ {en_secrets if en_secrets else ''}".strip())
    fuera = fuera_de_la_copia(candidatos)
    pasa(not fuera,
         f"b) la copia de candidatos no lleva .gitleaksignore ni .gitleaks.toml {fuera if fuera else ''}".strip())
    oraculos_ignore(contenido_ignore, candidatos)
    # C1: modos de la copia de candidatos (el informe va al volumen de salida).
    fijar_modos([candidatos])
    # Sin el ignore: cada huella de 3 campos casa con un hallazgo real, y no
    # hay otros. Es además el control del escaneo con el ignore.
    r_sin, rep_sin = gitleaks("dir", "/c", "candidatos_sin_ignore.json", montaje(candidatos, "/c"))
    huellas_3 = sorted(e for e in entradas_ignore(IGNORE_GITLEAKS.encode("utf-8")) if e.count(":") == 2)
    huellas_dir = huellas(rep_sin)
    negativo("b) candidatos sin el ignore: los hallazgos son exactamente las huellas de 3 campos de .gitleaksignore",
             r_sin.rc == 1 and huellas_dir == huellas_3, control_dir and permitido_dir,
             f"sobran={sorted(set(huellas_dir) - set(huellas_3))} faltan={sorted(set(huellas_3) - set(huellas_dir))}")
    r, rep = gitleaks("dir", "/c", "candidatos.json", montaje(candidatos, "/c"), ignore_real)
    negativo("b) candidatos a commit (seguidos y nuevos no ignorados, sin secrets/): ningun hallazgo",
             r.rc == 0 and rep == [], control_dir and control_mecanismo and permitido_dir,
             f"rc={r.rc} reglas={[x.get('RuleID') for x in rep or []]} ficheros={[x.get('File') for x in rep or []]}")

    # secrets/: Git solo sigue los dos ficheros públicos y nada más es candidato.
    seguidos = sorted(ejecutar(["git", "ls-files", "secrets/"], cwd=RAIZ).out.split())
    pasa(seguidos == SEGUIDOS_EN_SECRETS, f"b) en secrets/ Git solo sigue {SEGUIDOS_EN_SECRETS} (sigue {seguidos})")
    nuevos = ejecutar(["git", "ls-files", "-o", "--exclude-standard", "secrets/"], cwd=RAIZ).out.split()
    pasa(not nuevos, f"b) en secrets/ no hay ficheros nuevos sin ignorar {nuevos if nuevos else ''}".strip())


# ---------------------------------------------------------------------------
# c) y d) Dependencias de Python (pip-audit, hashes) y análisis estático (bandit)
# ---------------------------------------------------------------------------
GUION_PYTHON = """set -u
python -m venv --without-pip /tmp/v || exit 10
python -m pip --python /tmp/v/bin/python install -q --require-hashes --only-binary :all: \\
    -r /h/requisitos.txt > /out/instalar.txt 2>&1
echo $? > /out/instalar.rc
[ "$(cat /out/instalar.rc)" = 0 ] || exit 0
/tmp/v/bin/pip-audit --version > /out/version_pip_audit.txt 2>&1
/tmp/v/bin/bandit --version > /out/version_bandit.txt 2>&1
A="/tmp/v/bin/pip-audit --require-hashes --disable-pip --vulnerability-service osv --progress-spinner off --format json"
$A -r /control/vulnerable.txt > /out/audit_control.json 2> /out/audit_control.err; echo $? > /out/audit_control.rc
$A -r /repo/requirements.txt > /out/audit_real.json 2> /out/audit_real.err; echo $? > /out/audit_real.rc
D="python -m pip download -q --no-deps --require-hashes --only-binary :all:"
$D -d /tmp/dl_real -r /repo/requirements.txt > /out/hash_real.txt 2>&1; echo $? > /out/hash_real.rc
$D -d /tmp/dl_control -r /control/alterado.txt > /out/hash_control.txt 2>&1; echo $? > /out/hash_control.rc
/tmp/v/bin/bandit -f json -q /control/control_bandit.py > /out/bandit_control.json 2> /out/bandit_control.err
/tmp/v/bin/bandit -r -f json -q /repo/app > /out/bandit_real.json 2> /out/bandit_real.err
exit 0
"""


def requirements_alterado():
    """requirements.txt con TODOS los hashes de un paquete alterados en un dígito."""
    texto = (RAIZ / "requirements.txt").read_text(encoding="utf-8")
    bloque = re.search(rf"^{PAQUETE_ALTERADO}==\S+ \\\n(?:\s+--hash=sha256:[0-9a-f]{{64}}(?: \\)?\n)+", texto, re.MULTILINE)
    if not bloque:
        raise Parada(f"no se encuentra {PAQUETE_ALTERADO} con hashes en requirements.txt")
    nuevo = bloque.group(0)
    for h in re.findall(r"sha256:([0-9a-f]{64})", nuevo):
        nuevo = nuevo.replace(h, ("0" if h[0] != "0" else "1") + h[1:])
    return texto.replace(bloque.group(0), nuevo)


def leer(ruta):
    try:
        return pathlib.Path(ruta).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def seccion_c_d():
    p("=== c) dependencias de Python (pip-audit y hashes de requirements.txt)")
    control = TEMPORAL / "control_python"
    escribir(control / "vulnerable.txt", REQUISITO_VULNERABLE)
    escribir(control / "alterado.txt", requirements_alterado())
    escribir(control / "control_bandit.py", CODIGO_BANDIT_CONTROL)
    guion = escribir(TEMPORAL / "python" / "guion.sh", GUION_PYTHON)
    # /out es un volumen con nombre que escribe 65534 (D14): ya no vive dentro
    # de guion.parent, que se monta de solo lectura.
    volumen = volumen_salida("salida_python")

    def salida(fichero):
        return leer_volumen(volumen, fichero)

    # C1: modos del guion, los controles, requirements.txt, los requisitos de
    # las herramientas y app/.
    fijar_modos([guion.parent, control, RAIZ / "requirements.txt",
                 RAIZ / "tests" / "security" / "requisitos_escaneos.txt", RAIZ / "app"])
    r = herramienta(IMG_PYTHON, ["sh", "/trabajo/guion.sh"], red=True, tmp_exec=True, timeout=1200, montajes=[
        montaje(guion.parent, "/trabajo"), ["-v", f"{volumen}:/out"], montaje(control, "/control"),
        montaje(RAIZ / "requirements.txt", "/repo/requirements.txt"),
        montaje(RAIZ / "tests" / "security" / "requisitos_escaneos.txt", "/h/requisitos.txt"),
        montaje(RAIZ / "app", "/repo/app")])
    if r.rc != 0 or salida("instalar.rc").strip() != "0":
        # Con !r y sangrado: la salida no puede formar una línea publicable (K5d).
        p(f"   {salida('instalar.txt')[-600:]!r}")
        raise SinRed("no se pudieron instalar pip-audit y bandit con --require-hashes")
    pasa(salida("version_pip_audit.txt").strip() == VERSION_PIP_AUDIT, f"c) {VERSION_PIP_AUDIT} instalado con --require-hashes")

    # pip-audit: control con Jinja2 2.10 y requirements.txt real.
    ctl = json_volumen(volumen, "audit_control.json")
    avisos_ctl = {v["id"] for d in (ctl or {}).get("dependencies", []) for v in d.get("vulns", [])}
    control_audit = AVISO_CONTROL_PIP in avisos_ctl
    pasa(control_audit, f"c) control: pip-audit (OSV) detecta {AVISO_CONTROL_PIP} en jinja2 2.10")
    if not control_audit and not ctl:
        # Con !r y sangrado: la salida no puede formar una línea publicable (K5d).
        p(f"   {salida('audit_control.err')[-400:]!r}")
    real = json_volumen(volumen, "audit_real.json")
    dependencias = (real or {}).get("dependencies", [])
    avisos = [(d["name"], d["version"], v["id"]) for d in dependencias for v in d.get("vulns", [])]
    leida = any(d["name"] == "fastapi" for d in dependencias)
    negativo(f"c) requirements.txt: ninguna vulnerabilidad conocida en {len(dependencias)} dependencias",
             salida("audit_real.rc").strip() == "0" and not avisos, control_audit and leida, str(avisos))

    # Integridad: pip-audit con --disable-pip solo exige que haya hash, no que
    # sea válido (pip_audit/_dependency_source/requirement.py). La validez la
    # comprueba pip al descargar los wheels de esta plataforma, igual que al
    # construir la imagen.
    control_hash = salida("hash_control.rc").strip() != "0" and MENSAJE_HASH in salida("hash_control.txt")
    pasa(control_hash, f"c) control: con los hashes de {PAQUETE_ALTERADO} alterados, pip download falla con '{MENSAJE_HASH}'")
    negativo("c) los hashes de requirements.txt coinciden con los ficheros de PyPI (pip download --require-hashes)",
             salida("hash_real.rc").strip() == "0", control_hash, salida("hash_real.txt")[-400:])

    p("=== d) analisis estatico de app/ (bandit)")
    pasa(salida("version_bandit.txt").splitlines()[:1] == [VERSION_BANDIT], f"d) {VERSION_BANDIT} instalado con --require-hashes")
    ctl = json_volumen(volumen, "bandit_control.json")
    control_bandit = any(x["test_id"] == TEST_BANDIT_CONTROL for x in (ctl or {}).get("results", []))
    pasa(control_bandit, f"d) control: bandit detecta {TEST_BANDIT_CONTROL} (subprocess con shell=True)")
    real = json_volumen(volumen, "bandit_real.json")
    if real is None:
        raise Parada("bandit no produjo JSON sobre app/")
    graves = [(x["test_id"], x["issue_severity"], x["filename"], x["line_number"]) for x in real["results"]
              if x["issue_severity"] in ("MEDIUM", "HIGH")]
    leves = [(x["test_id"], x["filename"], x["line_number"]) for x in real["results"] if x["issue_severity"] == "LOW"]
    totales = real["metrics"]["_totals"]
    negativo("d) app/: ningun hallazgo de severidad media o alta", not graves, control_bandit and totales["loc"] > 0, str(graves))
    # Un # nosec silencia a bandit: cualquiera nuevo debe revisarse, no pasar solo.
    pasa(totales["nosec"] == 0, f"d) app/: ningun # nosec (hay {totales['nosec']})")
    p(f"   lineas analizadas: {totales['loc']}; hallazgos leves: {leves if leves else 'ninguno'}")


# ---------------------------------------------------------------------------
# --imagenes: escanear lo ya construido (I13, §4.5)
# ---------------------------------------------------------------------------
def cargar_imagenes():
    """tests/estres/imagenes.py, cargado por la ruta de este fichero (como
    modos_montaje) y enlazado a ESTA batería. Solo se llama con --imagenes.

    imagenes.py carga a su vez lanzar.py y otra copia de esta batería, y cada
    módulo trae su clase Parada: una PARADA suya no la recogería el except de
    main y saldría como un error inesperado. Por eso se cambian las dos que
    pueden lanzar, la de imagenes.py y la de su lanzador, por la de aquí. Vale
    porque sus funciones buscan ese nombre al llamarlas, no al cargarse. La de
    tests/produccion/lanzar.py ya la convierte imagenes.py. De su copia de esta
    batería solo usa id_config_tar, que no lanza. También se cambia p: la
    identidad de lo escaneado tiene que quedar en verificacion_escaneos.txt."""
    ruta = pathlib.Path(__file__).resolve().parent.parent / "estres" / "imagenes.py"
    try:
        if not stat.S_ISREG(os.lstat(ruta).st_mode):
            raise Parada("tests/estres/imagenes.py no es un fichero normal")
        espec = importlib.util.spec_from_file_location("canario_estres_imagenes", ruta)
        img = importlib.util.module_from_spec(espec)
        espec.loader.exec_module(img)
    except Parada:
        raise
    except SystemExit as e:
        # Lo que da imagenes.py si no puede cargar los ficheros que usa.
        raise Parada(str(e).removeprefix("PARADA: ")) from None
    except Exception as e:  # noqa: BLE001 - cualquier fallo al cargarlo es PARADA, con su causa
        raise Parada(f"no se puede cargar tests/estres/imagenes.py: {type(e).__name__}: {e}") from None
    img.Parada = img.ESTRES.Parada = Parada
    img.p = p
    return img


def fijar_imagenes(ruta):
    """Comprueba las seis imágenes de un imagenes.json y deja las que se
    escanean listas para e), f) y h). Va antes de la primera sección: si algo no
    cuadra, PARADA sin haber construido ni escaneado nada. Devuelve lo leído y
    el commit HEAD.

    Los tar que se comparan con el JSON son los mismos que después lee Trivy, y
    NOMBRES lleva el .Id anotado y no el nombre: un nombre se puede mover a otra
    imagen a mitad de la batería."""
    p("=== imagenes ya construidas (--imagenes)")
    img = cargar_imagenes()
    # Las guardas de git miran el repositorio de imagenes.py, y los Dockerfile y
    # el VEX salen del directorio actual: tienen que ser el mismo.
    if RAIZ.resolve() != img.ESTRES.RAIZ:
        raise Parada("--imagenes: hay que ejecutarla desde la raiz de su propio repositorio")
    datos, resumen = img.leer_json(ruta)
    # e) abre la puerta del despliegue, y el brazo no se despliega nunca.
    if datos["brazo"]:
        raise Parada("--imagenes: el JSON es el de un brazo y tiene que ser el del candidato")
    head = img.comprobar_origen()
    # El commit del JSON vale también con commits de docs/ encima: sin esta
    # línea, la consola no diría si se escaneó antes o después de congelar.
    p(f"=== commit: {head}")
    img.comprobar_commit_json(datos["commit"], head)
    pasa(True, "el commit de las imagenes es HEAD o un antepasado con solo docs/ de diferencia")
    fijadas = img.ESTRES.ImagenesFijadas(img, datos, resumen)
    carpeta = TEMPORAL / "imagenes"
    carpeta.mkdir()
    leidos = {}
    for servicio, nombre in fijadas.de_cada_servicio("nombre").items():
        tar = carpeta / f"{servicio}.tar"
        img.orden(["docker", "save", "-o", str(tar), nombre], f"docker save de {nombre}", img.PLAZO_SAVE_S)
        leidos[servicio] = img.digest_de_tar(tar)
        if servicio not in IMAGENES:
            # broker y gestion son la imagen de la api: solo cuenta su digest.
            tar.unlink()
    motivo = img.motivo_digests(fijadas.de_cada_servicio("digest"), leidos)
    if motivo is not None:
        raise Parada(motivo)
    motivos = img.ESTRES.nombres_sin_su_id(fijadas)
    if motivos:
        raise Parada(f"antes de escanear, hay nombres de imagen sin su .Id anotado: {motivos}")
    pasa(True, "las seis imagenes tienen el digest de configuracion y el .Id anotados en el JSON")
    img.imprimir_identidad(datos, resumen)
    NOMBRES.update({s: ident for s, ident in fijadas.de_cada_servicio("id").items() if s in IMAGENES})
    return fijadas, head


def comprobar_imagen_escaneada(nombre, informe):
    """Con --imagenes, que la imagen del informe de Trivy es la anotada en el
    JSON: lo dice el propio escaneo (Metadata.ImageID, el digest de
    configuración) y no la orden que lo lanzó. mailpit no está en el JSON."""
    if FIJADAS is None or nombre not in FIJADAS.datos["servicios"]:
        return
    escaneada = (informe.get("Metadata") or {}).get("ImageID")
    pasa(escaneada == FIJADAS.datos["servicios"][nombre]["digest"],
         f"e) {nombre}: la imagen que ha escaneado Trivy es la anotada en el JSON ({escaneada})")


def comprobar_nombres_al_final():
    """Con --imagenes, FALLA si alguno de los seis nombres falta o se ha movido
    al terminar: la medida y el despliegue los necesitan. La limpieza no los
    toca (son del proyecto canario y con otros nombres), y aquí se comprueba.
    No lanza: corre en el finally de main."""
    if FIJADAS is None:
        return
    motivos = FIJADAS.img.ESTRES.nombres_sin_su_id(FIJADAS)
    pasa(not motivos, f"tras la limpieza, los seis nombres de imagen siguen con su .Id {motivos or ''}".strip())


def comprobar_commit_al_final(head):
    """Con --imagenes, que HEAD es el mismo que al empezar: el VEX y los
    Dockerfile se leen del árbol durante la batería, y git status sale igual de
    limpio en otro commit."""
    if FIJADAS is None:
        return
    veredicto, texto = FIJADAS.img.ESTRES.comparar_head(head, FIJADAS.img.ESTRES.head_repo())
    if veredicto == "SIN CONCLUSION":
        sinc(texto)
    else:
        pasa(veredicto == "PASA", texto)


# ---------------------------------------------------------------------------
# e) Imágenes (Trivy)
# ---------------------------------------------------------------------------
def trivy(args, montajes=(), red=False, timeout=900):
    cache = ["-v", f"{NOMBRES['cache']}:/cache"]
    return herramienta(IMG_TRIVY, ["--cache-dir", "/cache", *args], montajes=[cache, *montajes], red=red, timeout=timeout)


def escanear(nombre=None, vex=None, extra=(), rootfs=None):
    """Trivy sin red y sin actualizar la base de datos, con los mismos flags
    para las dos vías: sobre la imagen exportada (image --input, con nombre) o,
    solo en los controles sintéticos de sistema operativo, sobre un directorio
    (rootfs, con la ruta). Lo único que cambia es la orden y su entrada: así el
    control pasa por el mismo escaneo, el mismo VEX y los mismos filtros que lo
    que controla. Residual: las capas, los whiteouts y la configuración de la
    imagen solo existen en modo imagen; el control no los ejerce."""
    if (nombre is None) == (rootfs is None):
        raise Parada("escanear necesita exactamente una de las dos entradas: nombre de imagen o rootfs")
    if rootfs is None:
        montajes = [montaje(TEMPORAL / "imagenes", "/img")]
        entrada = ["image", "--input", f"/img/{nombre}.tar"]
    else:
        montajes = [montaje(rootfs, "/rfs")]
        entrada = ["rootfs", "/rfs"]
    args = [*entrada, "--scanners", "vuln,secret", "--severity", SEVERIDADES,
            "--skip-db-update", "--offline-scan", "--skip-version-check", "--no-progress", "-q", "--format", "json",
            "--show-suppressed", *extra]
    if vex is not None:
        # Solo el fichero VEX, no su directorio: el VEX real vive en
        # tests/security, que no se monta entero (plan v8, decisión 1).
        montajes.append(montaje(vex, f"/vex/{vex.name}"))
        args += ["--vex", f"/vex/{vex.name}"]
    # C1: modos de las imágenes exportadas o del rootfs sintético, y del
    # fichero VEX si se monta.
    fijar_modos([TEMPORAL / "imagenes" if rootfs is None else rootfs, *([vex] if vex is not None else [])])
    r = trivy(args, montajes=montajes)
    try:
        return r, json.loads(r.out)
    except ValueError:
        return r, None


def hallazgos(informe):
    vulns, suprimidas, secretos_img = [], [], []
    for res in (informe or {}).get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            vulns.append((res["Target"], v))
        for s in res.get("Secrets") or []:
            secretos_img.append((res["Target"], s["RuleID"]))
        suprimidas.extend(res.get("ExperimentalModifiedFindings") or [])
    return vulns, suprimidas, secretos_img


def suprimidas_por(suprimidas, vex):
    """{(CVE, componente, versión)} de lo que ha suprimido ese fichero VEX, de
    lo que devuelve hallazgos. Lo usan igual las imágenes y el control del VEX
    sintético, para que el control pase por el mismo filtro de Source."""
    return {(m["Finding"]["VulnerabilityID"], m["Finding"].get("PkgName"), m["Finding"].get("InstalledVersion"))
            for m in suprimidas
            if m.get("Status") == "not_affected" and str(m.get("Source", "")).endswith(vex.name)}


def graves_con_arreglo(vulns):
    """El criterio de e): HIGH o CRITICAL (SEVERIDADES) y con FixedVersion. Lo
    usan igual el negativo de cada imagen y los controles de sistema, para que
    el control pase por el mismo filtro que lo que controla."""
    return {(v["VulnerabilityID"], v["PkgName"], v.get("InstalledVersion"), v.get("FixedVersion"))
            for _, v in vulns if v.get("Severity") in SEVERIDADES.split(",") and v.get("FixedVersion")}


def version_so(familia, nombre):
    """La versión del sistema según su familia: alpine, mayor.menor de
    Metadata.OS.Name ("3.24.4" -> "3.24"); debian, el mayor ("13.7" -> "13").
    None si no se puede leer o la familia no es una de esas dos."""
    partes = (nombre or "").split(".")
    if familia == "alpine" and len(partes) >= 2 and partes[0].isdigit() and partes[1].isdigit():
        return f"{partes[0]}.{partes[1]}"
    if familia == "debian" and partes[0].isdigit():
        return partes[0]
    return None


def so_informado(informe):
    """(familia, versión) que informa Trivy en Metadata.OS, o None si falta
    Metadata.OS o su Family (entonces no se sabe qué sistema es: SIN
    CONCLUSION, no FALLA). Con la familia pero una versión ilegible, la
    versión es None y no coincidirá con la tabla."""
    so = ((informe or {}).get("Metadata") or {}).get("OS") or {}
    if not so.get("Family"):
        return None
    return (so["Family"], version_so(so["Family"], so.get("Name")))


def controles_sistema():
    """Un rootfs sintético por (familia, versión) de CONTROLES_SO, escaneado con
    la misma función y los mismos flags que las imágenes, VEX real incluido. El
    control exige que Trivy informe esa familia y versión y que reporte
    CVE_CONTROL_SO por el mismo filtro que el negativo (graves_con_arreglo).
    Devuelve {(familia, versión): cumplido}."""
    resultado = {}
    for clave, ficheros in sorted(CONTROLES_SO.items()):
        familia, version_esperada = clave
        rfs = TEMPORAL / "control_so" / f"{familia}_{version_esperada}"
        for fichero, contenido in ficheros.items():
            escribir(rfs / fichero, contenido)
        r, informe = escanear(rootfs=rfs, vex=VEX)
        if informe is None:
            # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
            p(f"   {r.err.strip()[-200:]!r}")
            pasa(False, f"e) control: Trivy no produjo JSON para el rootfs sintetico de {familia} {version_esperada}")
            resultado[clave] = False
            continue
        informado = so_informado(informe)
        coincide = informado == clave
        detecta = CVE_CONTROL_SO in {c for c, *_ in graves_con_arreglo(hallazgos(informe)[0])}
        pasa(coincide, f"e) control: Trivy informa {familia} {version_esperada} en el rootfs sintetico (informa {informado})")
        pasa(detecta, f"e) control: Trivy detecta {CVE_CONTROL_SO} ({SEVERIDADES}, con arreglo) en el rootfs "
                      f"sintetico de {familia} {version_esperada}")
        resultado[clave] = coincide and detecta
    return resultado


def control_eosl():
    """Un rootfs sintético sin soporte por familia (CONTROLES_EOSL), escaneado
    como los demás: Trivy tiene que informar esa familia y versión y marcar
    Metadata.OS.EOSL. Devuelve {familia: cumplido}; si una familia no cumple,
    la comprobación de soporte de sus imágenes queda SIN CONCLUSION."""
    resultado = {}
    for familia, (version, ficheros) in sorted(CONTROLES_EOSL.items()):
        rfs = TEMPORAL / "control_so" / f"{familia}_{version}_eosl"
        for fichero, contenido in ficheros.items():
            escribir(rfs / fichero, contenido)
        r, informe = escanear(rootfs=rfs, vex=VEX)
        so = ((informe or {}).get("Metadata") or {}).get("OS") or {}
        cumplido = so_informado(informe) == (familia, version) and so.get("EOSL") is True
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {so or r.err.strip()[-200:]!r}")
        pasa(cumplido, f"e) control: Trivy marca EOSL en un rootfs sintetico de {familia} {version} "
                       "")
        resultado[familia] = cumplido
    return resultado


def preparar_imagenes():
    # gestion y mailpit están bajo su perfil: sin --profile, config no los
    # incluye.
    r = dc("--profile", "gestion", "--profile", "desarrollo", "config", "--format", "json")
    try:
        servicios = json.loads(r.out)["services"]
    except (ValueError, KeyError):
        raise Parada("docker compose config no devuelve JSON") from None
    # gestion se construye con el mismo Dockerfile y contexto que la API: su
    # escaneo es el de la API.
    pasa(servicios["gestion"].get("build") == servicios["api"].get("build"),
         "e) gestion se construye exactamente como la API (mismo build): escanear api la cubre")
    # Igual el cartero (app/cartero.py), que entrega el correo de producción.
    pasa(servicios["cartero"].get("build") == servicios["api"].get("build"),
         "e) el cartero se construye exactamente como la API (mismo build): escanear api la cubre")
    # Igual el broker de canje (app/broker.py): misma imagen, otro punto de entrada.
    pasa(servicios["broker"].get("build") == servicios["api"].get("build"),
         "e) el broker se construye exactamente como la API (mismo build): escanear api la cubre")
    # Las cinco se construyen desde el plan C4: redis y mailpit también tienen
    # Dockerfile propio (los arreglos de Alpine). mailpit está bajo el perfil
    # desarrollo. Construir descarga paquetes de los espejos de Debian y de
    # Alpine: si fallan, SinRed (SIN CONCLUSION), nunca PASA.
    # Con --imagenes solo mailpit: las otras cuatro ya están construidas, con su
    # tar exportado y comprobado (fijar_imagenes).
    a_construir = ("redis", "postgres", "api", "caddy", "mailpit") if FIJADAS is None else ("mailpit",)
    r = dc("--profile", "desarrollo", "build", *a_construir)
    if r.rc != 0:
        # La salida de la orden va aparte, sangrada y con !r; la SIN CONCLUSION lleva solo literal (K5a).
        p(f"   {r.err.strip()[-300:]!r}")
        raise SinRed("no se pudieron construir las imagenes")
    for servicio in a_construir:
        NOMBRES[servicio] = f"{PROYECTO}-{servicio}"
    (TEMPORAL / "imagenes").mkdir(exist_ok=FIJADAS is not None)
    for nombre in [n for n in IMAGENES if n in a_construir]:
        r = ejecutar(["docker", "save", "-o", str(TEMPORAL / "imagenes" / f"{nombre}.tar"), NOMBRES[nombre]])
        if r.rc != 0:
            # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
            p(f"   {r.err.strip()[-200:]!r}")
            raise Parada(f"docker save {NOMBRES[nombre]} falla")
    # Caché de la base de datos en un volumen del proyecto (se borra al final),
    # del usuario nobody: el único paso como root es este chown, con solo la
    # capacidad CHOWN.
    r = ejecutar(["docker", "volume", "create", NOMBRES["cache"]])
    if r.rc != 0:
        raise Parada("no se pudo crear el volumen de cache")
    # Raíz de solo lectura y sin escalada: chown solo escribe en el volumen montado.
    r = ejecutar(["docker", "run", "--rm", "--network", "none", "--read-only", "--security-opt", "no-new-privileges",
                  "--user", "0", "--cap-drop", "ALL", "--cap-add", "CHOWN",
                  "--entrypoint", "chown", "-v", f"{NOMBRES['cache']}:/cache", IMG_TRIVY, "65534:65534", "/cache"])
    if r.rc != 0:
        raise Parada("no se pudo preparar el volumen de cache")
    r = trivy(["image", "--download-db-only", "--db-repository", DB_TRIVY, "--skip-version-check", "--no-progress", "-q"],
              red=True, timeout=600)
    if r.rc != 0:
        # La salida de la orden va aparte, sangrada y con !r; la SIN CONCLUSION lleva solo literal (K5a).
        p(f"   {r.err.strip()[-300:]!r}")
        raise SinRed("no se pudo descargar la base de datos de Trivy")


def seccion_e():
    p("=== e) imagenes (Trivy: vulnerabilidades y secretos)")
    preparar_imagenes()

    # Postgres: sin gosu y sin root por defecto. Control: la imagen base lo
    # trae y no declara usuario.
    def tiene_gosu(imagen):
        r = ejecutar(["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--user", "70:70",
                      "--entrypoint", "sh", imagen, "-c", f"test -e {GOSU} && echo si || echo no"])
        return r.out.strip()

    def usuario(imagen):
        return ejecutar(["docker", "image", "inspect", "--format", "{{.Config.User}}", imagen]).out.strip()

    ejecutar(["docker", "pull", "-q", IMG_POSTGRES_BASE], timeout=600)
    negativo(f"e) postgres: la imagen no contiene {GOSU}", tiene_gosu(NOMBRES["postgres"]) == "no",
             tiene_gosu(IMG_POSTGRES_BASE) == "si")
    negativo(f"e) postgres: la imagen declara USER {USUARIO_POSTGRES}", usuario(NOMBRES["postgres"]) == USUARIO_POSTGRES,
             usuario(IMG_POSTGRES_BASE) == "")

    # Caddy sin curl, libcurl ni brotli-libs. Control: la imagen base los trae.
    def paquetes_apk(imagen):
        orden = "; ".join(f"apk info -e {n} >/dev/null && echo {n}" for n in PAQUETES_SIN_CURL)
        r = ejecutar(["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
                      "--user", "65534:65534", "--entrypoint", "sh", imagen, "-c", f"{orden}; true"])
        return sorted(r.out.split())

    ejecutar(["docker", "pull", "-q", IMG_CADDY_BASE], timeout=600)
    en_base = paquetes_apk(IMG_CADDY_BASE)
    en_caddy = paquetes_apk(NOMBRES["caddy"])
    negativo(f"e) caddy: la imagen no contiene {list(PAQUETES_SIN_CURL)} ({en_caddy})", en_caddy == [],
             en_base == sorted(PAQUETES_SIN_CURL), f"control: la base trae {en_base}")

    # Las cinco: el manifiesto linux/amd64 del índice fijado de su imagen
    # base. La espera de 14 días cuenta desde la subida de ese manifiesto, y el
    # índice se puede re-publicar sin cambiarlo (riscv64, atestaciones).
    # Control: el índice se puede leer y tiene alguna entrada linux/amd64; sin
    # él, la comparación con el literal no demostraría nada (SIN CONCLUSION).
    # Las claves de la tabla son exactamente las cinco imágenes (literal, desde
    # el plan C4 también redis y mailpit) y la de Go que compila Caddy: una
    # imagen nueva sin su manifiesto, o uno que sobra, se ve aquí.
    pasa(set(MANIFIESTOS_AMD64) == {"api", "caddy", "postgres", "redis", "mailpit", "compilador_go"},
         f"e) manifiestos amd64: la tabla es exactamente {{api, caddy, postgres, redis, mailpit, compilador_go}} "
         f"({sorted(MANIFIESTOS_AMD64)})")
    for servicio, (imagen_base, manifiesto) in sorted(MANIFIESTOS_AMD64.items()):
        indice = indice_oci(imagen_base)
        amd64 = entradas_plataforma(indice, PLATAFORMA_AMD64)
        negativo(f"e) {servicio}: el manifiesto linux/amd64 del indice fijado es {manifiesto} ({amd64})",
                 amd64 == [manifiesto], len(amd64) >= 1,
                 "control: el indice no se pudo leer con docker buildx imagetools inspect --raw o no tiene entrada linux/amd64")

    # La versión de PostgreSQL de la imagen y frente a docker-library.
    comprobar_version_postgres()

    # Plan C4: la versión exacta de cada paquete subido con apk o apt, con su
    # espera de 14 días, y el USER de redis y mailpit.
    comprobar_versiones_exactas()
    comprobar_usuarios_redis_mailpit()

    # Que el Caddy de la imagen es el que compila proxy/Dockerfile.
    comprobar_binario_caddy()

    # Control de Trivy: rootfs sintético con Jinja2 2.10 y un token.
    token = token_sintetico()
    rfs = TEMPORAL / "control_rootfs"
    escribir(rfs / "usr/lib/python3.12/site-packages/Jinja2-2.10.dist-info/METADATA",
             "Metadata-Version: 2.1\nName: Jinja2\nVersion: 2.10\n")
    escribir(rfs / "etc/config.py", f'token = "{token}"\n')
    # C1: modos del rootfs sintético de control.
    fijar_modos([rfs])
    r = trivy(["rootfs", "/rfs", "--scanners", "vuln,secret", "--severity", SEVERIDADES, "--skip-db-update",
               "--offline-scan", "--skip-version-check", "--no-progress", "-q", "--format", "json"],
              montajes=[montaje(rfs, "/rfs")])
    vulns, _, secretos_ctl = hallazgos(json_de_texto(r.out))
    control_vuln = any(v["VulnerabilityID"] == CVE_CONTROL_TRIVY for _, v in vulns)
    control_secreto = any(regla == REGLA_SECRETO_TRIVY for _, regla in secretos_ctl)
    pasa(control_vuln, f"e) control: Trivy detecta {CVE_CONTROL_TRIVY} en un rootfs con Jinja2 2.10")
    pasa(control_secreto, f"e) control: Trivy detecta un secreto {REGLA_SECRETO_TRIVY} en el rootfs")
    negativo("e) control: el token sintetico no aparece en la salida de Trivy", token not in r.todo, control_secreto)
    # Controles de sistema operativo, aparte del de Jinja2 (que ejerce el
    # escáner de paquetes de Python): ejercen el detector de cada familia y
    # versión de la tabla SO_ESPERADO, que es lo que hace falta para que "ninguna
    # vulnerabilidad del sistema con arreglo" signifique algo en cada imagen.
    controles_so = controles_sistema()
    control_soporte = control_eosl()
    control_forma = control_linea_tupla()
    # Y el del binario de Go, para caddy y mailpit, con el del VEX sintético.
    control_go, control_vex_go = controles_go()

    # VEX: forma y vigencia de cada declaración.
    documento = json_de(VEX)
    if documento is None:
        raise Parada(f"{VEX} no es JSON valido")
    # Una lista vacía es lo que hay hoy; que falte es otra cosa: los bucles de
    # abajo no comprobarían nada y nadie lo vería.
    if not isinstance(documento, dict) or not isinstance(documento.get("statements"), list):
        raise Parada("el VEX no tiene la lista statements")
    ahora = datetime.datetime.now(datetime.UTC)
    for d in documento.get("statements", []):
        cve = d["vulnerability"]["name"]
        momento = datetime.datetime.fromisoformat(d.get("timestamp") or documento["timestamp"])
        dias = (ahora - momento).total_seconds() / 86400
        pasa(-1 <= dias <= MAX_DIAS_VEX, f"e) VEX {cve}: declaracion con {dias:.1f} dias (maximo {MAX_DIAS_VEX}; caducada obliga a revisarla)")
        pasa(d.get("status") == "not_affected" and d.get("justification") in JUSTIFICACIONES_OPENVEX
             and len(d.get("impact_statement", "")) > 40,
             f"e) VEX {cve}: not_affected con justificacion OpenVEX valida ({d.get('justification')}) e impact_statement")
        # El componente vulnerable: el subcomponente de un binario (Go) o, en
        # un paquete del sistema o de npm, el propio producto.
        subcomponentes = ([s["@id"] for prod in d["products"] for s in prod.get("subcomponents", [])]
                          or [prod["@id"] for prod in d["products"]])
        pasa(subcomponentes and all("@" in s for s in subcomponentes),
             f"e) VEX {cve}: atada a version exacta del componente {subcomponentes}")

    # El VEX declara exactamente lo que esperan CVES_VEX y CVES_VEX_LOCK: una
    # declaración olvidada al retirarla, o una nueva sin comprobar, se ve aquí
    # y no a los 30 días. Control: la misma comparación con una declaración
    # de más tiene que fallar (no es una comparación que siempre acierta).
    # Una declaración por cada imagen y CVE: la misma CVE en dos imágenes
    # serían dos declaraciones.
    esperadas = collections.Counter([c for cves in CVES_VEX.values() for c in cves] + list(CVES_VEX_LOCK))

    def declaradas_en(doc):
        return collections.Counter(d["vulnerability"]["name"] for d in doc.get("statements", []))

    con_una_de_mas = {**documento, "statements": [*documento.get("statements", []),
                                                    {"vulnerability": {"name": "CVE-0000-0000"}}]}
    control_lista = declaradas_en(con_una_de_mas) != esperadas
    pasa(control_lista, "e) control: una declaracion de mas en el VEX se detecta")
    declaradas = declaradas_en(documento)
    negativo("e) VEX: una declaracion por cada imagen y CVE de CVES_VEX y CVES_VEX_LOCK, ni una mas ni una menos",
             declaradas == esperadas, control_lista,
             f"sobran {sorted((declaradas - esperadas).elements())}, faltan {sorted((esperadas - declaradas).elements())}")

    # Cada imagen con declaraciones: sin VEX (control: el VEX es lo que las
    # suprime) y con el VEX movido a la versión siguiente del componente
    # (control de atadura a la versión).
    vex_movido = escribir_vex_movido()
    control_vex = {}
    for nombre, cves in sorted(CVES_VEX.items()):
        _, sin_vex = escanear(nombre)
        cves_sin_vex = {v["VulnerabilityID"] for _, v in hallazgos(sin_vex)[0]}
        control_vex[nombre] = cves <= cves_sin_vex
        pasa(control_vex[nombre], f"e) control: sin VEX, Trivy reporta en {nombre} {sorted(cves)}")
        _, movido = escanear(nombre, vex=vex_movido)
        cves_movido = {v["VulnerabilityID"] for _, v in hallazgos(movido)[0]}
        negativo(f"e) VEX atado a la version en {nombre}: con otra version del componente no suprime nada",
                 cves <= cves_movido, control_vex[nombre], f"siguen {sorted(cves_movido & cves)}")

    # Las cinco imágenes con el VEX real.
    sin_tabla = [n for n in IMAGENES if n not in SO_ESPERADO]
    if sin_tabla:
        raise Parada(f"las imagenes {sin_tabla} no estan en SO_ESPERADO: sin su sistema esperado no hay control posible")
    suprimidas_total = set()
    for nombre in IMAGENES:
        r, informe = escanear(nombre, vex=VEX)
        if informe is None:
            # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
            p(f"   {r.err.strip()[-300:]!r}")
            raise Parada(f"Trivy no produjo JSON para {nombre}")
        comprobar_imagen_escaneada(nombre, informe)
        vulns, suprimidas, secretos_img = hallazgos(informe)
        con_arreglo = sorted(graves_con_arreglo(vulns))
        sin_arreglo = sorted({(v["VulnerabilityID"], v["PkgName"], v.get("Status")) for _, v in vulns if not v.get("FixedVersion")})
        suprimidas_total |= {(nombre, cve) for cve, _, _ in suprimidas_por(suprimidas, VEX)}
        # El sistema que informa Trivy contra la tabla literal. Sin
        # Metadata.OS o sin Family no se sabe qué detector ha corrido: SIN
        # CONCLUSION. Si no coincide, FALLA (otra base, o un escaneo que ya no
        # es el que se controló), y el negativo de la imagen también queda SIN
        # CONCLUSION: su control ya no es el que le corresponde.
        so = (informe.get("Metadata") or {}).get("OS") or {}
        esperado_so = SO_ESPERADO[nombre]
        informado_so = so_informado(informe)
        if informado_so is None:
            sinc(f"e) {nombre}: Trivy no informa Metadata.OS ni su Family; no se sabe que sistema se escaneo")
            so_ok = False
        else:
            so_ok = informado_so == esperado_so
            pasa(so_ok, f"e) {nombre}: Trivy informa el sistema {esperado_so[0]} {esperado_so[1]} "
                        f"(informa {informado_so[0]} {informado_so[1]})")
            # Una base sin soporte ya no recibe avisos de seguridad: "ninguna
            # vulnerabilidad con arreglo" seria cierto por vacio.
            # El control es el de la familia de la TABLA (no la que diga
            # Trivy); sin él, o fallido, no se sabe si Trivy informa el campo:
            # SIN CONCLUSION, no PASA.
            eosl = so.get("EOSL") is True
            negativo(f"e) {nombre}: el sistema tiene soporte", not eosl,
                     control_soporte.get(esperado_so[0], False),
                     "version sin soporte, cambia la imagen base" if eosl else "")
        # El control se elige POR LA TABLA, no por lo que diga Trivy, y se
        # SUMA al de Jinja2: sistema (esta familia y versión) y paquetes de
        # Python. Sin control sintético para esa clave, SIN CONCLUSION. En las
        # que llevan un binario de Go se suma además el de controles_go: ni el
        # del sistema ni el de Jinja2 ejercen ese analizador.
        control_so = controles_so.get(esperado_so)
        if control_so is None:
            sinc(f"e) {nombre}: no hay control sintetico de sistema para {esperado_so}")
            control_so = False
        control_grave = control_vuln and control_so and so_ok and (control_go or nombre not in IMAGENES_GO)
        negativo(f"e) {nombre}: ninguna vulnerabilidad {SEVERIDADES} con arreglo sin declarar en el VEX",
                 not con_arreglo, control_grave,
                 str(con_arreglo) if control_grave else
                 f"(control Jinja2: {control_vuln}; control de sistema {esperado_so}: {control_so}; "
                 f"familia y version informadas como se espera: {so_ok}; control del binario de Go: {control_go})")
        # Plan C4: la línea sangrada de arriba no la publica el CI. Cada tupla
        # va además en su propia línea FALLA, con cada campo por su forma
        # cerrada (linea_tupla): el log publicado dice qué falla sin dejar
        # pasar texto libre de Trivy. Solo con el control cumplido, como el
        # negativo. Riesgo declarado (T1592, marginal): son datos públicos.
        # Si falla el control de la forma (control_linea_tupla), no se sabe qué
        # dejaría pasar linea_tupla: no se llama y sale SIN CONCLUSION. La FALLA
        # del negativo de arriba no depende de ese control y se sigue viendo.
        if control_grave:
            if con_arreglo and not control_forma:
                sinc(f"e) {nombre}: detalle por CVE sin publicar, fallo el control de la forma")
            else:
                for tupla in con_arreglo:
                    pasa(False, linea_tupla(nombre, tupla))
        negativo(f"e) {nombre}: ningun secreto en la imagen", not secretos_img, control_secreto, str(secretos_img))
        p(f"   {nombre} ({so.get('Family', '?')} {so.get('Name', '')}): sin arreglo publicado {len(sin_arreglo)}"
          + (f" -> {sorted({c for c, _, _ in sin_arreglo})}" if sin_arreglo else ""))
    for nombre, cves in sorted(CVES_VEX.items()):
        for cve in sorted(cves):
            negativo(f"e) VEX {cve}: suprime el hallazgo en {nombre} (una declaracion sin efecto se revisa y se retira)",
                     (nombre, cve) in suprimidas_total, control_vex[nombre])
    # Y en ninguna imagen suprime nada más. Una declaración se ata a un paquete
    # y su versión, no a una imagen: la de apt 3.0.3 que se declaró para la API
    # habría tapado en silencio la misma CVE en cualquier otra imagen que volviera a
    # traer esa versión. Lo suprimido tiene que ser exactamente CVES_VEX.
    # Controles: con una supresión de más (inventada) la comparación falla, y el
    # VEX sintético de controles_go suprime de verdad y se lee con
    # suprimidas_por. Sin el segundo, un VEX que Trivy no aplicara, o una
    # lectura rota, darían un PASA que no prueba nada.
    esperadas_sup = {(nombre, cve) for nombre, cves in CVES_VEX.items() for cve in cves}
    control_sobrante = bool((suprimidas_total | {("redis", "CVE-0000-0000")}) - esperadas_sup)
    pasa(control_sobrante, "e) control: una supresion fuera de CVES_VEX se detecta")
    negativo("e) VEX: no suprime nada fuera de CVES_VEX en ninguna imagen", not suprimidas_total - esperadas_sup,
             control_sobrante and control_vex_go, f"sobran {sorted(suprimidas_total - esperadas_sup)}")


def indice_oci(imagen):
    """El índice OCI de una imagen fijada por digest, tal cual lo publica el
    registro (docker buildx imagetools inspect --raw), o None si no se puede
    leer. Consulta el registro: necesita red."""
    r = ejecutar(["docker", "buildx", "imagetools", "inspect", "--raw", imagen], timeout=120)
    if r.rc != 0:
        return None
    return json_de_texto(r.out)


def entradas_plataforma(indice, plataforma):
    """Los digests de las entradas del índice de esa plataforma (os y
    architecture), sin las atestaciones, que no llevan plataforma ejecutable
    (architecture "unknown")."""
    if not isinstance(indice, dict):
        return []
    return [m["digest"] for m in indice.get("manifests") or []
            if all((m.get("platform") or {}).get(k) == v for k, v in plataforma.items())]


def escribir_vex_movido():
    """El VEX con cada componente en su versión siguiente: no debe suprimir
    nada (control de la atadura a la versión, e y j)."""
    texto = VEX.read_text(encoding="utf-8")
    for actual, siguiente in VERSIONES_VEX.items():
        # Una clave que no está en el VEX no movería nada y el control de
        # atadura a la versión pasaría en vacío: se ve (PARADA) en vez de
        # callar. Ocurre al retirar una declaración sin quitar su entrada.
        if actual not in texto:
            raise Parada(f"VERSIONES_VEX tiene {actual}, que no aparece en el VEX: el control de atadura "
                         "a la version no movería nada")
        texto = texto.replace(actual, siguiente)
    return escribir(TEMPORAL / "vex_movido" / "movido.openvex.json", texto)


def evaluar_version_postgres(texto_versions, actual, hoy, fecha_amd64):
    """Compara la versión menor de PostgreSQL de docker-library (versions.json,
    clave "18", campo "version") con la fijada. Devuelve (estado, detalle) con
    estado PASA, FALLA, PENDIENTE o SIN CONCLUSION:
      - igual: PASA;
      - mayor: con fecha_amd64(menor) (la subida del manifiesto amd64 de esa
        menor) de menos de DIAS_ESPERA días, PENDIENTE (todavía no es elegible y
        no se debe adoptar aún); con DIAS_ESPERA o más, FALLA (ya era elegible y
        no se adoptó);
      - menor, JSON ilegible, sin la clave, sin el formato 18.N o sin fecha:
        SIN CONCLUSION (la fuente no permite concluir).
    La comparación es de tuplas de enteros: 18.10 es mayor que 18.9."""
    datos = json_de_texto(texto_versions) if isinstance(texto_versions, str) else None
    if not isinstance(datos, dict) or not isinstance(datos.get("18"), dict):
        return "SIN CONCLUSION", "versions.json no es JSON o no tiene la clave '18'"
    publicada = datos["18"].get("version")
    if not isinstance(publicada, str) or not re.fullmatch(r"18\.[0-9]+", publicada):
        return "SIN CONCLUSION", f"el campo version ({publicada!r}) no tiene el formato 18.N"
    nueva = tuple(int(x) for x in publicada.split("."))
    if nueva == actual:
        return "PASA", f"docker-library publica {publicada}, la fijada"
    if nueva < actual:
        return "SIN CONCLUSION", f"docker-library publica {publicada}, anterior a la fijada: la fuente no es de fiar"
    fecha = fecha_amd64(nueva)
    if fecha is None:
        return "SIN CONCLUSION", f"no se pudo leer la fecha de subida del amd64 de {publicada}"
    elegible = fecha + datetime.timedelta(days=DIAS_ESPERA)
    if hoy < elegible:
        return "PENDIENTE", (f"docker-library publica {publicada}, subida el {fecha:%Y-%m-%d %H:%M} UTC: "
                             f"elegible el {elegible:%Y-%m-%d %H:%M} UTC")
    return "FALLA", (f"docker-library publica {publicada}, subida el {fecha:%Y-%m-%d %H:%M} UTC y ya elegible "
                     f"desde el {elegible:%Y-%m-%d %H:%M} UTC: hay que adoptarla")


def leer_url(url, timeout=60):
    """Bytes de una URL, o None si no se puede leer (sin red: SIN CONCLUSION)."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as respuesta:
            return respuesta.read()
    except (urllib.error.URLError, TimeoutError, OSError):
        return None


def fecha_amd64_hub(nueva):
    """last_pushed del manifiesto linux/amd64 de la etiqueta 18.N-alpine3.24 en
    Docker Hub (con zona horaria), o None si no se puede leer."""
    cuerpo = leer_url(URL_HUB_POSTGRES + f"{nueva[0]}.{nueva[1]}-{SUFIJO_ETIQUETA_POSTGRES}")
    datos = json_de_texto(cuerpo.decode("utf-8", "replace")) if cuerpo else None
    for imagen in (datos or {}).get("images") or []:
        if imagen.get("os") == "linux" and imagen.get("architecture") == "amd64" and imagen.get("last_pushed"):
            try:
                fecha = datetime.datetime.fromisoformat(imagen["last_pushed"])
            except ValueError:
                return None
            return fecha if fecha.tzinfo is not None else None
    return None


def comprobar_version_postgres():
    """e) PG_VERSION y PG_SHA256 literales en la imagen construida, y la menor
    fijada frente a docker-library, con su control sintético."""
    r = ejecutar(["docker", "image", "inspect", "--format", "{{json .Config.Env}}", NOMBRES["postgres"]])
    entorno = json_de_texto(r.out)
    entorno = dict(e.split("=", 1) for e in entorno if "=" in e) if isinstance(entorno, list) else {}
    # Igualdades positivas con literal: si no responden, FALLA, nunca un PASA vacío.
    pasa(entorno.get("PG_VERSION") == PG_VERSION,
         f"e) postgres: la imagen construida declara PG_VERSION={PG_VERSION} ({entorno.get('PG_VERSION')!r})")
    # Sin el hash en el mensaje: un hex de 64 sin el prefijo sha256: tiene la
    # forma de un secreto para el filtro del CI, que bloquearía la batería
    # entera. La comparación es con el literal PG_SHA256 de esta batería.
    pasa(entorno.get("PG_SHA256") == PG_SHA256,
         "e) postgres: la imagen construida declara el PG_SHA256 literal de la bateria")
    # Control: la misma función sobre JSON sintéticos. Una menor 18.99 con la
    # fecha de hace 30 días ya era elegible (FALLA); con la de hoy no (PENDIENTE).
    # Y 18.10 frente a 18.9 es mayor (tuplas de enteros, no cadenas).
    hoy = datetime.datetime.now(datetime.UTC)
    sintetico = '{"18": {"version": "18.99"}}'
    c_vieja = evaluar_version_postgres(sintetico, VERSION_POSTGRES, hoy,
                                       lambda v: hoy - datetime.timedelta(days=30))[0]
    c_hoy = evaluar_version_postgres(sintetico, VERSION_POSTGRES, hoy, lambda v: hoy)[0]
    c_tupla = evaluar_version_postgres('{"18": {"version": "18.10"}}', (18, 9), hoy,
                                       lambda v: hoy - datetime.timedelta(days=30))[0]
    control = (c_vieja, c_hoy, c_tupla) == ("FALLA", "PENDIENTE", "FALLA")
    pasa(control, "e) control: la comparacion con docker-library da FALLA (18.99 con fecha vieja), PENDIENTE (18.99 de "
                  f"hoy) y FALLA (18.10 frente a 18.9) sobre JSON sinteticos ({c_vieja}, {c_hoy}, {c_tupla})")
    cuerpo = leer_url(URL_VERSIONS_POSTGRES)
    resultado, detalle = evaluar_version_postgres(cuerpo.decode("utf-8", "replace") if cuerpo else None,
                                                  VERSION_POSTGRES, hoy, fecha_amd64_hub)
    texto = f"e) postgres: la menor fijada {PG_VERSION} frente a docker-library: {detalle}"
    if not control:
        sinc(texto + " (el control sintetico fallo)")
    elif resultado == "PASA":
        pasa(True, texto)
    elif resultado == "FALLA":
        pasa(False, texto)
    elif resultado == "PENDIENTE":
        pendiente(texto)
    else:
        sinc(texto)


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


def control_linea_tupla():
    """Control de la línea publicable de cada CVE: linea_tupla, la real, con
    tuplas sintéticas y oráculos escritos a mano. Las listas de versiones
    arregladas que da Trivy salen enteras, y lo que no tiene esa forma no llega
    al log. Publica una sola línea y devuelve si se cumple; si no, e) no publica
    el detalle por CVE."""
    # Las dos primeras y la de cinco versiones son muestras reales de Trivy; la
    # de ocho es el límite de la forma.
    casos = [
        (("CVE-2026-97044", "stdlib", "v1.27.3", "1.26.12, 1.27.5"),
         "e) caddy: CVE-2026-97044 stdlib v1.27.3 -> 1.26.12, 1.27.5"),
        (("CVE-2026-97050", "stdlib", "v1.27.3", "1.27.5"),
         "e) caddy: CVE-2026-97050 stdlib v1.27.3 -> 1.27.5"),
        (("CVE-2026-140097", "vite", "8.3.4", "8.3.7, 8.2.5, 8.1.7, 7.3.8, 6.4.6"),
         "e) caddy: CVE-2026-140097 vite 8.3.4 -> 8.3.7, 8.2.5, 8.1.7, 7.3.8, 6.4.6"),
        (("CVE-2026-97044", "stdlib", "v1.27.3", "1.1.1, 1.2.2, 1.3.3, 1.4.4, 1.5.5, 1.6.6, 1.7.7, 1.8.8"),
         "e) caddy: CVE-2026-97044 stdlib v1.27.3 -> 1.1.1, 1.2.2, 1.3.3, 1.4.4, 1.5.5, 1.6.6, 1.7.7, 1.8.8"),
        # La instalada es una sola versión: una lista ahí no se publica.
        (("CVE-2026-97044", "stdlib", "v1.27.3, v1.27.4", "1.27.5"),
         "e) caddy: CVE-2026-97044 stdlib forma desconocida -> 1.27.5"),
    ]
    # Coma final, sin espacio, dos espacios, salto de línea al final, una palabra
    # detrás de una versión, una palabra sola y nueve versiones. La cadena vacía
    # y None son solo defensa: graves_con_arreglo no los da.
    no_validas = ("1.26.12, ", "1.26.12,1.27.5", "1.26.12,  1.27.5", "1.26.12, 1.27.5\n", "1.26.12, texto", "texto",
                  "1.1.1, 1.2.2, 1.3.3, 1.4.4, 1.5.5, 1.6.6, 1.7.7, 1.8.8, 1.9.9", "", None)
    casos += [(("CVE-2026-97044", "stdlib", "v1.27.3", arreglada),
               "e) caddy: CVE-2026-97044 stdlib v1.27.3 -> forma desconocida") for arreglada in no_validas]
    cumplido = all(linea_tupla("caddy", tupla) == esperada for tupla, esperada in casos)
    pasa(cumplido, "e) control: la linea de cada CVE publica enteras las listas de versiones arregladas "
                   "y nada con otra forma")
    return cumplido


def bloques_bd(texto):
    """Los bloques de una base de datos de paquetes (separados por una línea vacía)."""
    return [b for b in texto.replace("\r\n", "\n").split("\n\n") if b.strip()]


def instaladas_apk(texto):
    """{paquete: versión} de /lib/apk/db/installed: un bloque por paquete, con
    P: (nombre) y V: (versión). Un bloque sin alguno de los dos o un nombre
    repetido da None: la lectura no es de fiar y no se concluye."""
    resultado = {}
    for bloque in bloques_bd(texto):
        campos = {}
        for linea in bloque.split("\n"):
            if len(linea) > 2 and linea[1] == ":" and linea[0] in ("P", "V"):
                campos.setdefault(linea[0], linea[2:])
        if "P" not in campos or "V" not in campos or campos["P"] in resultado:
            return None
        resultado[campos["P"]] = campos["V"]
    return resultado or None


def instaladas_dpkg(texto):
    """{paquete: versión} de /var/lib/dpkg/status, solo de las entradas con
    Status: install ok installed (las demás no están instaladas de verdad). Una
    entrada instalada sin Package o sin Version, o un nombre repetido (otra
    arquitectura), da None."""
    resultado = {}
    for bloque in bloques_bd(texto):
        campos = {}
        for linea in bloque.split("\n"):
            clave, separador, valor = linea.partition(": ")
            if separador and not linea.startswith((" ", "\t")):
                campos.setdefault(clave, valor.strip())
        if campos.get("Status") != "install ok installed":
            continue
        paquete, numero = campos.get("Package"), campos.get("Version")
        if not paquete or not numero or paquete in resultado:
            return None
        resultado[paquete] = numero
    return resultado or None


def leer_instaladas(imagen, familia):
    """Lo instalado en una imagen según su base de datos de paquetes, leída
    con cat como 65534:65534, sin red, sin capacidades y con la raíz de solo
    lectura: no se ejecuta nada de la imagen salvo cat. None si no se puede
    leer o no se puede interpretar (SIN CONCLUSION, nunca PASA)."""
    if familia not in BD_PAQUETES:
        return None
    r = ejecutar(["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
                  "--security-opt", "no-new-privileges", "--user", "65534:65534", "--entrypoint", "cat",
                  imagen, BD_PAQUETES[familia]], timeout=120)
    if r.rc != 0:
        return None
    return instaladas_apk(r.out) if familia == "alpine" else instaladas_dpkg(r.out)


def comparar_en_imagen(imagen, familia, pares):
    """El resultado ("<", "=" o ">") de comparar cada par (a, b) con el
    comparador de la familia (ORDEN_COMPARADOR) dentro de la imagen, como
    nobody y sin red. Los valores van como argumentos posicionales de sh,
    nunca dentro de la orden. None si falla o no da una línea válida por par."""
    if familia not in ORDEN_COMPARADOR or not pares:
        return None
    r = ejecutar(["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
                  "--security-opt", "no-new-privileges", "--user", "65534:65534", "--entrypoint", "sh",
                  imagen, "-c", ORDEN_COMPARADOR[familia], "comparar", *[v for par in pares for v in par]],
                 timeout=120)
    resultados = r.out.split()
    if r.rc != 0 or len(resultados) != len(pares) or any(x not in ("<", "=", ">") for x in resultados):
        return None
    return resultados


def evaluar_espera(publicacion, excepcion, ahora):
    """La regla de los 14 días sobre una fila de VERSIONES_EXACTAS: (estado,
    días). PASA con DIAS_ESPERA o más; con menos, EXCEPCION si la fila trae un
    motivo literal no vacío y FALLA si no. Una fecha ilegible o sin zona
    horaria, SIN CONCLUSION."""
    try:
        fecha = datetime.datetime.fromisoformat(publicacion)
    except (TypeError, ValueError):
        return "SIN CONCLUSION", None
    if fecha.tzinfo is None:
        return "SIN CONCLUSION", None
    dias = (ahora - fecha).total_seconds() / 86400
    if dias >= DIAS_ESPERA:
        return "PASA", dias
    if isinstance(excepcion, str) and excepcion.strip():
        return "EXCEPCION", dias
    return "FALLA", dias


def comprobar_versiones_exactas():
    """e) Plan C4: cada paquete de VERSIONES_EXACTAS instalado en la imagen
    construida con exactamente su versión, y su espera de 14 días.

    Controles por imagen, y si alguno falla la igualdad de esa imagen es SIN
    CONCLUSION: (a) el comparador de la imagen da los resultados literales de
    CONTROL_COMPARADOR (un comparador invertido no cuadra); (b) la base sin
    actualizar (BASE_CONTROL) tiene instalado exactamente INSTALADAS_BASE y
    cada fila es "<" que la exacta (la lectura y la comparación distinguen
    una imagen sin actualizar). Si el Dockerfile instala una versión mayor que
    la exacta (por ejemplo, con la exacta por debajo del mínimo del
    Dockerfile), la igualdad da FALLA con la versión real."""
    ahora = datetime.datetime.now(datetime.UTC)
    hace_30 = (ahora - datetime.timedelta(days=30)).isoformat()
    de_hoy = ahora.isoformat()
    control_espera = (evaluar_espera(hace_30, None, ahora)[0], evaluar_espera(de_hoy, None, ahora)[0],
                      evaluar_espera(de_hoy, "motivo", ahora)[0],
                      evaluar_espera(de_hoy, "", ahora)[0]) == ("PASA", "FALLA", "EXCEPCION", "FALLA")
    pasa(control_espera, "e) control: la regla de los 14 dias da PASA (30 dias), FALLA (hoy), excepcion (hoy con "
                         "motivo) y FALLA (hoy con motivo vacio) sobre fechas sinteticas")
    tablas = (set(VERSIONES_EXACTAS), set(INSTALADAS_BASE), set(BASE_CONTROL))
    pasa(all(t == set(IMAGENES) for t in tablas),
         "e) VERSIONES_EXACTAS, INSTALADAS_BASE y BASE_CONTROL tienen exactamente las cinco imagenes")
    for nombre in IMAGENES:
        familia = SO_ESPERADO[nombre][0]
        exactas = VERSIONES_EXACTAS.get(nombre, {})
        base = INSTALADAS_BASE.get(nombre, {})
        paquetes = sorted(exactas)
        claves_ok = bool(exactas) and set(base) == set(exactas)
        pasa(claves_ok, f"e) {nombre}: INSTALADAS_BASE tiene los mismos paquetes que VERSIONES_EXACTAS")
        control = CONTROL_COMPARADOR.get(familia, ())
        pares = [(a, b) for a, b, _ in control] + [(base.get(x, ""), exactas[x][0]) for x in paquetes]
        resultados = comparar_en_imagen(NOMBRES[nombre], familia, pares) if claves_ok and control else None
        control_a = resultados is not None and resultados[:len(control)] == [esperado for _, _, esperado in control]
        texto_a = f"e) {nombre}: control (a): el comparador de {familia} de la imagen da los resultados literales"
        if control_a:
            pasa(True, texto_a)
        else:
            sinc(texto_a + " (no responde o no cuadra)")
        ejecutar(["docker", "pull", "-q", BASE_CONTROL[nombre]], timeout=600)
        en_base = leer_instaladas(BASE_CONTROL[nombre], familia)
        lectura_base = en_base is not None and claves_ok and all(en_base.get(x) == base[x] for x in base)
        anteriores = resultados is not None and resultados[len(control):] == ["<"] * len(paquetes)
        control_b = claves_ok and lectura_base and anteriores
        texto_b = (f"e) {nombre}: control (b): la base sin actualizar tiene INSTALADAS_BASE y cada fila es anterior "
                   "a la exacta")
        if control_b:
            pasa(True, texto_b)
        else:
            sinc(texto_b + f" (lectura de la base como se espera: {lectura_base}; anteriores: {anteriores})")
        instaladas = leer_instaladas(NOMBRES[nombre], familia)
        if instaladas is None:
            sinc(f"e) {nombre}: no se pudo leer {BD_PAQUETES.get(familia)} como 65534:65534 sin red: la tabla "
                 "exacta no se puede comprobar")
        for paquete in paquetes:
            exacta, publicacion, excepcion = exactas[paquete]
            if instaladas is not None:
                instalada = instaladas.get(paquete)
                visto = "ausente" if instalada is None else campo_cerrado(PATRON_VERSION, instalada)
                negativo(f"e) {nombre}: {paquete} instalada es exactamente {exacta} ({visto})",
                         instalada == exacta, control_a and control_b)
            estado_espera, dias = evaluar_espera(publicacion, excepcion, ahora)
            texto = f"e) {nombre}: {paquete} {exacta} publicada el {publicacion}"
            if not control_espera or estado_espera == "SIN CONCLUSION":
                sinc(texto + ": la regla de los 14 dias no se puede evaluar")
            elif estado_espera == "EXCEPCION":
                pasa(True, f"{texto}, con {dias:.1f} dias: excepcion de seguridad de los 14 dias ({excepcion})")
            else:
                pasa(estado_espera == "PASA", f"{texto}, con {dias:.1f} dias (minimo {DIAS_ESPERA} sin excepcion)")


def leer_passwd(imagen):
    """Las líneas de /etc/passwd de la imagen, leídas con cat como nobody sin
    red; lista vacía si no se puede leer (y entonces el control falla)."""
    r = ejecutar(["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
                  "--security-opt", "no-new-privileges", "--user", "65534:65534", "--entrypoint", "cat",
                  imagen, "/etc/passwd"], timeout=120)
    return r.out.splitlines() if r.rc == 0 else []


def comprobar_usuarios_redis_mailpit():
    """e) Plan C4: redis y mailpit declaran su USER numérico literal (control:
    la base oficial no declara ninguno, arranca como root). redis: el uid y
    el gid son los del usuario redis de su /etc/passwd. mailpit: ninguna
    cuenta tiene su uid (control de las dos lecturas: la línea de root)."""
    for nombre, base, esperado in (("redis", IMG_REDIS_BASE, USUARIO_REDIS),
                                   ("mailpit", IMG_MAILPIT_BASE, USUARIO_MAILPIT)):
        ejecutar(["docker", "pull", "-q", base], timeout=600)
        declarado = usuario_imagen(NOMBRES[nombre])
        negativo(f"e) {nombre}: la imagen declara USER {esperado} ({declarado!r})", declarado == esperado,
                 usuario_imagen(base) == "")
    passwd_redis = leer_passwd(NOMBRES["redis"])
    negativo(f"e) redis: /etc/passwd define {USUARIO_REDIS} como el usuario redis ({PASSWD_REDIS})",
             any(linea.startswith(PASSWD_REDIS) for linea in passwd_redis),
             any(linea.startswith(PASSWD_ROOT) for linea in passwd_redis))
    passwd_mailpit = leer_passwd(NOMBRES["mailpit"])
    negativo(f"e) mailpit: ninguna cuenta de /etc/passwd tiene el uid {UID_MAILPIT}",
             not any(linea.split(":")[2:3] == [UID_MAILPIT] for linea in passwd_mailpit),
             any(linea.startswith(PASSWD_ROOT) for linea in passwd_mailpit))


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


def json_de_texto(texto):
    try:
        return json.loads(texto)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# f) Invariantes de configuración de Caddy (reducen superficie; ya no
# sostienen ninguna declaración del VEX)
# ---------------------------------------------------------------------------
CLIENTE_ALPN = """import socket
import ssl
import sys
import time

# Ofrece h2 y http/1.1 por ALPN y escribe el protocolo que elige cada servidor.
# Cada argumento es host:puerto.
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.set_alpn_protocols(["h2", "http/1.1"])
for destino in sys.argv[1:]:
    host, puerto = destino.rsplit(":", 1)
    for _ in range(60):
        try:
            with socket.create_connection((host, int(puerto)), timeout=5) as s:
                with ctx.wrap_socket(s, server_hostname="localhost") as t:
                    print(destino, t.selected_alpn_protocol())
                    break
        except OSError:
            time.sleep(0.5)
    else:
        print(destino, "sin-conexion")
"""
# Puertos en los que escucha Caddy: la API, el sitio del denunciante y la SPA
# del personal.
PUERTOS_CADDY = ("8443", "8444", "8445")
# El de producción: los tres sitios en un puerto, detrás de Traefik.
PUERTOS_CADDY_PRODUCCION = ["8080"]
# Lo que carga el Caddyfile local: él y los ficheros que importa
# (proxy/Caddyfile). Los controles se construyen sobre una copia de todos.
FICHEROS_CADDY = ("Caddyfile", "global.caddy", "servidor.caddy", "comun.caddy")
# Condición de la lista blanca de x509 que en producción no aplica: allí Caddy
# no gestiona ningún certificado (sin app tls), lo que se comprueba aparte y es
# más estricto que tener solo emisores internal.
CONDICION_SOLO_INTERNAL = "solo emisores internal"
# Invariante de configuración (reducción de superficie, ya no una CVE
# declarada: la de crypto/x509, CVE-2026-111943, está arreglada en Go 1.27.3):
# cambios que hacen que Caddy verifique certificados ajenos, uno por condición
# de la lista blanca. Se aplican en orden y cada uno a la
# primera aparición: el emisor acme va en el sitio sin nombre (con localhost
# en dos políticas, caddy adapt se niega) y client_auth en el primer sitio.
CONTROL_X509 = [
    ("\tadmin off\n", "\tadmin localhost:2019\n"),
    ("\tskip_install_trust\n", ""),
    ("https://:8443, https://:8444, https://:8445 {\n\ttls internal\n",
     "https://:8443, https://:8444, https://:8445 {\n\ttls {\n\t\tissuer acme\n\t}\n"),
    ("\ttls internal\n", "\ttls internal {\n\t\tclient_auth {\n\t\t\tmode request\n\t\t}\n\t}\n"),
    ("\treverse_proxy api:8000 {", "\treverse_proxy https://api:8000 {"),
]
# Mailpit con una variable de reenvío, una orden y un punto de entrada propios
# y en una red con salida: lo que haría que un correo de prueba saliera hacia
# fuera.
# Cada línea rompe una condición de mailpit_sin_salida (el environment se
# fusiona con el real, así que la lista blanca se ve con una clave de más).
COMPOSE_CONTROL_MAILPIT = """services:
  mailpit:
    environment:
      MP_SMTP_RELAY_HOST: relay.canario.invalid
    command: ["--smtp-relay-config", "/tmp/relay.yml"]
    entrypoint: ["/mailpit"]
    networks:
      - correo
      - edge
"""
# Lo único que mailpit puede llevar en environment: la configuración de TLS de
# SERVIDOR (el cartero le entrega el correo por TLS). Literal, no derivado de
# docker-compose.yml. En Mailpit 1.35.1, ConfigureTLS (internal/smtpd/smtpd.go)
# solo fija Certificates y SessionTicketsDisabled en el tls.Config del
# servidor: no pide ni verifica certificados de cliente, así que no verifica
# cadenas ajenas.
ENTORNO_MAILPIT = {
    "MP_SMTP_TLS_CERT": "/run/secrets/mailpit_certificado",
    "MP_SMTP_TLS_KEY": "/run/secrets/mailpit_clave",
    "MP_SMTP_REQUIRE_TLS": "true",
}


def transportes(nodo):
    """Todos los transportes de los manejadores, a cualquier profundidad."""
    if isinstance(nodo, dict):
        propios = [nodo["transport"] or {}] if "transport" in nodo else []
        return propios + [t for v in nodo.values() for t in transportes(v)]
    if isinstance(nodo, list):
        return [t for v in nodo for t in transportes(v)]
    return []


def manejadores(nodo, tipo):
    """Todos los manejadores de ese tipo ("handler"), a cualquier profundidad."""
    if isinstance(nodo, dict):
        propios = [nodo] if nodo.get("handler") == tipo else []
        return propios + [m for v in nodo.values() for m in manejadores(v, tipo)]
    if isinstance(nodo, list):
        return [m for v in nodo for m in manejadores(v, tipo)]
    return []


def buffers_sobre_limite(configuracion):
    """Todo reverse_proxy lee el cuerpo entero antes de reenviarlo: su
    request_buffers supera el max_size de todos los request_body. Además de
    cortar con 413 un cuerpo por trozos demasiado grande (comun.caddy), así el
    servidor nunca escribe las cabeceras de la respuesta mientras lee el cuerpo
    limitado por MaxBytesReader, que es la carrera de GO-2026-6859 (net/http,
    arreglada en Go 1.27.4; nuestro Caddy se compila con Go 1.27.5 y la
    invariante se queda). Sin request_body o sin reverse_proxy no hay nada que comprobar y no cuenta como cumplida."""
    limites = [c.get("max_size") for c in manejadores(configuracion, "request_body")]
    proxies = manejadores(configuracion, "reverse_proxy")
    return (bool(limites) and bool(proxies) and all(limites)
            and all((rp.get("request_buffers") or 0) > max(limites) for rp in proxies))


def condiciones_x509(configuracion):
    """Lista blanca de lo que mantiene a Caddy sin verificar nunca la cadena
    de un certificado ajeno. Es una invariante de configuración que reduce la
    superficie (la CVE que la motivó, CVE-2026-111943 en crypto/x509, está
    arreglada en Go 1.27.3): la verificación de cadenas solo ocurre en el admin
    remoto, en la instalación de la raíz local en el almacén del sistema
    (trusted() con las raíces del sistema), en los emisores que no son el CA
    interno (ACME es un cliente TLS), en la autenticación de clientes y en
    los transportes con TLS. Lo que no está en la lista falla: una política
    de emisión sin emisores usa ACME por defecto, así que no cuenta como
    internal."""
    apps = configuracion.get("apps", {})
    politicas = ((apps.get("tls") or {}).get("automation") or {}).get("policies") or []
    ca_local = ((apps.get("pki") or {}).get("certificate_authorities") or {}).get("local") or {}
    return {
        "admin desactivado": (configuracion.get("admin") or {}).get("disabled") is True,
        "install_trust en false": ca_local.get("install_trust") is False,
        "solo emisores internal": bool(politicas) and all(
            pol.get("issuers") and all(e.get("module") == "internal" for e in pol["issuers"]) for pol in politicas),
        "sin client_authentication": '"client_authentication"' not in json.dumps(configuracion),
        "sin tls en ningun transporte": all("tls" not in t for t in transportes(apps.get("http", {}))),
    }


def mailpit_sin_salida(extra=()):
    """Mailpit solo con la lista blanca de TLS de servidor (ENTORNO_MAILPIT:
    ni una variable más, ni de reenvío SMTP ni de webhooks), sin fichero de
    entorno ni orden propia, y solo en la red correo, que es interna."""
    r = ejecutar(BASE + list(extra) + ["--profile", "desarrollo", "config", "--format", "json"])
    configuracion = json_de_texto(r.out)
    if configuracion is None:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-300:]!r}")
        raise Parada("docker compose config no devuelve JSON")
    mailpit = configuracion["services"]["mailpit"]
    redes = sorted(mailpit.get("networks") or {})
    return {
        "environment solo con la lista blanca de TLS de servidor": dict(mailpit.get("environment") or {}) == ENTORNO_MAILPIT,
        "sin env_file, command ni entrypoint": not any(mailpit.get(k) for k in ("env_file", "command", "entrypoint")),
        "solo en la red interna correo": redes == ["correo"]
        and configuracion["networks"]["correo"].get("internal") is True,
    }


# Plan C4, tercera vuelta: lista blanca de los escritores de log de Caddy.
# Cada log de la configuración adaptada escribe exactamente en este literal.
# Un log a fichero lo escribe timberjack, que crea un zstd.Encoder (rotación
# comprimida): es uno de los caminos de klauspost/compress (CVE-2026-116591,
# GO-2026-6865) que el VEX daba por no ejecutados; el Caddy de proxy/Dockerfile
# lleva ya la versión arreglada y la lista blanca se queda. Un log sin "writer" usa el
# de por defecto de Caddy, StderrWriter (logging.go de v2.11.9, l.350-351),
# que adaptado se llama "stderr".
ESCRITOR_LOG = "stderr"


def escritores_log(configuracion):
    """La salida de cada log de la configuración adaptada (logging.logs), con
    la de por defecto de Caddy si el log no declara writer."""
    logs = ((configuracion.get("logging") or {}).get("logs") or {}).values()
    return [(log.get("writer") or {}).get("output", ESCRITOR_LOG) for log in logs]


def caddyfile_control(destino, cambios):
    """Copia en destino la configuración local de Caddy (el Caddyfile y lo que
    importa) con los cambios aplicados, y devuelve la ruta de su Caddyfile.
    Cada texto debe estar en uno solo de esos ficheros, donde se cambia su
    primera aparición: si no está en ninguno o está en varios, el control no
    se puede construir y se ve."""
    textos = {nombre: (RAIZ / "proxy" / nombre).read_text(encoding="utf-8") for nombre in FICHEROS_CADDY}
    for viejo, nuevo in cambios:
        donde = [nombre for nombre, texto in textos.items() if viejo in texto]
        if len(donde) != 1:
            raise Parada(f"{viejo.strip()!r} esta en {len(donde)} ficheros de proxy/ y se espera en 1: "
                         "el control no se puede construir")
        textos[donde[0]] = textos[donde[0]].replace(viejo, nuevo, 1)
    for nombre, texto in textos.items():
        escribir(pathlib.Path(destino) / nombre, texto)
    return pathlib.Path(destino) / "Caddyfile"


def adaptar(caddyfile=None, ruta="/etc/caddy/Caddyfile"):
    """Configuración que carga Caddy. Sin caddyfile, la de la imagen (ruta
    elige cuál de sus dos Caddyfile); con él, la de ese directorio de
    control, montado entero porque el Caddyfile importa sus vecinos."""
    montajes = []
    if caddyfile is not None:
        montajes, ruta = [montaje(caddyfile.parent, "/c")], f"/c/{caddyfile.name}"
        # C1: modos del directorio de control de Caddy (solo se monta si hay caddyfile).
        fijar_modos([caddyfile.parent])
    r = ejecutar(["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
                  *[x for m in montajes for x in m], "--entrypoint", "caddy", NOMBRES["caddy"], "adapt", "--config", ruta])
    configuracion = json_de_texto(r.out)
    if configuracion is None:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-300:]!r}")
        raise Parada("caddy adapt falla")
    servidores = configuracion["apps"]["http"]["servers"].values()
    return {"protocolos": [s.get("protocols") for s in servidores],
            "escucha": sorted(d.rsplit(":", 1)[1] for s in servidores for d in s.get("listen", [])),
            "ech": "encrypted_client_hello" in json.dumps(configuracion["apps"].get("tls", {})),
            # La app tls es la que gestiona certificados (emite, renueva y,
            # con ACME, verifica los del servidor ACME).
            "app_tls": "tls" in configuracion["apps"],
            # El servidor ACME de Caddy (el único sitio que parsea JWK de
            # clientes, con go-jose) es este manejador.
            "acme_server": '"handler": "acme_server"' in json.dumps(configuracion),
            # La compresión de respuestas (klauspost/compress, GO-2026-6865)
            # solo se ejecuta con el manejador encode.
            "encode": bool(manejadores(configuracion, "encode")),
            "buffers": buffers_sobre_limite(configuracion),
            "escritores_log": escritores_log(configuracion),
            "x509": condiciones_x509(configuracion)}


def seccion_f():
    p("=== f) apt en la API (invariante permanente) e invariantes de Caddy y mailpit")
    real = adaptar()
    control = adaptar(caddyfile_control(TEMPORAL / "caddy_adapt", [
        ("\tprotocols h1\n", "\tprotocols h1 h2\n"),
        ("\tskip_install_trust\n", "\tskip_install_trust\n\tech ech.canario.invalid\n"),
        ("\trequest_header -Cookie\n", "\tacme_server\n\tencode\n\trequest_header -Cookie\n"),
        ("\t\trequest_buffers 129KiB\n", "")]))
    pasa(real["escucha"] == list(PUERTOS_CADDY), f"f) configuracion adaptada: servidores en {real['escucha']}")
    # Invariante de configuración: solo HTTP/1.1, de forma permanente. En
    # producción Caddy escucha sin TLS detrás de Traefik (h2 en claro exigiría
    # h2c), así que ese tramo es HTTP/1.1 de todos modos: con h1 también en
    # local, lo que se prueba es lo que se despliega, y con menos superficie.
    # Control: el Caddyfile con "protocols h1 h2".
    negativo(f"f) configuracion adaptada: todos los servidores con protocols {PROTOCOLOS_CADDY} (sin HTTP/2)",
             real["protocolos"] and all(x == PROTOCOLOS_CADDY for x in real["protocolos"]),
             control["protocolos"] and all(x == ["h1", "h2"] for x in control["protocolos"]), str(real["protocolos"]))
    # Invariante de configuración: sin ECH. Caddy solo instala claves ECH con la
    # opción global "ech"; sin ella no hay superficie de ECH que exponer.
    # Control: el Caddyfile con la opción "ech".
    negativo("f) configuracion adaptada: sin encrypted_client_hello", not real["ech"], control["ech"])
    # Invariante de configuración: sin acme_server. Es la barrera real frente a
    # go-jose/v3 3.0.5 (GHSA-mgcc-cww5-fp2q), que el binario de Caddy 2.11.9
    # sigue llevando sin arreglo en v3: go-jose solo parsea JWK que llegan de
    # fuera en el servidor ACME (acme_server, que monta los endpoints ACME de
    # smallstep). El cliente ACME de Caddy (acmez) y el CA interno no la usan
    # con datos ajenos, y con admin off nadie puede añadir el manejador en
    # caliente. Control: el Caddyfile con acme_server en el sitio del 8443.
    negativo("f) configuracion adaptada: sin el manejador acme_server (go-jose/v3 3.0.5)", not real["acme_server"],
             control["acme_server"])
    # Invariante de configuración: sin encode. govulncheck encuentra un camino
    # a GO-2026-6865 (klauspost/compress) solo a través del manejador encode,
    # que Canario no usa. Control: el Caddyfile con encode en el sitio del 8443.
    negativo("f) configuracion adaptada: sin el manejador encode (GO-2026-6865)", not real["encode"],
             control["encode"])
    # Invariante de configuración: todo reverse_proxy con request_buffers por
    # encima del max_size de request_body (ver buffers_sobre_limite, contiene
    # GO-2026-6859). Control: el Caddyfile sin el primer request_buffers.
    negativo("f) configuracion adaptada: todo reverse_proxy con request_buffers > max_size (GO-2026-6859)",
             real["buffers"], control["buffers"] is False)
    # Invariante de configuración: Caddy no verifica ningún certificado ajeno
    # (lista blanca de x509). Reduce superficie: la CVE que lo motivó
    # (CVE-2026-111943) está arreglada en Go 1.27.3, pero la verificación de
    # cadenas ajenas no tiene motivo para existir en este despliegue. Control:
    # el Caddyfile con un cambio que rompe cada condición.
    # Invariante de configuración (plan C4, tercera vuelta), lista blanca: cada
    # escritor de log es exactamente ESCRITOR_LOG. Cierra el camino del log a
    # fichero (timberjack con zstd) de CVE-2026-116591. Control: el Caddyfile
    # con "log { output file /tmp/c.log }" en el sitio del 8443.
    control_log = adaptar(caddyfile_control(TEMPORAL / "caddy_log", [
        ("\trequest_header -Cookie\n", "\tlog {\n\t\toutput file /tmp/c.log\n\t}\n\trequest_header -Cookie\n")]))
    control_escritores = bool(control_log["escritores_log"]) and any(
        x != ESCRITOR_LOG for x in control_log["escritores_log"])
    negativo(f"f) configuracion adaptada: cada escritor de log es exactamente {ESCRITOR_LOG} ({real['escritores_log']})",
             all(x == ESCRITOR_LOG for x in real["escritores_log"]), control_escritores)
    control_x509 = adaptar(caddyfile_control(TEMPORAL / "caddy_x509", CONTROL_X509))
    for condicion, cumple in real["x509"].items():
        negativo(f"f) configuracion adaptada: {condicion}", cumple,
                 control_x509["x509"][condicion] is False)

    # El Caddyfile de producción (proxy/Caddyfile.produccion), de la misma
    # imagen: las invariantes tienen que valer para lo que corre en
    # producción, no solo en local. Comparte con el local todo lo que aquí se mira (global.caddy,
    # servidor.caddy y comun.caddy), y los controles de arriba ya demostraron
    # que cada comprobación distingue.
    produccion = adaptar(ruta="/etc/caddy/Caddyfile.produccion")
    pasa(produccion["escucha"] == PUERTOS_CADDY_PRODUCCION,
         f"f) produccion: servidores en {produccion['escucha']}")
    negativo(f"f) produccion: todos los servidores con protocols {PROTOCOLOS_CADDY} (sin HTTP/2)",
             produccion["protocolos"] and all(x == PROTOCOLOS_CADDY for x in produccion["protocolos"]),
             control["protocolos"] and all(x == ["h1", "h2"] for x in control["protocolos"]),
             str(produccion["protocolos"]))
    negativo("f) produccion: sin encrypted_client_hello", not produccion["ech"], control["ech"])
    negativo("f) produccion: sin el manejador acme_server (go-jose/v3 3.0.5)", not produccion["acme_server"],
             control["acme_server"])
    negativo("f) produccion: sin el manejador encode (GO-2026-6865)", not produccion["encode"], control["encode"])
    negativo(f"f) produccion: cada escritor de log es exactamente {ESCRITOR_LOG} ({produccion['escritores_log']})",
             all(x == ESCRITOR_LOG for x in produccion["escritores_log"]), control_escritores)
    negativo("f) produccion: todo reverse_proxy con request_buffers > max_size (GO-2026-6859)",
             produccion["buffers"], control["buffers"] is False)
    # Control: el local sí tiene app tls (tls internal), así que la
    # comprobación encuentra lo que busca.
    negativo("f) produccion: sin app tls, Caddy no gestiona ningun certificado",
             not produccion["app_tls"], real["app_tls"])
    for condicion, cumple in produccion["x509"].items():
        if condicion == CONDICION_SOLO_INTERNAL:
            continue
        negativo(f"f) produccion: {condicion}", cumple,
                 control_x509["x509"][condicion] is False)
    # Mailpit sin reenvío ni salida: solo la configuración de TLS de servidor
    # (lista blanca), sin nada que le haga entregar hacia fuera y solo en una
    # red interna. Ya no sostiene ninguna declaración del VEX (la de
    # CVE-2026-111943 se retiró con mailpit 1.32.0), pero se queda como
    # invariante: un correo de prueba nunca debe llegar a un buzón real.
    # Control: un compose adicional con una variable de reenvío, command,
    # entrypoint y la red edge: cada condición tiene que fallar.
    real_mailpit = mailpit_sin_salida()
    compose_control = escribir(TEMPORAL / "mailpit_control" / "compose.yml", COMPOSE_CONTROL_MAILPIT)
    control_mailpit = mailpit_sin_salida(["-f", str(compose_control)])
    for condicion, cumple in real_mailpit.items():
        negativo(f"f) mailpit sin reenvio ni salida: {condicion}", cumple, control_mailpit[condicion] is False)

    # Invariante permanente de la API: apt nunca se ejecuta en EJECUCIÓN (sin
    # declaración en el VEX desde el 8 de diciembre de 2026; ver la cabecera).
    # Al construir, desde el plan C4, la única orden RUN con apt, apt-get o
    # dpkg es exactamente ORDEN_APT_API (--only-upgrade de una lista) y
    # ninguna línea toca las fuentes de apt (controles: un Dockerfile con otra
    # orden de apt-get y otro con el literal más una fuente nueva tienen que
    # fallar, y uno con exactamente el literal tiene que pasar). El literal en
    # la etapa equivocada (la de construcción, que no llega a la imagen final)
    # no lo ve esta comprobación: lo atrapa la tabla exacta de e), porque la
    # imagen final quedaría con las versiones viejas. La imagen declara un
    # usuario sin privilegios (control: la imagen base no declara ninguno) y
    # los servicios que la usan no lo cambian y van en solo lectura (control:
    # un compose con user 0 y sin read_only). Sin root y sin poder escribir,
    # ni con ejecución de código dentro se instala un paquete.
    texto_api = DOCKERFILE_API.read_text(encoding="utf-8")
    control_run = (not apt_solo_literal(DOCKERFILE_API_CONTROL) and not apt_solo_literal(DOCKERFILE_API_CONTROL_FUENTE)
                   and apt_solo_literal(DOCKERFILE_API_CONTROL_LITERAL))
    pasa(control_run, "f) api: control: otra orden de apt-get o una fuente de apt nueva se detectan, y el literal "
                      "exacto pasa")
    negativo("f) api: la unica orden RUN con apt, apt-get o dpkg es exactamente ORDEN_APT_API y ninguna linea toca "
             "las fuentes de apt", apt_solo_literal(texto_api), control_run,
             f"ordenes {ordenes_apt(texto_api)}; fuentes {fuentes_apt(texto_api)}")
    ejecutar(["docker", "pull", "-q", IMG_PYTHON], timeout=600)
    usuario_api = usuario_imagen(NOMBRES["api"])
    control_usuario = usuario_imagen(IMG_PYTHON) == ""
    pasa(control_usuario, "f) api: control: la imagen base no declara usuario (root)")
    negativo(f"f) api: la imagen declara USER {USUARIO_API} ({usuario_api!r})",
             usuario_api == USUARIO_API, control_usuario)
    compose_control_api = escribir(TEMPORAL / "api_control" / "compose.yml", COMPOSE_CONTROL_API)
    control_compose_api = servicios_api_sin_root(["-f", str(compose_control_api)])["api"] is False
    pasa(control_compose_api, "f) api: control: un compose con user 0 y sin read_only se detecta")
    for extra, entorno in (([], "desarrollo"), (["-f", "compose.produccion.yaml"], "produccion")):
        real = servicios_api_sin_root(extra)
        for servicio in SERVICIOS_IMAGEN_API:
            negativo(f"f) {entorno}: {servicio} sin otro usuario y con read_only",
                     real[servicio], control_compose_api)

    # ALPN real contra dos Caddy en marcha en una red interna: el de la imagen
    # y uno de control con "protocols h1 h2".
    red = NOMBRES["red"]
    if ejecutar(["docker", "network", "create", "--internal", red]).rc != 0:
        raise Parada("no se pudo crear la red de la prueba ALPN")
    control_h2 = caddyfile_control(TEMPORAL / "caddy_alpn", [("\tprotocols h1\n", "\tprotocols h1 h2\n")])
    comun = ["docker", "run", "-d", "--network", red, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
             "--tmpfs", "/data:uid=10002,gid=10002", "--tmpfs", "/config:uid=10002,gid=10002"]
    # C1: modos de la configuración de Caddy que monta el contenedor de control.
    fijar_modos([control_h2.parent])
    for alias, extra in (("real", []), ("control", montaje(control_h2.parent, "/etc/caddy"))):
        r = ejecutar(comun + ["--name", f"{PROYECTO}_caddy_{alias}", "--network-alias", alias, *extra, NOMBRES["caddy"]])
        if r.rc != 0:
            # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
            p(f"   {r.err.strip()[-200:]!r}")
            raise Parada(f"no arranca el Caddy {alias}")
    cliente = escribir(TEMPORAL / "alpn" / "alpn.py", CLIENTE_ALPN)
    # C1: modos del directorio del cliente ALPN.
    fijar_modos([cliente.parent])
    r = ejecutar(["docker", "run", "--rm", "--network", red, "--read-only", "--cap-drop", "ALL", "--security-opt",
                  "no-new-privileges", "--user", "65534:65534", *montaje(cliente.parent, "/alpn"),
                  IMG_PYTHON, "python", "-I", "/alpn/alpn.py", *[f"real:{x}" for x in PUERTOS_CADDY], "control:8443"],
                 timeout=120)
    elegido = dict(l.split(" ", 1) for l in r.out.splitlines() if " " in l)
    for puerto in PUERTOS_CADDY:
        negativo(f"f) ALPN en {puerto}: ofreciendo h2 y http/1.1, Caddy elige {ALPN_REAL}",
                 elegido.get(f"real:{puerto}") == ALPN_REAL, elegido.get("control:8443") == ALPN_CONTROL,
                 f"real={elegido.get(f'real:{puerto}')} control={elegido.get('control:8443')}")


def lineas_logicas(texto):
    """Las instrucciones de un Dockerfile, una por elemento. Une las líneas
    partidas con barra invertida y quita los comentarios."""
    logicas, actual = [], ""
    for linea in texto.splitlines():
        if linea.lstrip().startswith("#"):
            continue
        actual += linea.rstrip()
        if actual.endswith("\\"):
            actual = actual[:-1] + " "
            continue
        logicas.append(actual.strip())
        actual = ""
    if actual.strip():
        logicas.append(actual.strip())
    return logicas


def ordenes_apt(texto):
    """Las órdenes RUN de un Dockerfile que llaman a apt, apt-get o dpkg."""
    return [l for l in lineas_logicas(texto)
            if re.match(r"(?i)RUN\s", l) and re.search(r"\b(apt|apt-get|aptitude|dpkg)\b", l)]


def fuentes_apt(texto):
    """Las instrucciones de un Dockerfile que tocan las fuentes de apt."""
    return [l for l in lineas_logicas(texto) if "sources.list" in l or "/etc/apt" in l]


def apt_solo_literal(texto):
    """La invariante de apt del Dockerfile de la API (plan C4): la única orden
    RUN con apt, apt-get o dpkg es exactamente "RUN " + ORDEN_APT_API y
    ninguna instrucción toca las fuentes de apt."""
    return ordenes_apt(texto) == ["RUN " + ORDEN_APT_API] and not fuentes_apt(texto)


def froms_de(texto):
    """Los FROM de un Dockerfile, en orden, como (imágenes, errores). Una
    imagen es la referencia con su digest (sin el " AS nombre" final). Es
    estricto a propósito: la lista blanca compara literales, así que lo que no
    se puede leer como una referencia fija es un error y no se salta. FROM sin
    importar mayúsculas; solo se tolera un " AS nombre" final. Son errores
    cualquier opción (--platform con cualquier valor, que cambia la imagen
    que se descarga según la máquina), ARG o variables ($X o ${X}, que se
    resuelven fuera del fichero) y un FROM sin @sha256 (una etiqueta se puede
    mover)."""
    imagenes, errores = [], []
    for linea in lineas_logicas(texto):
        palabras = linea.split()
        if not palabras:
            continue
        instruccion = palabras[0].upper()
        if instruccion == "ARG":
            errores.append(f"ARG no admitido: {linea}")
            continue
        if instruccion != "FROM":
            continue
        resto = palabras[1:]
        if "$" in linea:
            errores.append(f"variable en FROM: {linea}")
        elif any(x.startswith("--") for x in resto):
            errores.append(f"opcion de FROM no admitida (--platform u otra): {linea}")
        else:
            if len(resto) >= 3 and resto[-2].upper() == "AS":
                nombre_etapa, resto = resto[-1], resto[:-2]
                if not re.fullmatch(r"[A-Za-z0-9_.-]+", nombre_etapa):
                    errores.append(f"nombre de etapa no valido: {linea}")
                    continue
            if len(resto) != 1:
                errores.append(f"FROM con una forma no admitida: {linea}")
            elif not re.search(r"@sha256:[0-9a-f]{64}$", resto[0]):
                errores.append(f"FROM sin digest sha256: {linea}")
            else:
                imagenes.append(resto[0])
    return imagenes, errores


def froms_validos(texto, esperado):
    """True solo si no hay errores y los FROM son exactamente la lista
    esperada: misma longitud, mismo orden. Devuelve (cumple, imágenes, errores)."""
    imagenes, errores = froms_de(texto)
    return (not errores and imagenes == esperado), imagenes, errores


def dockerfiles_de(rutas):
    """Los Dockerfiles de una lista de rutas del repositorio, ordenados: un
    fichero que se llama Dockerfile, Dockerfile.<algo> o <algo>.Dockerfile."""
    return sorted(r for r in rutas if r and (pathlib.PurePosixPath(r).name == "Dockerfile"
                                             or pathlib.PurePosixPath(r).name.startswith("Dockerfile.")
                                             or pathlib.PurePosixPath(r).name.endswith(".Dockerfile")))


def usuario_imagen(imagen):
    return ejecutar(["docker", "image", "inspect", "--format", "{{.Config.User}}", imagen]).out.strip()


def servicios_api_sin_root(extra=()):
    """Para cada servicio con la imagen de la API: que no cambia el usuario de
    la imagen (o pone el mismo) y que va en solo lectura. Sin interpolar: lo
    que se mira es literal y una variable se vería como tal (y fallaría)."""
    r = ejecutar(BASE + list(extra) + ["--profile", "gestion", "--profile", "desarrollo", "config", "--format", "json",
                                      "--no-interpolate"])
    configuracion = json_de_texto(r.out)
    if configuracion is None:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-300:]!r}")
        raise Parada("docker compose config no devuelve JSON")
    servicios = configuracion["services"]
    return {s: servicios[s].get("user", USUARIO_API) == USUARIO_API and servicios[s].get("read_only") is True
            for s in SERVICIOS_IMAGEN_API}


# ---------------------------------------------------------------------------
# g) Configuración de los Dockerfiles (Trivy config)
# ---------------------------------------------------------------------------
def seccion_g():
    p("=== g) configuracion de los Dockerfiles (Trivy config)")
    cfg = TEMPORAL / "dockerfiles"
    for fichero, nombre in sorted(DOCKERFILES_TRIVY.items()):
        (cfg / nombre).mkdir(parents=True)
        shutil.copyfile(RAIZ / fichero, cfg / nombre / "Dockerfile")
    escribir(cfg / "control" / "Dockerfile", DOCKERFILE_CONTROL)
    # --skip-check-update: las comprobaciones que trae el binario fijado, sin
    # descargar otro artefacto que cambia.
    # C1: modos de las copias de los Dockerfiles.
    fijar_modos([cfg])
    r = trivy(["config", "/cfg", "--severity", SEVERIDADES, "--skip-check-update", "--skip-version-check", "-q", "--format", "json"],
              montajes=[montaje(cfg, "/cfg")])
    informe = json_de_texto(r.out)
    if informe is None:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-300:]!r}")
        raise Parada("trivy config no produjo JSON")
    fallos = {res["Target"]: [m["ID"] for m in res.get("Misconfigurations") or []] for res in informe.get("Results") or []}
    control = CHECK_CONTROL_DOCKERFILE in fallos.get("control/Dockerfile", [])
    pasa(control, f"g) control: un Dockerfile sin USER da {CHECK_CONTROL_DOCKERFILE}")
    for fichero, nombre in sorted(DOCKERFILES_TRIVY.items()):
        objetivo = f"{nombre}/Dockerfile"
        negativo(f"g) {fichero}: ningun fallo {SEVERIDADES}",
                 objetivo in fallos and not fallos[objetivo], control, str(fallos.get(objetivo)))

    # Lista blanca de los FROM: imagen y digest literales, en orden, por
    # fichero (FROM_ESPERADOS). Trivy config no mira de dónde viene la base, y
    # un FROM cambiado (o una etapa añadida con otro digest) metería código de
    # fuera de la cadena de espera de 14 días sin que ningún otro control lo
    # viera. Controles, con textos sintéticos por el mismo analizador y la
    # misma comparación: tres tienen que fallar y los correctos tienen que
    # pasar; si alguno no se comporta así, SIN CONCLUSION.
    controles_from = [
        ("multietapa con otro digest en la ultima etapa",
         f"FROM {IMG_PYTHON} AS construccion\nRUN echo a\nFROM {IMG_PYTHON_OTRO_DIGEST}\n",
         [IMG_PYTHON, IMG_PYTHON], False),
        ("FROM con etiqueta y sin digest", "FROM python:3.12-slim\n", [IMG_PYTHON], False),
        ("FROM --platform=linux/arm64 con el digest correcto", f"FROM --platform=linux/arm64 {IMG_PYTHON}\n",
         [IMG_PYTHON], False),
        ("ARG antes de un FROM correcto", f"ARG BASE=python\nFROM {IMG_PYTHON}\n", [IMG_PYTHON], False),
        ("FROM con variable", "FROM ${IMAGEN}@sha256:" + "0" * 64 + "\n", [IMG_PYTHON], False),
        ("FROM correcto con AS", f"FROM {IMG_PYTHON} AS construccion\n", [IMG_PYTHON], True),
        ("from correcto en minusculas con as", f"from {IMG_PYTHON} as construccion\n", [IMG_PYTHON], True),
    ]
    control_from = True
    for descripcion, texto, esperado, debe_pasar in controles_from:
        se_comporta = froms_validos(texto, esperado)[0] is debe_pasar
        control_from = control_from and se_comporta
        pasa(se_comporta, f"g) control: el analizador de FROM {'acepta' if debe_pasar else 'rechaza'} {descripcion}")
    # Plan C4: la lista blanca y el escaneo de configuración cubren exactamente
    # los Dockerfiles del repositorio (git ls-files, lo seguido más lo nuevo no
    # ignorado): un Dockerfile nuevo sin su FROM en la lista no queda fuera.
    # Control: la misma comparación con un Dockerfile de más tiene que fallar.
    r = ejecutar(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=RAIZ,
                 entorno=entorno_git(), timeout=120)
    del_repo = dockerfiles_de(r.out.split("\0")) if r.rc == 0 else None
    control_repo = del_repo is not None and dockerfiles_de([*del_repo, "otro/Dockerfile"]) != sorted(FROM_ESPERADOS)
    pasa(set(DOCKERFILES_TRIVY) == set(FROM_ESPERADOS),
         "g) el escaneo de configuracion y la lista blanca de FROM tienen los mismos Dockerfiles")
    negativo(f"g) la lista blanca de FROM cubre exactamente los Dockerfiles del repositorio ({sorted(FROM_ESPERADOS)}; "
             f"en el repositorio {del_repo})", del_repo == sorted(FROM_ESPERADOS), control_repo,
             "control: git ls-files falla o un Dockerfile de mas no se detecta")
    for fichero, esperado in sorted(FROM_ESPERADOS.items()):
        cumple, imagenes, errores = froms_validos((RAIZ / fichero).read_text(encoding="utf-8"), esperado)
        negativo(f"g) {fichero}: sus {len(esperado)} FROM son exactamente la lista blanca (imagen y digest, en orden)",
                 cumple, control_from, f"FROM leidos {imagenes}; errores {errores}")


# ---------------------------------------------------------------------------
# j) Dependencias de npm de la SPA (Trivy fs sobre el lock)
# ---------------------------------------------------------------------------
def lock_npm(directorio, vex=None):
    """Trivy sobre el package-lock.json de un directorio, sin red, con las
    dependencias de desarrollo y todas las severidades: el criterio se aplica
    después, igual para el control y para el real. Con vex, también lo que
    suprime (--show-suppressed)."""
    args = ["fs", "/lock", "--scanners", "vuln", "--include-dev-deps", "--skip-db-update", "--offline-scan",
            "--skip-version-check", "--no-progress", "-q", "--format", "json"]
    montajes = [montaje(directorio, "/lock")]
    if vex is not None:
        # Solo el fichero VEX, no su directorio (plan v8, decisión 1).
        montajes.append(montaje(vex, f"/vex/{vex.name}"))
        args += ["--vex", f"/vex/{vex.name}", "--show-suppressed"]
    # C1: modos del directorio del lock y del fichero VEX si se monta.
    fijar_modos([directorio, *([vex] if vex is not None else [])])
    r = trivy(args, montajes=montajes)
    return r, json_de_texto(r.out)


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


def lock_sintetico(nombre, declaradas):
    """Un lock mínimo para los controles de j): cada padre de declaradas con
    la versión (o el rango) de nombre que declara."""
    return {"packages": {f"node_modules/{padre}": {"dependencies": {nombre: declarada}}
                         for padre, declarada in declaradas.items()}}


def lock_rolldown_sintetico(rolldown, bindings):
    """Un lock mínimo para los controles de la rolldown de vite: vite, la
    rolldown anidada en vite con esa versión (None: sin ella, y tampoco de
    nivel superior) y sus bindings anidados, {nombre: versión}."""
    paquetes = {"node_modules/vite": {"version": "8.3.8"}}
    if rolldown is not None:
        paquetes["node_modules/vite/node_modules/rolldown"] = {"version": rolldown}
    for nombre, numero in bindings.items():
        paquetes[f"node_modules/vite/node_modules/{nombre}"] = {"version": numero}
    return {"packages": paquetes}


def entradas_cambiadas(lock, lock_antes):
    """(nombre, versión) de cada paquete del lock que es nuevo o cambia de
    versión o de integrity respecto a lock_antes."""
    antes = lock_antes.get("packages") or {}
    cambiadas = set()
    for ruta, datos in (lock.get("packages") or {}).items():
        if not ruta or "version" not in datos:
            continue
        previo = antes.get(ruta) or {}
        if (datos["version"], datos.get("integrity")) != (previo.get("version"), previo.get("integrity")):
            cambiadas.add((ruta.rsplit("node_modules/", 1)[1], datos["version"]))
    return sorted(cambiadas)


def publicada(nombre, numero):
    """Fecha de publicación de una versión en el registro de npm (solo los
    metadatos en JSON: no se descarga ni se ejecuta ningún paquete)."""
    url = REGISTRO_NPM + urllib.parse.quote(nombre, safe="@")
    try:
        with urllib.request.urlopen(url, timeout=60) as respuesta:
            fechas = json.loads(respuesta.read())["time"]
    except (urllib.error.URLError, TimeoutError, ValueError, KeyError) as error:
        raise SinRed(f"no se pudo leer la fecha de {nombre} {numero} en el registro de npm: {error}") from None
    if numero not in fechas:
        raise Parada(f"el registro de npm no tiene {nombre} {numero}")
    return datetime.datetime.fromisoformat(fechas[numero])


def reciente(fecha, hoy):
    """Menos de DIAS_ESPERA días entre la publicación y hoy."""
    return hoy - fecha < datetime.timedelta(days=DIAS_ESPERA)


def seccion_j():
    p("=== j) dependencias de npm de la SPA (Trivy sobre spa/package-lock.json)")
    control_dir = TEMPORAL / "lock_control"
    escribir(control_dir / "package-lock.json", json.dumps(LOCK_CONTROL))
    _, informe = lock_npm(control_dir)
    # El control pasa por el mismo criterio que el real: HIGH o CRITICAL y con
    # arreglo publicado.
    control = any(v["VulnerabilityID"] == AVISO_CONTROL_NPM and v.get("Severity") in SEVERIDADES.split(",")
                  and v.get("FixedVersion") for _, v in hallazgos(informe)[0])
    pasa(control, f"j) control: Trivy detecta {AVISO_CONTROL_NPM} ({SEVERIDADES}, con arreglo) en un lock con "
                  "@angular/common 22.0.0")

    # Una copia: la herramienta no ve el repositorio.
    real_dir = TEMPORAL / "lock_spa"
    real_dir.mkdir()
    shutil.copyfile(RAIZ / "spa" / "package-lock.json", real_dir / "package-lock.json")
    # El VEX: sin él, Trivy reporta lo que declara (control), y movido a la
    # versión siguiente no suprime nada (atadura a la versión).
    def graves_de(informe):
        return {v["VulnerabilityID"] for _, v in hallazgos(informe)[0]
                if v.get("Severity") in SEVERIDADES.split(",") and v.get("FixedVersion")}

    # Sin declaraciones para el lock no hay nada que controlar: con el
    # conjunto vacío, "CVES_VEX_LOCK <= X" es cierto siempre y daría un PASA
    # que no prueba nada. Se dice que no aplica; que el VEX no tenga ninguna
    # declaración de más lo comprueba e).
    if CVES_VEX_LOCK:
        _, sin_vex = lock_npm(real_dir)
        control_vex_lock = CVES_VEX_LOCK <= graves_de(sin_vex)
        pasa(control_vex_lock, f"j) control: sin VEX, Trivy reporta en el lock {sorted(CVES_VEX_LOCK)}")
        _, movido = lock_npm(real_dir, vex=escribir_vex_movido())
        negativo("j) VEX atado a la version en el lock: con otra version del paquete no suprime nada",
                 CVES_VEX_LOCK <= graves_de(movido), control_vex_lock,
                 f"siguen {sorted(graves_de(movido) & CVES_VEX_LOCK)}")
    else:
        p("   j) VEX del lock: sin declaraciones, no aplica")
    r, informe = lock_npm(real_dir, vex=VEX)
    if informe is None:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-300:]!r}")
        raise Parada("Trivy no produjo JSON para spa/package-lock.json")
    if CVES_VEX_LOCK:
        suprimidas = {m["Finding"]["VulnerabilityID"] for m in hallazgos(informe)[1]
                      if m.get("Status") == "not_affected" and str(m.get("Source", "")).endswith(VEX.name)}
        for cve in sorted(CVES_VEX_LOCK):
            negativo(f"j) VEX {cve}: suprime el hallazgo en el lock (una declaracion sin efecto se revisa y se retira)",
                     cve in suprimidas, control_vex_lock)
    paquetes = sum(len(res.get("Packages") or []) for res in informe.get("Results") or [])
    objetivos = [res.get("Target") for res in informe.get("Results") or []]
    pasa(objetivos == ["package-lock.json"] and paquetes > 0, f"j) Trivy analiza el lock ({objetivos}, {paquetes} paquetes)")
    vulns = hallazgos(informe)[0]
    graves = sorted({(v["VulnerabilityID"], v["PkgName"], v.get("InstalledVersion"), v.get("FixedVersion"))
                     for _, v in vulns if v.get("Severity") in SEVERIDADES.split(",") and v.get("FixedVersion")})
    negativo(f"j) spa/package-lock.json: ninguna vulnerabilidad {SEVERIDADES} con arreglo publicado sin declarar "
             "en el VEX", not graves, control, str(graves))
    claves_graves = {g[:2] for g in graves}
    resto = sorted({(v["VulnerabilityID"], v["PkgName"], v.get("Severity")) for _, v in vulns
                    if (v["VulnerabilityID"], v["PkgName"]) not in claves_graves})
    p(f"   resto de avisos (otras severidades o sin arreglo): {len(resto)}" + (f" -> {resto}" if resto else ""))

    # Cada override: el de package.json, el instalado según el lock (una sola
    # copia), y que sigue haciendo falta. Los tres resultados de
    # override_necesario tienen su propia línea: True es PASA; False es FALLA
    # con el texto de retirar el override; None (falta un padre o declara un
    # rango) es FALLA, porque no decidir no puede pasar por "hace falta" ni
    # por "sobra". Controles con locks sintéticos, uno por línea, que cubren
    # las tres ramas: todos los padres en la arreglada da False; con dos o
    # más padres, solo el primero arreglado da True (any y no all: basta un
    # padre vulnerable para que haga falta); y el primero en rango da None.
    # Si falla cualquiera, la negativa del override es SIN CONCLUSION.
    paquete = json_de(RAIZ / "spa" / "package.json") or {}
    lock = json_de(RAIZ / "spa" / "package-lock.json") or {}
    pasa(paquete.get("overrides") == OVERRIDES_SPA, f"j) spa/package.json: overrides exactamente {OVERRIDES_SPA}")
    for nombre, forzada in sorted(OVERRIDES_SPA.items()):
        padres, arreglada, declarada_control = OVERRIDES_MOTIVO[nombre]
        copias = sorted({datos.get("version") for ruta, datos in (lock.get("packages") or {}).items()
                         if ruta == f"node_modules/{nombre}" or ruta.endswith(f"/node_modules/{nombre}")})
        pasa(copias == [forzada], f"j) el lock instala solo el {nombre} del override ({copias})")
        lista = list(padres)
        texto_arreglada = ".".join(map(str, arreglada))
        control_sobra = override_necesario(lock_sintetico(nombre, dict.fromkeys(padres, texto_arreglada)),
                                           nombre) is False
        pasa(control_sobra, f"j) control: con {lista} en la {texto_arreglada} el override de {nombre} sobra")
        controles = [control_sobra]
        if len(padres) >= 2:
            # Los demás padres, en una versión anterior a cualquier arreglada.
            declaradas = {**dict.fromkeys(padres, "0.0.0"), padres[0]: texto_arreglada}
            control_falta = override_necesario(lock_sintetico(nombre, declaradas), nombre) is True
            pasa(control_falta, f"j) control: con solo {padres[0]} en la {texto_arreglada} el override de {nombre} "
                 "sigue haciendo falta")
            controles.append(control_falta)
        declaradas = {**dict.fromkeys(padres, texto_arreglada), padres[0]: f"^{declarada_control}"}
        control_rango = override_necesario(lock_sintetico(nombre, declaradas), nombre) is None
        pasa(control_rango, f"j) control: con {padres[0]} en rango (^{declarada_control}) el override de {nombre} "
             "no se decide")
        controles.append(control_rango)
        necesario = override_necesario(lock, nombre)
        if necesario is True:
            texto = (f"j) el override de {nombre} sigue haciendo falta: alguno de {lista} declara una {nombre} "
                     f"anterior a la {texto_arreglada}")
        elif necesario is False:
            texto = (f"j) el override de {nombre} sobra: {lista} declaran la {texto_arreglada} o posterior; "
                     f"retirar el override de {nombre} de spa/package.json")
        else:
            texto = (f"j) el override de {nombre}: el lock no permite decidir si hace falta (algun padre de {lista} "
                     "sin version exacta X.Y.Z)")
        negativo(texto, necesario is True, all(controles))

    # La rolldown que carga vite (GHSA-p4f5-76q4-ffq7): su versión, sus
    # bindings linux y el tripwire de @angular/build, cada uno en su línea.
    # Controles con locks sintéticos y versiones literales, uno por línea:
    # cubren el FALLA y el PASA de cada comprobación y el caso sin rolldown,
    # que no se decide y nunca puede pasar. En el PASA de los bindings va un
    # binding-wasm32-wasi de otra versión, que no se mira. Si falla
    # cualquiera, las negativas son SIN CONCLUSION.
    bindings_ok = {"@rolldown/binding-linux-arm64-musl": "1.2.19", "@rolldown/binding-linux-x64-gnu": "1.2.19"}
    angular_build = "node_modules/@angular/build"
    controles_rolldown = [
        (comprobar_rolldown(lock_rolldown_sintetico("1.2.13", {}))[0] is False,
         "con la rolldown anidada en vite en la 1.2.13 la linea de la rolldown da FALLA"),
        (comprobar_rolldown(lock_rolldown_sintetico("1.2.18", {}))[0] is True,
         "con la rolldown anidada en vite en la 1.2.18 la linea de la rolldown da PASA"),
        (rolldown_de_vite(lock_rolldown_sintetico(None, {})) == (None, None)
         and comprobar_rolldown(lock_rolldown_sintetico(None, {}))[0] is False,
         "sin rolldown anidada ni de nivel superior no se decide y la linea de la rolldown da FALLA"),
        ([b for b, _ in comprobar_tripwire(
            {"packages": {angular_build: {"dependencies": {"rolldown": "1.2.9", "vite": "8.3.0"}}}})] == [False, True],
         "con @angular/build declarando rolldown 1.2.9 sale el motivo del tripwire"),
        ([b for b, _ in comprobar_tripwire(
            {"packages": {angular_build: {"dependencies": {"rolldown": "1.2.8", "vite": "8.3.0"}}}})] == [True, True],
         "con @angular/build declarando rolldown 1.2.8 y vite 8.3.0 no sale ningun motivo del tripwire"),
        (not all(b for b, _ in comprobar_bindings(lock_rolldown_sintetico(
            "1.2.19", {**bindings_ok, "@rolldown/binding-linux-x64-musl": "1.2.13"}))),
         "con la rolldown anidada en la 1.2.19 y su binding-linux-x64-musl en la 1.2.13 los bindings dan FALLA"),
        (all(b for b, _ in comprobar_bindings(lock_rolldown_sintetico(
            "1.2.19", {**bindings_ok, "@rolldown/binding-linux-x64-musl": "1.2.19",
                       "@rolldown/binding-wasm32-wasi": "1.2.13"}))),
         "con la rolldown anidada en la 1.2.19 y todos sus binding-linux-* en la 1.2.19 los bindings dan PASA"),
    ]
    for cumple, texto in controles_rolldown:
        pasa(cumple, f"j) control: {texto}")
    control_rolldown = all(cumple for cumple, _ in controles_rolldown)
    for bien, texto in [comprobar_rolldown(lock), *comprobar_bindings(lock), *comprobar_tripwire(lock)]:
        negativo(texto, bien, control_rolldown)

    # Lo que cambia en el lock respecto a HEAD, con su fecha, para revisarlo
    # en el commit, y la regla de los 14 días. Control: vite 8.3.4 evaluada
    # como si hoy fuera el día siguiente a su publicación.
    r = ejecutar(["git", "show", "HEAD:spa/package-lock.json"], cwd=RAIZ)
    lock_head = json_de_texto(r.out)
    if lock_head is None:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-200:]!r}")
        raise Parada("git show HEAD:spa/package-lock.json falla")
    nombre_ctl, numero_ctl, hoy_ctl = CONTROL_RECIENTE
    control_reciente = reciente(publicada(nombre_ctl, numero_ctl), hoy_ctl)
    pasa(control_reciente, f"j) control: {nombre_ctl} {numero_ctl} evaluada el {hoy_ctl.date()} tiene menos de {DIAS_ESPERA} dias")
    ahora = datetime.datetime.now(datetime.UTC)
    cambiadas = [(n, v, publicada(n, v)) for n, v in entradas_cambiadas(lock, lock_head)]
    p(f"   entradas del lock que cambian respecto a HEAD: {len(cambiadas)}")
    for n, v, fecha in cambiadas:
        p(f"     {n} {v} publicada el {fecha.date()}")
    recientes = [(n, v) for n, v, fecha in cambiadas if reciente(fecha, ahora)]
    negativo(f"j) ninguna entrada que cambia en el lock tiene menos de {DIAS_ESPERA} dias", not recientes,
             control_reciente, str(recientes))


# ---------------------------------------------------------------------------
# h) SBOM e i) reproducibilidad
# ---------------------------------------------------------------------------
def id_imagen_sbom(sbom):
    """El ImageID que Trivy escribe en metadata.component de un SBOM de
    imagen (sha256:<64 hex>), o None si no hay exactamente uno con esa forma.
    Función única: Q17 la reutiliza para comparar el SBOM con la imagen
    promovida o desplegada."""
    componente = ((sbom or {}).get("metadata") or {}).get("component") or {}
    valores = [pr.get("value") for pr in componente.get("properties") or []
               if isinstance(pr, dict) and pr.get("name") == "aquasecurity:trivy:ImageID"]
    if len(valores) != 1 or not isinstance(valores[0], str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", valores[0]):
        return None
    return valores[0]


def id_config_tar(tar):
    """El digest de la configuración de una imagen exportada con docker save:
    el Config de su manifest.json, en sus dos formas (blobs/sha256/<hex> con
    el almacén containerd, <hex>.json con el clásico), como sha256:<hex>. Es
    lo que Trivy da como ImageID; docker image inspect .Id no vale, porque con
    containerd da el digest del índice o del manifiesto y el oráculo
    dependería del entorno (plan C7 + SBOM v2.2, §1.4, S1). Solo se lee ese
    miembro del tar. None si no hay exactamente una imagen o el Config tiene
    otra forma. Función única: Q17 la reutiliza."""
    try:
        with tarfile.open(tar) as archivo:
            manifiesto = json.loads(archivo.extractfile(archivo.getmember("manifest.json")).read())
    except (OSError, KeyError, AttributeError, ValueError, tarfile.TarError):
        return None
    if not isinstance(manifiesto, list) or len(manifiesto) != 1 or not isinstance(manifiesto[0], dict):
        return None
    m = re.fullmatch(r"blobs/sha256/([0-9a-f]{64})|([0-9a-f]{64})\.json", str(manifiesto[0].get("Config")))
    return f"sha256:{m.group(1) or m.group(2)}" if m else None


def coincide_componente(componente, literal):
    """El componente tiene exactamente los valores del literal en sus claves
    (la forma de @angular/core del SBOM real: group, name y version)."""
    return isinstance(componente, dict) and all(componente.get(clave) == valor for clave, valor in literal.items())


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


def seccion_h():
    p("=== h) SBOM CycloneDX por imagen")
    # /out es un volumen con nombre que escribe 65534 (D14).
    volumen = volumen_salida("salida_sbom")
    shutil.rmtree(DIR_SBOM, ignore_errors=True)
    DIR_SBOM.mkdir()
    # C1: modos de las imágenes exportadas; antes del bucle, que no cambia
    # nada de lo montado.
    fijar_modos([TEMPORAL / "imagenes"])
    sboms = {}
    for nombre in IMAGENES:
        rc, texto_sbom, sbom = sbom_imagen(nombre, volumen)
        sboms[nombre] = sbom
        componentes = (sbom or {}).get("components") or []
        pasa(rc == 0 and (sbom or {}).get("bomFormat") == "CycloneDX" and len(componentes) > 0,
             f"h) {nombre}: SBOM CycloneDX con {len(componentes)} componentes")
        if sbom is not None:
            (DIR_SBOM / f"{nombre}.cdx.json").write_text(texto_sbom, encoding="utf-8", newline="")
        if nombre == "api":
            pasa(any((c.get("name"), c.get("version")) == SBOM_API_CONTROL for c in componentes),
                 f"h) api: el SBOM contiene {SBOM_API_CONTROL[0]} {SBOM_API_CONTROL[1]} (el de requirements.txt)")
    # Atadura a la imagen (plan C7 + SBOM v2.2, §1.4, S1): el ImageID de cada
    # SBOM es el Config del tar que se escaneó. Control: el de api cuadra con
    # el tar de api. Negativo: el de api no cuadra con el tar de redis (si el
    # control falla, SIN CONCLUSION).
    ids_tar = {nombre: id_config_tar(TEMPORAL / "imagenes" / f"{nombre}.tar") for nombre in IMAGENES}
    for nombre in IMAGENES:
        pasa(ids_tar[nombre] is not None and id_imagen_sbom(sboms[nombre]) == ids_tar[nombre],
             f"h) {nombre}: el ImageID del SBOM es el Config de su tar exportado")
    control_atadura = ids_tar["api"] is not None and id_imagen_sbom(sboms["api"]) == ids_tar["api"]
    negativo("h) el ImageID del SBOM de api no cuadra con el Config del tar de redis",
             ids_tar["redis"] is not None and id_imagen_sbom(sboms["api"]) != ids_tar["redis"], control_atadura)
    comprobar_componentes_go(sboms, volumen)
    seccion_h_spa(volumen)
    p(f"   SBOM guardados en {DIR_SBOM}")


def sbom_lock(directorio, volumen, fichero):
    """Trivy fs sobre el package-lock.json de un directorio, en CycloneDX y con
    las dependencias de desarrollo (se ejecutan al compilar), con las
    banderas de j): sin red, sin actualizar la base y sin consultar versiones.
    --format cyclonedx no escanea vulnerabilidades por defecto. Devuelve
    (código, texto, JSON o None)."""
    # C1: modos del directorio del lock, justo antes de montarlo.
    fijar_modos([directorio])
    r = trivy(["fs", "/lock", "--format", "cyclonedx", "--include-dev-deps", "--skip-db-update", "--offline-scan",
               "--skip-version-check", "--no-progress", "-q", "--output", f"/out/{fichero}"],
              montajes=[montaje(directorio, "/lock"), ["-v", f"{volumen}:/out"]])
    texto = leer_volumen(volumen, fichero)
    return r.rc, texto, json_de_texto(texto)


def seccion_h_spa(volumen):
    """SBOM de la SPA (plan C7 + SBOM v2.2, §1.4): de una copia de
    spa/package-lock.json (la herramienta no ve el repositorio), con su
    control literal @angular/core 22.2.2 (spa/package-lock.json) y, para
    probar que el control discrimina, el lock de control de j) (LOCK_CONTROL),
    que no lleva @angular/core y sí @angular/common 22.0.0."""
    p("=== h) SBOM de la SPA")
    lock_dir = TEMPORAL / "sbom_spa"
    lock_dir.mkdir()
    shutil.copyfile(RAIZ / "spa" / "package-lock.json", lock_dir / "package-lock.json")
    rc, texto_sbom, sbom = sbom_lock(lock_dir, volumen, "spa.cdx.json")
    componentes = (sbom or {}).get("components") or []
    pasa(rc == 0 and (sbom or {}).get("bomFormat") == "CycloneDX" and len(componentes) > 0,
         f"h) spa: SBOM CycloneDX con {len(componentes)} componentes")
    if sbom is not None:
        (DIR_SBOM / "spa.cdx.json").write_text(texto_sbom, encoding="utf-8", newline="")
    control_dir = TEMPORAL / "sbom_control"
    escribir(control_dir / "package-lock.json", json.dumps(LOCK_CONTROL))
    rc_control, _, sbom_control = sbom_lock(control_dir, volumen, "control.cdx.json")
    de_control = (sbom_control or {}).get("components") or []
    # La comparación distingue el scope: el componente real de @angular/core
    # (literal, del spa.cdx.json del paso 0) cuenta, y el core de otro scope
    # con la misma versión, no. Si el control falla, SIN CONCLUSION.
    control_forma = coincide_componente({"bom-ref": "pkg:npm/%40angular/core@22.2.2", "type": "library",
                                         "group": "@angular", "name": "core", "version": "22.2.2",
                                         "purl": "pkg:npm/%40angular/core@22.2.2"}, SBOM_SPA_CONTROL)
    pasa(control_forma, "h) control: el componente literal de @angular/core 22.2.2 cuenta como el control")
    negativo("h) un componente core de otro scope (@angular-devkit core 22.2.2) no cuenta como @angular/core",
             not coincide_componente({"group": "@angular-devkit", "name": "core", "version": "22.2.2"},
                                     SBOM_SPA_CONTROL), control_forma)
    control = rc_control == 0 and any(coincide_componente(c, SBOM_SPA_CONTROL_COMUN) for c in de_control)
    pasa(control, "h) control: el SBOM del lock de control contiene @angular/common 22.0.0")
    negativo("h) control: el SBOM del lock de control no contiene @angular/core",
             not any(coincide_componente(c, SBOM_SPA_CONTROL) for c in de_control), control)
    negativo("h) spa: el SBOM contiene @angular/core 22.2.2 (el de spa/package-lock.json)",
             any(coincide_componente(c, SBOM_SPA_CONTROL) for c in componentes), control)


def seccion_i():
    p("=== i) reproducibilidad")
    r = trivy(["version", "--format", "json"])
    datos = json_de_texto(r.out) or {}
    bd = datos.get("VulnerabilityDB") or {}
    p(f"   trivy {datos.get('Version')} ({IMG_TRIVY.split('@')[1][:19]}); base de datos {DB_TRIVY} "
      f"version {bd.get('Version')}, actualizada {bd.get('UpdatedAt')}, descargada {bd.get('DownloadedAt')}")
    p(f"   gitleaks {VERSION_GITLEAKS} ({IMG_GITLEAKS.split('@')[1][:19]}); {VERSION_PIP_AUDIT} (OSV); {VERSION_BANDIT}")
    pasa(bool(bd.get("UpdatedAt")), "i) la fecha de la base de datos de Trivy queda registrada")


# ---------------------------------------------------------------------------
# s) Limpieza y ejecución
# ---------------------------------------------------------------------------
def limpiar():
    for alias in ("real", "control"):
        ejecutar(["docker", "rm", "-f", f"{PROYECTO}_caddy_{alias}"])
    # Los de copiar_binario, por si se cortó entre crearlos y borrarlos.
    for alias in ("propio", "oficial"):
        ejecutar(["docker", "rm", "-f", f"{PROYECTO}_binario_{alias}"])
    ejecutar(["docker", "network", "rm", NOMBRES["red"]])
    for clave in ("cache", "salida_gitleaks", "salida_python", "salida_sbom"):
        ejecutar(["docker", "volume", "rm", NOMBRES[clave]])
    r = dc("down", "-v", "--rmi", "local")
    # Plan C4: las cinco imágenes se construyen, y mailpit está bajo el perfil
    # desarrollo, que down sin --profile no ve. Se borran por nombre; s) sigue
    # comprobando que no queda ninguna con el prefijo del proyecto. La de control
    # es solo otra etiqueta de la imagen oficial de Caddy, que no se borra.
    ejecutar(["docker", "image", "rm", *[f"{PROYECTO}-{nombre}" for nombre in IMAGENES], ETIQUETA_CONTROL_GO])
    return r


def seccion_s():
    p("=== s) limpieza")
    r = limpiar()
    p(f"down -v --rmi local -> codigo {r.rc}")
    for etiqueta, orden in [
        ("contenedor", ["docker", "ps", "-a", "--format", "{{.Names}}"]),
        ("red", ["docker", "network", "ls", "--format", "{{.Name}}"]),
        ("volumen", ["docker", "volume", "ls", "--format", "{{.Name}}"]),
        ("imagen", ["docker", "image", "ls", "--format", "{{.Repository}}"]),
    ]:
        restos = [n for n in ejecutar(orden).out.split() if n.startswith(PROYECTO)]
        pasa(not restos, f"s) ningun {etiqueta} con prefijo {PROYECTO} {restos if restos else ''}".strip())
    final = estado_git()
    if ESTADO_GIT_ARRANQUE is None or final is None:
        sinc("s) no se pudo comparar el estado de Git")
    else:
        pasa(final == ESTADO_GIT_ARRANQUE, "s) la bateria no ha modificado el repo (git status igual al del arranque)")


def terminar(parada=False):
    if parada:
        resultado = "NO OK (PARADA)"
    else:
        resultado = "NO OK (hay FALLA o SIN CONCLUSION)" if estado["falla"] or estado["sin_conclusion"] else "OK"
    # Los PENDIENTE van siempre al resumen, también cuando son cero: así se ve que
    # el estado existe y que esta ejecución no tenía ninguno.
    p(f"PENDIENTES (no cambian el resultado global): {len(pendientes)}")
    for texto in pendientes:
        p(f"   {texto}")
    p("RESULTADO GLOBAL: " + resultado)
    SALIDA.write_text("\n".join(lineas_salida) + "\n", encoding="utf-8", newline="\n")
    sys.exit(0 if resultado == "OK" else 1)


def estado_git():
    try:
        r = ejecutar(["git", "status", "--short", "-uall"], timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return [l.rstrip() for l in r.out.splitlines() if l.strip()] if r.rc == 0 else None


def recursos_previos():
    previos = []
    for orden in (["docker", "ps", "-a", "--format", "{{.Names}}"],
                  ["docker", "network", "ls", "--format", "{{.Name}}"],
                  ["docker", "volume", "ls", "--format", "{{.Name}}"],
                  ["docker", "image", "ls", "--format", "{{.Repository}}"]):
        previos += [n for n in ejecutar(orden).out.split() if n.startswith(PROYECTO)]
    return previos


def main():
    global ESTADO_GIT_ARRANQUE, FIJADAS, TEMPORAL
    analizador = argparse.ArgumentParser(description="Bateria de escaneos de seguridad de Canario",
                                         # Una opción a medio escribir es un error, no otra opción.
                                         allow_abbrev=False)
    analizador.add_argument("--imagenes", type=pathlib.Path, metavar="JSON",
                            help="escanea las imagenes ya construidas de este imagenes.json (tests/estres/imagenes.py)")
    argumentos = analizador.parse_args()
    ESTADO_GIT_ARRANQUE = estado_git()
    NOMBRES.update(cache=f"{PROYECTO}_trivy", red=f"{PROYECTO}_alpn", salida_gitleaks=f"{PROYECTO}_gitleaks",
                   salida_python=f"{PROYECTO}_python", salida_sbom=f"{PROYECTO}_sbom")
    if ejecutar(["docker", "info", "--format", "{{.ServerVersion}}"]).rc != 0:
        p("PARADA: docker info falla")
        terminar(parada=True)
    previos = recursos_previos()
    if previos:
        p(f"PARADA: ya existen recursos con prefijo {PROYECTO}: {previos}")
        terminar(parada=True)
    # docker compose valida que los secretos existan; solo se comprueba con
    # is_file, nunca se leen.
    for fichero in ("contrasena_redis.txt", "redis_acl.conf", "contrasena_postgres_superusuario.txt",
                    "contrasena_migrador.txt", "contrasena_aplicacion.txt", "contrasena_plataforma.txt",
                    "clave_maestra.txt", "clave_hmac_codigos.txt", "clave_firma_tokens.txt",
                    "clave_hmac_identidades.txt", "clave_flujo_externo.txt",
                    "google_client_id.txt", "google_client_secret.txt",
                    "smtp_usuario.txt", "smtp_contrasena.txt"):
        if not (RAIZ / "secrets" / fichero).is_file():
            p(f"PARADA: secrets/{fichero} no existe (scripts/generar_secretos.py)")
            terminar(parada=True)
    TEMPORAL = pathlib.Path(tempfile.mkdtemp(prefix="canario_escaneos_"))
    parada = head = None
    try:
        if argumentos.imagenes is not None:
            FIJADAS, head = fijar_imagenes(argumentos.imagenes)
        for seccion in (seccion_a, seccion_b, seccion_c_d, seccion_e, seccion_f, seccion_g, seccion_h, seccion_i,
                        seccion_j):
            try:
                seccion()
            except (SinRed, SinLectura) as e:
                # Sin red (o sin poder leer un volumen de salida) no hay
                # conclusión posible sobre lo que dependía de ello.
                sinc(f"{seccion.__name__}: {e}")
                if seccion is seccion_e:
                    break  # f) a j) dependen de las imágenes y de la base de datos
    except Parada as e:
        parada = str(e)
        p(f"PARADA: {parada}")
    except Exception:  # noqa: BLE001 - error inesperado del propio test: se informa y se limpia
        parada = "error inesperado en el test"
        # La cabecera sola, para que el filtro la publique; la traza, con !r
        # y sangrada en otra línea que no se publica (K5c).
        p("ERROR INESPERADO:")
        p(f"   {traceback.format_exc()!r}")
    finally:
        if parada is not None:
            limpiar()
        else:
            seccion_s()
        comprobar_nombres_al_final()
        comprobar_commit_al_final(head)
        shutil.rmtree(TEMPORAL, ignore_errors=True)
    terminar(parada=parada is not None)


if __name__ == "__main__":
    main()
