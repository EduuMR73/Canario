"""Ejecutor del CI de Canario en GitHub Actions.

Cada job de .github/workflows/ci.yml llama a UNA suborden de este script, y
ninguna batería ni lanzador se ejecuta de otra forma (lo vigila
tests/security/verificar_ci.py). El log de GitHub es público, así que la
salida completa de cada batería va a un fichero de RUNNER_TEMP, que nunca sale
del runner, y al log solo pasa lo que supera el filtro.

Artefactos (plan C7 + SBOM v2.2, §1.2), lista cerrada que vigila
verificar_ci.py: junit-<job> en los 19 jobs que publican con
publicar_y_comprobar (las 16 baterías, funcionales, pip_audit y npm_audit),
sbom en escaneos y cobertura en unitarios. Invariante: el artefacto lleva exactamente lo que publicó
este script, filtrado por sus detectores, sin el enmascarado del runner de
GitHub, que no se aplica a los artefactos. El junit y el resumen del paso
llevan las líneas que este script imprimió en el log; el runner enmascara
después el log y el resumen con sus MaskHints (regex de GitHub que no es
pública: [S]), pero no el junit. Límite declarado: un junit puede llevar texto
que en el log público sale como "***". Caso observado (hecho): en el run
50305593292 (PR #8), el log de unitarios enmascaró "Bearer y" en la línea del
mutante 63 ("Bearer y cookie a la vez se aceptan"), que el junit lleva entera;
es un literal público del repositorio, sin fuga. Causa (las MaskHints del
runner) no confirmada. EXCEPCIÓN ESCRITA a "solo sale lo que ya estaba en el
log público" (plan C7 v2, §5): el SBOM no es un log y sale entero, pero solo
los seis ficheros de SBOM_PUBLICABLES, saneados por listas cerradas
(sbom_publicable) y todo o nada. SEGUNDA EXCEPCIÓN, por lo mismo: el XML de
cobertura de unitarios (publicar_cobertura) sale entero, con sus líneas
pasadas por los dos detectores; solo lleva rutas de app/, números de línea y si
se ejecutaron, y el código ya es público. Ningún workflow descarga artefactos.

Subórdenes:
    bateria <nombre>    una de las 16 baterías de tests/security
    funcionales         tests/funcionales/lanzar.py
    ruff                ruff en su imagen fijada, sin red
    vitest              las pruebas unitarias de la SPA, sin red
    c5                  C5: los modos de los COPY del contexto en las imágenes
                        de la API y del proxy, con su control temporal
    auditoria pip|npm   tests/security/auditar_dependencias.py: pip-audit o
                        npm audit (C5 de dependencias, commit 1), con la
                        salida a un fichero y el log filtrado, como una
                        batería, en modo hostil y sin pila ni secretos
    diagnostico         solo las precondiciones del runner
    comprobar <fichero> <codigo> [--vitest]
                        el comprobador de resultado sobre una salida guardada
    autoprueba          los casos del filtro, los detectores, los
                        comprobadores (también el stat de C5), el precontrol
                        y C1, sin Docker ni red

Orden de una suborden con pila (plan del CI, v6 §3 y v7 §3):
    1. comprueba que corre en la VM efímera de GitHub (protege contra un
       despiste en el PC; no es una frontera, se puede falsificar);
    2. diagnóstico y precondiciones, antes de tocar nada;
    3. modo hostil: os.umask(0o077) y el checkout sin permisos para grupo ni
       otros, con un precontrol literal (si no cuadra: PARADA precontrol, que
       es SIN CONCLUSION). Así un modo que solo funciona con umask 022 se ve
       como fallo y no queda oculto por el entorno;
    4. secrets/ solo puede contener sus dos ficheros versionados (.gitkeep y
       README.md), normales y sin cambios respecto a HEAD: cualquier otra
       entrada es PARADA (en el PC siempre hay secretos, así que en el PC la
       suborden siempre para);
    5. scripts/generar_secretos.py, lanzado por esta misma suborden;
    6. los valores de secrets/*.txt se leen solo para el detector exacto y
       nunca se imprimen (excepción acotada de CLAUDE.md);
    7. la batería, con su salida a un fichero y el log filtrado.

Filtro del log (lista blanca de prefijos exactos): PASA, FALLA,
SIN CONCLUSION, PARADA, RESULTADO GLOBAL, MEDIDA y las cabeceras de sección
"=== " (con la hora UTC, para medir la duración de cada sección). De ERROR
INESPERADO solo pasa la cabecera, nunca la traza. Las líneas sangradas
(detalles, salidas de órdenes) no pasan nunca. Sobre lo que pasa actúan dos
detectores: el exacto (los secretos efímeros del runner en claro, en hex y en
base64) y el de forma (otpauth://, secret=, token_invitacion=, -----BEGIN,
base64url de 43 o más, base32 de 32 o más y hex de 64 fuera de sha256:). Una
línea MEDIDA (plan v3.1, §3.1, C2a) pasa por los dos detectores y además
tiene forma cerrada: la línea entera es "MEDIDA <nombre>" seguido de uno o
más " <clave>=<número>", con el nombre de NOMBRES_MEDIDA, cada clave de
CLAVES_MEDIDA y el número decimal con signo opcional, de hasta 7 cifras
enteras y 3 decimales. Límite declarado: un secreto numérico corto (un TOTP
de 6 cifras, por ejemplo) tiene esa forma y pasaría si una batería lo
publicara en una MEDIDA; solo lo pararía el detector exacto, y solo si es un
secreto del runner. Si salta cualquiera de
las tres comprobaciones, no se publica ninguna línea de la batería, solo
"SIN CONCLUSION filtro: posible secreto en la salida de <nombre>
(<detector>: <motivo>, linea <n>)", y el job sale en rojo. detector es exacto
o forma (también para una MEDIDA fuera de su forma cerrada), motivo es uno
del conjunto cerrado MOTIVOS_FILTRO (o "fuera del conjunto") y n el índice
entre las líneas publicables: nunca texto de la línea. No es una garantía
contra todo formato de secreto: los secretos que nacen durante la prueba solo
los cubre la regla de forma.
"""

import base64
import contextlib
import datetime
import hashlib
import importlib.util
import io
import itertools
import json
import math
import os
import pathlib
import re
import secrets
import stat
import statistics
import subprocess
import sys
import tempfile

RAIZ = pathlib.Path(__file__).resolve().parent.parent.parent

BATERIAS = ("arranque", "copias", "denuncia", "despliegue", "escaneos", "esqueleto", "esquema", "externo",
            "inyeccion", "login_externo", "personal", "registro", "sesion", "spa", "unitarios", "web")
# Las que importan cryptography en el anfitrión (verificar_spa.py y
# tests/funcionales/lanzar.py): se ejecutan con un venv instalado con hashes.
CON_VENV = ("spa", "funcionales")

# Filtro: prefijos exactos de la lista blanca. "MEDIDA " entra por la misma
# lista (y así K5 de verificar_ci.py también vigila lo que llega a esas
# líneas), pero publicar_bateria solo la deja salir con su forma cerrada.
# "PENDIENTE " y "PENDIENTES (" (plan C5.4 v2.1): sin ellos, una menor de
# postgres a la espera de sus 14 días era invisible en el log público. Son
# seguras sin forma cerrada: pendiente() solo lleva versiones con la forma
# 18.N (ya validadas) y fechas, y el resumen solo una cuenta; además pasan
# por los dos detectores, como toda línea publicada. "PENDIENTES (" y no
# "PENDIENTES": las líneas sangradas del resumen repiten los textos y no
# empiezan por ningún prefijo, así que siguen sin publicarse.
PREFIJOS_PUBLICABLES = ("PASA  ", "FALLA ", "SIN CONCLUSION", "PARADA: ", "RESULTADO GLOBAL: ", "MEDIDA ",
                        "PENDIENTE ", "PENDIENTES (")
CABECERA_SECCION = "=== "
# Forma cerrada de las líneas MEDIDA (plan v3.1, §3.1, S3). Por qué cerrada:
# una MEDIDA lleva números de tiempo al log público, y un prefijo libre sería
# una vía para publicar cualquier texto (una salida de orden, un token) con
# solo empezar por "MEDIDA ". Con nombres y claves de listas literales y
# valores que solo pueden ser números decimales acotados, no cabe texto
# libre. Los detectores siguen actuando por si un número coincidiera con un
# secreto del runner (el exacto). Límite declarado: un secreto numérico corto
# (un código TOTP de 6 cifras, por ejemplo) tiene la forma de un número y
# pasaría la forma cerrada si una batería lo publicara; ni la forma ni el
# detector de forma lo distinguen de un tiempo, solo el exacto si es un
# secreto del runner. Por eso las baterías solo publican MEDIDA con
# publicar_medida y valores calculados de tiempos y recuentos.
# Listas escritas a mano: cada nombre y cada clave que publica una batería
# tiene que estar aquí, o su línea sale como la del filtro (y verificar_ci.py
# lo comprueba antes, por AST, en cada llamada a publicar_medida).
PREFIJO_MEDIDA = "MEDIDA "
NOMBRES_MEDIDA = (
    # verificar_registro.py, d) tiempos: cada camino y las diferencias.
    "registro_d_inexistente", "registro_d_cuenta", "registro_d_nuevo", "registro_d_sin_bd",
    "registro_d_verificacion", "registro_d_diferencias",
    # Brazo de diagnóstico (C2a, condición C de QA): el 422 enviado en dos
    # partes con CONTROL_TIEMPO_MS entre las cabeceras y el cuerpo.
    "registro_d_espera", "registro_d_espera_validez",
    # Diferencias pareadas por bloque (condición B de QA).
    "registro_d_par_inexistente_sin_bd", "registro_d_par_cuenta_sin_bd", "registro_d_par_nuevo_sin_bd",
    "registro_d_par_inexistente_cuenta", "registro_d_par_inexistente_nuevo", "registro_d_par_cuenta_nuevo",
    "registro_d_par_verificacion_sin_bd", "registro_d_par_espera_sin_bd",
    # Peticiones de la batería a la regla registro del limitador, y su límite.
    "registro_cupo",
    # verificar_personal.py, d) tiempos: cada camino y las diferencias.
    "personal_d_inexistente", "personal_d_erronea", "personal_d_en_espera", "personal_d_sin_hash",
    "personal_d_inexistente_2", "personal_d_diferencias",
    "personal_d_par_inexistente_erronea", "personal_d_par_inexistente_sin_hash",
    "personal_d_par_inexistente_2_en_espera",
    # verificar_personal.py, n) mamparo: los ms de los ocupantes y de las pruebas.
    "personal_n_ocupantes", "personal_n_pruebas",
    # verificar_registro.py, C2b (plan diez v3.2, §3.3, y v3.3, §3.3): la
    # semilla del orden de P2, la parada, TCP_NODELAY, la anchura de cada IC
    # del 99 % y P1 (los tres caminos con PostgreSQL en pausa y el fin).
    "registro_d_semilla", "registro_d_parada", "registro_d_nodelay", "registro_d_anchura", "registro_p_sin_bd",
    # verificar_personal.py, C2c (plan diez v3.3, §4.2, y v3.4, §4.4): los
    # hechos del orden de n) en el reloj del cliente y la vigilancia continua.
    "personal_n_orden", "personal_n_vigilancia",
)
CLAVES_MEDIDA = (
    "mediana", "riq", "n", "ic_inf", "ic_sup",
    "peticiones", "limite", "respuestas_422", "excluidas",
    "inexistente_sin_bd", "cuenta_sin_bd", "nuevo_sin_bd", "verificacion_sin_bd",
    "inexistente_cuenta", "inexistente_nuevo", "cuenta_nuevo",
    "inexistente_sin_hash", "inexistente_erronea", "inexistente_2_en_espera",
    "ocupante_1", "ocupante_2", "ocupante_3", "ocupante_4",
    "prueba_1", "prueba_2", "prueba_3", "prueba_4",
    "semilla", "muestras", "mirada", "conexiones", "activas", "control", "inexistente", "cuenta", "nuevo", "fin_s",
    # C2c: n) de personal (hechos del orden, vigilancia, ms desde el primer
    # envío y distancia de 3 y 4 al 503 de 1 y 2).
    "hecho_1_ms", "orden_ms", "tardio_ms", "temprano_ms", "latencia_ms", "maximo", "hueco_us",
    "desde_t0_1", "desde_t0_2", "desde_t0_3", "desde_t0_4", "distancia_3", "distancia_4",
)
# Decimal con signo opcional, acotado a lo que de verdad se publica (S1 de
# seguridad): hasta 7 cifras enteras y hasta 3 decimales. Caben los ms con 3
# decimales (hasta casi 10 000 s), n y los recuentos de peticiones, y la
# semilla de C2b (secrets.randbelow(10**7), como mucho 7 cifras). Ni
# exponente, ni nan, ni inf, ni ".5". La cota quita sitio a un valor largo con
# forma de secreto aunque sea solo de cifras.
NUMERO_MEDIDA = r"[+-]?[0-9]{1,7}(?:\.[0-9]{1,3})?"
PATRON_MEDIDA = re.compile(
    "MEDIDA (?:" + "|".join(re.escape(nombre) for nombre in NOMBRES_MEDIDA) + ")"
    + "(?: (?:" + "|".join(re.escape(clave) for clave in CLAVES_MEDIDA) + ")=" + NUMERO_MEDIDA + ")+")
CABECERA_ERROR = "ERROR INESPERADO:"
# La línea fija del filtro. "linea {n}" es el índice entre las líneas
# publicables y cuenta desde 0 (el enumerate de publicar_bateria): la primera
# línea publicable es la linea 0.
LINEA_FILTRO ="SIN CONCLUSION filtro: posible secreto en la salida de {nombre} ({detector}: {motivo}, linea {n})"

# Detector de forma.
SUBCADENAS_SECRETO = ("otpauth://", "secret=", "token_invitacion=", "-----BEGIN")
PATRON_URLSAFE = re.compile(r"[A-Za-z0-9_-]{43,}")
PATRON_HEX = re.compile(r"[0-9a-fA-F]{64,}")
PATRON_BASE32 = re.compile(r"[A-Z2-7]{32,}")
PATRON_DIGEST = re.compile(r"[0-9a-f]{64}")
PREFIJO_DIGEST = "sha256:"
# Diagnóstico sin fuga (plan de la oleada 1, §4): la línea del filtro dice qué
# detector saltó, con un motivo de este conjunto cerrado (las 4 subcadenas y
# los 3 literales de detector_forma, escritos a mano) y el índice de la línea.
# Cualquier otro motivo se publica como MOTIVO_FUERA: así un motivo que lleve
# texto de la línea (un cambio en detector_forma) nunca llega al log. El
# detector exacto no tiene motivo propio y sale siempre como MOTIVO_FUERA: su
# valor es un secreto del runner y no se dice nada de él. El último motivo es
# el de una MEDIDA fuera de su forma cerrada (C2a): dice qué comprobación
# saltó y nada de la línea.
MOTIVOS_FILTRO = ("otpauth://", "secret=", "token_invitacion=", "-----BEGIN", "hex de 64 fuera de sha256:",
                  "base64url de 43 o mas", "base32 de 32 o mas", "MEDIDA fuera de la forma cerrada")
MOTIVO_FUERA = "fuera del conjunto"
MOTIVO_MEDIDA = "MEDIDA fuera de la forma cerrada"

# Resultado de una batería: código 0 y esta última línea, exacta.
ULTIMA_LINEA_OK = b"RESULTADO GLOBAL: OK"

# Vitest (S3, sin verificar): el literal se fija con el run de lectura R0.
RESUMEN_VITEST = "Tests  102 passed (102)"
# Para fijar el literal S3 en R0 se publica cada línea de resumen ("Tests ...")
# que solo tenga letras, cifras, espacios, barras y paréntesis y que además
# pase el detector de forma.
PATRON_RESUMEN_VITEST = re.compile(r"[A-Za-z0-9 ()|]+")
ORDEN_VITEST = "npx ng test --watch=false --reporters=verbose"
IMAGEN_VITEST = "canario_ci_vitest"

# ruff: la imagen y la orden de docs/pruebas.md, con la salida en formato
# concise para leer el código de cada hallazgo línea a línea.
IMAGEN_RUFF = ("ghcr.io/astral-sh/ruff:0.16.9"
               "@sha256:fd4a00e8f586c07495822a1c93702737b9a98d826b76d460caa514df7794f259")
FICHERO_F401 = "tests/unit/test_cripto.py"
PATRON_F401 = re.compile(r"tests/unit/test_cripto\.py:[0-9]+:[0-9]+: F401 ")
# Códigos de los hallazgos (plan de la oleada 1, §4): de cada línea concise
# (<ruta>:<fila>:<columna>: <código> ...) solo se publica el código y la
# cuenta, nunca la ruta ni el texto. Un código que no casa con la forma de los
# de ruff se publica como FORMA_DESCONOCIDA_RUFF.
PATRON_HALLAZGO_RUFF = re.compile(r"([^\s:][^:]*):([0-9]+):([0-9]+): (\S+)")
PATRON_CODIGO_RUFF = re.compile(r"[A-Z]{1,4}[0-9]{3,4}")
FORMA_DESCONOCIDA_RUFF = "hallazgo con forma desconocida"

# Modo hostil y precontrol (v6 §3): literales, no derivados de lo medido.
ESPERADO_PRECONTROL = {"umask": "0077", "checkout": "700", "app/cripto.py": "600", "fichero_nuevo": "600"}

# C1 (v7 §3, S2): la línea obligatoria y la de la rama de Windows, que en el
# runner no puede aparecer.
PATRON_LINEA_C1 = re.compile(r"C1: ([0-9]+) entradas comprobadas")
LINEA_C1_WINDOWS = "C1: Windows, los modos los fija Docker Desktop (sin comprobar)"
# Auditoría de dependencias (C5, commit 1): una suborden por lenguaje, que
# lanza tests/security/auditar_dependencias.py con ese modo. Monta lo que
# audita en contenedores de nobody, así que también exige la línea C1.
MODOS_AUDITORIA = ("pip", "npm")
OBLIGADOS_C1 = (*BATERIAS, "funcionales", "ruff", *(f"auditoria {modo}" for modo in MODOS_AUDITORIA))

# C8a (v7 §3, W1): marcador literal por batería del motivo de permisos. Se
# fijan con la lectura de la rama de C8a, con la batería ya verde con C1; hasta
# entonces no hay ninguno. Un marcador no lleva nunca un secreto. En C8a cada
# llamada a fijar_modos se desactiva con la misma transformación que el
# mutante "menos" de verificar_ci.py (pass  # delante y el resto comentado),
# y el marcador tiene que salir de un fallo de LECTURA (un uid del contenedor
# que no puede leer lo montado), no de otra causa (plan v8, enmienda E).
MARCADORES_C8A = {}

# C5 (plan de la oleada 1b, §2): tras cada COPY del contexto de las dos
# imágenes va un RUN, como root y antes de USER, con esta orden sobre su
# destino (DESTINO), así que en la imagen los ficheros son 644 y los
# directorios 755, de root, sea cual sea el modo con que llegue el contexto
# (600 y 700 en el modo hostil del runner, 755 en Windows). Si el modo del
# anfitrión pasara a la imagen, el usuario sin privilegios de la API (10001) o
# de Caddy (10002) no podría leer un 600 de root y la pila no arrancaría. Sin
# X: con COPY --chmod=a=r,u+w,a+X, un fichero en 755 salió 755 en el run 2.
# verificar_ci.py exige que esta orden sea la misma de los Dockerfile.
# Literales escritos a mano, nunca derivados de lo medido.
ORDEN_CHMOD_C5 = "find DESTINO -type d -exec chmod 0755 {} + && find DESTINO -type f -exec chmod 0644 {} +"
UID_C5 = "0"
ESPERADO_C5 = {
    "api": (("755", "/srv/app"), ("755", "/srv/app/plantillas"), ("644", "/srv/app/principal.py"),
            ("644", "/srv/app/plantillas/base.html")),
    # Límite declarado (Q3): estatico/ no tiene subdirectorios, así que este
    # literal no discrimina los directorios del proxy (/srv/estatico lo crea el
    # builder). Eso lo prueban el control temporal y plantillas en la API.
    "proxy": (("644", "/etc/caddy/Caddyfile"), ("644", "/etc/caddy/comun.caddy"), ("755", "/srv/estatico"),
              ("644", "/srv/estatico/canario.css")),
}
IMAGENES_C5 = {"api": "canario_ci_c5_api", "proxy": "canario_ci_c5_proxy"}
# Control temporal de C5 (S1 y Q2): un Dockerfile propio, con el contexto en
# modo hostil, sobre cada una de las dos bases finales (la de la API trae el
# stat y el find de coreutils y findutils; la del proxy, los de busybox). Un
# fichero en 600 y otro en 755 (el caso de Windows) tienen que salir 644, un
# subdirectorio en 700 tiene que salir 755 (el directorio destino lo crea el
# builder y no discrimina: por eso se mira un subdirectorio del origen) y el
# fichero en 600 de ese subdirectorio, 644. Si falla, C5 es SIN CONCLUSION,
# nunca PASA. verificar_ci.py exige que cada base sea el FROM de la última
# etapa de su Dockerfile.
BASES_CONTROL_C5 = {
    "api": "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016",
    "proxy": "caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0",
}
IMAGEN_CONTROL_C5 = "canario_ci_c5_control"
ESPERADO_CONTROL_C5 = (("644", "/c/f600"), ("644", "/c/f755"), ("755", "/c/sub"), ("644", "/c/sub/g"))

# Precondiciones del diagnóstico.
PUERTOS_PILA = ("8443", "8444", "8445")
PREFIJO_SUBREDES = "10.88."

# C7 (plan C7 + SBOM v2.2, §1.2): el junit de cada job. Un testcase por línea
# de resultado ya publicada: PASA es éxito; FALLA, failure; SIN CONCLUSION y
# PARADA, error, nunca éxito (un SIN CONCLUSION leído como verde ocultaría
# que la prueba no concluyó). Las demás líneas publicadas (cabeceras, MEDIDA,
# PENDIENTE, RESULTADO GLOBAL) no son pruebas y no entran.
TIPOS_JUNIT = (("PASA  ", None, "PASA"), ("FALLA ", "failure", "FALLA"),
               ("SIN CONCLUSION", "error", "SIN CONCLUSION"), ("PARADA: ", "error", "PARADA"))
# Lo que XML 1.0 no admite (su producción Char): los caracteres de control
# salvo tabulador, salto y retorno, U+FFFE, U+FFFF y los suplentes sueltos. Se
# quitan antes de escapar: con ellos el fichero no sería XML y el informe se
# perdería sin que nadie lo viera. En el camino real no llegan (imprimible()
# cambia los de control por "?"), pero junit_de no depende de eso.
PATRON_NO_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")

# SBOM (plan C7 + SBOM v2.2, §1.2 y §1.3): los SBOM que deja
# verificar_escaneos.py h) en DIR_SBOM_ESCANEOS se publican como el artefacto
# sbom, saneados. DIR_SBOM_ESCANEOS es copia literal de DIR_SBOM de
# verificar_escaneos.py y SBOM_PUBLICABLES, de IMAGENES más "spa":
# verificar_ci.py compara las dos por AST.
SBOM_PUBLICABLES = ("api", "caddy", "postgres", "redis", "mailpit", "spa")
DIR_SBOM_ESCANEOS = pathlib.Path(tempfile.gettempdir()) / "canario_sbom"
BOM_UTF8 = b"\xef\xbb\xbf"
PATRON_IMAGEID = re.compile(r"sha256:[0-9a-f]{64}")
PROPIEDAD_IMAGEID = "aquasecurity:trivy:ImageID"
# Listas cerradas de un SBOM de imagen, escritas a mano desde los cinco SBOM
# reales del 17/12/2026 (Trivy 0.74.0, CycloneDX 1.7, 437 componentes). Por
# qué cerradas: el SBOM no es un log y sale entero, así que cada clave y cada
# propiedad que puede salir está decidida aquí; una nueva (otra versión de
# Trivy, una etiqueta nueva en una imagen) es SIN CONCLUSION y se revisa
# antes de publicarla, nunca sale sola. Las de primer nivel, metadata,
# componente, dependencia y propiedades son las del plan (§1.3); las de los
# objetos anidados (herramientas, proveedor, hashes y licencias), las únicas
# que aparecen en esos SBOM.
LISTAS_SBOM_IMAGENES = {
    "raiz": ("$schema", "bomFormat", "components", "dependencies", "metadata", "serialNumber", "specVersion",
             "version", "vulnerabilities"),
    "metadata": ("component", "timestamp", "tools"),
    "herramientas": ("components",),
    "herramienta": ("type", "manufacturer", "group", "name", "version"),
    "componente": ("bom-ref", "type", "name", "properties", "version", "purl", "licenses", "supplier", "hashes"),
    "nombre": ("name",),
    "hash": ("alg", "content"),
    "licencia": ("expression", "license"),
    "licencia_id": ("id", "name"),
    "propiedad": ("name", "value"),
    "dependencia": ("ref", "dependsOn"),
    "propiedades": tuple("aquasecurity:trivy:" + nombre for nombre in (
        "Class", "DiffID", "FilePath", "ImageID", "LayerDiffID", "LayerDigest", "PkgID", "PkgType", "Reference",
        "RepoTag", "SchemaVersion", "Size", "SrcEpoch", "SrcName", "SrcRelease", "SrcVersion", "Type",
        "Labels:com.docker.compose.project", "Labels:com.docker.compose.service",
        "Labels:com.docker.compose.version", "Labels:org.opencontainers.image.description",
        "Labels:org.opencontainers.image.documentation", "Labels:org.opencontainers.image.licenses",
        "Labels:org.opencontainers.image.source", "Labels:org.opencontainers.image.title",
        "Labels:org.opencontainers.image.url", "Labels:org.opencontainers.image.vendor",
        "Labels:org.opencontainers.image.version")),
}
# Listas cerradas del SBOM de la SPA (trivy fs sobre spa/package-lock.json,
# verificar_escaneos.py h), escritas a mano desde el spa.cdx.json real del
# paso 0 (18/12/2026, Trivy 0.74.0, 412 componentes): exactamente las claves y
# las propiedades que aparecen en él. Es más estrecha que la de las imágenes:
# sin supplier, hashes, FilePath ni Labels, con group (el scope de npm, que
# las imágenes no llevan) y la licencia solo por id. Una clave o una
# propiedad nueva da SIN CONCLUSION y se revisa antes de publicarla.
LISTAS_SBOM_SPA = {
    "raiz": ("$schema", "bomFormat", "components", "dependencies", "metadata", "serialNumber", "specVersion",
             "version", "vulnerabilities"),
    "metadata": ("component", "timestamp", "tools"),
    "herramientas": ("components",),
    "herramienta": ("type", "manufacturer", "group", "name", "version"),
    "componente": ("bom-ref", "type", "group", "name", "version", "licenses", "purl", "properties"),
    "nombre": ("name",),
    "hash": (),
    "licencia": ("expression", "license"),
    "licencia_id": ("id",),
    "propiedad": ("name", "value"),
    "dependencia": ("ref", "dependsOn"),
    "propiedades": ("aquasecurity:trivy:Class", "aquasecurity:trivy:PkgID", "aquasecurity:trivy:PkgType",
                    "aquasecurity:trivy:SchemaVersion", "aquasecurity:trivy:Type"),
}
# Por SBOM: la clase que sale en su línea, si lleva ImageID (las imágenes sí;
# el lock de la SPA no tiene imagen) y sus listas cerradas.
CONFIG_SBOM = {
    "api": ("produccion", True, LISTAS_SBOM_IMAGENES),
    "caddy": ("produccion", True, LISTAS_SBOM_IMAGENES),
    "postgres": ("produccion", True, LISTAS_SBOM_IMAGENES),
    "redis": ("produccion", True, LISTAS_SBOM_IMAGENES),
    "mailpit": ("desarrollo", True, LISTAS_SBOM_IMAGENES),
    "spa": ("spa", False, LISTAS_SBOM_SPA),
}
# Las listas cerradas controlan claves, no valores. metadata.component.name
# es el único valor que dice de dónde salió el SBOM, y una ruta del anfitrión
# ahí (C:/Users/...) lo sacaría al artefacto: se fija con un literal por SBOM,
# escrito a mano desde los seis SBOM reales (Trivy lo nombra por la ruta que
# escanea dentro del contenedor).
NOMBRE_METADATA_SBOM = {"api": "/img/api.tar", "caddy": "/img/caddy.tar", "postgres": "/img/postgres.tar",
                        "redis": "/img/redis.tar", "mailpit": "/img/mailpit.tar", "spa": "/lock"}
# Motivos de rechazo de un SBOM, conjunto cerrado: la línea SIN CONCLUSION
# sbom solo lleva uno de estos (o MOTIVO_FUERA), nunca texto del SBOM.
MOTIVOS_SBOM = ("no existe", "BOM delante", "UTF-8 invalido", "JSON invalido", "clave duplicada",
                "valor de un tipo no admitido", "clave de primer nivel fuera de la lista",
                "bomFormat distinto de CycloneDX", "vulnerabilities no vacia",
                "estructura fuera de las listas cerradas", "propiedad fuera de la lista",
                "ImageID ausente, repetido o con otra forma", "metadata.component.name distinto del literal",
                "subcadena de secreto", "secreto exacto")

# Cobertura de las pruebas unitarias: el informe que deja
# verificar_unitarios.py b2), que se publica como el artefacto cobertura.
# Copia literal de COBERTURA_XML de esa batería; verificar_ci.py compara las
# dos por AST.
ORIGEN_COBERTURA = pathlib.Path(tempfile.gettempdir()) / "canario_cobertura.xml"
# El comienzo del XML: el prólogo (XML 1.0 y, si declara codificación, UTF-8,
# porque con otra un lector vería un texto distinto del que miran los
# detectores) y, justo detrás, la raíz <coverage.
PATRON_COBERTURA = re.compile(r'<\?xml version="1\.0"(?: encoding="(?:UTF|utf)-8")? ?\?>\s*<coverage[\s>]')


class Parada(Exception):
    pass


def p(texto=""):
    # Un salto de línea o un retorno de carro dentro de texto no puede crear
    # otra línea en el log: el filtro del CI publica línea a línea (K5c).
    texto = texto.replace("\r", "\\r").replace("\n", "\\n")
    print(texto, flush=True)


def ejecutar(args, cwd=None, timeout=600):
    """Orden con argumentos en lista, sin shell. Devuelve (código, salida)."""
    r = subprocess.run(args, cwd=cwd, capture_output=True, timeout=timeout, check=False)
    return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace")


def hora_utc():
    return datetime.datetime.now(datetime.UTC).strftime("%H:%M:%S")


# ---------------------------------------------------------------------------
# Filtro y detectores
# ---------------------------------------------------------------------------

def imprimible(linea):
    """Sin caracteres de control: un ESC o un retorno de carro en el log
    podrían disfrazar una línea."""
    return "".join("?" if (ord(c) < 32 or ord(c) == 127) else c for c in linea)


def filtrar(datos, marcas=None):
    """Las líneas de la salida completa que pasan la lista blanca, ya
    publicables. marcas: {índice de línea: hora UTC} de las cabeceras."""
    marcas = marcas or {}
    publicables = []
    for indice, cruda in enumerate(datos.split(b"\n")):
        linea = cruda.decode("utf-8", "replace")
        linea = linea.removesuffix("\r")
        if linea.startswith(CABECERA_SECCION):
            hora = marcas.get(indice)
            publicables.append(imprimible(linea) + (f" [UTC {hora}]" if hora else ""))
        elif linea.startswith(PREFIJOS_PUBLICABLES):
            publicables.append(imprimible(linea))
        elif linea.rstrip() == CABECERA_ERROR:
            # Solo la cabecera: la traza va en las líneas siguientes y puede
            # llevar valores locales o salidas de órdenes.
            publicables.append(CABECERA_ERROR)
    return publicables


def formas_de(valor):
    """Las formas en que un secreto puede salir en una línea: en claro, en
    hex y en base64 (estándar y urlsafe, con y sin relleno). Si el valor es
    hex, también el base64 de sus bytes."""
    formas = set()
    if len(valor) < 8:
        return formas
    crudo = valor.encode("utf-8")
    candidatos = [crudo]
    if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", valor):
        candidatos.append(bytes.fromhex(valor))
    formas.add(valor)
    formas.add(crudo.hex())
    formas.add(crudo.hex().upper())
    for bloque in candidatos:
        for codificado in (base64.b64encode(bloque), base64.urlsafe_b64encode(bloque)):
            texto = codificado.decode("ascii")
            formas.add(texto)
            formas.add(texto.rstrip("="))
    return formas


def leer_secretos(directorio):
    """Lee los valores de <directorio>/*.txt para el detector exacto. Nunca
    imprime ni devuelve un valor suelto, solo el conjunto de sus formas."""
    formas = set()
    for ruta in sorted(pathlib.Path(directorio).glob("*.txt")):
        if ruta.is_symlink() or not ruta.is_file():
            raise Parada(f"secrets/{ruta.name} no es un fichero normal")
        formas |= formas_de(ruta.read_bytes().decode("utf-8", "replace").strip())
    if not formas:
        raise Parada("el detector exacto no tiene ningun valor: secrets/*.txt vacio")
    return frozenset(formas)


def detector_exacto(linea, formas):
    return any(forma in linea for forma in formas)


def _tras_digest(linea, inicio, texto):
    """Un hex de 64 justo detrás de "sha256:" es un digest, no un secreto."""
    return linea[max(0, inicio - len(PREFIJO_DIGEST)):inicio] == PREFIJO_DIGEST and PATRON_DIGEST.fullmatch(texto)


def detector_forma(linea):
    """Devuelve el motivo si la línea tiene forma de secreto, o None."""
    for subcadena in SUBCADENAS_SECRETO:
        if subcadena in linea:
            return subcadena
    for m in PATRON_HEX.finditer(linea):
        if not _tras_digest(linea, m.start(), m.group()):
            return "hex de 64 fuera de sha256:"
    for m in PATRON_URLSAFE.finditer(linea):
        if not _tras_digest(linea, m.start(), m.group()):
            return "base64url de 43 o mas"
    if PATRON_BASE32.search(linea):
        return "base32 de 32 o mas"
    return None


def linea_filtro(nombre, detector, motivo, indice):
    """La línea fija del filtro. Guarda: un motivo que no es del conjunto
    cerrado se publica como MOTIVO_FUERA, nunca tal cual."""
    publicable = motivo if motivo in MOTIVOS_FILTRO else MOTIVO_FUERA
    return LINEA_FILTRO.format(nombre=nombre, detector=detector, motivo=publicable, n=indice)


# ---------------------------------------------------------------------------
# Funciones MEDIDA de las baterías (C2a). Esta es la copia de referencia: la
# prueba la autoprueba de este fichero (sin Docker) y verificar_ci.py exige
# que la copia de cada batería sea igual por AST. Las baterías no pueden
# importarla (corren con -I y solo usan la biblioteca estándar), por eso se
# copia y se vigila la copia en vez de compartir un módulo.
# ---------------------------------------------------------------------------

def publicar_medida(nombre, valores):
    """Una línea MEDIDA (plan v3.1, §3.1, C2a) con los datos de tiempo que
    solo iban en líneas sangradas. El filtro solo la publica con su forma
    cerrada: nombre y cada clave de NOMBRES_MEDIDA y CLAVES_MEDIDA, y cada
    valor un número (enteros tal cual, reales con 3 decimales). Un valor que
    falta (None) o no es finito (inf, nan) se salta (S2 de seguridad): con él
    la línea no casaría con la forma y el filtro taparía la batería entera.
    La clave saltada se anota en una línea sangrada, que no se publica, para
    que no pase en silencio. Sin ningún par no hay línea MEDIDA: la forma
    exige al menos uno. No decide nada: ningún oráculo la lee."""
    pares = []
    for clave, valor in valores.items():
        if valor is None:
            p(f"   MEDIDA {nombre}: sin {clave} (sin valor)")
        elif isinstance(valor, float) and not math.isfinite(valor):
            p(f"   MEDIDA {nombre}: sin {clave} (valor no finito)")
        elif isinstance(valor, int):
            pares.append(f"{clave}={valor}")
        else:
            pares.append(f"{clave}={valor:.3f}")
    if pares:
        p(f"MEDIDA {nombre} " + " ".join(pares))


def resumen_muestras(muestras):
    """Mediana, rango intercuartílico y n de unas muestras en ms. Cuartiles
    de statistics.quantiles con method="inclusive" y riq = Q3 - Q1. La
    mediana necesita una muestra y el rango dos: sin ellas, el valor es None
    y publicar_medida lo anota sin publicarlo."""
    resumen = {"mediana": None, "riq": None, "n": len(muestras)}
    if muestras:
        resumen["mediana"] = statistics.median(muestras)
    if len(muestras) >= 2:
        cuartiles = statistics.quantiles(muestras, n=4, method="inclusive")
        resumen["riq"] = cuartiles[2] - cuartiles[0]
    return resumen


def intervalo_mediana(muestras):
    """Intervalo de confianza de la mediana, al 95 % o más, por estadísticos
    de orden y sin supuesto de distribución (binomial): con las muestras
    ordenadas x(1) <= ... <= x(n), es [x(k), x(n-k+1)] con el k mayor tal que
    P(B <= k-1) <= 0,025, B ~ Binomial(n, 1/2). La cuenta es exacta, en
    enteros: P(B <= i) <= 1/40 equivale a 40 * suma(comb(n, j), j <= i) <=
    2**n. Con menos de 6 muestras no existe (P(B <= 0) = 1/2**n pasa de
    0,025) y devuelve None. Supone muestras independientes."""
    ordenadas = sorted(muestras)
    n = len(ordenadas)
    k = 0
    acumulada = 0
    for i in range(n + 1):
        acumulada += math.comb(n, i)
        if acumulada * 40 > 2 ** n:
            break
        k = i + 1
    if k == 0:
        return None
    return ordenadas[k - 1], ordenadas[n - k]


def resumen_pareado(diferencias):
    """Resumen de unas diferencias pareadas (condición B de QA): el de
    resumen_muestras y los dos extremos del intervalo de la mediana (None si
    no hay muestras suficientes)."""
    resumen = resumen_muestras(diferencias)
    intervalo = intervalo_mediana(diferencias)
    resumen["ic_inf"] = intervalo[0] if intervalo else None
    resumen["ic_sup"] = intervalo[1] if intervalo else None
    return resumen


def intervalo_mediana_99(muestras):
    """Intervalo de confianza de la mediana al 99 % o más (plan diez v3.2,
    §1.1, C2b): la misma cuenta que intervalo_mediana, con 1/200 en lugar de
    1/40. Con las muestras ordenadas, [x(k), x(n-k+1)] con el k mayor tal que
    200 * suma(comb(n, j), j <= k-1) <= 2**n. Con menos de 8 muestras no
    existe y devuelve None. Supone muestras independientes."""
    ordenadas = sorted(muestras)
    n = len(ordenadas)
    k = 0
    acumulada = 0
    for i in range(n + 1):
        acumulada += math.comb(n, i)
        if acumulada * 200 > 2 ** n:
            break
        k = i + 1
    if k == 0:
        return None
    return ordenadas[k - 1], ordenadas[n - k]


def resumen_pareado_99(diferencias):
    """Como resumen_pareado, con el intervalo de la mediana al 99 % (plan
    diez v3.2, P7: las MEDIDA registro_d_par_* publican el intervalo que
    decide, con el mismo nombre)."""
    resumen = resumen_muestras(diferencias)
    intervalo = intervalo_mediana_99(diferencias)
    resumen["ic_inf"] = intervalo[0] if intervalo else None
    resumen["ic_sup"] = intervalo[1] if intervalo else None
    return resumen


# ---------------------------------------------------------------------------
# Veredictos de registro d) y P1 (plan diez v3.3, §1.1 y §3.7; v3.4, §3.2 y
# §3.3; v3.6, §1). Copia de referencia, como las funciones MEDIDA: la prueba
# la autoprueba de este fichero y verificar_ci.py exige que la copia de
# verificar_registro.py sea igual por AST. Los intervalos llegan en µs
# enteros (en Python, 0.3 - 0.1 no da 0.2) y los umbrales los pasa la
# batería, que tiene los literales sellados.
# ---------------------------------------------------------------------------

def veredicto_entre_caminos(ic, banda):
    """Dos caminos del registro tardan lo mismo: PASA si el IC entero queda
    dentro de la banda abierta (-banda, banda); FALLA si queda entero fuera;
    SIN CONCLUSION en otro caso (también con un extremo justo en el borde) o
    sin intervalo."""
    if ic is None:
        return "SIN CONCLUSION"
    inferior, superior = ic
    if -banda < inferior and superior < banda:
        return "PASA"
    if superior <= -banda or inferior >= banda:
        return "FALLA"
    return "SIN CONCLUSION"


def veredicto_camino_422(ic, tolerancia):
    """Un camino del registro no tarda tolerancia más que un 422, unilateral:
    PASA si el extremo superior queda por debajo; FALLA si el inferior llega
    a ella; SIN CONCLUSION en otro caso (también un superior justo en ella)."""
    if ic is None:
        return "SIN CONCLUSION"
    inferior, superior = ic
    if superior < tolerancia:
        return "PASA"
    if inferior >= tolerancia:
        return "FALLA"
    return "SIN CONCLUSION"


def veredicto_control(ic, suelo, cota):
    """El brazo de control se distingue de un 422 con el efecto construido:
    PASA si el IC entero queda en [suelo, cota], cerrado; si no, SIN
    CONCLUSION (es un control: nunca FALLA)."""
    if ic is None:
        return "SIN CONCLUSION"
    inferior, superior = ic
    if inferior >= suelo and superior <= cota:
        return "PASA"
    return "SIN CONCLUSION"


def decidir_parada(intervalos, n, miradas, anchura_parada):
    """Parada por precisión de P2: solo se mira en las miradas. En las
    intermedias, "parar" si todos los intervalos existen y miden
    estrictamente menos que anchura_parada; en la última se decide siempre
    con el IC, sea cual sea su anchura (P2 (b), aprobada por Eduardo el
    14/12). Fuera de las miradas, "seguir"."""
    if n not in miradas:
        return "seguir"
    if n == miradas[-1]:
        return "parar"
    if all(ic is not None and ic[1] - ic[0] < anchura_parada for ic in intervalos):
        return "parar"
    return "seguir"


def clasificar_colgada(respuesta):
    """P1: con PostgreSQL en pausa, la verificación no tiene que responder.
    "colgada" solo si el cliente se rindió por su plazo (TimeoutError);
    cualquier respuesta, también un 5xx, es "responde"; otro error, "otro"."""
    if "estado" in respuesta:
        return "responde"
    if respuesta.get("error") == "TimeoutError":
        return "colgada"
    return "otro"


def condicion_fin(correo, activas, recuentos, estable_s):
    """P1, condición de fin tras reanudar PostgreSQL (plan v3.1, §3.1, Q3):
    ha llegado el correo de recuperación, no hay consultas activas de la API
    y el recuento de EVENTO registro_fallido no cambia en estable_s
    segundos. recuentos son pares (segundos, recuento) en orden: cuentan
    desde la última muestra anterior o igual al comienzo de la ventana, que
    tiene que existir (sin ella no se ha mirado la ventana entera)."""
    if not correo or activas != 0 or not recuentos:
        return False
    ultimo_t, ultimo_n = recuentos[-1]
    previas = [t for t, _ in recuentos if t <= ultimo_t - estable_s]
    if not previas:
        return False
    return all(n == ultimo_n for t, n in recuentos if t >= max(previas))


# n) de personal (plan diez v3.3, §4.2; v3.4, §4.2; v3.5, §1.2; v3.6, §2 y
# §3): el orden del grupo y la vigilancia de pg_locks. Copias de referencia,
# como los veredictos de registro: las prueba la autoprueba de este fichero y
# verificar_ci.py exige que la copia de verificar_personal.py sea igual por
# AST. Los umbrales los pasa la batería, que tiene los literales sellados.
def clasificar_orden_n(marcas, espera_ms, m_orden, m_tardio, m_temprano):
    """El orden del grupo de n), comprobado en el reloj del cliente.
    marcas tiene "ocupantes_12", "ocupantes_34" y "pruebas": por petición,
    en ms, el inicio del envío, el fin del sendall y la respuesta. Tres
    hechos, cada uno con su margen:
    * orden: las pruebas salen después de que acabe el envío de 3 y 4, así
      que hacen cola detrás de ellos;
    * tardío: las pruebas acaban de enviarse antes de la primera respuesta
      de 1 y 2, así que estaban en la cola antes de que se soltaran los
      turnos;
    * temprano: el plazo de turno de 3 y 4 (espera_ms desde su envío) no
      vence antes de la última respuesta de 1 y 2, así que pueden heredar.
    Devuelve (veredicto, márgenes en ms): "valido" si se cumplen los tres;
    si no, o si falta una marca, "SIN CONCLUSION" (un orden roto es un
    defecto del test, nunca un FALLA ni un PASA del producto)."""
    try:
        orden = (min(m["inicio"] for m in marcas["pruebas"])
                 - max(m["fin_envio"] for m in marcas["ocupantes_34"]))
        tardio = (min(m["respuesta"] for m in marcas["ocupantes_12"])
                  - max(m["fin_envio"] for m in marcas["pruebas"]))
        temprano = (min(m["inicio"] for m in marcas["ocupantes_34"]) + espera_ms
                    - max(m["respuesta"] for m in marcas["ocupantes_12"]))
    except (KeyError, TypeError, ValueError):
        return "SIN CONCLUSION", {"orden": None, "tardio": None, "temprano": None}
    margenes = {"orden": orden, "tardio": tardio, "temprano": temprano}
    if orden < m_orden:
        return "SIN CONCLUSION", margenes
    if tardio < m_tardio:
        return "SIN CONCLUSION", margenes
    if temprano < m_temprano:
        return "SIN CONCLUSION", margenes
    return "valido", margenes


def evaluar_vigilancia(muestras, mapa, mapa_final, cobertura, hueco_maximo_us):
    """El oráculo "nunca más de 2 sesiones esperando" de n), con sus
    precondiciones. muestras: las de vigilar_cola, cada una {"t": µs,
    "e": sesiones de la API que esperan un bloqueo no concedido}, y cada
    sesión con "tx" (espera un transactionid) y "tuplas" (los ctid de sus
    bloqueos de tupla concedidos en canal.usuario_personal). mapa: {ctid:
    fila}, con las filas 1 a 4 de los ocupantes, leído tras retenerlas;
    mapa_final, el mismo leído al acabar. cobertura: los hechos del reloj del
    orquestador y la retención de las 4 filas (la nota de inicio antes de
    enviar 3 y 4, sus respuestas antes del resultado y las 4 filas con el
    xmax de la sesión que retiene).

    Primero el oráculo: FALLA si alguna muestra bien formada tiene 3 o más
    sesiones esperando (el mamparo deja pasar a más de 2). Ver 3 a la vez ya
    es la prueba, así que las precondiciones solo frenan un PASA, nunca una
    FALLA.

    Una fila se ve cuando una sesión espera el transactionid con su tupla
    concedida (el mismo pid). La frontera de las fases es la última muestra
    con la fila 1 o la 2 vista: antes esperan 1 y 2, después 3 y 4.

    SIN CONCLUSION (el vigilante no vio lo que tenía que ver): una muestra
    sin su lista de sesiones o sin su hora, mapa cambiado, cobertura
    incompleta, hueco entre muestras de hueco_maximo_us o más, una sesión
    con más de una tupla o con una fuera del mapa, menos de 4 filas vistas,
    o una fase con menos de 2 sesiones. Si no, PASA. Devuelve (veredicto,
    datos)."""
    datos = {"maximo": None, "muestras": len(muestras), "hueco_us": None, "filas": None, "fase_antes": None,
             "fase_despues": None, "motivo": ""}
    sesiones_por_muestra = [m.get("e") if isinstance(m, dict) and isinstance(m.get("e"), list) else None
                            for m in muestras]
    recuentos = [len(sesiones) for sesiones in sesiones_por_muestra if sesiones is not None]
    datos["maximo"] = max(recuentos, default=None)
    if datos["maximo"] is not None and datos["maximo"] >= 3:
        return "FALLA", datos
    if None in sesiones_por_muestra or any(not isinstance(m.get("t"), int) for m in muestras):
        return "SIN CONCLUSION", {**datos, "motivo": "muestra mal formada"}
    if mapa_final != mapa:
        return "SIN CONCLUSION", {**datos, "motivo": "ctid distinto al final"}
    if len(mapa) != 4 or sorted(mapa.values()) != [1, 2, 3, 4] or not cobertura or not all(cobertura):
        return "SIN CONCLUSION", {**datos, "motivo": "mapa o cobertura"}
    if len(muestras) < 2:
        return "SIN CONCLUSION", {**datos, "motivo": "sin muestras"}
    tiempos = [muestra["t"] for muestra in muestras]
    datos["hueco_us"] = max(b - a for a, b in itertools.pairwise(tiempos))
    if datos["hueco_us"] >= hueco_maximo_us:
        return "SIN CONCLUSION", {**datos, "motivo": "hueco"}
    vistas_por_muestra = []
    for sesiones in sesiones_por_muestra:
        vistas = set()
        for sesion in sesiones:
            tuplas = sesion.get("tuplas") if isinstance(sesion, dict) else None
            if not isinstance(tuplas, list):
                return "SIN CONCLUSION", {**datos, "motivo": "muestra mal formada"}
            if len(tuplas) > 1 or any(t not in mapa for t in tuplas):
                return "SIN CONCLUSION", {**datos, "motivo": "tupla fuera del mapa o mas de una por sesion"}
            if tuplas and sesion.get("tx") is True:
                vistas.add(mapa.get(tuplas[0]))
        vistas_por_muestra.append(vistas)
    datos["filas"] = len(set().union(*vistas_por_muestra))
    if datos["filas"] < 4:
        return "SIN CONCLUSION", {**datos, "motivo": "filas"}
    frontera = max(i for i, vistas in enumerate(vistas_por_muestra) if vistas & {1, 2})
    datos["fase_antes"] = max(recuentos[:frontera + 1])
    datos["fase_despues"] = max(recuentos[frontera + 1:], default=0)
    if min(datos["fase_antes"], datos["fase_despues"]) < 2:
        return "SIN CONCLUSION", {**datos, "motivo": "fase"}
    return "PASA", datos


# spa (plan diez v3.4, §5.1; v3.5, §3 y §4 Q5; v3.6, commit 4, C2d): la red
# /v1/ en reposo antes de una marca y la ventana de una navegación. Copias de
# referencia, como las de n): las prueba la autoprueba de este fichero y
# verificar_ci.py exige que las de verificar_spa.py sean iguales por AST. El
# script del navegador lleva la de verificar_spa.py (inspect.getsource), así
# que el reposo que espera es el de esta misma función.
def peticiones_abiertas(eventos):
    """Las peticiones a /v1/ de eventos que aún no tienen su cierre, como
    [método, ruta], en orden. Lista vacía: la red /v1/ está en reposo. Cada
    evento lleva en "id" la identidad del objeto Request de Playwright, que
    es el mismo en "request", en response.request y en "requestfailed": así
    se empareja cada petición con su cierre sin confundir dos GET iguales.
    Cierran una petición su respuesta y también su fallo (requestfailed): sin
    él, una petición abortada no se cerraría nunca y el reposo vencería sin
    motivo. Un evento sin id no se puede emparejar y cuenta como abierto: un
    fallo visible, nunca un reposo supuesto."""
    cerradas = {e.get("id") for e in eventos if e.get("tipo") in ("respuesta", "fallo")}
    return [[e.get("metodo"), e.get("ruta")] for e in eventos
            if e.get("tipo") == "peticion" and str(e.get("ruta")).startswith("/v1/")
            and (e.get("id") is None or e.get("id") not in cerradas)]


def ventana_navegacion(eventos, esperados):
    """El oráculo de la ventana de una navegación (plan diez v3.4, §5.1): los
    eventos /v1/ entre la marca de antes de navegar y la marca del clic son
    exactamente las parejas de esperados, una por cada (método, ruta,
    estado), ni una más ni una menos, en cualquier orden. Una pareja es la
    petición y su cierre con el mismo id; si el cierre es un fallo, su estado
    es "fallo".
    SIN CONCLUSION (la ventana no se puede juzgar): un evento mal formado, o
    una petición de la ventana sin su cierre, porque entonces la marca del
    clic se tomó sin la red en reposo y la respuesta puede caer en el oráculo
    de esa marca. FALLA: cualquier otro desajuste, también un cierre cuya
    petición salió antes de la marca de antes de navegar (un evento de más,
    la carrera de l) del run 49232412255), o un cierre de más del mismo id.
    Un "fallo_cuerpo" (requestfailed de una petición que ya tuvo respuesta,
    QA M1) se ignora siempre, como en api_desde: no es una petición nueva y
    su estado ya lo dio la respuesta. Se mira el tipo exacto y después de
    emparejar respuesta y fallo, así que un "fallo" corriente nunca se
    ignora. Devuelve (veredicto, parejas vistas en orden)."""
    if any(not isinstance(e, dict) or any(e.get(c) is None for c in ("tipo", "metodo", "ruta", "id"))
           for e in eventos):
        return "SIN CONCLUSION", []
    api = [e for e in eventos if str(e["ruta"]).startswith("/v1/")]
    if peticiones_abiertas(api):
        return "SIN CONCLUSION", []
    pendientes, vistas, de_mas = {}, [], 0
    for e in api:
        if e["tipo"] == "peticion" and e["id"] not in pendientes:
            pendientes[e["id"]] = e
        elif e["tipo"] in ("respuesta", "fallo") and e["id"] in pendientes:
            peticion = pendientes.pop(e["id"])
            cierre = e.get("estado") if e["tipo"] == "respuesta" else "fallo"
            vistas.append([peticion["metodo"], peticion["ruta"], cierre])
        elif e["tipo"] == "fallo_cuerpo":
            continue
        else:
            de_mas += 1
    # Una petición que sigue pendiente aquí tuvo su cierre antes que ella (ya
    # contado como evento de más): un desajuste, no una red sin reposo.
    if de_mas or pendientes:
        return "FALLA", vistas
    if sorted(map(tuple, vistas), key=repr) != sorted(map(tuple, esperados), key=repr):
        return "FALLA", vistas
    return "PASA", vistas


def medida_cerrada(linea):
    """La línea MEDIDA entera casa con PATRON_MEDIDA. fullmatch y no match:
    con match bastaría un comienzo válido y detrás podría ir cualquier
    texto."""
    return PATRON_MEDIDA.fullmatch(linea) is not None


def publicar_bateria(nombre, publicables, formas):
    """Lo que se imprime de una batería. Si un detector salta en cualquier
    línea, o una MEDIDA no tiene su forma cerrada, nada de la batería: solo
    la línea fija del filtro, con el detector, el motivo cerrado y el índice
    de la primera línea que lo hizo saltar. Una MEDIDA pasa por los dos
    detectores igual que las demás líneas, antes que por su forma."""
    for indice, linea in enumerate(publicables):
        if detector_exacto(linea, formas):
            return [linea_filtro(nombre, "exacto", None, indice)], True
        motivo = detector_forma(linea)
        if motivo is not None:
            return [linea_filtro(nombre, "forma", motivo, indice)], True
        if linea.startswith(PREFIJO_MEDIDA) and not medida_cerrada(linea):
            return [linea_filtro(nombre, "forma", MOTIVO_MEDIDA, indice)], True
    return list(publicables), False


# ---------------------------------------------------------------------------
# C7: junit y resumen del paso (plan C7 + SBOM v2.2, §1.2). Funciones puras
# sobre las líneas YA publicadas en el log (las de publicar_bateria más las
# propias), nunca sobre la salida completa: así un informe no puede sacar del
# runner nada que el filtro no haya dejado pasar.
# ---------------------------------------------------------------------------

def escapar_xml(texto):
    """Escapa los cinco caracteres especiales de XML, también en atributos."""
    return (texto.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
            .replace("'", "&apos;"))


def caso_junit(job, linea):
    """La línea XML del testcase de una línea publicada, o None si no es una
    línea de resultado (TIPOS_JUNIT)."""
    for prefijo, etiqueta, mensaje in TIPOS_JUNIT:
        if linea.startswith(prefijo):
            nombre = escapar_xml(PATRON_NO_XML.sub("", linea))
            if etiqueta is None:
                return f'<testcase classname="{escapar_xml(job)}" name="{nombre}"/>'
            return (f'<testcase classname="{escapar_xml(job)}" name="{nombre}"><{etiqueta} message="{mensaje}"/>'
                    "</testcase>")
    return None


def junit_de(job, lineas):
    """El junit de un job: un testcase por línea de resultado publicada, en el
    orden del log. Si saltó el filtro, lineas es solo su línea fija, que es
    un SIN CONCLUSION: un solo error. Un elemento por línea, para que los
    detectores lo lean línea a línea como el log."""
    casos = [caso for caso in (caso_junit(job, linea) for linea in lineas) if caso is not None]
    fallos = sum(1 for caso in casos if "<failure " in caso)
    errores = sum(1 for caso in casos if "<error " in caso)
    return "\n".join(['<?xml version="1.0" encoding="UTF-8"?>', "<testsuites>",
                      (f'<testsuite name="{escapar_xml(job)}" tests="{len(casos)}" failures="{fallos}" '
                      f'errors="{errores}">'), *casos, "</testsuite>", "</testsuites>"]) + "\n"


def linea_exenta(lineas, filtrado):
    """La línea fija del filtro que acaba de construir linea_filtro(), si el
    filtro saltó (entonces publicar_bateria devuelve solo esa línea); si no,
    None. Exención por ORIGEN, nunca por forma: cuatro motivos del filtro
    (otpauth://, secret=, token_invitacion= y -----BEGIN) son justamente
    subcadenas del detector de forma, y sin la exención el junit de una
    batería filtrada no se podría escribir nunca."""
    return lineas[0] if filtrado and len(lineas) == 1 else None


def escribir_junit(job, lineas, formas, directorio, exenta=None):
    """Escribe <directorio>/<job>.xml. Antes, cada línea del XML pasa por los
    dos detectores, como una línea del log (defensa en profundidad: si un
    cambio hiciera llegar aquí una línea sin filtrar, no saldría del runner).
    exenta es la línea fija del filtro (linea_exenta): su testcase, si es
    EXACTAMENTE el de esa línea (igualdad, no prefijo ni patrón), no pasa por
    el detector de forma; por el exacto pasa siempre. Si salta un detector,
    no escribe nada (la subida falla por if-no-files-found: error) y devuelve
    (detector, motivo, índice de la línea del XML); si no, None."""
    xml = junit_de(job, lineas)
    exenta_xml = caso_junit(job, exenta) if exenta is not None else None
    for indice, linea_xml in enumerate(xml.split("\n")):
        if detector_exacto(linea_xml, formas):
            return "exacto", MOTIVO_FUERA, indice
        if exenta_xml is not None and linea_xml == exenta_xml:
            continue
        motivo = detector_forma(linea_xml)
        if motivo is not None:
            return "forma", (motivo if motivo in MOTIVOS_FILTRO else MOTIVO_FUERA), indice
    directorio.mkdir(mode=0o700, parents=True, exist_ok=True)
    (directorio / f"{job}.xml").write_text(xml, encoding="utf-8", newline="\n")
    return None


def resumen_de(lineas):
    """Las líneas publicadas, para $GITHUB_STEP_SUMMARY, dentro de una valla
    de comillas invertidas una más larga que la tira más larga que lleven (como
    mínimo tres). Así ninguna línea puede cerrar la valla y lo de detrás no se
    interpreta como Markdown: el resumen dice lo mismo que el log, nada más."""
    tiras = [len(m.group()) for linea in lineas for m in re.finditer("`+", linea)]
    valla = "`" * max(3, max(tiras, default=0) + 1)
    return "\n".join([valla, *lineas, valla]) + "\n"


def destinos_del_runner():
    """Dónde deja sus informes un job en el runner: los mismos sitios que
    sube ci.yml (verificar_ci.py exige sus rutas literales)."""
    base = pathlib.Path(os.environ["RUNNER_TEMP"])
    return {"informes": base / "informes", "resumen": pathlib.Path(os.environ["GITHUB_STEP_SUMMARY"]),
            "origen_sbom": DIR_SBOM_ESCANEOS, "sbom": base / "sbom", "nombres_sbom": SBOM_PUBLICABLES,
            "origen_cobertura": ORIGEN_COBERTURA, "cobertura": base / "cobertura"}


# ---------------------------------------------------------------------------
# SBOM publicado (plan C7 + SBOM v2.2, §1.2 y §1.3). El repositorio es
# público y cualquiera con cuenta descarga los artefactos: el SBOM sale solo
# saneado por listas cerradas, validando los mismos bytes que se publican, y
# todo o nada.
# ---------------------------------------------------------------------------

class ClaveDuplicada(Exception):
    pass


def sin_duplicadas(pares):
    """object_pairs_hook de json.loads (S2b): una clave repetida en un objeto
    es un rechazo. Sin esto gana la última: un "vulnerabilities" con
    contenido seguido de otro vacío pasaría el saneado, y otro lector de JSON
    podría quedarse con el primero."""
    objeto = {}
    for clave, valor in pares:
        if clave in objeto:
            raise ClaveDuplicada()
        objeto[clave] = valor
    return objeto


def solo_texto(valor):
    """Objetos, listas y cadenas, nada más. Un real, un booleano o un null no
    aparecen en ningún SBOM real (medido en los cinco del 17/12/2026), y si se
    admitieran, un NaN o un Infinity llegarían vivos al artefacto."""
    if isinstance(valor, dict):
        return all(solo_texto(v) for v in valor.values())
    if isinstance(valor, list):
        return all(solo_texto(v) for v in valor)
    return isinstance(valor, str)


def tipos_admitidos(doc):
    """El documento es un objeto, su "version" es un entero (el único número
    de un SBOM real) y todo lo demás es solo_texto."""
    return (isinstance(doc, dict) and type(doc.get("version")) is int
            and solo_texto({clave: valor for clave, valor in doc.items() if clave != "version"}))


def textos_de(valor):
    """Todas las cadenas del documento, claves incluidas, recorrido entero."""
    if isinstance(valor, dict):
        return [texto for clave, v in valor.items() for texto in (clave, *textos_de(v))]
    if isinstance(valor, list):
        return [texto for v in valor for texto in textos_de(v)]
    return [valor] if isinstance(valor, str) else []


def objeto_de(valor, permitidas):
    """Un objeto JSON cuyas claves son todas de la lista cerrada."""
    return isinstance(valor, dict) and set(valor) <= set(permitidas)


def objetos_de(valor, permitidas):
    """Una lista de objetos cuyas claves son todas de la lista cerrada."""
    return isinstance(valor, list) and all(objeto_de(x, permitidas) for x in valor)


def componente_valido(componente, listas):
    """Un componente (también metadata.component) con sus claves y las de sus
    propiedades, proveedor, hashes y licencias de las listas cerradas."""
    if not objeto_de(componente, listas["componente"]):
        return False
    licencias = componente.get("licenses", [])
    return (objetos_de(componente.get("properties", []), listas["propiedad"])
            and objeto_de(componente.get("supplier", {}), listas["nombre"])
            and objetos_de(componente.get("hashes", []), listas["hash"])
            and objetos_de(licencias, listas["licencia"])
            and all(objeto_de(x.get("license", {}), listas["licencia_id"]) for x in licencias))


def estructura_valida(doc, listas):
    """metadata, sus herramientas, cada componente y cada dependencia, con
    las claves de las listas cerradas."""
    metadata = doc.get("metadata")
    if not objeto_de(metadata, listas["metadata"]):
        return False
    herramientas = metadata.get("tools", {})
    if not objeto_de(herramientas, listas["herramientas"]):
        return False
    lista_herramientas = herramientas.get("components", [])
    return (objetos_de(lista_herramientas, listas["herramienta"])
            and all(objeto_de(h.get("manufacturer", {}), listas["nombre"]) for h in lista_herramientas)
            and componente_valido(metadata.get("component", {}), listas)
            and isinstance(doc.get("components"), list)
            and all(componente_valido(c, listas) for c in doc["components"])
            and objetos_de(doc.get("dependencies"), listas["dependencia"]))


def propiedades_de(componente, nombre):
    """Los valores de la propiedad nombre de un componente."""
    return [pr.get("value") for pr in componente.get("properties", []) if pr.get("name") == nombre]


def sbom_publicable(datos, formas, nombre, config):
    """Saneado de un SBOM (plan C7 + SBOM v2.2, §1.3) sobre sus bytes.
    Devuelve (motivo, componentes, imagen): motivo None si se puede publicar,
    o uno de MOTIVOS_SBOM. nombre elige el literal de NOMBRE_METADATA_SBOM;
    config es la de CONFIG_SBOM."""
    _, con_imagen, listas = config
    # Bytes sin BOM y UTF-8 estricto (S2b): json.loads sobre bytes con BOM
    # los acepta (detecta utf-8-sig), y con errors="replace" un byte
    # inválido pasaría como U+FFFD mientras se publican los bytes originales.
    if datos[:3] == BOM_UTF8:
        return "BOM delante", 0, None
    try:
        texto = datos.decode("utf-8")
    except UnicodeDecodeError:
        return "UTF-8 invalido", 0, None
    try:
        doc = json.loads(texto, object_pairs_hook=sin_duplicadas)
    except ClaveDuplicada:
        return "clave duplicada", 0, None
    except (ValueError, RecursionError):
        return "JSON invalido", 0, None
    # NaN, Infinity y -Infinity: json.loads los acepta como reales, y aquí se
    # rechazan por tipo (solo_texto), no con parse_constant.
    if not tipos_admitidos(doc):
        return "valor de un tipo no admitido", 0, None
    raiz = listas["raiz"]
    if not set(doc) <= set(raiz) or not set(raiz) - {"vulnerabilities"} <= set(doc):
        return "clave de primer nivel fuera de la lista", 0, None
    if doc["bomFormat"] != "CycloneDX":
        return "bomFormat distinto de CycloneDX", 0, None
    # Trivy escribe "vulnerabilities": [] en un SBOM; una vulnerabilidad
    # publicada en un artefacto sería un aviso sin revisar.
    if doc.get("vulnerabilities", []) != []:
        return "vulnerabilities no vacia", 0, None
    if not estructura_valida(doc, listas):
        return "estructura fuera de las listas cerradas", 0, None
    componentes = [doc["metadata"].get("component", {}), *doc["components"]]
    nombres = [pr.get("name") for c in componentes for pr in c.get("properties", [])]
    if any(nombre_propiedad not in listas["propiedades"] for nombre_propiedad in nombres):
        return "propiedad fuera de la lista", 0, None
    # La imagen: exactamente un ImageID, en metadata.component y con la forma
    # sha256:<64 hex>; el SBOM de la SPA no lleva ninguno.
    imagenes = propiedades_de(componentes[0], PROPIEDAD_IMAGEID)
    otras = [v for c in componentes[1:] for v in propiedades_de(c, PROPIEDAD_IMAGEID)]
    if (len(imagenes) != (1 if con_imagen else 0) or otras
            or not all(PATRON_IMAGEID.fullmatch(valor) for valor in imagenes)):
        return "ImageID ausente, repetido o con otra forma", 0, None
    if componentes[0].get("name") != NOMBRE_METADATA_SBOM.get(nombre):
        return "metadata.component.name distinto del literal", 0, None
    textos = textos_de(doc)
    if any(subcadena in valor for valor in textos for subcadena in SUBCADENAS_SECRETO):
        return "subcadena de secreto", 0, None
    # El exacto sobre el texto completo y sobre cada cadena ya decodificada
    # (un secreto escrito con escapes \\u de JSON solo se ve decodificado).
    if detector_exacto(texto, formas) or any(detector_exacto(valor, formas) for valor in textos):
        return "secreto exacto", 0, None
    return None, len(doc["components"]), (imagenes[0] if imagenes else "ninguna")


def leer_sbom(ruta):
    """Los bytes de un SBOM, leídos UNA vez (S2a): se validan y se publican
    esos mismos bytes, así que un cambio en el fichero entre la validación y
    la copia no puede colar nada. None si no existe o no es un fichero
    normal."""
    if ruta.is_symlink() or not ruta.is_file():
        return None
    return ruta.read_bytes()


def publicar_sbom(origen, destino, formas, nombres, lector=leer_sbom):
    """Sanea los SBOM de nombres que hay en origen y, si TODOS se pueden
    publicar, escribe esos mismos bytes en destino (de ahí los sube ci.yml).
    Si uno falla, no escribe ninguno: quitar uno en silencio ocultaría un
    cambio. La línea de cada SBOM pasa por los dos detectores antes de salir
    (con la línea fija del filtro si salta uno, y sin escribir nada).
    Devuelve las líneas para el log y el resumen."""
    validos, rechazos = [], []
    for nombre in nombres:
        datos = lector(origen / f"{nombre}.cdx.json")
        if datos is None:
            rechazos.append(f"SIN CONCLUSION sbom: {nombre} (no existe)")
            continue
        motivo, componentes, imagen = sbom_publicable(datos, formas, nombre, CONFIG_SBOM[nombre])
        if motivo is not None:
            publicable = motivo if motivo in MOTIVOS_SBOM else MOTIVO_FUERA
            rechazos.append(f"SIN CONCLUSION sbom: {nombre} ({publicable})")
            continue
        validos.append((nombre, datos, (f"PASA  sbom: {nombre} ({CONFIG_SBOM[nombre][0]}) {componentes} componentes, "
                                       f"imagen {imagen}, fichero sha256:{hashlib.sha256(datos).hexdigest()}")))
    if rechazos:
        return rechazos
    lineas, filtrado = publicar_bateria("sbom", [linea_sbom for _, _, linea_sbom in validos], formas)
    if filtrado:
        return lineas
    destino.mkdir(mode=0o700, parents=True, exist_ok=True)
    for nombre, datos, _ in validos:
        (destino / f"{nombre}.cdx.json").write_bytes(datos)
    return lineas


# ---------------------------------------------------------------------------
# Cobertura publicada: el XML de unitarios, con las mismas garantías que el
# SBOM (los mismos bytes que se validan, sin enlaces y nada si algo falla).
# ---------------------------------------------------------------------------

def motivo_cobertura(datos, formas):
    """Por qué no se puede publicar el XML de cobertura, o None si se puede.
    El motivo sale de textos fijos y números, nunca del contenido. Tampoco
    nombra la subcadena que hizo saltar el detector de forma: esta línea va
    también al junit, que pasa por el mismo detector, y con "secret=" en ella
    el junit entero no se escribiría."""
    if datos is None:
        return "no existe"
    try:
        informe = datos.decode("utf-8")
    except UnicodeDecodeError:
        return "UTF-8 invalido"
    # coverage no escribe ninguno de los dos: un DOCTYPE o una entidad harían
    # que quien abra el informe leyera algo que aquí no se ve.
    if "<!DOCTYPE" in informe or "<!ENTITY" in informe:
        return "DOCTYPE o ENTITY"
    if PATRON_COBERTURA.match(informe) is None:
        return "la raiz no es coverage"
    for indice, renglon in enumerate(informe.split("\n")):
        if detector_exacto(renglon, formas):
            return f"posible secreto, detector exacto, linea {indice}"
        if detector_forma(renglon) is not None:
            return f"posible secreto, detector de forma, linea {indice}"
    return None


def publicar_cobertura(origen, destino, formas, lector=leer_sbom):
    """Valida el XML de cobertura y escribe esos mismos bytes, leídos una vez,
    en destino/cobertura.xml (de ahí lo sube ci.yml). leer_sbom rechaza un
    enlace simbólico y lo que no es un fichero normal. Si algo no pasa, una
    línea SIN CONCLUSION y ningún fichero: la subida falla y el job queda en
    rojo. Devuelve las líneas para el log y el resumen."""
    datos = lector(origen)
    motivo = motivo_cobertura(datos, formas)
    if motivo is not None:
        return [f"SIN CONCLUSION cobertura: {motivo}"]
    huella = hashlib.sha256(datos).hexdigest()
    lineas, filtrado = publicar_bateria("cobertura", [f"PASA  cobertura: fichero sha256:{huella}"], formas)
    if not filtrado:
        destino.mkdir(mode=0o700, parents=True, exist_ok=True)
        (destino / "cobertura.xml").write_bytes(datos)
    return lineas


# ---------------------------------------------------------------------------
# Comprobadores
# ---------------------------------------------------------------------------

def comprobar_salida(datos, codigo):
    """Motivos por los que una salida de batería no es OK (lista vacía = OK).
    Exige código 0 y que la última línea sea exactamente RESULTADO GLOBAL: OK
    (sin espacio final, sin \\r y sin nada detrás)."""
    motivos = []
    if codigo != 0:
        motivos.append(f"codigo de salida {codigo}")
    if not datos:
        motivos.append("salida vacia")
        return motivos
    cuerpo = datos[:-1] if datos.endswith(b"\n") else datos
    if cuerpo.split(b"\n")[-1] != ULTIMA_LINEA_OK:
        motivos.append("la ultima linea no es RESULTADO GLOBAL: OK")
    return motivos


def comprobar_vitest(texto, codigo):
    """Motivos por los que una salida de Vitest no es OK: código distinto de
    0, o la línea de resumen distinta del literal (79 pasadas, ninguna
    saltada)."""
    motivos = []
    if codigo != 0:
        motivos.append(f"codigo de salida {codigo}")
    resumenes = [linea.strip() for linea in texto.splitlines() if linea.strip() == RESUMEN_VITEST]
    if len(resumenes) != 1:
        motivos.append(f"la linea de resumen no es la literal ({RESUMEN_VITEST})")
    return motivos


def resumenes_vitest(texto):
    """Las líneas de resumen de Vitest que se pueden publicar (para fijar el
    literal S3 con el run de lectura): empiezan por "Tests", solo tienen
    [A-Za-z0-9 ()|] y pasan el detector de forma."""
    return [linea.strip() for linea in texto.splitlines()
            if linea.strip().startswith("Tests") and PATRON_RESUMEN_VITEST.fullmatch(linea.strip())
            and detector_forma(linea.strip()) is None]


def comprobar_c1(nombre, texto):
    """S2: la línea C1 con n > 0 tiene que estar, y la de Windows no."""
    lineas = [linea.strip() for linea in texto.splitlines()]
    cuentas = [int(m.group(1)) for m in (PATRON_LINEA_C1.fullmatch(linea) for linea in lineas) if m]
    windows = LINEA_C1_WINDOWS in lineas
    if windows or not cuentas or min(cuentas) <= 0:
        return [f"FALLA C1 no aplicado en {nombre}"]
    return []


def lineas_c8a(nombre, texto, marcadores):
    """W1: la línea fija de C8a si el marcador literal de la batería está en
    la salida completa (en sus líneas sangradas, que el filtro no publica)."""
    marcador = marcadores.get(nombre)
    if marcador and marcador in texto:
        return [f"PASA  C8a {nombre}: motivo de permisos {marcador}"]
    return []


def lineas_ruff(texto, codigo):
    lineas = []
    if codigo == 0 and "All checks passed!" in texto.splitlines():
        lineas.append("PASA  ruff: All checks passed!")
    else:
        lineas.append("FALLA ruff: All checks passed! no aparece")
    if any(PATRON_F401.match(linea) for linea in texto.splitlines()):
        lineas.append(f"FALLA ruff: F401 en {FICHERO_F401}")
    cuentas = {}
    for linea in texto.splitlines():
        m = PATRON_HALLAZGO_RUFF.match(linea)
        if m:
            clave = m.group(4) if PATRON_CODIGO_RUFF.fullmatch(m.group(4)) else FORMA_DESCONOCIDA_RUFF
            cuentas[clave] = cuentas.get(clave, 0) + 1
    for clave in sorted(cuentas, key=lambda c: (c == FORMA_DESCONOCIDA_RUFF, c)):
        lineas.append(f"FALLA ruff: {clave} x{cuentas[clave]}")
    return lineas


# ---------------------------------------------------------------------------
# Runner, modo hostil y secretos
# ---------------------------------------------------------------------------

def comprobar_runner(entorno):
    """Protege contra un despiste (lanzarlo en el PC), no es una frontera:
    estas variables se pueden falsificar. La garantía real es guarda_secrets."""
    if entorno.get("GITHUB_ACTIONS") != "true" or entorno.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise Parada("no es la VM efimera de GitHub Actions (GITHUB_ACTIONS y RUNNER_ENVIRONMENT)")


def cerrar_checkout(raiz):
    """chmod -R go-rwx del checkout, en Python. No sigue enlaces: chmod
    cambiaría el modo del destino, que puede estar fuera del checkout."""
    for actual, subdirectorios, nombres in os.walk(raiz, topdown=True, followlinks=False):
        for ruta in [actual] + [os.path.join(actual, n) for n in subdirectorios + nombres]:
            if os.path.islink(ruta):
                continue
            modo = stat.S_IMODE(os.lstat(ruta).st_mode)
            os.chmod(ruta, modo & ~0o077)


def umask_actual():
    actual = os.umask(0o077)
    os.umask(actual)
    return f"{actual:04o}"


def medir_precontrol(raiz, temporal):
    nuevo_dir = tempfile.mkdtemp(dir=temporal)
    nuevo = pathlib.Path(nuevo_dir) / "nuevo.txt"
    nuevo.write_bytes(b"precontrol")
    return {
        "umask": umask_actual(),
        "checkout": f"{stat.S_IMODE(os.stat(raiz).st_mode):o}",
        "app/cripto.py": f"{stat.S_IMODE(os.stat(raiz / 'app' / 'cripto.py').st_mode):o}",
        "fichero_nuevo": f"{stat.S_IMODE(os.stat(nuevo).st_mode):o}",
    }


def evaluar_precontrol(medidas):
    return [f"PARADA precontrol: {clave} {medidas.get(clave)}, se esperaba {literal}"
            for clave, literal in ESPERADO_PRECONTROL.items() if medidas.get(clave) != literal]


def modo_hostil(raiz, temporal):
    p(f"   umask natural: {umask_actual()}")
    os.umask(0o077)
    cerrar_checkout(raiz)
    errores = evaluar_precontrol(medir_precontrol(raiz, temporal))
    if errores:
        for linea in errores:
            p(linea)
        raise Parada("precontrol del modo hostil (SIN CONCLUSION)")
    codigo, salida = ejecutar(["git", "status", "--porcelain"], cwd=raiz)
    p(f"   git status --porcelain: codigo {codigo}, {len(salida.splitlines())} lineas (solo diagnostico)")


VERSIONADOS_SECRETS = (".gitkeep", "README.md")


def git_en(raiz):
    """Orden git en raiz, con argumentos en lista. Devuelve (código, salida)."""
    def orden(*args):
        return ejecutar(["git", *args], cwd=raiz, timeout=60)
    return orden


def guarda_secrets(raiz, git):
    """La garantía de que el detector solo lee secretos efímeros de esta VM:
    antes de generarlos, secrets/ solo puede tener sus dos ficheros versionados,
    normales (lstat, sin enlaces), en git ls-files y con el mismo blob que en
    HEAD. Cualquier otra cosa (un secreto de antes, un enlace, un cambio) es
    PARADA. Solo se miran nombres, modos y git, nunca el contenido."""
    destino = raiz / "secrets"
    if destino.is_symlink() or not destino.is_dir():
        raise Parada("secrets/ no es el directorio versionado")
    nombres = sorted(os.listdir(destino))
    if nombres != sorted(VERSIONADOS_SECRETS):
        raise Parada(f"secrets/ contiene {len(nombres)} entradas, se esperaban solo .gitkeep y README.md")
    for nombre in VERSIONADOS_SECRETS:
        if not stat.S_ISREG(os.lstat(destino / nombre).st_mode):
            raise Parada(f"secrets/{nombre} no es un fichero normal")
    codigo, salida = git("ls-files", "--", "secrets/")
    if codigo != 0 or sorted(salida.split()) != sorted(f"secrets/{n}" for n in VERSIONADOS_SECRETS):
        raise Parada("git ls-files secrets/ no da exactamente .gitkeep y README.md")
    codigo, _ = git("diff", "--quiet", "HEAD", "--", "secrets/")
    if codigo != 0:
        raise Parada("secrets/ difiere de HEAD")


def generar_secretos(raiz, temporal):
    with open(temporal / "generar_secretos.log", "wb") as salida:
        r = subprocess.run([sys.executable, "-I", str(raiz / "scripts" / "generar_secretos.py")], cwd=raiz,
                           stdout=salida, stderr=subprocess.STDOUT, timeout=120, check=False)
    if r.returncode != 0:
        raise Parada(f"generar_secretos.py salio con {r.returncode}")


# ---------------------------------------------------------------------------
# Diagnóstico
# ---------------------------------------------------------------------------

def _mostrar(titulo, codigo, salida):
    p(f"   {titulo}: codigo {codigo}")
    for linea in salida.splitlines():
        p(f"      {imprimible(linea)}")


def diagnostico(raiz):
    """Precondiciones con literal, antes de tocar nada. Si una falla, PARADA
    y el job en rojo. Lo demás es solo diagnóstico, sin puerta."""
    p(f"=== diagnostico [UTC {hora_utc()}]")
    p(f"   ImageOS={os.environ.get('ImageOS', '')} ImageVersion={os.environ.get('ImageVersion', '')}")
    for titulo, orden in (("id -u", ["id", "-u"]), ("id", ["id"])):
        _mostrar(titulo, *ejecutar(orden))
    p(f"   umask: {umask_actual()}")
    temporal = tempfile.mkdtemp()
    _mostrar("stat", *ejecutar(["stat", "-c", "%a %U %n", str(raiz), str(raiz / "tests" / "unit"), temporal]))
    for titulo, orden in (("docker version", ["docker", "version"]),
                          ("docker compose version", ["docker", "compose", "version"])):
        codigo, salida = ejecutar(orden)
        _mostrar(titulo, codigo, salida)
        if codigo != 0:
            raise Parada(f"{titulo} sale con {codigo}")
    codigo, rutas = ejecutar(["ip", "-4", "route"])
    _mostrar("ip -4 route", codigo, rutas)
    if codigo != 0 or PREFIJO_SUBREDES in rutas:
        raise Parada("hay una ruta en 10.88.0.0/16 o ip -4 route fallo")
    codigo, redes = ejecutar(["docker", "network", "ls", "-q"])
    if codigo != 0:
        raise Parada("docker network ls fallo")
    if redes.split():
        codigo, subredes = ejecutar(["docker", "network", "inspect", "--format",
                                     "{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}", *redes.split()])
        _mostrar("redes de docker", codigo, subredes)
        if codigo != 0 or PREFIJO_SUBREDES in subredes:
            raise Parada("hay una red de docker en 10.88.0.0/16 o no se pudo inspeccionar")
    codigo, sockets = ejecutar(["ss", "-ltn"])
    _mostrar("ss -ltn", codigo, sockets)
    ocupados = [puerto for puerto in PUERTOS_PILA
                if any(campo.endswith(":" + puerto) for linea in sockets.splitlines() for campo in linea.split())]
    if codigo != 0 or ocupados:
        raise Parada(f"puertos de la pila ocupados o ss fallo: {ocupados}")
    disco_y_memoria()
    # S25: el método de lectura de ratelimit-remaining no está verificado.
    p("   ratelimit-remaining: sin medir (S25)")


def disco_y_memoria():
    _mostrar("df -B1 /", *ejecutar(["df", "-B1", "/"]))
    _mostrar("free -m", *ejecutar(["free", "-m"]))


# ---------------------------------------------------------------------------
# Ejecución con la salida a un fichero
# ---------------------------------------------------------------------------

def ejecutar_a_fichero(args, fichero, cwd):
    """Lanza la orden con stdout y stderr juntos a un fichero, sin pasar nada
    al log. Anota la hora UTC de cada cabecera de sección al llegar.
    Devuelve (código, bytes de la salida, {índice de línea: hora})."""
    marcas = {}
    with open(fichero, "wb") as destino:
        proceso = subprocess.Popen(args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        for indice, linea in enumerate(iter(proceso.stdout.readline, b"")):
            destino.write(linea)
            if linea.startswith(CABECERA_SECCION.encode()):
                marcas[indice] = hora_utc()
        proceso.stdout.close()
        codigo = proceso.wait()
    return codigo, pathlib.Path(fichero).read_bytes(), marcas


def preparar_venv(temporal):
    """N5: venv con cryptography (y el resto de requirements.txt) instalado
    solo desde ruedas y con los hashes del fichero."""
    venv = temporal / "venv"
    with open(temporal / "venv.log", "wb") as salida:
        for orden in ([sys.executable, "-m", "venv", str(venv)],
                      [str(venv / "bin" / "python"), "-m", "pip", "install", "--require-hashes", "--only-binary",
                       ":all:", "-r", str(RAIZ / "requirements.txt")]):
            r = subprocess.run(orden, cwd=RAIZ, stdout=salida, stderr=subprocess.STDOUT, timeout=900, check=False)
            if r.returncode != 0:
                raise Parada(f"no se pudo preparar el venv (codigo {r.returncode})")
    return str(venv / "bin" / "python")


def temporal_del_runner(nombre):
    base = pathlib.Path(os.environ["RUNNER_TEMP"])
    destino = base / f"ejecutar_ci_{nombre}"
    destino.mkdir(mode=0o700, exist_ok=False)
    return destino


def publicar_y_comprobar(nombre, job, codigo, datos, marcas, formas, destinos):
    """Publica lo filtrado y las comprobaciones propias, y deja los informes
    del job (C7): el junit y el resumen del paso con esas mismas líneas y, en
    escaneos, el SBOM saneado y, en unitarios, el XML de cobertura. Con el
    filtro saltado no se publica nada del SBOM ni de la cobertura (su
    directorio queda vacío y la subida falla) y los informes solo llevan la
    línea del filtro. Devuelve True si OK."""
    lineas, filtrado = publicar_bateria(nombre, filtrar(datos, marcas), formas)
    for linea in lineas:
        p(linea)
    propias = []
    if not filtrado:
        texto = datos.decode("utf-8", "replace")
        propias = [f"FALLA {nombre}: {motivo}" for motivo in comprobar_salida(datos, codigo)]
        if nombre in OBLIGADOS_C1:
            propias += comprobar_c1(nombre, texto)
        propias += lineas_c8a(nombre, texto, MARCADORES_C8A)
        # El SBOM se publica también con la batería NO OK (hoy escaneos está
        # en rojo por e)): el catálogo no depende de que no haya
        # vulnerabilidades. Con el filtro saltado, nunca.
        if nombre == "escaneos":
            propias += publicar_sbom(destinos["origen_sbom"], destinos["sbom"], formas, destinos["nombres_sbom"])
        # Igual que el SBOM: con la batería en rojo se publica (un suelo que
        # no se cumple se estudia con el informe delante), con el filtro
        # saltado nunca.
        if nombre == "unitarios":
            propias += publicar_cobertura(destinos["origen_cobertura"], destinos["cobertura"], formas)
        for linea in propias:
            p(linea)
    # Los informes llevan exactamente lo publicado: lineas (con el filtro
    # saltado, solo su línea fija) más propias.
    publicadas = lineas + propias
    fallo = escribir_junit(job, publicadas, formas, destinos["informes"], linea_exenta(lineas, filtrado))
    informe = []
    if fallo is not None:
        detector, motivo, indice = fallo
        resto = f"posible secreto en el junit de {job} ({detector}: {motivo}, linea {indice})"
        p(f"SIN CONCLUSION informe: {resto}")
        informe = [f"SIN CONCLUSION informe: {resto}"]
    with open(destinos["resumen"], "a", encoding="utf-8", newline="\n") as resumen:
        resumen.write(resumen_de(publicadas + informe))
    return (not filtrado and fallo is None
            and not any(linea.startswith(("FALLA ", "SIN CONCLUSION")) for linea in propias))


def suborden_pila(nombre, guion):
    """bateria <nombre> y funcionales: el orden completo del docstring."""
    comprobar_runner(os.environ)
    diagnostico(RAIZ)
    temporal = temporal_del_runner(nombre)
    modo_hostil(RAIZ, temporal)
    guarda_secrets(RAIZ, git_en(RAIZ))
    generar_secretos(RAIZ, temporal)
    formas = leer_secretos(RAIZ / "secrets")
    python = preparar_venv(temporal) if nombre in CON_VENV else sys.executable
    disco_y_memoria()
    p(f"=== {nombre} [UTC {hora_utc()}]")
    # -I: sin PYTHONPATH ni el site del usuario; las baterías solo importan la
    # biblioteca estándar en el anfitrión (y cryptography desde el venv).
    codigo, datos, marcas = ejecutar_a_fichero([python, "-I", str(guion)], temporal / f"{nombre}.salida", RAIZ)
    p(f"=== fin de {nombre} [UTC {hora_utc()}]")
    disco_y_memoria()
    return publicar_y_comprobar(nombre, nombre, codigo, datos, marcas, formas, destinos_del_runner())


def suborden_auditoria(modo):
    """auditoria pip|npm: tests/security/auditar_dependencias.py con la salida
    a un fichero y el log filtrado, igual que una batería: al log solo pasan
    las líneas de la lista blanca, así que los identificadores de los avisos y
    los paquetes, que la auditoría escribe sangrados, no se publican. Sin pila
    ni secretos, como ruff: no los necesita, así que no se generan y el
    detector exacto va vacío. En modo hostil, por lo mismo que las baterías: lo que
    se monta lo lee nobody y C1 tiene que fijarlo."""
    comprobar_runner(os.environ)
    diagnostico(RAIZ)
    nombre = f"auditoria {modo}"
    temporal = temporal_del_runner(f"auditoria_{modo}")
    modo_hostil(RAIZ, temporal)
    p(f"=== {nombre} [UTC {hora_utc()}]")
    codigo, datos, marcas = ejecutar_a_fichero(
        [sys.executable, "-I", str(RAIZ / "tests" / "security" / "auditar_dependencias.py"), modo],
        temporal / f"auditoria_{modo}.salida", RAIZ)
    p(f"=== fin de {nombre} [UTC {hora_utc()}]")
    # El job se llama pip_audit o npm_audit: su junit lleva ese nombre (el de
    # la suborden lleva un espacio y no vale como nombre de fichero del job).
    return publicar_y_comprobar(nombre, f"{modo}_audit", codigo, datos, marcas, frozenset(), destinos_del_runner())


def suborden_ruff():
    comprobar_runner(os.environ)
    diagnostico(RAIZ)
    temporal = temporal_del_runner("ruff")
    modo_hostil(RAIZ, temporal)
    # C1 de ruff (v6 §4): lo que se monta en el contenedor de ruff (uid 10001)
    # con modos explícitos. La salida se captura para exigir la línea C1 y se
    # publica igual, también si hay una PARADA.
    modulo = cargar_modos_montaje()
    salida_c1 = io.StringIO()
    try:
        with contextlib.redirect_stdout(salida_c1):
            modulo.fijar_modos([RAIZ / "app", RAIZ / "tests", RAIZ / "scripts", RAIZ / "ruff.toml"])
    finally:
        for linea in salida_c1.getvalue().splitlines():
            p(linea)
    texto_c1 = salida_c1.getvalue()
    montajes = ["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--user", "10001:10001"]
    for origen, destino in (("app", "/io/app"), ("tests", "/io/tests"), ("scripts", "/io/scripts"),
                            ("ruff.toml", "/io/ruff.toml")):
        montajes += ["--mount", f"type=bind,src={RAIZ / origen},dst={destino},readonly"]
    # Una sola invocación sobre app, tests y scripts enteros, sin exclusiones:
    # desde que se corrigieron los hallazgos de tests/estres y
    # tests/produccion (bc7651e), todo el código tiene que dar "All checks
    # passed!". Las rutas van literales en la propia llamada porque
    # verificar_ci las lee por AST y exige exactamente esta forma: una
    # exclusión o una segunda invocación volverían a abrir un hueco que no se
    # vería en el log.
    codigo, salida = ejecutar([*montajes, "-w", "/io", IMAGEN_RUFF, "check", "--no-cache", "--output-format", "concise",
                               "app", "tests", "scripts"], timeout=600)
    (temporal / "ruff.salida").write_text(salida, encoding="utf-8")
    lineas = lineas_ruff(salida, codigo) + comprobar_c1("ruff", texto_c1)
    for linea in lineas:
        p(linea)
    return not any(linea.startswith("FALLA ") for linea in lineas)


def suborden_vitest():
    comprobar_runner(os.environ)
    diagnostico(RAIZ)
    temporal = temporal_del_runner("vitest")
    modo_hostil(RAIZ, temporal)
    codigo, salida = ejecutar(["docker", "build", "-q", "--target", "compilacion", "--build-context",
                               f"spa={RAIZ / 'spa'}", "-f", str(RAIZ / "proxy" / "Dockerfile"), "-t", IMAGEN_VITEST,
                               str(RAIZ / "proxy")], timeout=1800)
    (temporal / "build.salida").write_text(salida, encoding="utf-8")
    if codigo != 0:
        raise Parada(f"no se pudo construir la etapa de compilacion (codigo {codigo})")
    # Sin red: un paquete de pruebas malicioso no puede sacar nada (igual que
    # verificar_spa.py, sección h).
    codigo, salida = ejecutar(["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--security-opt",
                               "no-new-privileges", "-e", "NO_COLOR=1", "--entrypoint", "sh", IMAGEN_VITEST, "-c",
                               ORDEN_VITEST], timeout=900)
    (temporal / "vitest.salida").write_text(salida, encoding="utf-8")
    ejecutar(["docker", "image", "rm", "-f", IMAGEN_VITEST])
    for resumen in resumenes_vitest(salida):
        p(f"   resumen de Vitest: {resumen}")
    motivos = comprobar_vitest(salida, codigo)
    if motivos:
        for motivo in motivos:
            p(f"FALLA vitest: {motivo}")
        return False
    p(f"PASA  vitest: {RESUMEN_VITEST}")
    return True


def faltas_stat(salida, esperado):
    """Lo que no cuadra de una salida de stat -c "%a %u %n" con el literal:
    [(ruta, motivo)], con la ruta y el modo tomados del literal, nunca de la
    salida. Una ruta que falta en la salida no es su modo."""
    medidos = {}
    for linea in salida.splitlines():
        partes = linea.split(" ", 2)
        if len(partes) == 3:
            medidos[partes[2]] = (partes[0], partes[1])
    faltas = []
    for modo, ruta in esperado:
        modo_medido, uid_medido = medidos.get(ruta, (None, None))
        if modo_medido != modo:
            faltas.append((ruta, f"no es {modo}"))
        elif uid_medido != UID_C5:
            # De root: el usuario de la imagen puede leerlo, no modificarlo.
            faltas.append((ruta, f"no es de uid {UID_C5}"))
    return faltas


def informar_c5(imagen, codigo, salida):
    """Las líneas de resultado de C5 de una imagen. Devuelve True si PASA."""
    faltas = faltas_stat(salida, ESPERADO_C5[imagen])
    for ruta, motivo in faltas:
        p(f"FALLA C5 {imagen}: {ruta} {motivo}")
    if codigo != 0:
        p(f"FALLA C5 {imagen}: stat salio con {codigo}")
    if faltas or codigo != 0:
        return False
    p(f"PASA  C5 {imagen}: modos literales")
    return True


def stat_en_imagen(etiqueta, rutas):
    """stat dentro de la imagen, sin red y sin capacidades. --entrypoint: la
    orden es solo stat, no el servicio de la imagen."""
    return ejecutar(["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
                     "--security-opt", "no-new-privileges", "--entrypoint", "stat", etiqueta, "-c", "%a %u %n",
                     *rutas], timeout=300)


def dockerfile_control_c5(base):
    """El Dockerfile del control de C5 sobre una base: el mismo COPY y el mismo
    RUN que los Dockerfile de las imágenes, con /c de destino."""
    return f"FROM {base}\nCOPY arbol/ /c/\nRUN {ORDEN_CHMOD_C5.replace('DESTINO', '/c')}\n"


def control_c5(temporal):
    """El control temporal de C5 (S1 y Q2), en las dos bases. Devuelve True si
    los cuatro casos cuadran en las dos; si no, imprime SIN CONCLUSION y
    devuelve False."""
    contexto = temporal / "contexto_c5"
    arbol = contexto / "arbol"
    (arbol / "sub").mkdir(parents=True)
    (arbol / "f600").write_bytes(b"control")
    (arbol / "f755").write_bytes(b"control")
    (arbol / "sub" / "g").write_bytes(b"control")
    # Modos explícitos, no los de la umask: son los casos que se prueban.
    os.chmod(arbol / "f600", 0o600)
    os.chmod(arbol / "f755", 0o755)
    os.chmod(arbol / "sub" / "g", 0o600)
    os.chmod(arbol / "sub", 0o700)
    ok = True
    for base, imagen_base in BASES_CONTROL_C5.items():
        dockerfile = temporal / f"Dockerfile.control_c5_{base}"
        dockerfile.write_text(dockerfile_control_c5(imagen_base), encoding="utf-8")
        etiqueta = f"{IMAGEN_CONTROL_C5}_{base}"
        codigo, salida = ejecutar(["docker", "build", "-q", "-f", str(dockerfile), "-t", etiqueta, str(contexto)],
                                  timeout=1800)
        (temporal / f"control_c5_{base}_build.salida").write_text(salida, encoding="utf-8")
        if codigo != 0:
            p(f"SIN CONCLUSION C5 control {base}: no se pudo construir la imagen de control (codigo {codigo})")
            ok = False
            continue
        codigo, salida = stat_en_imagen(etiqueta, [ruta for _, ruta in ESPERADO_CONTROL_C5])
        (temporal / f"control_c5_{base}_stat.salida").write_text(salida, encoding="utf-8")
        ejecutar(["docker", "image", "rm", "-f", etiqueta])
        faltas = dict(faltas_stat(salida, ESPERADO_CONTROL_C5))
        for modo, ruta in ESPERADO_CONTROL_C5:
            if ruta in faltas:
                p(f"SIN CONCLUSION C5 control {base}: {ruta} {faltas[ruta]}")
            else:
                p(f"PASA  C5 control {base}: {ruta} es {modo}")
        if codigo != 0:
            p(f"SIN CONCLUSION C5 control {base}: stat salio con {codigo}")
        ok = ok and not faltas and codigo == 0
    return ok


def suborden_c5():
    """C5 en modo hostil: el control temporal y, si cuadra, las dos imágenes
    construidas desde el checkout con el stat literal de ESPERADO_C5."""
    comprobar_runner(os.environ)
    diagnostico(RAIZ)
    temporal = temporal_del_runner("c5")
    modo_hostil(RAIZ, temporal)
    if not control_c5(temporal):
        p("SIN CONCLUSION C5 api: el control positivo fallo")
        p("SIN CONCLUSION C5 proxy: el control positivo fallo")
        return False
    construir = {
        "api": ["docker", "build", "-q", "-f", str(RAIZ / "Dockerfile"), "-t", IMAGENES_C5["api"], str(RAIZ)],
        "proxy": ["docker", "build", "-q", "--build-context", f"spa={RAIZ / 'spa'}", "-f",
                  str(RAIZ / "proxy" / "Dockerfile"), "-t", IMAGENES_C5["proxy"], str(RAIZ / "proxy")],
    }
    ok = True
    for imagen, orden in construir.items():
        codigo, salida = ejecutar(orden, timeout=1800)
        (temporal / f"{imagen}_build.salida").write_text(salida, encoding="utf-8")
        if codigo != 0:
            raise Parada(f"no se pudo construir la imagen {imagen} de C5 (codigo {codigo})")
        codigo, salida = stat_en_imagen(IMAGENES_C5[imagen], [ruta for _, ruta in ESPERADO_C5[imagen]])
        (temporal / f"{imagen}_stat.salida").write_text(salida, encoding="utf-8")
        ejecutar(["docker", "image", "rm", "-f", IMAGENES_C5[imagen]])
        ok = informar_c5(imagen, codigo, salida) and ok
    return ok


def suborden_comprobar(fichero, codigo, vitest):
    datos = pathlib.Path(fichero).read_bytes()
    if vitest:
        motivos = comprobar_vitest(datos.decode("utf-8", "replace"), codigo)
    else:
        motivos = comprobar_salida(datos, codigo)
    for motivo in motivos:
        p(f"FALLA comprobar: {motivo}")
    return not motivos


def cargar_modos_montaje():
    """Carga tests/security/modos_montaje.py desde la ruta de este fichero
    (v7 §4, S1), nunca desde el directorio actual."""
    ruta = pathlib.Path(__file__).resolve().parent / "modos_montaje.py"
    if ruta.is_symlink() or not stat.S_ISREG(os.lstat(ruta).st_mode):
        raise Parada(f"{ruta.name} no existe o no es un fichero normal")
    especificacion = importlib.util.spec_from_file_location("modos_montaje", ruta)
    modulo = importlib.util.module_from_spec(especificacion)
    especificacion.loader.exec_module(modulo)
    return modulo


# ---------------------------------------------------------------------------
# Autoprueba
# ---------------------------------------------------------------------------

def autoprueba():
    """Todos los casos de los planes (v4 §4.1, v5 §4, v6 §3 y §9, v7 §3 y §7),
    con oráculos literales. Sin Docker ni red. Cada negativo con su control:
    si el control falla, SIN CONCLUSION."""
    estado = {"mal": False}
    en_runner = os.environ.get("GITHUB_ACTIONS") == "true"

    def no_ejecutado(texto):
        # K4: en el runner todo caso tiene que ejecutarse; un NO EJECUTADO ahí
        # es SIN CONCLUSION, no una línea informativa.
        if en_runner:
            p(f"SIN CONCLUSION {texto}: no ejecutado en el runner")
            estado["mal"] = True
        else:
            p(f"   NO EJECUTADO {texto}")

    def caso(cond, texto):
        p(("PASA  " if cond else "FALLA ") + texto)
        if not cond:
            estado["mal"] = True

    def negativo(cond, control, texto):
        if not control:
            p(f"SIN CONCLUSION {texto}: el control positivo fallo")
            estado["mal"] = True
            return
        caso(cond, texto)

    # -- Filtro: lista blanca, cabeceras y trazas --------------------------
    limpia = (b"=== a) seccion\n"
              b"PASA  a) uno\n"
              b"   detalle sangrado con la salida de una orden\n"
              b"FALLA b) dos\n"
              b"SIN CONCLUSION c) tres\n"
              b"PARADA: motivo\n"
              b"ERROR INESPERADO:\n"
              b"Traceback (most recent call last):\n"
              b'  File "x.py", line 1, in <module>\n'
              b"RESULTADO GLOBAL: OK\n")
    esperado_limpia = ["=== a) seccion [UTC 10:00:00]", "PASA  a) uno", "FALLA b) dos", "SIN CONCLUSION c) tres",
                       "PARADA: motivo", "ERROR INESPERADO:", "RESULTADO GLOBAL: OK"]
    publicadas = filtrar(limpia, {0: "10:00:00"})
    control_filtro = publicadas == esperado_limpia
    caso(control_filtro, "filtro: el fichero limpio se publica entero (sus lineas de la lista blanca)")
    con_token = limpia.replace(b"FALLA b) dos\n", b"FALLA b) dos\ntoken_invitacion=0123abcd.zz\n")
    negativo(filtrar(con_token, {0: "10:00:00"}) == esperado_limpia, control_filtro,
             "filtro: una linea token_invitacion=... no sale")
    negativo("Traceback (most recent call last):" not in publicadas
             and '  File "x.py", line 1, in <module>' not in publicadas, control_filtro,
             "filtro: de ERROR INESPERADO solo sale la cabecera, nunca la traza")
    negativo(filtrar(b"PASA  a) uno\x1b[31m\n") == ["PASA  a) uno?[31m"], control_filtro,
             "filtro: un caracter de control no llega al log")

    # -- N6: un secreto en una línea PASA ----------------------------------
    sin_formas = frozenset()
    control_n6 = publicar_bateria("prueba", filtrar(limpia), sin_formas) == (filtrar(limpia), False)
    con_secreto = limpia.replace(b"PASA  a) uno\n", b"PASA  a) uno otpauth://totp/x\n")
    negativo(publicar_bateria("prueba", filtrar(con_secreto), sin_formas)
             == (["SIN CONCLUSION filtro: posible secreto en la salida de prueba (forma: otpauth://, linea 1)"], True),
             control_n6, "N6: un secreto en una linea PASA no imprime nada mas y da SIN CONCLUSION")

    # -- Diagnóstico sin fuga: detector, motivo cerrado e índice (oleada 1) --
    control_limpia = publicar_bateria("prueba", ["PASA  x", "PASA  y"], sin_formas) == (["PASA  x", "PASA  y"], False)
    caso(control_limpia, "filtro: una bateria limpia sale intacta")
    # Token sintético generado aquí, nunca leído del PC ni impreso.
    token = secrets.token_urlsafe(32)
    lineas_token, filtrada = publicar_bateria("prueba", ["PASA  x", f"PASA  y {token}"], sin_formas)
    negativo(filtrada and lineas_token == [("SIN CONCLUSION filtro: posible secreto en la salida de prueba "
                                            "(forma: base64url de 43 o mas, linea 1)")], control_limpia,
             "filtro: un token sintetico da la linea literal (forma: base64url de 43 o mas, linea 1)")
    negativo(filtrada and not any(token in linea for linea in lineas_token), control_limpia,
             "filtro: el token sintetico no sale en la linea del filtro")
    negativo(linea_filtro("prueba", "forma", f"PASA  y {token}", 1)
             == "SIN CONCLUSION filtro: posible secreto en la salida de prueba (forma: fuera del conjunto, linea 1)",
             control_limpia, "filtro: un motivo fuera del conjunto se publica como fuera del conjunto")
    # Cada motivo de detector_forma está en el conjunto cerrado y sale tal cual.
    hex_forma = "a" * 32 + "0123456789abcdef" * 2
    for linea_forma, motivo in (("PASA  a) otpauth://x", "otpauth://"), ("PASA  a) secret=x", "secret="),
                                ("PASA  a) token_invitacion=x", "token_invitacion="),
                                ("PASA  a) -----BEGIN x", "-----BEGIN"),
                                (f"PASA  a) {hex_forma}", "hex de 64 fuera de sha256:"),
                                (f"PASA  a) {token}", "base64url de 43 o mas"),
                                ("PASA  a) ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", "base32 de 32 o mas")):
        negativo(publicar_bateria("prueba", [linea_forma], sin_formas)
                 == ([f"SIN CONCLUSION filtro: posible secreto en la salida de prueba (forma: {motivo}, linea 0)"],
                     True), control_limpia, f"filtro: el motivo {motivo} se publica tal cual")

    # -- MEDIDA con forma cerrada (plan v3.1, §3.1, C2a) --------------------
    # Control positivo: una MEDIDA válida (con un número negativo y un entero)
    # pasa por filtrar y por publicar_bateria y sale intacta, sin su línea
    # sangrada. Si el control falla, cada negativo de abajo es SIN CONCLUSION:
    # una forma que lo rechazara todo los daría por buenos sin probar nada.
    valida = "MEDIDA registro_d_diferencias inexistente_sin_bd=-0.250 cuenta_nuevo=0.125"
    valida_n = "MEDIDA registro_d_inexistente mediana=12.345 riq=0.500 n=40"
    control_medida = (filtrar(f"PASA  x\n{valida}\n   medianas en ms: x=1.00\n{valida_n}\n".encode())
                      == ["PASA  x", valida, valida_n]
                      and publicar_bateria("prueba", ["PASA  x", valida, valida_n], sin_formas)
                      == (["PASA  x", valida, valida_n], False))
    caso(control_medida, "medida: una MEDIDA valida se publica intacta y su linea sangrada no")
    linea_medida = ("SIN CONCLUSION filtro: posible secreto en la salida de prueba "
                    "(forma: MEDIDA fuera de la forma cerrada, linea 1)")
    for linea_mala, texto in (
            ("MEDIDA el registro tarda poco", "una MEDIDA con texto libre da la linea del filtro"),
            ("MEDIDA registro_z mediana=1.0", "una MEDIDA con un nombre fuera de la lista da la linea del filtro"),
            ("MEDIDA registro_d_inexistente media=1.0",
             "una MEDIDA con una clave fuera de la lista da la linea del filtro"),
            ("MEDIDA registro_d_inexistente mediana=1.0 y mas texto",
             "una MEDIDA valida seguida de texto libre da la linea del filtro (fullmatch)"),
            ("MEDIDA registro_d_inexistente", "una MEDIDA sin ningun par da la linea del filtro"),
            ("MEDIDA registro_d_inexistente mediana=nan", "una MEDIDA con nan da la linea del filtro"),
            ("MEDIDA registro_d_inexistente mediana=1e3", "una MEDIDA con exponente da la linea del filtro"),
            ("MEDIDA registro_d_inexistente mediana=1.0 ", "una MEDIDA con un espacio final da la linea del filtro"),
            # S1: la cota del número. 7 cifras enteras y 3 decimales caben
            # (el control valido_cota de abajo); 8 cifras o 4 decimales no.
            ("MEDIDA registro_d_inexistente n=12345678", "una MEDIDA con 8 cifras enteras da la linea del filtro"),
            ("MEDIDA registro_d_inexistente mediana=1.2345",
             "una MEDIDA con 4 decimales da la linea del filtro")):
        negativo(publicar_bateria("prueba", ["PASA  x", linea_mala], sin_formas) == ([linea_medida], True),
                 control_medida, f"medida: {texto}")
    valido_cota = "MEDIDA registro_d_inexistente mediana=-1234567.891 n=1234567"
    caso(publicar_bateria("prueba", [valido_cota], sin_formas) == ([valido_cota], False),
         "medida: 7 cifras enteras y 3 decimales caben en la forma cerrada")
    # Un token de 43 caracteres generado aquí, nunca leído del PC ni impreso:
    # como texto libre lo para el detector de forma antes que la forma cerrada.
    token_medida = secrets.token_urlsafe(32)
    lineas_tm, _ = publicar_bateria("prueba", ["PASA  x", f"MEDIDA registro_d_inexistente {token_medida}"],
                                    sin_formas)
    negativo(lineas_tm == [("SIN CONCLUSION filtro: posible secreto en la salida de prueba "
                            "(forma: base64url de 43 o mas, linea 1)")]
             and not any(token_medida in linea for linea in lineas_tm), control_medida,
             "medida: una MEDIDA con un token de 43 caracteres da la linea del filtro, sin el token")
    # Un número de 43 cifras: con la cota ya no tiene la forma cerrada, pero
    # lo para antes el detector de forma, que actúa primero.
    negativo(publicar_bateria("prueba", ["PASA  x", "MEDIDA registro_d_inexistente n=" + "1234567890" * 4 + "123"],
                              sin_formas)
             == ([("SIN CONCLUSION filtro: posible secreto en la salida de prueba "
                   "(forma: base64url de 43 o mas, linea 1)")], True), control_medida,
             "medida: una MEDIDA con un numero de 43 cifras la para el detector de forma")
    # El detector exacto sobre una MEDIDA con forma cerrada: un secreto
    # sintético con forma de número (7 cifras, punto y 3 cifras: 11
    # caracteres, porque el exacto ignora los valores de menos de 8), que el de
    # forma no ve. Es el caso que demuestra que la MEDIDA pasa por los
    # detectores (lo rompe el mutante "MEDIDA sin detectores"). Su control: la
    # línea tiene la forma cerrada y la misma MEDIDA con otro número sale
    # intacta con las mismas formas.
    with tempfile.TemporaryDirectory() as temporal:
        directorio = pathlib.Path(temporal) / "secrets"
        directorio.mkdir()
        cifras = ("".join(secrets.choice("0123456789") for _ in range(7)) + "."
                  + "".join(secrets.choice("0123456789") for _ in range(3)))
        (directorio / "sintetico.txt").write_text(cifras, encoding="ascii")
        formas_cifras = leer_secretos(directorio)
        otra = "MEDIDA registro_d_inexistente n=7"
        control_cifras = (control_medida and detector_forma(f"MEDIDA registro_d_inexistente n={cifras}") is None
                          and medida_cerrada(f"MEDIDA registro_d_inexistente n={cifras}")
                          and publicar_bateria("prueba", ["PASA  x", otra], formas_cifras)
                          == (["PASA  x", otra], False))
        negativo(publicar_bateria("prueba", ["PASA  x", f"MEDIDA registro_d_inexistente n={cifras}"], formas_cifras)
                 == ([("SIN CONCLUSION filtro: posible secreto en la salida de prueba "
                       "(exacto: fuera del conjunto, linea 1)")], True), control_cifras,
                 "medida: una MEDIDA con forma cerrada y un secreto con forma de numero la para el detector exacto")

    # -- Funciones MEDIDA de las baterías: copia de referencia (C2a) --------
    # publicar_medida (S2): un valor no finito o que falta no llega a la línea
    # MEDIDA y queda anotado en una sangrada. Control: con valores finitos sale
    # la línea literal y pasa el filtro.
    def salida_de(valores):
        capturada = io.StringIO()
        with contextlib.redirect_stdout(capturada):
            publicar_medida("registro_d_inexistente", valores)
        return capturada.getvalue().splitlines()

    control_publicar = salida_de({"mediana": 1.5, "n": 3}) == ["MEDIDA registro_d_inexistente mediana=1.500 n=3"]
    caso(control_publicar and publicar_bateria("prueba", salida_de({"mediana": 1.5, "n": 3}), sin_formas)[1] is False,
         "medida: publicar_medida da la linea literal con valores finitos y el filtro la publica")
    negativo(salida_de({"mediana": 1.5, "riq": float("inf"), "ic_inf": float("nan"), "ic_sup": None, "n": 3})
             == ["   MEDIDA registro_d_inexistente: sin riq (valor no finito)",
                 "   MEDIDA registro_d_inexistente: sin ic_inf (valor no finito)",
                 "   MEDIDA registro_d_inexistente: sin ic_sup (sin valor)",
                 "MEDIDA registro_d_inexistente mediana=1.500 n=3"], control_publicar,
             "medida: publicar_medida salta inf, nan y None y los anota en lineas sangradas")
    negativo(salida_de({"mediana": None}) == ["   MEDIDA registro_d_inexistente: sin mediana (sin valor)"],
             control_publicar, "medida: publicar_medida sin ningun par no imprime ninguna linea MEDIDA")
    # resumen_muestras: cuartiles "inclusive" de [1, 2, 3, 4]: Q1 = 1,75 y
    # Q3 = 3,25, así que riq = 1,5; mediana 2,5. Literales escritos a mano.
    caso(resumen_muestras([4.0, 1.0, 3.0, 2.0]) == {"mediana": 2.5, "riq": 1.5, "n": 4},
         "medida: resumen_muestras da mediana 2.5, riq 1.5 (inclusive) y n 4 con [1, 2, 3, 4]")
    caso(resumen_muestras([]) == {"mediana": None, "riq": None, "n": 0}
         and resumen_muestras([7.0]) == {"mediana": 7.0, "riq": None, "n": 1},
         "medida: resumen_muestras sin muestras o con una deja None donde no hay valor")
    # intervalo_mediana: los rangos de la tabla binomial al 95 % (escritos a
    # mano, no derivados del código): n = 6 -> (1, 6); n = 10 -> (2, 9);
    # n = 20 -> (6, 15); n = 40 -> (14, 27); n = 5 -> no hay intervalo.
    # Con las muestras 1..n, el valor de cada rango es el propio rango.
    control_ic = intervalo_mediana([6, 5, 4, 3, 2, 1]) == (1, 6)
    caso(control_ic, "medida: intervalo de la mediana con n = 6 es [x(1), x(6)]")
    for n_ic, esperado_ic in ((10, (2, 9)), (20, (6, 15)), (40, (14, 27))):
        negativo(intervalo_mediana(list(range(n_ic, 0, -1))) == esperado_ic, control_ic,
                 f"medida: intervalo de la mediana con n = {n_ic} es {esperado_ic}")
    negativo(intervalo_mediana([1, 2, 3, 4, 5]) is None, control_ic,
             "medida: con n = 5 no hay intervalo de la mediana al 95 %")
    negativo(intervalo_mediana([3, 1, 4, 1, 5, 9, 2, 6, 5, 3]) == (1, 6), control_ic,
             "medida: intervalo de la mediana con datos desordenados y repetidos (n = 10) es (1, 6)")
    caso(resumen_pareado([-1.0, 0.0, 1.0, 2.0, 3.0, 4.0])
         == {"mediana": 1.5, "riq": 2.5, "n": 6, "ic_inf": -1.0, "ic_sup": 4.0},
         "medida: resumen_pareado junta mediana, riq, n y los extremos del intervalo")

    # -- Registro P1 y P2 (plan diez v3.3, §3.7; v3.4, §3.2 y §3.3; v3.6) ---
    # intervalo_mediana_99: rangos de la tabla binomial al 99 % (v3.2, §1.1),
    # escritos a mano: n = 8 -> (1, 8); n = 40 -> (12, 29); n = 60 ->
    # (20, 41); n = 80 -> (29, 52); n = 7 -> no hay intervalo.
    control_ic99 = intervalo_mediana_99(list(range(8, 0, -1))) == (1, 8)
    caso(control_ic99, "medida: intervalo de la mediana al 99 % con n = 8 es [x(1), x(8)]")
    for n_ic, esperado_ic in ((40, (12, 29)), (60, (20, 41)), (80, (29, 52))):
        negativo(intervalo_mediana_99(list(range(n_ic, 0, -1))) == esperado_ic, control_ic99,
                 f"medida: intervalo de la mediana al 99 % con n = {n_ic} es {esperado_ic}")
    negativo(intervalo_mediana_99([1, 2, 3, 4, 5, 6, 7]) is None, control_ic99,
             "medida: con n = 7 no hay intervalo de la mediana al 99 %")
    caso(resumen_pareado_99([-1.0, 0.0, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0])
         == {"mediana": 2.5, "riq": 3.5, "n": 8, "ic_inf": -1.0, "ic_sup": 6.0},
         "medida: resumen_pareado_99 junta mediana, riq, n y los extremos del intervalo al 99 %")
    # Veredictos en µs enteros con los literales sellados de registro d),
    # escritos aquí a mano: banda 500, tolerancia 1000, control [1500, 2500].
    # Cada caso de frontera rompe una sola condición; su control es un caso
    # claro del mismo veredicto.
    control_caminos = (veredicto_entre_caminos((-100, 200), 500) == "PASA"
                       and veredicto_entre_caminos((600, 900), 500) == "FALLA"
                       and veredicto_entre_caminos((300, 600), 500) == "SIN CONCLUSION")
    caso(control_caminos, "tiempos: entre caminos (-100, 200) us da PASA, (600, 900) FALLA y (300, 600) SIN CONCLUSION")
    negativo(veredicto_entre_caminos((-500, 100), 500) == "SIN CONCLUSION", control_caminos,
             "tiempos: entre caminos (-500, 100) us da SIN CONCLUSION")
    negativo(veredicto_entre_caminos((-499, 499), 500) == "PASA", control_caminos,
             "tiempos: entre caminos (-499, 499) us da PASA")
    negativo(veredicto_entre_caminos(None, 500) == "SIN CONCLUSION", control_caminos,
             "tiempos: entre caminos sin intervalo da SIN CONCLUSION")
    control_422 = (veredicto_camino_422((200, 500), 1000) == "PASA"
                   and veredicto_camino_422((800, 1100), 1000) == "SIN CONCLUSION")
    caso(control_422, "tiempos: camino menos 422 (200, 500) us da PASA y (800, 1100) SIN CONCLUSION")
    negativo(veredicto_camino_422((800, 1000), 1000) == "SIN CONCLUSION", control_422,
             "tiempos: camino menos 422 (800, 1000) us da SIN CONCLUSION")
    negativo(veredicto_camino_422((800, 999), 1000) == "PASA", control_422,
             "tiempos: camino menos 422 (800, 999) us da PASA")
    negativo(veredicto_camino_422((1000, 1300), 1000) == "FALLA", control_422,
             "tiempos: camino menos 422 (1000, 1300) us da FALLA")
    control_brazo = (veredicto_control((1900, 2100), 1500, 2500) == "PASA"
                     and veredicto_control((1400, 2000), 1500, 2500) == "SIN CONCLUSION")
    caso(control_brazo, "tiempos: control (1900, 2100) us da PASA y (1400, 2000) SIN CONCLUSION")
    negativo(veredicto_control((1500, 2000), 1500, 2500) == "PASA", control_brazo,
             "tiempos: control (1500, 2000) us da PASA")
    negativo(veredicto_control((2000, 2500), 1500, 2500) == "PASA", control_brazo,
             "tiempos: control (2000, 2500) us da PASA")
    negativo(veredicto_control((2001, 2501), 1500, 2500) == "SIN CONCLUSION", control_brazo,
             "tiempos: control (2001, 2501) us da SIN CONCLUSION")
    negativo(veredicto_control((2100, 2600), 1500, 2500) == "SIN CONCLUSION", control_brazo,
             "tiempos: control (2100, 2600) us da SIN CONCLUSION")
    # Parada: miradas (40, 60, 80) y anchura de 200 µs, a mano.
    estrechos = [(0, 100)] * 7
    control_parada = (decidir_parada(estrechos, 40, (40, 60, 80), 200) == "parar"
                      and decidir_parada([(0, 250)] + estrechos[1:], 40, (40, 60, 80), 200) == "seguir")
    caso(control_parada, "tiempos: a 40 muestras con los 7 IC estrechos para y con uno de 250 us sigue")
    negativo(decidir_parada([(0, 200)] + estrechos[1:], 40, (40, 60, 80), 200) == "seguir", control_parada,
             "tiempos: una anchura de 200 us exacta sigue midiendo")
    negativo(decidir_parada([(0, 199)] + estrechos[1:], 60, (40, 60, 80), 200) == "parar", control_parada,
             "tiempos: una anchura de 199 us para a 60 muestras")
    negativo(decidir_parada([None] + estrechos[1:], 40, (40, 60, 80), 200) == "seguir", control_parada,
             "tiempos: un IC que no existe sigue midiendo")
    negativo(decidir_parada(estrechos, 50, (40, 60, 80), 200) == "seguir", control_parada,
             "tiempos: fuera de las miradas sigue midiendo")
    negativo(decidir_parada([(0, 250)] + estrechos[1:], 80, (40, 60, 80), 200) == "parar", control_parada,
             "tiempos: a 80 muestras se decide con el IC")
    # P1: la colgada y la condición de fin, con un caso que rompe una sola
    # condición cada vez.
    control_colgada = clasificar_colgada({"error": "TimeoutError", "metodo": "POST", "ruta": "/x"}) == "colgada"
    caso(control_colgada, "colgada p: un TimeoutError del cliente da colgada")
    negativo(clasificar_colgada({"estado": 503, "ms": 3.0}) == "responde", control_colgada,
             "colgada p: una respuesta 503 da responde, no colgada")
    negativo(clasificar_colgada({"error": "ConnectionRefusedError"}) == "otro", control_colgada,
             "colgada p: un ConnectionRefusedError da otro, no colgada")
    estables = [(0.0, 3), (5.0, 3), (10.0, 3), (15.0, 3)]
    control_fin = condicion_fin(True, 0, estables, 15)
    caso(control_fin, "fin p: correo, 0 consultas activas y el recuento estable 15 s dan True")
    negativo(not condicion_fin(False, 0, estables, 15), control_fin, "fin p: sin el correo da False")
    negativo(not condicion_fin(True, 1, estables, 15), control_fin,
             "fin p: una consulta activa de canario-api da False")
    negativo(not condicion_fin(True, 0, [(0.0, 2), (5.0, 3), (10.0, 3), (15.0, 3)], 15), control_fin,
             "fin p: un recuento que cambia dentro de los 15 s da False")
    negativo(not condicion_fin(True, 0, estables[1:], 15), control_fin,
             "fin p: sin una muestra al comienzo de los 15 s da False")
    # n) de personal: el orden del grupo (plan diez v3.3, §4.2), con el plazo
    # de turno de 2000 ms y márgenes de 100 ms escritos aquí a mano. Tiempos
    # sintéticos en ms del reloj del cliente: 1 y 2 salen en 0 y responden en
    # 2010 y 2012; cada caso mueve solo el envío de 3 y 4 o el de las pruebas.
    def marcas_n(envio_34, envio_pruebas):
        return {"ocupantes_12": [{"inicio": 0.0, "fin_envio": 1.0, "respuesta": 2010.0},
                                 {"inicio": 0.5, "fin_envio": 1.5, "respuesta": 2012.0}],
                "ocupantes_34": [{"inicio": envio_34, "fin_envio": envio_34 + 1.0, "respuesta": 4030.0}] * 2,
                "pruebas": [{"inicio": envio_pruebas, "fin_envio": envio_pruebas + 1.0, "respuesta": 4040.0}] * 4}

    control_orden = clasificar_orden_n(marcas_n(520.0, 1021.0), 2000, 100, 100, 100) == (
        "valido", {"orden": 500.0, "tardio": 988.0, "temprano": 508.0})
    caso(control_orden, "orden n: 3 y 4 a 520 ms y las pruebas a 1021 ms dan valido con margenes 500, 988 y 508 ms")
    negativo(clasificar_orden_n(marcas_n(520.0, 521.0), 2000, 100, 100, 100)[0] == "SIN CONCLUSION", control_orden,
             "orden n: pruebas pegadas a 3 y 4 dan SIN CONCLUSION")
    negativo(clasificar_orden_n(marcas_n(520.0, 2121.0), 2000, 100, 100, 100)[0] == "SIN CONCLUSION", control_orden,
             "orden n: pruebas 1.6 s despues dan SIN CONCLUSION")
    negativo(clasificar_orden_n(marcas_n(5.0, 506.0), 2000, 100, 100, 100)[0] == "SIN CONCLUSION", control_orden,
             "orden n: 3 y 4 demasiado pronto dan SIN CONCLUSION")
    sin_respuesta = marcas_n(520.0, 1021.0)
    sin_respuesta["ocupantes_12"] = [{"inicio": 0.0, "fin_envio": 1.0}, {"inicio": 0.5, "fin_envio": 1.5}]
    negativo(clasificar_orden_n(sin_respuesta, 2000, 100, 100, 100)[0] == "SIN CONCLUSION", control_orden,
             "orden n: una marca que falta da SIN CONCLUSION")
    # n) de personal: la vigilancia (plan diez v3.4, §4.2; v3.5, §1.2; v3.6,
    # §2 y §3), con un hueco máximo de 50 ms escrito aquí a mano. Una muestra
    # cada 10 ms; cada sesión espera el transactionid con la tupla de su fila.
    def sesion_n(pid, ctid):
        return {"pid": pid, "tx": True, "tupla": False, "tuplas": [ctid] if ctid else []}

    def muestras_n(listas, paso_us=10000):
        return [{"t": i * paso_us, "e": sesiones} for i, sesiones in enumerate(listas)]

    mapa_n = {"(0,1)": 1, "(0,2)": 2, "(0,3)": 3, "(0,4)": 4}
    uno_dos = [sesion_n(101, "(0,1)"), sesion_n(102, "(0,2)")]
    tres_cuatro = [sesion_n(103, "(0,3)"), sesion_n(104, "(0,4)")]
    sana = [[], uno_dos, uno_dos, [], tres_cuatro, tres_cuatro, []]
    control_vigilancia = evaluar_vigilancia(muestras_n(sana), mapa_n, dict(mapa_n), [True, True], 50000) == (
        "PASA", {"maximo": 2, "muestras": 7, "hueco_us": 10000, "filas": 4, "fase_antes": 2, "fase_despues": 2,
                 "motivo": ""})
    caso(control_vigilancia, "vigilancia n: dos fases de 2 sesiones sobre las 4 filas dan PASA (maximo 2, hueco 10 ms)")

    def vigilancia_n(listas, paso_us=10000, final=None, cobertura=(True, True)):
        return evaluar_vigilancia(muestras_n(listas, paso_us), mapa_n, dict(mapa_n) if final is None else final,
                                  list(cobertura), 50000)[0]

    negativo(vigilancia_n([[], [*uno_dos, sesion_n(103, "(0,3)")], uno_dos, [], tres_cuatro, []]) == "FALLA",
             control_vigilancia, "vigilancia n: un maximo de 3 da FALLA")
    # El oráculo va antes que las precondiciones: 3 a la vez es FALLA aunque
    # el hueco deje la vigilancia sin cobertura.
    negativo(vigilancia_n([[], [*uno_dos, sesion_n(103, "(0,3)")], uno_dos, [], tres_cuatro, []], paso_us=60000)
             == "FALLA", control_vigilancia, "vigilancia n: un maximo de 3 con un hueco de 60 ms da FALLA")
    negativo(evaluar_vigilancia([{"t": 0, "e": uno_dos}, {"t": 10000}], mapa_n, dict(mapa_n), [True, True], 50000)[0]
             == "SIN CONCLUSION", control_vigilancia, "vigilancia n: una muestra sin sesiones da SIN CONCLUSION")
    negativo(vigilancia_n([[], uno_dos[:1], uno_dos[1:], [], tres_cuatro[:1], tres_cuatro[1:], []])
             == "SIN CONCLUSION", control_vigilancia, "vigilancia n: un maximo de 1 da SIN CONCLUSION")
    negativo(vigilancia_n(sana, paso_us=60000) == "SIN CONCLUSION", control_vigilancia,
             "vigilancia n: un hueco de 60 ms da SIN CONCLUSION")
    negativo(vigilancia_n([[], uno_dos, [], [sesion_n(103, None), sesion_n(104, None)], []]) == "SIN CONCLUSION",
             control_vigilancia, "vigilancia n: solo 2 filas vistas da SIN CONCLUSION")
    negativo(vigilancia_n([[], uno_dos, [], [*tres_cuatro, sesion_n(105, None)], []]) == "FALLA",
             control_vigilancia, "vigilancia n: una fase con 3 da FALLA")
    negativo(vigilancia_n([[], uno_dos, [sesion_n(105, "(9,9)")], tres_cuatro, []]) == "SIN CONCLUSION",
             control_vigilancia, "vigilancia n: una tupla fuera del mapa de ctid da SIN CONCLUSION")
    dos_tuplas = {"pid": 105, "tx": True, "tupla": False, "tuplas": ["(0,1)", "(0,2)"]}
    negativo(vigilancia_n([[], uno_dos, [dos_tuplas], tres_cuatro, []]) == "SIN CONCLUSION", control_vigilancia,
             "vigilancia n: dos tuplas en una sesion dan SIN CONCLUSION")
    negativo(vigilancia_n(sana, final={"(0,1)": 1, "(0,2)": 2, "(0,3)": 3, "(0,5)": 4}) == "SIN CONCLUSION",
             control_vigilancia, "vigilancia n: un ctid distinto al final da SIN CONCLUSION")
    negativo(vigilancia_n(sana, cobertura=(True, False)) == "SIN CONCLUSION", control_vigilancia,
             "vigilancia n: una cobertura incompleta da SIN CONCLUSION")
    # spa: la ventana de una navegación y la red en reposo (plan diez v3.4,
    # §5.1; v3.5, §3; v3.6, commit 4), con eventos sintéticos de la forma de
    # los de vigilar() en verificar_spa.py. Rutas, estados e ids escritos aquí
    # a mano; cada caso rompe una sola cosa de la pareja del control.
    lista, cuentas = "/v1/personal/solicitudes", "/v1/personal/usuarios"

    def evento_spa(tipo, identidad, ruta_api=lista, estado=200):
        evento = {"tipo": tipo, "metodo": "GET", "ruta": ruta_api, "t": 0.0, "pagina": "admin", "id": identidad}
        if tipo == "respuesta":
            evento["estado"] = estado
        return evento

    pareja = [evento_spa("peticion", 1), evento_spa("respuesta", 1)]
    control_ventana = ventana_navegacion(pareja, [("GET", lista, 200)]) == ("PASA", [["GET", lista, 200]])
    caso(control_ventana, "spa ventana: la pareja GET 200 de la lista da PASA")
    negativo(ventana_navegacion(pareja + [evento_spa("peticion", 2, cuentas), evento_spa("respuesta", 2, cuentas)],
                                [("GET", lista, 200)])[0] == "FALLA", control_ventana,
             "spa ventana: un GET de mas en la navegacion da FALLA")
    negativo(ventana_navegacion(pareja + [evento_spa("peticion", 2, cuentas)], [("GET", lista, 200)])[0]
             == "SIN CONCLUSION", control_ventana,
             "spa ventana: una peticion sin respuesta antes de la marca da SIN CONCLUSION")
    # La carrera de l) (run 49232412255): la respuesta llega a la ventana y
    # su petición salió antes.
    negativo(ventana_navegacion(pareja[1:], [("GET", lista, 200)])[0] == "FALLA", control_ventana,
             "spa ventana: una respuesta cuya peticion salio antes de la ventana da FALLA")
    negativo(ventana_navegacion([], [("GET", lista, 200)])[0] == "FALLA", control_ventana,
             "spa ventana: sin la pareja esperada da FALLA")
    negativo(ventana_navegacion([evento_spa("peticion", 1), evento_spa("respuesta", 1, estado=500)],
                                [("GET", lista, 200)])[0] == "FALLA", control_ventana,
             "spa ventana: la lista con 500 en vez de 200 da FALLA")
    negativo(ventana_navegacion([{k: v for k, v in e.items() if k != "id"} for e in pareja],
                                [("GET", lista, 200)])[0] == "SIN CONCLUSION", control_ventana,
             "spa ventana: un evento sin id da SIN CONCLUSION")
    # Dos GET iguales con las respuestas cruzadas: la identidad las empareja.
    cruzadas = [evento_spa("peticion", 1), evento_spa("peticion", 2), evento_spa("respuesta", 2),
                evento_spa("respuesta", 1)]
    negativo(ventana_navegacion(cruzadas, [("GET", lista, 200)] * 2)[0] == "PASA", control_ventana,
             "spa ventana: dos GET iguales con las respuestas cruzadas se emparejan por id")
    control_reposo = peticiones_abiertas([evento_spa("peticion", 1)]) == [["GET", lista]]
    caso(control_reposo, "spa reposo: una peticion sin cierre sigue abierta")
    con_fallo = [evento_spa("peticion", 1), evento_spa("fallo", 1)]
    negativo(peticiones_abiertas(con_fallo) == [] and ventana_navegacion(con_fallo, [("GET", lista, "fallo")])
             == ("PASA", [["GET", lista, "fallo"]]), control_reposo and control_ventana,
             "spa ventana: una peticion con requestfailed cierra su pareja")
    negativo(peticiones_abiertas([evento_spa("peticion", 1, "/assets/x.js")]) == [], control_reposo,
             "spa reposo: una peticion fuera de /v1/ no cuenta")
    # Segunda y tercera vuelta de C2d (QA M1 y caso 8): un "fallo_cuerpo" (el
    # cuerpo abortado de una petición ya respondida) se ignora siempre; un
    # "fallo" corriente nunca: cierra su pareja con el estado "fallo", y tras
    # una respuesta del mismo id es un evento de más. Y con esperados vacíos,
    # un evento da FALLA.
    negativo(ventana_navegacion(pareja + [evento_spa("fallo_cuerpo", 1)], [("GET", lista, 200)])
             == ("PASA", [["GET", lista, 200]]), control_ventana,
             "spa ventana: el cuerpo abortado de una peticion ya respondida no es un evento de mas")
    negativo(ventana_navegacion([evento_spa("fallo_cuerpo", 1)], []) == ("PASA", []), control_ventana,
             "spa ventana: un fallo_cuerpo sin su respuesta en la ventana se ignora")
    negativo(ventana_navegacion([evento_spa("peticion", 1), evento_spa("fallo", 1)], [("GET", lista, 200)])[0]
             == "FALLA", control_ventana,
             "spa ventana: un fallo de una peticion sin respuesta cierra su pareja como fallo y da FALLA")
    negativo(ventana_navegacion(pareja + [evento_spa("fallo", 1)], [("GET", lista, 200)])[0] == "FALLA",
             control_ventana, "spa ventana: una respuesta y un fallo del mismo id dan FALLA")
    negativo(ventana_navegacion(pareja, [])[0] == "FALLA", control_ventana,
             "spa ventana: con esperados vacios, un evento en la ventana da FALLA")

    # -- Detector exacto, con secretos sintéticos de la autoprueba ---------
    with tempfile.TemporaryDirectory() as temporal:
        directorio = pathlib.Path(temporal) / "secrets"
        directorio.mkdir()
        # Generado aquí con la misma función que scripts/generar_secretos.py
        # (token_hex(32)), nunca leído del PC; no se imprime.
        hmac_sintetico = secrets.token_hex(32)
        (directorio / "clave_hmac_codigos.txt").write_text(hmac_sintetico, encoding="ascii")
        # Un valor que la regla de forma no ve: demuestra que el exacto añade.
        corto = "Pr0ba-exacta-" + secrets.token_hex(4)
        (directorio / "sintetico.txt").write_text(corto, encoding="ascii")
        formas = leer_secretos(directorio)
        control_exacto = not detector_exacto("PASA  a) uno", formas) and detector_forma(f"PASA  {corto}") is None
        negativo(publicar_bateria("prueba", [f"PASA  x {hmac_sintetico}"], formas)[1], control_exacto,
                 "exacto: el hex de clave_hmac_codigos en una linea PASA se bloquea")
        negativo(detector_exacto(f"PASA  x {corto}", formas), control_exacto, "exacto: un secreto en claro se bloquea")
        negativo(publicar_bateria("prueba", ["PASA  a", f"PASA  x {corto}"], formas)
                 == ([("SIN CONCLUSION filtro: posible secreto en la salida de prueba (exacto: fuera del conjunto, "
                       "linea 1)")], True), control_exacto,
                 "exacto: la linea del filtro dice exacto, sin motivo de forma y sin el valor")
        negativo(detector_exacto(f"PASA  x {corto.encode().hex()}", formas), control_exacto,
                 "exacto: un secreto en hex se bloquea")
        negativo(detector_exacto("PASA  x " + base64.b64encode(corto.encode()).decode(), formas), control_exacto,
                 "exacto: un secreto en base64 se bloquea")
        negativo(detector_exacto("PASA  x " + base64.b64encode(bytes.fromhex(hmac_sintetico)).decode(), formas),
                 control_exacto, "exacto: los bytes de una clave hex en base64 se bloquean")
        vacio = pathlib.Path(temporal) / "vacio"
        vacio.mkdir()
        try:
            leer_secretos(vacio)
            sin_valores = False
        except Parada as error:
            sin_valores = str(error) == "el detector exacto no tiene ningun valor: secrets/*.txt vacio"
        negativo(sin_valores, bool(formas), "exacto: sin ningun valor, PARADA")

    # -- Detector de forma ---------------------------------------------------
    hex64 = "a" * 32 + "0123456789abcdef" * 2
    control_forma = detector_forma("PASA  a) la imagen es caddy@sha256:" + hex64) is None
    caso(control_forma, "forma: @sha256:<64 hex> pasa")
    negativo(detector_forma("PASA  a) " + hex64) is not None, control_forma,
             "forma: el mismo hex de 64 fuera de sha256: se bloquea")
    base32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    control_b32 = detector_forma("PASA  a) " + base32[:31]) is None
    negativo(detector_forma("PASA  a) " + base32) == "base32 de 32 o mas", control_b32,
             "forma: un [A-Z2-7]{32} se bloquea (control: 31 no)")
    urlsafe = "AbC-_" * 8 + "xyz"
    control_url = detector_forma("PASA  a) " + urlsafe[:42]) is None
    negativo(detector_forma("PASA  a) " + urlsafe) == "base64url de 43 o mas", control_url,
             "forma: un urlsafe de 43 se bloquea (control: 42 no)")
    for subcadena in SUBCADENAS_SECRETO:
        negativo(detector_forma(f"PASA  a) {subcadena}x") == subcadena, control_forma,
                 f"forma: {subcadena} se bloquea")

    # -- Comprobador de resultado (C2 de la v3) ----------------------------
    bueno = b"PASA  a) uno\nRESULTADO GLOBAL: OK\n"
    control_c2 = comprobar_salida(bueno, 0) == []
    caso(control_c2, "comprobar: RESULTADO GLOBAL: OK con 0 es OK")
    malos = (
        (b"PASA  a\nRESULTADO GLOBAL: OK \n", 0, "OK con espacio final"),
        (b"PASA  a\r\nRESULTADO GLOBAL: OK\r\n", 0, "OK con \\r\\n"),
        (b"RESULTADO GLOBAL: OK\notra linea\n", 0, "OK seguido de otra linea"),
        (b"RESULTADO GLOBAL: NO OK (PARADA)\n", 0, "NO OK (PARADA) con 0"),
        (b"RESULTADO GLOBAL: OK\n", 1, "OK con 1"),
        (b"", 0, "vacia con 0"),
    )
    for datos, codigo, texto in malos:
        negativo(comprobar_salida(datos, codigo) != [], control_c2, f"comprobar: {texto} no es OK")
    vitest_bueno = "     Test Files  12 passed (12)\n      Tests  102 passed (102)\n"
    control_vitest = comprobar_vitest(vitest_bueno, 0) == []
    caso(control_vitest, "comprobar vitest: 102 pasadas con 0 es OK")
    negativo(comprobar_vitest(vitest_bueno.replace("102", "103"), 0) != [], control_vitest,
             "comprobar vitest: 103 no es OK")
    negativo(comprobar_vitest("      Tests  101 passed | 1 skipped (102)\n", 0) != [], control_vitest,
             "comprobar vitest: 1 saltada no es OK")
    negativo(comprobar_vitest(vitest_bueno, 1) != [], control_vitest, "comprobar vitest: codigo 1 no es OK")
    raro = "Tests 101 passed | 1 skipped | 0 todo (102)"
    negativo(resumenes_vitest(vitest_bueno + raro + chr(10) + "Tests  102 passed token_invitacion=x" + chr(10)
                              + "Tests ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" + chr(10))
             == ["Tests  102 passed (102)", raro], control_vitest,
             "vitest: se publica el resumen con [A-Za-z0-9 ()|] y sin forma de secreto, y nada mas")

    # -- Precontrol del modo hostil -----------------------------------------
    simulado = dict(ESPERADO_PRECONTROL)
    control_pre = evaluar_precontrol(simulado) == []
    caso(control_pre, "precontrol: con los literales no hay PARADA")
    simulado["umask"] = "0022"
    negativo(evaluar_precontrol(simulado) == ["PARADA precontrol: umask 0022, se esperaba 0077"], control_pre,
             "precontrol: una umask simulada de 0022 da PARADA precontrol")
    if os.name == "nt":
        no_ejecutado("precontrol real (umask 077 y chmod go-rwx): solo POSIX; se ejecuta en el runner")
    else:
        anterior = os.umask(0o022)
        try:
            with tempfile.TemporaryDirectory() as temporal:
                falso = pathlib.Path(temporal) / "checkout"
                (falso / "app").mkdir(parents=True)
                (falso / "app" / "cripto.py").write_bytes(b"x")
                os.chmod(falso, 0o755)
                os.chmod(falso / "app" / "cripto.py", 0o644)
                os.umask(0o077)
                cerrar_checkout(falso)
                caso(evaluar_precontrol(medir_precontrol(falso, pathlib.Path(temporal))) == [],
                     "precontrol real: con umask 077 y go-rwx el checkout cumple los literales")
        finally:
            os.umask(anterior)

    # -- Guarda de secrets/ (opción a) ---------------------------------------
    listado = "secrets/.gitkeep" + chr(10) + "secrets/README.md" + chr(10)

    def git_falso(ls_files=listado, diff=0):
        def orden(*args):
            return (0, ls_files) if args[0] == "ls-files" else (diff, "")
        return orden

    def guarda(raiz, git):
        try:
            guarda_secrets(raiz, git)
            return "sin parada"
        except Parada as error:
            return str(error)

    with tempfile.TemporaryDirectory() as temporal:
        raiz_falsa = pathlib.Path(temporal)
        sec = raiz_falsa / "secrets"
        sec.mkdir()
        for nombre in VERSIONADOS_SECRETS:
            (sec / nombre).write_bytes(b"versionado")
        control_guarda = guarda(raiz_falsa, git_falso()) == "sin parada"
        caso(control_guarda, "guarda: con solo .gitkeep y README.md sin cambios no hay PARADA")
        (sec / "clave_maestra.txt").write_bytes(b"x")
        negativo(guarda(raiz_falsa, git_falso()) == "secrets/ contiene 3 entradas, se esperaban solo .gitkeep y README.md",
                 control_guarda, "guarda: un fichero mas en secrets/ da PARADA")
        (sec / "clave_maestra.txt").unlink()
        negativo(guarda(raiz_falsa, git_falso(diff=1)) == "secrets/ difiere de HEAD", control_guarda,
                 "guarda: un versionado con cambios respecto a HEAD da PARADA")
        negativo(guarda(raiz_falsa, git_falso(ls_files="secrets/.gitkeep" + chr(10)))
                 == "git ls-files secrets/ no da exactamente .gitkeep y README.md", control_guarda,
                 "guarda: un versionado que no esta en git ls-files da PARADA")
        (sec / "README.md").unlink()
        (sec / "README.md").mkdir()
        negativo(guarda(raiz_falsa, git_falso()) == "secrets/README.md no es un fichero normal", control_guarda,
                 "guarda: un versionado que no es un fichero normal da PARADA")
        (sec / "README.md").rmdir()
        negativo(guarda(raiz_falsa, git_falso()).startswith("secrets/ contiene 1 entradas"), control_guarda,
                 "guarda: falta un versionado, PARADA")
    with tempfile.TemporaryDirectory() as temporal:
        negativo(guarda(pathlib.Path(temporal), git_falso()) == "secrets/ no es el directorio versionado",
                 control_guarda, "guarda: sin secrets/, PARADA")

    # -- Errores inesperados en main: solo el tipo, nunca la traza -------------
    salida_main = io.StringIO()
    with tempfile.TemporaryDirectory() as temporal:
        inexistente = str(pathlib.Path(temporal) / "no_existe.txt")
        with contextlib.redirect_stdout(salida_main):
            codigo_main = main(["comprobar", inexistente, "0"])
    salida_ok = io.StringIO()
    with tempfile.TemporaryDirectory() as temporal:
        buena = pathlib.Path(temporal) / "buena.txt"
        buena.write_bytes(b"RESULTADO GLOBAL: OK" + bytes([10]))
        with contextlib.redirect_stdout(salida_ok):
            codigo_ok = main(["comprobar", str(buena), "0"])
    negativo(codigo_main == 1 and salida_main.getvalue().splitlines()
             == ["ERROR INESPERADO: FileNotFoundError", "RESULTADO GLOBAL: NO OK"],
             codigo_ok == 0 and salida_ok.getvalue().splitlines() == ["RESULTADO GLOBAL: OK"],
             "main: una excepcion inesperada imprime solo su tipo, sin traza, y sale con 1")

    # -- K4: NO EJECUTADO en el runner ------------------------------------------
    # Línea informativa, no un PASA: aquí no se comprueba nada (lo hace
    # no_ejecutado en cada caso), y un caso(True, ...) sería tautológico.
    if en_runner:
        p("   K4: en el runner los NO EJECUTADO cuentan como SIN CONCLUSION")
    else:
        p("   K4: fuera del runner, los NO EJECUTADO son informativos")

    try:
        comprobar_runner({"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"})
        control_runner = True
    except Parada:
        control_runner = False
    try:
        comprobar_runner({"GITHUB_ACTIONS": "true"})
        runner_mal = False
    except Parada:
        runner_mal = True
    negativo(runner_mal, control_runner, "runner: sin RUNNER_ENVIRONMENT=github-hosted, PARADA")

    # -- C1 obligatoria (S2) -------------------------------------------------
    control_c1 = comprobar_c1("x", "PASA  a\n   C1: 5 entradas comprobadas\n") == []
    caso(control_c1, "C1: con la linea C1 y n > 0 no hay FALLA")
    negativo(comprobar_c1("x", "PASA  a\n   C1: Windows, los modos los fija Docker Desktop (sin comprobar)\n")
             == ["FALLA C1 no aplicado en x"], control_c1, "C1: la linea de Windows da FALLA")
    negativo(comprobar_c1("x", "PASA  a\n") == ["FALLA C1 no aplicado en x"], control_c1,
             "C1: una salida sin la linea C1 da FALLA")
    negativo(comprobar_c1("x", "   C1: 0 entradas comprobadas\n") == ["FALLA C1 no aplicado en x"], control_c1,
             "C1: con 0 entradas da FALLA")

    # -- Marcador de C8a (W1) -------------------------------------------------
    marcadores = {"x": "MARCADOR-SINTETICO"}
    control_c8a = lineas_c8a("x", "   detalle MARCADOR-SINTETICO\n", marcadores) == [
        "PASA  C8a x: motivo de permisos MARCADOR-SINTETICO"]
    caso(control_c8a, "C8a: con el marcador en la salida completa sale la linea fija")
    negativo(lineas_c8a("x", "   otro motivo\n", marcadores) == [], control_c8a, "C8a: sin el marcador no sale nada")

    # -- Literal F401 de ruff (S3) ------------------------------------------
    control_ruff = lineas_ruff("All checks passed!\n", 0) == ["PASA  ruff: All checks passed!"]
    caso(control_ruff, "ruff: All checks passed! con 0 da PASA")
    negativo(lineas_ruff("tests/unit/test_cripto.py:1:8: F401 [*] `os` imported but unused\nFound 1 error.\n", 1)
             == ["FALLA ruff: All checks passed! no aparece", "FALLA ruff: F401 en tests/unit/test_cripto.py",
                 "FALLA ruff: F401 x1"],
             control_ruff, "ruff: un F401 en tests/unit/test_cripto.py da su literal")
    # Códigos de los hallazgos (oleada 1, §4): el código y la cuenta, nunca la ruta.
    negativo(lineas_ruff("tests/a.py:1:1: EXE001 Shebang is present but file is not executable\n"
                         "scripts/b.py:1:1: EXE001 Shebang is present but file is not executable\nFound 2 errors.\n", 1)
             == ["FALLA ruff: All checks passed! no aparece", "FALLA ruff: EXE001 x2"], control_ruff,
             "ruff: dos lineas EXE001 dan FALLA ruff: EXE001 x2, sin la ruta")
    negativo(lineas_ruff("tests/a.py:1:1: codigo-raro mensaje\n", 1)
             == ["FALLA ruff: All checks passed! no aparece", "FALLA ruff: hallazgo con forma desconocida x1"],
             control_ruff, "ruff: un codigo con otra forma sale como hallazgo con forma desconocida")

    # -- C5: el stat literal de las imágenes (oleada 1, §3 y §5) --------------
    def informe_c5(imagen, codigo, salida):
        capturada = io.StringIO()
        with contextlib.redirect_stdout(capturada):
            resultado = informar_c5(imagen, codigo, salida)
        return resultado, capturada.getvalue().splitlines()

    # El Dockerfile del control de C5 (oleada 1b, §2.6): literal escrito a mano.
    caso(dockerfile_control_c5("B") == "FROM B\nCOPY arbol/ /c/\nRUN find /c -type d -exec chmod 0755 {} + && "
                                       "find /c -type f -exec chmod 0644 {} +\n",
         "C5: el Dockerfile del control es el literal, con la orden de los Dockerfile sobre /c")
    salida_api = ("755 0 /srv/app\n755 0 /srv/app/plantillas\n644 0 /srv/app/principal.py\n"
                  "644 0 /srv/app/plantillas/base.html\n")
    control_c5 = informe_c5("api", 0, salida_api) == (True, ["PASA  C5 api: modos literales"])
    caso(control_c5, "C5: la salida literal esperada de la API da PASA")
    caso(informe_c5("proxy", 0, "644 0 /etc/caddy/Caddyfile\n644 0 /etc/caddy/comun.caddy\n755 0 /srv/estatico\n"
                                "644 0 /srv/estatico/canario.css\n") == (True, ["PASA  C5 proxy: modos literales"]),
         "C5: la salida literal esperada del proxy da PASA")
    negativo(informe_c5("api", 0, salida_api.replace("644 0 /srv/app/principal.py", "600 0 /srv/app/principal.py"))
             == (False, ["FALLA C5 api: /srv/app/principal.py no es 644"]), control_c5,
             "C5: con 600 /srv/app/principal.py da exactamente FALLA C5 api: /srv/app/principal.py no es 644")
    negativo(informe_c5("api", 0, salida_api.replace("644 0 /srv/app/plantillas/base.html\n", ""))
             == (False, ["FALLA C5 api: /srv/app/plantillas/base.html no es 644"]), control_c5,
             "C5: con una linea de menos da FALLA y no PASA")
    negativo(informe_c5("api", 0, salida_api.replace("644 0 /srv/app/principal.py", "644 1000 /srv/app/principal.py"))
             == (False, ["FALLA C5 api: /srv/app/principal.py no es de uid 0"]), control_c5,
             "C5: un fichero que no es de root da FALLA")
    negativo(informe_c5("api", 1, salida_api) == (False, ["FALLA C5 api: stat salio con 1"]), control_c5,
             "C5: stat con un codigo distinto de 0 da FALLA")

    # -- Auditoría de dependencias (C5, commit 1) -----------------------------
    # La salida de auditar_dependencias.py pasa por el mismo filtro que una
    # batería. Oráculo literal, escrito a mano con las líneas del negativo N2
    # (fast-uri): la línea FALLA, con las severidades y las fechas, se
    # publica; el identificador del aviso y el paquete, sangrados, no.
    salida_auditoria = (
        b"=== c) npm audit sobre spa/package-lock.json\n"
        b"   C1: 2 entradas comprobadas\n"
        b"PASA  c) control: npm audit detecta GHSA-39pv-4j6c-2g6v en un lock con @angular/common 22.0.0 y da "
        b"FALLA con su fecha\n"
        b"FALLA c) spa/package-lock.json: 4 avisos de npm audit: low x2 arreglo elegible el 2026-11-02; "
        b"moderate x2 arreglo elegible el 2026-11-02\n"
        b"   GHSA-xhq7-xmqj-769h fast-uri 3.1.8 low: arreglo elegible el 2026-11-02 (primera arreglada 3.1.9, "
        b"publicada el 2026-10-19)\n"
        b"RESULTADO GLOBAL: NO OK (hay FALLA o SIN CONCLUSION)\n")
    publicadas_auditoria, filtrada_auditoria = publicar_bateria("auditoria npm", filtrar(salida_auditoria), frozenset())
    control_auditoria = not filtrada_auditoria and publicadas_auditoria == [
        "=== c) npm audit sobre spa/package-lock.json",
        ("PASA  c) control: npm audit detecta GHSA-39pv-4j6c-2g6v en un lock con @angular/common 22.0.0 y da FALLA "
         "con su fecha"),
        ("FALLA c) spa/package-lock.json: 4 avisos de npm audit: low x2 arreglo elegible el 2026-11-02; moderate x2 "
         "arreglo elegible el 2026-11-02"),
        "RESULTADO GLOBAL: NO OK (hay FALLA o SIN CONCLUSION)"]
    caso(control_auditoria, "auditoria: la salida de npm audit publica sus lineas PASA, FALLA y RESULTADO y ningun "
                            "detector salta")
    negativo(not any("GHSA-xhq7-xmqj-769h" in linea or "fast-uri" in linea for linea in publicadas_auditoria),
             control_auditoria, "auditoria: el identificador del aviso y el paquete, sangrados, no se publican")
    negativo(comprobar_salida(salida_auditoria, 1)
             == ["codigo de salida 1", "la ultima linea no es RESULTADO GLOBAL: OK"],
             control_auditoria, "auditoria: una FALLA deja el job en rojo (codigo 1 y la ultima linea no es OK)")
    negativo(comprobar_c1("auditoria npm", "PASA  x\n") == ["FALLA C1 no aplicado en auditoria npm"],
             comprobar_c1("auditoria npm", salida_auditoria.decode("utf-8")) == []
             and {"auditoria pip", "auditoria npm"} <= set(OBLIGADOS_C1),
             "auditoria: sin la linea C1 da FALLA C1 no aplicado en auditoria npm")
    uso = io.StringIO()
    with contextlib.redirect_stdout(uso):
        rechazos = [main(["auditoria"]), main(["auditoria", "yarn"]), main(["auditoria", "pip", "npm"])]
        control_uso = main(["desconocida"]) == 2
    negativo(rechazos == [2, 2, 2], control_uso,
             "auditoria: sin modo, con un modo fuera de pip y npm o con dos modos da el uso y el codigo 2")

    # -- PENDIENTE en el filtro (plan C5.4 v2.1) -------------------------------
    # La salida de verificar_escaneos.py con una PENDIENTE y el resumen de
    # terminar(): la línea PENDIENTE y la cabecera del resumen se publican, y
    # la sangrada, que repite el texto, no. Oráculo literal, escrito a mano: la
    # lista publicada exacta, para que un filtro que dejara fuera una de las
    # dos (o colara la sangrada) lo rompa.
    salida_pendiente = b"PENDIENTE x\nPENDIENTES (no cambian el resultado global): 1\n   x\n"
    publicadas_pendiente, filtrada_pendiente = publicar_bateria("prueba", filtrar(salida_pendiente), frozenset())
    control_pendiente = not filtrada_pendiente and publicadas_pendiente == [
        "PENDIENTE x", "PENDIENTES (no cambian el resultado global): 1"]
    caso(control_pendiente, "filtro: la salida con PENDIENTE publica exactamente sus dos lineas")
    negativo("   x" not in filtrar(salida_pendiente), control_pendiente,
             "filtro: la linea sangrada del resumen de PENDIENTES no se publica")

    # -- C7: junit y resumen del paso (plan C7 + SBOM v2.2, §2.2) -------------
    # Oráculos literales escritos a mano: el XML y el resumen enteros.
    cabecera_xml = '<?xml version="1.0" encoding="UTF-8"?>\n<testsuites>\n'
    pie_xml = "</testsuite>\n</testsuites>\n"
    xml_pasa = (cabecera_xml + '<testsuite name="prueba" tests="1" failures="0" errors="0">\n'
                '<testcase classname="prueba" name="PASA  a) uno"/>\n' + pie_xml)
    control_junit = junit_de("prueba", ["=== a) seccion", "PASA  a) uno", "RESULTADO GLOBAL: OK"]) == xml_pasa
    caso(control_junit, "junit: un PASA sale como testcase sin hijos y las lineas que no son de resultado no entran")
    negativo(junit_de("prueba", ["PASA  a) uno", "SIN CONCLUSION b) dos"])
             == (cabecera_xml + '<testsuite name="prueba" tests="2" failures="0" errors="1">\n'
                 '<testcase classname="prueba" name="PASA  a) uno"/>\n'
                 '<testcase classname="prueba" name="SIN CONCLUSION b) dos"><error message="SIN CONCLUSION"/>'
                 "</testcase>\n" + pie_xml), control_junit,
             "junit: un SIN CONCLUSION sale como error, nunca como exito")
    negativo(junit_de("prueba", ["FALLA c) tres", "PARADA: motivo"])
             == (cabecera_xml + '<testsuite name="prueba" tests="2" failures="1" errors="1">\n'
                 '<testcase classname="prueba" name="FALLA c) tres"><failure message="FALLA"/></testcase>\n'
                 '<testcase classname="prueba" name="PARADA: motivo"><error message="PARADA"/></testcase>\n'
                 + pie_xml), control_junit,
             "junit: una FALLA sale como failure y una PARADA como error")
    negativo(junit_de("prueba", ["PASA  a) x\x01y\ufffez <&\"'>"])
             == (cabecera_xml + '<testsuite name="prueba" tests="1" failures="0" errors="0">\n'
                 '<testcase classname="prueba" name="PASA  a) xyz &lt;&amp;&quot;&apos;&gt;"/>\n' + pie_xml),
             control_junit, "junit: U+0001 y U+FFFE, que XML 1.0 no admite, se quitan y el resto se escapa")
    with tempfile.TemporaryDirectory() as temporal:
        informes = pathlib.Path(temporal)
        control_escribir = (escribir_junit("prueba", ["PASA  a) uno"], frozenset(), informes / "bien") is None
                            and (informes / "bien" / "prueba.xml").read_text(encoding="utf-8") == xml_pasa)
        caso(control_escribir, "junit: el junit limpio se escribe tal cual en <job>.xml")
        negativo(escribir_junit("prueba", ["PASA  a) uno secret=x"], frozenset(), informes / "mal")
                 == ("forma", "secret=", 3) and not (informes / "mal").exists(), control_escribir,
                 "junit: una linea secret= que llegara al XML no se escribe y da su detector, su motivo y su linea")
        # Exención de la línea del filtro, por origen e igualdad (ronda 2,
        # seguridad C1 y C2, QA 2). Control: la línea fija exacta, pasada como
        # exenta, se escribe. Negativos: una línea que empieza como ella y
        # sigue con texto no queda exenta; la exenta sigue pasando por el
        # detector exacto; y sin el filtro saltado no hay línea exenta.
        fija = "SIN CONCLUSION filtro: posible secreto en la salida de prueba (forma: secret=, linea 1)"
        control_exenta = (escribir_junit("prueba", [fija], frozenset(), informes / "exenta", fija) is None
                          and (informes / "exenta" / "prueba.xml").exists()
                          and linea_exenta([fija], True) == fija)
        caso(control_exenta, "junit: la linea fija del filtro, exacta y con el filtro saltado, queda exenta y se escribe")
        negativo(escribir_junit("prueba", [fija + " secret=x"], frozenset(), informes / "larga", fija)
                 == ("forma", "secret=", 3) and not (informes / "larga").exists(), control_exenta,
                 "junit: una linea que empieza como la del filtro y sigue con texto no queda exenta")
        negativo(escribir_junit("prueba", [fija], frozenset({"posible secreto"}), informes / "exacta", fija)
                 == ("exacto", MOTIVO_FUERA, 3) and not (informes / "exacta").exists(), control_exenta,
                 "junit: la linea exenta sigue pasando por el detector exacto")
        negativo(linea_exenta([fija], False) is None, control_exenta,
                 "junit: sin el filtro saltado no hay ninguna linea exenta")

    # El camino real, publicar_y_comprobar, con un fichero limpio y con una
    # línea secret=: el junit y el resumen llevan lo publicado, nunca la
    # salida completa.
    def destinos_prueba(base, nombres=("api",)):
        (base / "origen").mkdir(exist_ok=True)
        return {"informes": base / "informes", "resumen": base / "resumen.md", "origen_sbom": base / "origen",
                "sbom": base / "sbom", "nombres_sbom": nombres,
                "origen_cobertura": base / "origen" / "canario_cobertura.xml", "cobertura": base / "cobertura"}

    def tubo(nombre, codigo, datos, base, nombres=("api",)):
        capturada = io.StringIO()
        with contextlib.redirect_stdout(capturada):
            ok_tubo = publicar_y_comprobar(nombre, nombre, codigo, datos, {}, frozenset(),
                                           destinos_prueba(base, nombres))
        junit = base / "informes" / f"{nombre}.xml"
        return (ok_tubo, capturada.getvalue().splitlines(),
                junit.read_text(encoding="utf-8") if junit.exists() else None,
                (base / "resumen.md").read_text(encoding="utf-8") if (base / "resumen.md").exists() else None,
                sorted(f.name for f in (base / "sbom").glob("*")) if (base / "sbom").exists() else [])

    linea_filtro_secret = "SIN CONCLUSION filtro: posible secreto en la salida de prueba (forma: secret=, linea 1)"
    with tempfile.TemporaryDirectory() as temporal:
        limpio = tubo("prueba", 0, b"=== a) seccion\nPASA  a) uno\nRESULTADO GLOBAL: OK\n", pathlib.Path(temporal))
    control_tubo = limpio == (True, ["=== a) seccion", "PASA  a) uno", "RESULTADO GLOBAL: OK"], xml_pasa,
                              "```\n=== a) seccion\nPASA  a) uno\nRESULTADO GLOBAL: OK\n```\n", [])
    caso(control_tubo, "junit: la bateria limpia deja su junit y su resumen literales")
    with tempfile.TemporaryDirectory() as temporal:
        con_secret = tubo("prueba", 0, b"=== a) seccion\nPASA  a) uno secret=x\nRESULTADO GLOBAL: OK\n",
                          pathlib.Path(temporal))
    negativo(con_secret[:3] == (False, [linea_filtro_secret],
                                cabecera_xml + '<testsuite name="prueba" tests="1" failures="0" errors="1">\n'
                                f'<testcase classname="prueba" name="{linea_filtro_secret}"><error message='
                                '"SIN CONCLUSION"/></testcase>\n' + pie_xml), control_tubo,
             "junit: con una linea secret= el junit solo lleva la linea del filtro")
    negativo(con_secret[3] == f"```\n{linea_filtro_secret}\n```\n", control_tubo,
             "resumen: con una linea secret= el resumen solo lleva la linea del filtro")
    control_valla = resumen_de(["PASA  a) uno"]) == "```\nPASA  a) uno\n```\n"
    caso(control_valla, "resumen: sin comillas invertidas la valla es de tres")
    negativo(resumen_de(["PASA  a) ```x```"]) == "````\nPASA  a) ```x```\n````\n", control_valla,
             "resumen: tres comillas invertidas quedan dentro de una valla de cuatro")

    # -- SBOM publicado (plan C7 + SBOM v2.2, §2.3 y §2.4) --------------------
    # Control: un SBOM literal limpio y COMPLETO (las 9 claves, vulnerabilities
    # vacía, un componente, ImageID y Labels com.docker.compose.service). Su
    # sha256 se calculó fuera (Get-FileHash) y se pegó a mano. Cada negativo
    # cambia una sola cosa del control.
    sbom_control = (
        b'{"$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json", "bomFormat": "CycloneDX", '
        b'"specVersion": "1.7", "serialNumber": "urn:uuid:3f2b8c1e-0d4a-4c6e-9b7a-1e2d3c4b5a69", "version": 1, '
        b'"metadata": {"timestamp": "2026-12-17T19:43:00+00:00", "tools": {"components": [{"type": "application", '
        b'"manufacturer": {"name": "Aqua Security Software Ltd."}, "group": "aquasecurity", "name": "trivy", '
        b'"version": "0.74.0"}]}, "component": {"bom-ref": "control", "type": "container", "name": "/img/api.tar", '
        b'"properties": [{"name": "aquasecurity:trivy:ImageID", '
        b'"value": "sha256:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}, '
        b'{"name": "aquasecurity:trivy:Labels:com.docker.compose.service", "value": "api"}]}}, '
        b'"components": [{"bom-ref": "pkg:pypi/fastapi@0.143.0", "type": "library", "name": "fastapi", '
        b'"version": "0.143.0", "purl": "pkg:pypi/fastapi@0.143.0", '
        b'"properties": [{"name": "aquasecurity:trivy:PkgType", "value": "python-pkg"}]}], '
        b'"dependencies": [{"ref": "pkg:pypi/fastapi@0.143.0", "dependsOn": []}], "vulnerabilities": []}\n'
    )
    sha_control = "dab6be288838ab263a8877d4071d45e0e8fff6047961dd50998b1021dd471f4d"
    linea_sbom_control = ("PASA  sbom: api (produccion) 1 componentes, imagen sha256:00112233445566778899aabbccddeeff"
                          "00112233445566778899aabbccddeeff, fichero sha256:" + sha_control)
    labels_secreto = sbom_control.replace(b"Labels:com.docker.compose.service", b"Labels:secreto")

    def publicar_prueba(variantes, nombres=None, formas_prueba=frozenset(), lector=leer_sbom):
        """publicar_sbom sobre un origen con los SBOM de variantes ({nombre:
        bytes}). Devuelve las líneas y {fichero: sha256} del destino."""
        with tempfile.TemporaryDirectory() as temporal:
            base = pathlib.Path(temporal)
            (base / "origen").mkdir()
            for nombre_sbom, contenido in variantes.items():
                (base / "origen" / f"{nombre_sbom}.cdx.json").write_bytes(contenido)
            lineas_sbom = publicar_sbom(base / "origen", base / "sbom", formas_prueba,
                                        tuple(variantes) if nombres is None else nombres, lector)
            destino = base / "sbom"
            publicados = ({f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(destino.glob("*"))}
                          if destino.exists() else {})
        return lineas_sbom, publicados

    control_sbom = publicar_prueba({"api": sbom_control}) == ([linea_sbom_control], {"api.cdx.json": sha_control})
    caso(control_sbom, "sbom: el SBOM de control, limpio y completo, se publica con su linea literal y su sha256")
    for variante, motivo_sbom, texto in (
            (labels_secreto, "propiedad fuera de la lista", "una propiedad Labels:secreto"),
            (sbom_control.replace(b'"vulnerabilities": []', b'"vulnerabilities": [{"id": "CVE-2026-0001"}]'),
             "vulnerabilities no vacia", "una vulnerabilidad"),
            (sbom_control.replace(b'"vulnerabilities": []}', b'"vulnerabilities": [], "annotations": []}'),
             "clave de primer nivel fuera de la lista", "una clave de primer nivel de mas"),
            (sbom_control.replace(b'"name": "fastapi"', b'"name": "fastapi secret=x"'), "subcadena de secreto",
             "secret= en el nombre de un componente"),
            (sbom_control.replace(b'{"name": "aquasecurity:trivy:ImageID", "value": "sha256:00112233445566778899aabb'
                                  b'ccddeeff00112233445566778899aabbccddeeff"}, ', b""),
             "ImageID ausente, repetido o con otra forma", "un SBOM sin ImageID"),
            (sbom_control.replace(b'"version": 1, ', b'"version": 1, "vulnerabilities": [{"id": "CVE-2026-0001"}], '),
             "clave duplicada", "vulnerabilities duplicada, primero con contenido y despues vacia"),
            (sbom_control.replace(b'"value": "python-pkg"', b'"value": NaN'), "valor de un tipo no admitido",
             "NaN como valor de una propiedad permitida"),
            (BOM_UTF8 + sbom_control, "BOM delante", "un BOM delante"),
            (sbom_control.replace(b'"name": "fastapi"', b'"name": "fast\xffapi"'), "UTF-8 invalido",
             "un byte UTF-8 invalido dentro del nombre de un componente")):
        negativo(publicar_prueba({"api": variante}) == ([f"SIN CONCLUSION sbom: api ({motivo_sbom})"], {}),
                 control_sbom, f"sbom: {texto} da SIN CONCLUSION ({motivo_sbom}) y ningun fichero")
    negativo(publicar_prueba({"api": sbom_control, "caddy": labels_secreto})
             == (["SIN CONCLUSION sbom: caddy (propiedad fuera de la lista)"], {}), control_sbom,
             "sbom: de dos SBOM, uno malo deja 0 ficheros (todo o nada)")
    negativo(publicar_prueba({"api": sbom_control.replace(b'"name": "/img/api.tar"', b'"name": "C:/Users/x/lock"')})
             == (["SIN CONCLUSION sbom: api (metadata.component.name distinto del literal)"], {}), control_sbom,
             "sbom: una ruta del anfitrion en metadata.component.name da SIN CONCLUSION y ningun fichero")
    negativo(publicar_prueba({"api": sbom_control}, nombres=("api", "redis"))
             == (["SIN CONCLUSION sbom: redis (no existe)"], {}), control_sbom,
             "sbom: un SBOM que no existe da SIN CONCLUSION (no existe) y 0 ficheros")
    # Su sha256, calculado fuera como el del control y pegado a mano.
    sin_vulnerabilidades = sbom_control.replace(b', "vulnerabilities": []', b"")
    sha_sin_vulnerabilidades = "af9a88895a40fcadf912b66ffe1cc90678a3b4b37fc4cdde1a884a8a10593386"
    negativo(publicar_prueba({"api": sin_vulnerabilidades})
             == ([linea_sbom_control.replace(sha_control, sha_sin_vulnerabilidades)],
                 {"api.cdx.json": sha_sin_vulnerabilidades}), control_sbom,
             "sbom: la variante sin vulnerabilities se publica")

    # Lectura única (S2a): el lector devuelve el limpio y después cambia el
    # origen por la variante Labels:secreto; el destino tiene que ser el limpio.
    def lector_que_cambia(ruta):
        leidos = ruta.read_bytes()
        ruta.write_bytes(labels_secreto)
        return leidos

    negativo(publicar_prueba({"api": sbom_control}, lector=lector_que_cambia)
             == ([linea_sbom_control], {"api.cdx.json": sha_control}), control_sbom,
             "sbom: se publican los bytes leidos una vez aunque el origen cambie despues")
    # La línea sbom con oráculo literal (§2.4, S3 y Q2): pasa los dos
    # detectores tal cual; sin el sha256: delante, la línea fija del filtro. Y
    # un secreto exacto en la línea (el sha256 del fichero como secreto
    # sintético) da la línea del filtro sin escribir nada.
    control_linea = publicar_bateria("sbom", [linea_sbom_control], frozenset()) == ([linea_sbom_control], False)
    caso(control_linea, "sbom: la linea literal del control pasa los dos detectores tal cual")
    negativo(publicar_bateria("sbom", [linea_sbom_control.replace("fichero sha256:", "fichero ")], frozenset())
             == ([("SIN CONCLUSION filtro: posible secreto en la salida de sbom (forma: hex de 64 fuera de sha256:, "
                  "linea 0)")], True), control_linea,
             "sbom: la misma linea con un hex de 64 sin sha256: delante da la linea literal del filtro")
    negativo(publicar_prueba({"api": sbom_control}, formas_prueba=frozenset({sha_control}))
             == (["SIN CONCLUSION filtro: posible secreto en la salida de sbom (exacto: fuera del conjunto, linea 0)"],
                 {}), control_sbom and control_linea,
             "sbom: un secreto exacto en la linea del SBOM da la linea del filtro y ningun fichero")
    # Estados de escaneos (Q3), por publicar_y_comprobar: con la batería NO
    # OK el SBOM limpio se publica; con el filtro saltado, ninguno.
    with tempfile.TemporaryDirectory() as temporal:
        base = pathlib.Path(temporal)
        (base / "origen").mkdir()
        (base / "origen" / "api.cdx.json").write_bytes(sbom_control)
        no_ok = tubo("escaneos", 1, b"   C1: 3 entradas comprobadas\nFALLA e) x\nRESULTADO GLOBAL: NO OK\n", base)
        con_sbom = (base / "sbom" / "api.cdx.json").read_bytes() if (base / "sbom" / "api.cdx.json").exists() else b""
    negativo(no_ok[0] is False and no_ok[1][-1:] == [linea_sbom_control] and no_ok[4] == ["api.cdx.json"]
             and hashlib.sha256(con_sbom).hexdigest() == sha_control, control_sbom,
             "sbom: con la bateria escaneos NO OK el SBOM limpio se publica")
    with tempfile.TemporaryDirectory() as temporal:
        base = pathlib.Path(temporal)
        (base / "origen").mkdir()
        (base / "origen" / "api.cdx.json").write_bytes(sbom_control)
        filtrada_sbom = tubo("escaneos", 0, b"PASA  e) uno secret=x\nRESULTADO GLOBAL: OK\n", base)
    negativo(filtrada_sbom[1] == [("SIN CONCLUSION filtro: posible secreto en la salida de escaneos "
                                  "(forma: secret=, linea 0)")] and filtrada_sbom[4] == [],
             control_sbom and no_ok[4] != [], "sbom: con el filtro de la bateria saltado no se publica ningun SBOM")
    # El SBOM de la SPA con sus listas (paso 0). Control: un extracto literal
    # del spa.cdx.json real del 18/12/2026, no el fichero entero (298 KB en la
    # autoprueba no se revisan a mano): las 9 claves y el metadata reales, el
    # componente sin versión que lleva Class y Type, @angular/core con group,
    # purl y sus propiedades, @bufbuild/protobuf (el único del real con la
    # licencia como "expression"; ninguno mezcla expression y license) y la
    # dependencia real de @angular/core. Todo copiado del real, nada añadido.
    # Su sha256 se calculó fuera (Get-FileHash) y se pegó a mano. Negativo,
    # con un solo cambio: un FilePath (propiedad que las imágenes sí admiten,
    # la SPA no) en @bufbuild/protobuf.
    sbom_spa = (
        b'{"$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json", "bomFormat": "CycloneDX", '
        b'"specVersion": "1.7", "serialNumber": "urn:uuid:e7f4b12a-6803-4e78-9b61-7f51167d37fb", "version": 1, '
        b'"metadata": {"timestamp": "2026-12-18T12:12:08+00:00", "tools": {"components": [{"type": "application", '
        b'"manufacturer": {"name": "Aqua Security Software Ltd."}, "group": "aquasecurity", "name": "trivy", '
        b'"version": "0.74.0"}]}, "component": {"bom-ref": "374c502a-a0ed-46f4-8d20-a6f138fda006", '
        b'"type": "application", "name": "/lock", '
        b'"properties": [{"name": "aquasecurity:trivy:SchemaVersion", "value": "2"}]}}, '
        b'"components": [{"bom-ref": "f4c66548-ebb8-4496-9ad6-b90b3f4a41ea", "type": "application", '
        b'"name": "package-lock.json", "properties": [{"name": "aquasecurity:trivy:Class", "value": "lang-pkgs"}, '
        b'{"name": "aquasecurity:trivy:Type", "value": "npm"}]}, '
        b'{"bom-ref": "pkg:npm/%40angular/core@22.2.2", "type": "library", "group": "@angular", "name": "core", '
        b'"version": "22.2.2", "licenses": [{"license": {"id": "MIT"}}], '
        b'"purl": "pkg:npm/%40angular/core@22.2.2", '
        b'"properties": [{"name": "aquasecurity:trivy:PkgID", "value": "@angular/core@22.2.2"}, '
        b'{"name": "aquasecurity:trivy:PkgType", "value": "npm"}]}, '
        b'{"bom-ref": "pkg:npm/%40bufbuild/protobuf@2.16.0", "type": "library", "group": "@bufbuild", '
        b'"name": "protobuf", "version": "2.16.0", "licenses": [{"expression": "Apache-2.0 AND BSD-3-Clause"}], '
        b'"purl": "pkg:npm/%40bufbuild/protobuf@2.16.0", '
        b'"properties": [{"name": "aquasecurity:trivy:PkgID", "value": "@bufbuild/protobuf@2.16.0"}, '
        b'{"name": "aquasecurity:trivy:PkgType", "value": "npm"}]}], '
        b'"dependencies": [{"ref": "pkg:npm/%40angular/core@22.2.2", "dependsOn": ["pkg:npm/%40angular/compiler@22.2.2", '
        b'"pkg:npm/rxjs@7.8.2", "pkg:npm/tslib@2.8.1"]}], "vulnerabilities": []}\n'
    )
    sha_spa = "95ff8e8b0672541d3dfdf31d4ff6c47fcbbb65501a2307721353c5e865dcdfb2"
    control_spa = (publicar_prueba({"spa": sbom_spa})
                   == (["PASA  sbom: spa (spa) 3 componentes, imagen ninguna, fichero sha256:" + sha_spa],
                       {"spa.cdx.json": sha_spa}))
    caso(control_spa, "sbom: el extracto del SBOM real de la SPA se publica con su linea literal y su sha256")
    negativo(publicar_prueba({"spa": sbom_spa.replace(
        b'{"name": "aquasecurity:trivy:PkgType", "value": "npm"}]}], ',
        b'{"name": "aquasecurity:trivy:PkgType", "value": "npm"}, '
        b'{"name": "aquasecurity:trivy:FilePath", "value": "/lock/package-lock.json"}]}], ')})
             == (["SIN CONCLUSION sbom: spa (propiedad fuera de la lista)"], {}), control_spa,
             "sbom: un FilePath en un componente de la SPA da SIN CONCLUSION (propiedad fuera de la lista) y ningun fichero")

    # -- Cobertura publicada (unitarios, b2) ----------------------------------
    # Control: un XML literal con la forma del de coverage 7.18.0 (prólogo,
    # raíz, un paquete y un fichero). Su sha256 se calculó fuera (sha256sum) y
    # se pegó a mano. Cada negativo cambia una sola cosa del control.
    xml_cobertura = (
        b'<?xml version="1.0" ?>\n'
        b'<coverage version="7.18.0" timestamp="1798387200000" lines-valid="2" lines-covered="1" line-rate="0.5" '
        b'branches-covered="0" branches-valid="0" branch-rate="0" complexity="0">\n'
        b'\t<packages>\n\t\t<package name="." line-rate="0.5" branch-rate="0" complexity="0">\n\t\t\t<classes>\n'
        b'\t\t\t\t<class name="tokens.py" filename="tokens.py" complexity="0" line-rate="0.5" branch-rate="0">\n'
        b'\t\t\t\t\t<methods/>\n\t\t\t\t\t<lines>\n\t\t\t\t\t\t<line number="1" hits="1"/>\n'
        b'\t\t\t\t\t\t<line number="2" hits="0"/>\n\t\t\t\t\t</lines>\n\t\t\t\t</class>\n\t\t\t</classes>\n'
        b'\t\t</package>\n\t</packages>\n</coverage>\n'
    )
    sha_cobertura = "8cf338a7156db87e145b935fc906283333f9bc573a0b728e3d9056bbdf0754ec"
    linea_cobertura = "PASA  cobertura: fichero sha256:" + sha_cobertura
    cobertura_secret = xml_cobertura.replace(b'name="tokens.py"', b'name="tokens.py secret=x"')

    def publicado_en(base):
        """El sha256 de lo publicado en base/cobertura, o None si no hay nada."""
        destino = base / "cobertura" / "cobertura.xml"
        return hashlib.sha256(destino.read_bytes()).hexdigest() if destino.exists() else None

    def cobertura_prueba(contenido, formas_prueba=frozenset(), lector=leer_sbom):
        """publicar_cobertura sobre un origen con contenido (None: sin
        fichero). Devuelve las líneas y el sha256 de lo publicado."""
        with tempfile.TemporaryDirectory() as temporal:
            base = pathlib.Path(temporal)
            if contenido is not None:
                (base / "origen.xml").write_bytes(contenido)
            return (publicar_cobertura(base / "origen.xml", base / "cobertura", formas_prueba, lector),
                    publicado_en(base))

    control_cobertura = cobertura_prueba(xml_cobertura) == ([linea_cobertura], sha_cobertura)
    caso(control_cobertura, "cobertura: el XML de control se publica con su linea literal y su sha256")
    for variante, motivo_literal, texto in (
            (cobertura_secret, "posible secreto, detector de forma, linea 5", "una linea secret="),
            (None, "no existe", "un informe que no existe"),
            (xml_cobertura.replace(b"<coverage version", b'<!DOCTYPE coverage SYSTEM "x">\n<coverage version'),
             "DOCTYPE o ENTITY", "un DOCTYPE"),
            (xml_cobertura.replace(b"\t<packages>", b'<!ENTITY a "b">\t<packages>'), "DOCTYPE o ENTITY", "un ENTITY"),
            (xml_cobertura.replace(b"<coverage version", b"<otra version"), "la raiz no es coverage", "otra raiz"),
            (xml_cobertura.replace(b'"1.0" ?>', b'"1.0" encoding="UTF-7"?>'), "la raiz no es coverage",
             "un prologo con otra codificacion"),
            (xml_cobertura.replace(b'name="tokens.py"', b'name="tokens\xff.py"'), "UTF-8 invalido",
             "un byte UTF-8 invalido")):
        negativo(cobertura_prueba(variante) == ([f"SIN CONCLUSION cobertura: {motivo_literal}"], None),
                 control_cobertura, f"cobertura: {texto} da SIN CONCLUSION y ningun fichero")
    negativo(cobertura_prueba(xml_cobertura, frozenset({"tokens.py"}))
             == (["SIN CONCLUSION cobertura: posible secreto, detector exacto, linea 5"], None), control_cobertura,
             "cobertura: un secreto exacto en el XML da SIN CONCLUSION y ningun fichero")

    def cobertura_que_cambia(ruta):
        leidos = ruta.read_bytes()
        ruta.write_bytes(cobertura_secret)
        return leidos

    negativo(cobertura_prueba(xml_cobertura, lector=cobertura_que_cambia) == ([linea_cobertura], sha_cobertura),
             control_cobertura, "cobertura: se publican los bytes leidos una vez aunque el origen cambie despues")
    # Un enlace simbólico a un XML bueno: publicaría un fichero de otro sitio.
    with tempfile.TemporaryDirectory() as temporal:
        base = pathlib.Path(temporal)
        (base / "bueno.xml").write_bytes(xml_cobertura)
        try:
            (base / "origen.xml").symlink_to(base / "bueno.xml")
        except OSError:
            # Windows sin el modo de desarrollador no deja crear enlaces.
            no_ejecutado("cobertura: un enlace simbolico no se publica (no se pudo crear el enlace)")
        else:
            negativo(publicar_cobertura(base / "origen.xml", base / "cobertura", frozenset())
                     == ["SIN CONCLUSION cobertura: no existe"] and publicado_en(base) is None, control_cobertura,
                     "cobertura: un enlace simbolico no se publica")

    # El camino real, por publicar_y_comprobar.
    def tubo_unitarios(contenido, codigo, datos):
        """tubo() con el informe de cobertura en su origen. Devuelve lo de
        tubo y el sha256 de lo publicado."""
        with tempfile.TemporaryDirectory() as temporal:
            base = pathlib.Path(temporal)
            (base / "origen").mkdir()
            (base / "origen" / "canario_cobertura.xml").write_bytes(contenido)
            return tubo("unitarios", codigo, datos, base), publicado_en(base)

    salida_roja = b"   C1: 3 entradas comprobadas\nFALLA b2) x\nRESULTADO GLOBAL: NO OK\n"
    rojo, publicado_rojo = tubo_unitarios(xml_cobertura, 1, salida_roja)
    control_rojo = rojo[0] is False and rojo[1][-1:] == [linea_cobertura] and publicado_rojo == sha_cobertura
    negativo(control_rojo, control_cobertura, "cobertura: con la bateria unitarios NO OK el informe se publica")
    # Sin nombrar la subcadena, el junit del job se escribe igual y dice que
    # la cobertura no se publicó (motivo_cobertura).
    con_secreto, publicado_secreto = tubo_unitarios(cobertura_secret, 0, b"   C1: 3 entradas comprobadas\n"
                                                                         b"RESULTADO GLOBAL: OK\n")
    negativo(con_secreto[0] is False and publicado_secreto is None
             and 'name="SIN CONCLUSION cobertura: posible secreto, detector de forma, linea 5"><error '
             in (con_secreto[2] or ""), control_rojo,
             "cobertura: con el informe rechazado el job sale en rojo y su junit lo dice")
    filtrada_cob, publicado_filtrada = tubo_unitarios(xml_cobertura, 0, b"PASA  b) uno secret=x\n"
                                                                        b"RESULTADO GLOBAL: OK\n")
    negativo(filtrada_cob[1] == [("SIN CONCLUSION filtro: posible secreto en la salida de unitarios "
                                  "(forma: secret=, linea 0)")] and publicado_filtrada is None, control_rojo,
             "cobertura: con el filtro de la bateria saltado no se publica")

    # -- C1: modos_montaje (W2, W3, S2, S4, .git, enlace duro, D14 y el
    # escritor de datos.json del plan v8) --------------------------------------
    for resultado, texto in cargar_modos_montaje().autoprueba():
        if resultado == "NO EJECUTADO":
            no_ejecutado(f"C1 {texto}")
        elif resultado == "SIN CONCLUSION":
            p(f"SIN CONCLUSION C1 {texto}")
            estado["mal"] = True
        else:
            caso(resultado == "PASA", f"C1 {texto}")

    return not estado["mal"]


# ---------------------------------------------------------------------------

USO = ("uso: ejecutar_ci.py bateria <nombre> | funcionales | ruff | vitest | c5 | auditoria pip|npm | "
       "diagnostico | comprobar <fichero> <codigo> [--vitest] | autoprueba")


def main(argv):
    if not argv:
        p(USO)
        return 2
    orden, resto = argv[0], argv[1:]
    try:
        if orden == "bateria" and len(resto) == 1 and resto[0] in BATERIAS:
            ok = suborden_pila(resto[0], RAIZ / "tests" / "security" / f"verificar_{resto[0]}.py")
        elif orden == "funcionales" and not resto:
            ok = suborden_pila("funcionales", RAIZ / "tests" / "funcionales" / "lanzar.py")
        elif orden == "ruff" and not resto:
            ok = suborden_ruff()
        elif orden == "vitest" and not resto:
            ok = suborden_vitest()
        elif orden == "c5" and not resto:
            ok = suborden_c5()
        elif orden == "auditoria" and len(resto) == 1 and resto[0] in MODOS_AUDITORIA:
            ok = suborden_auditoria(resto[0])
        elif orden == "diagnostico" and not resto:
            comprobar_runner(os.environ)
            diagnostico(RAIZ)
            ok = True
        elif orden == "comprobar" and len(resto) in (2, 3) and resto[2:] in ([], ["--vitest"]):
            ok = suborden_comprobar(resto[0], int(resto[1]), resto[2:] == ["--vitest"])
        elif orden == "autoprueba" and not resto:
            with contextlib.redirect_stderr(io.StringIO()):
                ok = autoprueba()
        else:
            p(USO)
            return 2
    except Parada as error:
        p(f"PARADA: {error}")
        p("RESULTADO GLOBAL: NO OK (PARADA)")
        return 1
    except Exception as error:  # noqa: BLE001
        # Solo el tipo: la traza y el mensaje pueden llevar valores locales o
        # salidas de órdenes, y esto va al log público.
        p(f"ERROR INESPERADO: {type(error).__name__}")
        p("RESULTADO GLOBAL: NO OK")
        return 1
    p("RESULTADO GLOBAL: " + ("OK" if ok else "NO OK"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
