"""Literales de la auditoría de dependencias, en un solo sitio (C5, commit 1).

Solo constantes: ninguna función, ningún import y nada que se ejecute al
cargarlo. Lo cargan por ruta, con importlib y desde la ruta del propio fichero
que lo usa (como modos_montaje.py), tests/security/verificar_escaneos.py y
tests/security/auditar_dependencias.py: así funciona con python -I, que no
añade el directorio del script a sys.path, y una imagen o un control no
pueden quedar distintos en las dos baterías.

Son oráculos escritos a mano, nunca derivados de lo que se prueba. Cambiar
uno es una decisión con su porqué en este fichero.
"""

# El mismo Python que la imagen de la API (Dockerfile, las dos etapas). Lo usa
# verificar_escaneos.py en c), d), e) y g), y la suborden pip de
# auditar_dependencias.py para instalar y ejecutar pip-audit.
IMG_PYTHON = "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"

# Node de la etapa de compilación de la SPA (proxy/Dockerfile, FROM de la
# etapa "compilacion"). Duplica IMG_NODE de verificar_spa.py, que es donde se
# prueba la SPA: si una cambia, la otra también. npm audit corre en esta misma
# imagen, así que audita con el npm que compila la SPA.
IMG_NODE = "node:24.20.0-alpine3.23@sha256:0388af2af070cd4736a1567cfed02469ba117848845b4165d87a333edb53d2ca"

# pip-audit fijado en tests/security/requisitos_escaneos.txt, instalado con
# --require-hashes. La línea exacta que imprime pip-audit --version.
VERSION_PIP_AUDIT = "pip-audit 2.10.1"

# El npm que trae IMG_NODE: Node v24.20.0 trae npm 11.19.0 (nodejs.org,
# dist/index.json, comprobado el 09/12/2026). El criterio de npm audit se leyó
# en el código de npm/cli v11.19.0: audit() lee el lock con loadVirtual() y
# solo reconstruye el árbol con fix. Con otro npm esa lectura ya no vale, así
# que una versión distinta es PARADA, no un aviso.
VERSION_NPM = "11.19.0"

# Registro de npm explícito: el oficial, no un espejo ni lo que diga un
# .npmrc. npm audit le pide los avisos y auditar_dependencias.py le lee la
# fecha de publicación de la versión arreglada (solo metadatos en JSON).
REGISTRO_NPM = "https://registry.npmjs.org/"

# Periodo de espera (docs/threat-model.md, 6.17): una versión se adopta con 14
# días cumplidos desde su publicación. La línea FALLA de npm dice la fecha en
# que el arreglo cumple esa espera.
DIAS_ESPERA = 14

# Control de pip-audit: Jinja2 2.10 tiene PYSEC-2019-217 (CVE-2019-10906) en
# OSV. El requisito lleva los dos hashes que publica PyPI para la 2.10, porque
# pip-audit se ejecuta con --require-hashes.
AVISO_CONTROL_PIP = "PYSEC-2019-217"
REQUISITO_VULNERABLE = (
    "jinja2==2.10 \\\n"
    "    --hash=sha256:74c935a1b8bb9a3947c50a54766a969d4846290e1e788ea44c1392163723c3bd \\\n"
    "    --hash=sha256:f84be1bb0040caca4cea721fcbbbbd61f9be9464ca236387158b0feea01914a4\n"
)

# Control de npm: un lock con @angular/common 22.0.0. Lo usan Trivy en j) de
# verificar_escaneos.py y npm audit en auditar_dependencias.py. Sin
# package.json, npm 11.19.0 toma la raíz de packages[""] del lock
# (load-virtual.js, l.52).
LOCK_CONTROL = {
    "name": "control", "lockfileVersion": 3, "requires": True,
    "packages": {"": {"name": "control", "dependencies": {"@angular/common": "22.0.0"}},
                 "node_modules/@angular/common": {"version": "22.0.0"}},
}
# El aviso que tiene que salir para ese lock, con el identificador que da
# cada herramienta: es UN solo aviso (gh api advisories/GHSA-39pv-4j6c-2g6v,
# comprobado el 09/12/2026: CVE-2026-54266, high, @angular/common
# >= 22.0.0-next.0, < 22.0.1). npm audit lo da por su GHSA; Trivy 0.74.0, en
# verificar_escaneos.py j), por su CVE (comprobado).
AVISO_CONTROL_NPM = "GHSA-39pv-4j6c-2g6v"
AVISO_CONTROL_NPM_TRIVY = "CVE-2026-54266"

# Lo que escribe pip cuando un fichero descargado no tiene el hash del
# requisito (--require-hashes). Lo usan el control de hashes de
# verificar_escaneos.py c) y la instalación de pip-audit en
# auditar_dependencias.py, donde no es un fallo de red sino una posible
# manipulación de la cadena de suministro: FALLA, no SIN CONCLUSION.
MENSAJE_HASH = "THESE PACKAGES DO NOT MATCH THE HASHES"
