# Imagen de Redis de Canario: la oficial, fijada por versión y por digest
# (índice multiarquitectura), con los arreglos de seguridad de Alpine que la
# oficial todavía no trae (plan C4). Antes se usaba la oficial tal cual desde
# docker-compose.yml; ahora se construye aquí para poder subir esos paquetes.
# Vive en redis_imagen/ y no en redis/: un directorio redis/ en la raíz del
# repositorio choca con el paquete redis de Python (ruff lo tomaba por un
# módulo propio, y un "import redis" desde la raíz podría resolverse a él).
# Manifiesto linux/amd64 del índice: sha256:16b124a2d3ea..., subido a Docker
# Hub el 22 de octubre de 2026 (verificar_escaneos.py, MANIFIESTOS_AMD64).
FROM redis:8.10.2-alpine@sha256:9f8d2d789b9a1d1e3f283f979aa9cbf393373806472e1ccd460e2f9c869b833b

# busybox y OpenSSL de Alpine 3.23 con su versión mínima arreglada (HIGH con
# arreglo publicado). Las reglas de la orden son las de proxy/Dockerfile:
# >= y no = (Alpine retira revisiones antiguas), sin apk upgrade, sin otros
# repositorios y sin --allow-untrusted. La versión exacta instalada la
# comprueba la batería de escaneos (e) contra VERSIONES_EXACTAS.
RUN apk add --no-cache 'busybox>=1.37.0-r31' 'busybox-binsh>=1.37.0-r31' 'ssl_client>=1.37.0-r31' 'libcrypto3>=3.5.10-r0' 'libssl3>=3.5.10-r0'

# Usuario sin privilegios por defecto en la propia imagen, numérico: el
# usuario redis de la imagen oficial es 999 y su grupo 1000 (addgroup -g 1000
# y adduser -u 999 en el Dockerfile de alpine de redis/docker-library-redis,
# etiqueta v8.10.2; la batería lo comprueba en el /etc/passwd de la imagen).
# docker-compose.yml usa el mismo número, una sola fuente. La imagen oficial
# no declara USER porque baja de root con su entrypoint; así, quien la arranque
# sin el user del compose tampoco obtiene root.
USER 999:1000
