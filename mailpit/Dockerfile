# Imagen de Mailpit de Canario (solo desarrollo): la oficial, fijada por
# versión y por digest (índice multiarquitectura), con los arreglos de
# seguridad de Alpine que la oficial todavía no trae (plan C4). v1.34.1 (30 de
# noviembre) es anterior a esos arreglos y la 1.35 no cumple aún los 14 días:
# con una oficial que los traiga y cumpla la espera, se vuelve a la imagen sin
# Dockerfile propio. v1.34.0 trae golang.org/x/net v0.62.0 (go.mod de la
# etiqueta). Manifiesto linux/amd64 del índice: sha256:5040a9c53308..., subido
# a Docker Hub el 17 de noviembre de 2026 (verificar_escaneos.py,
# MANIFIESTOS_AMD64). Su imagen final es alpine con apk (Dockerfile de la
# etiqueta v1.34.0 en GitHub).
FROM axllent/mailpit:v1.34.0@sha256:23a2ef85bc50853ab3093645d1d64679afd8887e89da5e48a88940c172591a4e

# busybox y OpenSSL de Alpine 3.24 con su versión mínima arreglada (HIGH con
# arreglo publicado). Las reglas de la orden son las de proxy/Dockerfile:
# >= y no = (Alpine retira revisiones antiguas), sin apk upgrade, sin otros
# repositorios y sin --allow-untrusted. La versión exacta instalada la
# comprueba la batería de escaneos (e) contra VERSIONES_EXACTAS.
RUN apk add --no-cache 'busybox>=1.37.0-r32' 'busybox-binsh>=1.37.0-r32' 'ssl_client>=1.37.0-r32' 'libcrypto3>=3.5.10-r0' 'libssl3>=3.5.10-r0'

# Usuario sin privilegios por defecto en la propia imagen: el mismo 10003:10003
# que el user de docker-compose.yml, sin cuenta en /etc/passwd (Mailpit no la
# necesita; la batería comprueba que no la tiene). La oficial arranca como root.
USER 10003:10003
