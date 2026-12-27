# Imagen del proxy de Canario, en tres etapas. La primera compila la SPA del
# personal con Node; la segunda compila Caddy con Go; la tercera es la oficial
# de Caddy con nuestro binario y los ficheros ya compilados, sin Node ni Go: lo
# que se ejecuta no lleva ni los compiladores ni los paquetes de npm. Las tres
# imágenes base, fijadas por versión y por digest (índice multiarquitectura).

# Etapa 1: compilación de la SPA (spa/, contexto adicional "spa" del compose).
FROM node:24.20.0-alpine3.23@sha256:0388af2af070cd4736a1567cfed02469ba117848845b4165d87a333edb53d2ca AS compilacion

# Sin telemetría del CLI de Angular ni preguntas interactivas.
ENV NG_CLI_ANALYTICS=false CI=true

# Usuario sin privilegios de la imagen (node, uid 1000): ni npm ni el
# compilador necesitan root.
WORKDIR /spa
RUN chown node:node /spa
USER node

# Solo los ficheros que hacen falta, nombrados uno a uno: el node_modules, el
# dist o la caché de un build local nunca entran en la imagen, sin depender de
# un .dockerignore.
COPY --from=spa --chown=node:node package.json package-lock.json .npmrc ./

# npm ci instala exactamente el lock y falla si no cuadra con package.json.
# --ignore-scripts repite lo que dice .npmrc: si alguien lo quitara de ahí, la
# imagen seguiría sin ejecutar scripts de instalación. audit signatures
# comprueba la firma del registro de cada paquete instalado: falla si alguno
# no la tiene o no cuadra (Angular no publica attestations de procedencia).
RUN npm ci --ignore-scripts --no-audit --no-fund  && npm audit signatures

# tsconfig.spec.json y los *.spec.ts no entran en el build (tsconfig.app.json
# los excluye): están aquí para que tests/security/verificar_spa.py ejecute
# las pruebas unitarias en esta misma etapa, sin red. La imagen final solo
# copia dist/.
COPY --from=spa --chown=node:node angular.json tsconfig.json tsconfig.app.json tsconfig.spec.json ./
COPY --from=spa --chown=node:node src/ src/
RUN npx ng build

# Etapa 2: Caddy 2.11.9 compilado aquí. El binario oficial de esa versión lleva
# Go 1.27.3, golang.org/x/net 0.60.0 y klauspost/compress 1.20.1, con
# vulnerabilidades HIGH ya arregladas, y no hay una imagen oficial que traiga
# los arreglos. Es el mismo Caddy con el Go y las dependencias al día: qué
# cambia y cuándo se retira esta etapa, en docs/threat-model.md, 6.17.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS compilacion_caddy

# CGO_ENABLED=0: binario estático, como el oficial. GOTOOLCHAIN=local: Go no
# descarga otra versión de sí mismo, compila la de la imagen fijada. GOPROXY sin
# ",direct": los módulos salen solo del proxy de Go, nunca de un repositorio
# ajeno. GOSUMDB explícito, para que nadie lo dé por apagado; con go.sum
# completo no se consulta, y lo que protege en cada build es go.sum.
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GOPATH=/tmp/go GOCACHE=/tmp/cache

# Sin privilegios (nobody): el compilador no necesita root.
WORKDIR /caddy
RUN chown 65534:65534 /caddy
USER 65534:65534

# main.go es el de Caddy 2.11.9, sin cambios (por eso está en inglés). Los tres
# ficheros van sellados por sha256 en tests/security/verificar_ci.py: cambiar
# una dependencia obliga a cambiar el sello a propósito.
COPY --chown=65534:65534 caddy/go.mod caddy/go.sum caddy/main.go ./

# -mod=readonly: si go.mod no basta, el build falla en vez de corregirlo solo.
# Baja lo que necesita, lo compara con go.sum y falla si falta o no cuadra una
# suma. Las etiquetas (sin badger, mysql ni pgx) y las opciones son las del
# release oficial; -buildvcs=false, porque aquí no hay repositorio de git. Que
# el binario es este lo comprueba tests/security/verificar_escaneos.py, e).
RUN go build -mod=readonly -trimpath -buildvcs=false -tags nobadger,nomysql,nopgx -ldflags '-s -w' -o /tmp/caddy .

# Etapa 3: la imagen que se ejecuta.
FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0

# 1. setcap -r: el binario oficial lleva la file capability
#    cap_net_bind_service=p para poder escuchar en 80 y 443 sin root (hasta
#    Caddy 2.11.7 era =ep, con el bit efectivo). Aquí Caddy escucha en 8443 (no
#    privilegiado) y no la necesita. Con =ep y cap_drop ALL el kernel no podía
#    concederla y rechazaba el execve ("operation not permitted", comprobado);
#    con =p no hay bit efectivo y el execve ya no fallaría, pero la capability
#    sigue sin hacer falta. Se quita igualmente: se elimina la causa en vez de
#    depender de cómo la declare la imagen oficial en cada versión, y sin
#    devolver la capability al contenedor.
# 2. /data/caddy guarda el CA local y su clave privada. La imagen lo deja en
#    1777 (escribible por cualquiera); aquí pasa a ser del usuario de Caddy con
#    0700. Un volumen con nombre nuevo hereda el dueño y el modo de la imagen.
# 3. /config/caddy queda de root en 0755: con persist_config off nadie escribe
#    ahí, y el sistema de ficheros raíz además es de solo lectura.
# 4. Sin curl. La imagen oficial lo trae como utilidad, pero Caddy es un
#    binario Go estático y no lo usa, ni nada de Canario (sin healthcheck que
#    lo llame). Con él se van libcurl y brotli-libs, que solo dependen de curl
#    (comprobado con apk info -r), y sus vulnerabilidades (CVE-2026-92392 y
#    CVE-2026-111497, docs/threat-model.md, 6.17). Como con gosu en
#    db/Dockerfile: se quita la causa en vez de declarar una excepción.
#    --no-network: borrar no necesita descargar nada.
RUN setcap -r /usr/bin/caddy \
 && apk del --no-network curl \
 && chown 10002:10002 /data/caddy \
 && chmod 0700 /data/caddy \
 && chown root:root /config/caddy \
 && chmod 0755 /config/caddy

# Nuestro binario en lugar del oficial, de root (--chown=0:0: COPY --from
# conserva el dueño de la etapa de origen) y con el 0755 que le da go build.
# Llega sin file capabilities; el setcap -r de arriba se queda: si algún día se
# quita este COPY, el binario oficial que asoma sigue sin ella. Después de esta
# línea nada toca /usr/bin/caddy (lo vigila verificar_ci.py).
COPY --from=compilacion_caddy --chown=0:0 /tmp/caddy /usr/bin/caddy

# Arreglos de seguridad de Alpine que la imagen oficial todavía no trae
# (busybox y OpenSSL, HIGH con arreglo; plan C4). Cada paquete con su versión
# mínima arreglada (>=, no =: Alpine retira las revisiones antiguas de sus
# espejos y un = dejaría de construir). Sin apk upgrade (subiría todo sin
# fijar), sin --repository ni -X (solo los repositorios de la imagen) y sin
# --allow-untrusted (solo paquetes firmados). La versión exacta instalada la
# comprueba la batería de escaneos (e) contra VERSIONES_EXACTAS.
RUN apk add --no-cache 'busybox>=1.37.0-r35' 'busybox-binsh>=1.37.0-r35' 'ssl_client>=1.37.0-r35' 'libcrypto3>=3.5.10-r0' 'libssl3>=3.5.10-r0'

# La configuración va dentro de la imagen, de root y de solo lectura para Caddy:
# no hay montaje que alguien pueda cambiar en caliente. Los dos Caddyfile (el
# local, que es el que Caddy carga por defecto, y el de producción, que elige
# compose.produccion.yaml) y lo que comparten, nombrados uno a uno: la misma
# imagen sirve para los dos entornos, así que lo que se prueba en local es lo
# que se despliega.
COPY Caddyfile Caddyfile.produccion global.caddy servidor.caddy comun.caddy /etc/caddy/
RUN find /etc/caddy -type d -exec chmod 0755 {} + && find /etc/caddy -type f -exec chmod 0644 {} +
# RUN chmod (C5): /etc/caddy de la imagen base solo trae el Caddyfile, que el
# COPY sustituye, así que todo lo que queda ahí es de este COPY. El porqué,
# en el bloque de estatico/ de abajo.

# Estáticos del sitio del denunciante, por el mismo motivo: dentro de la imagen,
# de root (COPY sin --chown) y, con el sistema de ficheros raíz de solo lectura,
# nadie los puede cambiar en caliente. /srv solo contiene estatico/ y spa/, que
# es lo único que file_server puede servir.
COPY estatico/ /srv/estatico/
RUN find /srv/estatico -type d -exec chmod 0755 {} + && find /srv/estatico -type f -exec chmod 0644 {} +
# RUN chmod (C5), en los dos COPY del contexto, como root y antes de USER:
# ficheros 644 y directorios 755 sea cual sea el modo con que llegue el
# contexto (600 y 700 con la umask 077 del CI, 755 desde Windows). Sin él,
# COPY conserva el modo del anfitrión y el usuario 10002 no podría leer un
# fichero 600 de root. No se usa COPY --chmod=a=r,u+w,a+X: en el run 2 del CI
# un fichero en 755 salió 755, porque BuildKit da x con X si el fichero ya
# tenía alguna; aquí no hay X, y find separa directorios de ficheros. Sin
# "# syntax=": traería el frontend de Docker Hub. Los COPY --from=spa de la
# etapa 1 no lo llevan: --chown=node, y quien los lee es su dueño. Lo
# comprueba el control de C5 en el CI (tests/security/ejecutar_ci.py), sobre
# esta misma base.

# La SPA compilada, igual: de root y de solo lectura. --chown=0:0 es necesario:
# COPY --from conserva el dueño de la etapa de origen (node, 1000:1000;
# comprobado), no lo pone a root como COPY desde el contexto. Solo browser/:
# 3rdpartylicenses.txt, que el build deja al lado, no se sirve.
COPY --from=compilacion --chown=0:0 /spa/dist/canario-spa/browser/ /srv/spa/

# Usuario sin privilegios con uid y gid fijos, distinto del de la API.
USER 10002:10002

# En local, 8443: la API. 8444: el sitio del denunciante. 8445: la SPA del
# personal. En producción, los tres sitios en el 8080, detrás de Traefik.
EXPOSE 8443 8444 8445 8080
