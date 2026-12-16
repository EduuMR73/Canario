# Imagen de la API de Canario.
#
# Imagen base fijada por versión y por digest (índice multiarquitectura): la
# versión es legible y el digest garantiza el contenido exacto aunque alguien
# republique la etiqueta. Python 3.12.15.

# --- Etapa de construcción: crea el entorno virtual con las dependencias ---
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS construccion

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY requirements.txt /tmp/requirements.txt

# El entorno virtual se crea sin pip: en ejecución no hace falta instalar nada.
# Lo llena el pip de esta etapa con --python.
# --require-hashes: cualquier fichero cuyo sha256 no esté en requirements.txt se
# rechaza, y también cualquier dependencia sin fijar.
# --only-binary :all: solo wheels; nunca se ejecuta un setup.py de terceros.
RUN python -m venv --without-pip /opt/venv \
 && python -m pip --python /opt/venv/bin/python install \
        --require-hashes --only-binary :all: -r /tmp/requirements.txt

# --- Etapa final: solo el intérprete, el entorno virtual y el código ---
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# Se quita el pip de la imagen base: en ejecución no se instala nada, y así un
# atacante con ejecución de código no tiene un instalador a mano.
# Usuario y grupo propios con uid y gid fijos, sin shell ni directorio personal.
RUN python -m pip uninstall --yes --no-cache-dir pip \
 && groupadd --system --gid 10001 canario \
 && useradd --system --uid 10001 --gid 10001 --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin canario

# Arreglos de seguridad de Debian que la imagen base todavía no trae (glibc,
# OpenSSL, zstd y shadow por DSA-6714-1, HIGH en trixie-security; plan C4). Como
# root y antes de USER, en una sola orden literal: la batería de escaneos (f)
# exige que esta sea la ÚNICA orden con apt, apt-get o dpkg y que sea
# exactamente ORDEN_APT_API. --only-upgrade: solo sube lo que ya está
# instalado, nunca añade un paquete. Sin -t ni fuentes nuevas: lo que llega
# es lo firmado por Debian en las fuentes de la imagen. La lista de apt se
# borra en la misma capa. La versión exacta que queda instalada la comprueba
# e) contra VERSIONES_EXACTAS (una revisión nueva se ve como FALLA).
RUN apt-get update && apt-get install -y --no-install-recommends --only-upgrade libc6 libc-bin login.defs passwd libssl3t64 openssl openssl-provider-legacy libzstd1 && rm -rf /var/lib/apt/lists/*

COPY --from=construccion /opt/venv /opt/venv
# El código pertenece a root: el usuario de la API puede leerlo, no modificarlo.
COPY app/ /srv/app/
RUN find /srv/app -type d -exec chmod 0755 {} + && find /srv/app -type f -exec chmod 0644 {} +
# RUN chmod (C5), como root y antes de USER: ficheros 644 y directorios 755
# sea cual sea el modo con que llegue el contexto (600 y 700 con la umask
# 077 del CI, 755 desde Windows). Sin él, COPY conserva el modo del
# anfitrión y el usuario 10001 no podría leer un fichero 600 de root. No se
# usa COPY --chmod=a=r,u+w,a+X: en el run 2 del CI un fichero en 755 salió
# 755, porque BuildKit da x con X si el fichero ya tenía alguna; aquí no hay
# X, y find separa directorios de ficheros. Sin "# syntax=": traería el
# frontend de Docker Hub. El COPY de requirements.txt (etapa de
# construcción) no lo lleva: lo lee root. Lo comprueba el control de C5 en
# el CI (tests/security/ejecutar_ci.py), sobre esta misma base.

WORKDIR /srv

# PYTHONDONTWRITEBYTECODE: no intenta escribir .pyc (el sistema de ficheros es
# de solo lectura). PYTHONUNBUFFERED: los logs salen al momento.
ENV PATH=/opt/venv/bin:$PATH \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10001:10001

EXPOSE 8000

# Opciones de seguridad invariables, fijas en la imagen:
# --no-access-log: uvicorn no registra peticiones (ni IPs). No se usa
#   --log-config, que podría reactivar el logger uvicorn.access.
# --no-server-header: no anuncia el servidor ni su versión.
# Sin --proxy-headers ni --forwarded-allow-ips aquí: en qué proxy se confía
# depende del despliegue y lo fija docker-compose.yml (command). Sin ellas,
# uvicorn solo confía en 127.0.0.1, que es el valor seguro.
# Sin --host, por el mismo motivo: en qué dirección se escucha depende de la
# red del despliegue y lo fija docker-compose.yml. Sin él, uvicorn escucha
# solo en 127.0.0.1 (su valor por defecto en la 0.54.0, comprobado con
# uvicorn --help en esta imagen): la imagen sola no acepta conexiones de fuera
# del contenedor. Nunca 0.0.0.0: cualquier vecino de red (PostgreSQL, Redis,
# el SMTP o un servicio nuevo) llegaría a la API sin pasar por el proxy.
ENTRYPOINT ["uvicorn", "app.principal:aplicacion", "--port", "8000", "--no-access-log", "--no-server-header"]
