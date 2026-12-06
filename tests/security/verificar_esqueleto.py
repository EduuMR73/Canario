#!/usr/bin/env python3
"""Batería de pruebas de seguridad del esqueleto vertical: proxy Caddy delante
de la API (docker-compose.yml, Dockerfile, proxy/Dockerfile, proxy/Caddyfile y
app/).

Qué prueba: que la API no tiene salida a internet ni resuelve nombres
externos; que la API solo escucha en su IP fija de la red app (no desde data,
cache ni correo, ni en su propio 127.0.0.1); que los únicos puertos
publicados son los tres del proxy (8443, la API; 8444, el sitio del
denunciante; 8445, la SPA del personal) y solo en 127.0.0.1; que solo /salud responde; las cabeceras de
seguridad con valores literales y sin Server; que un Host que no coincide con
el SNI recibe 421; que un Host inválido (solo puntos o con barra invertida)
recibe 400 en los tres puertos, sin reflejar el Host y sin HTML (q), y que ese
400 es el observado y aceptado, sin cabeceras de seguridad (control: con un
Host válido, el mismo puerto responde 200 con ellas); que el sitio del
denunciante sirve sus estáticos con sus cabeceras, y que desde él no se alcanza
la API fuera de /web (n;
el reenvío a /web lo prueba verificar_web.py); que la IP del cliente no queda en los logs de
Caddy ni de la API ni en el volumen de Caddy tras una ráfaga de peticiones; que
un X-Forwarded-For falsificado no llega a la API tal cual y que uvicorn solo
confía en las cabeceras de reenvío del proxy; usuario no root, solo lectura,
capacidades y límites; el healthcheck sano y roto; la imagen y el estado de
Caddy (sin file capability, /data/caddy cerrado, /config de solo lectura, sin
volúmenes anónimos, sin autosave ni HTTP/3); que el CA de Caddy sobrevive a
reinicios; y que Caddy funciona sin internet (en una red interna, con un
volumen vacío, crea su CA y sirve con TLS validado sin intentar ACME ni OCSP). Cada prueba negativa lleva su control positivo: si el control falla,
el resultado es SIN CONCLUSION, nunca PASA. Los oráculos son literales.

Cómo se ejecuta (desde la raíz del repositorio, en PowerShell, con Docker en
marcha):

    python tests/security/verificar_esqueleto.py

Del cartero (app/cartero.py) solo inspecciona la configuración de Compose
(redes, secretos, endurecimiento): no lo arranca.
Usa un proyecto de Docker propio (canario_esqueleto) y levanta los servicios
api y caddy (y postgres y redis, de los que depende la API para su arranque
verificado).
Nunca toca el proyecto canario, pero necesita que esté
parado: las subredes 10.88.0.0/28 y 10.88.1.0/28 y los puertos 127.0.0.1:8443,
127.0.0.1:8444 y 127.0.0.1:8445 son fijos y no pueden estar en uso por otro proyecto (si lo
están, PARADA). Al
terminar lo borra todo (down -v y las imágenes construidas). No lee ningún
secreto: docker compose solo necesita que los ficheros de secrets/ existan.

Los ficheros auxiliares (cliente de pruebas, aplicación de eco, Caddyfile de
control y override de Compose) se escriben en un directorio temporal del
sistema, nunca dentro del repositorio, y se borran al terminar. La salida
completa se guarda en verificacion_esqueleto.txt dentro del directorio temporal
del sistema. El código de salida es 0 solo si el resultado global es OK.

Solo usa la biblioteca estándar.
"""
import http.client
import importlib.util
import json
import os
import pathlib
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import traceback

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
PROYECTO = "canario_esqueleto"
SALIDA = pathlib.Path(tempfile.gettempdir()) / "verificacion_esqueleto.txt"
BASE = ["docker", "compose", "-p", PROYECTO, "-f", "docker-compose.yml"]

lineas_salida = []
estado = {"falla": False, "sin_conclusion": False}

# ---------------------------------------------------------------------------
# Oráculos literales
# ---------------------------------------------------------------------------
PUERTO = 8443
PUERTO_DENUNCIANTE = 8444
PUERTO_SPA = 8445
SUBRED_APP = "10.88.0.0/28"
SUBRED_EDGE = "10.88.1.0/28"
IP_PROXY = "10.88.0.2"
RANGO_APP = "10.88.0.8/29"  # IPs automáticas; de .2 a .7 quedan para IPs fijas
RANGO_EDGE = "10.88.1.8/29"
IP_CLIENTE = "10.88.1.3"  # cliente de pruebas en la red edge (fuera del rango automático)
IP_DIRECTO = "10.88.0.3"  # cliente de pruebas en la red app, sin pasar por el proxy
IP_API = "10.88.0.4"  # IP fija de la API en app: la única en la que escucha uvicorn
SUBRED_CANJE = "10.88.2.0/28"
RANGO_CANJE = "10.88.2.8/29"
IP_API_CANJE = "10.88.2.4"  # IP fija de la API en canje, la única a la que atiende el broker
SUBRED_CORREO = "10.88.4.0/28"
RANGO_CORREO = "10.88.4.8/29"
IP_API_CORREO = "10.88.4.4"  # IP fija de la API en correo, la única a la que atiende el cartero
IP_CARTERO = "10.88.4.3"  # IP fija del cartero en correo, la única en la que escucha
IP_FALSA = "6.6.6.6"  # valor falsificado de X-Forwarded-For
# ENTRYPOINT de la imagen de la API, sin --host (uvicorn escucha entonces en
# 127.0.0.1), y command del compose, que lo añade.
ENTRYPOINT_API = ["uvicorn", "app.principal:aplicacion", "--port", "8000", "--no-access-log", "--no-server-header"]
COMANDO_API = ["--host", IP_API, "--proxy-headers", "--forwarded-allow-ips", IP_PROXY]

CUERPO_SALUD = b'{"estado":"ok"}'
CABECERAS = {
    "strict-transport-security": "max-age=63072000",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
    "cache-control": "no-store",
}
RUTAS_404 = ["/", "/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect", "/salud/", "/SALUD", "/no-existe"]

# Sitio del denunciante (8444): cabeceras de las páginas HTML y de sus estáticos.
CABECERAS_HTML = {
    "strict-transport-security": "max-age=63072000",
    "x-content-type-options": "nosniff",
    "referrer-policy": "same-origin",
    "content-security-policy": ("default-src 'none'; style-src 'self'; form-action 'self'; "
                                "frame-ancestors 'none'; base-uri 'none'"),
    "cache-control": "no-store",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
}
# SPA del personal (8445): sus cabeceras, para el control de q).
CABECERAS_SPA = {
    "strict-transport-security": "max-age=63072000",
    "x-content-type-options": "nosniff",
    "referrer-policy": "same-origin",
    "content-security-policy": ("default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
                                "connect-src 'self'; require-trusted-types-for 'script'; trusted-types angular; "
                                "base-uri 'self'; form-action 'none'; frame-ancestors 'none'"),
    "cache-control": "no-store",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
}
RUTA_CSS = "/estatico/canario.css"
TIPO_CSS = "text/css; charset=utf-8"
# q) Hosts que Caddy 2.11.8 rechaza con 400 en todos los protocolos (#8328):
# solo puntos y con barra invertida. Literales, no derivados del código.
HOSTS_INVALIDOS = {"solo puntos": "..", "con barra invertida": "canario" + chr(92) + "evil"}
# Lo que se observó el 19 de noviembre de 2026 con caddy:2.11.9-alpine en los
# tres puertos (aceptación documentada en docs/threat-model.md, 6.11): el 400
# sale fuera de las rutas, sin ninguna cabecera de seguridad. El de ".." lo da
# Caddy (Server: Caddy, sin cuerpo ni Content-Type); el de "\" lo da el
# servidor de Go antes de llegar a Caddy (sin Server, texto plano). Se fija como
# literal para que un cambio de comportamiento en una versión futura se vea:
# para bien (ya lleva las cabeceras) o para mal (refleja el Host o es HTML).
# Valores: (Server, Content-Type, cuerpo).
CUATROCIENTOS_OBSERVADOS = {"solo puntos": ("Caddy", None, b""),
                            "con barra invertida": (None, "text/plain; charset=utf-8",
                                                    b"400 Bad Request: malformed Host header")}
TIPO_HTML = "text/html; charset=utf-8"
METODOS_ESTATICOS = "GET, HEAD"
# Rutas que no son un estático existente ni una página: la API fuera de /web
# (el 8444 las reenvía como /web/salud, /web/v1/denuncias..., que no existen),
# un directorio sin index (no debe listarse), un fichero que no existe y cuatro
# intentos de salir de /srv con "../" literal y codificado. "/" es la página de
# inicio (app/rutas_web.py); las páginas las prueba verificar_web.py.
RUTAS_404_DENUNCIANTE = ["/salud", "/v1/denuncias", "/docs", "/estatico/", "/estatico/no-existe.css",
                         "/estatico/../etc/caddy/Caddyfile", "/estatico/%2e%2e/%2e%2e/etc/passwd",
                         "/estatico/..%2f..%2fetc/passwd", "/estatico/%2e%2e%2f%2e%2e%2fetc%2fcaddy%2fCaddyfile"]

USUARIO = {"api": "10001:10001", "caddy": "10002:10002"}
UID = {"api": "10001", "caddy": "10002"}
MEMORIA = {"api": 268435456, "caddy": 134217728}  # 256m y 128m
PIDS = 64
CAP_CERO = "0000000000000000"
PUERTOS_CADDY = {"8443/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8443"}],
                 "8444/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8444"}],
                 "8445/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8445"}]}
# La API está en app (con el proxy), en data (con PostgreSQL), en cache (con
# Redis, el del limitador), en correo (con el SMTP de desarrollo) y en canje
# (con el broker del login externo), nunca en edge.
REDES = {"api": {f"{PROYECTO}_app", f"{PROYECTO}_data", f"{PROYECTO}_cache", f"{PROYECTO}_correo",
                 f"{PROYECTO}_canje"},
         "caddy": {f"{PROYECTO}_app", f"{PROYECTO}_edge"}}
# Cartero (app/cartero.py): misma imagen que la API con otro punto de entrada.
# Se comprueba su configuración de Compose (no se arranca aquí: necesitaría los
# secretos SMTP y la CA de desarrollo, y no lo usa nada de lo que prueba esta
# batería). Literales, no derivados de docker-compose.yml.
REDES_CARTERO = {"correo", "salida"}
SECRETOS_CARTERO = ["smtp_contrasena", "smtp_usuario"]
MEMORIA_CARTERO = 134217728  # 128m
PIDS_CARTERO = 32
ENTRYPOINT_CARTERO = ["uvicorn", "app.cartero:aplicacion", "--port", "8000", "--no-access-log", "--no-server-header"]
COMANDO_CARTERO = ["--host", IP_CARTERO]
HEALTHCHECK_CARTERO = ["CMD", "python", "-m", "app.comprobar_salud", IP_CARTERO]

# Únicos montajes de la API: sus siete Docker secrets (contraseña de la base
# de datos, clave maestra, clave del HMAC de los códigos, clave de firma de
# los JWT, clave del HMAC de las identidades externas, clave de las cookies
# del login externo y contraseña de Redis), ordenados por destino porque
# docker inspect no garantiza el orden. Nunca contrasena_plataforma ni los
# client_secret de los proveedores, que son solo del broker.
MONTAJES_API = [("bind", "", "/run/secrets/clave_firma_tokens"),
                ("bind", "", "/run/secrets/clave_flujo_externo"),
                ("bind", "", "/run/secrets/clave_hmac_codigos"),
                ("bind", "", "/run/secrets/clave_hmac_identidades"),
                ("bind", "", "/run/secrets/clave_maestra"),
                ("bind", "", "/run/secrets/contrasena_aplicacion"),
                ("bind", "", "/run/secrets/contrasena_redis")]

IMAGEN_CADDY_OFICIAL = ("caddy:2.11.9-alpine@sha256:"
                        "003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0")
# La que fija el Dockerfile oficial de Caddy 2.11 (setcap cap_net_bind_service=+p;
# hasta la 2.11.7 era =ep). Literal: g) comprueba con getcap que la imagen
# oficial la lleva, que es el control de que la nuestra no.
CAP_OFICIAL = "cap_net_bind_service=p"
RAIZ_CA = "/data/caddy/pki/authorities/local/root.crt"

# Literales del código de Caddy (caddy.go) y de su log de arranque
TEXTO_AUTOSAVE = "unable to autosave config"
TEXTO_HTTP3 = "enabling HTTP/3 listener"

# ---------------------------------------------------------------------------
# Ficheros auxiliares (se escriben en el directorio temporal)
# ---------------------------------------------------------------------------
# Cliente que corre DENTRO de un contenedor con IP fija. Solo genera tráfico:
# no valida el certificado (la validación TLS se prueba desde el host en f).
CLIENTE = r'''
import http.client, json, socket, ssl, sys

modo, destino = sys.argv[1], sys.argv[2]
SIN_VERIFICAR = ssl.create_default_context()
SIN_VERIFICAR.check_hostname = False
SIN_VERIFICAR.verify_mode = ssl.CERT_NONE


def https(ruta, cabeceras=None, host="localhost:8443", sni="localhost"):
    s = socket.create_connection((destino, 8443), timeout=10)
    t = SIN_VERIFICAR.wrap_socket(s, server_hostname=sni)
    c = http.client.HTTPConnection("localhost", 8443, timeout=10)
    c.sock = t
    c.putrequest("GET", ruta, skip_host=True)
    c.putheader("Host", host)
    for k, v in (cabeceras or {}).items():
        c.putheader(k, v)
    c.endheaders()
    r = c.getresponse()
    cuerpo = r.read()
    c.close()
    return r.status, cuerpo


def http_directo(ruta, cabeceras):
    c = http.client.HTTPConnection(destino, 8000, timeout=10)
    c.request("GET", ruta, headers=cabeceras)
    r = c.getresponse()
    return r.status, r.read()


falsa = {"X-Forwarded-For": "6.6.6.6", "X-Real-IP": "6.6.6.6", "Forwarded": "for=6.6.6.6"}
res = {}
if modo == "rafaga":
    res["salud200"] = sum(https("/salud", falsa)[0] == 200 for _ in range(20))
    res["noexiste404"] = sum(https("/no-existe", falsa)[0] == 404 for _ in range(10))
    res["host421"] = sum(https("/salud", host="otro.ejemplo")[0] == 421 for _ in range(3))
    planos = 0
    for _ in range(5):  # HTTP en claro contra el puerto TLS
        s = socket.create_connection((destino, 8443), timeout=10)
        s.sendall(b"GET /salud HTTP/1.1\r\nHost: localhost\r\n\r\n")
        planos += bool(s.recv(4096))
        s.close()
    res["plano_respondido"] = planos
    fallos_sni = 0
    for sni in ["desconocido.ejemplo"] * 3 + [None] * 3:  # SNI sin certificado y sin SNI
        try:
            https("/salud", sni=sni)
        except (ssl.SSLError, OSError):
            fallos_sni += 1
    res["tls_fallido"] = fallos_sni
elif modo == "control":
    res["salud200"] = sum(https("/salud", falsa)[0] == 200 for _ in range(5))
elif modo == "eco_proxy":
    estado, cuerpo = https("/eco", {"X-Forwarded-For": "6.6.6.6", "X-Prueba": "canario"})
    res = {"codigo": estado, **json.loads(cuerpo)}
elif modo == "eco_directo":
    estado, cuerpo = http_directo("/eco", {"X-Forwarded-For": "6.6.6.6", "X-Prueba": "canario"})
    res = {"codigo": estado, **json.loads(cuerpo)}
elif modo.startswith("cabecera_lenta_"):
    # Envía la línea de petición y una cabecera, espera N segundos y termina
    # las cabeceras. Con N mayor que read_header, Caddy debe cortar.
    import time
    pausa = int(modo.rsplit("_", 1)[1])
    s = SIN_VERIFICAR.wrap_socket(socket.create_connection((destino, 8443), timeout=pausa + 20),
                                  server_hostname="localhost")
    inicio = time.monotonic()
    try:
        s.sendall(b"GET /salud HTTP/1.1\r\nHost: localhost:8443\r\n")
        time.sleep(pausa)
        s.sendall(b"Connection: close\r\n\r\n")
        datos = b""
        while True:
            trozo = s.recv(4096)
            if not trozo:
                break
            datos += trozo
        linea = datos.split(b"\r\n", 1)[0].split()
        res = {"estado": int(linea[1]) if len(linea) > 1 and linea[1].isdigit() else None}
    except OSError as error:
        res = {"error": type(error).__name__}
    res["segundos"] = round(time.monotonic() - inicio, 1)
print(json.dumps(res, sort_keys=True))
'''

# Aplicación ASGI de eco, sin dependencias, que sustituye a la API en j). Se
# sirve con el mismo uvicorn y las mismas opciones de reenvío (el command del
# compose). Responde en /salud como la API para que el healthcheck siga sano.
ECO = r'''
import json


async def aplicacion(scope, receive, send):
    if scope["type"] == "lifespan":
        while True:
            mensaje = await receive()
            if mensaje["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif mensaje["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return
    if scope["path"] == "/salud":
        cuerpo = b'{"estado":"ok"}'
    else:
        cab = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        cuerpo = json.dumps({
            "cliente": scope["client"][0] if scope.get("client") else None,
            "xff": cab.get("x-forwarded-for"),
            "prueba": cab.get("x-prueba"),
        }).encode()
    await send({"type": "http.response.start", "status": 200,
                "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": cuerpo})
'''

# Ejecuta app.comprobar_salud contra servidores locales que responden bien,
# con otro cuerpo, con 500, y contra un puerto cerrado.
SALUD_ROTA = r'''
import http.server, json, socket, subprocess, threading

def servidor(codigo, cuerpo):
    class Manejador(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(codigo)
            self.send_header("Content-Length", str(len(cuerpo)))
            self.end_headers()
            self.wfile.write(cuerpo)
        def log_message(self, *a):
            pass
    s = http.server.HTTPServer(("127.0.0.1", 0), Manejador)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s.server_address[1]

def comprobar(puerto):
    return subprocess.run(["python", "-m", "app.comprobar_salud", "127.0.0.1", str(puerto)],
                          cwd="/srv", capture_output=True).returncode

libre = socket.socket(); libre.bind(("127.0.0.1", 0)); cerrado = libre.getsockname()[1]; libre.close()
print(json.dumps({
    "correcto": comprobar(servidor(200, b'{"estado":"ok"}')),
    "otro_cuerpo": comprobar(servidor(200, b'{"estado":"mal"}')),
    "cuerpo_largo": comprobar(servidor(200, b'{"estado":"ok"} ')),
    "codigo_500": comprobar(servidor(500, b'{"estado":"ok"}')),
    "cerrado": comprobar(cerrado),
}, sort_keys=True))
'''

# Caddy de control para i): igual que el real en lo básico, pero CON la
# directiva log. Debe dejar la IP del cliente en su log.
CADDYFILE_CONTROL_LOG = """{
	admin off
	persist_config off
	auto_https disable_redirects
	skip_install_trust
}

https://localhost:8443 {
	tls internal
	log
	respond "ok" 200
}
"""

# Caddy de control para g): SIN persist_config off y con los protocolos por
# defecto. Debe registrar el fallo de autosave y el listener de HTTP/3.
CADDYFILE_CONTROL_AUTOSAVE = """{
	admin off
	auto_https disable_redirects
	skip_install_trust
}

https://localhost:8443 {
	tls internal
	respond "ok" 200
}
"""


# ---------------------------------------------------------------------------
# Utilidades de ejecución y de informe
# ---------------------------------------------------------------------------
class R:
    """Resultado de un comando: código, stdout y stderr por separado."""

    def __init__(self, rc, out, err):
        self.rc, self.out, self.err = rc, out, err

    @property
    def todo(self):
        return self.out + self.err


class Parada(Exception):
    pass


def p(texto=""):
    # Un salto de línea o un retorno de carro dentro de texto no puede crear
    # otra línea en el log: el filtro del CI publica línea a línea (K5c).
    texto = texto.replace("\r", "\\r").replace("\n", "\\n")
    print(texto, flush=True)
    lineas_salida.append(texto)


def ejecutar(args, timeout=900):
    # check=False explícito: el código de salida se comprueba en cada llamada.
    r = subprocess.run(args, capture_output=True, timeout=timeout, check=False)
    return R(r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace"))


def dc(*args, override=None):
    base = BASE + (["-f", str(override)] if override else [])
    return ejecutar(base + list(args))


def pasa(cond, texto):
    p(("PASA  " if cond else "FALLA ") + texto)
    if not cond:
        estado["falla"] = True


def sinc(texto):
    p("SIN CONCLUSION " + texto)
    estado["sin_conclusion"] = True


def negativo(nombre, cond, control_ok, detalle=""):
    """Prueba negativa con control: si el control falla, SIN CONCLUSION."""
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


def inspeccionar(objeto, formato="{{json .}}"):
    r = ejecutar(["docker", "inspect", "--format", formato, objeto])
    if r.rc != 0:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[:200]!r}")
        raise Parada(f"docker inspect {objeto} fallo")
    return json.loads(r.out)


def contenedor(servicio):
    cid = dc("ps", "-q", servicio).out.strip()
    if not cid:
        raise Parada(f"no hay contenedor para el servicio {servicio}")
    return cid


def exec_(servicio, *orden):
    return dc("exec", "-T", servicio, *orden)


def docker_run(*args, timeout=300):
    """docker run --rm: contenedor desechable que se borra al terminar."""
    return ejecutar(["docker", "run", "--rm", *args], timeout=timeout)


# ---------------------------------------------------------------------------
# Cliente HTTPS desde el host, validando el certificado contra el CA de Caddy
# ---------------------------------------------------------------------------
TEMPORAL = None
CA_LOCAL = None
IMAGEN_API = ""
IMAGEN_PROXY = ""


def peticion(metodo, ruta, host=None, puerto=PUERTO, cabeceras=None):
    """Petición al proxy publicado en 127.0.0.1 con SNI localhost y TLS validado.

    La ruta se envía tal cual (http.client no la normaliza), así que sirve para
    probar "../" literal.
    """
    contexto = ssl.create_default_context(cafile=str(CA_LOCAL))
    s = socket.create_connection(("127.0.0.1", puerto), timeout=10)
    t = contexto.wrap_socket(s, server_hostname="localhost")
    c = http.client.HTTPConnection("localhost", puerto, timeout=10)
    c.sock = t
    c.putrequest(metodo, ruta, skip_host=True)
    c.putheader("Host", host or f"localhost:{puerto}")
    c.putheader("Content-Length", "0")
    for nombre, valor in (cabeceras or {}).items():
        c.putheader(nombre, valor)
    c.endheaders()
    r = c.getresponse()
    cuerpo = r.read()
    cabeceras = r.getheaders()
    c.close()
    return r.status, cabeceras, cuerpo


def cliente_red(red, ip, modo, destino):
    """Ejecuta el cliente de pruebas en un contenedor de IP fija y devuelve su JSON."""
    # C1: modos del directorio temporal entero, que se monta en /prueba.
    fijar_modos([TEMPORAL])
    r = docker_run("--name", f"{PROYECTO}_cliente", "--network", red, "--ip", ip,
                   "--mount", f"type=bind,src={TEMPORAL},dst=/prueba,readonly",
                   "--entrypoint", "python", IMAGEN_API, "-I", "/prueba/cliente.py", modo, destino)
    if r.rc != 0:
        p(f"   cliente {modo}: codigo {r.rc} {r.err.strip()[-300:]!r}")
        return None
    return json.loads(r.out.strip().splitlines()[-1])


# ---------------------------------------------------------------------------
# Comprobaciones
# ---------------------------------------------------------------------------
def seccion_a():
    global IMAGEN_API, IMAGEN_PROXY, CA_LOCAL
    p("=== a) arranque")
    # C1: modos de db/ (postgres, arrastrado por api) y de los secretos que
    # monta compose (secrets/ solo se comprueba).
    fijar_modos([RAIZ / "db", RAIZ / "secrets"], excluir=("secrets",))
    r = dc("up", "-d", "--build", "--wait", "api", "caddy")
    p(f"up -d --build --wait api caddy -> codigo {r.rc}")
    if r.rc != 0:
        p(f"   {r.todo.strip()[-1500:]!r}")
        raise Parada("no arranca el esqueleto")
    IMAGEN_API = inspeccionar(contenedor("api"), "{{json .Config.Image}}")
    IMAGEN_PROXY = inspeccionar(contenedor("caddy"), "{{json .Config.Image}}")
    p(f"imagenes: {IMAGEN_API}, {IMAGEN_PROXY}")
    CA_LOCAL = TEMPORAL / "root.crt"
    r = dc("cp", f"caddy:{RAIZ_CA}", str(CA_LOCAL))
    if r.rc != 0 or not CA_LOCAL.is_file():
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[:200]!r}")
        raise Parada("no se pudo copiar el certificado raiz del CA de Caddy")


def seccion_b():
    p("=== b) imagenes")
    for nombre, imagen in (("api", IMAGEN_API), ("caddy", IMAGEN_PROXY), ("caddy oficial", IMAGEN_CADDY_OFICIAL)):
        volumenes = inspeccionar(imagen, "{{json .Config.Volumes}}")
        pasa(volumenes is None, f"b) la imagen {nombre} no declara VOLUME (Config.Volumes = {volumenes})")
    for servicio, imagen in (("api", IMAGEN_API), ("caddy", IMAGEN_PROXY)):
        usuario = inspeccionar(imagen, "{{json .Config.User}}")
        pasa(usuario == USUARIO[servicio], f"b) la imagen {servicio} declara USER {USUARIO[servicio]} ({usuario!r})")
    r = docker_run("--entrypoint", "python", IMAGEN_API, "-c", "import pip")
    pasa(r.rc != 0 and "No module named 'pip'" in r.err, "b) la imagen de la API no tiene pip")
    entrypoint = inspeccionar(IMAGEN_API, "{{json .Config.Entrypoint}}")
    pasa(entrypoint == ENTRYPOINT_API, f"b) el ENTRYPOINT de la imagen de la API no fija --host ({entrypoint})")


def seccion_c():
    p("=== c) contenedores: usuario, solo lectura, capacidades y limites")
    for servicio in ("api", "caddy"):
        cid = contenedor(servicio)
        i = inspeccionar(cid)
        hc = i["HostConfig"]
        pasa(i["Config"]["User"] == USUARIO[servicio], f"c) {servicio}: User = {i['Config']['User']!r}")
        pasa(hc["ReadonlyRootfs"] is True, f"c) {servicio}: ReadonlyRootfs = {hc['ReadonlyRootfs']}")
        pasa(hc["CapDrop"] == ["ALL"], f"c) {servicio}: CapDrop = {hc['CapDrop']}")
        pasa(not hc["CapAdd"], f"c) {servicio}: CapAdd vacio ({hc['CapAdd']})")
        pasa(hc["SecurityOpt"] == ["no-new-privileges:true"], f"c) {servicio}: SecurityOpt = {hc['SecurityOpt']}")
        pasa(hc["Memory"] == MEMORIA[servicio], f"c) {servicio}: Memory = {hc['Memory']}")
        pasa(hc["PidsLimit"] == PIDS, f"c) {servicio}: PidsLimit = {hc['PidsLimit']}")
        pasa(not hc["Privileged"], f"c) {servicio}: no privilegiado")
        uid = exec_(servicio, "id", "-u").out.strip()
        pasa(uid == UID[servicio], f"c) {servicio}: id -u dentro del contenedor = {uid!r}")
        estado_proc = exec_(servicio, "cat", "/proc/1/status").out
        campos = dict(l.split(":\t", 1) for l in estado_proc.splitlines() if ":\t" in l)
        for cap in ("CapPrm", "CapEff", "CapBnd"):
            pasa(campos.get(cap, "").strip() == CAP_CERO, f"c) {servicio}: {cap} del proceso 1 = {campos.get(cap, '').strip()}")
        pasa(campos.get("NoNewPrivs", "").strip() == "1", f"c) {servicio}: NoNewPrivs = {campos.get('NoNewPrivs', '').strip()}")
    # Control: la misma imagen sin cap_drop tiene capacidades en el conjunto límite.
    r = docker_run("--entrypoint", "cat", IMAGEN_API, "/proc/1/status")
    bnd = [l.split(":\t", 1)[1].strip() for l in r.out.splitlines() if l.startswith("CapBnd:")]
    if not bnd or bnd[0] == CAP_CERO:
        sinc(f"c) control: sin cap_drop el conjunto limite deberia no ser cero ({bnd})")
    else:
        pasa(True, f"c) control: sin cap_drop CapBnd = {bnd[0]} (la comprobacion distingue)")


def seccion_d():
    p("=== d) redes y puertos publicados")
    for servicio in ("api", "caddy"):
        i = inspeccionar(contenedor(servicio))
        redes = set(i["NetworkSettings"]["Networks"])
        pasa(redes == REDES[servicio], f"d) {servicio}: redes = {sorted(redes)}")
        publicados = {k: v for k, v in (i["NetworkSettings"]["Ports"] or {}).items() if v}
        esperado = PUERTOS_CADDY if servicio == "caddy" else {}
        pasa(publicados == esperado, f"d) {servicio}: puertos publicados = {publicados}")
        pasa((i["HostConfig"]["PortBindings"] or {}) == esperado,
             f"d) {servicio}: PortBindings = {i['HostConfig']['PortBindings']}")
    ip = inspeccionar(contenedor("caddy"))["NetworkSettings"]["Networks"][f"{PROYECTO}_app"]["IPAddress"]
    pasa(ip == IP_PROXY, f"d) caddy tiene la IP fija {IP_PROXY} en app ({ip})")
    ip = inspeccionar(contenedor("api"))["NetworkSettings"]["Networks"][f"{PROYECTO}_app"]["IPAddress"]
    pasa(ip == IP_API, f"d) la API tiene la IP fija {IP_API} en app ({ip})")
    ip = inspeccionar(contenedor("api"))["NetworkSettings"]["Networks"][f"{PROYECTO}_canje"]["IPAddress"]
    pasa(ip == IP_API_CANJE, f"d) la API tiene la IP fija {IP_API_CANJE} en canje ({ip})")
    # La .4 de correo es la única a la que atiende el cartero (CANARIO_IP_API).
    ip = inspeccionar(contenedor("api"))["NetworkSettings"]["Networks"][f"{PROYECTO}_correo"]["IPAddress"]
    pasa(ip == IP_API_CORREO, f"d) la API tiene la IP fija {IP_API_CORREO} en correo ({ip})")
    for red, subred, rango, interna in ((f"{PROYECTO}_app", SUBRED_APP, RANGO_APP, True),
                                        (f"{PROYECTO}_edge", SUBRED_EDGE, RANGO_EDGE, False),
                                        (f"{PROYECTO}_canje", SUBRED_CANJE, RANGO_CANJE, True),
                                        # correo: interna, la API no gana salida a internet por ella
                                        # (la e) lo comprueba con una conexión real).
                                        (f"{PROYECTO}_correo", SUBRED_CORREO, RANGO_CORREO, True)):
        i = inspeccionar(red)
        config = [(c["Subnet"], c.get("IPRange")) for c in i["IPAM"]["Config"]]
        pasa(config == [(subred, rango)], f"d) {red}: subred y rango automatico = {config}")
        pasa(i["Internal"] is interna, f"d) {red}: internal = {i['Internal']}")


PRUEBA_SALIDA = ("import socket\n"
                 "try:\n"
                 "    socket.create_connection(('1.1.1.1', 443), timeout=5).close(); print('CONECTA')\n"
                 "except OSError as e:\n"
                 "    print('SIN_SALIDA', type(e).__name__)\n")


# Resolución de un nombre externo. Sin DNS hacia fuera no hay exfiltración por
# consultas DNS (ATT&CK T1071.004). github.com y no example.com: con el DNS del
# anfitrión de Windows, example.com no resolvía ni desde la red bridge
# (comprobado), y un control que falla por eso deja la prueba sin conclusión.
PRUEBA_DNS = ("import socket\n"
              "try:\n"
              "    socket.getaddrinfo('github.com', 443, socket.AF_INET); print('RESUELVE')\n"
              "except OSError as e:\n"
              "    print('SIN_DNS', type(e).__name__)\n")


# Ruta por defecto (destino 00000000 en /proc/net/route). Sin ella, el tráfico
# hacia fuera no tiene por dónde salir aunque un vecino de una red interna
# (el broker, en canje) tenga internet: la API no puede añadirse una ruta, porque
# no tiene CAP_NET_ADMIN (cap_drop ALL).
PRUEBA_RUTA = ("rutas = open('/proc/net/route').read().splitlines()[1:]\n"
               "print('CON_RUTA' if any(l.split()[1] == '00000000' for l in rutas) else 'SIN_RUTA')\n")


def seccion_e():
    p("=== e) la API no tiene salida a internet")
    control = docker_run("--network", "bridge", "--entrypoint", "python", IMAGEN_API, "-c", PRUEBA_RUTA)
    r = exec_("api", "python", "-c", PRUEBA_RUTA)
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {r.out.strip()!r}")
    p(f"   {control.out.strip()!r}")
    negativo("e) la API no tiene ruta por defecto",
             r.out.strip() == "SIN_RUTA", control.out.strip() == "CON_RUTA",
             "control en la red bridge")
    control = docker_run("--network", "bridge", "--entrypoint", "python", IMAGEN_API, "-c", PRUEBA_SALIDA)
    r = exec_("api", "python", "-c", PRUEBA_SALIDA)
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {r.out.strip()!r}")
    p(f"   {control.out.strip()!r}")
    negativo("e) desde la API no se llega a 1.1.1.1:443",
             r.out.startswith("SIN_SALIDA"), control.out.strip() == "CONECTA",
             "control en la red bridge")
    control = docker_run("--network", "bridge", "--entrypoint", "python", IMAGEN_API, "-c", PRUEBA_DNS)
    r = exec_("api", "python", "-c", PRUEBA_DNS)
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {r.out.strip()!r}")
    p(f"   {control.out.strip()!r}")
    negativo("e) desde la API no se resuelve github.com",
             r.out.startswith("SIN_DNS"), control.out.strip() == "RESUELVE",
             "control en la red bridge")


# Conexión a /salud en el puerto 8000 de una dirección. RECHAZA solo con
# ConnectionRefusedError: nadie escucha en esa dirección. Un tiempo agotado
# u otro error no demuestra eso y sale como OTRO.
PRUEBA_ESCUCHA = ("import http.client, sys\n"
                  "c = http.client.HTTPConnection(sys.argv[1], 8000, timeout=5)\n"
                  "try:\n"
                  "    c.request('GET', '/salud'); r = c.getresponse(); print('RESPONDE', r.status, r.read().decode())\n"
                  "except ConnectionRefusedError:\n"
                  "    print('RECHAZA')\n"
                  "except (OSError, http.client.HTTPException) as e:\n"
                  "    print('OTRO', type(e).__name__)\n")
RESPUESTA_SALUD = 'RESPONDE 200 {"estado":"ok"}'


def seccion_p():
    p("=== p) cartero: aislamiento y endurecimiento (configuracion de Compose, no se arranca)")
    r = dc("config", "--format", "json")
    try:
        servicios = json.loads(r.out)["services"]
    except (ValueError, KeyError):
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-300:]!r}")
        raise Parada("p) docker compose config no devuelve JSON") from None
    cartero, api, caddy = servicios.get("cartero"), servicios.get("api"), servicios.get("caddy")
    if not (cartero and api and caddy):
        raise Parada("p) docker compose config no trae los servicios cartero, api y caddy")

    def redes(s):
        return set(s.get("networks") or {})

    def secretos(s):
        return sorted(x["source"] if isinstance(x, dict) else x for x in s.get("secrets") or [])

    # Redes: solo correo (con la API) y salida (con internet). Control de cada
    # red ajena: otro servicio sí está en ella, así que la extracción las ve.
    pasa(redes(cartero) == REDES_CARTERO, f"p) cartero: redes = {sorted(redes(cartero))}")
    for red, vecino, nombre in (("data", api, "api"), ("cache", api, "api"), ("app", api, "api"),
                                ("canje", api, "api"), ("edge", caddy, "caddy")):
        negativo(f"p) cartero: no esta en la red {red}", red not in redes(cartero), red in redes(vecino),
                 f"control: {nombre} deberia estar en {red}")
    ip = ((cartero.get("networks") or {}).get("correo") or {}).get("ipv4_address")
    pasa(ip == IP_CARTERO, f"p) cartero: IP fija {IP_CARTERO} en correo ({ip})")
    ip = ((api.get("networks") or {}).get("correo") or {}).get("ipv4_address")
    pasa(ip == IP_API_CORREO, f"p) api: IP fija {IP_API_CORREO} en correo ({ip})")
    entorno = cartero.get("environment") or {}
    pasa(entorno.get("CANARIO_IP_API") == IP_API_CORREO,
         f"p) cartero: solo atiende a la IP de la API ({entorno.get('CANARIO_IP_API')!r})")

    # Secretos: el cartero solo la credencial SMTP; la API ninguna de ellas.
    pasa(secretos(cartero) == SECRETOS_CARTERO, f"p) cartero: secretos = {secretos(cartero)}")
    negativo("p) api: sin secretos smtp_*", not any(s.startswith("smtp_") for s in secretos(api)),
             "contrasena_aplicacion" in secretos(api) and all(s.startswith("smtp_") for s in secretos(cartero))
             and bool(secretos(cartero)),
             f"control: api {secretos(api)}, cartero {secretos(cartero)}")

    # Endurecimiento, igual que el resto de servicios.
    pasa(cartero.get("read_only") is True, f"p) cartero: read_only = {cartero.get('read_only')}")
    pasa(cartero.get("cap_drop") == ["ALL"], f"p) cartero: cap_drop = {cartero.get('cap_drop')}")
    pasa(not cartero.get("cap_add"), f"p) cartero: cap_add vacio ({cartero.get('cap_add')})")
    pasa(cartero.get("security_opt") == ["no-new-privileges:true"],
         f"p) cartero: security_opt = {cartero.get('security_opt')}")
    pasa(str(cartero.get("mem_limit")) == str(MEMORIA_CARTERO), f"p) cartero: mem_limit = {cartero.get('mem_limit')}")
    pasa(cartero.get("pids_limit") == PIDS_CARTERO, f"p) cartero: pids_limit = {cartero.get('pids_limit')}")
    pasa(not cartero.get("privileged"), "p) cartero: no privilegiado")
    # Sin user propio: usa el USER 10001 de la imagen (comprobado en b para la API).
    pasa(not cartero.get("user"), f"p) cartero: sin user propio, usa el de la imagen ({cartero.get('user')!r})")
    negativo("p) cartero: sin puertos publicados", not cartero.get("ports"), bool(caddy.get("ports")),
             "control: caddy deberia publicar puertos")
    pasa(cartero.get("build") == api.get("build"), "p) cartero: se construye exactamente como la API (misma imagen)")
    pasa(cartero.get("entrypoint") == ENTRYPOINT_CARTERO, f"p) cartero: entrypoint = {cartero.get('entrypoint')}")
    pasa(cartero.get("command") == COMANDO_CARTERO,
         f"p) cartero: command = {cartero.get('command')} (solo en su IP de correo)")
    pasa((cartero.get("healthcheck") or {}).get("test") == HEALTHCHECK_CARTERO,
         f"p) cartero: healthcheck = {(cartero.get('healthcheck') or {}).get('test')}")
    # Su único montaje: la CA de desarrollo en solo lectura (producción lo
    # quita, verificar_despliegue.py). La API, ninguno de estos.
    montajes = cartero.get("volumes") or []
    ok_montaje = (len(montajes) == 1 and montajes[0].get("type") == "bind" and montajes[0].get("read_only") is True
                  and montajes[0].get("target") == "/usr/lib/ssl/cert.pem"
                  and str(montajes[0].get("source")).replace(chr(92), "/").endswith("/secrets/correo_ca.pem"))
    pasa(ok_montaje, f"p) cartero: unico montaje la CA de desarrollo en solo lectura ({montajes})")


def seccion_o():
    p("=== o) la API solo escucha en su IP de la red app")
    redes = inspeccionar(contenedor("api"))["NetworkSettings"]["Networks"]
    # Control: un cliente de la red app (sin pasar por el proxy) sí llega.
    control = docker_run("--network", f"{PROYECTO}_app", "--ip", IP_DIRECTO, "--read-only", "--cap-drop", "ALL",
                         "--entrypoint", "python", IMAGEN_API, "-c", PRUEBA_ESCUCHA, IP_API).out.strip()
    control_ok = control == RESPUESTA_SALUD
    pasa(control_ok, f"o) control: desde app, {IP_API}:8000 responde ({control!r})")
    # canje incluida: si el broker, el único vecino con salida a internet,
    # cayera, tampoco podría hablarle a la API.
    for red in ("data", "cache", "correo", "canje"):
        ip = redes[f"{PROYECTO}_{red}"]["IPAddress"]
        r = docker_run("--network", f"{PROYECTO}_{red}", "--read-only", "--cap-drop", "ALL",
                       "--entrypoint", "python", IMAGEN_API, "-c", PRUEBA_ESCUCHA, ip).out.strip()
        negativo(f"o) desde {red}, la API en {ip}:8000 rechaza la conexion ({r!r})", r == "RECHAZA",
                 control_ok, f"control: {control!r}")
    # Dentro del propio contenedor: 127.0.0.1 ya no es la dirección de escucha
    # (el healthcheck usa la IP de app). Control: la IP de app sí responde.
    dentro = exec_("api", "python", "-c", PRUEBA_ESCUCHA, IP_API).out.strip()
    local = exec_("api", "python", "-c", PRUEBA_ESCUCHA, "127.0.0.1").out.strip()
    negativo(f"o) dentro de la API, 127.0.0.1:8000 rechaza la conexion ({local!r})", local == "RECHAZA",
             dentro == RESPUESTA_SALUD, f"control dentro, {IP_API}: {dentro!r}")


def seccion_f():
    p("=== f) rutas, cabeceras y Host")
    estado_salud, cabeceras, cuerpo = peticion("GET", "/salud")
    control = estado_salud == 200 and cuerpo == CUERPO_SALUD
    pasa(control, f"f) GET /salud -> {estado_salud} {cuerpo!r} (control)")
    for ruta in RUTAS_404:
        codigo = peticion("GET", ruta)[0]
        negativo(f"f) GET {ruta} -> 404 ({codigo})", codigo == 404, control)
    codigo = peticion("POST", "/salud")[0]
    negativo(f"f) POST /salud -> 405 ({codigo})", codigo == 405, control)
    for etiqueta, (codigo, cab, _) in (("/salud", (estado_salud, cabeceras, cuerpo)),
                                       ("/no-existe", peticion("GET", "/no-existe"))):
        nombres = [k.lower() for k, _ in cab]
        valores = {k.lower(): v for k, v in cab}
        for nombre, valor in CABECERAS.items():
            pasa(nombres.count(nombre) == 1 and valores.get(nombre) == valor,
                 f"f) {etiqueta}: {nombre}: {valores.get(nombre)!r}")
        pasa("server" not in nombres, f"f) {etiqueta}: sin cabecera Server")
    codigo = peticion("GET", "/salud", host="otro.ejemplo")[0]
    negativo(f"f) Host distinto del SNI -> 421 ({codigo})", codigo == 421, control)


def cabeceras_exactas(etiqueta, cab, esperadas):
    nombres = [k.lower() for k, _ in cab]
    valores = {k.lower(): v for k, v in cab}
    for nombre, valor in esperadas.items():
        pasa(nombres.count(nombre) == 1 and valores.get(nombre) == valor,
             f"{etiqueta}: {nombre}: {valores.get(nombre)!r}")
    pasa("server" not in nombres, f"{etiqueta}: sin cabecera Server")


def seccion_n():
    p("=== n) sitio del denunciante (8444): estaticos, cabeceras y errores")
    # Control de todo n): el CSS se sirve, con su tipo y el contenido del repo.
    codigo, cab, cuerpo = peticion("GET", RUTA_CSS, puerto=PUERTO_DENUNCIANTE)
    valores = {k.lower(): v for k, v in cab}
    esperado = (RAIZ / "proxy" / "estatico" / "canario.css").read_bytes()
    control = codigo == 200 and cuerpo == esperado
    pasa(control, f"n) GET {RUTA_CSS} -> {codigo}, {len(cuerpo)} bytes iguales al fichero del repo (control)")
    pasa(valores.get("content-type") == TIPO_CSS, f"n) {RUTA_CSS}: content-type: {valores.get('content-type')!r}")
    cabeceras_exactas(f"n) {RUTA_CSS}", cab, CABECERAS_HTML)

    # Lo que no es un estático existente da 404 en HTML, con las cabeceras del
    # sitio. /salud además demuestra que desde el 8444 no se alcanza la API
    # fuera de /web: en el 8443 la misma ruta responde la API.
    salud_api = peticion("GET", "/salud")
    control_api = control and salud_api[0] == 200 and salud_api[2] == CUERPO_SALUD
    for ruta in RUTAS_404_DENUNCIANTE:
        codigo, cab, _ = peticion("GET", ruta, puerto=PUERTO_DENUNCIANTE)
        tipo = {k.lower(): v for k, v in cab}.get("content-type")
        negativo(f"n) GET {ruta} -> 404 en HTML ({codigo}, {tipo!r})", codigo == 404 and tipo == TIPO_HTML,
                 control_api if ruta == "/salud" else control,
                 f"control: CSS {control}, /salud en {PUERTO} -> {salud_api[0]}")
    codigo, cab, _ = peticion("GET", "/no-existe", puerto=PUERTO_DENUNCIANTE)
    cabeceras_exactas("n) error 404", cab, CABECERAS_HTML)

    codigo, cab, _ = peticion("POST", RUTA_CSS, puerto=PUERTO_DENUNCIANTE)
    valores = {k.lower(): v for k, v in cab}
    negativo(f"n) POST {RUTA_CSS} -> 405 en HTML con Allow {METODOS_ESTATICOS} ({codigo}, {valores.get('allow')!r})",
             codigo == 405 and valores.get("allow") == METODOS_ESTATICOS and valores.get("content-type") == TIPO_HTML,
             control)
    codigo = peticion("GET", RUTA_CSS, host="otro.ejemplo", puerto=PUERTO_DENUNCIANTE)[0]
    negativo(f"n) Host distinto del SNI en {PUERTO_DENUNCIANTE} -> 421 ({codigo})", codigo == 421, control)


def peticion_sin_excepcion(*args, **kwargs):
    """peticion() que devuelve (None, [], b"") si el servidor cierra la
    conexión sin responder, en vez de abortar la batería: un cierre sin
    respuesta es un resultado de la prueba (FALLA), no un fallo de la prueba."""
    try:
        return peticion(*args, **kwargs)
    except (OSError, http.client.HTTPException):
        return None, [], b""


def seccion_q():
    p("=== q) Host invalido (400) en los tres puertos locales")
    # Desde Caddy 2.11.8 un Host inválido o solo de puntos se rechaza con 400
    # antes de que corra ninguna ruta (#8328): un Host con "/" o "\" o ".." no
    # puede escapar de un directorio si alguna vez se usa en una ruta de
    # fichero. En HTTP/1.1 lo de "\" ya lo rechaza el servidor de Go antes de
    # llegar a Caddy. Como ocurre fuera de las rutas, el 400 sale sin las
    # cabeceras de seguridad ni el handle_errors del sitio, y desde el Caddyfile
    # no se puede cambiar. Aceptado (docs/threat-model.md, 6.11): en producción
    # Traefik solo enruta los tres Host de Canario, así que ese Host no llega a
    # Caddy, y en local el 400 solo lo recibe quien ya habla con el puerto; un
    # navegador no puede enviar esos Host. Lo que sí se exige es que no refleje
    # el Host ni sea HTML; y lo observado se fija como literal
    # (CUATROCIENTOS_OBSERVADOS) para que cualquier cambio se vea.
    for puerto, ruta, esperadas in ((PUERTO, "/salud", CABECERAS),
                                    (PUERTO_DENUNCIANTE, RUTA_CSS, CABECERAS_HTML),
                                    (PUERTO_SPA, "/", CABECERAS_SPA)):
        # Control: con un Host válido, el mismo puerto y la misma ruta responden
        # 200 con las cabeceras de seguridad y sin Server.
        codigo, cab, _ = peticion("GET", ruta, puerto=puerto)
        nombres = [k.lower() for k, _ in cab]
        valores = {k.lower(): v for k, v in cab}
        con_cabeceras = (all(nombres.count(n) == 1 and valores.get(n) == v for n, v in esperadas.items())
                         and "server" not in nombres)
        control = codigo == 200 and con_cabeceras
        pasa(control, f"q) control: Host valido en {puerto} -> {codigo} con las cabeceras de seguridad y sin Server")
        for etiqueta, host in HOSTS_INVALIDOS.items():
            codigo, cab, cuerpo = peticion_sin_excepcion("GET", ruta, host=host, puerto=puerto)
            nombres = [k.lower() for k, _ in cab]
            valores = {k.lower(): v for k, v in cab}
            tipo = valores.get("content-type")
            negativo(f"q) {puerto} Host {etiqueta} -> 400, sin reflejar el Host y sin text/html "
                     f"({codigo}, {tipo!r}, {cuerpo[:60]!r})",
                     codigo == 400 and host.encode() not in cuerpo and not (tipo or "").lower().startswith("text/html"),
                     control)
            # El control de arriba demuestra que la comprobación distingue: con
            # un Host válido las cabeceras sí están.
            server, tipo_obs, cuerpo_obs = CUATROCIENTOS_OBSERVADOS[etiqueta]
            presentes = sorted(n for n in esperadas if n in nombres)
            negativo(f"q) {puerto} Host {etiqueta}: el 400 es el observado y aceptado (Server {server!r}, "
                     f"Content-Type {tipo_obs!r}, sin cabeceras de seguridad) (Server: {valores.get('server')!r}, "
                     f"Content-Type: {tipo!r}, cuerpo: {cuerpo[:60]!r}, presentes: {presentes})",
                     codigo == 400 and valores.get("server") == server and tipo == tipo_obs
                     and cuerpo == cuerpo_obs and not presentes, control)


def seccion_g():
    p("=== g) imagen y estado de Caddy")
    r = exec_("caddy", "getcap", "/usr/bin/caddy")
    control = docker_run("--entrypoint", "getcap", IMAGEN_CADDY_OFICIAL, "/usr/bin/caddy")
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {r.out.strip()!r}")
    p(f"   {control.out.strip()!r}")
    negativo("g) /usr/bin/caddy sin file capability",
             r.rc == 0 and r.out.strip() == "", CAP_OFICIAL in control.out, "control")
    r = exec_("caddy", "stat", "-c", "%u %g %a", "/data/caddy")
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {r.out.strip()!r}")
    pasa(r.out.strip() == "10002 10002 700", "g) /data/caddy: dueno, grupo y modo =")
    control = exec_("caddy", "sh", "-c", "touch /data/caddy/prueba_escritura && rm /data/caddy/prueba_escritura")
    r = exec_("caddy", "touch", "/config/caddy/prueba_escritura")
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {control.err.strip()!r}")
    negativo("g) /config no es escribible", r.rc != 0, control.rc == 0, "control /data")

    # Montajes: solo el volumen caddy_datos en /data, sin volúmenes anónimos ni tmpfs.
    def montajes(cid):
        i = inspeccionar(cid)
        lista = [(m["Type"], m.get("Name", ""), m["Destination"]) for m in i["Mounts"]]
        return lista, i["HostConfig"].get("Tmpfs")

    control_cid = ejecutar(["docker", "run", "-d", "--name", f"{PROYECTO}_control_volumen",
                            "--mount", "type=volume,dst=/config", "--entrypoint", "sleep",
                            IMAGEN_PROXY, "60"]).out.strip()
    try:
        lista_control = montajes(control_cid)[0] if control_cid else []
    finally:
        ejecutar(["docker", "rm", "-f", "-v", f"{PROYECTO}_control_volumen"])
    control = any(t == "volume" and d == "/config" and len(n) == 64 for t, n, d in lista_control)
    lista, tmpfs = montajes(contenedor("caddy"))
    negativo(f"g) caddy: Mounts = {lista}, Tmpfs = {tmpfs}",
             lista == [("volume", f"{PROYECTO}_caddy_datos", "/data")] and not tmpfs,
             control, f"control con volumen anonimo: {lista_control}")
    lista, tmpfs = montajes(contenedor("api"))
    pasa(sorted(lista) == MONTAJES_API and not tmpfs,
         f"g) api: solo sus secretos montados ({sorted(lista)}, Tmpfs = {tmpfs})")

    # Logs de arranque: sin autosave ni HTTP/3. Control: Caddy sin persist_config
    # off y con protocolos por defecto los registra.
    (TEMPORAL / "control_autosave").mkdir()
    (TEMPORAL / "control_autosave" / "Caddyfile").write_text(CADDYFILE_CONTROL_AUTOSAVE, encoding="utf-8", newline="\n")
    nombre = f"{PROYECTO}_control_autosave"
    # C1: modo del Caddyfile de control que se monta en /etc/caddy/Caddyfile.
    fijar_modos([TEMPORAL / "control_autosave" / "Caddyfile"])
    ejecutar(["docker", "run", "-d", "--name", nombre, "--read-only", "--cap-drop", "ALL",
              "--security-opt", "no-new-privileges:true", "--mount", "type=volume,dst=/data",
              "--mount", f"type=bind,src={TEMPORAL / 'control_autosave' / 'Caddyfile'},dst=/etc/caddy/Caddyfile,readonly",
              IMAGEN_PROXY])
    try:
        time.sleep(5)
        control_log = ejecutar(["docker", "logs", nombre]).todo
    finally:
        ejecutar(["docker", "rm", "-f", "-v", nombre])
    log = dc("logs", "--no-color", "caddy").todo
    negativo("g) el log de caddy no contiene 'autosave'", "autosave" not in log.lower(),
             TEXTO_AUTOSAVE in control_log, "control sin persist_config off")
    negativo("g) el log de caddy no contiene el listener HTTP/3", TEXTO_HTTP3 not in log,
             TEXTO_HTTP3 in control_log, "control con protocolos por defecto")


def seccion_h():
    p("=== h) healthcheck")
    salud = inspeccionar(contenedor("api"), "{{json .State.Health.Status}}")
    pasa(salud == "healthy", f"h) la API esta healthy ({salud})")
    (TEMPORAL / "salud_rota.py").write_text(SALUD_ROTA, encoding="utf-8", newline="\n")
    # C1: modos del directorio temporal entero, que se monta en /prueba.
    fijar_modos([TEMPORAL])
    r = docker_run("--network", "none", "--read-only", "--cap-drop", "ALL",
                   "--mount", f"type=bind,src={TEMPORAL},dst=/prueba,readonly",
                   "--entrypoint", "python", IMAGEN_API, "-I", "/prueba/salud_rota.py")
    try:
        res = json.loads(r.out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        # El motivo y el código en la línea de resultado; la salida de la orden,
        # en una línea sangrada aparte, que el filtro del CI no publica.
        sinc(f"h) no se pudo ejecutar el healthcheck aislado (codigo {r.rc})")
        p(f"   {r.err.strip()[-300:]!r}")
        return
    control = res.get("correcto") == 0
    for caso in ("otro_cuerpo", "cuerpo_largo", "codigo_500", "cerrado"):
        negativo(f"h) healthcheck con {caso} sale con 1 ({res.get(caso)})", res.get(caso) == 1, control,
                 f"correcto = {res.get('correcto')}")


def seccion_i():
    p("=== i) la IP del cliente no queda en logs ni en el volumen")
    (TEMPORAL / "cliente.py").write_text(CLIENTE, encoding="utf-8", newline="\n")
    # Control: un Caddy temporal CON la directiva log deja la IP en su log.
    (TEMPORAL / "control_log").mkdir()
    (TEMPORAL / "control_log" / "Caddyfile").write_text(CADDYFILE_CONTROL_LOG, encoding="utf-8", newline="\n")
    nombre = f"{PROYECTO}_control_log"
    # C1: modo del Caddyfile de control que se monta en /etc/caddy/Caddyfile.
    fijar_modos([TEMPORAL / "control_log" / "Caddyfile"])
    ejecutar(["docker", "run", "-d", "--name", nombre, "--network", f"{PROYECTO}_edge",
              "--mount", "type=volume,dst=/data",
              "--mount", f"type=bind,src={TEMPORAL / 'control_log' / 'Caddyfile'},dst=/etc/caddy/Caddyfile,readonly",
              IMAGEN_PROXY])
    try:
        time.sleep(3)
        res_control = cliente_red(f"{PROYECTO}_edge", IP_CLIENTE, "control", nombre)
        time.sleep(2)
        log_control = ejecutar(["docker", "logs", nombre]).todo
    finally:
        ejecutar(["docker", "rm", "-f", "-v", nombre])
    control = bool(res_control) and res_control.get("salud200") == 5 and IP_CLIENTE in log_control

    # La ráfaga mezcla peticiones válidas, rutas inexistentes, Host distinto del
    # SNI, HTTP en claro contra el puerto TLS y handshakes sin certificado o sin
    # SNI, para provocar también los logs de error. El control es que las 20
    # peticiones válidas llegan; el resto de contadores solo se informa (los
    # códigos se prueban en f).
    res = cliente_red(f"{PROYECTO}_edge", IP_CLIENTE, "rafaga", "caddy")
    rafaga_ok = bool(res) and res.get("salud200") == 20
    p(f"   rafaga: {res}")
    if not rafaga_ok:
        sinc("i) control: las 20 peticiones validas de la rafaga no llegaron")
    # Un SNI sin certificado (3) o sin SNI (3) no completa el TLS: solo hay
    # certificado para localhost. Control: las 20 peticiones con SNI
    # localhost sí llegan.
    negativo(f"i) un SNI desconocido o ausente no completa el TLS ({res.get('tls_fallido') if res else None} de 6)",
             bool(res) and res.get("tls_fallido") == 6, rafaga_ok)
    time.sleep(3)
    log = dc("logs", "--no-color", "caddy", "api").todo
    negativo(f"i) {IP_CLIENTE} no aparece en los logs de caddy ni de api", IP_CLIENTE not in log,
             control and rafaga_ok, f"control con directiva log: {res_control}, IP en su log: {IP_CLIENTE in log_control}")
    # Control propio: el Caddy con directiva log también debe dejar el valor
    # falso en su log. Si no lo deja, esta prueba no demostraría nada.
    negativo(f"i) {IP_FALSA} (X-Forwarded-For falso) no aparece en los logs", IP_FALSA not in log,
             control and rafaga_ok and IP_FALSA in log_control,
             f"control con directiva log: {IP_FALSA} en su log: {IP_FALSA in log_control}")
    # Volumen de Caddy. Control: el mismo grep encuentra la IP en un fichero plantado.
    r = exec_("caddy", "grep", "-r", "-l", "-F", IP_CLIENTE, "/data")
    plantado = docker_run("--entrypoint", "sh", IMAGEN_PROXY, "-c",
                          f"mkdir -p /tmp/v && echo {IP_CLIENTE} > /tmp/v/x && grep -r -l -F {IP_CLIENTE} /tmp/v")
    negativo(f"i) {IP_CLIENTE} no aparece en el volumen de caddy (grep codigo {r.rc})", r.rc == 1,
             plantado.rc == 0 and rafaga_ok, f"control grep: {plantado.rc}")


def seccion_j():
    p("=== j) X-Forwarded-For y --forwarded-allow-ips (API sustituida por una app de eco)")
    (TEMPORAL / "eco").mkdir()
    (TEMPORAL / "eco" / "eco.py").write_text(ECO, encoding="utf-8", newline="\n")
    override = TEMPORAL / "override.yml"
    override.write_text(
        "services:\n"
        "  api:\n"
        "    entrypoint: [\"uvicorn\", \"eco:aplicacion\", \"--app-dir\", \"/eco\",\n"
        "                 \"--port\", \"8000\", \"--no-access-log\", \"--no-server-header\"]\n"
        "    volumes:\n"
        "      - type: bind\n"
        f"        source: \"{(TEMPORAL / 'eco').as_posix()}\"\n"
        "        target: /eco\n"
        "        read_only: true\n",
        encoding="utf-8", newline="\n")
    # C1: modos de la app de eco que monta el override, más db/ y los secretos
    # de api y sus dependencias (secrets/ solo se comprueba).
    fijar_modos([TEMPORAL / "eco", RAIZ / "db", RAIZ / "secrets"], excluir=("secrets",))
    r = dc("up", "-d", "--wait", "api", override=override)
    p(f"up con la app de eco -> codigo {r.rc}")
    if r.rc != 0:
        # El motivo y el código en la línea de resultado; la salida de la orden,
        # en una línea sangrada aparte, que el filtro del CI no publica.
        sinc(f"j) no arranca la app de eco (codigo {r.rc})")
        p(f"   {r.todo.strip()[-400:]!r}")
    else:
        comando = inspeccionar(contenedor("api"), "{{json .Config.Cmd}}")
        pasa(comando == COMANDO_API, f"j) el eco corre con el command del compose ({comando})")
        via_proxy = cliente_red(f"{PROYECTO}_edge", IP_CLIENTE, "eco_proxy", "caddy") or {}
        control = via_proxy.get("codigo") == 200 and via_proxy.get("prueba") == "canario"
        negativo(f"j) via proxy, X-Forwarded-For que llega = {via_proxy.get('xff')!r}",
                 via_proxy.get("xff") == IP_CLIENTE, control, f"respuesta: {via_proxy}")
        negativo(f"j) via proxy, uvicorn ve como cliente {via_proxy.get('cliente')!r}",
                 via_proxy.get("cliente") == IP_CLIENTE, control, f"respuesta: {via_proxy}")
        directo = cliente_red(f"{PROYECTO}_app", IP_DIRECTO, "eco_directo", "api") or {}
        control_directo = control and via_proxy.get("cliente") == IP_CLIENTE and directo.get("prueba") == "canario"
        negativo(f"j) directo a la API con X-Forwarded-For falso, uvicorn ve {directo.get('cliente')!r}",
                 directo.get("cliente") == IP_DIRECTO, control_directo, f"respuesta: {directo}")
    r = dc("up", "-d", "--wait", "api")
    p(f"up de la API real de nuevo -> codigo {r.rc}")
    if r.rc != 0:
        raise Parada("no vuelve a arrancar la API real")
    codigo, _, cuerpo = peticion("GET", "/salud")
    pasa(codigo == 200 and cuerpo == CUERPO_SALUD, f"j) la API real vuelve a responder ({codigo} {cuerpo!r})")


def huella_ca():
    r = exec_("caddy", "sha256sum", RAIZ_CA)
    return r.out.split()[0] if r.rc == 0 and r.out.strip() else ""


# Caddy de control para l): API de administración y servidor de redirección
# por defecto (este en 8080, porque el usuario 10002 no puede usar el 80).
CADDYFILE_CONTROL_ESCUCHA = """{
	http_port 8080
	skip_install_trust
}

https://localhost:8443 {
	tls internal
	respond "ok"
}
"""
# Plazos del Caddyfile en la configuración que carga Caddy (nanosegundos).
PLAZOS_CADDY = {"read_header_timeout": 10_000_000_000, "read_timeout": 30_000_000_000,
                "write_timeout": 30_000_000_000, "idle_timeout": 120_000_000_000}


# Sockets del proceso 1 y tabla TCP del espacio de red. Solo se cuentan los
# sockets del proceso de Caddy: en una red definida por el usuario, el DNS
# embebido de Docker escucha en 127.0.0.11 con un puerto aleatorio dentro del
# mismo espacio de red (comprobado con un contenedor que solo ejecuta cat).
ORDEN_ESCUCHA = ["sh", "-c", "ls -l /proc/1/fd; cat /proc/net/tcp /proc/net/tcp6"]


def puertos_escuchando(texto):
    """Puertos TCP en LISTEN (estado 0A) cuyos sockets son del proceso 1."""
    inodos = set(re.findall(r"socket:\[(\d+)\]", texto))
    puertos = set()
    for linea in texto.splitlines():
        partes = linea.split()
        if len(partes) > 9 and partes[3] == "0A" and ":" in partes[1] and partes[9] in inodos:
            puertos.add(int(partes[1].rsplit(":", 1)[1], 16))
    return puertos


def seccion_l():
    p("=== l) Caddy: que escucha, cabeceras lentas y plazos")
    # Sin API de administración (2019) ni servidor de redirección: solo 8443
    # (la API), 8444 (el sitio del denunciante) y 8445 (la SPA del personal).
    # Control: un Caddy con los valores por defecto escucha también en 2019 y
    # en su puerto HTTP.
    (TEMPORAL / "control_escucha").mkdir()
    (TEMPORAL / "control_escucha" / "Caddyfile").write_text(CADDYFILE_CONTROL_ESCUCHA, encoding="utf-8", newline="\n")
    nombre = f"{PROYECTO}_control_escucha"
    # C1: modo del Caddyfile de control que se monta en /etc/caddy/Caddyfile.
    fijar_modos([TEMPORAL / "control_escucha" / "Caddyfile"])
    ejecutar(["docker", "run", "-d", "--name", nombre,
              "--mount", f"type=bind,src={TEMPORAL / 'control_escucha' / 'Caddyfile'},dst=/etc/caddy/Caddyfile,readonly",
              IMAGEN_PROXY])
    try:
        time.sleep(4)
        control = puertos_escuchando(ejecutar(["docker", "exec", nombre, *ORDEN_ESCUCHA]).out)
    finally:
        ejecutar(["docker", "rm", "-f", nombre])
    real = puertos_escuchando(exec_("caddy", *ORDEN_ESCUCHA).out)
    negativo(f"l) Caddy solo escucha en 8443, 8444 y 8445: sin API de administracion (2019) ni redireccion HTTP "
             f"({sorted(real)})", real == {8443, 8444, 8445}, {2019, 8080, 8443} <= control, f"control: {sorted(control)}")

    # read_header: cabeceras a medias más de 10 s se cortan. Control: con 2 s
    # de pausa la petición llega.
    corta = cliente_red(f"{PROYECTO}_edge", IP_CLIENTE, "cabecera_lenta_2", "caddy") or {}
    larga = cliente_red(f"{PROYECTO}_edge", IP_CLIENTE, "cabecera_lenta_15", "caddy") or {}
    p(f"   cabeceras lentas: 2 s -> {corta}; 15 s -> {larga}")
    negativo("l) unas cabeceras paradas mas de read_header (10 s) no llegan a la API",
             larga.get("estado") != 200, corta.get("estado") == 200, f"control: {corta}")

    # write e idle no se prueban por comportamiento (exigirían respuestas de
    # más de 30 s o esperas de 2 minutos): se comprueba la configuración que
    # Caddy carga de verdad (caddy adapt del Caddyfile de la imagen).
    r = exec_("caddy", "caddy", "adapt", "--config", "/etc/caddy/Caddyfile")
    try:
        servidores = json.loads(r.out)["apps"]["http"]["servers"]
    except (ValueError, KeyError):
        # El motivo y el código en la línea de resultado; la salida de la orden,
        # en una línea sangrada aparte, que el filtro del CI no publica.
        sinc(f"l) no se pudo leer la configuracion efectiva de Caddy (codigo {r.rc})")
        p(f"   {r.err.strip()[-200:]!r}")
        return
    reales = {n: {k: s.get(k) for k in PLAZOS_CADDY} for n, s in servidores.items()}
    pasa(bool(reales) and all(v == PLAZOS_CADDY for v in reales.values()),
         f"l) configuracion efectiva: read_header 10s, read_body 30s, write 30s e idle 2m en todos los servidores ({reales})")


# m) Caddy funciona sin internet. Nombres propios (con el prefijo del
# proyecto, así s) detecta cualquier resto) y cliente que valida el TLS contra
# la raíz que el propio Caddy acaba de crear en su volumen vacío.
RED_SIN_INTERNET = f"{PROYECTO}_sin_internet"
VOLUMEN_SIN_INTERNET = f"{PROYECTO}_datos_sin_internet"
CADDY_SIN_INTERNET = f"{PROYECTO}_caddy_sin_internet"
API_FALSA = f"{PROYECTO}_api_falsa"
# Términos que delatarían que Caddy intenta salir: ACME, OCSP o una conexión
# saliente fallida ("dial"). Comprobado: el log de Caddy en una red interna
# no contiene ninguno (solo el aviso de la API de administración desactivada).
TERMINOS_SALIDA = ("acme", "ocsp", "dial")
CLIENTE_TLS_VALIDADO = r'''
import http.client, json, socket, ssl
contexto = ssl.create_default_context(cafile="/prueba/raiz_sin_internet.crt")
s = contexto.wrap_socket(socket.create_connection(("proxy", 8443), timeout=10), server_hostname="localhost")
c = http.client.HTTPConnection("localhost", 8443, timeout=10)
c.sock = s
c.request("GET", "/salud", headers={"Host": "localhost:8443"})
r = c.getresponse()
print(json.dumps({"estado": r.status, "cuerpo": r.read().decode("latin-1")}))
'''


def seccion_m():
    p("=== m) Caddy funciona sin internet (red interna, volumen vacio)")
    # Precondición: la red interna de verdad no tiene salida, y desde una red
    # normal sí la hay (si no, no se puede concluir nada sobre "sin internet").
    r = ejecutar(["docker", "network", "create", "--internal", RED_SIN_INTERNET])
    if r.rc != 0:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[:200]!r}")
        raise Parada("no se pudo crear la red interna de m)")
    control = docker_run("--network", "bridge", "--entrypoint", "python", IMAGEN_API, "-c", PRUEBA_SALIDA)
    sin_salida = docker_run("--network", RED_SIN_INTERNET, "--entrypoint", "python", IMAGEN_API, "-c", PRUEBA_SALIDA)
    p(f"   salida a 1.1.1.1:443: red interna -> {sin_salida.out.strip()!r}; red bridge -> {control.out.strip()!r}")
    if control.out.strip() != "CONECTA" or not sin_salida.out.startswith("SIN_SALIDA"):
        sinc("m) la red de la prueba no es una red sin internet comprobada (control: bridge CONECTA, interna "
             "SIN_SALIDA): no se puede concluir")
        return

    # API falsa con el alias api: sirve /salud desde un fichero, sin la API real.
    (TEMPORAL / "api_falsa").mkdir()
    (TEMPORAL / "api_falsa" / "salud").write_bytes(CUERPO_SALUD)
    (TEMPORAL / "cliente_tls.py").write_text(CLIENTE_TLS_VALIDADO, encoding="utf-8", newline="\n")
    # C1: modos del directorio que sirve la API falsa (/web).
    fijar_modos([TEMPORAL / "api_falsa"])
    ejecutar(["docker", "run", "-d", "--name", API_FALSA, "--network", RED_SIN_INTERNET, "--network-alias", "api",
              "--mount", f"type=bind,src={TEMPORAL / 'api_falsa'},dst=/web,readonly",
              "--entrypoint", "python", IMAGEN_API, "-m", "http.server", "8000", "--directory", "/web"])
    # La imagen construida del proyecto con el mismo endurecimiento que el
    # compose y un volumen nuevo, vacío: tiene que crear su CA sin red.
    ejecutar(["docker", "volume", "create", VOLUMEN_SIN_INTERNET])
    ejecutar(["docker", "run", "-d", "--name", CADDY_SIN_INTERNET, "--network", RED_SIN_INTERNET,
              "--network-alias", "proxy", "--read-only", "--cap-drop", "ALL",
              "--security-opt", "no-new-privileges:true",
              "--mount", f"type=volume,src={VOLUMEN_SIN_INTERNET},dst=/data", IMAGEN_PROXY])
    raiz = TEMPORAL / "raiz_sin_internet.crt"
    copiada = esperar_raiz(raiz)
    respuesta = {}
    if copiada:
        # C1: modos del directorio temporal entero (con la raíz copiada), que se monta en /prueba.
        fijar_modos([TEMPORAL])
        r = docker_run("--network", RED_SIN_INTERNET,
                       "--mount", f"type=bind,src={TEMPORAL},dst=/prueba,readonly",
                       "--entrypoint", "python", IMAGEN_API, "-I", "/prueba/cliente_tls.py")
        try:
            respuesta = json.loads(r.out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            p(f"   cliente TLS: codigo {r.rc} {r.err.strip()[-300:]!r}")
    pasa(copiada and respuesta == {"estado": 200, "cuerpo": CUERPO_SALUD.decode("latin-1")},
         f"m) sin internet y con el volumen vacio, Caddy crea su CA y sirve /salud con TLS validado contra esa "
         f"raiz y SNI localhost ({respuesta})")
    registro = ejecutar(["docker", "logs", CADDY_SIN_INTERNET]).todo
    delatoras = [l for l in registro.splitlines() if any(t in l.lower() for t in TERMINOS_SALIDA)]
    pasa(bool(registro.strip()) and not delatoras,
         f"m) el log de Caddy no menciona {', '.join(TERMINOS_SALIDA)} ({len(delatoras)} lineas)")
    for l in delatoras[:5]:
        p(f"   {l[:300]}")


def esperar_raiz(destino, maximo=30):
    """Copia la raíz del CA del Caddy de m) en cuanto existe."""
    limite = time.monotonic() + maximo
    while time.monotonic() < limite:
        if ejecutar(["docker", "cp", f"{CADDY_SIN_INTERNET}:{RAIZ_CA}", str(destino)]).rc == 0 and destino.is_file():
            # Un margen para que el servidor TLS termine de arrancar tras crear el CA.
            time.sleep(2)
            return True
        time.sleep(1)
    return False


def limpiar_sin_internet():
    for nombre in (CADDY_SIN_INTERNET, API_FALSA):
        ejecutar(["docker", "rm", "-f", "-v", nombre])
    ejecutar(["docker", "volume", "rm", VOLUMEN_SIN_INTERNET])
    ejecutar(["docker", "network", "rm", RED_SIN_INTERNET])


def seccion_k():
    p("=== k) el CA de Caddy sobrevive a reinicios")
    inicial = huella_ca()
    pasa(len(inicial) == 64, f"k) huella inicial del CA: {inicial[:16]}...")
    r = dc("restart", "caddy")
    tras_restart = huella_ca()
    pasa(r.rc == 0 and tras_restart == inicial, f"k) igual tras restart ({tras_restart[:16]}...)")
    dc("down")
    r = dc("up", "-d", "--wait", "api", "caddy")
    tras_down = huella_ca()
    pasa(r.rc == 0 and tras_down == inicial, f"k) igual tras down (sin -v) y up ({tras_down[:16]}...)")
    # Control: con el volumen borrado el CA cambia, así que la comparación detecta un CA nuevo.
    dc("down", "-v")
    r = dc("up", "-d", "--wait", "api", "caddy")
    nuevo = huella_ca()
    if r.rc != 0 or len(nuevo) != 64 or nuevo == inicial:
        sinc(f"k) control: tras down -v el CA deberia ser otro ({nuevo[:16]}...)")
    else:
        pasa(True, f"k) control: tras down -v el CA es otro ({nuevo[:16]}...)")


def seccion_s():
    p("=== s) limpieza")
    r = dc("down", "-v", "--rmi", "local")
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
        sinc("s) no se pudo comparar el estado de Git (git no disponible, fallo o el directorio no es un repositorio)")
    else:
        iguales = final == ESTADO_GIT_ARRANQUE
        pasa(iguales, "s) la bateria no ha modificado el repo (git status igual al del arranque)")
        if not iguales:
            p(f"   al arrancar: {ESTADO_GIT_ARRANQUE}")
            p(f"   al terminar: {final}")


def terminar():
    if estado["falla"] or estado["sin_conclusion"]:
        resultado = "NO OK (hay FALLA o SIN CONCLUSION)"
    else:
        resultado = "OK"
    p("RESULTADO GLOBAL: " + resultado)
    SALIDA.write_text("\n".join(lineas_salida) + "\n", encoding="utf-8", newline="\n")
    sys.exit(0 if resultado == "OK" else 1)


def estado_git():
    """Líneas de "git status --short -uall", o None si git no está disponible o falla."""
    try:
        r = ejecutar(["git", "status", "--short", "-uall"], timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.rc != 0:
        return None
    return [l.rstrip() for l in r.out.splitlines() if l.strip()]


def recursos_previos():
    previos = []
    for orden in (["docker", "ps", "-a", "--format", "{{.Names}}"],
                  ["docker", "network", "ls", "--format", "{{.Name}}"],
                  ["docker", "volume", "ls", "--format", "{{.Name}}"]):
        previos += [n for n in ejecutar(orden).out.split() if n.startswith(PROYECTO)]
    return previos


def subredes_ocupadas():
    """Redes ajenas que ya usan alguna de las subredes fijas del esqueleto."""
    ocupadas = []
    for red in ejecutar(["docker", "network", "ls", "-q"]).out.split():
        r = ejecutar(["docker", "network", "inspect", "--format",
                      "{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}", red])
        partes = r.out.split()
        if partes and set(partes[1:]) & {SUBRED_APP, SUBRED_EDGE}:
            ocupadas.append(partes[0])
    return ocupadas


def puertos_ocupados():
    ocupados = []
    for puerto in (PUERTO, PUERTO_DENUNCIANTE, PUERTO_SPA):
        s = socket.socket()
        s.settimeout(2)
        try:
            if s.connect_ex(("127.0.0.1", puerto)) == 0:
                ocupados.append(puerto)
        finally:
            s.close()
    return ocupados


ESTADO_GIT_ARRANQUE = None


def main():
    global ESTADO_GIT_ARRANQUE, TEMPORAL
    # Estado de Git al arrancar, antes de levantar Docker: s) lo compara con el final.
    ESTADO_GIT_ARRANQUE = estado_git()
    # Precondiciones: si fallan, no se limpia nada (podrian ser recursos ajenos).
    if ejecutar(["docker", "info", "--format", "{{.ServerVersion}}"]).rc != 0:
        p("PARADA: docker info falla")
        terminar_con_parada()
    previos = recursos_previos()
    if previos:
        p(f"PARADA: ya existen recursos con prefijo {PROYECTO}: {previos}")
        terminar_con_parada()
    ocupadas = subredes_ocupadas()
    if ocupadas:
        p(f"PARADA: las subredes {SUBRED_APP} o {SUBRED_EDGE} ya estan en uso por {ocupadas} (pare el proyecto canario)")
        terminar_con_parada()
    ocupados = puertos_ocupados()
    if ocupados:
        p(f"PARADA: 127.0.0.1:{ocupados} ya esta en uso (pare el proyecto canario)")
        terminar_con_parada()
    r = dc("config", "--quiet")
    if r.rc != 0:
        p("PARADA: docker compose config falla (genere los secretos con scripts/generar_secretos.py)")
        # La salida de la orden va aparte, sangrada y con !r: el filtro del CI no la publica (K5).
        p(f"   {r.err.strip()[:300]!r}")
        terminar_con_parada()
    if ejecutar(["docker", "image", "inspect", IMAGEN_CADDY_OFICIAL]).rc != 0 and \
            ejecutar(["docker", "pull", IMAGEN_CADDY_OFICIAL]).rc != 0:
        p("PARADA: no se puede obtener la imagen oficial de Caddy para los controles")
        terminar_con_parada()
    TEMPORAL = pathlib.Path(tempfile.mkdtemp(prefix="canario_esqueleto_"))
    parada = None
    try:
        seccion_a()
        for seccion in (seccion_b, seccion_c, seccion_d, seccion_e, seccion_o, seccion_p, seccion_f, seccion_n, seccion_q, seccion_g,
                        seccion_h, seccion_i, seccion_j, seccion_k, seccion_l, seccion_m):
            seccion()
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
        for nombre in ("cliente", "control_volumen", "control_autosave", "control_log"):
            ejecutar(["docker", "rm", "-f", "-v", f"{PROYECTO}_{nombre}"])
        limpiar_sin_internet()
        if parada is not None:
            dc("down", "-v", "--rmi", "local")
        else:
            seccion_s()
        shutil.rmtree(TEMPORAL, ignore_errors=True)
    if parada is not None:
        estado["falla"] = True
    terminar()


def terminar_con_parada():
    p("RESULTADO GLOBAL: NO OK (PARADA)")
    SALIDA.write_text("\n".join(lineas_salida) + "\n", encoding="utf-8", newline="\n")
    sys.exit(1)


if __name__ == "__main__":
    main()
