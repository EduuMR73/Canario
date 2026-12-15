"""Batería de pruebas de seguridad del despliegue de producción: Canario
detrás del Traefik de Dokploy (compose.produccion.yaml,
proxy/Caddyfile.produccion y despliegue/traefik/canario.yml; docs/operacion.md
y docs/threat-model.md).

La pila con el compose de producción encima del de siempre y, delante, un
Traefik de la misma versión que el de Dokploy cargando el mismo
despliegue/traefik/canario.yml que se copia al VPS. Los clientes son
contenedores con IP fija en una red propia, como los navegadores de internet
frente al Traefik real. Prueba:

* a) arranque: el compose de producción sin construir nada (las imágenes se
  construyen antes con el compose de siempre, como en el PC), Caddy con el
  Caddyfile de producción, sin puertos publicados y la red edge interna;
* b) el enrutado por Traefik: cada nombre llega a su sitio por HTTPS, con una
  sola cabecera HSTS (la de Caddy), y HTTP redirige a HTTPS (301 a un GET,
  308 a un POST, que conserva el método); y el límite de cuerpo a través de
  Traefik: 128 KiB + 1 reciben el 413 de Caddy sin llegar a la API;
* c) la IP del cliente a través de Traefik: un cliente agota su límite y otro
  no se ve afectado (las IP se distinguen), y el primero no se libra
  falsificando X-Forwarded-For (ni con una IP inventada ni con la del otro);
* d) que Caddy solo atiende a Traefik: lo que llega a Caddy por otra IP de la
  red edge recibe 403 en cada tipo de ruta (API, estáticos, páginas del
  denunciante, la SPA y la API del personal), un Host ajeno, 421, y un
  Content-Length por encima del límite, 413 de Caddy antes que el 403;
* e) los orígenes de producción: la API del personal acepta el de
  canario-personal y rechaza el de localhost, el de otra aplicación del mismo
  dominio (same-site) y un Sec-Fetch-Site same-site; los formularios del
  denunciante aceptan el de canario y rechazan el de localhost;
* f) el cartero (app/cartero.py) en producción: usa la imagen de la API (no hay
  imagen canario-cartero), sin la CA de desarrollo, entregando a
  in-v3.mailjet.com:465 con el remitente de producción (configuración de
  Compose con y sin el compose de producción, y el contenedor arrancado). Aquí
  arranca con las credenciales de secrets/ y con la red salida interna, así
  que no puede llegar a Mailjet ni a internet;
* g) el reconciliador (despliegue/reconectar_traefik.py) contra el Traefik de
  la prueba: con todo bien no toca nada (el mismo EndpointID); desconectado, o
  conectado con otra IP, lo vuelve a conectar con la suya, lo dice con una
  línea RECONECTADO y el sitio vuelve a responder; si otro contenedor tiene la
  IP de Traefik, falla sin tocar a ninguno de los dos; un contenedor que no
  existe, una IP fuera de la red y una IP mal escrita fallan con su código.
  Termina con Traefik en su IP y el sitio en 200.

Lo que no prueba: el Traefik real del VPS, Let's Encrypt (aquí el resolver no
tiene salida y Traefik sirve su certificado por defecto) ni las unidades de
systemd que lanzan el reconciliador cada minuto (esto es Windows). Eso se
comprueba en el VPS con las órdenes de docs/operacion.md.

Cada prueba negativa lleva su control positivo: si el control falla, el
resultado es SIN CONCLUSION, nunca PASA. Los oráculos son literales.

Cómo se ejecuta (desde la raíz del repositorio, en PowerShell, con Docker en
marcha y los secretos generados con scripts/generar_secretos.py):

    python tests/security/verificar_despliegue.py

Usa un proyecto de Docker propio (canario_despliegue). Necesita que el
proyecto canario y las demás baterías estén parados: las subredes
10.88.0.0/28, 10.88.1.0/28, 10.88.2.0/28, 10.88.4.0/28 (correo) y la de los
clientes, 10.88.3.0/28, son fijas (si están en uso, PARADA). Al terminar lo borra todo (down -v y las
imágenes construidas). No lee ningún secreto. Los ficheros auxiliares van a un
directorio temporal del sistema, nunca al repositorio. La salida completa se
guarda en verificacion_despliegue.txt dentro del directorio temporal del
sistema. El código de salida es 0 solo si el resultado global es OK.

Solo usa la biblioteca estándar.
"""
import base64
import importlib.util
import json
import os
import pathlib
import shutil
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
PROYECTO = "canario_despliegue"
SALIDA = pathlib.Path(tempfile.gettempdir()) / "verificacion_despliegue.txt"
# El compose de siempre, con el que se construyen las imágenes (como en el PC).
BASE = ["docker", "compose", "-p", PROYECTO, "-f", "docker-compose.yml"]
# El de producción encima, más el de la prueba (se añade en a).
PRODUCCION = BASE + ["-f", "compose.produccion.yaml"]

lineas_salida = []
estado = {"falla": False, "sin_conclusion": False}

# ---------------------------------------------------------------------------
# Oráculos literales
# ---------------------------------------------------------------------------
# redis se construye desde el plan C4 (redis_imagen/Dockerfile): en producción es
# canario-redis, sin build y con pull_policy never, como las demás.
SERVICIOS_CONSTRUIDOS = ("redis", "postgres", "api", "broker", "caddy")
SUBREDES = ("10.88.0.0/28", "10.88.1.0/28", "10.88.2.0/28", "10.88.3.0/28", "10.88.4.0/28")
# El cartero en producción (compose.produccion.yaml). Literales, no derivados de
# los compose. No hay imagen canario-cartero: usa la de la API.
IMAGEN_CARTERO_PRODUCCION = "canario-api"
SMTP_PRODUCCION = {"CANARIO_SMTP_SERVIDOR": "in-v3.mailjet.com", "CANARIO_SMTP_PUERTO": "465",
                   "CANARIO_CORREO_REMITENTE": "no-responder@canario.eduumr.dev"}
SMTP_DESARROLLO = {"CANARIO_SMTP_SERVIDOR": "mailpit", "CANARIO_SMTP_PUERTO": "1025",
                   "CANARIO_CORREO_REMITENTE": "no-responder@canario.invalid"}
DESTINO_CA_DESARROLLO = "/usr/lib/ssl/cert.pem"
SECRETOS_CARTERO = ("smtp_usuario.txt", "smtp_contrasena.txt")
# Línea que el cartero registra al arrancar con su configuración (app/cartero.py,
# ciclo_de_vida).
LISTO_CARTERO = ("CARTERO LISTO: servidor=in-v3.mailjet.com puerto=465 "
                 "remitente=no-responder@canario.eduumr.dev")
# La misma versión que el Traefik de Dokploy v0.30.10 (TRAEFIK_VERSION en
# packages/server/src/setup/traefik-setup.ts), fijada por digest (índice
# multiarquitectura). Si el VPS lleva otra, se cambia aquí.
IMG_TRAEFIK = "traefik:v3.6.25@sha256:31267173a15b4944e797a76ffd9c419707c8d8b32fe5b610f80cd0cfa05f372d"
IP_TRAEFIK_EDGE = "10.88.1.2"      # la única en la que confía Caddy
IP_TRAEFIK_PUBLICA = "10.88.3.2"
IP_CLIENTE = "10.88.3.3"           # cliente de b) y e)
IP_CLIENTE_A = "10.88.3.5"         # c): agota su límite
IP_CLIENTE_B = "10.88.3.6"         # c): no debe verse afectado
IP_INTRUSO_EDGE = "10.88.1.3"      # d): en la red edge, pero no es Traefik
PUERTO_WEB_TRAEFIK = 8000          # entrypoint web de la prueba (80 en Dokploy)
PUERTO_TLS_TRAEFIK = 8443          # entrypoint websecure de la prueba (443 en Dokploy)
PUERTO_CADDY = 8080
HOST_API = "canario-api.eduumr.dev"
HOST_WEB = "canario.eduumr.dev"
HOST_SPA = "canario-personal.eduumr.dev"
ORIGEN_SPA = "https://canario-personal.eduumr.dev"
ORIGEN_WEB = "https://canario.eduumr.dev"
ORIGEN_SPA_LOCAL = "https://localhost:8445"
ORIGEN_WEB_LOCAL = "https://localhost:8444"
ORIGEN_HERMANO = "https://titoenglish.eduumr.dev"
CADDYFILE_PRODUCCION = "/etc/caddy/Caddyfile.produccion"
# El límite de "acceso" de la prueba: 3 logins por cliente. El resto, altos.
LIMITE_ACCESO = 3
LIMITES_PRUEBA = (f"denuncia=1000/3600,seguimiento=1000/60,mensajes=1000/3600,acceso={LIMITE_ACCESO}/300,"
                  "otras=1000/60,cuenta=1000/60,registro=1000/3600,destinatario=1000/900,destinatario_dia=1000/86400")
HSTS = "max-age=63072000"
RUTA_CSS = "/estatico/canario.css"
CUERPO_SALUD = b'{"estado":"ok"}'
CUERPO_403_API = b'{"detalle": "permiso denegado"}'
CUERPO_403_CADDY = '{"detalle": "petición no válida"}'.encode()
CUERPO_421 = '{"detalle": "host no válido"}'.encode()
# El 413 de Caddy en el sitio de la API (handle_errors de sitio_api) y el límite
# de cuerpo (128 KiB) más un byte: el Content-Length que d) declara de más, con
# un cuerpo corto. Sale al momento por el Connection: close de los 413
# (proxy/comun.caddy); sin él, Go esperaba el resto del cuerpo hasta read_body
# y este cliente, con 15 s, se habría quedado sin respuesta.
CUERPO_413_CADDY = '{"detalle": "cuerpo de la petición demasiado grande"}'.encode()
LIMITE_CUERPO = 128 * 1024
LONGITUD_POR_ENCIMA = 128 * 1024 + 1
# Un login con la forma correcta y datos que no existen: 401 si pasa todo lo
# demás (app/rutas_personal.py, Login).
LOGIN_FALSO = json.dumps({"empresa": "0" * 32, "email": "nadie@despliegue.test", "contrasena": "x" * 12,
                          "codigo_totp": "000000"})

# Cliente que se ejecuta en un contenedor: hace las peticiones que recibe en
# JSON y devuelve, por cada una, el estado, las cabeceras y el cuerpo.
CLIENTE = r'''
import base64, http.client, json, ssl, sys
contexto = ssl.create_default_context()
# El Traefik de la prueba sirve su certificado por defecto: lo que se prueba
# es el enrutado y las cabeceras, no la cadena (eso es Let's Encrypt en el VPS).
contexto.check_hostname = False
contexto.verify_mode = ssl.CERT_NONE
res = {}
for pet in json.loads(sys.argv[1]):
    try:
        if pet["tls"]:
            c = http.client.HTTPSConnection(pet["destino"], pet["puerto"], timeout=15, context=contexto)
        else:
            c = http.client.HTTPConnection(pet["destino"], pet["puerto"], timeout=15)
        c.putrequest(pet["metodo"], pet["ruta"], skip_host=True, skip_accept_encoding=True)
        c.putheader("Host", pet["host"])
        cuerpo = pet["cuerpo"].encode() if pet["cuerpo"] is not None else None
        # "relleno" genera aquí un cuerpo de n bytes: uno de 128 KiB no cabe en
        # un argumento de la línea de órdenes (32 767 caracteres en Windows,
        # 128 KiB por argumento en Linux).
        if pet.get("relleno") is not None:
            cuerpo = b"x" * pet["relleno"]
        for k, v in pet["cabeceras"].items():
            c.putheader(k, v)
        if cuerpo is not None:
            # "longitud" declara un Content-Length distinto del cuerpo enviado.
            c.putheader("Content-Length", str(pet.get("longitud", len(cuerpo))))
        c.endheaders(cuerpo)
        r = c.getresponse()
        res[pet["id"]] = [r.status, r.getheaders(), base64.b64encode(r.read()).decode()]
    except Exception as e:
        res[pet["id"]] = [0, [], base64.b64encode(repr(e).encode()).decode()]
print(json.dumps(res))
'''

# El compose de la prueba, encima del de producción: las imágenes de este
# proyecto, los límites de la prueba, el Traefik y la red de los clientes.
COMPOSE_PRUEBA = f"""services:
  redis:
    image: {PROYECTO}-redis
  postgres:
    image: {PROYECTO}-postgres
  api:
    image: {PROYECTO}-api
    environment:
      CANARIO_LIMITES: "{LIMITES_PRUEBA}"
  broker:
    image: {PROYECTO}-broker
  caddy:
    image: {PROYECTO}-caddy
  cartero:
    # Producción lo declara con la imagen canario-api; aquí, la de este proyecto.
    image: {PROYECTO}-api
  traefik:
    image: {IMG_TRAEFIK}
    user: "65534:65534"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /tmp
    depends_on:
      caddy:
        condition: service_started
    command:
      - --global.checknewversion=false
      - --global.sendanonymoususage=false
      - --entrypoints.web.address=:{PUERTO_WEB_TRAEFIK}
      - --entrypoints.websecure.address=:{PUERTO_TLS_TRAEFIK}
      - --providers.file.filename=/conf/canario.yml
      # El mismo nombre de resolver que en Dokploy. Sin salida: no consigue
      # certificado y Traefik sirve el suyo por defecto.
      - --certificatesresolvers.letsencrypt.acme.tlschallenge=true
      - --certificatesresolvers.letsencrypt.acme.caserver=https://acme.canario.invalid/directory
      - --certificatesresolvers.letsencrypt.acme.email=pruebas@canario.invalid
      - --certificatesresolvers.letsencrypt.acme.storage=/tmp/acme.json
    volumes:
      - type: bind
        # Entre comillas: la ruta del proyecto puede llevar espacios.
        source: {json.dumps((RAIZ / "despliegue" / "traefik" / "canario.yml").as_posix())}
        target: /conf/canario.yml
        read_only: true
    networks:
      edge:
        ipv4_address: {IP_TRAEFIK_EDGE}
      publica:
        ipv4_address: {IP_TRAEFIK_PUBLICA}

networks:
  publica:
    internal: true
    ipam:
      config:
        - subnet: 10.88.3.0/28
          ip_range: 10.88.3.8/29
  # Con internet en producción (la usa el cartero para llegar a Mailjet); aquí
  # interna, para que la batería no pueda entregar nada ni salir a internet.
  salida:
    internal: true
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


def ejecutar(args, timeout=900, entrada=None, entorno=None):
    # check=False explícito: el código de salida se comprueba en cada llamada.
    r = subprocess.run(args, capture_output=True, timeout=timeout, check=False, input=entrada, env=entorno)
    return R(r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace"))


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


TEMPORAL = None


def pet(ident, host, ruta, metodo="GET", cabeceras=None, cuerpo=None, tls=True, destino=None, puerto=None):
    """Una petición para el cliente. Por defecto, por HTTPS al Traefik."""
    return {"id": ident, "host": host, "ruta": ruta, "metodo": metodo, "cabeceras": cabeceras or {},
            "cuerpo": cuerpo, "tls": tls,
            "destino": destino or (host if tls else "traefik"),
            "puerto": puerto or (PUERTO_TLS_TRAEFIK if tls else PUERTO_WEB_TRAEFIK)}


def cliente(peticiones, red, ip):
    """Ejecuta las peticiones desde un contenedor con IP fija en esa red, en
    orden, y devuelve {id: (estado, cabeceras, cuerpo)}."""
    # Los nombres de producción apuntan al Traefik de la prueba, como el DNS
    # real apunta al VPS.
    hosts = [x for h in (HOST_API, HOST_WEB, HOST_SPA) for x in ("--add-host", f"{h}:{IP_TRAEFIK_PUBLICA}")]
    hosts += ["--add-host", f"traefik:{IP_TRAEFIK_PUBLICA}"]
    # C1: modos del directorio temporal (cliente.py) que el cliente monta en
    # /prueba; lo lee el uid 65534.
    fijar_modos([TEMPORAL])
    r = ejecutar(["docker", "run", "--rm", "--network", f"{PROYECTO}_{red}", "--ip", ip, *hosts,
                  "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "65534:65534",
                  "--mount", f"type=bind,src={TEMPORAL},dst=/prueba,readonly",
                  "--entrypoint", "python", f"{PROYECTO}-api", "-I", "/prueba/cliente.py", json.dumps(peticiones)],
                 timeout=300)
    try:
        crudo = json.loads(r.out)
    except ValueError:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.todo.strip()[-300:]!r}")
        raise Parada("el cliente no devuelve JSON") from None
    return {k: (v[0], v[1], base64.b64decode(v[2])) for k, v in crudo.items()}


def cabecera(respuesta, nombre):
    """Todos los valores de una cabecera, en minúsculas el nombre."""
    return [v for k, v in respuesta[1] if k.lower() == nombre]


# ---------------------------------------------------------------------------
# Secciones
# ---------------------------------------------------------------------------
def seccion_a():
    p("=== a) arranque con el compose de produccion y un Traefik delante")
    r = ejecutar(BASE + ["build", *SERVICIOS_CONSTRUIDOS], timeout=1800)
    p(f"build {' '.join(SERVICIOS_CONSTRUIDOS)} (compose de siempre) -> codigo {r.rc}")
    if r.rc != 0:
        p(f"   {r.todo.strip()[-1500:]!r}")
        raise Parada("no se construyen las imagenes")
    prueba = TEMPORAL / "compose.prueba.yaml"
    prueba.write_text(COMPOSE_PRUEBA, encoding="utf-8", newline="\n")
    (TEMPORAL / "cliente.py").write_text(CLIENTE, encoding="utf-8", newline="\n")
    PRODUCCION.extend(["-f", str(prueba)])
    # Sin --build: el compose de producción anula build, así que si faltara
    # una imagen "up" fallaría en vez de construirla.
    # C1: modos de db/ (postgres), del canario.yml que monta Traefik y de los
    # secretos que monta compose (secrets/ solo se comprueba).
    fijar_modos([RAIZ / "db", RAIZ / "secrets", RAIZ / "despliegue" / "traefik" / "canario.yml"],
                excluir=("secrets",))
    r = ejecutar(PRODUCCION + ["up", "-d", "--wait", "api", "caddy", "traefik", "cartero"],
                 timeout=600)
    p(f"up -d --wait api caddy traefik cartero (compose de produccion) -> codigo {r.rc}")
    if r.rc != 0:
        p(f"   {r.todo.strip()[-1500:]!r}")
        raise Parada("no arranca la pila de produccion")

    caddy = f"{PROYECTO}-caddy-1"
    orden = json.loads(ejecutar(["docker", "inspect", "--format", "{{json .Config.Cmd}}", caddy]).out or "null")
    pasa(orden == ["caddy", "run", "--config", CADDYFILE_PRODUCCION, "--adapter", "caddyfile"],
         f"a) Caddy carga {CADDYFILE_PRODUCCION}: {orden}")
    puertos = ejecutar(["docker", "port", caddy]).out.strip()
    pasa(puertos == "", f"a) Caddy sin puertos publicados en el anfitrion {puertos!r}")
    interna = ejecutar(["docker", "network", "inspect", "--format", "{{.Internal}}", f"{PROYECTO}_edge"]).out.strip()
    pasa(interna == "true", f"a) la red edge es interna (Caddy sin salida a internet): {interna}")

    # Traefik carga el fichero dinámico al arrancar; se espera a que enrute.
    for _ in range(30):
        res = cliente([pet("salud", HOST_API, "/salud")], "publica", IP_CLIENTE)
        if res["salud"][0] == 200:
            break
        time.sleep(1)
    else:
        registro_traefik = ejecutar(PRODUCCION + ["logs", "--no-color", "traefik"])
        # Con !r y sangrada: el log no puede formar una línea que el filtro publique (K5b).
        p(f"   {registro_traefik.todo.strip()[-1500:]!r}")
        raise Parada(f"Traefik no enruta a Caddy en 30 s (ultimo estado {res['salud'][0]})")


def seccion_b():
    global RUTAS_TRAEFIK_OK
    p("=== b) enrutado por Traefik y cabeceras")
    css = (RAIZ / "proxy" / "estatico" / "canario.css").read_bytes()
    res = cliente([pet("api", HOST_API, "/salud"),
                   pet("css", HOST_WEB, RUTA_CSS),
                   pet("spa", HOST_SPA, "/"),
                   pet("http", HOST_WEB, "/", tls=False),
                   pet("http_post", HOST_WEB, "/seguimiento/consulta", "POST", tls=False, cuerpo="")],
                  "publica", IP_CLIENTE)
    api, estilo, spa, http = res["api"], res["css"], res["spa"], res["http"]
    pasa(api[0] == 200 and api[2] == CUERPO_SALUD, f"b) {HOST_API}/salud -> {api[0]} {api[2][:40]!r}")
    pasa(estilo[0] == 200 and estilo[2] == css, f"b) {HOST_WEB}{RUTA_CSS} -> {estilo[0]}, igual al fichero del repo")
    pasa(spa[0] == 200 and b'<app-root' in spa[2], f"b) {HOST_SPA}/ -> {spa[0]}, la pagina de la SPA")
    RUTAS_TRAEFIK_OK = api[0] == 200 and estilo[0] == 200 and spa[0] == 200
    for nombre, r in (("api", api), ("css", estilo), ("spa", spa)):
        valores = cabecera(r, "strict-transport-security")
        pasa(valores == [HSTS], f"b) {nombre}: una sola Strict-Transport-Security {valores}")
    # Traefik redirige un GET con 301 y cualquier otro método con 308, que
    # conserva el método (pkg/middlewares/redirect/redirect.go de Traefik v3.6).
    ubicacion = cabecera(http, "location")
    pasa(http[0] == 301 and ubicacion == [f"https://{HOST_WEB}/"],
         f"b) GET http://{HOST_WEB}/ -> {http[0]} {ubicacion}")
    post, ubicacion_post = res["http_post"], cabecera(res["http_post"], "location")
    pasa(post[0] == 308 and ubicacion_post == [f"https://{HOST_WEB}/seguimiento/consulta"],
         f"b) POST http://{HOST_WEB}/seguimiento/consulta -> {post[0]} {ubicacion_post}")

    # El límite de cuerpo como lo ve un cliente de internet, a través de
    # Traefik: un cuerpo real de 128 KiB + 1 recibe el 413 de Caddy, sin llegar
    # a la API (sin Via: la pone el reverse_proxy de Caddy en lo que viene de la
    # API). Control: 128 KiB justos llegan a la API, que responde 405 a un POST
    # en /salud (solo admite GET), con Via.
    # No se prueba un Content-Length declarado por encima con un cuerpo corto:
    # a través de Traefik se queda sin respuesta hasta los plazos de Traefik,
    # también con Caddy 2.11.7 (medido en producción el 20/11/2026;
    # docs/threat-model.md, 6.11). d) lo prueba directo contra Caddy.
    res = cliente([{**pet("justo", HOST_API, "/salud", "POST"), "relleno": LIMITE_CUERPO},
                   {**pet("grande", HOST_API, "/salud", "POST"), "relleno": LONGITUD_POR_ENCIMA}],
                  "publica", IP_CLIENTE)
    justo, grande = res["justo"], res["grande"]
    control_limite = justo[0] == 405 and cabecera(justo, "via") != []
    pasa(control_limite, f"b) control: 128 KiB justos por Traefik llegan a la API -> {justo[0]}, "
                         f"Via {cabecera(justo, 'via')}")
    negativo(f"b) 128 KiB + 1 por Traefik -> 413 de Caddy sin llegar a la API "
             f"({grande[0]} {grande[2][:40]!r}, Via {cabecera(grande, 'via')})",
             grande[0] == 413 and grande[2] == CUERPO_413_CADDY and cabecera(grande, "via") == [],
             control_limite)


RUTAS_TRAEFIK_OK = False


def seccion_c():
    p("=== c) la IP del cliente a traves de Traefik (limitador)")
    login = {"Content-Type": "application/json"}

    def intento(ident, extra=None):
        return pet(ident, HOST_API, "/v1/personal/sesiones", "POST", {**login, **(extra or {})}, LOGIN_FALSO)

    # A agota su límite: los LIMITE_ACCESO primeros dan 401, el siguiente 429.
    res_a = cliente([intento(f"a{i}") for i in range(LIMITE_ACCESO + 1)], "publica", IP_CLIENTE_A)
    estados_a = [res_a[f"a{i}"][0] for i in range(LIMITE_ACCESO + 1)]
    control = estados_a == [401] * LIMITE_ACCESO + [429]
    pasa(control, f"c) control: el cliente A agota su limite de acceso {estados_a}")
    # B, otra IP: si Caddy o uvicorn vieran a todos como Traefik, compartiría
    # el contador de A y daría 429.
    res_b = cliente([intento("b")], "publica", IP_CLIENTE_B)
    negativo(f"c) el cliente B no comparte el contador de A (las IP se distinguen): {res_b['b'][0]}",
             res_b["b"][0] == 401, control, f"A: {estados_a}")
    # A falsifica X-Forwarded-For: si Caddy lo leyera de izquierda a derecha,
    # se haría pasar por otro cliente con el contador a cero.
    res_f = cliente([intento("inventada", {"X-Forwarded-For": "203.0.113.9"}),
                     intento("otra_ip", {"X-Forwarded-For": IP_CLIENTE_B})], "publica", IP_CLIENTE_A)
    for ident, texto in (("inventada", "203.0.113.9"), ("otra_ip", IP_CLIENTE_B)):
        negativo(f"c) A no se libra falsificando X-Forwarded-For: {texto} -> {res_f[ident][0]}",
                 res_f[ident][0] == 429, control and res_b["b"][0] == 401)


def seccion_d():
    p("=== d) Caddy solo atiende a Traefik")
    directo = {"destino": "canario-caddy", "puerto": PUERTO_CADDY, "tls": False}
    rutas = [("api", HOST_API, "/salud"), ("css", HOST_WEB, RUTA_CSS), ("web", HOST_WEB, "/seguimiento"),
             ("spa", HOST_SPA, "/"), ("personal", HOST_SPA, "/v1/personal/yo")]
    res = cliente([{**pet(i, h, r), **directo} for i, h, r in rutas]
                  + [{**pet("ajeno", "otro.canario.invalid", "/"), **directo}], "edge", IP_INTRUSO_EDGE)
    for ident, host, ruta in rutas:
        negativo(f"d) {host}{ruta} desde {IP_INTRUSO_EDGE} (edge, no Traefik) -> {res[ident][0]}",
                 res[ident][0] == 403, RUTAS_TRAEFIK_OK)
    pasa(res["api"][2] == CUERPO_403_CADDY, f"d) el 403 de la API sale con el cuerpo de Caddy {res['api'][2][:60]!r}")
    pasa(cabecera(res["api"], "strict-transport-security") == [HSTS], "d) el 403 lleva las cabeceras del sitio")
    ajeno = res["ajeno"]
    pasa(ajeno[0] == 421 and ajeno[2] == CUERPO_421, f"d) Host ajeno -> {ajeno[0]} {ajeno[2][:40]!r}")

    # request_body va antes que los handle en el orden de directivas de Caddy, y
    # desde 2.11.8 decide el 413 en cuanto el Content-Length supera el límite
    # (que salga al momento lo da el Connection: close, ver
    # LONGITUD_POR_ENCIMA): quien no es Traefik y declara un cuerpo de más
    # recibe el 413 de Caddy y no el 403.
    # Sigue sin llegar a la API; solo cambia qué rechazo ve primero. Control: la
    # misma petición con su longitud real recibe el 403 de Caddy.
    peticion_post = pet("normal", HOST_API, "/v1/personal/sesiones", "POST", {"Content-Type": "application/json"}, "{}")
    res = cliente([{**peticion_post, **directo},
                   {**peticion_post, **directo, "id": "grande", "longitud": LONGITUD_POR_ENCIMA}],
                  "edge", IP_INTRUSO_EDGE)
    control_403 = res["normal"][0] == 403 and res["normal"][2] == CUERPO_403_CADDY
    pasa(control_403, f"d) control: un POST normal desde {IP_INTRUSO_EDGE} -> {res['normal'][0]} {res['normal'][2][:40]!r}")
    negativo(f"d) Content-Length por encima desde {IP_INTRUSO_EDGE} -> 413 de Caddy antes del 403 "
             f"({res['grande'][0]} {res['grande'][2][:40]!r})",
             res["grande"][0] == 413 and res["grande"][2] == CUERPO_413_CADDY, control_403)
    # También en producción el 413 lleva Connection: close (proxy/comun.caddy).
    # Control: el 403 de la petición normal no la lleva.
    control_cierre = control_403 and cabecera(res["normal"], "connection") != ["close"]
    negativo(f"d) el 413 de Caddy lleva Connection: close ({cabecera(res['grande'], 'connection')})",
             cabecera(res["grande"], "connection") == ["close"], control_cierre)


def seccion_e():
    p("=== e) origenes de produccion")
    # La renovación del navegador: con Sec-Fetch-Site pasa por la comprobación
    # de origen antes de buscar la cookie (sin cookie, 401).
    def renovacion(ident, origen, sitio="same-origin"):
        return pet(ident, HOST_SPA, "/v1/personal/sesiones/renovacion", "POST",
                   {"Content-Type": "application/json", "Origin": origen, "Sec-Fetch-Site": sitio}, "{}")

    # La consulta del seguimiento: primero el origen y después el cuerpo
    # (app/rutas_web.py, formulario). Con un código que no existe, el 404 solo
    # sale si el origen y el cuerpo han pasado.
    def formulario(ident, origen):
        return pet(ident, HOST_WEB, "/seguimiento/consulta", "POST",
                   {"Content-Type": "application/x-www-form-urlencoded", "Origin": origen}, "codigo=x")

    res = cliente([renovacion("spa_ok", ORIGEN_SPA), renovacion("spa_local", ORIGEN_SPA_LOCAL),
                   renovacion("spa_hermano", ORIGEN_HERMANO, "same-site"),
                   renovacion("spa_sitio", ORIGEN_SPA, "same-site"),
                   formulario("web_ok", ORIGEN_WEB), formulario("web_local", ORIGEN_WEB_LOCAL)],
                  "publica", IP_CLIENTE)
    control_spa = res["spa_ok"][0] == 401
    pasa(control_spa, f"e) control: Origin {ORIGEN_SPA} pasa la comprobacion de origen -> {res['spa_ok'][0]}")
    for ident, texto in (("spa_local", f"Origin {ORIGEN_SPA_LOCAL}"),
                         ("spa_hermano", f"Origin {ORIGEN_HERMANO} (same-site)"),
                         ("spa_sitio", "Sec-Fetch-Site same-site")):
        negativo(f"e) la API del personal rechaza {texto} -> {res[ident][0]}",
                 res[ident][0] == 403 and res[ident][2] == CUERPO_403_API, control_spa,
                 f"{res[ident][2][:60]!r}")
    control_web = res["web_ok"][0] == 404
    pasa(control_web, f"e) control: el formulario con Origin {ORIGEN_WEB} pasa la comprobacion -> {res['web_ok'][0]}")
    negativo(f"e) el formulario rechaza Origin {ORIGEN_WEB_LOCAL} -> {res['web_local'][0]}",
             res["web_local"][0] == 403, control_web)


# Conexión a 1.1.1.1:443: lo que no debe poder hacer el cartero aquí.
PRUEBA_SALIDA = ("import socket\n"
                 "try:\n"
                 "    socket.create_connection(('1.1.1.1', 443), timeout=5).close(); print('CONECTA')\n"
                 "except OSError as e:\n"
                 "    print('SIN_SALIDA', type(e).__name__)\n")


def config_json(*adicionales):
    """docker compose config en JSON, con el compose de siempre y los
    adicionales (el de producción, por ejemplo). Nunca el de la prueba."""
    r = ejecutar(BASE + [x for a in adicionales for x in ("-f", a)] + ["config", "--format", "json"])
    try:
        return json.loads(r.out)
    except ValueError:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-300:]!r}")
        raise Parada("docker compose config no devuelve JSON") from None


def seccion_f():
    p("=== f) el cartero en produccion")
    # Configuración de Compose. Control: sin el compose de producción, el mismo
    # servicio lleva los valores de desarrollo, así que la lectura distingue.
    desarrollo = config_json()["services"]["cartero"]
    produccion = config_json("compose.produccion.yaml")["services"]["cartero"]
    entorno_dev = {k: (desarrollo.get("environment") or {}).get(k) for k in SMTP_PRODUCCION}
    entorno_pro = {k: (produccion.get("environment") or {}).get(k) for k in SMTP_PRODUCCION}
    control_entorno = entorno_dev == SMTP_DESARROLLO
    pasa(control_entorno, f"f) control: sin el compose de produccion el cartero entrega a Mailpit {entorno_dev}")
    negativo(f"f) cartero: entrega a Mailjet por el 465 con el remitente de produccion {entorno_pro}",
             entorno_pro == SMTP_PRODUCCION, control_entorno)
    pasa(produccion.get("image") == IMAGEN_CARTERO_PRODUCCION and "build" not in produccion
         and produccion.get("pull_policy") == "never",
         f"f) cartero: imagen {produccion.get('image')} (la de la API), sin build y pull_policy never")
    # La CA de desarrollo no entra en producción: el cartero confía en el
    # almacén de la imagen, el que valida el certificado de Mailjet. Control: en
    # desarrollo sí la monta.
    destinos_dev = [v.get("target") for v in desarrollo.get("volumes") or []]
    destinos_pro = [v.get("target") for v in produccion.get("volumes") or []]
    negativo(f"f) cartero: sin la CA de desarrollo montada en {DESTINO_CA_DESARROLLO} ({destinos_pro})",
             not destinos_pro, DESTINO_CA_DESARROLLO in destinos_dev, f"control, desarrollo: {destinos_dev}")

    # El contenedor arrancado (up --wait ya exige que su healthcheck sea sano).
    cartero = f"{PROYECTO}-cartero-1"
    i = json.loads(ejecutar(["docker", "inspect", "--format", "{{json .}}", cartero]).out or "null")
    if i is None:
        raise Parada(f"no hay contenedor {cartero}")
    pasa(i["State"]["Running"] is True and i["State"]["Health"]["Status"] == "healthy",
         f"f) cartero: en marcha y sano ({i['State']['Status']}, {i['State']['Health']['Status']})")
    api = json.loads(ejecutar(["docker", "inspect", "--format", "{{json .}}", f"{PROYECTO}-api-1"]).out or "null")
    pasa(api is not None and i["Image"] == api["Image"],
         "f) cartero: la misma imagen (mismo id) que la API, no hay imagen canario-cartero")
    destinos = sorted(m["Destination"] for m in i["Mounts"])
    destinos_api = sorted(m["Destination"] for m in (api or {}).get("Mounts", []))
    negativo(f"f) cartero: solo monta sus dos secretos SMTP {destinos}",
             destinos == ["/run/secrets/smtp_contrasena", "/run/secrets/smtp_usuario"],
             "/run/secrets/contrasena_aplicacion" in destinos_api, f"control, montajes de la API: {destinos_api}")
    registros = ejecutar(PRODUCCION + ["logs", "--no-color", "cartero"]).todo
    negativo(f"f) cartero: arranca con la configuracion de produccion ({LISTO_CARTERO!r})",
             LISTO_CARTERO in registros and "ARRANQUE BLOQUEADO" not in registros, bool(registros.strip()),
             "control: el log del cartero esta vacio")
    # Sin salida: la red salida es interna aquí (COMPOSE_PRUEBA), así que ni
    # entrega a Mailjet ni llega a internet. Control: un contenedor de la
    # misma imagen en la red bridge sí llega.
    control = ejecutar(["docker", "run", "--rm", "--network", "bridge", "--entrypoint", "python",
                        f"{PROYECTO}-api", "-c", PRUEBA_SALIDA], timeout=120)
    r = ejecutar(["docker", "exec", cartero, "python", "-c", PRUEBA_SALIDA], timeout=120)
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {r.out.strip()!r}")
    p(f"   {control.out.strip()!r}")
    negativo("f) cartero: en la batería no llega a 1.1.1.1:443", r.out.startswith("SIN_SALIDA"),
             control.out.strip() == "CONECTA", "control en la red bridge")


# El reconciliador que se instala en el VPS (docs/operacion.md), ejecutado
# aquí contra el Traefik de la prueba.
SCRIPT_RECONECTAR = RAIZ / "despliegue" / "reconectar_traefik.py"
TRAEFIK = f"{PROYECTO}-traefik-1"
RED_EDGE = f"{PROYECTO}_edge"
# Fuera del rango automático de edge (10.88.1.8/29), así que nadie más la tiene.
IP_TRAEFIK_OTRA = "10.88.1.4"
IP_FUERA_DE_EDGE = "10.88.9.2"
# Contenedor que ocupa la IP de Traefik en g. Con el prefijo del proyecto, para
# que la limpieza y la comprobación de restos lo vean.
OCUPA = f"{PROYECTO}-ocupa"
# Lo que responde Traefik justo después de un corte no se fija como oráculo:
# se suponía 502 y la primera ejecución (3 nov 2026) dio un plazo agotado a los
# 15 s, también con edge ya conectada con otra IP. La hipótesis, sin
# demostrar, es que reutiliza una conexión con Caddy que quedó muerta. Lo que
# importa aquí es que sin edge no hay 200 y que el reconciliador lo devuelve.


def reconectar(contenedor=None, red=RED_EDGE, ip=IP_TRAEFIK_EDGE):
    # -X utf8: los mensajes llevan tildes y en Windows la salida a una tubería
    # no es UTF-8 (-I ignora PYTHONUTF8). Sin JOURNAL_STREAM, como a mano.
    entorno = {k: v for k, v in os.environ.items() if k != "JOURNAL_STREAM"}
    return ejecutar([sys.executable, "-I", "-X", "utf8", str(SCRIPT_RECONECTAR), "--contenedor",
                     contenedor or TRAEFIK, "--red", red, "--ip", ip], timeout=180, entorno=entorno)


def conexion_edge(contenedor=TRAEFIK):
    """(IP, EndpointID) del contenedor en edge, o (None, None) si no está."""
    r = ejecutar(["docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", contenedor])
    redes = json.loads(r.out or "null") or {}
    red = redes.get(RED_EDGE)
    return (red.get("IPAddress") or None, red.get("EndpointID")) if red else (None, None)


def salud():
    """Estado de /salud a través del Traefik de la prueba."""
    return cliente([pet("s", HOST_API, "/salud")], "publica", IP_CLIENTE)["s"][0]


def salud_detallada():
    """Estado de /salud y un detalle para el informe: el cuerpo (con estado 0,
    la excepción del cliente, que no llegó a tener respuesta) y lo que tardó."""
    inicio = time.monotonic()
    r = cliente([pet("s", HOST_API, "/salud")], "publica", IP_CLIENTE)["s"]
    return r[0], f"{time.monotonic() - inicio:.1f} s, {r[2][:200]!r}"


def esperar_salud(segundos=30):
    for _ in range(segundos):
        if salud() == 200:
            return True
        time.sleep(1)
    return False


def esperar_403_caddy(segundos=30):
    """True si, en ese plazo, /salud a través de Traefik recibe el 403 de Caddy
    con su cuerpo literal. Se pregunta varias veces porque la primera petición
    tras un corte puede agotar su plazo (arriba). Devuelve también lo visto."""
    limite = time.monotonic() + segundos
    vistos = []
    while time.monotonic() < limite:
        r = cliente([pet("s", HOST_API, "/salud")], "publica", IP_CLIENTE)["s"]
        if r[0] == 403 and r[2] == CUERPO_403_CADDY:
            return True, vistos + [403]
        vistos.append(r[0])
        time.sleep(1)
    return False, vistos


def linea_reconectado(antes):
    return f"RECONECTADO: contenedor={TRAEFIK} red={RED_EDGE} ip={IP_TRAEFIK_EDGE} antes={antes}"


def seccion_g():
    p("=== g) el reconciliador de la conexion de Traefik a edge")
    ip, endpoint = conexion_edge()
    if ip != IP_TRAEFIK_EDGE:
        raise Parada(f"Traefik no empieza en {IP_TRAEFIK_EDGE} de edge ({ip})")

    # g1. Todo bien: no toca nada ni escribe nada (corre cada minuto).
    r = reconectar()
    control_bien = r.rc == 0
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {r.todo.strip()[:120]!r}")
    pasa(control_bien and r.out == "" and r.err == "",
         f"g1) con todo bien sale con 0 y sin escribir nada (codigo {r.rc})")
    pasa(conexion_edge() == (ip, endpoint), "g1) no reconecta: el mismo EndpointID")

    # g2. Desconectado, como lo deja Dokploy al recrearlo.
    ejecutar(["docker", "network", "disconnect", RED_EDGE, TRAEFIK])
    control = conexion_edge()[0] is None
    estado_sin, detalle_sin = salud_detallada()
    negativo(f"g2) control: sin edge el sitio no responde 200 ({estado_sin})", estado_sin != 200, control,
             "Traefik sigue en edge tras el disconnect")
    p(f"   g2) dato, sin oraculo: Traefik sin edge -> {estado_sin} ({detalle_sin})")
    r = reconectar()
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {r.todo.strip()[:160]!r}")
    pasa(r.rc == 0 and r.out.strip() == linea_reconectado("desconectado"),
         f"g2) desconectado: lo reconecta y lo dice (codigo {r.rc})")
    pasa(conexion_edge()[0] == IP_TRAEFIK_EDGE, f"g2) Traefik vuelve a {IP_TRAEFIK_EDGE}: {conexion_edge()[0]}")
    pasa(esperar_salud(), "g2) el sitio vuelve a responder 200 en 30 s")

    # g3. Conectado con otra IP: Caddy no confía en ella y responde 403.
    ejecutar(["docker", "network", "disconnect", RED_EDGE, TRAEFIK])
    ejecutar(["docker", "network", "connect", "--ip", IP_TRAEFIK_OTRA, RED_EDGE, TRAEFIK])
    caddy_rechaza, vistos = esperar_403_caddy()
    control = conexion_edge()[0] == IP_TRAEFIK_OTRA and caddy_rechaza
    pasa(control, f"g3) control: con {IP_TRAEFIK_OTRA}, Caddy responde su 403 en 30 s "
                  f"({conexion_edge()[0]}, estados vistos {vistos})")
    r = reconectar()
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {r.todo.strip()[:160]!r}")
    negativo(f"g3) con otra IP: la cambia por la suya y lo dice (codigo {r.rc})",
             r.rc == 0 and r.out.strip() == linea_reconectado(f"otra_ip={IP_TRAEFIK_OTRA}"), control)
    pasa(conexion_edge()[0] == IP_TRAEFIK_EDGE, f"g3) Traefik vuelve a {IP_TRAEFIK_EDGE}: {conexion_edge()[0]}")
    pasa(esperar_salud(), "g3) el sitio vuelve a responder 200 en 30 s")

    # g4. Otro contenedor con la IP de Traefik: no se toca a ninguno.
    ejecutar(["docker", "network", "disconnect", RED_EDGE, TRAEFIK])
    ocupa = ejecutar(["docker", "run", "-d", "--name", OCUPA, "--network", RED_EDGE, "--ip", IP_TRAEFIK_EDGE,
                      "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                      "--user", "65534:65534", "--entrypoint", "python", f"{PROYECTO}-api",
                      "-c", "import time; time.sleep(600)"], timeout=120)
    control = ocupa.rc == 0 and conexion_edge(OCUPA)[0] == IP_TRAEFIK_EDGE and conexion_edge()[0] is None
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {ocupa.todo.strip()[:120]!r}")
    pasa(control, f"g4) control: {OCUPA} tiene {IP_TRAEFIK_EDGE} y Traefik esta fuera de edge")
    r = reconectar()
    esperado = f"la IP {IP_TRAEFIK_EDGE} de {RED_EDGE} la tiene el contenedor {OCUPA}"
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {r.err.strip()[:160]!r}")
    negativo(f"g4) IP ocupada: falla con 1 y dice quien la tiene (codigo {r.rc})",
             r.rc == 1 and esperado in r.err and r.out == "", control)
    negativo("g4) no toca a ninguno: el otro conserva la IP y Traefik sigue fuera",
             conexion_edge(OCUPA)[0] == IP_TRAEFIK_EDGE and conexion_edge()[0] is None, control)
    ejecutar(["docker", "rm", "-f", OCUPA])
    r = reconectar()
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {r.todo.strip()[:160]!r}")
    pasa(r.rc == 0 and r.out.strip() == linea_reconectado("desconectado"),
         f"g4) libre la IP, lo reconecta (codigo {r.rc})")

    # g5 y g6. Errores de quien opera: fallan con su código sin tocar nada.
    ip, endpoint = conexion_edge()
    r = reconectar(contenedor=f"{PROYECTO}-no-existe")
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {r.err.strip()[:120]!r}")
    negativo(f"g5) contenedor que no existe: codigo 3 ({r.rc})",
             r.rc == 3 and "no existe el contenedor" in r.err, control_bien)
    r = reconectar(ip=IP_FUERA_DE_EDGE)
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {r.err.strip()[:120]!r}")
    negativo(f"g6) IP fuera de edge: codigo 1 ({r.rc})",
             r.rc == 1 and "no está en la red" in r.err, control_bien)
    r = reconectar(ip="10.88.1.x")
    negativo(f"g6) IP mal escrita: codigo 2 de argparse ({r.rc})", r.rc == 2, control_bien)
    pasa(conexion_edge() == (ip, endpoint), "g5, g6) Traefik sin tocar: el mismo EndpointID")

    # Al terminar, como se encontró: Traefik en su IP y el sitio en 200.
    pasa(conexion_edge()[0] == IP_TRAEFIK_EDGE and salud() == 200,
         f"g) final: Traefik en {IP_TRAEFIK_EDGE} de edge y /salud en 200")


def imagenes():
    return [f"{PROYECTO}-{s}" for s in SERVICIOS_CONSTRUIDOS]


def limpiar():
    # El contenedor de g4 no es del compose: down no lo borra y, conectado a
    # edge, impediría borrar la red.
    ejecutar(["docker", "rm", "-f", OCUPA])
    r = ejecutar(PRODUCCION + ["down", "-v"], timeout=600)
    ejecutar(["docker", "image", "rm", *imagenes()])
    return r


def seccion_s():
    p("=== s) limpieza")
    r = limpiar()
    p(f"down -v y las imagenes construidas -> codigo {r.rc}")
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


def terminar_con_parada():
    p("RESULTADO GLOBAL: NO OK (PARADA)")
    SALIDA.write_text("\n".join(lineas_salida) + "\n", encoding="utf-8", newline="\n")
    sys.exit(1)


def estado_git():
    """Líneas de "git status --short -uall", o None si git no está disponible o falla."""
    try:
        r = ejecutar(["git", "status", "--short", "-uall"], timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.rc != 0:
        return None
    return [linea.rstrip() for linea in r.out.splitlines() if linea.strip()]


def recursos_previos():
    previos = []
    for orden in (["docker", "ps", "-a", "--format", "{{.Names}}"],
                  ["docker", "network", "ls", "--format", "{{.Name}}"],
                  ["docker", "volume", "ls", "--format", "{{.Name}}"],
                  ["docker", "image", "ls", "--format", "{{.Repository}}"]):
        previos += [n for n in ejecutar(orden).out.split() if n.startswith(PROYECTO)]
    return previos


def subredes_ocupadas():
    """Redes ajenas que ya usan alguna de las subredes fijas."""
    ocupadas = []
    for red in ejecutar(["docker", "network", "ls", "-q"]).out.split():
        r = ejecutar(["docker", "network", "inspect", "--format",
                      "{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}", red])
        partes = r.out.split()
        if partes and set(partes[1:]) & set(SUBREDES):
            ocupadas.append(partes[0])
    return ocupadas


ESTADO_GIT_ARRANQUE = None


def main():
    global ESTADO_GIT_ARRANQUE, TEMPORAL
    # Estado de Git al arrancar, antes de levantar Docker: s) lo compara con el final.
    ESTADO_GIT_ARRANQUE = estado_git()
    # Precondiciones: si fallan, no se limpia nada (podrían ser recursos ajenos).
    if ejecutar(["docker", "info", "--format", "{{.ServerVersion}}"]).rc != 0:
        p("PARADA: docker info falla")
        terminar_con_parada()
    previos = recursos_previos()
    if previos:
        p(f"PARADA: ya existen recursos con prefijo {PROYECTO}: {previos}")
        terminar_con_parada()
    ocupadas = subredes_ocupadas()
    if ocupadas:
        p(f"PARADA: las subredes {SUBREDES} ya estan en uso por {ocupadas} (pare el proyecto canario)")
        terminar_con_parada()
    # El cartero arranca aquí y docker compose exige que existan sus secretos
    # (solo se comprueba con is_file, nunca se leen).
    for fichero in SECRETOS_CARTERO:
        if not (RAIZ / "secrets" / fichero).is_file():
            p(f"PARADA: secrets/{fichero} no existe (scripts/generar_secretos.py)")
            terminar_con_parada()
    r = ejecutar(PRODUCCION + ["config", "--quiet"])
    if r.rc != 0:
        p("PARADA: docker compose config falla (genere los secretos con scripts/generar_secretos.py)")
        # La salida de la orden va aparte, sangrada y con !r: el filtro del CI no la publica (K5).
        p(f"   {r.err.strip()[:300]!r}")
        terminar_con_parada()
    TEMPORAL = pathlib.Path(tempfile.mkdtemp(prefix="canario_despliegue_"))
    parada = None
    try:
        for seccion in (seccion_a, seccion_b, seccion_c, seccion_d, seccion_e, seccion_f, seccion_g):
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
        if parada is not None:
            limpiar()
        else:
            seccion_s()
        shutil.rmtree(TEMPORAL, ignore_errors=True)
    if parada is not None:
        estado["falla"] = True
    terminar()


if __name__ == "__main__":
    main()
