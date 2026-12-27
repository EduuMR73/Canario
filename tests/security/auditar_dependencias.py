"""Auditoría de dependencias con la herramienta propia de cada lenguaje (C5,
commit 1): pip-audit para Python y npm audit para la SPA, en dos llamadas
independientes (el enunciado lo pide así: una por lenguaje).

Qué prueba:
  a) el criterio, con literales y sin red ni Docker: un aviso da FALLA con su
     fecha de arreglo elegible, un aviso sin fecha legible da SIN CONCLUSION,
     un informe vacío da PASA, un JSON roto da SIN CONCLUSION y un error de red
     o del registro (npm: JSON con error y código distinto de 0; pip-audit: sin
     JSON) da SIN CONCLUSION. Se ejecuta también al empezar pip y npm: si falla,
     lo que dependa del criterio queda SIN CONCLUSION. Además, con un ejecutar
     falso, el argv completo de npm audit y de npm --version contra listas
     literales (R6), y con un subprocess.run y un reloj falsos, el plazo global
     dentro del ejecutar real (plan C5.3 v4.1, §2);
  b) pip (suborden pip): pip-audit, instalado con --require-hashes desde
     tests/security/requisitos_escaneos.txt, sobre requirements.txt,
     tests/security/requisitos_escaneos.txt, tests/funcionales/requisitos.txt y
     tests/security/requisitos_cobertura.txt, cada uno con su línea. Control: un
     requisito con Jinja2 2.10 da PYSEC-2019-217. Cada fichero, además, tiene que
     leerse (un paquete literal suyo aparece en el informe);
  c) npm (suborden npm): npm audit sobre una copia que solo tiene package.json
     y package-lock.json de la SPA (sin .npmrc), con el registro oficial
     explícito y las dependencias de desarrollo, que se ejecutan al compilar.
     npm tiene que ser el de la imagen fijada (si no, PARADA) y no puede haber
     ningún package.json en los directorios superiores del directorio de
     trabajo dentro de la imagen (control: el de npm sí está). Controles: un
     lock con @angular/common 22.0.0 da GHSA-39pv-4j6c-2g6v, y la cobertura
     (metadata.dependencies.total igual a las entradas del lock sin la raíz,
     contadas con un lector propio) da 1 en ese lock sintético. La cobertura
     del lock real es el control real del modo;
  s) limpieza: ningún contenedor, volumen ni red con el prefijo del proyecto, y
     el repositorio sin cambios.

Criterio (plan del 10, §3.5; plan de dependencias v3, P2 (a)): cualquier aviso
es FALLA. El arreglo va en el producto (lock, overrides o sustitución), nunca
en un ignore, un VEX ni una excepción de esta batería. La línea FALLA de npm
dice, por severidad, "sin arreglo" o "arreglo elegible el AAAA-MM-DD" (la
publicación de la primera versión arreglada en el registro de npm más 14
días); si esa fecha no se puede leer, SIN CONCLUSION. Los identificadores de
los avisos y los nombres de los paquetes van solo en líneas sangradas, que el
filtro del CI no publica (tests/security/ejecutar_ci.py). En el CI la lanza
ejecutar_ci.py auditoria pip|npm, nunca directamente.

Cada prueba negativa lleva su control positivo: si el control falla, el
resultado es SIN CONCLUSION, nunca PASA. Los oráculos son literales
(tests/security/literales_dependencias.py y este fichero).

Cómo se ejecuta (desde la raíz del repositorio, en PowerShell, con Docker en
marcha y conexión a internet; autoprueba no necesita ninguna de las dos):

    python -I -X utf8 tests/security/auditar_dependencias.py pip
    python -I -X utf8 tests/security/auditar_dependencias.py npm
    python -I -X utf8 tests/security/auditar_dependencias.py autoprueba

No usa docker compose: cada herramienta corre en un contenedor desechable con
nombre del proyecto (canario_auditoria), raíz de solo lectura, sin
capacidades, sin escalada, como nobody y con /tmp en memoria. Necesitan red
(PyPI y OSV para pip-audit, el registro de npm para npm audit), así que no
reciben nada más que lo que auditan, montado en solo lectura: ni secretos ni
secrets/, ni el socket de Docker. Ninguna orden instala nada del proyecto ni
ejecuta su código: npm audit sin fix no reconstruye el árbol ni instala, y
pip-audit con --disable-pip no resuelve ni instala lo que audita. Las fechas
del registro de npm se leen desde el anfitrión, solo los metadatos en JSON.

Plazo global (plan C5.3 v4.1, §2): toda la parte con Docker (y la lectura del
registro) tiene PLAZO segundos en total, y la limpieza, PLAZO_LIMPIEZA aparte.
Cada orden recibe como mucho lo que queda del plazo; con el plazo agotado no se
lanza nada y la línea es "SIN CONCLUSION pip: plazo agotado" o "SIN CONCLUSION
npm: plazo agotado". Así el job del CI termina con un veredicto propio antes
de que GitHub lo corte y se pierda lo que iba a publicarse.

La salida completa se guarda en auditoria_<modo>.txt, en el directorio
temporal del sistema. El código de salida es 0 solo si el resultado global es
OK. Solo usa la biblioteca estándar.
"""
import contextlib
import datetime
import functools
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request

RAIZ = pathlib.Path.cwd()


def _cargar_por_ruta(fichero):
    """Carga un módulo de este mismo directorio desde la ruta de este fichero,
    y no con un import normal: así funciona con python -I (que no añade el
    directorio del script a sys.path) y no depende del directorio actual. Si
    la ruta es un enlace simbólico o no es un fichero normal, se para: se
    ejecutaría código de otro sitio."""
    ruta = pathlib.Path(__file__).resolve().parent / fichero
    try:
        modo = os.lstat(ruta).st_mode
    except OSError:
        modo = 0
    if not stat.S_ISREG(modo):
        # Aún no existe p(): SystemExit escribe el mensaje en stderr, que
        # ejecutar_ci.py junta con stdout, y sale con 1.
        raise SystemExit(f"PARADA: {fichero} no existe o no es un fichero normal")
    espec = importlib.util.spec_from_file_location(fichero.removesuffix(".py"), ruta)
    modulo = importlib.util.module_from_spec(espec)
    espec.loader.exec_module(modulo)
    return modulo


# C1: modos explícitos de lo que se monta en los contenedores (modos_montaje.py).
fijar_modos = _cargar_por_ruta("modos_montaje.py").fijar_modos
# Una sola fuente para las imágenes, las versiones y los controles, la misma
# que usa verificar_escaneos.py.
_literales = _cargar_por_ruta("literales_dependencias.py")
IMG_PYTHON = _literales.IMG_PYTHON
IMG_NODE = _literales.IMG_NODE
VERSION_PIP_AUDIT = _literales.VERSION_PIP_AUDIT
VERSION_NPM = _literales.VERSION_NPM
REGISTRO_NPM = _literales.REGISTRO_NPM
DIAS_ESPERA = _literales.DIAS_ESPERA
AVISO_CONTROL_PIP = _literales.AVISO_CONTROL_PIP
REQUISITO_VULNERABLE = _literales.REQUISITO_VULNERABLE
LOCK_CONTROL = _literales.LOCK_CONTROL
AVISO_CONTROL_NPM = _literales.AVISO_CONTROL_NPM
MENSAJE_HASH = _literales.MENSAJE_HASH

# Prefijo de todo lo que crea esta batería en Docker: se comprueba que no hay
# restos al empezar (si los hay, PARADA) y al terminar.
PROYECTO = "canario_auditoria"
# Los únicos contenedores que lanza, con su nombre: si una orden agota su
# tiempo, el cliente de Docker muere pero el contenedor sigue, así que la
# limpieza los borra por nombre.
CONTENEDORES = ("pip", "npm_version", "npm_raiz", "npm_control", "npm_real")

# Plazo global, en segundos, escrito como literal (verificar_ci.py lo compara
# con el suyo). Por qué 1200 (20 min): en local, con las imágenes ya
# descargadas, pip tardó 38-45 s y npm unos 7 s; en el CI se suman la descarga
# de las dos imágenes y la instalación de pip-audit, sin medir todavía (supuesto
# declarado del plan). Sin plazo, la suma de los timeouts de cada orden podía
# pasar del timeout del job, y GitHub lo cortaría sin veredicto.
PLAZO = 1200
# Plazo propio de la limpieza, aparte del principal: si el principal se agota,
# la limpieza tiene que poder borrar igualmente los contenedores. 1020 es la
# suma de sus órdenes: 5 docker rm de 120 s, 3 listados de 120 s y git status
# de 60 s (5 x 120 + 3 x 120 + 60).
PLAZO_LIMPIEZA = 1020
# Lectura del registro de npm por trozos: entre uno y otro se mira el reloj,
# porque el timeout de urlopen cuenta por operación de socket y no acota un
# servidor que gotea bytes.
TROZO_REGISTRO = 65536

# b) pip-audit. Cada fichero: (ruta en el repositorio, destino en el
# contenedor, un paquete que tiene que aparecer en el informe, para saber que
# se leyó). La instalación de pip-audit usa el segundo, con sus hashes.
FICHEROS_PIP = (
    ("requirements.txt", "/repo/requirements.txt", "fastapi"),
    ("tests/security/requisitos_escaneos.txt", "/repo/requisitos_escaneos.txt", "bandit"),
    ("tests/funcionales/requisitos.txt", "/repo/requisitos_funcionales.txt", "pytest"),
    ("tests/security/requisitos_cobertura.txt", "/repo/requisitos_cobertura.txt", "coverage"),
)
REQUISITOS_PIP_AUDIT = "/repo/requisitos_escaneos.txt"
CONTROL_PIP = "/control/vulnerable.txt"
# Las opciones de la orden, como en verificar_escaneos.py c): --require-hashes
# exige que todo esté fijado con hash, --disable-pip no resuelve ni instala lo
# que se audita y el servicio es OSV, que agrega los avisos PYSEC y GHSA.
OPCIONES_PIP_AUDIT = ("--require-hashes", "--disable-pip", "--vulnerability-service", "osv",
                      "--progress-spinner", "off", "--format", "json")
# Se ejecuta dentro del contenedor de Python: crea un venv en /tmp, instala
# pip-audit con hashes y audita cada fichero. Imprime un único JSON con el
# código y la salida de cada orden; no escribe nada fuera de /tmp. stderr va
# entero: el mensaje de pip ante un hash distinto va al principio de su
# error, seguido de la lista de paquetes.
GUION_PIP = """import json
import subprocess
import sys

with open("/trabajo/orden.json", encoding="utf-8") as fichero:
    orden = json.load(fichero)


def correr(argumentos):
    r = subprocess.run(argumentos, capture_output=True, check=False)
    return {"rc": r.returncode, "salida": r.stdout.decode("utf-8", "replace"),
            "errores": r.stderr.decode("utf-8", "replace")}


resultado = {"venv": correr([sys.executable, "-m", "venv", "--without-pip", "/tmp/v"])}
resultado["instalar"] = correr([sys.executable, "-m", "pip", "--python", "/tmp/v/bin/python", "install", "-q",
                                "--require-hashes", "--only-binary", ":all:", "-r", orden["instalar"]])
if resultado["instalar"]["rc"] == 0:
    resultado["version"] = correr(["/tmp/v/bin/pip-audit", "--version"])
    resultado["auditorias"] = {ruta: correr(["/tmp/v/bin/pip-audit", *orden["opciones"], "-r", ruta])
                               for ruta in orden["ficheros"]}
print(json.dumps(resultado))
"""

# c) npm audit. La orden exacta del plan: el registro oficial explícito (no el
# de un .npmrc) y las dependencias de desarrollo, que se ejecutan al compilar
# la SPA. Sin fix: audit solo lee el lock (loadVirtual) y no instala nada.
ORDEN_NPM_AUDIT = ("audit", "--json", f"--registry={REGISTRO_NPM}", "--include=dev")
DIRECTORIO_NPM = "/auditoria"
# Sin package.json en el directorio de trabajo (el lock sintético del
# control), npm busca la raíz del proyecto hacia arriba: un package.json en
# un directorio superior dentro de la imagen cambiaría lo que se audita. El
# guion lista cuáles de sus argumentos tienen package.json. Control: el
# directorio de npm de la imagen oficial de Node lo tiene.
GUION_RAIZ = 'for d in "$@"; do if [ -e "$d/package.json" ]; then echo "$d"; fi; done'
CONTROL_RAIZ = "/usr/local/lib/node_modules/npm"
# Las severidades de npm, en orden. Una fuera de la lista no se publica nunca:
# la línea FALLA solo lleva textos de este fichero, fechas y números.
SEVERIDADES_NPM = ("info", "low", "moderate", "high", "critical")
PATRON_GHSA = re.compile(r"GHSA(?:-[0-9a-z]{4}){3}")
# Versión semántica (semver.org, 2.0.0) con la v opcional que admite npm.
PATRON_SEMVER = re.compile(r"v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
                           r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")
PATRON_COMPARADOR = re.compile(r"(<=|>=|<|>|=)?(\S+)")

# a) Autoprueba: datos sintéticos y oráculos literales, escritos a mano.
LOCK_AUTOPRUEBA = {"packages": {"": {"name": "autoprueba"},
                                "node_modules/paquete-falso": {"version": "1.0.0"},
                                "node_modules/paquete-sin-fecha": {"version": "1.0.0"},
                                "node_modules/paquete-ajeno": {"version": "1.0.0"}}}
METADATOS_AUTOPRUEBA = {
    "paquete-falso": {"versions": ["0.9.0", "1.0.0", "1.0.1-rc.1", "1.0.1", "1.1.0"],
                      "time": {"1.0.1-rc.1": "2026-10-01T10:00:00.000Z", "1.0.1": "2026-10-19T23:05:26.000Z",
                               "1.1.0": "2026-11-20T08:00:00.000Z"}},
    "paquete-sin-fecha": {"versions": ["1.0.0", "1.0.1"], "time": {}},
}
URL_AUTOPRUEBA = "https://github.com/advisories/GHSA-aaaa-bbbb-cccc"

SALIDA_DIR = pathlib.Path(tempfile.gettempdir())

lineas_salida = []
estado = {"falla": False, "sin_conclusion": False}
TEMPORAL = None
ESTADO_GIT_ARRANQUE = None
_CACHE_REGISTRO = {}


# ---------------------------------------------------------------------------
# Utilidades de ejecución y de informe
# ---------------------------------------------------------------------------
class R:
    def __init__(self, rc, out, err):
        self.rc, self.out, self.err = rc, out, err


class Parada(Exception):
    pass


class SinRed(Exception):
    """Un paso que necesita red falló: lo que depende de él queda SIN CONCLUSION."""


class Ilegible(Exception):
    """El criterio no puede decidir. El mensaje es siempre un literal de este
    fichero: acaba en una línea SIN CONCLUSION que el filtro publica."""


class PlazoAgotado(Exception):
    """El plazo global se agotó: la orden no se lanza. Es una excepción propia,
    y no SinRed ni Ilegible, para que ningún llamante la confunda con otra
    causa (npm --version no puede dar la PARADA de versión distinta, y
    evaluar_npm, que solo recoge Ilegible, la deja llegar a auditar). Su
    mensaje es siempre el literal "plazo agotado"."""


class Plazo:
    """Un plazo absoluto sobre un reloj monotónico (no cambia si alguien toca
    la hora del sistema). Se crea una vez al empezar su fase y se pasa como
    parámetro, nunca como estado global que se cambie: así la limpieza puede
    tener el suyo sin que el principal la arrastre. El reloj se inyecta para
    que la autoprueba lo controle sin esperar."""

    def __init__(self, segundos, reloj=time.monotonic):
        self.reloj = reloj
        self.limite = reloj() + segundos

    def restante(self):
        return self.limite - self.reloj()


def p(texto=""):
    texto = texto.replace("\r", "\\r").replace("\n", "\\n")
    print(texto, flush=True)
    lineas_salida.append(texto)


def pasa(cond, texto):
    p(("PASA  " if cond else "FALLA ") + texto)
    if not cond:
        estado["falla"] = True


def sinc(texto):
    p("SIN CONCLUSION " + texto)
    estado["sin_conclusion"] = True


def negativo(nombre, cond, control_ok, detalle=""):
    if not control_ok:
        # El detalle va en una línea sangrada aparte: el filtro del CI publica
        # la línea SIN CONCLUSION y el detalle puede arrastrar la salida de una
        # orden.
        sinc(f"{nombre}: el control positivo fallo")
        if detalle:
            p(f"   {detalle}")
        return
    pasa(cond, nombre)
    if not cond and detalle:
        p(f"   {detalle}")


def informar(etiqueta, veredicto, control_ok):
    """Publica un veredicto (estado, texto, detalles) del criterio. El texto
    solo lleva literales, números y fechas; los detalles (identificadores y
    paquetes) van sangrados, que el filtro no publica."""
    resultado, texto, detalles = veredicto
    if not control_ok:
        sinc(f"{etiqueta}: el control positivo fallo")
    elif resultado == "SIN CONCLUSION":
        sinc(f"{etiqueta}: {texto}")
    else:
        pasa(resultado == "PASA", f"{etiqueta}: {texto}")
    for detalle in detalles:
        p(f"   {detalle}")


def ejecutar(args, timeout, cwd, plazo):
    # El plazo es obligatorio: una orden sin plazo sería un TypeError visible,
    # no una orden que puede colgar el job. Con el plazo agotado no se lanza
    # nada: una orden con timeout 0 o negativo no diría nada y gastaría tiempo.
    restante = plazo.restante()
    if restante <= 0:
        raise PlazoAgotado("plazo agotado")
    # Cada orden recibe como mucho lo que queda: la suma de los timeouts ya no
    # puede pasar del plazo.
    timeout = min(timeout, restante)
    # check=False explícito: el código de salida lo revisa cada prueba. Un
    # tiempo agotado no es una excepción sin tratar: sale como código 124.
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout, check=False, cwd=cwd)
    except subprocess.TimeoutExpired:
        return R(124, "", f"tiempo agotado ({timeout:.0f} s)")
    return R(r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace"))


def montaje(origen, destino):
    # Siempre en solo lectura: ninguna herramienta escribe en lo que audita.
    return ["--mount", f"type=bind,src={origen},dst={destino},readonly"]


def herramienta(nombre, imagen, args, montajes=(), red=False, entrypoint=None, directorio=None, timeout=900,
                tmp_exec=False, *, plazo):
    """Contenedor desechable con mínimo privilegio, como herramienta() de
    verificar_escaneos.py: raíz de solo lectura, sin capacidades, sin escalada,
    usuario nobody, /tmp en memoria y sin red salvo que la necesite. Con
    nombre del proyecto, para poder borrarlo si la orden agota su tiempo.
    plazo (el principal) es obligatorio y con nombre: ningún contenedor se
    lanza fuera del plazo global."""
    if nombre not in CONTENEDORES:
        raise Parada(f"contenedor fuera de la lista: {nombre}")
    orden = ["docker", "run", "--rm", "--name", f"{PROYECTO}_{nombre}", "--read-only", "--cap-drop", "ALL",
             "--security-opt", "no-new-privileges", "--user", "65534:65534", "-e", "HOME=/tmp",
             "--tmpfs", "/tmp:size=1g" + (",exec" if tmp_exec else "")]
    if not red:
        orden += ["--network", "none"]
    if entrypoint:
        orden += ["--entrypoint", entrypoint]
    if directorio:
        orden += ["-w", directorio]
    for m in montajes:
        orden += m
    return ejecutar(orden + [imagen] + list(args), timeout=timeout, cwd=None, plazo=plazo)


def json_de_texto(texto):
    try:
        return json.loads(texto)
    except (TypeError, ValueError, RecursionError):
        return None


def json_de(ruta):
    try:
        return json_de_texto(pathlib.Path(ruta).read_text(encoding="utf-8"))
    except OSError:
        return None


def guardar_json(nombre, texto):
    """Guarda el JSON crudo de una herramienta en el directorio temporal del
    sistema, nunca en el repositorio ni en el log (en el CI se pierde con el
    runner): sirve para diagnosticar un informe raro, como el aviso repetido
    de certifi del 11/12. Solo lleva lo que publican pip-audit y npm audit:
    nombres, versiones, rutas de node_modules e identificadores públicos de
    avisos. La ruta va en una línea sangrada, que el filtro no publica."""
    ruta = SALIDA_DIR / nombre
    ruta.write_text(texto if isinstance(texto, str) else "", encoding="utf-8", newline="\n")
    p(f"   JSON crudo guardado en {ruta}")


def escribir(ruta, texto):
    ruta = pathlib.Path(ruta)
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_text(texto, encoding="utf-8", newline="\n")
    return ruta


# ---------------------------------------------------------------------------
# Criterio de pip-audit (funciones puras: las prueba la autoprueba)
# ---------------------------------------------------------------------------
def evaluar_pip(texto, rc):
    """Veredicto (estado, texto, detalles) del JSON de pip-audit. Cualquier
    aviso es FALLA. Sin JSON (pip-audit no lo escribe si falla la red),
    con una dependencia sin auditar o con un código distinto de 0 sin avisos,
    SIN CONCLUSION: no se puede decir que no hay avisos."""
    datos = json_de_texto(texto)
    if not isinstance(datos, dict) or not isinstance(datos.get("dependencies"), list):
        return "SIN CONCLUSION", "pip-audit no produjo un JSON valido", []
    dependencias = datos["dependencies"]
    # Cada aviso tiene que traer su identificador como cadena: un id que falta
    # no se cuenta como "None", es un informe que no se entiende.
    if not all(isinstance(d, dict) and isinstance(d.get("name"), str) and isinstance(d.get("vulns", []), list)
               and all(isinstance(v, dict) and isinstance(v.get("id"), str) for v in d.get("vulns", []))
               for d in dependencias):
        return "SIN CONCLUSION", "informe de pip-audit con una forma desconocida", []
    saltadas = sorted(d["name"] for d in dependencias if "skip_reason" in d or not isinstance(d.get("version"), str))
    crudos = [(v["id"], d["name"], str(d.get("version"))) for d in dependencias for v in d.get("vulns", [])]
    # Un aviso es (identificador, paquete, versión): si pip-audit lo da dos
    # veces (el 11/12 salió PYSEC-2026-4320 de certifi 2026.7.22 repetido), se
    # cuenta y se lista una vez, y una línea sangrada dice cuántos se repitieron
    # para que la repetición no desaparezca sin dejar rastro.
    avisos = sorted(set(crudos))
    repetidos = len(crudos) - len(avisos)
    if avisos:
        afectadas = len({nombre for _, nombre, _ in avisos})
        detalles = [f"{ident} {nombre} {version}" for ident, nombre, version in avisos]
        if repetidos:
            detalles.append(f"pip-audit repite {repetidos} avisos con el mismo identificador, paquete y version: "
                            "se cuentan una vez")
        return "FALLA", f"{len(avisos)} avisos en {afectadas} dependencias", detalles
    if saltadas:
        return "SIN CONCLUSION", f"{len(saltadas)} dependencias sin auditar", [f"{n}: sin auditar" for n in saltadas]
    if rc != 0:
        return "SIN CONCLUSION", f"sin avisos pero con codigo de salida {rc}", []
    return "PASA", f"ninguna vulnerabilidad conocida en {len(dependencias)} dependencias", []


def clasificar_instalacion(rc, errores):
    """Resultado de instalar pip-audit con --require-hashes: PASA si pip sale
    con 0; FALLA si pip dice que un fichero descargado no tiene el hash del
    requisito (MENSAJE_HASH), porque eso no es la red: es lo que se ve si
    alguien cambia un paquete en el camino o en el índice; SIN CONCLUSION con
    cualquier otro fallo (red, índice caído)."""
    if rc == 0:
        return "PASA"
    if isinstance(errores, str) and MENSAJE_HASH in errores:
        return "FALLA"
    return "SIN CONCLUSION"


def nombres_pip(texto):
    datos = json_de_texto(texto)
    dependencias = datos.get("dependencies") if isinstance(datos, dict) else None
    return {d.get("name") for d in dependencias if isinstance(d, dict)} if isinstance(dependencias, list) else set()


# ---------------------------------------------------------------------------
# Criterio de npm audit (funciones puras: las prueba la autoprueba)
# ---------------------------------------------------------------------------
def clave_semver(texto):
    """Clave de orden de una versión semántica, o None si no lo es. Una
    versión previa (1.0.1-rc.1) va antes que su versión (1.0.1); sus
    identificadores numéricos van antes que los alfanuméricos y se comparan
    como números (semver.org, 11)."""
    m = PATRON_SEMVER.fullmatch(texto) if isinstance(texto, str) else None
    if not m:
        return None
    numeros = tuple(int(x) for x in m.group(1, 2, 3))
    if m.group(4) is None:
        return (*numeros, 1, ())
    previa = tuple((0, int(i), "") if i.isdigit() else (1, 0, i) for i in m.group(4).split("."))
    return (*numeros, 0, previa)


def satisface(rango, version):
    """True si la versión está en el rango de un aviso, False si no y None si
    el rango no tiene la forma admitida: conjuntos separados por ||, cada uno
    con comparadores <, <=, >, >=, = o * separados por espacios. Lo demás
    (^, ~, x, guiones) no se interpreta a medias: None, y SIN CONCLUSION.
    Límite declarado: una versión previa se compara por su orden, sin la regla
    de npm que solo la admite si un comparador del conjunto tiene una previa
    de la misma versión."""
    clave = clave_semver(version)
    if clave is None or not isinstance(rango, str):
        return None
    alguno = False
    for conjunto in rango.split("||"):
        conjunto = re.sub(r"(<=|>=|<|>|=)\s+", r"\1", conjunto.strip())
        if not conjunto:
            return None
        cumple = True
        for comparador in conjunto.split():
            if comparador == "*":
                continue
            m = PATRON_COMPARADOR.fullmatch(comparador)
            limite = clave_semver(m.group(2)) if m else None
            if limite is None:
                return None
            operador = m.group(1) or "="
            cumple = cumple and {"<": clave < limite, "<=": clave <= limite, ">": clave > limite,
                                 ">=": clave >= limite, "=": clave == limite}[operador]
        alguno = alguno or cumple
    return alguno


def versiones_instaladas(lock, nombre):
    """Las versiones de un paquete en el lock, con un lector propio (no el de
    npm): cada entrada de packages cuya ruta termina en node_modules/<nombre>."""
    paquetes = lock.get("packages") if isinstance(lock, dict) else None
    if not isinstance(paquetes, dict):
        return []
    return sorted({datos.get("version") for ruta, datos in paquetes.items()
                   if isinstance(datos, dict) and isinstance(datos.get("version"), str)
                   and (ruta == f"node_modules/{nombre}" or ruta.endswith(f"/node_modules/{nombre}"))})


def conteo_lock(lock):
    """Las entradas de packages del lock sin la raíz (""), con un lector propio."""
    paquetes = lock.get("packages") if isinstance(lock, dict) else None
    return sum(1 for ruta in paquetes if ruta) if isinstance(paquetes, dict) else None


def total_npm(texto):
    """metadata.dependencies.total del informe de npm audit, o None."""
    datos = json_de_texto(texto)
    metadata = datos.get("metadata") if isinstance(datos, dict) else None
    dependencias = metadata.get("dependencies") if isinstance(metadata, dict) else None
    total = dependencias.get("total") if isinstance(dependencias, dict) else None
    # type() y no isinstance(): True es un int y no es un recuento.
    return total if type(total) is int else None


def veredicto_cobertura(total, propio):
    """Veredicto (estado, texto, detalles) de la cobertura de npm audit. Sin
    total (npm no dio JSON, o dio un JSON con error) no hay nada que comparar:
    SIN CONCLUSION, nunca una FALLA de cobertura que no se midió."""
    if total is None:
        return "SIN CONCLUSION", "npm audit no dio metadata.dependencies.total (sin JSON o con error)", []
    if propio is not None and propio > 0 and total == propio:
        return "PASA", f"npm audit cuenta {total} dependencias y el lector propio, sin la raiz, {propio}", []
    return "FALLA", f"npm audit cuenta {total} dependencias y el lector propio, sin la raiz, {propio}", []


def avisos_npm(datos):
    """Los avisos de un informe de npm audit v2, sin repetir: {(identificador,
    paquete): aviso}. Un aviso es cada objeto de via; las cadenas de via son
    paquetes que heredan el aviso de otro y no cuentan dos veces. None si la
    forma no es la esperada."""
    vulnerabilidades = datos.get("vulnerabilities")
    if datos.get("auditReportVersion") != 2 or not isinstance(vulnerabilidades, dict):
        return None
    avisos = {}
    for entrada in vulnerabilidades.values():
        if not isinstance(entrada, dict) or not isinstance(entrada.get("via"), list):
            return None
        for via in entrada["via"]:
            if isinstance(via, str):
                continue
            if not isinstance(via, dict) or not all(isinstance(via.get(c), str)
                                                    for c in ("name", "url", "severity", "range")):
                return None
            final = via["url"].rstrip("/").rsplit("/", 1)[-1]
            ident = final if PATRON_GHSA.fullmatch(final) else f"aviso {via.get('source')!r}"
            avisos[(ident, via["name"])] = via
    return avisos


def identificadores_npm(texto):
    datos = json_de_texto(texto)
    avisos = avisos_npm(datos) if isinstance(datos, dict) else None
    return {ident for ident, _ in avisos} if avisos else set()


def primera_arreglada(rango, instaladas, publicadas):
    """La primera versión publicada (no previa) posterior a la instalada
    vulnerable más alta que ya no está en el rango, o None si no hay ninguna
    (sin arreglo). Ilegible si el rango no se entiende o si ninguna versión
    del lock está en el rango (el aviso y el lock no cuadran)."""
    if not isinstance(publicadas, list):
        raise Ilegible("registro de npm no legible")
    vulnerables = []
    for version in instaladas:
        dentro = satisface(rango, version)
        if dentro is None:
            raise Ilegible("aviso sin rango legible")
        if dentro:
            vulnerables.append(clave_semver(version))
    if not vulnerables:
        raise Ilegible("ninguna version del lock esta en el rango del aviso")
    base = max(vulnerables)
    candidatas = []
    for version in publicadas:
        clave = clave_semver(version)
        if clave is None or clave[3] == 0 or clave <= base:
            continue
        dentro = satisface(rango, version)
        if dentro is None:
            raise Ilegible("aviso sin rango legible")
        if not dentro:
            candidatas.append((clave, version))
    return min(candidatas)[1] if candidatas else None


def fecha_publicacion(tiempos, version):
    """La fecha de publicación de una versión en el campo time del registro,
    con zona horaria. Ilegible si falta o no se entiende."""
    texto = tiempos.get(version) if isinstance(tiempos, dict) else None
    try:
        fecha = datetime.datetime.fromisoformat(texto)
    except (TypeError, ValueError):
        raise Ilegible("fecha del arreglo no legible") from None
    if fecha.tzinfo is None:
        raise Ilegible("fecha del arreglo no legible")
    return fecha


def evaluar_npm(texto, rc, lock, metadatos):
    """Veredicto (estado, texto, detalles) del JSON de npm audit. metadatos
    (nombre) devuelve {"versions": [...], "time": {...}} del registro o lanza
    Ilegible; la autoprueba lo sustituye por literales. Cualquier aviso es
    FALLA, con su fecha de arreglo elegible; si una fecha no se puede leer, el
    veredicto entero es SIN CONCLUSION."""
    datos = json_de_texto(texto)
    if not isinstance(datos, dict):
        return "SIN CONCLUSION", "npm audit no produjo un JSON valido", []
    if "error" in datos:
        # Un error de red o del registro llega como JSON con error: no es un
        # informe vacío. El código de npm va sangrado, con !r.
        error = datos["error"]
        codigo = error.get("code") if isinstance(error, dict) else None
        return "SIN CONCLUSION", f"npm audit devolvio un error (codigo de salida {rc})", [f"error de npm: {codigo!r}"]
    avisos = avisos_npm(datos)
    if avisos is None:
        return "SIN CONCLUSION", "informe de npm audit con una forma desconocida", []
    if not avisos:
        if datos["vulnerabilities"]:
            return "SIN CONCLUSION", "paquetes vulnerables sin ningun aviso", []
        if rc != 0:
            return "SIN CONCLUSION", f"sin avisos pero con codigo de salida {rc}", []
        return "PASA", "ningun aviso de npm audit", []
    grupos = {}
    detalles = []
    for (ident, paquete), aviso in sorted(avisos.items()):
        severidad = aviso["severity"]
        if severidad not in SEVERIDADES_NPM:
            return ("SIN CONCLUSION", "aviso con una severidad fuera de la lista",
                    [*detalles, f"{ident} {paquete}: severidad {severidad!r}"])
        instaladas = versiones_instaladas(lock, paquete)
        try:
            publicado = metadatos(paquete)
            if not isinstance(publicado, dict):
                raise Ilegible("registro de npm no legible")
            arreglada = primera_arreglada(aviso["range"], instaladas, publicado.get("versions"))
            if arreglada is None:
                situacion = "sin arreglo"
                detalles.append(f"{ident} {paquete} {' '.join(instaladas)} {severidad}: sin arreglo")
            else:
                fecha = fecha_publicacion(publicado.get("time"), arreglada)
                elegible = (fecha + datetime.timedelta(days=DIAS_ESPERA)).date().isoformat()
                situacion = f"arreglo elegible el {elegible}"
                detalles.append(f"{ident} {paquete} {' '.join(instaladas)} {severidad}: {situacion} "
                                f"(primera arreglada {arreglada}, publicada el {fecha.date().isoformat()})")
        except Ilegible as error:
            return "SIN CONCLUSION", error.args[0], [*detalles, f"{ident} {paquete}: {error.args[0]}"]
        clave = (SEVERIDADES_NPM.index(severidad), situacion)
        grupos[clave] = grupos.get(clave, 0) + 1
    partes = [f"{SEVERIDADES_NPM[indice]} x{cuenta} {situacion}"
              for (indice, situacion), cuenta in sorted(grupos.items())]
    return "FALLA", f"{len(avisos)} avisos de npm audit: " + "; ".join(partes), detalles


def metadatos_registro(nombre, plazo, abrir=urllib.request.urlopen):
    """Versiones y fechas de un paquete en el registro de npm (solo los
    metadatos en JSON: no se descarga ni se ejecuta ningún paquete). Con
    caché: un paquete con varios avisos se lee una vez. Dentro del plazo
    principal: si se agota, PlazoAgotado (no Ilegible, que evaluar_npm
    convertiría en otra SIN CONCLUSION). abrir es urlopen; la autoprueba pasa
    uno falso que gotea."""
    if nombre not in _CACHE_REGISTRO:
        url = REGISTRO_NPM + urllib.parse.quote(nombre, safe="@")
        restante = plazo.restante()
        if restante <= 0:
            raise PlazoAgotado("plazo agotado")
        trozos = []
        try:
            # timeout por operación de socket, nunca mayor que lo que queda.
            with abrir(url, timeout=min(60, restante)) as respuesta:
                # read1 y no read: read(n) espera hasta tener n bytes, así que
                # un goteo lento lo dejaría bloqueado sin mirar el reloj. read1
                # vuelve con lo que haya en una sola lectura del socket.
                while trozo := respuesta.read1(TROZO_REGISTRO):
                    trozos.append(trozo)
                    # El reloj entre trozo y trozo: un servidor que gotea
                    # bytes nunca agota el timeout del socket.
                    if plazo.restante() <= 0:
                        raise PlazoAgotado("plazo agotado")
            datos = json.loads(b"".join(trozos))
        except (urllib.error.URLError, TimeoutError, ValueError):
            raise Ilegible("registro de npm no legible") from None
        if not isinstance(datos, dict) or not isinstance(datos.get("versions"), dict):
            raise Ilegible("registro de npm no legible")
        _CACHE_REGISTRO[nombre] = {"versions": sorted(datos["versions"]), "time": datos.get("time")}
    return _CACHE_REGISTRO[nombre]


# ---------------------------------------------------------------------------
# a) Autoprueba del criterio, sin red ni Docker
# ---------------------------------------------------------------------------
def informe_npm_sintetico(paquete, severidad, rango):
    return json.dumps({"auditReportVersion": 2, "vulnerabilities": {paquete: {
        "name": paquete, "severity": severidad, "isDirect": True, "nodes": [f"node_modules/{paquete}"],
        "via": [{"source": 1, "name": paquete, "dependency": paquete, "title": "sintetico", "url": URL_AUTOPRUEBA,
                 "severity": severidad, "range": rango}], "effects": [], "range": rango, "fixAvailable": True}},
        "metadata": {"dependencies": {"total": 3}}})


def metadatos_autoprueba(nombre):
    if nombre not in METADATOS_AUTOPRUEBA:
        raise Ilegible("registro de npm no legible")
    return METADATOS_AUTOPRUEBA[nombre]


def autoprueba_criterio():
    """Los casos del plan (§3, pruebas del bloque) con oráculos literales.
    Devuelve True si todo cuadra. El control es el primer caso: un aviso
    sintético da exactamente la línea FALLA con su fecha. Si no, los demás
    son SIN CONCLUSION."""
    antes = dict(estado)
    estado.update(falla=False, sin_conclusion=False)

    def npm(paquete, severidad, rango, rc=1):
        return evaluar_npm(informe_npm_sintetico(paquete, severidad, rango), rc, LOCK_AUTOPRUEBA,
                           metadatos_autoprueba)

    control = npm("paquete-falso", "moderate", "<1.0.1") == (
        "FALLA", "1 avisos de npm audit: moderate x1 arreglo elegible el 2026-11-02",
        [("GHSA-aaaa-bbbb-cccc paquete-falso 1.0.0 moderate: arreglo elegible el 2026-11-02 "
          "(primera arreglada 1.0.1, publicada el 2026-10-19)")])
    pasa(control, "a) control: un aviso moderate con arreglo publicado el 2026-10-19T23:05:26Z da FALLA "
                  "con arreglo elegible el 2026-11-02 (la previa 1.0.1-rc.1 no cuenta)")
    negativo("a) un aviso sin version arreglada da FALLA con sin arreglo",
             npm("paquete-falso", "high", "<2.0.0") == (
                 "FALLA", "1 avisos de npm audit: high x1 sin arreglo",
                 ["GHSA-aaaa-bbbb-cccc paquete-falso 1.0.0 high: sin arreglo"]), control)
    negativo("a) un aviso cuya version arreglada no tiene fecha legible da SIN CONCLUSION",
             npm("paquete-sin-fecha", "low", "<1.0.1") == (
                 "SIN CONCLUSION", "fecha del arreglo no legible",
                 ["GHSA-aaaa-bbbb-cccc paquete-sin-fecha: fecha del arreglo no legible"]), control)
    negativo("a) un aviso de un paquete que el registro no conoce da SIN CONCLUSION",
             npm("paquete-ajeno", "low", "<1.0.1") == (
                 "SIN CONCLUSION", "registro de npm no legible",
                 ["GHSA-aaaa-bbbb-cccc paquete-ajeno: registro de npm no legible"]), control)
    negativo("a) un aviso con una severidad fuera de la lista da SIN CONCLUSION y no la publica",
             npm("paquete-falso", "urgente", "<1.0.1") == (
                 "SIN CONCLUSION", "aviso con una severidad fuera de la lista",
                 ["GHSA-aaaa-bbbb-cccc paquete-falso: severidad 'urgente'"]), control)
    negativo("a) un aviso con un rango que no se entiende (^1.0.0) da SIN CONCLUSION",
             npm("paquete-falso", "low", "^1.0.0") == (
                 "SIN CONCLUSION", "aviso sin rango legible",
                 ["GHSA-aaaa-bbbb-cccc paquete-falso: aviso sin rango legible"]), control)
    negativo("a) un aviso low con arreglo da FALLA (ninguna severidad se ignora)",
             npm("paquete-falso", "low", "<1.0.1") == (
                 "FALLA", "1 avisos de npm audit: low x1 arreglo elegible el 2026-11-02",
                 [("GHSA-aaaa-bbbb-cccc paquete-falso 1.0.0 low: arreglo elegible el 2026-11-02 "
                   "(primera arreglada 1.0.1, publicada el 2026-10-19)")]), control)
    negativo("a) npm audit vacio da PASA",
             evaluar_npm('{"auditReportVersion": 2, "vulnerabilities": {}, "metadata": {}}', 0, LOCK_AUTOPRUEBA,
                         metadatos_autoprueba) == ("PASA", "ningun aviso de npm audit", []), control)
    negativo("a) npm audit con un JSON roto da SIN CONCLUSION",
             evaluar_npm('{"auditReportVersion": 2,', 1, LOCK_AUTOPRUEBA, metadatos_autoprueba)
             == ("SIN CONCLUSION", "npm audit no produjo un JSON valido", []), control)
    negativo("a) npm audit con un error de red (JSON con error y codigo 1) da SIN CONCLUSION",
             evaluar_npm('{"error": {"code": "ENOTFOUND", "summary": "sintetico", "detail": ""}}', 1,
                         LOCK_AUTOPRUEBA, metadatos_autoprueba)
             == ("SIN CONCLUSION", "npm audit devolvio un error (codigo de salida 1)", ["error de npm: 'ENOTFOUND'"]),
             control)
    negativo("a) semver: 22.0.0 esta en >=22.0.0-next.0 <22.0.1 y 22.0.1 no; 1.0.1-rc.1 va antes que 1.0.1",
             satisface(">=22.0.0-next.0 <22.0.1", "22.0.0") is True
             and satisface(">=22.0.0-next.0 <22.0.1", "22.0.1") is False
             and clave_semver("1.0.1-rc.1") < clave_semver("1.0.1"), control)
    negativo("a) cobertura: el lector propio cuenta 1 entrada en el lock sintetico de control",
             conteo_lock(LOCK_CONTROL) == 1, conteo_lock(LOCK_AUTOPRUEBA) == 3)
    control_cobertura = veredicto_cobertura(415, 415) == (
        "PASA", "npm audit cuenta 415 dependencias y el lector propio, sin la raiz, 415", [])
    pasa(control_cobertura, "a) control: cobertura igual al lector propio da PASA")
    negativo("a) cobertura distinta del lector propio da FALLA",
             veredicto_cobertura(414, 415) == (
                 "FALLA", "npm audit cuenta 414 dependencias y el lector propio, sin la raiz, 415", []),
             control_cobertura)
    negativo("a) cobertura sin total (npm audit sin JSON o con error) da SIN CONCLUSION y no FALLA",
             veredicto_cobertura(None, 415) == (
                 "SIN CONCLUSION", "npm audit no dio metadata.dependencies.total (sin JSON o con error)", [])
             and veredicto_cobertura(total_npm('{"error": {"code": "ENOTFOUND"}}'), 415)[0] == "SIN CONCLUSION",
             control_cobertura)

    control_pip = evaluar_pip('{"dependencies": [{"name": "jinja2", "version": "2.10", "vulns": '
                              '[{"id": "PYSEC-2019-217", "fix_versions": ["2.10.1"]}]}], "fixes": []}', 1) == (
        "FALLA", "1 avisos en 1 dependencias", ["PYSEC-2019-217 jinja2 2.10"])
    pasa(control_pip, "a) control: pip-audit con un aviso da FALLA con su identificador en una linea sangrada")
    repetido = ('{"dependencies": [{"name": "jinja2", "version": "2.10", "vulns": [{"id": "PYSEC-2019-217"}, '
                '{"id": "PYSEC-2019-217"}]}, {"name": "jinja2", "version": "2.10", "vulns": [{"id": "PYSEC-2019-217"}]}], '
                '"fixes": []}')
    negativo("a) pip-audit con el mismo aviso repetido (en un paquete y en dos entradas) lo cuenta una vez",
             evaluar_pip(repetido, 1) == (
                 "FALLA", "1 avisos en 1 dependencias",
                 ["PYSEC-2019-217 jinja2 2.10",
                  "pip-audit repite 2 avisos con el mismo identificador, paquete y version: se cuentan una vez"]),
             control_pip)
    negativo("a) pip-audit con un aviso sin id, o con un id que no es texto, da SIN CONCLUSION",
             evaluar_pip('{"dependencies": [{"name": "x", "version": "1.0", "vulns": [{"fix_versions": []}]}], '
                         '"fixes": []}', 1)
             == ("SIN CONCLUSION", "informe de pip-audit con una forma desconocida", [])
             and evaluar_pip('{"dependencies": [{"name": "x", "version": "1.0", "vulns": [{"id": 7}]}], "fixes": []}', 1)
             == ("SIN CONCLUSION", "informe de pip-audit con una forma desconocida", []), control_pip)
    negativo("a) pip-audit vacio da PASA",
             evaluar_pip('{"dependencies": [{"name": "fastapi", "version": "0.143.0", "vulns": []}], "fixes": []}', 0)
             == ("PASA", "ninguna vulnerabilidad conocida en 1 dependencias", []), control_pip)
    negativo("a) pip-audit sin JSON (error de red) da SIN CONCLUSION",
             evaluar_pip("", 1) == ("SIN CONCLUSION", "pip-audit no produjo un JSON valido", []), control_pip)
    negativo("a) pip-audit con un JSON roto da SIN CONCLUSION",
             evaluar_pip('{"dependencies": [', 1) == ("SIN CONCLUSION", "pip-audit no produjo un JSON valido", []),
             control_pip)
    negativo("a) pip-audit con una dependencia sin auditar da SIN CONCLUSION",
             evaluar_pip('{"dependencies": [{"name": "x", "skip_reason": "sintetico"}], "fixes": []}', 0)
             == ("SIN CONCLUSION", "1 dependencias sin auditar", ["x: sin auditar"]), control_pip)
    negativo("a) pip-audit sin avisos pero con codigo 1 da SIN CONCLUSION",
             evaluar_pip('{"dependencies": [{"name": "x", "version": "1.0", "vulns": []}], "fixes": []}', 1)
             == ("SIN CONCLUSION", "sin avisos pero con codigo de salida 1", []), control_pip)
    control_instalacion = clasificar_instalacion(0, "") == "PASA"
    pasa(control_instalacion, "a) control: pip-audit instalado con codigo 0 da PASA")
    negativo("a) instalar pip-audit con un hash distinto da FALLA (posible manipulacion), no SIN CONCLUSION",
             clasificar_instalacion(1, "ERROR: THESE PACKAGES DO NOT MATCH THE HASHES FROM THE REQUIREMENTS "
                                       "FILE. If you have updated the package versions, please update the hashes.")
             == "FALLA", control_instalacion)
    negativo("a) instalar pip-audit sin red da SIN CONCLUSION",
             clasificar_instalacion(1, "ERROR: Could not find a version that satisfies the requirement bandit==1.9.4")
             == "SIN CONCLUSION", control_instalacion)
    ok = not estado["falla"] and not estado["sin_conclusion"]
    estado["falla"] = estado["falla"] or antes["falla"]
    estado["sin_conclusion"] = estado["sin_conclusion"] or antes["sin_conclusion"]
    return ok


# R6 (a) y plazo global (plan C5.3 v4.1, §2): oráculos escritos a mano. El
# digest de Node es una segunda copia a propósito de IMG_NODE
# (literales_dependencias.py): si alguien cambia la imagen en un solo sitio, el
# argv deja de cuadrar y se ve.
IMG_NODE_AUTOPRUEBA = "node:24.20.0-alpine3.23@sha256:0388af2af070cd4736a1567cfed02469ba117848845b4165d87a333edb53d2ca"
# Las órdenes de la limpieza, en su orden: 5 docker rm, los 3 listados de
# recursos_previos y git status.
LIMPIEZA_AUTOPRUEBA = [
    ["docker", "rm", "-f", "canario_auditoria_pip"],
    ["docker", "rm", "-f", "canario_auditoria_npm_version"],
    ["docker", "rm", "-f", "canario_auditoria_npm_raiz"],
    ["docker", "rm", "-f", "canario_auditoria_npm_control"],
    ["docker", "rm", "-f", "canario_auditoria_npm_real"],
]
LISTADOS_AUTOPRUEBA = [
    ["docker", "ps", "-a", "--format", "{{.Names}}"],
    ["docker", "network", "ls", "--format", "{{.Name}}"],
    ["docker", "volume", "ls", "--format", "{{.Name}}"],
    ["git", "status", "--short", "-uall"],
]
# La línea que tiene que dar main ante un plazo agotado en npm.
LINEA_PLAZO_NPM = "SIN CONCLUSION npm: plazo agotado"
# Lo que sirve el registro falso del goteo, en trozos de 4 bytes, y la URL que
# tiene que pedir metadatos_registro.
CONTENIDO_GOTEO = b'{"versions": {"1.0.0": {}}, "time": {}}'
URL_GOTEO = "https://registry.npmjs.org/paquete-goteo"


def _callado(funcion):
    """Ejecuta funcion() sin que lo que imprima llegue a la salida ni cambie
    el estado global, y devuelve (su valor o la excepción, las líneas de p()).
    Las líneas de un caso simulado (por ejemplo la SIN CONCLUSION del plazo
    agotado) no son resultados de esta ejecución: si llegaran a la salida, el
    filtro del CI las publicaría y el resultado global sería NO OK."""
    antes, n = dict(estado), len(lineas_salida)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                valor = funcion()
            except Exception as error:  # noqa: BLE001 - la excepción es parte de lo que se mira
                valor = error
        return valor, lineas_salida[n:]
    finally:
        del lineas_salida[n:]
        estado.clear()
        estado.update(antes)


def autoprueba_ordenes():
    """R6 (a): con un ejecutar falso en el global del módulo, el argv COMPLETO
    de npm_audit (npm_control) y de herramienta (npm_version) contra listas
    literales, con su timeout. Control: el falso registra exactamente una
    llamada con argv no vacío; si no, SIN CONCLUSION. El falso se restaura
    siempre (try/finally): si quedara puesto, ninguna orden real se lanzaría."""
    global ejecutar
    llamadas = []

    def falso(args, timeout, cwd, plazo):
        llamadas.append((list(args), timeout))
        return R(0, "", "")

    original = ejecutar
    ejecutar = falso
    try:
        with tempfile.TemporaryDirectory(prefix="canario_auditoria_r6_") as temporal:
            directorio = pathlib.Path(temporal)
            escribir(directorio / "package-lock.json", json.dumps(LOCK_CONTROL))
            _callado(lambda: npm_audit("npm_control", directorio, Plazo(PLAZO)))
            audit = list(llamadas)
            llamadas.clear()
            _callado(lambda: herramienta("npm_version", IMG_NODE, ["--version"], entrypoint="npm", timeout=120,
                                         plazo=Plazo(PLAZO)))
            version = list(llamadas)
    finally:
        ejecutar = original
    esperado_audit = [
        "docker", "run", "--rm", "--name", "canario_auditoria_npm_control", "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--user", "65534:65534", "-e", "HOME=/tmp", "--tmpfs", "/tmp:size=1g",
        "--entrypoint", "npm", "-w", "/auditoria", "--mount", f"type=bind,src={directorio},dst=/auditoria,readonly",
        IMG_NODE_AUTOPRUEBA, "audit", "--json", "--registry=https://registry.npmjs.org/", "--include=dev"]
    esperado_version = [
        "docker", "run", "--rm", "--name", "canario_auditoria_npm_version", "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--user", "65534:65534", "-e", "HOME=/tmp", "--tmpfs", "/tmp:size=1g",
        "--network", "none", "--entrypoint", "npm", IMG_NODE_AUTOPRUEBA, "--version"]
    control_audit = len(audit) == 1 and bool(audit[0][0])
    control_version = len(version) == 1 and bool(version[0][0])
    negativo("a) R6: npm_audit lanza el argv literal completo de npm_control",
             control_audit and audit[0][0] == esperado_audit, control_audit)
    negativo("a) R6: npm_audit lanza npm_control con timeout 600", control_audit and audit[0][1] == 600, control_audit)
    negativo("a) R6: npm_version lanza el argv literal completo, con --network none, y timeout 120",
             control_version and version[0] == (esperado_version, 120), control_version)


class _RelojFalso:
    """Reloj de la autoprueba: solo avanza cuando la prueba lo mueve."""

    def __init__(self):
        self.ahora = 0

    def __call__(self):
        return self.ahora


class _SubprocesoFalso:
    """subprocess.run falso: apunta el argv y el timeout que recibe y no lanza
    nada. Así el ejecutar real (con su min() y su guarda) se ejecuta de
    verdad sin Docker."""

    def __init__(self):
        self.llamadas = []

    def __call__(self, args, **opciones):
        self.llamadas.append((list(args), opciones.get("timeout")))
        return subprocess.CompletedProcess(args, 0, b"", b"")


class _RespuestaGoteo:
    """Respuesta falsa del registro: cada lectura da 4 bytes y adelanta el
    reloj 30 s, como un servidor que gotea sin agotar nunca el timeout del
    socket."""

    def __init__(self, reloj):
        self.reloj = reloj
        self.trozos = [CONTENIDO_GOTEO[i:i + 4] for i in range(0, len(CONTENIDO_GOTEO), 4)]

    def __enter__(self):
        return self

    def __exit__(self, *excepcion):
        return False

    def read1(self, tamano):
        self.reloj.ahora += 30
        return self.trozos.pop(0) if self.trozos else b""


def autoprueba_plazo():
    """El plazo global, con un subprocess.run falso y un reloj inyectado,
    dentro del ejecutar real, sin red ni Docker. Control: con un plazo amplio
    el falso recibe el timeout pedido (600); si no, los casos son SIN
    CONCLUSION. Las líneas del plazo agotado y del goteo salen de auditar, el
    mismo código que usa main. subprocess.run se restaura siempre
    (try/finally)."""
    reloj = _RelojFalso()
    falso = _SubprocesoFalso()
    original = subprocess.run
    subprocess.run = falso
    try:
        ejecutar(["orden_de_prueba"], 600, None, Plazo(100000, reloj))
        control = [t for _, t in falso.llamadas] == [600]
        pasa(control, "a) plazo, control: con el plazo amplio el subprocess.run falso recibe timeout 600")
        falso.llamadas.clear()
        ejecutar(["orden_de_prueba"], 600, None, Plazo(30, reloj))
        negativo("a) plazo: con 30 s restantes el subprocess.run falso recibe timeout 30",
                 [t for _, t in falso.llamadas] == [30], control)
        falso.llamadas.clear()

        # Plazo principal agotado: ejecutar no lanza nada, y auditar da la
        # línea literal y limpia igual.
        agotado = Plazo(0, reloj)
        directo, _ = _callado(lambda: ejecutar(["orden_de_prueba"], 600, None, agotado))
        sin_llamada = isinstance(directo, PlazoAgotado) and not falso.llamadas
        _, lineas = _callado(lambda: auditar("npm", functools.partial(seccion_npm, True), agotado))
        argvs = [a for a, _ in falso.llamadas]
        negativo("a) plazo agotado: ninguna llamada y la linea literal SIN CONCLUSION npm: plazo agotado",
                 sin_llamada and LINEA_PLAZO_NPM in lineas and argvs == LIMPIEZA_AUTOPRUEBA + LISTADOS_AUTOPRUEBA,
                 control)
        negativo("a) plazo: con el plazo principal agotado la limpieza lanza sus 5 docker rm",
                 argvs[:5] == LIMPIEZA_AUTOPRUEBA, control)
        falso.llamadas.clear()

        # Goteo: el registro falso da 4 bytes cada 30 s; con 100 s de plazo,
        # metadatos_registro tiene que cortar y llegar a auditar como plazo
        # agotado, no como registro ilegible.
        reloj.ahora = 0
        aperturas = []

        def abrir(url, timeout):
            aperturas.append((url, timeout))
            return _RespuestaGoteo(reloj)

        def seccion_goteo(plazo):
            return evaluar_npm(informe_npm_sintetico("paquete-goteo", "moderate", "<1.0.1"), 1, LOCK_AUTOPRUEBA,
                               lambda nombre: metadatos_registro(nombre, plazo, abrir=abrir))

        _, lineas = _callado(lambda: auditar("npm", seccion_goteo, Plazo(100, reloj)))
        negativo("a) plazo: un goteo en metadatos_registro da la linea literal SIN CONCLUSION npm: plazo agotado",
                 LINEA_PLAZO_NPM in lineas and aperturas == [(URL_GOTEO, 60)], control and len(aperturas) == 1)
    finally:
        subprocess.run = original


# ---------------------------------------------------------------------------
# b) pip-audit
# ---------------------------------------------------------------------------
def seccion_pip(control_criterio, plazo):
    p("=== b) pip-audit sobre los cuatro ficheros de requisitos de Python")
    control = TEMPORAL / "control_pip"
    escribir(control / "vulnerable.txt", REQUISITO_VULNERABLE)
    orden = {"instalar": REQUISITOS_PIP_AUDIT, "opciones": list(OPCIONES_PIP_AUDIT),
             "ficheros": [CONTROL_PIP, *(destino for _, destino, _ in FICHEROS_PIP)]}
    guion = escribir(TEMPORAL / "pip" / "guion.py", GUION_PIP)
    escribir(guion.parent / "orden.json", json.dumps(orden))
    # C1: modos del guion, el control y los cuatro ficheros que se montan.
    fijar_modos([guion.parent, control, RAIZ / "requirements.txt",
                 RAIZ / "tests" / "security" / "requisitos_escaneos.txt",
                 RAIZ / "tests" / "funcionales" / "requisitos.txt",
                 RAIZ / "tests" / "security" / "requisitos_cobertura.txt"])
    montajes = [montaje(guion.parent, "/trabajo"), montaje(control, "/control")]
    montajes += [montaje(RAIZ / ruta, destino) for ruta, destino, _ in FICHEROS_PIP]
    r = herramienta("pip", IMG_PYTHON, ["python", "/trabajo/guion.py"], montajes=montajes, red=True,
                    tmp_exec=True, timeout=1200, plazo=plazo)
    resultado = json_de_texto(r.out)
    if r.rc != 0 or not isinstance(resultado, dict):
        # Con !r y sangrado: la salida no puede formar una línea publicable.
        p(f"   {r.err.strip()[-600:]!r}")
        raise SinRed("no se pudo ejecutar el guion de pip-audit")
    instalar = resultado.get("instalar") if isinstance(resultado.get("instalar"), dict) else {}
    instalacion = clasificar_instalacion(instalar.get("rc"), instalar.get("errores"))
    if instalacion != "PASA":
        p(f"   {str(instalar.get('errores'))[:600]!r}")
    if instalacion == "FALLA":
        # Un hash distinto no es la red: el paquete descargado no es el que
        # se fijó. FALLA visible, y nada se audita con esa herramienta.
        pasa(False, "b) instalar pip-audit con --require-hashes: un paquete descargado no tiene el hash de "
                    "tests/security/requisitos_escaneos.txt (posible manipulacion de la cadena de suministro)")
        return
    if instalacion == "SIN CONCLUSION":
        raise SinRed("no se pudo instalar pip-audit con --require-hashes")
    version = str((resultado.get("version") or {}).get("salida")).strip()
    # La versión condiciona los veredictos, como la de npm: el criterio se
    # escribió para esta pip-audit.
    version_ok = version == VERSION_PIP_AUDIT
    pasa(version_ok, f"b) {VERSION_PIP_AUDIT} instalado con --require-hashes")
    auditorias = resultado.get("auditorias") if isinstance(resultado.get("auditorias"), dict) else {}

    def auditoria(destino):
        una = auditorias.get(destino) if isinstance(auditorias.get(destino), dict) else {}
        return una.get("salida"), una.get("rc"), una.get("errores")

    salida_ctl, rc_ctl, errores_ctl = auditoria(CONTROL_PIP)
    guardar_json("auditoria_pip_control.json", salida_ctl)
    veredicto_ctl = evaluar_pip(salida_ctl, rc_ctl)
    control_pip = veredicto_ctl[0] == "FALLA" and any(d.split(" ")[0] == AVISO_CONTROL_PIP for d in veredicto_ctl[2])
    pasa(control_pip, f"b) control: pip-audit (OSV) detecta {AVISO_CONTROL_PIP} en jinja2 2.10 y da FALLA")
    if not control_pip:
        p(f"   {veredicto_ctl!r}")
        p(f"   {str(errores_ctl)[-400:]!r}")
    for indice, (ruta, destino, paquete) in enumerate(FICHEROS_PIP, start=1):
        salida, rc, errores = auditoria(destino)
        p(f"   {ruta}:")
        guardar_json(f"auditoria_pip_{indice}.json", salida)
        leido = paquete in nombres_pip(salida)
        if not leido:
            p(f"   {ruta}: {paquete} no aparece en el informe; {str(errores)[-400:]!r}")
        informar(f"b) {ruta}", evaluar_pip(salida, rc), control_criterio and version_ok and control_pip and leido)


# ---------------------------------------------------------------------------
# c) npm audit
# ---------------------------------------------------------------------------
def npm_audit(nombre, directorio, plazo):
    # C1: modos del directorio que se monta (solo package.json y el lock).
    fijar_modos([directorio])
    return herramienta(nombre, IMG_NODE, list(ORDEN_NPM_AUDIT), entrypoint="npm", directorio=DIRECTORIO_NPM,
                       red=True, timeout=600, montajes=[montaje(directorio, DIRECTORIO_NPM)], plazo=plazo)


def seccion_npm(control_criterio, plazo):
    p("=== c) npm audit sobre spa/package-lock.json")

    def metadatos(nombre):
        # La lectura del registro también va dentro del plazo principal.
        return metadatos_registro(nombre, plazo)

    r = herramienta("npm_version", IMG_NODE, ["--version"], entrypoint="npm", timeout=120, plazo=plazo)
    if r.rc != 0 or r.out.strip() != VERSION_NPM:
        p(f"   npm --version: codigo {r.rc}, {r.out.strip()[-60:]!r}")
        raise Parada(f"npm --version no es {VERSION_NPM}: el criterio se leyo en el codigo de esa version")
    pasa(True, f"c) npm {VERSION_NPM} en la imagen de Node fijada")

    padres = [str(d) for d in pathlib.PurePosixPath(DIRECTORIO_NPM).parents]
    r = herramienta("npm_raiz", IMG_NODE, ["-c", GUION_RAIZ, "sh", CONTROL_RAIZ, *padres], entrypoint="sh",
                    timeout=120, plazo=plazo)
    halladas = r.out.split()
    negativo(f"c) ningun package.json en los directorios superiores de {DIRECTORIO_NPM} dentro de la imagen "
             f"({', '.join(padres)})", halladas == [CONTROL_RAIZ], r.rc == 0 and CONTROL_RAIZ in halladas,
             f"con package.json: {halladas!r}")

    # Control: el lock sintético, sin package.json.
    control_dir = TEMPORAL / "npm_control"
    escribir(control_dir / "package-lock.json", json.dumps(LOCK_CONTROL))
    r = npm_audit("npm_control", control_dir, plazo)
    guardar_json("auditoria_npm_control.json", r.out)
    veredicto_ctl = evaluar_npm(r.out, r.rc, LOCK_CONTROL, metadatos)
    control_npm = veredicto_ctl[0] == "FALLA" and AVISO_CONTROL_NPM in identificadores_npm(r.out)
    pasa(control_npm, f"c) control: npm audit detecta {AVISO_CONTROL_NPM} en un lock con @angular/common 22.0.0 "
                      "y da FALLA con su fecha")
    if not control_npm:
        p(f"   {veredicto_ctl!r}")
        p(f"   {r.err.strip()[-400:]!r}")
    control_cobertura = total_npm(r.out) == 1 and conteo_lock(LOCK_CONTROL) == 1
    pasa(control_cobertura, "c) control: cobertura, npm audit cuenta 1 dependencia en el lock sintetico y el "
                            "lector propio, 1")

    # Real: una copia con solo package.json y el lock (sin .npmrc).
    real_dir = TEMPORAL / "npm_spa"
    real_dir.mkdir()
    for fichero in ("package.json", "package-lock.json"):
        shutil.copyfile(RAIZ / "spa" / fichero, real_dir / fichero)
    lock = json_de(real_dir / "package-lock.json")
    r = npm_audit("npm_real", real_dir, plazo)
    guardar_json("auditoria_npm_real.json", r.out)
    veredicto = veredicto_cobertura(total_npm(r.out), conteo_lock(lock))
    cobertura = veredicto[0] == "PASA"
    informar("c) cobertura", veredicto, control_cobertura)
    if json_de_texto(r.out) is None:
        p(f"   {r.err.strip()[-400:]!r}")
    informar("c) spa/package-lock.json", evaluar_npm(r.out, r.rc, lock, metadatos),
             control_criterio and control_npm and control_cobertura and cobertura)


# ---------------------------------------------------------------------------
# s) Limpieza y ejecución
# ---------------------------------------------------------------------------
def recursos_previos(plazo):
    previos = []
    for orden in (["docker", "ps", "-a", "--format", "{{.Names}}"],
                  ["docker", "network", "ls", "--format", "{{.Name}}"],
                  ["docker", "volume", "ls", "--format", "{{.Name}}"]):
        previos += [n for n in ejecutar(orden, timeout=120, cwd=None, plazo=plazo).out.split()
                    if n.startswith(PROYECTO)]
    return previos


def limpiar(plazo):
    for nombre in CONTENEDORES:
        ejecutar(["docker", "rm", "-f", f"{PROYECTO}_{nombre}"], timeout=120, cwd=None, plazo=plazo)


def estado_git(plazo):
    r = ejecutar(["git", "status", "--short", "-uall"], timeout=60, cwd=RAIZ, plazo=plazo)
    return [linea.rstrip() for linea in r.out.splitlines() if linea.strip()] if r.rc == 0 else None


def seccion_s(plazo):
    p("=== s) limpieza")
    limpiar(plazo)
    restos = recursos_previos(plazo)
    pasa(not restos, f"s) ningun contenedor, red ni volumen con prefijo {PROYECTO} {restos if restos else ''}".strip())
    final = estado_git(plazo)
    if ESTADO_GIT_ARRANQUE is None or final is None:
        sinc("s) no se pudo comparar el estado de Git")
    else:
        pasa(final == ESTADO_GIT_ARRANQUE,
             "s) la auditoria no ha modificado el repo (git status igual al del arranque)")


def terminar(modo, parada=False):
    if parada:
        resultado = "NO OK (PARADA)"
    else:
        resultado = "NO OK (hay FALLA o SIN CONCLUSION)" if estado["falla"] or estado["sin_conclusion"] else "OK"
    p("RESULTADO GLOBAL: " + resultado)
    (SALIDA_DIR / f"auditoria_{modo}.txt").write_text("\n".join(lineas_salida) + "\n", encoding="utf-8",
                                                       newline="\n")
    return resultado == "OK"


def auditar(modo, seccion, plazo):
    """Ejecuta seccion(plazo) con el plazo principal y después la limpieza con
    su propio plazo, que se crea al empezar la limpieza. Devuelve el texto de
    la PARADA, o None. Sin red o con el plazo agotado no hay conclusión posible
    sobre lo que dependía de ellos: SIN CONCLUSION con el mensaje literal de la
    excepción, y la limpieza (seccion_s) se ejecuta igual. main la llama con
    seccion_pip o seccion_npm; la autoprueba, con el plazo agotado o con un
    goteo, para leer la línea que da este mismo código."""
    parada = None
    try:
        try:
            seccion(plazo)
        except (SinRed, PlazoAgotado) as e:
            sinc(f"{modo}: {e}")
    except Parada as e:
        parada = str(e)
        p(f"PARADA: {parada}")
    except Exception:  # noqa: BLE001 - error inesperado del propio test: se informa y se limpia
        parada = "error inesperado en el test"
        # La cabecera sola, para que el filtro la publique; la traza, con !r
        # y sangrada en otra línea que no se publica.
        p("ERROR INESPERADO:")
        p(f"   {traceback.format_exc()!r}")
    finally:
        # La limpieza no depende del plazo principal: si este se agotó, los
        # contenedores que quedaron se borran igual, con su propio plazo.
        limpieza = Plazo(PLAZO_LIMPIEZA)
        try:
            if parada is not None:
                limpiar(limpieza)
            else:
                seccion_s(limpieza)
        except PlazoAgotado as e:
            # Visible, nunca un traceback que se coma RESULTADO GLOBAL.
            sinc(f"s) limpieza: {e}")
    return parada


def main():
    global ESTADO_GIT_ARRANQUE, TEMPORAL
    argumentos = sys.argv[1:]
    if argumentos not in (["pip"], ["npm"], ["autoprueba"]):
        p("uso: python -I tests/security/auditar_dependencias.py pip | npm | autoprueba")
        return 2
    modo = argumentos[0]
    p("=== a) autoprueba del criterio, sin red ni Docker")
    control_criterio = autoprueba_criterio()
    autoprueba_ordenes()
    autoprueba_plazo()
    if modo == "autoprueba":
        return 0 if terminar(modo) else 1
    # El plazo principal empieza con la parte que usa Docker: todo lo que
    # sigue, salvo la limpieza, va dentro de él.
    plazo = Plazo(PLAZO)
    ESTADO_GIT_ARRANQUE = estado_git(plazo)
    if ejecutar(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=120, cwd=None, plazo=plazo).rc != 0:
        p("PARADA: docker info falla")
        return 0 if terminar(modo, parada=True) else 1
    previos = recursos_previos(plazo)
    if previos:
        p(f"PARADA: ya existen recursos con prefijo {PROYECTO}: {previos}")
        return 0 if terminar(modo, parada=True) else 1
    TEMPORAL = pathlib.Path(tempfile.mkdtemp(prefix="canario_auditoria_"))
    seccion = seccion_pip if modo == "pip" else seccion_npm
    try:
        parada = auditar(modo, functools.partial(seccion, control_criterio), plazo)
    finally:
        shutil.rmtree(TEMPORAL, ignore_errors=True)
    return 0 if terminar(modo, parada=parada is not None) else 1


if __name__ == "__main__":
    sys.exit(main())
