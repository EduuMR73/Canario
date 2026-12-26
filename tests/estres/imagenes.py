"""Construye UNA vez las imágenes que se miden y anota su identidad (I13). Se
ejecuta en el host, desde cualquier directorio, con Docker en marcha:

    python tests\\estres\\imagenes.py construir --destino <dir>
    python tests\\estres\\imagenes.py construir --destino <dir> --brazo --base <imagenes.json del candidato>
    python tests\\estres\\imagenes.py orden-vps --imagenes <imagenes.json> --nombres canario-*:latest

construir deja en <dir> un tar por nombre y, lo último, imagenes.json: sin ese
fichero la construcción no vale. Nunca sobrescribe nada: si el destino o alguno
de los nombres ya existe, PARADA, y los borra a mano quien los quiera rehacer.

--brazo construye el brazo de control: el app/ de e2bd349 (la versión de
producción) sobre la plataforma del candidato. Solo lleva propia la imagen de
la api, con sus tres nombres (api, broker y gestion); redis, postgres y caddy
son las del candidato, por digest.

orden-vps imprime una orden de bash que compara, en el VPS, las seis imágenes
con los digests del JSON. Solo vale el JSON del candidato, que es lo que se
despliega. Este script no se conecta a ningún sitio.

Un fallo es siempre PARADA con su motivo y código 1. Solo biblioteca estándar.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import traceback

_RAIZ_REPO = pathlib.Path(__file__).resolve().parent.parent.parent


def _cargar(nombre, relativa):
    """Carga un fichero del repo por su ruta y con nombre propio (F7): hay dos
    lanzar.py, y con un import normal el segundo sería el primero otra vez.
    Mismo patrón que modos_montaje en tests/funcionales/lanzar.py: si la ruta es
    un enlace o no es un fichero normal, se para, porque se ejecutaría código de
    otro sitio."""
    ruta = _RAIZ_REPO / relativa
    try:
        modo = os.lstat(ruta).st_mode
    except OSError:
        modo = 0
    if not stat.S_ISREG(modo):
        raise SystemExit(f"PARADA: {relativa} no existe o no es un fichero normal")
    espec = importlib.util.spec_from_file_location(nombre, ruta)
    modulo = importlib.util.module_from_spec(espec)
    espec.loader.exec_module(modulo)
    return modulo


# Las piezas que ya existen se usan, no se copian (D1): las guardas de git del
# lanzador de estrés, el hash de app/ de las pruebas de producción y el digest
# de configuración de los escaneos. Importarlos no toca Docker ni lee argumentos.
ESTRES = _cargar("canario_estres_lanzar", "tests/estres/lanzar.py")
PRODUCCION = _cargar("canario_produccion_lanzar", "tests/produccion/lanzar.py")
ESCANEOS = _cargar("canario_escaneos", "tests/security/verificar_escaneos.py")

# Una sola clase de PARADA, la del lanzador de estrés.
Parada = ESTRES.Parada

# Proyecto de compose de las imágenes de medida. Compose etiqueta con él lo que
# construye, y "down --rmi local" borra por esa etiqueta: con "canario", las
# limpiezas de canario_estres y canario_escaneos no las tocan (§4.4).
PROYECTO = "canario"
PREFIJO_NOMBRE = "canario_q13-"
SERVICIOS = ("redis", "postgres", "api", "broker", "gestion", "caddy")
CONSTRUIDOS = ("redis", "postgres", "api", "caddy")
CONSTRUIDOS_BRAZO = ("api",)
# Los tres servicios que comparten imagen: mismo build, distinto entrypoint.
NOMBRES_API = ("api", "broker", "gestion")
COMPARTIDOS = ("redis", "postgres", "caddy")

# Los dos literales del brazo salen de los mismos blobs de e2bd349: el árbol de
# git de app/ y el HASH_APP de /srv/app dentro de la imagen.
ARBOL_APP_BRAZO = "0c3188380bfb29f2eb37fde2663e97aeec4c30d6"
HASH_APP_BRAZO = "35 aceff36b0911fdc356321d58876e47cf8af4f6b4bd9580c375b2050c21a3f3dd"
# Los ficheros de app/, los mismos en el candidato y en el brazo. Si app/ gana o
# pierde uno, construir da PARADA y hay que actualizar este literal a mano.
FICHEROS_APP = 35
FICHEROS_BRAZO = ("app/limitador.py", "app/personal.py", "app/principal.py", "app/rutas_personal.py")

# Lo que entra en las imágenes sin pasar por una lista de ficheros (S1): app/ y
# requirements.txt en la api, proxy/ entero y spa/src/ en caddy.
CONTEXTOS = ("app", "requirements.txt", "proxy", "spa/src")
# Todo lo versionado que decide el contenido de las imágenes: el compose, los
# Dockerfile y sus contextos enteros. Aparte de CONTEXTOS, que es para los
# ignorados: con spa/ entero ahí, un node_modules local daría PARADA sin motivo.
# Un contexto nuevo en el compose hay que añadirlo aquí: nada avisa si falta.
RUTAS_BUILD = ("docker-compose.yml", "Dockerfile", ".dockerignore", "requirements.txt", "app", "db", "redis_imagen",
               "proxy", "spa")
# Fichero normal, sin y con permiso de ejecución. Un enlace o un submódulo no
# tienen en disco los bytes de un blob que se pueda comparar.
MODOS_FICHERO = (b"100644", b"100755")

PATRON_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
PATRON_SHA256 = re.compile(r"[0-9a-f]{64}")
PATRON_HASH_APP = re.compile(r"(0|[1-9][0-9]*) [0-9a-f]{64}")
# El patrón de nombres acaba dentro de una orden de bash con sudo: solo los
# caracteres de un nombre de imagen, y un único * que se cambia por el servicio.
PATRON_NOMBRES = re.compile(r"[a-z0-9][a-z0-9._-]{0,60}-\*:[A-Za-z0-9_][A-Za-z0-9_.-]{0,60}")
# Lo que BuildKit escribe en history por el COPY de app/ del Dockerfile.
PATRON_COPY_APP = re.compile(r"COPY app/ /srv/app/( # buildkit)?")

NOMBRE_JSON = "imagenes.json"
NOMBRE_OVERRIDE = "compose.imagenes.yaml"
CLAVES_JSON = {"brazo", "commit", "commit_base", "hash_app", "servicios"}
CLAVES_SERVICIO = {"nombre", "digest", "id", "sha256_tar"}

PLAZO_CORTO_S = 120
PLAZO_SAVE_S = 900
PLAZO_BUILD_S = 3600

# Control del hash en cada ejecución: copia /srv/app a un tmpfs, la hashea,
# añade un byte a principal.py y la vuelve a hashear. Recibe SCRIPT_HASH_APP como
# argumento: así es el mismo script y no una copia.
GUION_ALTERAR = """import shutil
import subprocess
import sys

shutil.copytree("/srv/app", "/tmp/app")


def resumen():
    subprocess.run([sys.executable, "-I", "-B", "-c", sys.argv[1], "/tmp/app"], check=True, timeout=60)


resumen()
with open("/tmp/app/principal.py", "ab") as fichero:
    fichero.write(b"#")
resumen()
"""


def p(texto=""):
    # Propia y solo a la consola: la del lanzador acumula líneas para
    # verificacion_estres.txt, que es la salida de otra prueba.
    print(texto, flush=True)


@contextlib.contextmanager
def fallos_como_parada(que):
    """Convierte en la PARADA del lanzador la Parada de las pruebas de
    producción (es otra clase) y los fallos de proceso y de fichero. Del plazo
    agotado no se cita la orden entera, solo qué se estaba haciendo."""
    try:
        yield
    except PRODUCCION.Parada as e:
        raise Parada(str(e)) from None
    except subprocess.TimeoutExpired:
        raise Parada(f"{que}: no responde en el plazo") from None
    except (OSError, subprocess.SubprocessError) as e:
        raise Parada(f"{que}: {type(e).__name__}: {e}") from None


def orden(args, que, plazo=PLAZO_CORTO_S):
    """La salida de una orden (lista de argumentos y plazo), o PARADA."""
    with fallos_como_parada(que):
        r = ESTRES.ejecutar(args, timeout=plazo)
    if r.rc != 0:
        raise Parada(f"{que} falla (codigo {r.rc}): {r.err.strip()[-300:]!r}")
    return r.out


def git(*args):
    return orden(["git", "-C", str(ESTRES.RAIZ), *args], f"git {args[0]}")


def sha256_fichero(ruta):
    with fallos_como_parada(f"leer {ruta.name}"), open(ruta, "rb") as fichero:
        return hashlib.file_digest(fichero, "sha256").hexdigest()


# --- destino -----------------------------------------------------------------
def zonas_prohibidas():
    """(motivo, ruta) de donde no puede ir el destino: en el repo ensuciaría el
    árbol, %TEMP% se borra solo (así se perdió la evidencia del 04/12) y una
    carpeta sincronizada subiría las imágenes a un tercero."""
    zonas = [("el repo", ESTRES.RAIZ), ("%TEMP%", pathlib.Path(tempfile.gettempdir()))]
    zonas += [(f"%{variable}%", pathlib.Path(os.environ[variable]))
              for variable in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial") if os.environ.get(variable)]
    return zonas


def motivo_destino(destino, zonas):
    """Motivo de PARADA del destino, o None. Las rutas se resuelven antes de
    comparar (motivo_zona): un enlace o un nombre corto de Windows no esconde la
    zona."""
    if os.path.lexists(destino):
        return f"el destino {destino} ya existe: nunca se sobrescribe"
    return motivo_zona(destino, zonas)


def motivo_zona(destino, zonas):
    """La parte de motivo_destino que no depende de si ya existe: la usa también
    --evidencia de lanzar.py, cuya carpeta sirve para varias pruebas."""
    real = destino.resolve()
    for nombre, zona in zonas:
        if real.is_relative_to(zona.resolve()):
            return f"el destino {destino} esta en {nombre}"
    return None


# --- git: que lo construido salga solo del commit ------------------------------
def ignorados_que_entran(rutas):
    """Las rutas ignoradas por git que entrarían en alguna imagen. Lo que Python
    genera solo se exime en app/ y en ningún otro sitio: es el único contexto
    cuyo .dockerignore lo excluye. Pura."""
    en_app = [ruta for ruta in rutas if ruta.startswith("app/")]
    return ESTRES.ignorados_que_entran(en_app) + [ruta for ruta in rutas if not ruta.startswith("app/")]


def comprobar_disco():
    """Que los bytes en disco de RUTAS_BUILD son los de sus blobs en HEAD, o
    PARADA. Docker copia el disco, no el commit, y git status sale vacío con un
    fichero en CRLF ya añadido al índice, porque git lo normaliza al comparar."""
    with fallos_como_parada("git ls-tree de HEAD"):
        codigo, salida = PRODUCCION.git_bytes("ls-tree", "-r", "-z", "HEAD", "--", *RUTAS_BUILD)
    if codigo != 0:
        raise Parada(f"git ls-tree de HEAD falla (codigo {codigo})")
    blobs = {}
    for registro in salida.split(b"\0"):
        if not registro:
            continue
        datos, _, ruta = registro.partition(b"\t")
        modo, _, blob = datos.split(b" ")
        nombre = os.fsdecode(ruta)
        if modo not in MODOS_FICHERO:
            raise Parada(f"{nombre!r} no es un fichero normal en HEAD (modo {modo.decode()})")
        # --stdin-paths lee una ruta por línea: esta se leería como dos.
        if b"\n" in ruta:
            raise Parada(f"{nombre!r} tiene un salto de linea en la ruta")
        en_disco = ESTRES.RAIZ / nombre
        if en_disco.is_symlink() or not en_disco.is_file():
            raise Parada(f"{nombre!r} esta en HEAD y en disco falta o no es un fichero normal")
        blobs[ruta] = blob
    # Ruta a ruta: con una carpeta renombrada también en el compose, el build
    # funcionaría y esa carpeta dejaría de compararse sin aviso. También cubre
    # la lista vacía, que pasaría sin haber comparado nada.
    nombres = [os.fsdecode(ruta) for ruta in blobs]
    faltan = [r for r in RUTAS_BUILD if not any(n == r or n.startswith(f"{r}/") for n in nombres)]
    if faltan:
        raise Parada(f"HEAD no tiene ningun fichero en {faltan}: no hay nada que comparar ahi")
    # --no-filters: sin él, git normaliza el CRLF antes de hashear y la
    # comparación daría igual justo en el caso que se busca.
    with fallos_como_parada("git hash-object"):
        codigo, salida = PRODUCCION.git_bytes("hash-object", "--no-filters", "--stdin-paths",
                                              entrada=b"".join(ruta + b"\n" for ruta in blobs))
    if codigo != 0:
        raise Parada(f"git hash-object falla (codigo {codigo})")
    hashes = salida.split()
    if len(hashes) != len(blobs):
        raise Parada(f"git hash-object da {len(hashes)} hashes para {len(blobs)} rutas")
    distintas = [os.fsdecode(ruta) for (ruta, blob), leido in zip(blobs.items(), hashes, strict=True) if leido != blob]
    if distintas:
        raise Parada(f"los bytes en disco no son los de HEAD en {distintas[:10]}: la imagen no saldria del commit")


def comprobar_origen():
    """El commit HEAD, con las guardas de git del lanzador, la de S1 y la de los
    bytes en disco; si lo que se construye no es exactamente ese commit, PARADA."""
    head = ESTRES.head_repo()
    motivo = ESTRES.motivo_origen_git(head, ESTRES.estado_git(), ESTRES.ignorados_git(), ESTRES.etiquetas_git())
    if motivo is not None:
        raise Parada(motivo)
    # S1: git status no enseña los ignorados, y proxy/Dockerfile copia enteros
    # estatico/ y src/ de la SPA sin .dockerignore: una clave olvidada ahí
    # acabaría dentro de la imagen, y servida.
    salida = git("ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--", *CONTEXTOS)
    entran = ignorados_que_entran([ruta for ruta in salida.split("\0") if ruta])
    if entran:
        raise Parada(f"hay ficheros ignorados por git en lo que copian las imagenes: {', '.join(entran[:10])}")
    # La última: así cada caso que ya ven las otras guardas conserva su motivo.
    comprobar_disco()
    return head


def rutas_cambiadas(desde, hasta):
    """Las rutas que cambian entre dos commits. --no-renames: un fichero movido
    sale por su ruta vieja y por la nueva, y no solo por la nueva."""
    salida = git("diff", "--name-only", "--no-renames", "-z", desde, hasta, "--")
    return sorted(ruta for ruta in salida.split("\0") if ruta)


def comprobar_antepasado(desde, hasta):
    """PARADA si `desde` no es `hasta` ni un antepasado suyo. El código 1 es la
    respuesta "no"; cualquier otro, que git no ha podido contestar."""
    with fallos_como_parada("git merge-base"):
        r = ESTRES.ejecutar(["git", "-C", str(ESTRES.RAIZ), "merge-base", "--is-ancestor", desde, hasta],
                            timeout=PLAZO_CORTO_S)
    if r.rc == 1:
        raise Parada(f"el commit {desde} no es {hasta} ni un antepasado suyo")
    if r.rc != 0:
        raise Parada(f"git merge-base falla (codigo {r.rc}): {r.err.strip()[-300:]!r}")


def comprobar_commit_json(commit, head):
    """La regla del commit (§4.3.1): las imágenes de `commit` valen para medir o
    escanear en `head` si es el mismo commit o si desde él solo cambia docs/ (la
    congelación y las erratas). Aquí y no en el lanzador porque la usan los dos,
    el lanzador y los escaneos."""
    comprobar_antepasado(commit, head)
    fuera = [ruta for ruta in rutas_cambiadas(commit, head) if not ruta.startswith("docs/")]
    if fuera:
        raise Parada(f"entre el commit del JSON de imagenes y HEAD cambia algo fuera de docs/: {fuera[:10]}")


def comprobar_brazo(commit_base):
    """Que HEAD es el commit B del brazo (§2.2): app/ de e2bd349 y nada más
    distinto del commit que midió el candidato, salvo docs/."""
    arbol = git("rev-parse", "HEAD:app").strip()
    if arbol != ARBOL_APP_BRAZO:
        raise Parada(f"brazo: HEAD:app es {arbol} y no el de e2bd349 ({ARBOL_APP_BRAZO})")
    if git("rev-parse", "HEAD:tests").strip() != git("rev-parse", "HEAD^:tests").strip():
        raise Parada("brazo: HEAD:tests no es el de HEAD^: el brazo se mediria con otro lanzador")
    cambiadas = rutas_cambiadas("HEAD^", "HEAD")
    if cambiadas != list(FICHEROS_BRAZO):
        raise Parada(f"brazo: entre HEAD^ y HEAD no cambian exactamente los cuatro ficheros de app/: {cambiadas[:10]}")
    fuera = [ruta for ruta in rutas_cambiadas(commit_base, "HEAD^") if not ruta.startswith("docs/")]
    if fuera:
        raise Parada(f"brazo: entre el commit del candidato y HEAD^ cambia algo fuera de docs/: {fuera[:10]}")


# --- identidad de las imágenes ---------------------------------------------------
def motivo_digests(anotados, leidos):
    """Motivo de PARADA si los seis digests leídos no son los anotados, o None.
    Pura: dos diccionarios servicio -> digest de configuración."""
    for texto, digests in (("anotados", anotados), ("leidos", leidos)):
        faltan = [s for s in SERVICIOS if s not in digests]
        sobran = sorted(set(digests) - set(SERVICIOS))
        if faltan or sobran:
            return f"digests {texto}: faltan {faltan} y sobran {sobran}"
        malos = [s for s in SERVICIOS if not isinstance(digests[s], str) or not PATRON_DIGEST.fullmatch(digests[s])]
        if malos:
            return f"digests {texto}: mal formados en {malos}"
        if len({digests[s] for s in NOMBRES_API}) != 1:
            return f"digests {texto}: api, broker y gestion no son la misma imagen"
    distintos = [s for s in SERVICIOS if anotados[s] != leidos[s]]
    return f"digests distintos de los anotados en {distintos}" if distintos else None


def digest_de_tar(ruta):
    digest = ESCANEOS.id_config_tar(ruta)
    if digest is None:
        raise Parada(f"{ruta.name}: no se puede leer el digest de configuracion")
    return digest


def config_de_tar(ruta):
    """La configuración (JSON) de la imagen de un tar de docker save. Se
    comprueba que su contenido da el digest que la nombra: history y diff_ids
    solo valen si son los de esa imagen."""
    digest = digest_de_tar(ruta)
    hexadecimal = digest.removeprefix("sha256:")
    with fallos_como_parada(f"leer la configuracion de {ruta.name}"):
        try:
            with tarfile.open(ruta) as archivo:
                nombres = {f"blobs/sha256/{hexadecimal}", f"{hexadecimal}.json"} & set(archivo.getnames())
                contenido = archivo.extractfile(nombres.pop()).read()
            if hashlib.sha256(contenido).hexdigest() != hexadecimal:
                raise Parada(f"{ruta.name}: la configuracion no da su digest")
            return json.loads(contenido)
        except (KeyError, AttributeError, ValueError, tarfile.TarError) as e:
            raise Parada(f"{ruta.name}: configuracion ilegible ({type(e).__name__})") from None


def capas_antes_de_app(config):
    """(diff_ids anteriores a COPY app/, None) o (None, motivo). Pura. Solo las
    entradas de history sin empty_layer tienen capa, y tiene que haber tantas
    como diff_ids: si no, la cuenta no diría qué capa es cada una."""
    try:
        historia = [(str(e.get("created_by", "")), e.get("empty_layer") is True) for e in config["history"]]
        capas = config["rootfs"]["diff_ids"]
        validas = isinstance(capas, list) and all(isinstance(c, str) and PATRON_DIGEST.fullmatch(c) for c in capas)
    except (KeyError, TypeError, AttributeError):
        return None, "la configuracion no tiene history y rootfs.diff_ids legibles"
    con_capa = [texto for texto, vacia in historia if not vacia]
    if not validas or len(con_capa) != len(capas):
        return None, "history y rootfs.diff_ids no cuadran"
    # Se busca en TODAS las entradas, también en las vacías: tiene que ser la
    # única, y además con capa.
    copias = [vacia for texto, vacia in historia if PATRON_COPY_APP.fullmatch(texto)]
    if copias != [False]:
        return None, f"no hay exactamente una entrada COPY app/ /srv/app/ con capa (hay {len(copias)})"
    posicion = next(i for i, texto in enumerate(con_capa) if PATRON_COPY_APP.fullmatch(texto))
    if posicion == 0:
        return None, "no hay ninguna capa antes de COPY app/: no habria nada que comparar"
    return capas[:posicion], None


def motivo_capas(config_base, config_brazo):
    """Motivo de PARADA si las dos api no comparten, en número y orden, las
    capas anteriores a COPY app/, o None. Docker no garantiza que coincidan (lo
    da la caché de BuildKit): por eso se comprueba en vez de suponerlo. Pura."""
    leidas = []
    for texto, config in (("candidato", config_base), ("brazo", config_brazo)):
        capas, motivo = capas_antes_de_app(config)
        if motivo is not None:
            return f"capas de la api del {texto}: {motivo}"
        leidas.append(capas)
    if leidas[0] != leidas[1]:
        return (f"las capas anteriores a COPY app/ no son las mismas en las dos api ({len(leidas[0])} y "
                f"{len(leidas[1])}): hay que reconstruir LAS DOS")
    return None


def motivo_hash_app(control, imagen, head, copias, brazo):
    """Motivo de PARADA si el app/ de dentro de la imagen no es el del commit, o
    None. Pura: las líneas del script de hash con --control, sobre /srv/app,
    sobre los blobs de HEAD y sobre la copia (intacta y con un byte de más)."""
    if control != f"CONTROL_HASH_APP {PRODUCCION.CONTROL_HASH_APP}":
        return "HASH_APP: el control del script no da su literal dentro de la imagen"
    # Antes que la comparación: si el script no distingue un byte, que los
    # hashes coincidan no demuestra nada.
    if len(copias) != 2 or copias[0] != imagen:
        return "HASH_APP: la copia intacta de /srv/app no da el hash de la imagen: el control no vale"
    alterada = PRODUCCION.PATRON_LINEA_HASH_APP.fullmatch(copias[1])
    if alterada is None or int(alterada.group(1)) != FICHEROS_APP or copias[1] == imagen:
        return f"HASH_APP: un byte de mas en principal.py no da {FICHEROS_APP} ficheros y otro hash"
    if PRODUCCION.PATRON_LINEA_HASH_APP.fullmatch(imagen) is None:
        return "HASH_APP: la linea de la imagen esta fuera de formato"
    if imagen != head:
        return f"HASH_APP: /srv/app ({imagen}) no es el app/ de HEAD ({head})"
    es_brazo = imagen == f"HASH_APP {HASH_APP_BRAZO}"
    if brazo and not es_brazo:
        return "HASH_APP: con --brazo, /srv/app no es el de e2bd349"
    if es_brazo and not brazo:
        return "HASH_APP: /srv/app es el de e2bd349 y falta --brazo"
    return None


def python_en_imagen(identificador, *argumentos, tmpfs=False):
    """python dentro de un contenedor efímero de la imagen. Sin red, sin
    capacidades, sin escalada y de solo lectura: solo tiene que leer /srv/app.
    Con las etiquetas de compose vacías: heredaría las de la imagen y Compose lo
    tomaría por un contenedor suyo. --pull never: si la imagen falta, se ve, en
    vez de descargar otra."""
    montaje = ["--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m"] if tmpfs else []
    return orden(["docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL",
                  "--security-opt", "no-new-privileges", *ESTRES.SIN_ETIQUETAS_COMPOSE, *montaje, "--entrypoint",
                  "python", identificador, "-I", "-B", "-c", *argumentos],
                 "python en un contenedor de la imagen de la api")


def comprobar_hash_app(identificador, brazo):
    """El HASH_APP ("<n> <hex>") de la imagen de la api, comprobado (§3)."""
    guion = PRODUCCION.SCRIPT_HASH_APP
    control = python_en_imagen(identificador, guion, "--control").strip()
    imagen = python_en_imagen(identificador, guion, "/srv/app").strip()
    copias = python_en_imagen(identificador, GUION_ALTERAR, guion, tmpfs=True).split("\n")
    with fallos_como_parada("HASH_APP de HEAD"):
        head = PRODUCCION.hash_app_de_head()
    motivo = motivo_hash_app(control, imagen, head, [linea.strip() for linea in copias if linea.strip()], brazo)
    if motivo is not None:
        raise Parada(motivo)
    return imagen.removeprefix("HASH_APP ")


# --- imagenes.json -----------------------------------------------------------------
def motivo_json(datos):
    """Motivo de PARADA si el contenido no tiene la forma exacta, o None. Pura."""
    if not isinstance(datos, dict) or set(datos) != CLAVES_JSON:
        return "claves distintas de las esperadas"
    if not isinstance(datos["brazo"], bool):
        return "brazo no es true o false"
    commits = [datos["commit"], *([datos["commit_base"]] if datos["brazo"] else [])]
    if not all(isinstance(c, str) and ESTRES.PATRON_HEAD.fullmatch(c) for c in commits):
        return "commit mal formado"
    if not datos["brazo"] and datos["commit_base"] is not None:
        return "commit_base solo va en el JSON del brazo"
    if not isinstance(datos["hash_app"], str) or not PATRON_HASH_APP.fullmatch(datos["hash_app"]):
        return "hash_app mal formado"
    if (datos["hash_app"] == HASH_APP_BRAZO) is not datos["brazo"]:
        return "hash_app no corresponde a lo que dice brazo"
    servicios = datos["servicios"]
    if not isinstance(servicios, dict) or not all(isinstance(s, dict) and set(s) == CLAVES_SERVICIO
                                                  for s in servicios.values()):
        return "servicios mal formado"
    digests = {nombre: s["digest"] for nombre, s in servicios.items()}
    motivo = motivo_digests(digests, digests)
    if motivo is not None:
        return motivo
    for nombre, s in servicios.items():
        if not (isinstance(s["id"], str) and PATRON_DIGEST.fullmatch(s["id"])
                and isinstance(s["sha256_tar"], str) and PATRON_SHA256.fullmatch(s["sha256_tar"])
                and isinstance(s["nombre"], str)
                and re.fullmatch(re.escape(PREFIJO_NOMBRE + nombre) + r":[0-9a-f]{12}", s["nombre"])):
            return f"nombre, id o sha256_tar mal formados en {nombre}"
    return None


def leer_json(ruta):
    """(contenido comprobado, SHA-256) de un imagenes.json. Los dos salen de los
    mismos bytes: el SHA-256 es el que va en la congelación (F1)."""
    with fallos_como_parada("leer el JSON de imagenes"):
        contenido = ruta.read_bytes()
    try:
        datos = json.loads(contenido.decode("utf-8"))
    except ValueError:
        raise Parada("el JSON de imagenes no se puede leer: esa construccion no vale") from None
    motivo = motivo_json(datos)
    if motivo is not None:
        raise Parada(f"el JSON de imagenes no vale: {motivo}")
    return datos, hashlib.sha256(contenido).hexdigest()


def comprobar_base(ruta):
    """El JSON del candidato, con sus seis tar comprobados y las tres imágenes
    que comparte con el brazo todavía en Docker. El brazo se compara con esos
    tar: uno cambiado daría un control de otra cosa."""
    base, resumen = leer_json(ruta)
    if base["brazo"]:
        raise Parada("--base es el JSON de un brazo y tiene que ser el del candidato")
    leidos = {}
    for servicio in SERVICIOS:
        tar = ruta.parent / f"{servicio}.tar"
        if sha256_fichero(tar) != base["servicios"][servicio]["sha256_tar"]:
            raise Parada(f"base: {tar.name} no tiene el SHA-256 anotado")
        leidos[servicio] = digest_de_tar(tar)
    motivo = motivo_digests({s: base["servicios"][s]["digest"] for s in SERVICIOS}, leidos)
    if motivo is not None:
        raise Parada(f"base: {motivo}")
    for servicio in COMPARTIDOS:
        anotado = base["servicios"][servicio]
        if id_imagen(anotado["nombre"]) != anotado["id"]:
            raise Parada(f"base: {anotado['nombre']} ya no es la imagen anotada")
    p(f"PASA  base: seis tar y tres imagenes como en su JSON (SHA-256 {resumen})")
    return base


# --- construir ----------------------------------------------------------------------
def id_imagen(nombre):
    ident = orden(["docker", "image", "inspect", "--format", "{{.Id}}", nombre], f"docker image inspect de {nombre}")
    if not PATRON_DIGEST.fullmatch(ident.strip()):
        raise Parada(f"docker image inspect de {nombre} no da un .Id")
    return ident.strip()


def comprobar_nombres_libres(nombres):
    # Con la lista entera y no con un inspect de cada nombre: ese inspect
    # también falla con Docker parado, y parecería que el nombre está libre.
    existentes = set(orden(["docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}"],
                           "docker image ls").split())
    ocupados = [nombre for nombre in nombres if nombre in existentes]
    if ocupados:
        raise Parada(f"ya existen {ocupados}: nunca se sobrescriben. Para reconstruir, borrelos a mano")


def texto_override(nombres):
    """El override de compose: solo el nombre de cada imagen que se construye.
    Con nombre propio no se pisa canario-*:latest."""
    lineas = ["services:"]
    for servicio, nombre in nombres.items():
        lineas += [f"  {servicio}:", f"    image: {nombre}"]
    return "\n".join(lineas) + "\n"


def escribir_nuevo(ruta, texto):
    """Escribe un fichero que no existe (modo x: nunca sobrescribe)."""
    with fallos_como_parada(f"escribir {ruta.name}"), open(ruta, "x", encoding="utf-8", newline="\n") as fichero:
        fichero.write(texto)


def construir_imagenes(destino, nombres, construidos):
    """build de los servicios pedidos y los otros dos nombres de la api."""
    override = destino / NOMBRE_OVERRIDE
    escribir_nuevo(override, texto_override({s: nombres[s] for s in construidos}))
    p(f"=== build de {', '.join(construidos)}")
    orden(["docker", "compose", "-p", PROYECTO, "-f", str(ESTRES.RAIZ / "docker-compose.yml"), "-f", str(override),
           "build", *construidos], "docker compose build", PLAZO_BUILD_S)
    for servicio in NOMBRES_API[1:]:
        orden(["docker", "tag", nombres["api"], nombres[servicio]], f"docker tag de {servicio}")


def exportar(destino, nombres):
    """Un tar por nombre y lo que se anota de cada uno. Los tres nombres de la
    api tienen que ser la misma imagen."""
    servicios = {}
    for servicio, nombre in nombres.items():
        tar = destino / f"{servicio}.tar"
        orden(["docker", "save", "-o", str(tar), nombre], f"docker save de {nombre}", PLAZO_SAVE_S)
        servicios[servicio] = {"nombre": nombre, "digest": digest_de_tar(tar), "id": id_imagen(nombre),
                               "sha256_tar": sha256_fichero(tar)}
    if len({servicios[s]["digest"] for s in NOMBRES_API}) != 1:
        raise Parada("api, broker y gestion no tienen el mismo digest de configuracion")
    return servicios


def construir(destino, base_ruta=None):
    """Construye el candidato o, con base_ruta, el brazo. imagenes.json se
    escribe lo último: cualquier PARADA anterior lo deja sin escribir."""
    brazo = base_ruta is not None
    with fallos_como_parada("comprobar el destino"):
        motivo = motivo_destino(destino, zonas_prohibidas())
    if motivo is not None:
        raise Parada(motivo)
    head = comprobar_origen()
    p(f"=== commit: {head}")
    base = None
    if brazo:
        base = comprobar_base(base_ruta)
        comprobar_brazo(base["commit"])
        p("PASA  brazo: app/ de e2bd349 y nada mas distinto del candidato, salvo docs/")
    propios = NOMBRES_API if brazo else SERVICIOS
    nombres = {servicio: f"{PREFIJO_NOMBRE}{servicio}:{head[:12]}" for servicio in propios}
    comprobar_nombres_libres(nombres.values())
    # Sin exist_ok: si alguien lo crea entre la comprobación y aquí, falla.
    with fallos_como_parada("crear el destino"):
        destino.mkdir()
    completa = False
    try:
        datos, resumen = construir_y_anotar(destino, nombres, head, base_ruta, base)
        completa = True
    finally:
        # Solo cuando ya se ha creado algo, y con sus nombres exactos: así no se
        # borran por error las imágenes de otra construcción que sí vale.
        if not completa:
            p(f"   Construccion sin completar: no vale. Antes de repetirla se borran a mano {destino} y los nombres "
              f"que existan de {', '.join(nombres.values())}")
    imprimir_identidad(datos, resumen)


def construir_y_anotar(destino, nombres, head, base_ruta, base):
    """Lo que ya escribe en Docker y en el destino. Devuelve (datos, SHA-256) del
    imagenes.json."""
    brazo = base is not None
    construir_imagenes(destino, nombres, CONSTRUIDOS_BRAZO if brazo else CONSTRUIDOS)
    servicios = exportar(destino, nombres)
    if brazo:
        servicios.update({s: base["servicios"][s] for s in COMPARTIDOS})
    hash_app = comprobar_hash_app(servicios["api"]["id"], brazo)
    p(f"PASA  /srv/app de la imagen es el app/ del commit ({hash_app})")
    if brazo:
        motivo = motivo_capas(config_de_tar(base_ruta.parent / "api.tar"), config_de_tar(destino / "api.tar"))
        if motivo is not None:
            raise Parada(motivo)
        p("PASA  las dos api tienen las mismas capas antes de COPY app/")

    # El commit y el árbol, otra vez: un cambio durante el build habría metido
    # en las imágenes algo que no es lo que dice el JSON.
    veredicto, texto = ESTRES.comparar_head(head, comprobar_origen())
    if veredicto != "PASA":
        raise Parada(texto)
    datos = {"brazo": brazo, "commit": head, "commit_base": base["commit"] if brazo else None, "hash_app": hash_app,
             "servicios": {s: servicios[s] for s in SERVICIOS}}
    motivo = motivo_json(datos)
    if motivo is not None:
        raise Parada(f"el JSON que se iba a escribir no vale: {motivo}")
    escribir_nuevo(destino / NOMBRE_JSON, json.dumps(datos, indent=2) + "\n")
    leidos, resumen = leer_json(destino / NOMBRE_JSON)
    if leidos != datos:
        raise Parada(f"{NOMBRE_JSON} no se lee como se escribio")
    return datos, resumen


def imprimir_identidad(datos, resumen):
    p(f"=== identidad de las seis imagenes ({'brazo' if datos['brazo'] else 'candidato'}, commit {datos['commit']})")
    for servicio in SERVICIOS:
        # Entre paréntesis: "api" seguido de un digest sin ellos es un falso
        # positivo de gitleaks cuando se publica la consola.
        p(f"   {servicio} ({datos['servicios'][servicio]['digest']})")
    p(f"   SHA-256 de {NOMBRE_JSON}: {resumen}")


# --- orden-vps ------------------------------------------------------------------------
# Lee el Config del manifest.json igual que id_config_tar: las mismas dos formas y
# exactamente una imagen. Sin comillas simples: va entre '...' en bash.
GUION_CONFIG = ('import json,re,sys; m=json.load(sys.stdin); '
                'c=re.fullmatch("blobs/sha256/([0-9a-f]{64})|([0-9a-f]{64})[.]json",str(m[0]["Config"])); '
                'print("sha256:"+(c[1] or c[2])) if len(m)==1 and c else sys.exit("Config no valido")')


def texto_orden_vps(digests, patron):
    """La orden de bash, en una sola línea (al pegar varias en la sesión SSH se
    cuelan caracteres de control). Compara la máquina, no la vista. Va en un
    subshell: su exit no cierra la sesión. pipefail: sin él, un docker save que
    falla quedaría tapado por la última orden de la tubería. Un nombre que no
    se puede leer sale ILEGIBLE en el diff. Pura."""
    if not PATRON_NOMBRES.fullmatch(patron):
        raise Parada("--nombres tiene que ser <prefijo>-*:<etiqueta>, con los caracteres de un nombre de imagen")
    motivo = motivo_digests(digests, digests)
    if motivo is not None:
        raise Parada(motivo)
    esperados = " ".join(f"'{patron.replace('*', s)} ({digests[s]})'" for s in SERVICIOS)
    return (f"( set -o pipefail; s=({esperados}); "
            "l=$(for x in \"${s[@]}\"; do n=${x%% *}; "
            f"h=$(sudo docker save \"$n\" | tar -xO manifest.json | python3 -I -B -c '{GUION_CONFIG}') || h=ILEGIBLE; "
            "echo \"$n ($h)\"; done); "
            "if diff <(printf '%s\\n' \"${s[@]}\") <(printf '%s\\n' \"$l\"); then echo 'IGUALES 6'; "
            "else echo 'DISTINTO'; exit 1; fi )")


def orden_vps(ruta, patron):
    datos, resumen = leer_json(ruta)
    # La orden certifica lo que se despliega, y el brazo no se despliega nunca:
    # con su JSON, un IGUALES 6 daría por buena la api de control.
    if datos["brazo"]:
        raise Parada("orden-vps: el JSON es el de un brazo y tiene que ser el del candidato")
    texto = texto_orden_vps({s: datos["servicios"][s]["digest"] for s in SERVICIOS}, patron)
    # F1: tiene que ser el SHA-256 de la congelación.
    imprimir_identidad(datos, resumen)
    p("=== orden para el VPS (bash, en la sesion ssh):")
    p(texto)


# --- entrada --------------------------------------------------------------------------
def leer_argumentos(argumentos):
    analizador = argparse.ArgumentParser(description="Imagenes de medida de Canario, construidas una vez")
    ordenes = analizador.add_subparsers(dest="orden", required=True)
    c = ordenes.add_parser("construir", help="construye, exporta y anota las seis imagenes")
    c.add_argument("--destino", required=True, type=pathlib.Path, help="carpeta nueva para los tar y imagenes.json")
    c.add_argument("--brazo", action="store_true", help="construye el brazo de control (app/ de e2bd349)")
    c.add_argument("--base", type=pathlib.Path, help="solo con --brazo: el imagenes.json del candidato")
    v = ordenes.add_parser("orden-vps", help="imprime la orden que compara las seis imagenes en el VPS")
    v.add_argument("--imagenes", required=True, type=pathlib.Path, help="el imagenes.json del candidato")
    v.add_argument("--nombres", required=True, help="patron de los nombres en el VPS, por ejemplo canario-*:latest")
    return analizador.parse_args(argumentos)


def main(argumentos=None):
    # Con la salida redirigida, Windows usa cp1252: un carácter que no tiene
    # (una ruta con ł) cambiaría la PARADA por un UnicodeEncodeError.
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    args = leer_argumentos(argumentos)
    try:
        if args.orden == "construir":
            if args.brazo != (args.base is not None):
                raise Parada("--brazo y --base van siempre juntos")
            construir(args.destino, args.base)
        else:
            orden_vps(args.imagenes, args.nombres)
    except Parada as e:
        p(f"PARADA: {e}")
    except KeyboardInterrupt:
        p("PARADA: interrumpido con Ctrl+C")
    except Exception:  # noqa: BLE001 - error inesperado del propio script: se informa y se sale con 1
        p("ERROR INESPERADO:\n" + traceback.format_exc())
    else:
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
