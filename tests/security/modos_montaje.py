"""C1: modos explícitos de lo que se monta en los contenedores.

Por qué existe. En el runner de GitHub las baterías corren en modo hostil
(umask 077 y el checkout sin permisos para grupo ni otros; lo hace
tests/security/ejecutar_ci.py), y lo que el anfitrión monta en un contenedor
lo lee otro uid (10001, 65534, pwuser...). Si el modo de cada fichero montado
dependiera de la umask o de quien hizo el checkout, una prueba podría pasar o
fallar por el entorno y no por el código. fijar_modos() fija el modo de cada
entrada de forma explícita y lo comprueba con stat, entrada a entrada.

Cada uno de los 18 ficheros que montan algo (las 16 baterías,
tests/funcionales/lanzar.py y la suborden ruff de ejecutar_ci.py) llama a
fijar_modos() justo antes de cada montaje, así que un fichero puede tener
varias llamadas (enmienda E del plan v8). tests/security/verificar_ci.py
compara en el AST cada llamada, en orden, con una tabla literal (TABLA_C1).
El módulo se carga con importlib desde la ruta del propio fichero que lo usa
(Path(__file__)), nunca desde el directorio actual.

Reglas:
- Directorios a 0o755. Ficheros a 0o644, salvo los que tienen el bit de
  ejecución del usuario, que quedan en 0o755: así db/init/01_roles.sh
  (100755 en git) conserva el modo que espera el entrypoint de PostgreSQL y
  git status no cambia.
- excluir solo admite la lista literal ("secrets",). Un directorio excluido no
  se abre ni se cambia: secrets/ sigue en 0o700 y solo se comprueba con stat
  que sus ficheros están en 0o644 (sin leerlos). datos/ de los funcionales ya
  no se excluye: no se pasa nunca a fijar_modos() (plan v8, decisión 3).
- Antes de cambiar nada se recorre el árbol entero y se para ante lo que C1
  no debe tocar: un enlace simbólico (chmod lo seguiría y cambiaría algo de
  fuera del árbol), un enlace duro (st_nlink > 1: el inodo es también de un
  fichero de fuera) y cualquier .git, como componente de la ruta o como
  entrada recorrida (C1 cambiaría los modos de un repositorio que no se monta;
  gitleaks escanea un espejo propio).
- Solo se cambia lo que es del propio proceso: un dueño distinto del uid
  efectivo es una PARADA antes del chmod, y un chmod denegado también. Así un
  fichero escrito por otro uid (el de un contenedor) no pasa en silencio.
- En POSIX, recorrer 0 entradas es una PARADA: una llamada que no comprueba
  nada no puede contar como C1 aplicado.
- En Windows (os.name == "nt") no se cambia nada: os.chmod solo toca el bit de
  solo lectura y Docker Desktop presenta los montajes con sus propios
  permisos. Se imprime una línea sangrada que lo dice y se devuelve 0.
  ejecutar_ci.py rechaza esa línea en el runner, así que C1 no se puede
  saltar sin que se vea. Límite declarado: C1 solo se prueba en el runner.
- Siempre imprime "   C1: <n> entradas comprobadas" (ejecutar_ci.py exige
  esa línea con n > 0 en la salida completa de cada batería).

Además, escribir_privado() escribe un fichero nuevo en 0o600 sin seguir
enlaces (datos.json de los funcionales, plan v8, decisión 3).
"""

import contextlib
import io
import json
import os
import pathlib
import stat
import sys
import tempfile

# La única lista de exclusiones permitida. verificar_ci.py comprueba en el AST
# de cada llamada que excluir sea exactamente esta tupla (o que no se pase).
EXCLUSIONES_PERMITIDAS = ("secrets",)
# Modo que deben tener los ficheros de un directorio "secrets" excluido: el
# que fija scripts/generar_secretos.py (MODO_FICHERO).
MODO_FICHERO_SECRETO = 0o644
# Los dos ficheros versionados de secrets/ no se montan nunca: se saltan (ni
# chmod ni comprobación de modo). Cualquier otro fichero de secrets/ es un
# secreto que compose monta y tiene que estar en 0o644.
VERSIONADOS_SECRETS = (".gitkeep", "README.md")
NOMBRE_GIT = ".git"
MODO_PRIVADO = 0o600


class ParadaModos(Exception):
    """C1 no se pudo aplicar o comprobar. El mensaje ya se imprimió como una
    línea PARADA, para que el filtro del CI la publique aunque la batería
    trate la excepción como un error inesperado."""


def p(texto=""):
    # Un salto de línea o un retorno de carro dentro de texto no puede crear
    # otra línea en el log: el filtro del CI publica línea a línea (K5c).
    texto = texto.replace("\r", "\\r").replace("\n", "\\n")
    print(texto, flush=True)


def _parada(texto):
    p(f"PARADA: {texto}")
    raise ParadaModos(texto)


# Puntos de sustitución de la autoprueba: el dueño ajeno y el chmod denegado
# se simulan sin root cambiando estas dos funciones, no el módulo os.
def _uid_efectivo():
    return os.geteuid()


def _cambiar_modo(ruta, modo):
    os.chmod(ruta, modo)


@contextlib.contextmanager
def _sustituido(nombre, valor):
    anterior = globals()[nombre]
    globals()[nombre] = valor
    try:
        yield
    finally:
        globals()[nombre] = anterior


def modo_objetivo(modo_actual, es_directorio, ficheros=0o644, directorios=0o755):
    """El modo que debe quedar en una entrada. Función pura, sin disco: la
    autoprueba la ejercita también en Windows."""
    if es_directorio:
        return directorios
    if modo_actual & stat.S_IXUSR:
        # Conserva el bit de ejecución (W2): un script montado sigue siendo
        # ejecutable para el uid del contenedor.
        return ficheros | 0o111
    return ficheros


def _comprobar(ruta, esperado):
    actual = stat.S_IMODE(os.lstat(ruta).st_mode)
    if actual != esperado:
        _parada(f"modo inesperado en {ruta}: {actual:04o}")


def _aplicar(ruta, es_directorio, ficheros, directorios):
    estado = os.lstat(ruta)
    # D14: solo se cambia lo que es de este proceso. Un fichero de otro uid
    # (por ejemplo, escrito por un contenedor) es una PARADA visible, no un
    # chmod que falla a medias o que cambia algo ajeno.
    if estado.st_uid != _uid_efectivo():
        _parada(f"dueño inesperado: {ruta}")
    objetivo = modo_objetivo(stat.S_IMODE(estado.st_mode), es_directorio, ficheros, directorios)
    try:
        _cambiar_modo(ruta, objetivo)
        denegado = False
    except PermissionError:
        denegado = True
    if denegado:
        _parada(f"chmod denegado en {ruta}")
    _comprobar(ruta, objetivo)


def _secretos_excluidos(directorio):
    """Solo stat de cada fichero del secrets/ excluido, nunca su contenido."""
    n = 0
    for entrada in sorted(os.scandir(directorio), key=lambda e: e.name):
        if entrada.is_symlink():
            _parada(f"enlace simbolico en {entrada.path}")
        if entrada.name in VERSIONADOS_SECRETS:
            continue
        if entrada.is_file(follow_symlinks=False):
            _comprobar(entrada.path, MODO_FICHERO_SECRETO)
            n += 1
    return n


def _sin_enlace_duro(ruta):
    # Un fichero con st_nlink > 1 comparte inodo con otro nombre, quizá fuera
    # del árbol: su chmod cambiaría también ese otro fichero.
    if os.lstat(ruta).st_nlink > 1:
        _parada(f"enlace duro en {ruta}")


def _error_recorrido(error):
    # os.walk se traga los errores por defecto: un directorio que no se puede
    # listar dejaría entradas sin comprobar en silencio.
    _parada(f"no se puede recorrer {error.filename}")


def _inventario(raiz, excluir):
    """Recorre un árbol SIN cambiar nada y para ante lo que C1 no debe tocar.
    Devuelve (entradas [(ruta, es_directorio)] en orden, directorios secrets
    excluidos). Separar el recorrido del chmod hace que una PARADA de
    estructura no deje el árbol cambiado a medias."""
    raiz = pathlib.Path(raiz)
    if NOMBRE_GIT in raiz.parts:
        _parada(f"C1 no recorre un .git: {raiz}")
    if raiz.is_symlink():
        _parada(f"enlace simbolico en {raiz}")
    if raiz.is_file():
        _sin_enlace_duro(raiz)
        return [(raiz, False)], []
    if not raiz.is_dir():
        _parada(f"no existe lo que se va a montar: {raiz}")
    if raiz.name in excluir:
        # Una raíz excluida se trata como un subdirectorio excluido: así una
        # batería puede pasar RAIZ / "secrets" sin cambiarle el modo.
        return [], [raiz]
    entradas, secretos = [(str(raiz), True)], []
    # topdown=True para podar los directorios excluidos antes de entrar.
    for actual, subdirectorios, nombres in os.walk(raiz, topdown=True, followlinks=False, onerror=_error_recorrido):
        quedan = []
        for nombre in sorted(subdirectorios):
            ruta = os.path.join(actual, nombre)
            if nombre == NOMBRE_GIT:
                _parada(f"C1 no recorre un .git: {ruta}")
            if os.path.islink(ruta):
                _parada(f"enlace simbolico en {ruta}")
            if nombre in excluir:
                secretos.append(ruta)
                continue
            quedan.append(nombre)
            entradas.append((ruta, True))
        subdirectorios[:] = quedan
        for nombre in sorted(nombres):
            ruta = os.path.join(actual, nombre)
            if nombre == NOMBRE_GIT:
                # Un fichero .git (worktree o submódulo) también apunta a un
                # repositorio que no se monta.
                _parada(f"C1 no recorre un .git: {ruta}")
            if os.path.islink(ruta):
                _parada(f"enlace simbolico en {ruta}")
            _sin_enlace_duro(ruta)
            entradas.append((ruta, False))
    return entradas, secretos


def validar_excluir(excluir):
    """Solo la lista literal o nada: abrir otro directorio protegido tiene que
    ser un cambio visible en este fichero, no un argumento de una batería."""
    excluir = tuple(excluir)
    if excluir not in ((), EXCLUSIONES_PERMITIDAS):
        _parada(f"excluir fuera de la lista literal: {excluir!r}")
    return excluir


def fijar_modos(raiz, ficheros=0o644, directorios=0o755, excluir=()):
    """Fija y comprueba los modos de uno o varios árboles que se van a montar.
    raiz: una ruta o una lista de rutas (directorios o ficheros sueltos).
    Devuelve el número de entradas comprobadas."""
    excluir = validar_excluir(excluir)
    if os.name == "nt":
        # Rama de Windows, declarada: no se toca nada (ver el docstring).
        # La línea literal, no una constante: el primer trozo de p() es literal (K5d).
        p("   C1: Windows, los modos los fija Docker Desktop (sin comprobar)")
        return 0
    raices = list(raiz) if isinstance(raiz, (list, tuple)) else [raiz]
    # Primero todos los recorridos, después todos los chmod.
    inventarios = [_inventario(una, excluir) for una in raices]
    n = 0
    for entradas, secretos in inventarios:
        for ruta, es_directorio in entradas:
            _aplicar(ruta, es_directorio, ficheros, directorios)
            n += 1
        for directorio in secretos:
            n += _secretos_excluidos(directorio)
    if n == 0:
        _parada("C1 no ha comprobado ninguna entrada")
    p(f"   C1: {n} entradas comprobadas")
    return n


def escribir_privado(ruta, texto):
    """Escribe un fichero NUEVO en 0o600 (plan v8, decisión 3).

    - Un enlace simbólico en la ruta es una PARADA: escribir a través de él
      dejaría el contenido (un token) en otro sitio.
    - O_EXCL: si el fichero ya existe, FileExistsError; nunca se reutiliza un
      fichero que pudo preparar otro. O_NOFOLLOW (donde existe) cierra además
      la carrera entre la comprobación y el open.
    - El modo 0o600 se pide en el propio open, sin un chmod después: no hay
      ningún momento en que el fichero sea legible por otros, sea cual sea la
      umask (0o600 & ~umask nunca añade permisos).
    En Windows no existe O_NOFOLLOW y el modo solo toca el bit de solo
    lectura; quedan la guarda del enlace y O_EXCL."""
    ruta = pathlib.Path(ruta)
    if ruta.is_symlink():
        _parada(f"enlace simbolico en {ruta}")
    banderas = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(ruta, banderas, MODO_PRIVADO)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as fichero:
        fichero.write(texto)


def _callado(funcion, *args, **kwargs):
    """Ejecuta funcion capturando lo que imprime. Devuelve (valor o la
    excepción ParadaModos, salida)."""
    salida = io.StringIO()
    with contextlib.redirect_stdout(salida):
        try:
            valor = funcion(*args, **kwargs)
        except ParadaModos as error:
            valor = error
    return valor, salida.getvalue()


def _modo(ruta):
    return stat.S_IMODE(os.lstat(ruta).st_mode)


def _autoprueba_escritor(temporal, caso, negativo, no_ejecutado):
    """Decisión 3: el escritor de datos.json. El control es la relectura del
    JSON literal; sin él, los negativos son SIN CONCLUSION."""
    literal = '{"identificador": "0123456789abcdef0123456789abcdef", "token_admin": null}'
    directorio = pathlib.Path(temporal) / "escritor"
    directorio.mkdir()
    ruta = directorio / "datos.json"
    if os.name == "nt":
        escribir_privado(ruta, literal)
        modo_ok = True
    else:
        # umask 022 simulada: la de un runner normal. El fichero tiene que
        # quedar en 0o600 igualmente.
        anterior = os.umask(0o022)
        try:
            escribir_privado(ruta, literal)
        finally:
            os.umask(anterior)
        modo_ok = _modo(ruta) == 0o600
    control = ruta.read_text(encoding="utf-8") == literal and json.loads(literal) == {
        "identificador": "0123456789abcdef0123456789abcdef", "token_admin": None}
    caso(control, "escritor: la relectura de datos.json es el JSON literal")
    if os.name == "nt":
        no_ejecutado("escritor: con umask 022 simulada queda en 0o600 (solo POSIX)")
    else:
        negativo(modo_ok, control, "escritor: con umask 022 simulada queda en 0o600")
    try:
        escribir_privado(ruta, "otro")
        existe = False
    except FileExistsError:
        existe = True
    negativo(existe and ruta.read_text(encoding="utf-8") == literal, control,
             "escritor: si el fichero ya existe, FileExistsError y no se toca")
    if os.name == "nt":
        no_ejecutado("escritor: un enlace simbolico en la ruta da PARADA (solo POSIX)")
        return
    destino = directorio / "destino.json"
    enlace = directorio / "enlace.json"
    os.symlink(destino, enlace)
    valor, salida = _callado(escribir_privado, enlace, literal)
    negativo(isinstance(valor, ParadaModos) and salida.splitlines() == [f"PARADA: enlace simbolico en {enlace}"]
             and not destino.exists(), control, "escritor: un enlace simbolico en la ruta da PARADA")


def autoprueba():
    """Casos de W2, W3, S2, S4, .git, enlace duro, dueño, chmod denegado y
    el escritor, con oráculos literales. Devuelve [(estado, texto)] con estado
    en PASA, FALLA, SIN CONCLUSION o NO EJECUTADO. Los casos que necesitan
    chmod real solo corren en POSIX: en Windows se declaran como no
    ejecutados, porque C1 no cambia nada ahí."""
    resultados = []

    def caso(cond, texto):
        resultados.append(("PASA" if cond else "FALLA", texto))

    def negativo(cond, control, texto):
        if not control:
            resultados.append(("SIN CONCLUSION", f"{texto}: el control positivo fallo"))
        else:
            caso(cond, texto)

    def no_ejecutado(texto):
        resultados.append(("NO EJECUTADO", texto))

    # Función pura (corre en cualquier plataforma).
    caso(modo_objetivo(0o755, False) == 0o755, "W2 puro: un fichero 0o755 sigue en 0o755")
    caso(modo_objetivo(0o600, False) == 0o644, "W2 puro: un fichero 0o600 pasa a 0o644")
    caso(modo_objetivo(0o700, True) == 0o755, "W2 puro: un directorio 0o700 pasa a 0o755")
    caso(modo_objetivo(0o700, False) == 0o755, "W2 puro: un fichero 0o700 (u+x) pasa a 0o755")

    # S2: excluir fuera de la lista literal da PARADA. Control: la lista
    # literal y la vacía se aceptan. "datos" ya no está en la lista.
    fuera, salida_fuera = _callado(validar_excluir, ("secrets", "app"))
    con_datos, salida_datos = _callado(validar_excluir, ("secrets", "datos"))
    literal, _ = _callado(validar_excluir, ("secrets",))
    vacia, _ = _callado(validar_excluir, ())
    control_s2 = literal == ("secrets",) and vacia == ()
    negativo(isinstance(fuera, ParadaModos)
             and salida_fuera.splitlines() == ["PARADA: excluir fuera de la lista literal: ('secrets', 'app')"],
             control_s2, "S2: excluir con una ruta fuera de la lista literal da PARADA")
    negativo(isinstance(con_datos, ParadaModos)
             and salida_datos.splitlines() == ["PARADA: excluir fuera de la lista literal: ('secrets', 'datos')"],
             control_s2, "S2: excluir con datos (ya fuera de la lista) da PARADA")

    with tempfile.TemporaryDirectory() as temporal:
        _autoprueba_escritor(temporal, caso, negativo, no_ejecutado)

    if os.name == "nt":
        valor, salida = _callado(fijar_modos, [])
        caso(valor == 0 and salida.splitlines() == ["   C1: Windows, los modos los fija Docker Desktop (sin comprobar)"],
             "rama de Windows: no cambia nada, devuelve 0 e imprime su linea")
        for texto in ("W2 real: 0o755 sigue en 0o755 y 0o600 pasa a 0o644",
                      "W3 real: 0 entradas en POSIX da PARADA",
                      "S4 real: secrets/ excluido no se abre y se comprueban sus ficheros",
                      "S4 real: .gitkeep y README.md de secrets/ se saltan",
                      ".git: un .git dentro del arbol da PARADA y no cambia nada",
                      ".git: un .git como componente de la ruta da PARADA",
                      ".git: un FICHERO .git dentro del arbol da PARADA y no cambia nada",
                      "enlace duro: un fichero con st_nlink 2 da PARADA y no cambia nada",
                      "D14: un dueno ajeno (simulado) da PARADA antes del chmod",
                      "D14: un chmod denegado (simulado) da PARADA"):
            no_ejecutado(f"{texto} (solo POSIX; se ejecuta en el runner)")
        return resultados

    with tempfile.TemporaryDirectory() as temporal:
        base = pathlib.Path(temporal) / "arbol"
        (base / "sub").mkdir(parents=True)
        ejecutable = base / "ejecutable.sh"
        normal = base / "sub" / "normal.txt"
        ejecutable.write_bytes(b"#!/bin/sh")
        normal.write_bytes(b"x")
        os.chmod(ejecutable, 0o755)
        os.chmod(normal, 0o600)
        os.chmod(base / "sub", 0o700)
        n, salida = _callado(fijar_modos, base)
        modos = {"ejecutable": _modo(ejecutable), "normal": _modo(normal), "sub": _modo(base / "sub")}
        control_w2 = (modos == {"ejecutable": 0o755, "normal": 0o644, "sub": 0o755} and n == 4
                      and salida.splitlines() == ["   C1: 4 entradas comprobadas"])
        caso(control_w2, "W2 real: 0o755 sigue en 0o755, 0o600 pasa a 0o644 y se imprime la linea C1")

        # W3: 0 entradas da PARADA. Control: el árbol de arriba dio n == 4.
        vacio, salida_vacio = _callado(fijar_modos, [])
        negativo(isinstance(vacio, ParadaModos)
                 and salida_vacio.splitlines() == ["PARADA: C1 no ha comprobado ninguna entrada"],
                 control_w2, "W3 real: 0 entradas en POSIX da PARADA")

        # S4: secrets/ excluido sigue en 0o700 y sus ficheros se comprueban
        # con stat. Control: con el fichero en 0o644 no hay PARADA.
        con_secretos = pathlib.Path(temporal) / "con_secretos"
        secretos = con_secretos / "secrets"
        secretos.mkdir(parents=True)
        sintetico = secretos / "sintetico.txt"
        sintetico.write_bytes(b"no es un secreto real")
        os.chmod(secretos, 0o700)
        os.chmod(sintetico, 0o644)
        m, _ = _callado(fijar_modos, con_secretos, excluir=EXCLUSIONES_PERMITIDAS)
        control_s4 = m == 2 and _modo(secretos) == 0o700
        caso(control_s4, "S4 real: secrets/ excluido sigue en 0700 y se comprueba su fichero")
        os.chmod(sintetico, 0o600)
        mal, salida_mal = _callado(fijar_modos, con_secretos, excluir=EXCLUSIONES_PERMITIDAS)
        negativo(isinstance(mal, ParadaModos)
                 and salida_mal.splitlines() == [f"PARADA: modo inesperado en {sintetico}: 0600"],
                 control_s4, "S4 real: un fichero de secrets/ en 0600 da PARADA")
        os.chmod(sintetico, 0o644)
        for versionado in VERSIONADOS_SECRETS:
            (secretos / versionado).write_bytes(b"versionado")
            os.chmod(secretos / versionado, 0o600)
        m2, _ = _callado(fijar_modos, secretos, excluir=EXCLUSIONES_PERMITIDAS)
        caso(m2 == 1 and _modo(secretos / ".gitkeep") == 0o600 and _modo(secretos) == 0o700,
             "S4 real: con secrets/ como raiz excluida, .gitkeep y README.md se saltan y el resto se comprueba")

        # .git dentro del árbol (decisión 1): PARADA y el árbol sin cambiar,
        # porque el recorrido va antes de cualquier chmod.
        falso = pathlib.Path(temporal) / "falso"
        (falso / ".git").mkdir(parents=True)
        os.chmod(falso, 0o700)
        dentro, salida_dentro = _callado(fijar_modos, falso)
        negativo(isinstance(dentro, ParadaModos)
                 and salida_dentro.splitlines() == [f"PARADA: C1 no recorre un .git: {temporal}/falso/.git"]
                 and _modo(falso) == 0o700,
                 control_w2, ".git: un .git dentro del arbol da PARADA y no cambia nada")
        componente, salida_componente = _callado(fijar_modos, falso / ".git")
        negativo(isinstance(componente, ParadaModos)
                 and salida_componente.splitlines() == [f"PARADA: C1 no recorre un .git: {temporal}/falso/.git"],
                 control_w2, ".git: un .git como componente de la ruta da PARADA")
        # Un FICHERO llamado .git (worktree o submódulo) apunta a otro
        # repositorio: también PARADA, y el árbol sin cambiar.
        con_fichero = pathlib.Path(temporal) / "con_fichero"
        con_fichero.mkdir()
        (con_fichero / ".git").write_text("gitdir: /otro/repositorio\n", encoding="utf-8")
        os.chmod(con_fichero, 0o700)
        fichero_git, salida_fichero_git = _callado(fijar_modos, con_fichero)
        negativo(isinstance(fichero_git, ParadaModos)
                 and salida_fichero_git.splitlines() == [f"PARADA: C1 no recorre un .git: {temporal}/con_fichero/.git"]
                 and _modo(con_fichero) == 0o700,
                 control_w2, ".git: un FICHERO .git dentro del arbol da PARADA y no cambia nada")

        # Enlace duro: st_nlink 2 da PARADA antes de cambiar nada.
        enlaces = pathlib.Path(temporal) / "enlaces"
        enlaces.mkdir()
        (enlaces / "a.txt").write_bytes(b"a")
        os.chmod(enlaces / "a.txt", 0o600)
        os.link(enlaces / "a.txt", pathlib.Path(temporal) / "fuera.txt")
        duro, salida_duro = _callado(fijar_modos, enlaces)
        negativo(isinstance(duro, ParadaModos)
                 and salida_duro.splitlines() == [f"PARADA: enlace duro en {temporal}/enlaces/a.txt"]
                 and _modo(enlaces / "a.txt") == 0o600,
                 control_w2, "enlace duro: un fichero con st_nlink 2 da PARADA y no cambia nada")

        # D14: dueño ajeno simulado (sin root) y chmod denegado simulado. El
        # control es el caso propio (W2 real, n == 4).
        ajeno = pathlib.Path(temporal) / "ajeno.txt"
        ajeno.write_bytes(b"x")
        os.chmod(ajeno, 0o600)
        propio = os.geteuid()
        with _sustituido("_uid_efectivo", lambda: propio + 1):
            otro, salida_otro = _callado(fijar_modos, ajeno)
        negativo(isinstance(otro, ParadaModos)
                 and salida_otro.splitlines() == [f"PARADA: dueño inesperado: {temporal}/ajeno.txt"]
                 and _modo(ajeno) == 0o600,
                 control_w2, "D14: un dueno ajeno (simulado) da PARADA antes del chmod")

        def denegar(ruta, modo):
            raise PermissionError(1, "Operation not permitted", str(ruta))
        with _sustituido("_cambiar_modo", denegar):
            denegado, salida_denegado = _callado(fijar_modos, ajeno)
        negativo(isinstance(denegado, ParadaModos)
                 and salida_denegado.splitlines() == [f"PARADA: chmod denegado en {temporal}/ajeno.txt"],
                 control_w2, "D14: un chmod denegado (simulado) da PARADA")
    return resultados


if __name__ == "__main__":
    if sys.argv[1:] != ["autoprueba"]:
        p("uso: modos_montaje.py autoprueba (el módulo lo usan las baterías y ejecutar_ci.py)")
        sys.exit(2)
    malos = 0
    for estado, texto in autoprueba():
        if estado == "NO EJECUTADO":
            p(f"   NO EJECUTADO {texto}")
        else:
            # Prefijos literales (K5d): los estados posibles son PASA, FALLA y SIN CONCLUSION.
            p(("PASA  " if estado == "PASA" else "FALLA " if estado == "FALLA" else "SIN CONCLUSION ") + texto)
            malos += estado != "PASA"
    p("RESULTADO GLOBAL: " + ("OK" if not malos else "NO OK"))
    sys.exit(0 if not malos else 1)
