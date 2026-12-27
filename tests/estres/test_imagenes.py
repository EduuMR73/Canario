"""Pruebas de tests/estres/imagenes.py y de la opción --imagenes de
tests/security/verificar_escaneos.py, sin Docker (se simula) y con git de verdad
sobre un repo temporal propio:

    python -m unittest tests.estres.test_imagenes

Los oráculos no salen del código que se prueba: son literales escritos aquí o,
donde el valor depende del repo temporal o del tar de la prueba, esperados
calculados en ella con hashlib. Los literales del repo temporal (árbol de git y
HASH_APP) se calcularon aparte, con git y con hashlib sobre la serialización
ruta + NUL + longitud + NUL + contenido. Cada
negativa parte de un caso bueno comprobado en la misma prueba: si ese control
falla, la prueba falla con SIN CONCLUSION, nunca es un PASA vacío.
"""
import contextlib
import copy
import hashlib
import io
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import imagenes as IMG

RAIZ_REAL = pathlib.Path(__file__).resolve().parent.parent.parent

A, B, C, D, E = ("sha256:" + letra * 64 for letra in "abcde")
SEIS = {"redis": A, "postgres": B, "api": C, "broker": C, "gestion": C, "caddy": D}

# --- Repo temporal: 35 ficheros en app/, como el de verdad ---------------------
ARBOL_BRAZO_SINTETICO = "8ea513896e0c220fe5678058557bbeb2850ae14c"
HASH_CANDIDATO = "35 3d13e068512f1b56c3365120ed93779b533ec85452569c81e4d0cf214bd052f7"
HASH_BRAZO = "35 a4deb4fa772b7ed12e121a22aa11f6591fa13654fce55a1c734968cd69e23bb1"
HASH_ALTERADO = "35 " + "f" * 64
CUATRO = ("limitador.py", "personal.py", "principal.py", "rutas_personal.py")
CONTROL = "CONTROL_HASH_APP eed2618e9f202072c6aeedfab339405f26c7f193e9bff181cf4f145d72db3c68"
# Lo que BuildKit escribe en history por el COPY de app/ del Dockerfile.
COPIA_APP = "COPY app/ /srv/app/ # buildkit"

# Cada imagen distinta cambiada sola; la de la api, con sus tres nombres.
DIGESTS_CAMBIADOS = (
    (("redis",), "digests distintos de los anotados en ['redis']"),
    (("postgres",), "digests distintos de los anotados en ['postgres']"),
    (("caddy",), "digests distintos de los anotados en ['caddy']"),
    (("api", "broker", "gestion"), "digests distintos de los anotados en ['api', 'broker', 'gestion']"))

# La orden entera para el VPS, escrita a mano.
ORDEN_VPS = (
    "( set -o pipefail; s=("
    "'canario_ensayo-redis:i13 (" + A + ")' 'canario_ensayo-postgres:i13 (" + B + ")' "
    "'canario_ensayo-api:i13 (" + C + ")' 'canario_ensayo-broker:i13 (" + C + ")' "
    "'canario_ensayo-gestion:i13 (" + C + ")' 'canario_ensayo-caddy:i13 (" + D + ")'); "
    'l=$(for x in "${s[@]}"; do n=${x%% *}; h=$(sudo docker save "$n" | tar -xO manifest.json | '
    "python3 -I -B -c 'import json,re,sys; m=json.load(sys.stdin); "
    'c=re.fullmatch("blobs/sha256/([0-9a-f]{64})|([0-9a-f]{64})[.]json",str(m[0]["Config"])); '
    'print("sha256:"+(c[1] or c[2])) if len(m)==1 and c else sys.exit("Config no valido")'
    "') || h=ILEGIBLE; echo \"$n ($h)\"; done); "
    "if diff <(printf '%s\\n' \"${s[@]}\") <(printf '%s\\n' \"$l\"); then echo 'IGUALES 6'; "
    "else echo 'DISTINTO'; exit 1; fi )")


def git(repo, *args):
    """git en el repo temporal, sin la configuración del equipo y con fechas fijas."""
    entorno = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_AUTHOR_DATE": "2026-12-25T00:00:00Z", "GIT_COMMITTER_DATE": "2026-12-25T00:00:00Z"}
    r = subprocess.run(["git", "-C", str(repo), "-c", "user.name=prueba", "-c", "user.email=prueba@example.invalid",
                        "-c", "core.autocrlf=false", *args], capture_output=True, timeout=60, check=False, env=entorno)
    if r.returncode != 0:
        raise RuntimeError(f"SIN CONCLUSION: git {args[0]} falla en el repo temporal: {r.stderr!r}")
    return r.stdout.decode("utf-8").strip()


def escribir(repo, ruta, texto):
    destino = repo / ruta
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text(texto, encoding="utf-8", newline="\n")


def commit(repo, cambios, mensaje):
    for ruta, texto in cambios.items():
        escribir(repo, ruta, texto)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", mensaje)
    return git(repo, "rev-parse", "HEAD")


def borrar_con_git(carpeta):
    """Borra una carpeta temporal con repos dentro. git deja sus objetos de solo
    lectura y en Windows eso impide borrarlos: se les quita y se reintenta. Sin
    ignore_errors: si algo queda en %TEMP%, se ve."""
    def reintentar(funcion, ruta, _error):
        os.chmod(ruta, stat.S_IWRITE)
        funcion(ruta)

    shutil.rmtree(carpeta, onexc=reintentar)


APP_BRAZO = {f"app/{nombre}": "version = 1\n" for nombre in CUATRO}


def crear_repo(repo):
    repo.mkdir()
    git(repo, "init", "-q", "-b", "principal")
    ficheros = {f"app/m{n:02d}.py": f"m = {n}\n" for n in range(1, 32)}
    ficheros |= {f"app/{nombre}": "version = 2\n" for nombre in CUATRO}
    ficheros |= {".gitignore": "__pycache__/\n*.pyc\n*.key\n", "requirements.txt": "x==1\n", "tests/t.py": "t = 1\n",
                 "proxy/Dockerfile": "FROM x\n", "proxy/estatico/a.css": "a{}\n", "spa/src/main.ts": "1;\n",
                 "docs/d.md": "d\n", "docker-compose.yml": "services: {}\n", "Dockerfile": "FROM x\n",
                 ".dockerignore": "*\n", "db/Dockerfile": "FROM x\n", "redis_imagen/Dockerfile": "FROM x\n",
                 # La misma regla que el repo de verdad.
                 ".gitattributes": "* text=auto eol=lf\n"}
    return commit(repo, ficheros, "feat: candidato")


def config_imagen(capas, textos):
    """Configuración de imagen con una entrada vacía (ENV) intercalada."""
    historia = [{"created_by": texto} for texto in textos]
    historia.insert(1, {"created_by": "ENV PATH=/x", "empty_layer": True})
    return {"history": historia, "rootfs": {"type": "layers", "diff_ids": list(capas)}}


def config_api(capas=(A, B, C, D)):
    return config_imagen(capas, ["base", "COPY /opt/venv /opt/venv # buildkit", COPIA_APP, "RUN find"])


CONFIG_CADDY = config_imagen((E, D), ["base", "COPY estatico/ /srv/estatico/ # buildkit"])


def escribir_tar(ruta, config, nombre_config=None):
    contenido = json.dumps(config).encode()
    interno = nombre_config or "blobs/sha256/" + hashlib.sha256(contenido).hexdigest()
    with tarfile.open(ruta, "w") as archivo:
        for nombre, datos in ((interno, contenido), ("manifest.json", json.dumps([{"Config": interno}]).encode())):
            miembro = tarfile.TarInfo(nombre)
            miembro.size = len(datos)
            archivo.addfile(miembro, io.BytesIO(datos))


class DockerFalso:
    """Las órdenes de docker que usa imagenes.py, sobre un diccionario nombre ->
    configuración. git se ejecuta de verdad."""

    def __init__(self):
        self.imagenes, self.ordenes = {}, []
        self.api, self.hash = config_api(), HASH_CANDIDATO
        self.al_construir = lambda: None
        self.save_que_falla = None
        self.etiqueta_mal = False
        self.control, self.alterado = CONTROL, HASH_ALTERADO
        self.real = IMG.ESTRES.ejecutar

    def ejecutar(self, args, timeout=900):
        if args[0] == "git":
            return self.real(args, timeout=timeout)
        self.ordenes.append(list(args))
        codigo, salida = getattr(self, "d_" + args[1])(args)
        return IMG.ESTRES.R(codigo, salida, "" if codigo == 0 else "fallo simulado")

    def d_compose(self, args):
        override = pathlib.Path(args[7]).read_text(encoding="utf-8").splitlines()[1:]
        for servicio, imagen in zip(override[::2], override[1::2], strict=True):
            nombre_servicio = servicio.strip().rstrip(":")
            otra = config_imagen((E,), [nombre_servicio])
            config = {"api": self.api, "caddy": CONFIG_CADDY}.get(nombre_servicio, otra)
            self.imagenes[imagen.split("image: ")[1]] = config
        self.al_construir()
        return 0, ""

    def d_tag(self, args):
        origen = args[2].replace("-api:", "-caddy:") if self.etiqueta_mal and "-broker:" in args[3] else args[2]
        self.imagenes[args[3]] = self.imagenes[origen]
        return 0, ""

    def d_image(self, args):
        if args[2] == "ls":
            return 0, "".join(nombre + "\n" for nombre in ("otra:latest", *self.imagenes))
        config = self.imagenes.get(args[-1])
        # Un .Id distinto del digest de configuración, como con containerd.
        return (1, "") if config is None else (0, self.ident(config) + "\n")

    @staticmethod
    def ident(config):
        return "sha256:" + hashlib.sha256(b"indice" + json.dumps(config).encode()).hexdigest()

    def d_save(self, args):
        if args[4] not in self.imagenes or (self.save_que_falla and self.save_que_falla in args[4]):
            return 1, ""
        escribir_tar(args[3], self.imagenes[args[4]])
        return 0, ""

    def d_run(self, args):
        if args[-1] == "--control":
            return 0, self.control + "\n"
        if args[-1] == "/srv/app":
            return 0, f"HASH_APP {self.hash}\n"
        return 0, f"HASH_APP {self.hash}\nHASH_APP {self.alterado}\n"


class Caso(unittest.TestCase):
    def vale(self, funcion, *args):
        """El control: el caso bueno tiene que pasar antes de probar el malo."""
        try:
            return funcion(*args)
        except IMG.Parada as e:
            self.fail(f"SIN CONCLUSION: el caso bueno da PARADA: {e}")

    def control_puro(self, motivo):
        if motivo is not None:
            self.fail(f"SIN CONCLUSION: el caso bueno da un motivo: {motivo}")

    def parada(self, texto, funcion, *args):
        with self.assertRaises(IMG.Parada) as ctx:
            funcion(*args)
        self.assertIn(texto, str(ctx.exception))


class ConRepo(Caso):
    """Un repo temporal nuevo por prueba, copiado de uno creado una sola vez."""

    @classmethod
    def setUpClass(cls):
        cls.dir_clase = pathlib.Path(tempfile.mkdtemp(prefix="canario_test_imagenes_")).resolve()
        cls.addClassCleanup(borrar_con_git, cls.dir_clase)
        cls.p = crear_repo(cls.dir_clase / "molde")

    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp(dir=self.dir_clase))
        self.repo = self.dir / "repo"
        shutil.copytree(self.dir_clase / "molde", self.repo)
        self.docker = DockerFalso()
        self.lineas = []
        for parche in (mock.patch.object(IMG.ESTRES, "RAIZ", self.repo),
                       mock.patch.object(IMG.PRODUCCION, "RAIZ", self.repo),
                       mock.patch.object(IMG.ESTRES, "ejecutar", self.docker.ejecutar),
                       mock.patch.object(IMG, "ARBOL_APP_BRAZO", ARBOL_BRAZO_SINTETICO),
                       mock.patch.object(IMG, "HASH_APP_BRAZO", HASH_BRAZO),
                       # El destino de estas pruebas está en %TEMP%: las zonas
                       # de verdad se prueban aparte, en Destino.
                       mock.patch.object(IMG, "zonas_prohibidas", lambda: [("el repo", self.repo)]),
                       mock.patch.object(IMG, "p", lambda texto="": self.lineas.append(texto))):
            parche.start()
            self.addCleanup(parche.stop)

    def candidato(self):
        destino = self.dir / "candidato"
        self.vale(IMG.construir, destino)
        return destino / "imagenes.json"

    def pasar_a_brazo(self):
        """El commit B y una api con otra capa solo a partir de COPY app/."""
        git(self.repo, "switch", "-q", "-c", "brazo")
        sha = commit(self.repo, APP_BRAZO, "feat: brazo")
        self.docker.api, self.docker.hash = config_api((A, B, E, D)), HASH_BRAZO
        return sha


class Literales(Caso):
    def test_los_del_brazo(self):
        self.assertEqual(IMG.ARBOL_APP_BRAZO, "0c3188380bfb29f2eb37fde2663e97aeec4c30d6")
        self.assertEqual(IMG.HASH_APP_BRAZO, "35 aceff36b0911fdc356321d58876e47cf8af4f6b4bd9580c375b2050c21a3f3dd")
        self.assertEqual(IMG.FICHEROS_BRAZO,
                         ("app/limitador.py", "app/personal.py", "app/principal.py", "app/rutas_personal.py"))

    def test_las_rutas_que_se_comparan_con_head(self):
        self.assertEqual(IMG.RUTAS_BUILD, ("docker-compose.yml", "Dockerfile", ".dockerignore", "requirements.txt",
                                           "app", "db", "redis_imagen", "proxy", "spa"))

    def test_salen_de_los_blobs_de_e2bd349(self):
        r = subprocess.run(["git", "-C", str(RAIZ_REAL), "rev-parse", "--verify", "e2bd349:app"], capture_output=True,
                           timeout=60, check=False)
        if r.returncode != 0:
            self.fail("SIN CONCLUSION: e2bd349 no esta en este clon")
        self.assertEqual(r.stdout.decode().strip(), "0c3188380bfb29f2eb37fde2663e97aeec4c30d6")
        real = IMG.PRODUCCION.git_bytes

        def en_e2bd349(*args, entrada=None):
            return real(*("e2bd349" if a == "HEAD" else a for a in args), entrada=entrada)

        with mock.patch.object(IMG.PRODUCCION, "git_bytes", en_e2bd349):
            self.assertEqual(IMG.PRODUCCION.hash_app_de_head(),
                             "HASH_APP 35 aceff36b0911fdc356321d58876e47cf8af4f6b4bd9580c375b2050c21a3f3dd")

    def test_los_dos_lanzadores_son_modulos_distintos(self):
        self.assertEqual(IMG.ESTRES.__name__, "canario_estres_lanzar")
        self.assertEqual(IMG.PRODUCCION.__name__, "canario_produccion_lanzar")
        self.assertIsNot(IMG.ESTRES.Parada, IMG.PRODUCCION.Parada)
        self.assertIs(IMG.Parada, IMG.ESTRES.Parada)


class Digests(Caso):
    """U1."""

    def test_u1(self):
        self.control_puro(IMG.motivo_digests(SEIS, dict(SEIS)))
        sin_caddy = {s: d for s, d in SEIS.items() if s != "caddy"}
        casos = (({**SEIS, "redis": "sha256:" + "a" * 63 + "0"}, "digests distintos de los anotados en ['redis']"),
                 (sin_caddy, "digests leidos: faltan ['caddy'] y sobran []"),
                 ({**SEIS, "mailpit": E}, "digests leidos: faltan [] y sobran ['mailpit']"),
                 ({**SEIS, "caddy": "sha256:" + "d" * 63}, "digests leidos: mal formados en ['caddy']"),
                 ({**SEIS, "caddy": None}, "digests leidos: mal formados en ['caddy']"),
                 ({**SEIS, "broker": D}, "digests leidos: api, broker y gestion no son la misma imagen"))
        for leidos, motivo in casos:
            with self.subTest(motivo=motivo):
                self.assertEqual(IMG.motivo_digests(SEIS, leidos), motivo)
        self.assertEqual(IMG.motivo_digests(sin_caddy, SEIS), "digests anotados: faltan ['caddy'] y sobran []")

    def test_u1_servicio_a_servicio(self):
        self.control_puro(IMG.motivo_digests(SEIS, dict(SEIS)))
        for servicios, motivo in DIGESTS_CAMBIADOS:
            with self.subTest(servicios=servicios):
                self.assertEqual(IMG.motivo_digests(SEIS, {**SEIS, **dict.fromkeys(servicios, E)}), motivo)
                self.control_puro(IMG.motivo_digests(SEIS, dict(SEIS)))


class HashApp(Caso):
    """U2."""

    IMAGEN = "HASH_APP 35 " + "1" * 64
    ALTERADA = "HASH_APP 35 " + "2" * 64

    def motivo(self, **cambios):
        datos = {"control": CONTROL, "imagen": self.IMAGEN, "head": self.IMAGEN,
                 "copias": [self.IMAGEN, self.ALTERADA], "brazo": False, **cambios}
        return IMG.motivo_hash_app(**datos)

    def test_u2(self):
        self.control_puro(self.motivo())
        self.assertIn("no es el app/ de HEAD", self.motivo(head="HASH_APP 35 " + "3" * 64))
        for n in (34, 36):
            otra = f"HASH_APP {n} " + "1" * 64
            self.assertIn("no es el app/ de HEAD", self.motivo(imagen=otra, copias=[otra, self.ALTERADA]))
        self.assertIn("el control del script", self.motivo(control="CONTROL_HASH_APP " + "0" * 64))

    def test_u2_un_control_que_no_distingue(self):
        self.control_puro(self.motivo())
        self.assertIn("un byte de mas", self.motivo(copias=[self.IMAGEN, self.IMAGEN]))
        self.assertIn("un byte de mas", self.motivo(copias=[self.IMAGEN, "HASH_APP 34 " + "2" * 64]))
        self.assertIn("un byte de mas", self.motivo(copias=[self.IMAGEN, "otra cosa"]))
        self.assertIn("la copia intacta", self.motivo(copias=[self.ALTERADA, self.ALTERADA]))
        self.assertIn("la copia intacta", self.motivo(copias=[self.IMAGEN]))

    def test_u2_la_linea_de_la_imagen_fuera_de_formato(self):
        self.control_puro(self.motivo())
        mala = "HASH_APP 35 " + "1" * 63
        self.assertEqual(self.motivo(imagen=mala, head=mala, copias=[mala, self.ALTERADA]),
                         "HASH_APP: la linea de la imagen esta fuera de formato")

    def test_el_literal_del_brazo_va_con_brazo_y_solo_con_brazo(self):
        brazo = "HASH_APP 35 aceff36b0911fdc356321d58876e47cf8af4f6b4bd9580c375b2050c21a3f3dd"
        self.control_puro(self.motivo())
        self.control_puro(self.motivo(imagen=brazo, head=brazo, copias=[brazo, self.ALTERADA], brazo=True))
        self.assertEqual(self.motivo(brazo=True), "HASH_APP: con --brazo, /srv/app no es el de e2bd349")
        self.assertEqual(self.motivo(imagen=brazo, head=brazo, copias=[brazo, self.ALTERADA]),
                         "HASH_APP: /srv/app es el de e2bd349 y falta --brazo")

    def test_el_guion_del_control_distingue_un_byte(self):
        """GUION_ALTERAR de verdad, con las dos rutas del contenedor cambiadas
        por carpetas temporales."""
        with tempfile.TemporaryDirectory() as temporal:
            raiz = pathlib.Path(temporal)
            escribir(raiz, "app/principal.py", "x\n")
            guion = IMG.GUION_ALTERAR.replace("/srv/app", (raiz / "app").as_posix())
            guion = guion.replace("/tmp/app", (raiz / "copia").as_posix())
            r = subprocess.run([sys.executable, "-I", "-B", "-c", guion, IMG.PRODUCCION.SCRIPT_HASH_APP],
                               capture_output=True, timeout=60, check=False)
        # sha256 de b"principal.py\x002\x00x\n" y de b"principal.py\x003\x00x\n#".
        self.assertEqual(r.stdout.decode().splitlines(),
                         ["HASH_APP 1 " + hashlib.sha256(b"principal.py\x002\x00x\n").hexdigest(),
                          "HASH_APP 1 " + hashlib.sha256(b"principal.py\x003\x00x\n#").hexdigest()])


class Capas(Caso):
    """U7."""

    def test_u7(self):
        base = config_api()
        # El brazo cambia desde COPY app/, y solo desde ahí.
        self.control_puro(IMG.motivo_capas(base, config_api((A, B, E, E))))
        self.assertEqual(IMG.capas_antes_de_app(base), ([A, B], None))
        cambiada = config_api((A, E, C, D))
        una_menos = config_imagen((A, C, D), ["base", COPIA_APP, "RUN find"])
        dos_copias = config_imagen((A, B, C, D), ["base", COPIA_APP, COPIA_APP, "RUN find"])
        copia_vacia = copy.deepcopy(base)
        copia_vacia["history"].append({"created_by": COPIA_APP, "empty_layer": True})
        sin_cuadrar = config_api((A, B, C))
        primera = config_imagen((C, D), [COPIA_APP, "RUN find"])
        for otra, motivo in ((cambiada, "no son las mismas en las dos api (2 y 2)"),
                             (config_api((B, A, C, D)), "no son las mismas en las dos api (2 y 2)"),
                             (una_menos, "no son las mismas en las dos api (2 y 1)"),
                             (dos_copias, "capas de la api del brazo: no hay exactamente una entrada"),
                             (copia_vacia, "capas de la api del brazo: no hay exactamente una entrada"),
                             (CONFIG_CADDY, "capas de la api del brazo: no hay exactamente una entrada"),
                             (sin_cuadrar, "capas de la api del brazo: history y rootfs.diff_ids no cuadran"),
                             (primera, "no hay ninguna capa antes de COPY app/"),
                             ({}, "la configuracion no tiene history")):
            with self.subTest(motivo=motivo):
                self.assertIn(motivo, IMG.motivo_capas(base, otra) or "")
        self.assertIn("capas de la api del candidato", IMG.motivo_capas(CONFIG_CADDY, base) or "")

    def test_la_configuracion_del_tar_da_su_digest(self):
        with tempfile.TemporaryDirectory() as temporal:
            bueno, malo = pathlib.Path(temporal) / "bueno.tar", pathlib.Path(temporal) / "malo.tar"
            escribir_tar(bueno, config_api())
            self.assertEqual(self.vale(IMG.config_de_tar, bueno), config_api())
            escribir_tar(malo, config_api(), "blobs/sha256/" + "0" * 64)
            self.parada("la configuracion no da su digest", IMG.config_de_tar, malo)
            malo.write_bytes(b"no es un tar")
            self.parada("no se puede leer el digest", IMG.config_de_tar, malo)

    def test_la_configuracion_en_la_forma_clasica(self):
        """<hex>.json, la del almacén clásico de Docker."""
        with tempfile.TemporaryDirectory() as temporal:
            bueno, malo = pathlib.Path(temporal) / "bueno.tar", pathlib.Path(temporal) / "malo.tar"
            escribir_tar(bueno, config_api(), hashlib.sha256(json.dumps(config_api()).encode()).hexdigest() + ".json")
            self.assertEqual(self.vale(IMG.config_de_tar, bueno), config_api())
            escribir_tar(malo, config_api(), "0" * 64 + ".json")
            self.parada("la configuracion no da su digest", IMG.config_de_tar, malo)


class Destino(Caso):
    def test_zonas(self):
        with tempfile.TemporaryDirectory() as temporal:
            base = pathlib.Path(temporal)
            for nombre in ("repo", "temp", "nube", "evidencia"):
                (base / nombre).mkdir()
            entorno = {"OneDrive": str(base / "nube")}
            with mock.patch.object(IMG.ESTRES, "RAIZ", base / "repo"), \
                    mock.patch.object(IMG.tempfile, "gettempdir", lambda: str(base / "temp")), \
                    mock.patch.dict(IMG.os.environ, entorno):
                zonas = IMG.zonas_prohibidas()
            self.control_puro(IMG.motivo_destino(base / "evidencia" / "nuevo", zonas))
            for ruta, motivo in (("repo/x", "esta en el repo"), ("temp/x", "esta en %TEMP%"),
                                 ("nube/a/x", "esta en %OneDrive%"), ("evidencia/../repo/x", "esta en el repo"),
                                 ("evidencia", "ya existe: nunca se sobrescribe")):
                with self.subTest(ruta=ruta):
                    self.assertIn(motivo, IMG.motivo_destino(base / ruta, zonas) or "")

    def test_las_otras_dos_variables_de_onedrive(self):
        with tempfile.TemporaryDirectory() as temporal:
            base = pathlib.Path(temporal)
            for nombre in ("repo", "temp", "nube"):
                (base / nombre).mkdir()
            destino = base / "nube" / "x"

            def motivo(entorno):
                # Sin las del equipo: solo cuenta la que se prueba.
                with mock.patch.object(IMG.ESTRES, "RAIZ", base / "repo"), \
                        mock.patch.object(IMG.tempfile, "gettempdir", lambda: str(base / "temp")), \
                        mock.patch.dict(IMG.os.environ):
                    for variable in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
                        IMG.os.environ.pop(variable, None)
                    IMG.os.environ.update(entorno)
                    return IMG.motivo_destino(destino, IMG.zonas_prohibidas())

            for variable in ("OneDriveConsumer", "OneDriveCommercial"):
                with self.subTest(variable=variable):
                    # El mismo destino vale si la variable no está.
                    self.control_puro(motivo({}))
                    self.assertEqual(motivo({variable: str(base / "nube")}),
                                     f"el destino {destino} esta en %{variable}%")


class Ignorados(ConRepo):
    """U5."""

    def test_u5(self):
        self.vale(IMG.comprobar_origen)
        # El .pyc de app/ lo excluye su .dockerignore: sigue siendo un caso bueno.
        escribir(self.repo, "app/__pycache__/m01.pyc", "x")
        escribir(self.repo, "app/suelto.pyc", "x")
        self.vale(IMG.comprobar_origen)
        for ruta in ("proxy/estatico/tls.key", "proxy/x.pyc", "proxy/__pycache__/y.pyc", "spa/src/z.pyc", "app/c.key"):
            with self.subTest(ruta=ruta):
                escribir(self.repo, ruta, "x")
                self.parada(ruta, IMG.comprobar_origen)
                (self.repo / ruta).unlink()
                self.vale(IMG.comprobar_origen)

    def test_un_arbol_con_cambios_es_parada(self):
        self.vale(IMG.comprobar_origen)
        escribir(self.repo, "docs/d.md", "otro\n")
        self.parada("el arbol tiene que estar limpio", IMG.comprobar_origen)

    def estado_vacio(self):
        """El control de los dos casos que git status no ve."""
        estado = git(self.repo, "status", "--porcelain")
        if estado:
            self.fail(f"SIN CONCLUSION: git status no sale vacio: {estado}")

    def test_un_cambio_con_assume_unchanged_es_parada(self):
        self.vale(IMG.comprobar_origen)
        git(self.repo, "update-index", "--assume-unchanged", "proxy/Dockerfile")
        escribir(self.repo, "proxy/Dockerfile", "FROM y\n")
        self.estado_vacio()
        self.parada("marca ficheros con assume-unchanged o skip-worktree: h proxy/Dockerfile", IMG.comprobar_origen)

    def test_un_fichero_en_crlf_es_parada(self):
        self.vale(IMG.comprobar_origen)
        (self.repo / "proxy" / "Dockerfile").write_bytes(b"FROM x\r\n")
        git(self.repo, "add", "proxy/Dockerfile")
        self.estado_vacio()
        self.parada("los bytes en disco no son los de HEAD en ['proxy/Dockerfile']", IMG.comprobar_origen)
        (self.repo / "proxy" / "Dockerfile").write_bytes(b"FROM x\n")
        git(self.repo, "add", "proxy/Dockerfile")
        self.vale(IMG.comprobar_origen)

    def test_un_enlace_en_head_es_parada(self):
        self.vale(IMG.comprobar_origen)
        # Con core.symlinks=false, el enlace es en disco un fichero con su
        # destino dentro: git status lo da por bueno también en Windows.
        git(self.repo, "config", "core.symlinks", "false")
        escribir(self.repo, "proxy/enlace", "Dockerfile")
        blob = git(self.repo, "hash-object", "-w", "--no-filters", "proxy/enlace")
        git(self.repo, "update-index", "--add", "--cacheinfo", f"120000,{blob},proxy/enlace")
        git(self.repo, "commit", "-q", "-m", "feat: enlace")
        self.estado_vacio()
        self.parada("'proxy/enlace' no es un fichero normal en HEAD (modo 120000)", IMG.comprobar_origen)

    def test_head_sin_ninguna_de_las_rutas_es_parada(self):
        self.vale(IMG.comprobar_origen)
        git(self.repo, "rm", "-r", "-q", "docker-compose.yml", "Dockerfile", ".dockerignore", "requirements.txt", "app",
            "db", "redis_imagen", "proxy", "spa")
        git(self.repo, "commit", "-q", "-m", "feat: vacio")
        self.estado_vacio()
        self.parada("HEAD no tiene ningun fichero en ['docker-compose.yml', 'Dockerfile', '.dockerignore', "
                    "'requirements.txt', 'app', 'db', 'redis_imagen', 'proxy', 'spa']", IMG.comprobar_origen)

    def test_head_sin_una_de_las_rutas_es_parada(self):
        self.vale(IMG.comprobar_origen)
        # Renombrada, y no solo borrada: db_nueva/ no puede valer por db/.
        git(self.repo, "mv", "db", "db_nueva")
        git(self.repo, "commit", "-q", "-m", "feat: renombrar")
        self.estado_vacio()
        self.parada("HEAD no tiene ningun fichero en ['db']:", IMG.comprobar_origen)

    def test_git_que_falla_con_la_salida_entera_es_parada(self):
        """El código cuenta aunque la salida parezca buena."""
        self.vale(IMG.comprobar_disco)
        real = IMG.PRODUCCION.git_bytes
        for orden, motivo in (("ls-tree", "git ls-tree de HEAD falla (codigo 1)"),
                              ("hash-object", "git hash-object falla (codigo 1)")):
            def falla(*args, entrada=None, orden=orden):
                codigo, salida = real(*args, entrada=entrada)
                return (1 if args[0] == orden else codigo), salida

            with self.subTest(orden=orden):
                with mock.patch.object(IMG.PRODUCCION, "git_bytes", falla):
                    self.parada(motivo, IMG.comprobar_disco)
                self.vale(IMG.comprobar_disco)

    def test_las_causas_que_antes_ve_git_status(self):
        """Con comprobar_disco directamente: en comprobar_origen, a estas dos
        se adelanta el árbol sucio."""
        self.vale(IMG.comprobar_disco)
        (self.repo / "db" / "Dockerfile").unlink()
        self.parada("'db/Dockerfile' esta en HEAD y en disco falta", IMG.comprobar_disco)
        escribir(self.repo, "db/Dockerfile", "FROM x\n")
        self.vale(IMG.comprobar_disco)
        # Windows no admite esa ruta en disco, pero un commit sí la puede traer.
        blob = git(self.repo, "rev-parse", "HEAD:db/Dockerfile")
        git(self.repo, "-c", "core.protectNTFS=false", "update-index", "--add", "--cacheinfo",
            f"100644,{blob},proxy/a\nb")
        git(self.repo, "-c", "core.protectNTFS=false", "commit", "-q", "-m", "feat: salto")
        self.parada("'proxy/a\\nb' tiene un salto de linea en la ruta", IMG.comprobar_disco)

    def test_un_hash_de_menos_es_parada(self):
        self.vale(IMG.comprobar_disco)
        real = IMG.PRODUCCION.git_bytes

        def sin_el_ultimo(*args, entrada=None):
            codigo, salida = real(*args, entrada=entrada)
            return codigo, b"\n".join(salida.split()[:-1]) if args[0] == "hash-object" else salida

        with mock.patch.object(IMG.PRODUCCION, "git_bytes", sin_el_ultimo):
            # 35 de app/ y 9 más: compose, Dockerfile, .dockerignore,
            # requirements.txt, db, redis_imagen, dos de proxy y uno de spa.
            self.parada("git hash-object da 43 hashes para 44 rutas", IMG.comprobar_disco)


class Brazo(ConRepo):
    """U3, en lo que toca a construir --brazo."""

    def rama_brazo(self, previos=None, propios=None):
        """Vuelve a P, mete `previos` con un merge y encima el commit B."""
        git(self.repo, "switch", "-q", "--detach", self.p)
        if previos:
            commit(self.repo, previos, "docs: congelacion")
            traido = git(self.repo, "rev-parse", "HEAD")
            git(self.repo, "switch", "-q", "--detach", self.p)
            git(self.repo, "merge", "-q", "--no-ff", "-m", "merge", traido)
        commit(self.repo, APP_BRAZO if propios is None else propios, "feat: brazo")

    def test_u3_el_bueno_directo_y_con_merge_de_docs(self):
        self.rama_brazo()
        self.vale(IMG.comprobar_brazo, self.p)
        self.rama_brazo({"docs/congelacion.md": "c\n"})
        self.vale(IMG.comprobar_brazo, self.p)

    def test_u3_un_merge_con_tests_o_proxy(self):
        self.rama_brazo({"docs/congelacion.md": "c\n"})
        self.vale(IMG.comprobar_brazo, self.p)
        for ruta in ("tests/t.py", "proxy/Dockerfile"):
            with self.subTest(ruta=ruta):
                self.rama_brazo({ruta: "cambiado\n"})
                self.parada(f"cambia algo fuera de docs/: ['{ruta}']", IMG.comprobar_brazo, self.p)

    def test_u3_el_commit_del_brazo(self):
        self.rama_brazo()
        self.vale(IMG.comprobar_brazo, self.p)
        casos = (({**APP_BRAZO, "app/personal.py": "version = 3\n"}, "y no el de e2bd349"),
                 ({**APP_BRAZO, "tests/t.py": "t = 2\n"}, "HEAD:tests no es el de HEAD^"),
                 ({**APP_BRAZO, "proxy/Dockerfile": "FROM y\n"}, "no cambian exactamente los cuatro"),
                 ({**APP_BRAZO, "docs/d.md": "otro\n"}, "no cambian exactamente los cuatro"))
        for propios, motivo in casos:
            with self.subTest(motivo=motivo):
                self.rama_brazo(propios=propios)
                self.parada(motivo, IMG.comprobar_brazo, self.p)

    def test_u3_un_fichero_renombrado_sale_por_sus_dos_rutas(self):
        self.rama_brazo()
        self.vale(IMG.comprobar_brazo, self.p)
        git(self.repo, "switch", "-q", "--detach", self.p)
        git(self.repo, "mv", "proxy/Dockerfile", "docs/Dockerfile")
        commit(self.repo, {}, "docs: mueve")
        commit(self.repo, APP_BRAZO, "feat: brazo")
        self.parada("['proxy/Dockerfile']", IMG.comprobar_brazo, self.p)

    def test_u3_un_commit_base_que_no_existe(self):
        self.rama_brazo()
        self.vale(IMG.comprobar_brazo, self.p)
        self.parada("git diff falla", IMG.comprobar_brazo, "0" * 40)


class CommitDelJson(ConRepo):
    """U4: la regla del commit, que usan el lanzador y los escaneos. A través de
    main se prueba en test_lanzar.py."""

    def test_el_mismo_commit_o_solo_docs(self):
        self.vale(IMG.comprobar_commit_json, self.p, self.p)
        congelacion = commit(self.repo, {"docs/c.md": "c\n"}, "docs: congelacion")
        self.vale(IMG.comprobar_commit_json, self.p, congelacion)
        self.parada(f"el commit {congelacion} no es {self.p} ni un antepasado suyo", IMG.comprobar_commit_json,
                    congelacion, self.p)
        otro = commit(self.repo, {"tests/t.py": "t = 2\n"}, "test: otro")
        self.parada("entre el commit del JSON de imagenes y HEAD cambia algo fuera de docs/: ['tests/t.py']",
                    IMG.comprobar_commit_json, self.p, otro)

    def test_git_que_no_contesta_no_es_un_no(self):
        self.vale(IMG.comprobar_antepasado, self.p, self.p)
        self.parada("git merge-base falla (codigo 128)", IMG.comprobar_antepasado, "0" * 40, self.p)
        with mock.patch.object(IMG.ESTRES, "ejecutar", side_effect=subprocess.TimeoutExpired(["git"], 120)):
            self.parada("git merge-base: no responde en el plazo", IMG.comprobar_antepasado, self.p, self.p)


class Construir(ConRepo):
    """U6 y el recorrido entero de construir."""

    def test_candidato(self):
        ruta = self.candidato()
        datos = json.loads(ruta.read_bytes())
        corto = self.p[:12]
        self.assertEqual((datos["brazo"], datos["commit"], datos["commit_base"], datos["hash_app"]),
                         (False, self.p, None, HASH_CANDIDATO))
        self.assertEqual({s: v["nombre"] for s, v in datos["servicios"].items()},
                         {s: f"canario_q13-{s}:{corto}"
                          for s in ("redis", "postgres", "api", "broker", "gestion", "caddy")})
        digest_api = "sha256:" + hashlib.sha256(json.dumps(config_api()).encode()).hexdigest()
        for servicio in ("api", "broker", "gestion"):
            self.assertEqual(datos["servicios"][servicio]["digest"], digest_api)
        for servicio, anotado in datos["servicios"].items():
            tar = (ruta.parent / f"{servicio}.tar").read_bytes()
            self.assertEqual(anotado["sha256_tar"], hashlib.sha256(tar).hexdigest())
        self.assertEqual((ruta.parent / "compose.imagenes.yaml").read_bytes().decode(),
                         f"services:\n  redis:\n    image: canario_q13-redis:{corto}\n"
                         f"  postgres:\n    image: canario_q13-postgres:{corto}\n"
                         f"  api:\n    image: canario_q13-api:{corto}\n"
                         f"  caddy:\n    image: canario_q13-caddy:{corto}\n")
        construcciones = [o for o in self.docker.ordenes if o[1] == "compose"]
        self.assertEqual(construcciones, [["docker", "compose", "-p", "canario", "-f",
                                           str(self.repo / "docker-compose.yml"), "-f",
                                           str(ruta.parent / "compose.imagenes.yaml"), "build", "redis", "postgres",
                                           "api", "caddy"]])
        # La consola: los seis digests entre paréntesis y el SHA-256 del JSON.
        self.assertIn(f"   api ({digest_api})", self.lineas)
        self.assertEqual(self.lineas[-1],
                         "   SHA-256 de imagenes.json: " + hashlib.sha256(ruta.read_bytes()).hexdigest())

    def test_los_contenedores_del_hash_van_aislados(self):
        self.candidato()
        contenedores = [o for o in self.docker.ordenes if o[1] == "run"]
        aislado = ["docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only", "--cap-drop", "ALL",
                   "--security-opt", "no-new-privileges", "--label", "com.docker.compose.project=", "--label",
                   "com.docker.compose.service="]
        python = ["--entrypoint", "python", DockerFalso.ident(config_api()), "-I", "-B", "-c"]
        # Los dos guiones no van como literal: lo que hacen se prueba aparte.
        guion = IMG.PRODUCCION.SCRIPT_HASH_APP
        self.assertEqual(contenedores, [
            [*aislado, *python, guion, "--control"],
            [*aislado, *python, guion, "/srv/app"],
            [*aislado, "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m", *python, IMG.GUION_ALTERAR, guion]])

    def test_brazo(self):
        base = self.candidato()
        sha = self.pasar_a_brazo()
        antes = json.loads(base.read_bytes())
        self.docker.ordenes.clear()
        self.vale(IMG.construir, self.dir / "brazo", base)
        datos = json.loads((self.dir / "brazo" / "imagenes.json").read_bytes())
        self.assertEqual((datos["brazo"], datos["commit"], datos["commit_base"], datos["hash_app"]),
                         (True, sha, self.p, HASH_BRAZO))
        for servicio in ("redis", "postgres", "caddy"):
            self.assertEqual(datos["servicios"][servicio], antes["servicios"][servicio])
        for servicio in ("api", "broker", "gestion"):
            self.assertEqual(datos["servicios"][servicio]["nombre"], f"canario_q13-{servicio}:{sha[:12]}")
            self.assertNotEqual(datos["servicios"][servicio]["digest"], antes["servicios"][servicio]["digest"])
        construcciones = [o for o in self.docker.ordenes if o[1] == "compose"]
        self.assertEqual([o[8:] for o in construcciones], [["build", "api"]])

    def fallo(self, motivo, base=None):
        """construir da PARADA y no deja imagenes.json."""
        destino = self.dir / "malo"
        self.parada(motivo, IMG.construir, destino, base)
        self.assertFalse((destino / "imagenes.json").exists())

    def reiniciar_docker(self):
        self.docker.imagenes.clear()

    def fallo_sin_build(self, motivo, destino, base=None):
        """construir da PARADA con ese motivo exacto antes de construir nada."""
        self.docker.ordenes.clear()
        with self.assertRaises(IMG.Parada) as ctx:
            IMG.construir(destino, base)
        self.assertEqual(str(ctx.exception), motivo)
        self.assertFalse((destino / "imagenes.json").exists())
        self.assertEqual([o for o in self.docker.ordenes if o[1] == "compose"], [])

    def brazo_bueno(self):
        """El control: el JSON del candidato, tras construir con él un brazo que
        vale. Deja libres los nombres del brazo."""
        base = self.candidato()
        self.pasar_a_brazo()
        self.vale(IMG.construir, self.dir / "brazo", base)
        for nombre in [n for n in self.docker.imagenes if self.p[:12] not in n]:
            del self.docker.imagenes[nombre]
        return base

    def test_construir_comprueba_el_commit_del_brazo(self):
        base = self.brazo_bueno()
        git(self.repo, "switch", "-q", "--detach", self.p)
        commit(self.repo, {"proxy/Dockerfile": "FROM y\n"}, "feat: proxy")
        commit(self.repo, APP_BRAZO, "feat: brazo")
        self.fallo_sin_build("brazo: entre el commit del candidato y HEAD^ cambia algo fuera de docs/: "
                             "['proxy/Dockerfile']", self.dir / "malo", base)

    def test_construir_comprueba_los_tar_de_la_base(self):
        base = self.brazo_bueno()
        tar = base.parent / "caddy.tar"
        tar.write_bytes(tar.read_bytes() + b"\0")
        self.fallo_sin_build("base: caddy.tar no tiene el SHA-256 anotado", self.dir / "malo", base)

    def test_construir_comprueba_la_zona_del_destino(self):
        self.candidato()
        self.reiniciar_docker()
        destino = self.repo / "salida"
        self.fallo_sin_build(f"el destino {destino} esta en el repo", destino)

    def test_u6_destino_o_nombre_existente(self):
        base = self.candidato()
        original = base.read_bytes()
        self.parada("ya existe: nunca se sobrescribe", IMG.construir, base.parent)
        self.fallo("nunca se sobrescriben")
        self.assertFalse((self.dir / "malo").exists())
        self.assertEqual(base.read_bytes(), original)
        # Con uno solo de los nombres ocupado basta.
        for sobra in list(self.docker.imagenes)[1:]:
            del self.docker.imagenes[sobra]
        self.fallo("nunca se sobrescriben")

    def test_u6_head_o_arbol_que_cambian(self):
        self.candidato()
        self.reiniciar_docker()
        self.docker.al_construir = lambda: commit(self.repo, {"docs/d.md": "otro\n"}, "docs: otro")
        self.fallo("el commit cambia durante la prueba")
        shutil.rmtree(self.dir / "malo")
        self.reiniciar_docker()
        self.docker.al_construir = lambda: escribir(self.repo, "app/m01.py", "m = 9\n")
        self.fallo("el arbol tiene que estar limpio")

    def test_u6_docker_save_falla_en_el_cuarto_tar(self):
        self.candidato()
        self.reiniciar_docker()
        self.docker.save_que_falla = "-broker:"
        self.fallo("docker save de canario_q13-broker:")
        self.assertEqual(sorted(f.name for f in (self.dir / "malo").glob("*.tar")),
                         ["api.tar", "postgres.tar", "redis.tar"])
        self.assertTrue(any("Construccion sin completar: no vale" in linea for linea in self.lineas))

    def test_el_nombre_de_broker_puesto_a_caddy(self):
        self.candidato()
        self.reiniciar_docker()
        self.docker.etiqueta_mal = True
        self.fallo("api, broker y gestion no tienen el mismo digest")

    def test_hash_app_de_otra_cosa(self):
        self.candidato()
        for atributo, valor, motivo in (("hash", HASH_BRAZO, "no es el app/ de HEAD"),
                                        ("control", "CONTROL_HASH_APP " + "0" * 64, "el control del script"),
                                        ("alterado", HASH_CANDIDATO, "un byte de mas")):
            with self.subTest(motivo=motivo):
                self.reiniciar_docker()
                shutil.rmtree(self.dir / "malo", ignore_errors=True)
                with mock.patch.object(self.docker, atributo, valor):
                    self.fallo(motivo)

    def test_brazo_con_otra_capa_anterior(self):
        base = self.candidato()
        self.pasar_a_brazo()
        self.vale(IMG.construir, self.dir / "brazo", base)
        for nombre in [n for n in self.docker.imagenes if self.p[:12] not in n]:
            del self.docker.imagenes[nombre]
        self.docker.api = config_api((A, E, E, D))
        self.fallo("hay que reconstruir LAS DOS", base)

    def test_base_que_no_es_la_anotada(self):
        base = self.candidato()
        self.vale(IMG.comprobar_base, base)
        tar = base.parent / "caddy.tar"
        original = tar.read_bytes()
        tar.write_bytes(original + b"\0")
        self.parada("caddy.tar no tiene el SHA-256 anotado", IMG.comprobar_base, base)
        tar.write_bytes(original)
        self.vale(IMG.comprobar_base, base)
        nombre = f"canario_q13-redis:{self.p[:12]}"
        with mock.patch.dict(self.docker.imagenes, {nombre: CONFIG_CADDY}):
            self.parada("ya no es la imagen anotada", IMG.comprobar_base, base)
        del self.docker.imagenes[nombre]
        self.parada("docker image inspect", IMG.comprobar_base, base)

    def parada_exacta_de_base(self, motivo, base):
        with self.assertRaises(IMG.Parada) as ctx:
            IMG.comprobar_base(base)
        self.assertEqual(str(ctx.exception), motivo)

    def test_base_con_cada_tar_alterado(self):
        base = self.candidato()
        self.vale(IMG.comprobar_base, base)
        for servicio in ("redis", "postgres", "api", "broker", "gestion", "caddy"):
            with self.subTest(servicio=servicio):
                tar = base.parent / f"{servicio}.tar"
                original = tar.read_bytes()
                tar.write_bytes(original + b"\0")
                self.parada_exacta_de_base(f"base: {servicio}.tar no tiene el SHA-256 anotado", base)
                tar.write_bytes(original)
                self.vale(IMG.comprobar_base, base)

    def test_base_con_cada_imagen_compartida_cambiada(self):
        base = self.candidato()
        self.vale(IMG.comprobar_base, base)
        for servicio in ("redis", "postgres", "caddy"):
            with self.subTest(servicio=servicio):
                nombre = f"canario_q13-{servicio}:{self.p[:12]}"
                with mock.patch.dict(self.docker.imagenes, {nombre: config_imagen((A,), ["otra"])}):
                    self.parada_exacta_de_base(f"base: {nombre} ya no es la imagen anotada", base)
                self.vale(IMG.comprobar_base, base)

    def test_base_con_cada_digest_del_json_cambiado(self):
        """Los tar y sus SHA-256 siguen intactos: solo miente el digest."""
        base = self.candidato()
        self.vale(IMG.comprobar_base, base)
        original = base.read_bytes()
        for servicios, motivo in DIGESTS_CAMBIADOS:
            with self.subTest(servicios=servicios):
                datos = json.loads(original)
                for servicio in servicios:
                    datos["servicios"][servicio]["digest"] = E
                base.write_bytes(json.dumps(datos).encode())
                self.parada_exacta_de_base(f"base: {motivo}", base)
                base.write_bytes(original)
                self.vale(IMG.comprobar_base, base)

    def test_base_de_un_brazo(self):
        base = self.candidato()
        self.pasar_a_brazo()
        self.vale(IMG.construir, self.dir / "brazo", base)
        self.parada("es el JSON de un brazo", IMG.comprobar_base, self.dir / "brazo" / "imagenes.json")


class FormaJson(ConRepo):
    def test_forma(self):
        bueno = json.loads(self.candidato().read_bytes())
        self.control_puro(IMG.motivo_json(bueno))

        def con(cambio):
            datos = copy.deepcopy(bueno)
            cambio(datos)
            return datos

        casos = ((lambda d: d.update(extra=1), "claves distintas"),
                 (lambda d: d.update(brazo=0), "brazo no es"),
                 (lambda d: d.update(commit="HEAD"), "commit mal formado"),
                 (lambda d: d.update(commit_base=self.p), "commit_base solo va"),
                 (lambda d: d.update(hash_app="35"), "hash_app mal formado"),
                 (lambda d: d.update(hash_app=HASH_BRAZO), "hash_app no corresponde"),
                 (lambda d: d["servicios"].pop("caddy"), "faltan ['caddy']"),
                 (lambda d: d["servicios"]["caddy"].pop("id"), "servicios mal formado"),
                 (lambda d: d["servicios"]["caddy"].update(id="x"), "mal formados en caddy"),
                 (lambda d: d["servicios"]["caddy"].update(nombre="canario_q13-redis:" + "0" * 12),
                  "mal formados en caddy"))
        for cambio, motivo in casos:
            with self.subTest(motivo=motivo):
                self.assertIn(motivo, IMG.motivo_json(con(cambio)) or "")

    def test_commit_base_de_un_brazo(self):
        bueno = json.loads(self.candidato().read_bytes())
        bueno.update(brazo=True, commit_base=self.p, hash_app=HASH_BRAZO)
        self.control_puro(IMG.motivo_json(bueno))
        for malo in ("HEAD", self.p[:12], None):
            with self.subTest(commit_base=malo):
                self.assertEqual(IMG.motivo_json({**bueno, "commit_base": malo}), "commit mal formado")

    def test_ilegible(self):
        ruta = self.candidato()
        self.vale(IMG.leer_json, ruta)
        ruta.write_bytes(ruta.read_bytes()[:-20])
        self.parada("no se puede leer: esa construccion no vale", IMG.leer_json, ruta)
        ruta.unlink()
        self.parada("leer el JSON de imagenes", IMG.leer_json, ruta)


class OrdenVps(ConRepo):
    """U14."""

    def test_u14_texto_literal(self):
        texto = IMG.texto_orden_vps(SEIS, "canario_ensayo-*:i13")
        self.assertEqual(texto, ORDEN_VPS)
        self.assertNotIn("\n", texto)
        # Seis pares nombre y digest, una vez cada uno. El digest de la api sale
        # tres veces en total porque sus tres nombres son la misma imagen.
        for servicio, digest in (("redis", A), ("postgres", B), ("api", C), ("broker", C), ("gestion", C),
                                 ("caddy", D)):
            self.assertEqual(texto.count(f"canario_ensayo-{servicio}:i13 ({digest})"), 1)
            self.assertEqual(texto.count(f"canario_ensayo-{servicio}:"), 1)
        self.assertEqual([texto.count(d) for d in (A, B, C, D)], [1, 1, 3, 1])

    def test_u14_patron_que_no_es_un_nombre(self):
        self.vale(IMG.texto_orden_vps, SEIS, "canario-*:latest")
        for patron in ("canario-api:latest", "canario-*", "*-*:latest", "canario-*:$(id)", "canario-*:x'; id; '",
                       "canario-*:a b", "canario-*:latest\n", "", "-*:latest"):
            with self.subTest(patron=patron):
                self.parada("--nombres tiene que ser", IMG.texto_orden_vps, SEIS, patron)

    def test_u14_digests_que_no_valen(self):
        self.vale(IMG.texto_orden_vps, SEIS, "canario-*:latest")
        self.parada("no son la misma imagen", IMG.texto_orden_vps, {**SEIS, "broker": D}, "canario-*:latest")

    def test_imprime_el_sha256_del_json(self):
        ruta = self.candidato()
        self.lineas.clear()
        self.assertEqual(IMG.main(["orden-vps", "--imagenes", str(ruta), "--nombres", "canario-*:latest"]), 0)
        self.assertIn("   SHA-256 de imagenes.json: " + hashlib.sha256(ruta.read_bytes()).hexdigest(), self.lineas)
        self.assertTrue(self.lineas[-1].startswith("( set -o pipefail; s=('canario-redis:latest (sha256:"))

    def test_el_json_de_un_brazo_no_da_orden(self):
        base = self.candidato()
        self.pasar_a_brazo()
        self.vale(IMG.construir, self.dir / "brazo", base)

        def correr(ruta):
            self.lineas.clear()
            return IMG.main(["orden-vps", "--imagenes", str(ruta), "--nombres", "canario-*:latest"])

        if correr(base) != 0 or not any(linea.startswith("( set -o pipefail") for linea in self.lineas):
            self.fail(f"SIN CONCLUSION: el JSON del candidato no da la orden: {self.lineas}")
        self.assertEqual(correr(self.dir / "brazo" / "imagenes.json"), 1)
        self.assertFalse(any(linea.startswith("( set -o pipefail") for linea in self.lineas))
        # Ni la orden ni la identidad: solo el motivo.
        self.assertEqual(self.lineas,
                         ["PARADA: orden-vps: el JSON es el de un brazo y tiene que ser el del candidato"])


class Salida(Caso):
    def test_una_ruta_que_no_cabe_en_cp1252(self):
        """En un proceso aparte, con la salida como la de una consola
        redirigida en Windows."""
        def correr(ruta):
            r = subprocess.run([sys.executable, "-B", IMG.__file__, "orden-vps", "--imagenes", ruta, "--nombres",
                                "canario-*:latest"], capture_output=True, timeout=60, check=False,
                               env={**os.environ, "PYTHONIOENCODING": "cp1252"})
            return r.returncode, r.stdout.decode("utf-8"), r.stderr.decode("utf-8", "replace")

        with tempfile.TemporaryDirectory() as temporal:
            codigo, salida, error = correr(str(pathlib.Path(temporal) / "no_existe.json"))
            if codigo != 1 or not salida.startswith("PARADA: ") or "no_existe.json" not in salida:
                self.fail(f"SIN CONCLUSION: una ruta ASCII no da PARADA y 1: {codigo} {salida} {error}")
            codigo, salida, error = correr(str(pathlib.Path(temporal) / "no_existe_\u0142.json"))
        self.assertNotIn("UnicodeEncodeError", salida + error)
        self.assertEqual(codigo, 1)
        self.assertTrue(salida.startswith("PARADA: "), salida)
        self.assertIn("no_existe_\u0142.json", salida)


class Entrada(ConRepo):
    """F7 y los códigos de salida: un fallo es PARADA y 1."""

    def correr(self, *args):
        self.lineas.clear()
        return IMG.main(["construir", "--destino", str(self.dir / "d"), *args]), "\n".join(self.lineas)

    def test_f7_un_fallo_de_hash_app_de_head_es_parada(self):
        codigo, texto = self.correr()
        if codigo != 0:
            self.fail(f"SIN CONCLUSION: el caso bueno no termina con 0: {texto}")

        def lanza(excepcion):
            def funcion():
                raise excepcion
            return funcion

        for excepcion, motivo in ((IMG.PRODUCCION.Parada("C4: git ls-tree de app/ en HEAD falla"),
                                   "PARADA: C4: git ls-tree de app/ en HEAD falla"),
                                  (subprocess.TimeoutExpired(["git"], 120),
                                   "PARADA: HASH_APP de HEAD: no responde en el plazo"),
                                  (OSError("disco"), "PARADA: HASH_APP de HEAD: OSError: disco")):
            with self.subTest(motivo=motivo):
                shutil.rmtree(self.dir / "d")
                self.docker.imagenes.clear()
                with mock.patch.object(IMG.PRODUCCION, "hash_app_de_head", lanza(excepcion)):
                    codigo, texto = self.correr()
                self.assertEqual(codigo, 1)
                self.assertIn(motivo, texto)
                self.assertNotIn("ERROR INESPERADO", texto)

    def test_brazo_y_base_van_juntos(self):
        for args in (["--brazo"], ["--base", "x.json"]):
            codigo, texto = self.correr(*args)
            self.assertEqual((codigo, texto), (1, "PARADA: --brazo y --base van siempre juntos"))
        self.assertEqual(self.docker.ordenes, [])
        self.assertEqual(self.correr()[0], 0, "SIN CONCLUSION: el caso bueno no termina con 0")

    def test_un_error_inesperado_se_ve(self):
        codigo, texto = self.correr()
        if codigo != 0 or "ERROR INESPERADO" in texto:
            self.fail(f"SIN CONCLUSION: el caso bueno no termina con 0: {texto}")
        with mock.patch.object(IMG, "construir", side_effect=ZeroDivisionError):
            codigo, texto = self.correr()
        self.assertEqual(codigo, 1)
        self.assertIn("ERROR INESPERADO", texto)

    def test_una_orden_que_no_responde_es_parada(self):
        self.assertEqual(self.vale(IMG.orden, ["docker", "image", "ls"], "docker image ls"), "otra:latest\n")
        with mock.patch.object(IMG.ESTRES, "ejecutar", side_effect=subprocess.TimeoutExpired(["docker"], 1)):
            self.parada("docker image ls: no responde en el plazo", IMG.orden, ["docker", "image", "ls"],
                        "docker image ls")


# --- verificar_escaneos.py --imagenes (§4.5) ------------------------------------
# Aquí y no en tests/security: allí todo .py es una batería con Docker que vigila
# verificar_ci.py, y esta prueba necesita el repo temporal y el Docker simulado
# de este fichero.
SECRETOS_FALSOS = ("contrasena_redis.txt", "redis_acl.conf", "contrasena_postgres_superusuario.txt",
                   "contrasena_migrador.txt", "contrasena_aplicacion.txt", "contrasena_plataforma.txt",
                   "clave_maestra.txt", "clave_hmac_codigos.txt", "clave_firma_tokens.txt",
                   "clave_hmac_identidades.txt", "clave_flujo_externo.txt", "google_client_id.txt",
                   "google_client_secret.txt", "smtp_usuario.txt", "smtp_contrasena.txt")
SECCIONES = ("seccion_a", "seccion_b", "seccion_c_d", "seccion_e", "seccion_f", "seccion_g", "seccion_h", "seccion_i",
             "seccion_j")
COMPOSE_ESCANEOS = ["docker", "compose", "-p", "canario_escaneos", "-f", "docker-compose.yml"]
CONFIG_COMPOSE = {
    "services": {**{s: {"build": {"context": "."}, "read_only": True} for s in ("api", "broker", "cartero", "gestion")},
                 "mailpit": {"networks": {"correo": None}}},
    "networks": {"correo": {"internal": True}}}


class DockerDeEscaneos(DockerFalso):
    """Además, las órdenes de la batería. Lo que no importa aquí contesta vacío:
    las comprobaciones de e), f) y h) dan entonces FALLA, y lo que se mira es
    qué imágenes piden."""

    def __init__(self, bateria):
        super().__init__()
        self.bateria = bateria
        self.al_limpiar = lambda: None
        self.no_responde = None

    def ejecutar(self, args, entrada=None, timeout=900, cwd=None, entorno=None):
        if args[0] == "git":
            r = subprocess.run(args, input=entrada, capture_output=True, timeout=timeout, check=False,
                               cwd=cwd or self.bateria.RAIZ, env=entorno)
            return self.bateria.R(r.returncode, r.stdout.decode("utf-8"), r.stderr.decode("utf-8"))
        self.ordenes.append(list(args))
        if self.no_responde is not None and self.no_responde in args:
            raise subprocess.TimeoutExpired(args, timeout)
        codigo, salida = getattr(self, "d_" + args[1], lambda _: (0, ""))(args)
        return self.bateria.R(codigo, salida, "" if codigo == 0 else "fallo simulado")

    def d_compose(self, args):
        if args[:6] != COMPOSE_ESCANEOS:
            return super().d_compose(args)
        if "build" in args:
            for servicio in args[args.index("build") + 1:]:
                self.imagenes[f"canario_escaneos-{servicio}"] = config_imagen((E,), ["escaneos", servicio])
            self.al_construir()
        elif "down" in args:
            self.al_limpiar()
        return 0, json.dumps(CONFIG_COMPOSE) if "config" in args else ""

    def d_tag(self, args):
        if args[2] != self.bateria.IMG_CADDY_BASE:
            return super().d_tag(args)
        # La imagen oficial de Caddy, con la etiqueta de los controles de e) y h).
        self.imagenes[args[3]] = config_imagen((E,), ["caddy oficial"])
        return 0, ""

    def d_image(self, args):
        if args[2] == "rm":
            for nombre in args[3:]:
                self.imagenes.pop(nombre, None)
            return 0, ""
        if args[2] == "inspect" and args[4] != "{{.Id}}":
            return 0, ""
        return super().d_image(args)

    def d_run(self, args):
        if "--pull" in args:
            # Las de imagenes.py al construir, que son las únicas con esa opción.
            return super().d_run(args)
        if "/x/centinela.json" in args:
            return 0, '{"centinela": "canario_escaneos"}'
        if "adapt" in args:
            return 0, '{"apps": {"http": {"servers": {}}}}'
        if "--input" in args and "cyclonedx" not in args:
            tar = self.bateria.TEMPORAL / "imagenes" / args[args.index("--input") + 1].removeprefix("/img/")
            # Como Trivy: el ImageID sale del tar que lee, no de la orden.
            with tarfile.open(tar) as archivo:
                config = json.loads(archivo.extractfile("manifest.json").read())[0]["Config"]
                contenido = archivo.extractfile(config).read()
            return 0, json.dumps({"Metadata": {"ImageID": "sha256:" + hashlib.sha256(contenido).hexdigest()}})
        return 0, "{}" if "rootfs" in args else ""


class ConBateria(ConRepo):
    """main de verificar_escaneos.py entera, con las secciones sustituidas."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.bat = IMG._cargar("canario_escaneos_en_prueba", "tests/security/verificar_escaneos.py")
        # Una sola carga para toda la clase; la carga en cada main se prueba en
        # CargaEnEscaneos.
        cls.cargar = staticmethod(cls.bat.cargar_imagenes)
        cls.img = cls.cargar()

    def setUp(self):
        super().setUp()
        self.docker = DockerDeEscaneos(self.bat)
        self.secciones = []
        (self.repo / ".git" / "info").mkdir(exist_ok=True)
        (self.repo / ".git" / "info" / "exclude").write_text("secrets/\n", encoding="utf-8")
        for nombre in SECRETOS_FALSOS:
            escribir(self.repo, f"secrets/{nombre}", "")
        temporal = self.dir / "tmp"
        temporal.mkdir()
        self.salida = self.dir / "verificacion_escaneos.txt"
        parches = [mock.patch.object(IMG.ESTRES, "ejecutar", self.docker.ejecutar),
                   mock.patch.object(self.bat, "ejecutar", self.docker.ejecutar),
                   mock.patch.object(self.bat, "RAIZ", self.repo),
                   mock.patch.object(self.bat, "SALIDA", self.salida),
                   mock.patch.object(self.bat, "DIR_SBOM", self.dir / "sbom"),
                   mock.patch.object(tempfile, "tempdir", str(temporal)),
                   # Sin red, tampoco por descuido.
                   mock.patch.object(self.bat, "leer_url", lambda *_args, **_claves: None),
                   *self.parches_de_la_carga(self.img)]
        parches += [mock.patch.object(self.bat, nombre, lambda nombre=nombre: self.secciones.append(nombre))
                    for nombre in SECCIONES]
        for parche in parches:
            parche.start()
            self.addCleanup(parche.stop)
        self.json = self.candidato()

    def parches_de_la_carga(self, img):
        return [mock.patch.object(self.bat, "cargar_imagenes", lambda: img),
                *(mock.patch.object(modulo, "RAIZ", self.repo) for modulo in (img.ESTRES, img.PRODUCCION)),
                mock.patch.object(img.ESTRES, "ejecutar", self.docker.ejecutar),
                mock.patch.object(img, "HASH_APP_BRAZO", HASH_BRAZO)]

    def correr(self, *argv):
        """main entera: (código, líneas de la consola)."""
        self.docker.ordenes.clear()
        self.secciones.clear()
        consola = io.StringIO()
        with mock.patch.object(sys, "argv", ["verificar_escaneos.py", *argv]), contextlib.redirect_stdout(consola), \
                mock.patch.multiple(self.bat, lineas_salida=[], pendientes=[], NOMBRES={}, FIJADAS=None, TEMPORAL=None,
                                    ESTADO_GIT_ARRANQUE=None), \
                mock.patch.dict(self.bat.estado, {"falla": False, "sin_conclusion": False}), \
                self.assertRaises(SystemExit) as ctx:
            self.bat.main()
        self.assertEqual(list((self.dir / "tmp").iterdir()), [], "queda la carpeta temporal")
        return ctx.exception.code, consola.getvalue().splitlines()

    def bueno(self, ruta=None):
        """El control: con el JSON del candidato, todo OK y las nueve secciones."""
        codigo, lineas = self.correr("--imagenes", str(ruta or self.json))
        if codigo != 0 or lineas[-1] != "RESULTADO GLOBAL: OK" or self.secciones != list(SECCIONES):
            self.fail(f"SIN CONCLUSION: el caso bueno no termina en OK: {lineas}")
        return lineas

    def parada_sin_escanear(self, motivo, ruta=None):
        codigo, lineas = self.correr("--imagenes", str(ruta or self.json))
        self.assertEqual([x for x in lineas if x.startswith(("PARADA", "ERROR INESPERADO"))], [f"PARADA: {motivo}"])
        self.assertEqual((codigo, lineas[-1]), (1, "RESULTADO GLOBAL: NO OK (PARADA)"))
        self.assertEqual(self.secciones, [])
        self.assertEqual([o for o in self.docker.ordenes if "build" in o or o[1] == "run"], [])
        return lineas

    def con_json(self, cambio):
        """El JSON del candidato con un cambio, en otro fichero."""
        datos = json.loads(self.json.read_bytes())
        cambio(datos["servicios"])
        ruta = self.dir / "cambiado.json"
        ruta.write_bytes(json.dumps(datos).encode())
        return ruta


class EscaneosFijados(ConBateria):
    """--imagenes a través de main: antes de la primera sección, cada fallo es
    PARADA con su motivo exacto y sin haber construido ni escaneado nada."""

    # --- el recorrido bueno ---
    def test_imprime_los_seis_digests_y_el_sha256_del_json(self):
        lineas = self.bueno()
        anotado = json.loads(self.json.read_bytes())["servicios"]
        identidad = [f"=== identidad de las seis imagenes (candidato, commit {self.p})",
                     *(f"   {s} ({anotado[s]['digest']})"
                       for s in ("redis", "postgres", "api", "broker", "gestion", "caddy")),
                     "   SHA-256 de imagenes.json: " + hashlib.sha256(self.json.read_bytes()).hexdigest()]
        i = lineas.index(identidad[0])
        self.assertEqual(lineas[i - 2:i], [
            "PASA  el commit de las imagenes es HEAD o un antepasado con solo docs/ de diferencia",
            "PASA  las seis imagenes tienen el digest de configuracion y el .Id anotados en el JSON"])
        self.assertEqual(lineas[:i - 2], ["=== imagenes ya construidas (--imagenes)", f"=== commit: {self.p}"])
        self.assertEqual(lineas[i:i + 8], identidad)
        self.assertIn("PASA  tras la limpieza, los seis nombres de imagen siguen con su .Id", lineas)
        # Y también en verificacion_escaneos.txt.
        self.assertEqual(self.salida.read_text(encoding="utf-8").splitlines(), lineas)

    def test_sin_la_opcion_no_se_carga_ni_se_comprueba_nada(self):
        with mock.patch.object(self.bat, "cargar_imagenes", side_effect=AssertionError("no se pidio --imagenes")):
            codigo, lineas = self.correr()
        self.assertEqual((codigo, self.secciones), (0, list(SECCIONES)))
        self.assertEqual(lineas, [
            "=== s) limpieza", "down -v --rmi local -> codigo 0",
            "PASA  s) ningun contenedor con prefijo canario_escaneos",
            "PASA  s) ningun red con prefijo canario_escaneos",
            "PASA  s) ningun volumen con prefijo canario_escaneos",
            "PASA  s) ningun imagen con prefijo canario_escaneos",
            "PASA  s) la bateria no ha modificado el repo (git status igual al del arranque)",
            "PENDIENTES (no cambian el resultado global): 0", "RESULTADO GLOBAL: OK"])
        self.assertEqual([o for o in self.docker.ordenes if o[1] == "save" or "{{.Id}}" in o], [])

    def test_argumentos_que_no_son_la_opcion(self):
        """Sin esto, una opción mal escrita escanearía otras imágenes, las que
        construye la batería, y podría terminar en OK."""
        self.bueno()
        ruta = str(self.json)
        for argv in (["--imagenez", ruta], [ruta], ["--imagenes"], ["--imag", ruta], ["--imagenes", ruta, "x"]):
            with self.subTest(argv=argv):
                error = io.StringIO()
                with contextlib.redirect_stderr(error):
                    codigo, lineas = self.correr(*argv)
                self.assertEqual((codigo, lineas, self.docker.ordenes, self.secciones), (2, [], [], []))
                self.assertIn("error: ", error.getvalue())
        self.bueno()

    def test_el_commit_de_la_consola_es_head_y_no_el_del_json(self):
        congelacion = commit(self.repo, {"docs/c.md": "c\n"}, "docs: congelacion")
        lineas = self.bueno()
        self.assertEqual([x for x in lineas if x.startswith("=== commit")], [f"=== commit: {congelacion}"])
        self.assertIn(f"PASA  el commit no cambia durante la prueba ({congelacion})", lineas)

    def test_un_commit_a_mitad_es_falla(self):
        self.bueno()
        nuevos = []
        # Solo docs/ y con commit: ni la regla del commit ni git status lo ven.
        with mock.patch.object(self.bat, "seccion_e",
                               lambda: nuevos.append(commit(self.repo, {"docs/c.md": "c\n"}, "docs: otro"))):
            codigo, lineas = self.correr("--imagenes", str(self.json))
        self.assertEqual([x for x in lineas if x.startswith(("FALLA", "SIN CONCLUSION", "PARADA"))],
                         [f"FALLA el commit cambia durante la prueba: {self.p} -> {nuevos[0]}"])
        self.assertEqual((codigo, lineas[-1]), (1, "RESULTADO GLOBAL: NO OK (hay FALLA o SIN CONCLUSION)"))

    def test_un_commit_final_que_no_se_lee_no_es_pasa(self):
        self.bueno()
        with mock.patch.object(self.img.ESTRES, "head_repo", side_effect=[self.p, None]):
            codigo, lineas = self.correr("--imagenes", str(self.json))
        self.assertEqual([x for x in lineas if x.startswith(("FALLA", "SIN CONCLUSION", "PARADA"))],
                         ["SIN CONCLUSION no se pudo leer el commit al terminar"])
        self.assertEqual((codigo, lineas[-1]), (1, "RESULTADO GLOBAL: NO OK (hay FALLA o SIN CONCLUSION)"))

    def test_cada_servicio_con_su_id(self):
        vistos = []
        with mock.patch.object(self.bat, "seccion_a", lambda: vistos.append(dict(self.bat.NOMBRES))):
            codigo, lineas = self.correr("--imagenes", str(self.json))
        self.assertEqual(codigo, 0, lineas)
        anotado = json.loads(self.json.read_bytes())["servicios"]
        cuatro = {s: anotado[s]["id"] for s in ("api", "caddy", "postgres", "redis")}
        self.assertEqual(len(set(cuatro.values())), 4, "SIN CONCLUSION: dos servicios comparten .Id")
        self.assertEqual({s: v for s, v in vistos[0].items() if s in anotado or s == "mailpit"}, cuatro)

    def test_el_ci_lanza_la_bateria_sin_opciones(self):
        texto = (RAIZ_REAL / "tests" / "security" / "ejecutar_ci.py").read_text(encoding="utf-8")
        self.assertEqual(texto.count("ejecutar_a_fichero([python, \"-I\", str(guion)], temporal"), 1)
        self.assertNotIn("--imagenes", texto)

    # --- el JSON y git ---
    def test_el_json_de_un_brazo(self):
        self.bueno()
        self.pasar_a_brazo()
        self.vale(IMG.construir, self.dir / "brazo", self.json)
        self.parada_sin_escanear("--imagenes: el JSON es el de un brazo y tiene que ser el del candidato",
                                 self.dir / "brazo" / "imagenes.json")

    def test_un_json_que_no_vale(self):
        self.bueno()
        malo = self.dir / "malo.json"
        malo.write_bytes(self.json.read_bytes()[:-20])
        self.parada_sin_escanear("el JSON de imagenes no se puede leer: esa construccion no vale", malo)
        self.parada_sin_escanear("el JSON de imagenes no vale: digests anotados: faltan ['caddy'] y sobran []",
                                 self.con_json(lambda s: s.pop("caddy")))
        malo.unlink()
        _, lineas = self.correr("--imagenes", str(malo))
        self.assertEqual([x[:59] for x in lineas if x.startswith(("PARADA", "ERROR"))],
                         ["PARADA: leer el JSON de imagenes: FileNotFoundError: [Errno"])
        self.assertEqual(self.secciones, [])

    def test_la_regla_del_commit(self):
        commit(self.repo, {"docs/c.md": "c\n"}, "docs: congelacion")
        self.bueno()
        commit(self.repo, {"tests/t.py": "t = 2\n"}, "test: otro")
        self.parada_sin_escanear("entre el commit del JSON de imagenes y HEAD cambia algo fuera de docs/: "
                                 "['tests/t.py']")

    def test_las_guardas_de_git(self):
        self.bueno()
        escribir(self.repo, "docs/d.md", "otro\n")
        self.parada_sin_escanear(f"git status --porcelain no esta vacio: el arbol tiene que estar limpio para medir el "
                                 f"commit {self.p} (1 rutas:  M docs/d.md)")
        escribir(self.repo, "docs/d.md", "d\n")
        self.bueno()
        escribir(self.repo, "proxy/estatico/tls.key", "x")
        self.parada_sin_escanear("hay ficheros ignorados por git en lo que copian las imagenes: proxy/estatico/tls.key")

    def test_desde_la_raiz_de_otro_repositorio(self):
        self.bueno()
        otro = self.dir / "otro"
        shutil.copytree(self.repo, otro)
        with mock.patch.object(self.bat, "RAIZ", otro):
            self.parada_sin_escanear("--imagenes: hay que ejecutarla desde la raiz de su propio repositorio")

    # --- las seis imágenes ---
    def test_cada_digest_cambiado(self):
        self.bueno()
        for servicios, motivo in DIGESTS_CAMBIADOS:
            with self.subTest(servicios=servicios):
                self.parada_sin_escanear(motivo, self.con_json(
                    lambda s, servicios=servicios: [s[x].update(digest=E) for x in servicios]))
        self.bueno()

    def test_cada_id_cambiado_con_el_digest_intacto(self):
        self.bueno()
        for servicio in ("redis", "postgres", "api", "broker", "gestion", "caddy"):
            with self.subTest(servicio=servicio):
                self.parada_sin_escanear(
                    "antes de escanear, hay nombres de imagen sin su .Id anotado: "
                    f"['canario_q13-{servicio}:{self.p[:12]} ya no tiene su .Id']",
                    self.con_json(lambda s, servicio=servicio: s[servicio].update(id=E)))
        self.bueno()

    def test_cada_imagen_ausente(self):
        self.bueno()
        for servicio in ("redis", "postgres", "api", "broker", "gestion", "caddy"):
            with self.subTest(servicio=servicio):
                nombre = f"canario_q13-{servicio}:{self.p[:12]}"
                config = self.docker.imagenes.pop(nombre)
                self.parada_sin_escanear(f"docker save de {nombre} falla (codigo 1): 'fallo simulado'")
                self.docker.imagenes[nombre] = config
        self.bueno()

    def test_un_nombre_movido_a_otra_imagen(self):
        self.bueno()
        with mock.patch.dict(self.docker.imagenes, {f"canario_q13-gestion:{self.p[:12]}": CONFIG_CADDY}):
            self.parada_sin_escanear("digests leidos: api, broker y gestion no son la misma imagen")

    def test_docker_save_que_no_responde(self):
        self.bueno()
        self.docker.no_responde = "save"
        self.parada_sin_escanear(f"docker save de canario_q13-redis:{self.p[:12]}: no responde en el plazo")

    def test_una_imagen_perdida_en_la_limpieza_es_falla(self):
        self.bueno()
        for servicio in ("redis", "postgres", "api", "broker", "gestion", "caddy"):
            with self.subTest(servicio=servicio):
                nombre = f"canario_q13-{servicio}:{self.p[:12]}"
                config = self.docker.imagenes[nombre]
                self.docker.al_limpiar = lambda nombre=nombre: self.docker.imagenes.pop(nombre)
                codigo, lineas = self.correr("--imagenes", str(self.json))
                fallos = [x for x in lineas if x.startswith("FALLA")]
                perdida = f"docker image inspect de {nombre} falla (codigo 1): 'fallo simulado'"
                self.assertEqual(fallos, [("FALLA tras la limpieza, los seis nombres de imagen siguen con su .Id "
                                           f"[\"{perdida}\"]")])
                self.assertEqual((codigo, lineas[-1]), (1, "RESULTADO GLOBAL: NO OK (hay FALLA o SIN CONCLUSION)"))
                self.docker.al_limpiar = lambda: None
                self.docker.imagenes[nombre] = config


class SeccionesFijadas(ConBateria):
    """Las secciones que usan imágenes, e), f) y h), de verdad: qué construyen y
    qué miran. Las demás no usan ninguna de las cinco."""

    CINCO = ("/img/api.tar", "/img/caddy.tar", "/img/postgres.tar", "/img/redis.tar", "/img/mailpit.tar")

    def setUp(self):
        reales = {n: getattr(self.bat, n) for n in ("seccion_e", "seccion_f", "seccion_h")}
        super().setUp()

        def caddyfile(destino, _cambios):
            escribir(destino, "Caddyfile", "x\n")
            return destino / "Caddyfile"

        for parche in (*(mock.patch.object(self.bat, n, f) for n, f in reales.items()),
                       mock.patch.object(self.bat, "caddyfile_control", caddyfile),
                       # Del lock de la SPA, no de una imagen.
                       mock.patch.object(self.bat, "seccion_h_spa", lambda _volumen: None),
                       mock.patch.object(self.bat, "VEX", RAIZ_REAL / "tests" / "security" / "canario.openvex.json"),
                       mock.patch.object(self.bat, "DOCKERFILE_API", RAIZ_REAL / "Dockerfile")):
            parche.start()
            self.addCleanup(parche.stop)

    # Escrita a mano: una lectura de la imagen de otro servicio cambia la lista.
    COMPARADOR = '-c while [ "$#" -gt 1 '
    USOS = (
        ("postgres", "-c test -e /usr/local/"), ("postgres", "{{.Config.User}}"), ("caddy", "-c apk info -e curl >/"),
        ("postgres", "{{json .Config.Env}}"),
        ("api", COMPARADOR), ("api", "/var/lib/dpkg/status"),
        ("caddy", COMPARADOR), ("caddy", "/lib/apk/db/installed"),
        ("postgres", COMPARADOR), ("postgres", "/lib/apk/db/installed"),
        ("redis", COMPARADOR), ("redis", "/lib/apk/db/installed"),
        ("canario_escaneos-mailpit", COMPARADOR), ("canario_escaneos-mailpit", "/lib/apk/db/installed"),
        ("redis", "{{.Config.User}}"), ("canario_escaneos-mailpit", "{{.Config.User}}"),
        ("redis", "/etc/passwd"), ("canario_escaneos-mailpit", "/etc/passwd"),
        # El contenedor del que se copia el binario de Caddy (docker create, sin
        # orden propia), cuál es la orden caddy, con qué arranca la imagen, su
        # versión y sus módulos.
        ("caddy", ""), ("caddy", "-c command -v caddy"),
        ("caddy", "[{{json .Config.Entrypoint}},{{json .Config.Cmd}}]"),
        ("caddy", "version"), ("caddy", "list-modules"),
        # f): la configuración local, los tres controles, la de producción, el
        # usuario de la api y los dos Caddy de la prueba de ALPN.
        ("caddy", "adapt --config /etc/ca"), ("caddy", "adapt --config /c/Cadd"), ("caddy", "adapt --config /c/Cadd"),
        ("caddy", "adapt --config /c/Cadd"), ("caddy", "adapt --config /etc/ca"), ("api", "{{.Config.User}}"),
        ("caddy", ""), ("caddy", ""))

    def recorrido(self, *argv):
        """Las líneas de un recorrido que llega al final de h)."""
        _, lineas = self.correr(*argv)
        if any(x.startswith(("PARADA", "ERROR", "SIN CONCLUSION seccion")) for x in lineas) or \
                "=== h) SBOM CycloneDX por imagen" not in lineas:
            self.fail(f"SIN CONCLUSION: el recorrido no llega al final: {lineas}")
        return lineas

    def usadas(self, orden="run"):
        """Las imágenes propias que nombran las órdenes de docker de ese tipo."""
        propias = {n: n for n in self.docker.imagenes} | {f"canario_escaneos-{s}": f"canario_escaneos-{s}" for s in (
            "api", "caddy", "postgres", "redis", "mailpit")}
        propias |= {v["id"]: s for s, v in json.loads(self.json.read_bytes())["servicios"].items()
                    if s in ("api", "caddy", "postgres", "redis")}
        return {propias[a] for o in self.docker.ordenes if o[1] == orden for a in o if a in propias}

    def usos(self):
        """(imagen, qué se le pide) de cada inspect, run y create de una imagen
        propia, en orden: las anotadas, por su servicio; las que construye la
        batería, por su nombre. De la orden, solo el comienzo."""
        servicio = {f"canario_escaneos-{s}": f"canario_escaneos-{s}"
                    for s in ("api", "caddy", "postgres", "redis", "mailpit")}
        servicio |= {v["id"]: s for s, v in json.loads(self.json.read_bytes())["servicios"].items()
                     if s in ("api", "caddy", "postgres", "redis")}
        usos = []
        for o in self.docker.ordenes:
            if o[1] in ("run", "create") or (o[1:3] == ["image", "inspect"] and o[4] != "{{.Id}}"):
                for a in (x for x in o if x in servicio):
                    usos.append((servicio[a], o[4] if o[1] == "image" else " ".join(o[o.index(a) + 1:])[:22]))
        return usos

    def escaneadas(self, formato):
        return [o[o.index("--input") + 1] for o in self.docker.ordenes if "--input" in o and formato in o
                and (formato == "cyclonedx" or "/vex/canario.openvex.json" in o)]

    def test_solo_se_construye_mailpit_y_se_miran_las_anotadas(self):
        lineas = self.recorrido("--imagenes", str(self.json))
        self.assertEqual([o for o in self.docker.ordenes if "build" in o],
                         [[*COMPOSE_ESCANEOS, "--profile", "desarrollo", "build", "mailpit"]])
        self.assertEqual(self.usos(), list(self.USOS))
        # La última es la imagen oficial de Caddy, el control del binario de Go.
        self.assertEqual([o[4] for o in self.docker.ordenes if o[1] == "save"],
                         [*(f"canario_q13-{s}:{self.p[:12]}" for s in ("redis", "postgres", "api", "broker", "gestion",
                                                                       "caddy")), "canario_escaneos-mailpit",
                          "canario_escaneos-control_go"])
        self.assertEqual(self.escaneadas("json"), list(self.CINCO))
        self.assertEqual(self.escaneadas("cyclonedx"), [*self.CINCO, "/img/control_go.tar"])
        anotado = json.loads(self.json.read_bytes())["servicios"]
        self.assertEqual([x for x in lineas if "la imagen que ha escaneado Trivy" in x],
                         [f"PASA  e) {s}: la imagen que ha escaneado Trivy es la anotada en el JSON "
                          f"({anotado[s]['digest']})" for s in ("api", "caddy", "postgres", "redis")])
        self.assertIn("PASA  tras la limpieza, los seis nombres de imagen siguen con su .Id", lineas)

    def test_sin_la_opcion_se_construyen_las_cinco(self):
        lineas = self.recorrido()
        self.assertEqual([o for o in self.docker.ordenes if "build" in o],
                         [[*COMPOSE_ESCANEOS, "--profile", "desarrollo", "build", "redis", "postgres", "api", "caddy",
                           "mailpit"]])
        cinco = {f"canario_escaneos-{s}" for s in ("api", "caddy", "postgres", "redis", "mailpit")}
        self.assertEqual((self.usadas(), self.usadas("save")), (cinco, cinco))
        self.assertEqual(self.escaneadas("json"), list(self.CINCO))
        self.assertEqual([x for x in lineas if "anotada en el JSON" in x or "siguen con su .Id" in x], [])

    def test_un_tar_cambiado_despues_de_comprobarlo_es_falla(self):
        self.recorrido("--imagenes", str(self.json))
        otra = config_imagen((A,), ["otra"])
        digest = "sha256:" + hashlib.sha256(json.dumps(otra).encode()).hexdigest()
        for servicio in ("api", "caddy", "postgres", "redis"):
            with self.subTest(servicio=servicio):
                # Al construir mailpit, que es después de fijar_imagenes.
                self.docker.al_construir = lambda servicio=servicio: escribir_tar(
                    self.bat.TEMPORAL / "imagenes" / f"{servicio}.tar", otra)
                lineas = self.recorrido("--imagenes", str(self.json))
                self.assertEqual([x for x in lineas if x.startswith("FALLA") and "anotada en el JSON" in x],
                                 [(f"FALLA e) {servicio}: la imagen que ha escaneado Trivy es la anotada en el JSON "
                                   f"({digest})")])

    def test_un_vex_sin_la_lista_statements_es_parada(self):
        # El control: con el VEX real, que lleva la lista vacía, llega al final.
        self.recorrido("--imagenes", str(self.json))
        for documento in ({"version": 16}, {"statements": None}, {"statements": {}}, []):
            with self.subTest(documento=documento):
                ruta = self.dir / "canario.openvex.json"
                ruta.write_text(json.dumps(documento), encoding="utf-8")
                with mock.patch.object(self.bat, "VEX", ruta):
                    codigo, lineas = self.correr("--imagenes", str(self.json))
                self.assertEqual([x for x in lineas if x.startswith(("PARADA", "ERROR INESPERADO"))],
                                 ["PARADA: el VEX no tiene la lista statements"])
                self.assertEqual((codigo, lineas[-1]), (1, "RESULTADO GLOBAL: NO OK (PARADA)"))


class CargaEnEscaneos(ConBateria):
    """La carga cruzada: imagenes.py trae otras copias de los módulos, cada una
    con su clase Parada, y un fallo suyo tiene que salir como PARADA."""

    def test_una_sola_parada_y_una_sola_salida(self):
        self.assertIs(self.img.Parada, self.bat.Parada)
        self.assertIs(self.img.ESTRES.Parada, self.bat.Parada)
        self.assertIs(self.img.p, self.bat.p)
        # La de esta prueba es otra: si fueran la misma, no se probaría nada.
        self.assertIsNot(IMG.Parada, self.bat.Parada)

    def test_main_la_carga_de_verdad(self):
        """Sin la carga compartida de la clase. El repo de esa copia es el de
        verdad, así que tiene que verse que no es el temporal."""
        self.bueno()
        with mock.patch.object(self.bat, "cargar_imagenes", self.cargar):
            self.parada_sin_escanear("--imagenes: hay que ejecutarla desde la raiz de su propio repositorio")

    def test_una_parada_de_las_otras_copias(self):
        self.bueno()
        for modulo, nombre, clase in ((self.img.PRODUCCION, "git_bytes", self.img.PRODUCCION.Parada),
                                      (self.img.ESTRES, "head_repo", self.img.ESTRES.Parada)):
            with self.subTest(nombre=nombre), mock.patch.object(modulo, nombre, side_effect=clase("motivo ajeno")):
                self.parada_sin_escanear("motivo ajeno")

    def test_imagenes_que_no_se_puede_cargar(self):
        self.bueno()
        real = self.bat.importlib.util.spec_from_file_location
        for fallo, motivo in ((SystemExit("PARADA: tests/x.py no existe o no es un fichero normal"),
                               "tests/x.py no existe o no es un fichero normal"),
                              (ImportError("x"), "no se puede cargar tests/estres/imagenes.py: ImportError: x")):
            with self.subTest(motivo=motivo), mock.patch.object(self.bat, "cargar_imagenes", self.cargar), \
                    mock.patch.object(self.bat.importlib.util, "spec_from_file_location", side_effect=fallo):
                self.parada_sin_escanear(motivo)
        self.assertIs(self.bat.importlib.util.spec_from_file_location, real)
        with mock.patch.object(self.bat, "cargar_imagenes", self.cargar), \
                mock.patch.object(self.bat, "__file__", str(self.repo / "tests" / "security" / "x.py")):
            self.parada_sin_escanear("no se puede cargar tests/estres/imagenes.py: FileNotFoundError: "
                                     + self.no_existe(self.repo / "tests" / "estres" / "imagenes.py"))
            (self.repo / "tests" / "estres" / "imagenes.py").mkdir(parents=True)
            self.parada_sin_escanear("tests/estres/imagenes.py no es un fichero normal")

    @staticmethod
    def no_existe(ruta):
        """El texto del sistema operativo, que cambia con el idioma de Windows."""
        try:
            os.lstat(ruta)
        except OSError as e:
            return str(e)
        raise RuntimeError("SIN CONCLUSION: la ruta existe")


if __name__ == "__main__":
    unittest.main()
