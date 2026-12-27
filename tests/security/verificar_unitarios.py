"""Batería de las pruebas unitarias (tests/unit/): la lógica pura de app/ sin
base de datos, sin Redis y sin red.

Qué comprueba:
a) Controles del propio ejecutor: un directorio con una prueba que falla a
   propósito debe salir con código 1 y uno vacío con 5 (unittest en Python
   3.12 sale con 5 si no ejecuta nada). Si alguno no se cumple, el resto no
   tendría conclusión.
b) Las pruebas unitarias pasan dentro de la imagen de la API (Python y
   dependencias exactos de producción), con el número EXACTO de pruebas por
   fichero: un fichero que unittest no descubra se saltaría en silencio y los
   demás seguirían pasando.
c) Mutantes: una copia de app/ con un cambio que rompe una medida de
   seguridad debe hacer fallar la prueba que la cubre. Una prueba que nunca
   se ha visto fallar no demuestra nada. Antes, dos controles: la copia sin
   mutar pasa (el montaje de la copia no rompe nada) y una copia que no se
   puede importar falla (la copia montada es la que se usa). Si el texto que
   se muta no aparece exactamente una vez, SIN CONCLUSION: un mutante que no
   cambia nada no prueba nada.
b2) Cobertura de líneas de app/ con esas mismas pruebas, medida con coverage en
   una imagen que lleva las capas exactas de la de la API y, encima, solo
   coverage. Va después de c) para que un fallo suyo no se salte los mutantes.
   Controles antes de medir: las capas, una app/ sintética con un resultado
   conocido (3 líneas de 6) y el comparador con el suelo. La medida real solo
   cuenta con código 0, el número exacto de pruebas y los 28 ficheros de app/ en
   el informe; si algo falla, SIN CONCLUSION. El suelo es un freno a los
   retrocesos, no un requisito.
s) Limpieza: las imágenes construidas se borran y el repositorio queda igual.

Cómo se ejecuta (desde la raíz del repositorio, en PowerShell, con Docker en
marcha):

    python tests/security/verificar_unitarios.py

No necesita los secretos ni levanta servicios: construye la imagen de la API
con la etiqueta canario_unitarios-api:prueba (y la de cobertura,
canario_unitarios-cobertura:prueba, que descarga coverage de PyPI con sus
hashes) y ejecuta cada pasada en un contenedor efímero sin red, de solo lectura
(con /tmp en memoria), sin capacidades y con el código montado en solo lectura.
Las copias de app/ y los controles se escriben en un directorio temporal del
sistema, nunca dentro del repositorio, y se borran al terminar. La salida
completa se guarda en verificacion_unitarios.txt dentro del directorio temporal
del sistema, y el informe de cobertura, en canario_cobertura.xml, en el mismo
sitio (en el CI lo publica tests/security/ejecutar_ci.py). El código de salida
es 0 solo si el resultado global es OK.

Solo usa la biblioteca estándar.
"""
import importlib.util
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import traceback
import xml.etree.ElementTree as ET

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
PROYECTO = "canario_unitarios"
IMAGEN = f"{PROYECTO}-api:prueba"
SALIDA = pathlib.Path(tempfile.gettempdir()) / "verificacion_unitarios.txt"
# b2) La imagen con coverage: mismo prefijo, para que las precondiciones y la
# limpieza la vean.
IMAGEN_COBERTURA = f"{PROYECTO}-cobertura:prueba"
# El informe que publica ejecutar_ci.py (ORIGEN_COBERTURA es una copia de esta
# línea y verificar_ci.py las compara).
COBERTURA_XML = pathlib.Path(tempfile.gettempdir()) / "canario_cobertura.xml"

lineas_salida = []
estado = {"falla": False, "sin_conclusion": False}

# ---------------------------------------------------------------------------
# Oráculos literales
# ---------------------------------------------------------------------------
# Pruebas por fichero de tests/unit/. Al añadir o quitar una prueba hay que
# cambiar este número a mano: es lo que hace visible un fichero que no corre.
PRUEBAS_POR_FICHERO = {
    "test_arranque": 4,
    "test_avisos": 6,
    "test_bd": 9,
    "test_capas": 3,
    "test_cartero": 18,
    "test_claves": 7,
    "test_cliente_broker": 12,
    "test_correo": 7,
    "test_cripto": 42,
    "test_denuncias": 10,
    "test_ejecutor_hashes": 16,
    "test_errores": 11,
    "test_externo": 16,
    "test_frontera": 12,
    "test_instruccion": 33,
    "test_limitador": 36,
    "test_login": 8,
    "test_login_externo": 27,
    "test_mamparo": 15,
    "test_personal": 8,
    "test_proveedores_externos": 18,
    "test_rutas_externo": 20,
    "test_solicitudes": 9,
    "test_tokens": 10,
    "test_transporte": 18,
    "test_validacion": 8,
    "test_web": 23,
}
# Con el arreglo R1, todo hash exige el ejecutor de Argon2 instalado: las
# pruebas que llegan a un hash lo crean con personal.iniciar_ejecutor_hashes
# y lo instalan con mock.patch.object sobre personal._ejecutor (test_login y
# test_login_externo.LoQueRevocaLosVinculos.test_cambio_de_contrasena).
TOTAL_PRUEBAS = 406
SALIDA_SIN_PRUEBAS = 5  # unittest de Python 3.12: "NO TESTS RAN"

# b2) Cobertura. Los .py de app/ que tiene que llevar el informe, también los
# que ninguna prueba importa: sin este número, un fichero que coverage dejara
# fuera subiría el porcentaje sin que nadie lo viera. Al añadir o quitar un
# fichero de app/ se cambia a mano, aquí y en verificar_ci.py.
FICHEROS_APP = 28
# Suelo en décimas de punto (623 es 62,3 %), entero para no comparar reales. Es
# un freno a los retrocesos, no un requisito: se fija a mano, aquí y en
# verificar_ci.py, con la medida menos 10 décimas y su fecha.
# Medida del 27 de diciembre de 2026: 75,7 % (3208 de 4236).
SUELO_COBERTURA = 747
# La imagen de cobertura. La primera etapa es la misma base que la de la API
# (verificar_ci.py compara los dos FROM) y solo instala coverage, con hashes y
# solo wheels. La segunda parte de la imagen de la API que acaba de construir
# esta batería: es local, así que no tiene digest que fijar, y por eso se
# comprueba con sus capas que es exactamente esa (capas_debajo). No se publica
# ni se despliega. /opt/cobertura queda fuera de /opt/venv y solo se ve con
# PYTHONPATH: el entorno de la API no cambia.
DOCKERFILE_COBERTURA = (
    "FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS cobertura\n"
    "COPY requisitos_cobertura.txt /tmp/requisitos.txt\n"
    "RUN python -m pip install --no-cache-dir --require-hashes --only-binary :all: --no-deps --target /cov "
    "-r /tmp/requisitos.txt\n"
    "FROM canario_unitarios-api:prueba\n"
    "COPY --from=cobertura /cov /opt/cobertura\n"
)
# Se ejecuta dentro del contenedor, con python -c. --source con el directorio
# cuenta también los ficheros que ninguna prueba importa. --rcfile=/dev/null en
# las dos órdenes: ningún .coveragerc, setup.cfg, tox.ini ni pyproject.toml
# puede excluir nada. La salida de las pruebas va a stderr, para que stdout
# lleve solo el XML, y si las pruebas no salen con 0 no hay informe.
GUION_COBERTURA = '''import subprocess
import sys

COBERTURA = [sys.executable, "-m", "coverage"]
pruebas = subprocess.run([*COBERTURA, "run", "--rcfile=/dev/null", "--source", "/srv/app", "-m", "unittest", "discover",
                          "-s", "/pruebas", "-t", "/pruebas", "-v"], stdout=sys.stderr, check=False)
if pruebas.returncode != 0:
    sys.exit(pruebas.returncode)
sys.exit(subprocess.run([*COBERTURA, "xml", "--rcfile=/dev/null", "-o", "-"], check=False).returncode)
'''
# Control sintético: 6 sentencias y 3 ejecutadas, contadas a mano. __init__.py
# lleva solo un docstring, como el de app/ (0 sentencias, y aun así tiene que
# salir en el informe); medido.py tiene 4 y la prueba ejecuta 3; sin_importar.py
# tiene 2 y no lo importa nadie. Si coverage no contara los ficheros sin
# importar, saldrían 3 de 4 (75,0 %) y no 3 de 6 (50,0 %).
APP_SINTETICA = {
    "__init__.py": '"""Paquete sintético."""\n',
    "medido.py": "def positivo(numero):\n    if numero > 0:\n        return True\n    return False\n",
    "sin_importar.py": "UNO = 1\nDOS = 2\n",
}
PRUEBA_SINTETICA = '''import unittest

from app import medido


class Control(unittest.TestCase):
    def test_positivo(self):
        self.assertTrue(medido.positivo(1))
'''
MEDIDA_SINTETICA = (3, 6, 3)  # líneas cubiertas, líneas válidas y ficheros

B = chr(92)  # barra invertida, para escribir el texto exacto del fuente sin escapes
# Mutantes: (fichero de app/, texto exacto, sustituto, prueba que debe fallar, qué rompe).
# La prueba va con su identificador completo (fichero.Clase.metodo): hay
# métodos con el mismo nombre en ficheros distintos.
MUTANTES = [
    ("instruccion.py", "if desde < 0 or not fragmento", "if not fragmento",
     "test_instruccion.Tachar.test_desde_negativo", "tachar acepta posiciones negativas (contadas desde el final)"),
    ("validacion.py", B + "x7f-" + B + "x9f", B + "x7f",
     "test_validacion.TextoLinea.test_bordes_rechazados", "texto_linea admite los controles C1"),
    ("limitador.py", "LIMITE_MAXIMO = 1_000_000", "LIMITE_MAXIMO = 10_000_000",
     "test_limitador.CargarLimites.test_errores", "CANARIO_LIMITES admite mas de un millon de peticiones"),
    ("claves.py", "if leidas[primero] == leidas[segundo]:", "if False:",
     "test_claves.Carga.test_iguales", "dos claves del servidor iguales"),
    ("tokens.py", 'if completo["header"] != CABECERA or set(claims)', 'if set(claims)',
     "test_tokens.Verificar.test_cabecera_exacta", "el JWT se acepta con cualquier typ y con kid o jku"),
    ("tokens.py", ' or set(claims) != set(CLAIMS):', ':',
     "test_tokens.Verificar.test_claims_exactos", "el JWT se acepta con claims de mas (un rol)"),
    ("tokens.py", " or exp != iat + DURACION_ACCESO:", ":",
     "test_tokens.Verificar.test_caducidad_y_duracion", "el JWT se acepta aunque dure una hora"),
    ("tokens.py", '"strict_aud": True', '"strict_aud": False',
     "test_tokens.Verificar.test_audiencia_y_emisor", "el JWT se acepta con aud en una lista"),
    ("cripto.py", "BLOQUE_RELLENO = 256", "BLOQUE_RELLENO = 128",
     "test_cripto.Relleno.test_literales", "relleno en tramos de 128 bytes"),
    ("denuncias.py", '            or type(contenido["v"]) is not int\n', "",
     "test_denuncias.Deserializar.test_formato_desconocido", 'deserializar admite {"v": true}'),
    ("bd.py", "SQL_FIJAR_CONTEXTO = \"select set_config('app.empresa_id', %s, true)\"",
     "SQL_FIJAR_CONTEXTO = \"select set_config('app.empresa_id', %s, false)\"",
     "test_bd.FijarContexto.test_local_a_la_transaccion_y_enlazado",
     "el contexto de empresa dura toda la sesion y pasa a la peticion siguiente"),
    ("bd.py", '    if valor not in (None, ""):', "    if False:",
     "test_bd.ConexionDevueltaAlPool.test_con_contexto_se_descarta",
     "una conexion con contexto de empresa vuelve al pool"),
    ("verificacion_arranque.py", "atributos == (False, False, False, False, False)", "atributos[0] is False",
     "test_arranque.Comprobar.test_cada_desviacion_su_identificador", "el arranque acepta un rol con BYPASSRLS"),
    ("personal.py", "if reservada is None or not contrasena_ok or paso is None:", "if reservada is None or paso is None:",
     "test_login.ComprobarFactores.test_contrasena_incorrecta", "el login no exige la contrasena"),
    ("personal.py", "    paso = cripto.verificar_totp(secreto, codigo, instante)\n    if reservada is None",
     ("    paso = cripto.verificar_totp(secreto, codigo, instante) if reservada is not None else None\n"
      "    if reservada is None"),
     "test_login.ComprobarFactores.test_mismo_trabajo_en_todos_los_caminos",
     "sin cuenta no se calcula el TOTP (el tiempo delata si la cuenta existe)"),
    ("rutas_personal.py", "    peticion.state.sesion_personal = sesion\n", "",
     "test_errores.AccesoDenegadoPorLaAplicacion.test_instructor_en_ruta_de_admin",
     "la sesion no llega al manejador: un 403 del personal no deja evento"),
    ("rutas_personal.py", 'f"{nombre}={_id_para_registro(valor)}"', 'f"{nombre}={valor}"',
     "test_errores.AccesoDenegadoPorLaAplicacion.test_salto_de_linea_en_la_ruta_no_llega_al_log",
     "el id de la ruta llega tal cual al log (un %0A inyecta una linea)"),
    # Páginas del denunciante (app/rutas_web.py).
    ("rutas_web.py", "    autoescape=True,\n", "    autoescape=False,\n",
     "test_web.Plantillas.test_autoescape", "las plantillas no escapan lo que escribe el usuario (XSS)"),
    ("rutas_web.py", '    if cabeceras.get("origin") != origen_web:\n        return False\n', "",
     "test_web.Origen.test_comprobacion", "un formulario enviado desde otro sitio se acepta (CSRF)"),
    ("rutas_web.py", 'sitio is None or sitio == "same-origin"', 'sitio is None or sitio != "cross-site"',
     "test_web.Origen.test_comprobacion", "se acepta un envio same-site, como el del 8443"),
    ("rutas_web.py", ("        if not origen_aceptado(peticion.headers, peticion.app.state.origen_web):\n"
                      "            raise HTTPException(403)\n"), "",
     "test_web.Dependencia.test_origen_antes_del_cuerpo", "el POST no comprueba el origen antes de leer el cuerpo"),
    ("rutas_web.py", "    if not _CUERPO_URLENCODED.fullmatch(cuerpo):\n        return None\n", "",
     "test_web.Formulario.test_rechazos", "un cuerpo que no genera un navegador (un % suelto) se acepta"),
    ("rutas_web.py", 'valor.replace("' + B + 'r' + B + 'n", "' + B + 'n")', "valor",
     "test_web.Formulario.test_valido", "el CRLF de la codificacion del envio se guarda en la denuncia"),
    ("rutas_web.py", 'or puerto == "443")', ")",
     "test_web.Origen.test_cargar_rechazos", "se acepta un origen con :443, que ningun navegador envia"),
    # Los caracteres invisibles del texto libre (app/invisibles.py).
    ("rutas_web.py", "segmentar=invisibles.segmentar,",
     'segmentar=lambda texto: {"segmentos": [{"valor": texto, "marca": None, "codigos": None}], "invisibles": 0},',
     "test_web.Invisibles.test_marcados_en_la_pagina",
     "un U+202E del personal llega sin marcar a la pagina del denunciante (invierte lo que lee)"),
    ("invisibles.py", B + "u200e" + B + "u200f", "",
     "test_web.Invisibles.test_cada_invisible_su_marca", "el LRM y el RLM no se marcan"),
    ("limitador.py", 're.compile(r"/(?:v1|web)/empresas/[^/]+/denuncias")', 're.compile(r"/v1/empresas/[^/]+/denuncias")',
     "test_limitador.ReglaDeCadaRuta.test_reglas", "una denuncia por formulario no gasta el cupo de denuncias"),
    ("limitador.py", 'RUTAS_MENSAJES = {"/v1/seguimiento/mensajes", "/web/seguimiento/mensajes"}',
     'RUTAS_MENSAJES = {"/v1/seguimiento/mensajes"}',
     "test_limitador.ReglaDeCadaRuta.test_reglas", "un mensaje por formulario no gasta el cupo de mensajes"),
    # Registro "primero el email" (app/solicitudes.py y app/correo.py).
    ("limitador.py", 'RUTAS_REGISTRO = {"/v1/personal/registro"}', "RUTAS_REGISTRO = set()",
     "test_limitador.ReglaDeCadaRuta.test_reglas", "una solicitud de registro solo gasta el cupo de otras"),
    ("solicitudes.py", "            conexion.execute(personal.SQL_RESERVA_ASINCRONA)\n", "",
     "test_solicitudes.Solicitar.test_mismas_sentencias_en_todos_los_caminos",
     "el registro espera al disco al crear la solicitud (el tiempo delata si el email tiene cuenta)"),
    ("solicitudes.py", '"crear": resuelta is not None and not cuenta and not pendiente}', '"crear": not cuenta}',
     "test_solicitudes.Solicitar.test_mismas_sentencias_en_todos_los_caminos",
     "un nuevo registro sustituye la solicitud que su dueno ya verifico"),
    ("solicitudes.py", "    if texto is None:\n        raise rutas_web.ErrorConfiguracion(",
     ("    if texto is None:\n        texto = \"https://localhost:8445\"\n    if False:\n"
      "        raise rutas_web.ErrorConfiguracion("),
     "test_solicitudes.Origen.test_obligatorio", "sin CANARIO_ORIGEN_PERSONAL los enlaces usan un origen por defecto"),
    ("correo.py", "tipo, type(error).__name__)", "tipo, correo.destinatario)",
     "test_correo.Enviar.test_fallo_al_log_sin_datos", "un fallo de envio escribe el email en el log"),
    ("correo.py", "    if not _semaforo.acquire(blocking=False):\n",
     "    if not _semaforo.acquire(blocking=False) and False:\n",
     "test_correo.Enviar.test_sin_hueco_se_descarta_sin_esperar",
     "los envios simultaneos no tienen tope (un cartero colgado agota los hilos de la API)"),
    # Cartero: el correo de produccion (app/cartero.py).
    ("cartero.py", "    return ssl.create_default_context()\n", "    return ssl._create_stdlib_context()\n",
     "test_cartero.Tls.test_verifica_certificado_y_nombre",
     "el cartero no verifica el certificado del proveedor (cualquiera en medio lee los enlaces)"),
    ("cartero.py", 'mensaje["X-Mailjet-TrackClick"] = "0"', 'mensaje["X-Mailjet-TrackClick"] = "1"',
     "test_cartero.Componer.test_sin_seguimiento",
     "el proveedor reescribe los enlaces y el token llega a sus registros"),
    ("cartero.py", "if self._usados.get(categoria, 0) >= CUPO_DIARIO[categoria]:",
     "if sum(self._usados.values()) >= sum(CUPO_DIARIO.values()):",
     "test_cartero.ColaYCupo.test_cupo_por_categoria_y_por_dia",
     "una avalancha de registros agota el cupo de los avisos de seguridad"),
    # Hermano del anterior, en la frontera: con > en vez de >= sale el
    # correo 151 del día y el plan de Mailjet lo rechaza o lo cobra.
    ("cartero.py", "if self._usados.get(categoria, 0) >= CUPO_DIARIO[categoria]:",
     "if self._usados.get(categoria, 0) > CUPO_DIARIO[categoria]:",
     "test_cartero.ColaYCupo.test_cupo_por_categoria_y_por_dia",
     "el cupo diario deja salir un correo de mas (el 151 de registro)"),
    ("cartero.py", '"certificado", definitiva=True', '"certificado", definitiva=False',
     "test_cartero.Fallos.test_que_se_reintenta", "un certificado que no vale se reintenta como si fuera un corte de red"),
    ("cartero.py", 'model_config = ConfigDict(extra="forbid", strict=True)\n    tipo: validacion.TextoLinea',
     'model_config = ConfigDict(extra="ignore", strict=True)\n    tipo: validacion.TextoLinea',
     "test_cartero.Componer.test_peticion_sin_controles", "la API puede mandar campos de mas (un remitente)"),
    ("cartero.py", "    if sin_usuario != sin_contrasena:\n", "    if False:\n",
     "test_cartero.Config.test_marcadores", "con las credenciales a medias el cartero arranca"),
    ("cartero.py", "            if config.usuario is not None:\n", "            if False:\n",
     "test_cartero.Tls.test_entrega_con_el_contexto_y_tls_implicito",
     "con credenciales el cartero no se autentica (el proveedor rechaza todo)"),
    # Registro en segundo plano y las dos reglas del destinatario (bloque 5a-bis).
    ("limitador.py", 're.compile(r"([a-z]+(?:_[a-z]+)*)=', 're.compile(r"([a-z_]+)=',
     "test_limitador.CargarLimites.test_errores", "CANARIO_LIMITES admite guiones bajos sueltos en el nombre"),
    ("limitador.py", "if cuenta > limite.peticiones]", "if cuenta >= limite.peticiones]",
     "test_limitador.DecidirVariasReglas.test_en_el_limite_se_permite",
     "la peticion que llega justo al limite ya se rechaza"),
    ("limitador.py", "max(segundos for *_, segundos in superadas)", "min(segundos for *_, segundos in superadas)",
     "test_limitador.DecidirVariasReglas.test_retry_after_el_mayor_y_un_solo_primer_exceso",
     "el Retry-After invita a repetir antes de que se pueda (429 seguro)"),
    ("solicitudes.py", 'registro.error("EVENTO registro_fallido: error=%s", type(error).__name__)',
     'registro.error("EVENTO registro_fallido: error=%s", error)',
     "test_solicitudes.Procesar.test_fallo_al_log_sin_email_y_sin_correo",
     "un fallo del registro en segundo plano escribe el email en el log"),
    ("solicitudes.py", "    except Exception as error:  # noqa: BLE001",
     "    except psycopg.IntegrityError as error:  # noqa: BLE001",
     "test_solicitudes.Procesar.test_fallo_al_log_sin_email_y_sin_correo",
     "un error de la base de datos sale de la tarea sin pasar por el log (traceback de uvicorn)"),
    ("solicitudes.py", "        correo.enviar(mensaje)\n", "        pass\n",
     "test_solicitudes.Procesar.test_envia_el_correo_que_toca", "el registro en segundo plano no envia el correo"),
    # Rol auditor: lee la auditoria y nunca el contenido (bloque 5b).
    ("personal.py", 'ROLES_INSTRUCCION = ("admin", "instructor")', 'ROLES_INSTRUCCION = ("admin", "instructor", "auditor")',
     "test_instruccion.GuardasPreviasALaBaseDeDatos.test_el_auditor_no_toca_ninguna_denuncia",
     "el auditor entra en las denuncias"),
    ("personal.py", "    if sesion.rol not in permitidos:", "    if False:",
     "test_instruccion.GuardasPreviasALaBaseDeDatos.test_el_auditor_no_toca_ninguna_denuncia",
     "la puerta por rol deja pasar a cualquiera"),
    ("instruccion.py", 'una fila de auditoría por lectura."""\n    personal.exigir_rol(sesion, personal.ROLES_INSTRUCCION)\n',
     'una fila de auditoría por lectura."""\n',
     "test_instruccion.GuardasPreviasALaBaseDeDatos.test_el_auditor_no_toca_ninguna_denuncia",
     "leer una denuncia no comprueba el rol (solo la asignacion)"),
    ("instruccion.py", 'una acción explícita aparte del listado."""\n    personal.exigir_rol(sesion, personal.ROLES_AUDITORIA)',
     'una acción explícita aparte del listado."""\n    _exigir_admin(sesion)',
     "test_instruccion.GuardasPreviasALaBaseDeDatos.test_auditoria_para_admin_y_auditor",
     "el auditor no puede verificar la cadena de auditoria"),
    ("instruccion.py", "if not activo or rol not in personal.ROLES_INSTRUCCION:", "if not activo:",
     "test_instruccion.Asignar.test_a_un_auditor_no_y_sin_escribir_nada",
     "una denuncia se puede asignar a un auditor (y leer su contenido)"),
    ("instruccion.py", "if error.sqlstate == SQLSTATE_DESTINO_NO_ASIGNABLE:", "if False:",
     "test_instruccion.Asignar.test_el_rechazo_de_la_base_de_datos_es_el_mismo_409",
     "el rechazo del trigger de asignacion acaba en un 500"),
    # Tope de lecturas y avisos a quien vigila (bloque A2).
    ("instruccion.py", "    if distintas > LECTURAS_TOPE:\n", "    if distintas > LECTURAS_TOPE + 1:\n",
     "test_instruccion.DecidirLecturas.test_fronteras", "el tope deja abrir una denuncia de mas"),
    ("instruccion.py", "    if primera and distintas == LECTURAS_AVISO:", "    if distintas == LECTURAS_AVISO:",
     "test_instruccion.DecidirLecturas.test_fronteras", "releer la vigesima denuncia vuelve a avisar"),
    ("instruccion.py", "            raise LimiteLecturas(segundos)\n", "            pass\n",
     "test_instruccion.LeerConTope.test_por_encima_del_tope_rechaza_sin_avisar", "pasado el tope se sigue leyendo"),
    ("instruccion.py",
     ("        _auditar(conexion, sesion, ACCION_LECTURA, denuncia_id)\n"
      "        distintas, veces, segundos = conexion.execute(\n"
      "            SQL_LECTURAS_DEL_DIA, {\"denuncia\": denuncia_id, \"actor\": _actor(sesion)}).fetchone()\n"),
     ("        distintas, veces, segundos = conexion.execute(\n"
      "            SQL_LECTURAS_DEL_DIA, {\"denuncia\": denuncia_id, \"actor\": _actor(sesion)}).fetchone()\n"
      "        _auditar(conexion, sesion, ACCION_LECTURA, denuncia_id)\n"),
     "test_instruccion.LeerConTope.test_la_fila_se_escribe_antes_de_contar",
     "se cuenta antes de escribir: dos lecturas simultaneas pasan con la ultima plaza"),
    ("avisos.py", "and totp_activo and id <> %s order by email", "and totp_activo and %s is not null order by email",
     "test_avisos.Destinatarios.test_los_roles_que_leen_la_auditoria", "el aviso tambien le llega a la cuenta sospechosa"),
    ("correo.py", "    for uno in correos:\n        enviar(uno)\n", "    for uno in correos[:1]:\n        enviar(uno)\n",
     "test_correo.Enviar.test_enviar_todos_sigue_tras_un_fallo", "un aviso a varias personas solo le llega a la primera"),
    # Sesión del navegador con cookies (bloque 6a).
    ("rutas_personal.py", '    if sitio != "same-origin":\n        raise OrigenNoPermitido(sitio)\n',
     '    if sitio == "cross-site":\n        raise OrigenNoPermitido(sitio)\n',
     "test_transporte.EsNavegador.test_rechazos_y_su_sitio_para_el_log",
     "una peticion same-site (otro puerto de localhost) entra con las cookies (CSRF)"),
    ("rutas_personal.py", 'if metodo not in METODOS_SEGUROS and cabeceras.get("origin") != origen_personal:',
     "if False:",
     "test_transporte.EsNavegador.test_rechazos_y_su_sitio_para_el_log",
     "un POST con cookies se acepta sin el Origin de la SPA"),
    ("rutas_personal.py", '    if "authorization" in cabeceras:\n        raise personal.SesionNoValida\n', "",
     "test_transporte.EsNavegador.test_bearer_en_el_navegador_es_ambiguo", "Bearer y cookie a la vez se aceptan"),
    ("rutas_personal.py", "if nombre in encontradas or len(valor)", "if len(valor)",
     "test_transporte.CookiesCanario.test_repetida_o_demasiado_larga_no_vale_ninguna",
     "con una cookie de Canario repetida vale la ultima (cookie inyectada desde otro puerto)"),
    ("rutas_personal.py", 'max_age=segundos, path="/", secure=True, httponly=True',
     'max_age=segundos, path="/", secure=True, httponly=False',
     "test_transporte.Respuestas.test_login_en_el_navegador_pone_las_tres_cookies",
     "las cookies de sesion se leen desde JavaScript (un XSS se lleva la sesion)"),
    ("rutas_personal.py", '    respuesta.delete_cookie(nombre, path="/", secure=True,',
     '    respuesta.delete_cookie(nombre, path="/", secure=False,',
     "test_transporte.Respuestas.test_cierre_en_el_navegador_borra_acceso_y_renovacion",
     "el cierre de sesion no borra las cookies __Host- (el navegador ignora un borrado sin Secure)"),
    # Sin conexión a PostgreSQL (app/frontera_http.py).
    ("frontera_http.py", "    aplicacion.add_exception_handler(PoolTimeout, _sin_conexion)\n", "",
     "test_frontera.SinConexion.test_pool_agotado_503_con_retry_after",
     "sin conexion a PostgreSQL la API responde 500 en vez de 503 con Retry-After"),
    # Proveedor externo: el adaptador de Google del broker (app/proveedores_externos.py).
    ("proveedores_externos.py", 'if claims.get("aud") != client_id:', "if False:",
     "test_proveedores_externos.IdToken.test_audiencia", "se acepta un id_token emitido para otra aplicacion"),
    ("proveedores_externos.py", "not hmac.compare_digest(recibido.encode(), nonce.encode())", "False",
     "test_proveedores_externos.IdToken.test_nonce", "se acepta un id_token de otro flujo (sin nonce o con otro)"),
    ("proveedores_externos.py", "if type(exp) is not int or ahora() >= exp:", "if type(exp) is not int or ahora() > exp:",
     "test_proveedores_externos.IdToken.test_caducidad", "se acepta un id_token en el segundo exacto en que caduca"),
    ("proveedores_externos.py", '        "code_challenge_method": "S256",\n', "",
     "test_proveedores_externos.Autorizacion.test_url_exacta",
     "la URL de autorizacion no fija S256 y el proveedor tomaria plain (RFC 7636, 4.3)"),
    # Login externo en la API (bloque A1-b2): flujo, ticket, cliente del broker y capas.
    ("externo.py", "if not isinstance(state, str) or not hmac.compare_digest(", "if not isinstance(state, str) or False and (",
     "test_externo.ComprobarVuelta.test_rechazos_con_su_motivo",
     "la vuelta se acepta con el state de otro flujo (CSRF del login, RFC 9700, 4.7)"),
    ("externo.py", "    if iss != EMISORES_AUTORIZACION[flujo.proveedor]:", "    if iss is None:",
     "test_externo.ComprobarVuelta.test_rechazos_con_su_motivo",
     "la vuelta se acepta con cualquier iss (mix-up, RFC 9207)"),
    ("externo.py", "if (proveedor is None or proposito is None or not ahora < caduca <= ahora + DURACION_FLUJO",
     "if (proveedor is None or proposito is None or not caduca <= ahora + DURACION_FLUJO",
     "test_externo.Flujo.test_caducidad", "un flujo caducado se sigue aceptando"),
    ("externo.py", "leido is None or leido != proposito or ", "leido is None or ",
     "test_externo.Ticket.test_proposito_caducidad_clave_y_flujo",
     "un ticket de acceso sirve para completar una vinculacion"),
    ("externo.py", "from app import cripto\n", "from fastapi import Request  # noqa: F401\nfrom app import cripto\n",
     "test_capas.LaLogicaNoSabeDeHttp.test_ningun_modulo_de_la_logica_importa_transporte",
     "la logica del login externo importa fastapi"),
    ("cliente_broker.py", '            or not url.startswith(ENDPOINTS_AUTORIZACION[proveedor] + "?")):', "            ):",
     "test_cliente_broker.Autorizar.test_url_que_no_es_la_del_proveedor",
     "un broker comprometido manda al navegador a cualquier sitio"),
    ("cliente_broker.py", "if not _semaforo.acquire(blocking=False):", "if not _semaforo.acquire(timeout=1):",
     "test_cliente_broker.Simultaneas.test_sin_hueco_falla_en_el_acto_sin_enviar",
     "sin hueco se espera a que se libere uno (los hilos se acumulan)"),
    ("cliente_broker.py", "    vigilante.start()\n", "",
     "test_cliente_broker.PlazoTotal.test_un_byte_cada_poco_se_corta_en_el_plazo_total",
     "un broker que envia un byte cada poco retiene el hilo sin limite"),
    ("cripto.py", "ETIQUETA_IDENTIDAD + empresa_id.bytes + _parte_identidad(proveedor)",
     "ETIQUETA_IDENTIDAD + _parte_identidad(proveedor)",
     "test_cripto.IdentidadExterna.test_hmac_literal",
     "la huella de una cuenta externa no lleva la empresa (se cruza entre empresas)"),
    ("limitador.py", "        return resultado[0] == 1\n", "        return resultado[0] >= 1\n",
     "test_limitador.ConsumirUnaVez.test_solo_la_primera_vez", "un ticket de un solo uso vale varias veces"),
    # Causa y espera del evento limitador_no_disponible (app/limitador.py, _causa y _tramo_espera).
    ("limitador.py", "if (type(error) is ErrorConexion and isinstance(error.__cause__, TimeoutError)",
     "if (isinstance(error, ErrorConexion) and isinstance(error.__cause__, TimeoutError)",
     "test_limitador.CausaDelError.test_pool_agotado_solo_con_la_forma_exacta",
     "una subclase de ConnectionError (permiso, BusyLoadingError) con ese mensaje cuenta como pool agotado"),
    ("limitador.py", "                and error.args == (_MENSAJE_POOL_AGOTADO,)):", "                ):",
     "test_limitador.CausaDelError.test_pool_agotado_solo_con_la_forma_exacta",
     "cualquier ConnectionError con un TimeoutError detras cuenta como pool agotado"),
    ("limitador.py", "isinstance(error, (ErrorPlazo, TimeoutError))", "isinstance(error, ErrorPlazo)",
     "test_limitador.CausaDelError.test_tabla_un_literal_por_fila",
     "el TimeoutError del lenguaje se cuenta como caida de la conexion y no como plazo"),
    ("limitador.py", "(AuthenticationError, AuthorizationError, NoPermissionError)):",
     "(AuthenticationError, AuthorizationError)):",
     "test_limitador.CausaDelError.test_tabla_un_literal_por_fila",
     "una ACL que niega la orden (NOPERM) se cuenta como otra causa y no como permiso"),
    ("limitador.py", "    except Exception:  # noqa: BLE001 - nunca lanza", "    except KeyboardInterrupt:  # noqa: BLE001 - nunca lanza",
     "test_limitador.CausaDelError.test_robustez_nunca_lanza",
     "_causa deja de capturar: una excepcion rara convierte el 503 cerrado en un 500 sin evento"),
    ("limitador.py", "if segundos <= _ESPERA_TRAMO_ALTO:", "if segundos < _ESPERA_TRAMO_ALTO:",
     "test_limitador.EsperaDelFallo.test_bordes_en_contar_varias",
     "los 0,5 s exactos caen en el tramo de mas de 0,5 s"),
    ("limitador.py", "causa={error.causa} espera={error.espera}\"\n", "causa={error.causa} espera={error.espera} {error.args}\"\n",
     "test_limitador.EventoSinDatos.test_texto_literal_y_formato",
     "el evento arrastra datos que no son de sus conjuntos cerrados"),
    # Login externo y vínculos en app/personal.py (bloque A1-b2, paso 1b).
    ("personal.py", "i.sub_hmac = %(sub_hmac)s and not i.revocada", "i.sub_hmac = %(sub_hmac)s",
     "test_login_externo.ReservaPorLaCuentaVinculada.test_sentencia",
     "un vinculo revocado sigue sirviendo para entrar"),
    ("personal.py", "            if not gastar_ticket():\n                raise CredencialesNoValidas\n", "",
     "test_login_externo.LoginExterno.test_ticket_repetido_no_escribe", "un ticket ya gastado sirve para entrar otra vez"),
    ("personal.py",
     ("            if conexion.execute(SQL_VINCULO_VIGENTE, {**vinculo, \"usuario\": usuario_id}).fetchone() is None:\n"
      "                raise CredencialesNoValidas\n"), "",
     "test_login_externo.LoginExterno.test_vinculo_revocado_entre_la_reserva_y_la_escritura",
     "una desvinculacion simultanea no impide entrar con ese vinculo"),
    ("personal.py", "    propia = resuelta if resuelta == ticket.empresa_id else None\n", "    propia = resuelta\n",
     "test_login_externo.LoginExterno.test_empresa_que_ya_no_es_la_del_ticket",
     "un ticket de una empresa entra en otra (o en una desactivada)"),
    ("personal.py", "if ticket.sesion_id != sesion.sesion_id or ticket.empresa_id != sesion.empresa_id:",
     "if ticket.empresa_id != sesion.empresa_id:",
     "test_login_externo.Vincular.test_completar_solo_con_el_ticket_de_esta_sesion",
     "el ticket de vinculacion de otra sesion vincula en esta"),
    ("personal.py",
     ("    paso = _codigo_de_la_sesion(pool, claves, sesion, codigo, instante)\n"
      "    with bd.transaccion_empresa(pool, sesion.empresa_id) as conexion:\n"
      "        _gastar_codigo(conexion, sesion, paso)\n        conexion.execute(SQL_LIBERAR_DISPOSITIVO"),
     ("    paso = cripto.paso_totp(instante)\n"
      "    with bd.transaccion_empresa(pool, sesion.empresa_id) as conexion:\n"
      "        _gastar_codigo(conexion, sesion, paso)\n        conexion.execute(SQL_LIBERAR_DISPOSITIVO"),
     "test_login_externo.Vincular.test_iniciar_pide_un_codigo_y_lo_gasta",
     "se vincula una cuenta externa con la sesion sola, sin codigo TOTP"),
    ("personal.py",
     ("        conexion.execute(SQL_CERRAR_INVITACIONES, [usuario_id])\n"
      "        conexion.execute(SQL_REVOCAR_VINCULOS, [usuario_id])\n"),
     "        conexion.execute(SQL_CERRAR_INVITACIONES, [usuario_id])\n",
     "test_login_externo.LoQueRevocaLosVinculos.test_baja", "una cuenta dada de baja conserva sus vinculos"),
    # Step-up de las operaciones de admin (personal.transaccion_con_codigo).
    ("personal.py",
     "    paso = _codigo_de_la_sesion(pool, claves, sesion, codigo, instante)\n    try:\n",
     "    paso = cripto.paso_totp(instante)\n    try:\n",
     "test_login_externo.CodigoAntesDeAdministrar.test_con_codigo_en_su_orden",
     "se invita, reinvita, da de baja o aprueba con la sesion sola, sin codigo TOTP"),
    ("personal.py",
     ("            admins = conexion.execute(SQL_BLOQUEAR_ADMINS).fetchall()\n"
      "            _gastar_codigo(conexion, sesion, paso)\n"),
     ("            _gastar_codigo(conexion, sesion, paso)\n"
      "            admins = conexion.execute(SQL_BLOQUEAR_ADMINS).fetchall()\n"),
     "test_login_externo.CodigoAntesDeAdministrar.test_con_codigo_en_su_orden",
     "el paso se gasta antes de bloquear los admins: dos bajas simultaneas se interbloquean"),
    ("personal.py",
     ("    except RECHAZOS_DE_NEGOCIO:\n"
      "        with bd.transaccion_empresa(pool, sesion.empresa_id) as conexion:\n"
      "            conexion.execute(SQL_LIBERAR_DISPOSITIVO, [sesion.dispositivo_id])\n"
      "        raise\n"),
     "    except RECHAZOS_DE_NEGOCIO:\n        raise\n",
     "test_login_externo.CodigoAntesDeAdministrar.test_rechazo_de_negocio_libera_el_dispositivo",
     "un codigo bueno con la operacion rechazada cuenta como intento fallido y acaba bloqueando al admin"),
    ("personal.py",
     ("    exigir_admin(sesion)\n"
      "    instante = time.time() if instante is None else instante\n"
      "    paso = _codigo_de_la_sesion("),
     ("    instante = time.time() if instante is None else instante\n"
      "    paso = _codigo_de_la_sesion("),
     "test_login_externo.CodigoAntesDeAdministrar.test_sin_ser_admin_no_cuenta_intentos",
     "un rol que no es admin cuenta intentos en su dispositivo antes del 403"),
    ("avisos.py", "    return (al_titular,) + a_quien_vigila\n", "    return a_quien_vigila\n",
     "test_avisos.Correos.test_vinculo_primero_al_titular",
     "el titular no se entera de que han vinculado una cuenta a la suya (NIST 800-63B-4, 4.1.2.1)"),
    # Rutas del login externo (bloque A1-b2, paso 2a).
    ("externo.py", "return hashlib.sha256(self.state_crudo).digest()[:LONGITUD_JTI]",
     "return secrets.token_bytes(LONGITUD_JTI)",
     "test_externo.Flujo.test_jti_del_state_y_segundos_restantes",
     "el jti del flujo cambia en cada apertura: el flujo nunca se gasta"),
    ("rutas_externo.py",
     ('        if not _gastador(estado, "flujo", flujo.jti, flujo)():\n'
      '            raise _Fallo(FALLIDO, "repetida")\n'),
     '        _gastador(estado, "flujo", flujo.jti, flujo)()\n',
     "test_rutas_externo.Vuelta.test_flujo_repetido_no_llega_al_broker",
     "un flujo ya gastado vuelve a llegar al broker (state de un solo uso, RFC 9700, 2.1)"),
    ("rutas_externo.py", "        externo.comprobar_vuelta(flujo, proveedor,", "        (lambda *argumentos: None)(flujo, proveedor,",
     "test_rutas_externo.Vuelta.test_rechazos_no_llegan_al_broker",
     "la vuelta canjea con el state de otro flujo (CSRF del login)"),
    ("rutas_externo.py", 'return (cabeceras.get("sec-fetch-mode") == "navigate" and ', "return (",
     "test_rutas_externo.Vuelta.test_rechazos_no_llegan_al_broker",
     "la vuelta se acepta desde un fetch de otro sitio, no solo navegando"),
    ("rutas_externo.py", 'SAMESITE_TICKET = "strict"', 'SAMESITE_TICKET = "lax"',
     "test_rutas_externo.Vuelta.test_valida_deja_el_ticket_y_borra_el_flujo",
     "el ticket viaja en las navegaciones desde otro sitio"),
    ("rutas_externo.py", "    if not peticion.state.navegador:\n        raise rutas_personal.OrigenNoPermitido(None)\n", "",
     "test_rutas_externo.SoloNavegador.test_cliente_sin_cookies_ni_fetch_metadata_403_con_evento",
     "un cliente sin cookies ni Fetch Metadata usa las rutas del login externo"),
    ("rutas_externo.py", "    no_valido = _manejador(401, rutas_personal.MENSAJE_CREDENCIALES)\n",
     '    no_valido = _manejador(401, rutas_personal.MENSAJE_CREDENCIALES, {"WWW-Authenticate": "Bearer"})\n',
     "test_rutas_externo.SesionExterna.test_401_uniforme_sin_www_authenticate",
     "un ticket caducado parece una sesion caducada y la SPA echa a la persona a la entrada"),
    ("rutas_externo.py", "cuerpo_error(409, MENSAJES_DUPLICADO[error.motivo])", "cuerpo_error(409)",
     "test_rutas_externo.Vinculos.test_completar_rechazos",
     "los dos motivos de un vinculo duplicado dan el mismo texto y la SPA no puede explicarlos"),
    ("rutas_personal.py", "COOKIE_DISPOSITIVO, COOKIE_FLUJO, COOKIE_TICKET)", "COOKIE_DISPOSITIVO)",
     "test_rutas_externo.Cookies.test_flujo_y_ticket_reales_pasan_el_filtro_de_cookies",
     "una cookie de flujo repetida (inyectada desde otro puerto) no se detecta"),
    ("frontera_http.py", "    destino = NAVEGACION.get(ruta)\n", "    destino = None\n",
     "test_rutas_externo.FronteraEnLaVuelta.test_limitador_responde_303_en_la_vuelta",
     "un 429 en la vuelta es un JSON en la pantalla, sin forma de volver"),
    # Argon2 en un ejecutor de 2 hilos (arreglo R1 de la memoria, banco D1).
    ("personal.py", "ThreadPoolExecutor(max_workers=HASHES_SIMULTANEOS,", "ThreadPoolExecutor(max_workers=40,",
     "test_ejecutor_hashes.Ejecutor.test_dos_hilos_como_maximo",
     "el ejecutor crece hasta 40 hilos y cada uno retiene 19 MiB en su arena (OOM)"),
    ("personal.py", "    contrasena_ok = _verificar_en_ejecutor(", "    contrasena_ok = _verificar_hash(",
     "test_ejecutor_hashes.CadaCamino.test_iniciar_sesion",
     "el login calcula Argon2 en el hilo de AnyIO (una arena de 19 MiB por hilo)"),
    ("personal.py", "    hash_nuevo = _crear_hash_en_ejecutor(nueva)\n", "    hash_nuevo = _crear_hash(nueva)\n",
     "test_ejecutor_hashes.CadaCamino.test_cambiar_contrasena",
     "el cambio de contrasena calcula Argon2 en el hilo de AnyIO"),
    ("personal.py", "    hash_nuevo = _crear_hash_en_ejecutor(normal)\n", "    hash_nuevo = _crear_hash(normal)\n",
     "test_ejecutor_hashes.CadaCamino.test_activar",
     "la activacion calcula Argon2 en el hilo de AnyIO"),
    ("personal.py", "        return verificacion.result()\n    finally:\n        _semaforo.release()\n",
     "        return verificacion.result()\n    finally:\n        pass\n",
     "test_ejecutor_hashes.Semaforo.test_libre_tras_cada_salida",
     "cada login se queda un hueco del semaforo: a los 2 logins, todo es 503"),
    ("personal.py",
     ("    _tomar_hueco_hash()\n    try:\n"
      "        verificacion = _enviar_al_ejecutor(_verificar_hash, hash_guardado, contrasena)\n"
      "        return verificacion.result()\n    finally:\n        _semaforo.release()\n"),
     ("    verificacion = _enviar_al_ejecutor(_verificar_hash, hash_guardado, contrasena)\n"
      "    return verificacion.result()\n"),
     "test_login.ComprobarFactores.test_saturado_sin_calcular_el_hash",
     "el login no toma el semaforo: la cola del ejecutor crece sin tope y nunca hay 503"),
    ("personal.py", "        return verificacion.result()\n",
     "        return verificacion.result(timeout=ESPERA_HASH)\n",
     "test_ejecutor_hashes.ResultadoSinPlazo.test_sin_plazo_y_la_tercera_satura_sin_encolarse",
     "result con plazo: el llamante suelta el hueco con su hash en marcha y un tercero se encola"),
    # X (oleada 1c, §3.5): sin el return del except, un error con un
    # __class__ que lanza saldría como "conexion". El texto lleva la línea del
    # except porque 'return "otra"' aparece dos veces en _causa.
    ("limitador.py",
     '    except Exception:  # noqa: BLE001 - nunca lanza: ver la cabecera de la función\n        return "otra"\n',
     '    except Exception:  # noqa: BLE001 - nunca lanza: ver la cabecera de la función\n        return "conexion"\n',
     "test_limitador.CausaDelError.test_robustez_nunca_lanza",
     "_causa devuelve conexion cuando el error lanza"),
]
# Mutante X (oleada 1c, §3.5 y P-2): el control de test_limitador.py:450 (el
# objeto raro SÍ lanza en un isinstance directo) vive en la misma prueba que el
# subcaso que tumba el mutante, así que "la prueba falla" no basta: se lee la
# salida. Tiene que haber exactamente un fallo, el del subcaso
# [__class__ que lanza] con 'conexion' != 'otra'; si sale el mensaje del
# control, el mutante no mide nada y es SIN CONCLUSION. Literales escritos a
# mano: (rompe del mutante) -> (textos que tienen que salir, texto del control).
SALIDA_MUTANTE = {
    "_causa devuelve conexion cuando el error lanza": (
        ("[__class__ que lanza]", "'conexion' != 'otra'"),
        "SIN CONCLUSION: el objeto raro no lanza en isinstance"),
}

PRUEBA_QUE_FALLA = '''import unittest


class Control(unittest.TestCase):
    def test_falla_a_proposito(self):
        self.assertEqual(1, 2)
'''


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


def unittest_en_imagen(pruebas, app=None, cobertura=False):
    """Ejecuta unittest sobre el directorio pruebas dentro de la imagen de la
    API. Con app, monta esa copia en lugar del app/ de la imagen. Con
    cobertura, las mismas opciones sobre la imagen de cobertura y con su guion:
    el XML sale por stdout y la salida de unittest, por stderr."""
    orden = ["docker", "run", "--rm", "--network", "none", "--read-only",
             "--tmpfs", "/tmp:size=16m,mode=1777", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
             "--mount", f"type=bind,src={pruebas},dst=/pruebas,readonly"]
    if app is not None:
        orden += ["--mount", f"type=bind,src={app},dst=/srv/app,readonly"]
    if cobertura:
        # El fichero de datos, en /tmp: es lo único escribible.
        orden += ["-e", "PYTHONPATH=/opt/cobertura", "-e", "COVERAGE_FILE=/tmp/.coverage",
                  "--entrypoint", "python", IMAGEN_COBERTURA, "-c", GUION_COBERTURA]
    else:
        orden += ["--entrypoint", "python", IMAGEN, "-m", "unittest", "discover", "-s", "/pruebas", "-t", "/pruebas",
                  "-v"]
    # C1: modos de las pruebas y, si se pasa, de la copia de app/ que se monta
    # (las copias mutantes se escriben justo antes, así que va en cada montaje).
    fijar_modos([pruebas, *([app] if app is not None else [])])
    return ejecutar(orden)


def recuento(salida):
    """Pruebas ejecutadas por fichero, leídas de la salida de unittest -v."""
    cuentas = {}
    for linea in salida.splitlines():
        encaje = re.match(r"test_\w+ \((test_\w+)\.", linea)
        if encaje:
            cuentas[encaje.group(1)] = cuentas.get(encaje.group(1), 0) + 1
    return cuentas


def pruebas_falladas(salida):
    """Identificadores (fichero.Clase.metodo) de las pruebas con FAIL o ERROR
    en la salida de unittest, por ejemplo "FAIL: test_x (fichero.Clase.test_x)"."""
    return set(re.findall(r"^(?:FAIL|ERROR): test_\w+ \(([\w.]+)\)", salida, re.MULTILINE))


def seccion_a(temporal):
    p("=== a) controles del ejecutor")
    con_fallo = temporal / "control_fallo"
    con_fallo.mkdir()
    (con_fallo / "test_control.py").write_text(PRUEBA_QUE_FALLA, encoding="utf-8", newline="\n")
    vacio = temporal / "control_vacio"
    vacio.mkdir()
    r_fallo = unittest_en_imagen(con_fallo)
    r_vacio = unittest_en_imagen(vacio)
    ok_fallo = r_fallo.rc == 1 and "test_control.Control.test_falla_a_proposito" in pruebas_falladas(r_fallo.err)
    ok_vacio = r_vacio.rc == SALIDA_SIN_PRUEBAS
    pasa(ok_fallo, f"a) una prueba que falla da codigo 1 (codigo {r_fallo.rc})")
    pasa(ok_vacio, f"a) un directorio sin pruebas da codigo {SALIDA_SIN_PRUEBAS} (codigo {r_vacio.rc})")
    if not (ok_fallo and ok_vacio):
        raise Parada("los controles del ejecutor fallan: ninguna otra conclusion es fiable")


def seccion_b():
    p("=== b) pruebas unitarias en la imagen de la API")
    r = unittest_en_imagen(RAIZ / "tests" / "unit")
    cuentas = recuento(r.err)
    pasa(r.rc == 0 and re.search(r"^OK$", r.err, re.MULTILINE) is not None,
         f"b) todas las pruebas pasan (codigo {r.rc})")
    if r.rc != 0:
        for nombre in sorted(pruebas_falladas(r.err)):
            p(f"   falla: {nombre}")
        # Cada línea con !r y sangrada: la salida no puede formar una línea
        # que el filtro del CI publique (K5b).
        for linea in r.err.strip().splitlines()[-40:]:
            p(f"   {linea!r}")
    pasa(f"Ran {TOTAL_PRUEBAS} tests" in r.err, f"b) se ejecutan exactamente {TOTAL_PRUEBAS} pruebas")
    pasa(cuentas == PRUEBAS_POR_FICHERO, "b) cada fichero ejecuta su numero exacto de pruebas")
    if cuentas != PRUEBAS_POR_FICHERO:
        p(f"   esperado: {PRUEBAS_POR_FICHERO}")
        p(f"   real:     {cuentas}")
    return r.rc == 0


def copia_de_app(temporal, nombre):
    destino = temporal / nombre / "app"
    shutil.copytree(RAIZ / "app", destino, ignore=shutil.ignore_patterns("__pycache__"))
    return destino


def seccion_c(temporal, base_ok):
    p("=== c) mutantes: cada medida rota hace fallar su prueba")
    pruebas = RAIZ / "tests" / "unit"
    sana = copia_de_app(temporal, "copia_sana")
    rota = copia_de_app(temporal, "copia_rota")
    fichero = rota / "cripto.py"
    fichero.write_bytes(fichero.read_bytes() + b"\nraise ImportError('copia rota a proposito')\n")
    r_sana = unittest_en_imagen(pruebas, sana)
    r_rota = unittest_en_imagen(pruebas, rota)
    control_sana = r_sana.rc == 0 and f"Ran {TOTAL_PRUEBAS} tests" in r_sana.err
    control_rota = r_rota.rc != 0
    pasa(control_sana, f"c) control: la copia sin mutar de app/ pasa entera (codigo {r_sana.rc})")
    pasa(control_rota, f"c) control: una copia que no se puede importar falla (codigo {r_rota.rc})")
    controles = base_ok and control_sana and control_rota
    for i, (nombre, viejo, nuevo, prueba, rompe) in enumerate(MUTANTES, 1):
        # El nombre de la prueba no va en la etiqueta: es un identificador
        # largo con forma de base64url (43 o más de [A-Za-z0-9_-]) y la regla
        # de forma del filtro del CI bloquearía la batería entera. Va en una
        # línea sangrada con !r, que el filtro no publica.
        etiqueta = f"c) mutante {i} ({nombre}: {rompe}) lo detecta su prueba"
        p(f"   prueba del mutante {i}: {prueba!r}")
        app = copia_de_app(temporal, f"mutante_{i}")
        ruta = app / nombre
        texto = ruta.read_bytes().decode("utf-8")
        apariciones = texto.count(viejo)
        if apariciones != 1:
            sinc(f"{etiqueta}: el texto a mutar aparece {apariciones} veces, no 1")
            continue
        ruta.write_bytes(texto.replace(viejo, nuevo).encode("utf-8"))
        r = unittest_en_imagen(pruebas, app)
        falladas = pruebas_falladas(r.err)
        salida_ok = True
        if rompe in SALIDA_MUTANTE:
            presentes, control = SALIDA_MUTANTE[rompe]
            if controles and control in r.err:
                sinc(f"{etiqueta}: el control de la prueba falla en la copia mutada")
                continue
            salida_ok = (len(re.findall(r"^(?:FAIL|ERROR): ", r.err, re.MULTILINE)) == 1
                         and all(texto_exigido in r.err for texto_exigido in presentes))
        negativo(etiqueta, r.rc == 1 and prueba in falladas and salida_ok, controles,
                 f"codigo {r.rc}, fallan {sorted(falladas)}")


def capas(imagen):
    """Los identificadores de las capas de una imagen, de abajo arriba, o una
    lista vacía si no se pueden leer."""
    r = ejecutar(["docker", "image", "inspect", "--format", "{{json .RootFS.Layers}}", imagen])
    try:
        leidas = json.loads(r.out)
    except ValueError:
        return []
    return leidas if r.rc == 0 and isinstance(leidas, list) else []


def capas_debajo(base, derivada):
    """True si derivada es exactamente base con alguna capa más encima."""
    return bool(base) and len(derivada) > len(base) and derivada[:len(base)] == base


def leer_cobertura(texto):
    """(líneas cubiertas, líneas válidas, ficheros) del XML de coverage, o None
    si no es ese informe o sus números no tienen sentido. Un ENTITY o un
    DOCTYPE, que coverage no escribe, se rechazan antes de analizar nada."""
    if "<!DOCTYPE" in texto or "<!ENTITY" in texto:
        return None
    try:
        raiz = ET.fromstring(texto)
        cubiertas, validas = int(raiz.get("lines-covered", "")), int(raiz.get("lines-valid", ""))
    except (ET.ParseError, ValueError):
        return None
    if raiz.tag != "coverage" or not 0 <= cubiertas <= validas or validas == 0:
        return None
    return cubiertas, validas, len({clase.get("filename") for clase in raiz.iter("class")})


def cumple_suelo(cubiertas, validas, suelo):
    """La medida, en décimas de punto y truncada, llega al suelo. Con enteros:
    un real redondeado podría pasar por una décima que no se tiene."""
    return cubiertas * 1000 // validas >= suelo


def en_porcentaje(decimas):
    return f"{decimas // 10},{decimas % 10} %"


def controles_cobertura(temporal):
    """Los controles de b2). Devuelve True solo si pasan los tres. Si uno
    falla es SIN CONCLUSION y no FALLA: dice que la medida no valdría, no que
    app/ esté mal."""
    # Sin este control, un FROM que resolviera a otra imagen mediría un código
    # que no es el de la API.
    capas_ok = capas_debajo(capas(IMAGEN), capas(IMAGEN_COBERTURA))
    if capas_ok:
        pasa(True, "b2) control: la imagen de cobertura es la de la API con capas encima")
    else:
        sinc("b2) control: las capas de la imagen de la API no son el comienzo de las de la imagen de cobertura")
    app, pruebas = temporal / "control_cobertura" / "app", temporal / "control_cobertura" / "pruebas"
    app.mkdir(parents=True)
    pruebas.mkdir()
    for nombre, texto in APP_SINTETICA.items():
        (app / nombre).write_text(texto, encoding="utf-8", newline="\n")
    (pruebas / "test_control.py").write_text(PRUEBA_SINTETICA, encoding="utf-8", newline="\n")
    r = unittest_en_imagen(pruebas, app, cobertura=True)
    medida = leer_cobertura(r.out)
    sintetico_ok = r.rc == 0 and medida == MEDIDA_SINTETICA
    if sintetico_ok:
        pasa(True, "b2) control: la app sintetica da 3 lineas de 6 en 3 ficheros, con el que nadie importa")
    else:
        sinc("b2) control: la app sintetica no da 3 lineas de 6 en 3 ficheros")
        p(f"   codigo {r.rc}, medida {medida!r}, {r.err.strip()[-300:]!r}")
    # El mismo comparador que decide la medida real, en su frontera. Sobre lo
    # medido, no sobre el literal: así recorre el mismo camino.
    comparador_ok = medida is not None and cumple_suelo(*medida[:2], 500) and not cumple_suelo(*medida[:2], 501)
    if comparador_ok:
        pasa(True, "b2) control: con la app sintetica, un suelo de 50,0 % pasa y uno de 50,1 % no")
    else:
        sinc("b2) control: el comparador no distingue un suelo de 50,0 % de uno de 50,1 % con la app sintetica")
    return capas_ok and sintetico_ok and comparador_ok


def seccion_b2(temporal):
    p("=== b2) cobertura de lineas de app/ con las pruebas unitarias")
    # Un contexto propio con solo el Dockerfile y el requisito: nada más del
    # repositorio llega a la construcción.
    contexto = temporal / "contexto_cobertura"
    contexto.mkdir()
    (contexto / "Dockerfile").write_text(DOCKERFILE_COBERTURA, encoding="utf-8", newline="\n")
    shutil.copyfile(RAIZ / "tests" / "security" / "requisitos_cobertura.txt", contexto / "requisitos_cobertura.txt")
    r = ejecutar(["docker", "build", "-q", "-t", IMAGEN_COBERTURA, str(contexto)])
    if r.rc != 0:
        p(f"   {r.err.strip()[-300:]!r}")
        raise Parada("no se puede construir la imagen de cobertura")
    if not controles_cobertura(temporal):
        sinc("b2) cobertura de lineas de app: un control de b2) fallo")
        return
    r = unittest_en_imagen(RAIZ / "tests" / "unit", cobertura=True)
    medida = leer_cobertura(r.out)
    if not (r.rc == 0 and f"Ran {TOTAL_PRUEBAS} tests" in r.err and medida is not None and medida[2] == FICHEROS_APP):
        sinc(f"b2) cobertura de lineas de app: la pasada no da codigo 0, {TOTAL_PRUEBAS} pruebas y {FICHEROS_APP} "
             "ficheros")
        p(f"   codigo {r.rc}, medida {medida!r}, fallan {sorted(pruebas_falladas(r.err))!r}")
        for linea in r.err.strip().splitlines()[-40:]:
            p(f"   {linea!r}")
        return
    # Solo aquí, con los controles y las precondiciones cumplidos: con el suelo
    # en FALLA el informe se publica (es lo que hay que mirar); con SIN
    # CONCLUSION no, porque no se sabe qué mide.
    COBERTURA_XML.write_bytes(r.out.encode("utf-8"))
    cubiertas, validas, _ = medida
    pasa(cumple_suelo(cubiertas, validas, SUELO_COBERTURA),
         f"b2) cobertura de lineas de app: {en_porcentaje(cubiertas * 1000 // validas)} ({cubiertas} de {validas}), "
         f"suelo {en_porcentaje(SUELO_COBERTURA)}")


def estado_git():
    """Líneas de "git status --short -uall", o None si git no está disponible o falla."""
    try:
        r = ejecutar(["git", "status", "--short", "-uall"], timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.rc != 0:
        return None
    return [l.rstrip() for l in r.out.splitlines() if l.strip()]


def imagenes_propias():
    r = ejecutar(["docker", "image", "ls", "--format", "{{.Repository}}:{{.Tag}}"])
    return [n for n in r.out.split() if n.startswith(PROYECTO)]


def seccion_s(estado_git_arranque):
    p("=== s) limpieza")
    # Primero la de cobertura, que parte de la otra. Si b2) no llegó a
    # construirla, su borrado sale con 1: lo que decide es la lista de abajo.
    for imagen in (IMAGEN_COBERTURA, IMAGEN):
        r = ejecutar(["docker", "image", "rm", imagen])
        p(f"docker image rm {imagen} -> codigo {r.rc}")
    restos = imagenes_propias()
    pasa(not restos, f"s) ninguna imagen con prefijo {PROYECTO} {restos if restos else ''}".strip())
    final = estado_git()
    if estado_git_arranque is None or final is None:
        sinc("s) no se pudo comparar el estado de Git (git no disponible, fallo o el directorio no es un repositorio)")
    else:
        iguales = final == estado_git_arranque
        pasa(iguales, "s) la bateria no ha modificado el repo (git status igual al del arranque)")
        if not iguales:
            p(f"   al arrancar: {estado_git_arranque}")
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


def main():
    # El informe de una ejecución anterior, fuera antes de nada: si esta parara
    # antes de b2), se publicaría una medida que no es la suya.
    COBERTURA_XML.unlink(missing_ok=True)
    # Estado de Git al arrancar: s) lo compara con el final.
    estado_git_arranque = estado_git()
    # Precondiciones: si fallan, no se limpia nada (podrían ser recursos ajenos).
    if ejecutar(["docker", "info", "--format", "{{.ServerVersion}}"]).rc != 0:
        p("PARADA: docker info falla")
        terminar_con_parada()
    previas = imagenes_propias()
    if previas:
        p(f"PARADA: ya existen imagenes con prefijo {PROYECTO}: {previas}")
        terminar_con_parada()
    temporal = pathlib.Path(tempfile.mkdtemp(prefix=f"{PROYECTO}_"))
    parada = None
    try:
        r = ejecutar(["docker", "build", "-q", "-t", IMAGEN, "."])
        if r.rc != 0:
            # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
            p(f"   {r.err.strip()[-300:]!r}")
            raise Parada("no se puede construir la imagen de la API")
        seccion_a(temporal)
        base_ok = seccion_b()
        seccion_c(temporal, base_ok)
        # La última: una Parada en b2) no puede saltarse los mutantes de c).
        seccion_b2(temporal)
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
        seccion_s(estado_git_arranque)
        shutil.rmtree(temporal, ignore_errors=True)
    if parada is not None:
        estado["falla"] = True
    terminar()


if __name__ == "__main__":
    main()
