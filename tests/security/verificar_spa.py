"""Batería de pruebas de seguridad de la SPA del personal servida por Caddy en
el 8445 (spa/, proxy/Dockerfile y proxy/Caddyfile, docs/threat-model.md, 6.11).

La pila entera con la imagen real del proxy, que compila la SPA en su primera
etapa. Prueba:

* a) arranque de la pila (con Mailpit, el cartero que le entrega el correo por
  TLS y el broker del login externo, con
  Google sin configurar: los dos secretos de Google son los marcadores de
  scripts/generar_secretos.py, escritos en el directorio temporal en un compose
  adicional, sea cual sea el contenido de secrets/; si docker compose no los
  resuelve ahí, PARADA antes de arrancar nada) y alta de
  una empresa y de la invitación de su primer admin. La API arranca con límites de petición
  altos (CANARIO_LIMITES, en un compose adicional del directorio temporal) y
  el log debe decirlo: i) y l) hacen más de 10 accesos (login, activación y
  contraseña) en 5 minutos desde el mismo cliente, y el límite de producción
  los cortaría según dónde caiga el cambio de ventana. Los límites de
  producción los prueba verificar_denuncia.py, r). El correo pasa por el
  cartero (app/cartero.py): la API se lo pasa por la red correo y él lo
  entrega a Mailpit por TLS implícito. Una CA de la batería y el certificado
  de Mailpit (nombre mailpit) se generan en el directorio temporal, la CA se
  monta en el cartero como su único almacén de confianza y el certificado y
  la clave en Mailpit, con la credencial SMTP falsa (los marcadores); nunca
  los ficheros de secrets/. Los correos llevan el pie del cartero al final;
  la batería los lee con la API HTTP de Mailpit;
* b) las cabeceras exactas de la página, del script, de la hoja de estilos, de
  la fuente y de un error, con su tipo de contenido, y que la fuente que
  sirve Caddy es, byte a byte, la del release fijado (sha256);
* c) que index.html no lleva nada en línea (ni <script> sin src, ni <style>,
  ni atributos on* o style), que es lo que permite la CSP sin 'unsafe-inline',
  y que declara lang="es". Control: la etapa de compilación con un mutante
  (inlineCritical activado y una regla de CSS) sí lo lleva;
* d) que la imagen final no lleva Node ni npm (control: la imagen base de la
  compilación sí), y que /srv/spa solo contiene index.html, un main-*.js, un
  styles-*.css y media/ con la fuente, de root y sin escritura para nadie más
  (control: /data/caddy, que es del usuario de Caddy, sale con su dueño);
* e) que el contexto de compilación está aislado: unos ficheros centinela
  puestos en una copia de spa/ (en node_modules/, en dist/ y en la raíz) no
  llegan a la etapa de compilación (control: package.json sí llega);
* f) el recorrido de rutas del 8445 (ficheros, rutas de la SPA, ficheros que
  no existen, rutas con barra final, intentos de salir de /srv y métodos), que el 8444 no
  sirve la SPA (control: sirve su CSS) y que el 8443 tampoco;
* g) la SPA en un Chromium real (imagen de Playwright fijada por digest): carga
  "/" (que lleva a /entrar) y una ruta profunda en recarga directa sin ninguna
  violación de la CSP, y Trusted Types bloquea un innerHTML con texto y la
  política 'angular#unsafe-bypass' (control: en about:blank el mismo
  innerHTML se permite). Chromium confía en el certificado de Caddy por el
  SPKI de la CA intermedia, que es lo que Caddy envía (control: con el SPKI de
  la raíz, que no envía, la carga falla con ERR_CERT_AUTHORITY_INVALID). Solo
  se leen los certificados públicos, nunca una clave;
* h) las pruebas unitarias de la SPA (Vitest, spa/src/app/**/*.spec.ts) en
  la etapa de compilación, sin red (control: con red, el mismo contenedor sí
  sale). Control positivo de las pruebas: diez mutantes (el interceptor de
  renovación sin la marca RENOVABLE y sin la renovación compartida, el guard
  de las páginas sin la comprobación del rol, el cliente de denuncias sin la
  comprobación del uuid, "no veraz" ofrecido al instructor, la auditoría
  con un hueco en vez del id de una cuenta que no se resuelve, en quién actúa
  y en sobre qué, y del acceso con Google, la URL del proveedor sin la
  comprobación del origen, la vuelta sin la lista cerrada y el vínculo sin
  releer /yo tras un 401) hacen fallar la prueba que los vigila;
* i) el recorrido del personal en Chromium, con los formularios rellenados por
  su etiqueta (si un campo no la tiene, la prueba falla): activación desde el
  enlace con el token en el fragmento, que sale de la URL y no queda en la
  página ni en el almacenamiento (control: /no-existe#abc conserva su
  fragmento); QR y secreto, con la clave oculta hasta abrir "¿No puede
  escanear el código QR?" (control: abierto, se ve); "Entrar" tras activar
  es un enlace con los colores del botón principal; foco al cambiar de paso
  y de página; cookies
  __Host- con HttpOnly, Secure y SameSite=Strict y document.cookie vacío; un
  login fallido hace una sola petición y ninguna renovación, después de la
  lista de proveedores que pide /entrar al cargarse (control: con el
  acceso caducado, /yo sí renueva), y su error va dentro de la tarjeta sin
  caja propia, con la barra roja (control: con la caja de antes, fondo); un
  código de 5 cifras no sale de la página (control: el de 6 sí hace la
  petición); en el pulido 2c, cada campo de contraseña de la activación y de
  /entrar tiene su botón "Mostrar" (type="button", sin pulsar, con su
  nombre), y al enviar el login con la contraseña a la vista el campo vuelve
  a type="password" (control: pulsado, el campo es de texto); el login
  fallido se envía así, con lo que su "una sola petición" prueba también que
  el botón no envía el formulario. Lo que hace el gestor de contraseñas de
  Chrome por dentro no se ve desde aquí; dos pestañas con el acceso caducado
  renuevan de una en una y la sesión sigue viva (control: dos renovaciones a
  la vez sí la cierran); cerrar la sesión borra sus cookies y deja la del
  dispositivo; la solicitud de registro muestra el texto fijo de la SPA; ninguna
  violación de la CSP ni error de JavaScript (control: una conexión a otro
  origen sí deja su violación en la consola);
* j) la verificación del registro desde el enlace del correo (Mailpit, vía el cartero): el
  token sale de la URL, se envía al pulsar el botón y, después, el admin ve
  la solicitud por la API; el botón ocupa el ancho de la tarjeta aunque es
  type="button" (control: uno sin la clase, no) y la confirmación no es una
  caja dentro de la tarjeta (control: está dentro de ella); confirmado, la
  página tiene "Volver a la entrada";
* k) la base visual de spa/src/styles.css, sin Docker: el contraste de cada
  pareja de colores que usa, en el tema claro y en el oscuro (4,5:1 el texto
  y 3:1 bordes y foco, WCAG 2.2, 1.4.3 y 1.4.11), que el oscuro redefine
  todos los colores del claro, que no hay colores fuera de los dos :root y
  que toda variable usada existe. Control: la fórmula da 4,54:1 y 4,48:1 con
  los grises #767676 y #777777 sobre blanco, y cinco mutantes de la hoja (un
  gris claro en cada tema, un color que falta en el oscuro, un color suelto y
  una variable que no existe) hacen saltar cada comprobación. Lo mismo, con
  los mismos mutantes, sobre la hoja del 8444 (proxy/estatico/canario.css),
  y además que cada variable suya existe en la de la SPA con el mismo valor
  en los dos temas (control: un azul distinto en el 8444 salta) y que no
  tiene url() (control: una añadida salta); que las plantillas del 8444 no
  escriben colores y que su SVG es decorativo (control: el canario con un
  fill o sin aria-hidden salta). Y en
  spa/src/app, también sin Docker, que ningún botón lleva
  disabled ligado y que cada fichero lleva los aria-disabled de su
  inventario (control: entrar.ts con disabled hace saltar las dos); que las
  plantillas no escriben colores salvo los dos del QR, de su inventario
  (control: un fill="#000000" en marca/leila.ts salta), y que todo SVG es
  decorativo (aria-hidden) o tiene nombre (role="img" con aria-label)
  (control: Leila sin aria-hidden salta);
* l) las pantallas por rol en Chromium (bloque 6b-3a): el menú de cada rol;
  una página de otro rol abierta por su URL lleva a /inicio (control: la del
  propio rol se abre) y la API responde 403 aunque la SPA se saltara
  (control: el admin, 200); el admin aprueba la solicitud de j con un rol
  elegido (sin rol no envía nada), fijado al abrir la confirmación aunque
  después cambie el desplegable, y la invitación llega al correo, sin que el
  token pase por la página; invitar, aprobar y dar de baja piden un código
  TOTP: con uno malo, el error va junto al campo, que queda vacío, con el
  foco y aria-invalid, la confirmación sigue abierta y sale una sola
  petición (el 401), sin renovar ni ir a /entrar (control: con el código
  bueno, cada una se hace); invita a dos cuentas y el enlace se muestra como
  texto, nunca como enlace, sin quedar en la URL ni en el almacenamiento, y
  desaparece al salir de la página (control: antes de salir está); con esos
  enlaces se activan una instructora y un auditor; reinvitar avisa al titular
  en /inicio, anular quita el aviso, la baja pide confirmación (con el foco
  en el campo del código) y cierra la sesión del auditor (control: antes de
  la baja entraba) y la propia cuenta no tiene botón de baja; los tres campos de contraseña de Mi cuenta tienen
  su botón "Mostrar" (pulido 2c; control: la instructora abre /cuenta y
  llega a /cuenta/contrasena); cada sección de Mi cuenta (la contraseña y
  las cuentas externas) es una página con su h1, su título, su enlace del
  menú lateral con aria-current y un solo campo de código, y la instructora y
  el auditor abren /cuenta/externas por su URL sin que el guard los mande a
  /inicio (el mismo control);
  los tres roles ven en /inicio la tarjeta del canal con el enlace de su
  empresa en el 8444 y "Abrir el formulario" con pestaña nueva y rel
  noopener noreferrer, y el clic abre ese formulario con un 200;
  cambiar la contraseña con la actual mal da su
  aviso sin renovar la sesión, y con la buena la sesión sigue viva; ninguna
  violación de la CSP ni error de JavaScript;
* m) las denuncias en Chromium (bloque 6b-3b), con dos denuncias creadas por
  la API pública como un denunciante, con cargas XSS en el texto y en un
  mensaje (una con U+202E): el admin ve las dos y el instructor solo la suya;
  el admin asigna desde el listado y solo tiene enlace a las suyas (control:
  tras asignarse una, lo tiene); /denuncias/..%2Fusuarios, que el router
  decodifica a "../usuarios", es "no encontrada" sin pedir nada a la API
  (control: con un uuid, la página de la denuncia); la carga directa de la
  página no lee el expediente ni deja fila de auditoría (control: el botón lo
  lee una vez y deja una fila); las cargas salen como texto literal, sin
  crear elementos ni ejecutar nada (control: el main-*.js de un mutante con
  [innerHTML], con la página y su CSP reales, crea el <img> y la CSP bloquea
  su carga); ningún carácter invisible que reordena o esconde texto (U+202E,
  RLM, PDF, ancho cero) llega al texto de la página: cada racha sale como su
  marca, el aviso dice cuántos hay y va unido al texto, y una marca escrita a
  mano por el denunciante no cuenta (control: con el mismo mutante, sin
  marcar, el carácter sigue en la página y se detecta); el
  expediente no va al almacenamiento ni a la consola; el mensaje y los
  cambios de estado no vuelven a leer; cerrar sin mensaje final no envía
  nada (control: con él, sí); "no veraz" solo lo tiene el admin y pide
  confirmación; tras cerrar la sesión, "atrás" acaba en /entrar sin el
  expediente (control: antes estaba); ninguna violación de la CSP ni error de
  JavaScript;
* n) la auditoría en Chromium (bloque 6b-3c), con más de una página (lecturas
  de una denuncia por la API) y una cuenta invitada por la API con un email
  que es una carga XSS (validar_email admite cualquier ASCII imprimible): el
  admin y un auditor nuevo tienen la entrada en el menú; el instructor no, y
  /auditoria le lleva a /inicio y la API le da 403 (control: el auditor la
  abre por su URL y la API le da 200); la tabla empieza por la fila más
  reciente y dice quién y sobre qué con emails (la invitación del auditor, la
  del primer admin por la plataforma, la asignación de m y la baja de l), sin
  enlaces y sin ninguna acción sin traducir; "Cargar anteriores" completa la
  tabla sin huecos hasta la fila 1 y el foco acaba en el aviso; "Actualizar"
  trae la fila nueva y el foco sigue en el botón; la verificación dice que la
  cadena está intacta; el email sale como texto literal sin crear elementos ni
  ejecutar nada (control: el main-*.js de un mutante con [innerHTML] crea el
  <img> y la CSP bloquea su carga); ninguna violación de la CSP ni error de
  JavaScript;
* o) los botones ocupados en Chromium (bloque 6b-3d): tras un login fallido
  con Enter desde el botón, el foco sigue en "Entrar" (control: con el
  main-*.js de un mutante con disabled, acaba en el <body>); un doble clic en
  "Entrar" hace una sola petición (control: el mutante sin la guarda hace
  dos), con un email sin cuenta para no sumar fallos al bloqueo de ninguna;
  con más de 100 denuncias (creadas por la API pública), "Cargar más" trae la
  segunda página sin repetir ni perder filas (las mismas que lista la API) y
  el foco acaba en el aviso que dice que es el final; ninguna violación de la
  CSP ni error de JavaScript;
* p) la fuente y el tema oscuro en Chromium (bloque 6b-4a): Geist es la única
  fuente de la página y está cargada; con el sistema en oscuro el fondo es el
  del tema oscuro (control: en claro, el del claro); a 320 px de ancho (WCAG
  2.2, 1.4.10) ni la entrada ni las páginas del admin ni la 404 desbordan en
  horizontal (control: un elemento de 400 px sí desborda); la barra separa el
  email del rol con un espacio; con las solicitudes vacías (bloque 6b-4b),
  Leila sale con aria-hidden (si la lista no está vacía, SIN CONCLUSION), y
  también en la 404 (si la ruta no da la 404, SIN CONCLUSION); a 1280 px
  (pulido 1), el botón de cerrar la sesión acaba en el borde derecho de la
  barra, menos su relleno (control: con la cuenta suelta en la barra, no); la
  barra va en dos filas (6 de noviembre de 2026): con un email largo, a 320,
  640, 1000, 1280 y 1600 px el botón acaba en el borde, el menú va debajo de
  la marca y la cuenta y después en el DOM, nada desborda y desde 1000 px la
  cuenta comparte fila con la marca (controles: con la cuenta suelta, el botón
  no llega al borde; con el menú sin su fila entera, sube junto a la cuenta);
  h1, h2 y h3 miden 24, 20 y 18 px, a 600 (control: con el h2 del navegador,
  no); las patas del canario contrastan al menos 3:1 con la barra y con el
  fondo de /entrar en los dos temas (control: con el contorno casi negro, en
  la barra no); en el pulido 2a, los campos del email y la contraseña de
  /entrar, el botón "Mostrar" y el de enviar miden 38 px (control: con el
  interlineado del cuerpo, no); en el pulido 2c, el select del filtro de
  /denuncias y su botón miden 38 px (control: con la apariencia nativa, a la
  que Chromium fuerza line-height: normal, el select mide más), en los
  colores forzados el select vuelve a la apariencia nativa (control: sin
  ellos, no), un select de tabla deja a la derecha sitio para su flecha
  (control: con el atajo de relleno de antes, no), y en /cuentas el email,
  el rol, el código e Invitar van en una fila de 38 px (control: apilados, no), el h1 de /entrar va a 600 (control: con el
  300 de antes, no), el canario de la barra está centrado con las
  mayúsculas de "Canario" (control: con el viewBox de antes, no), el h1 de
  /cuentas empieza 24 px por debajo del borde de
  main (control: con el margen del navegador, no), en la fila de otra cuenta
  el email y los botones están centrados entre sí (control: con
  vertical-align: top, no; sin otra fila, SIN CONCLUSION), su "Dar de baja"
  va en rojo sobre el fondo y se rellena con el puntero encima (control: con
  la regla de antes, relleno; sin ese botón, SIN CONCLUSION), con su
  confirmación abierta ningún email de la tabla se parte en dos líneas
  (control: con overflow-wrap: anywhere, alguno sí; si ninguno, SIN
  CONCLUSION), el campo del código de esa confirmación lleva como primera
  descripción la pregunta con el email de su fila, a 320 px la confirmación
  abierta no desborda la página (el control del ancho), el texto de la
  lista vacía reparte sus líneas (control: sin text-wrap: balance, la última
  queda corta; si no queda, SIN CONCLUSION) y la entradilla de /solicitudes
  no pasa de 65ch (control: sin el límite, sí); ninguna violación de la CSP
  ni error de JavaScript (control: una fuente de otro origen sí deja su
  violación de font-src). Los controles del pulido añaden su regla a la hoja
  con el CSSOM, que la CSP no limita.
* q) el sitio del denunciante (8444) en Chromium, a 320 px: el recorrido
  entero por sus cinco páginas (inicio, formulario, enviada, consulta y
  expediente), con una denuncia enviada por el formulario que se lee en el
  expediente; el inicio, el formulario y la consulta llevan el aviso del
  dispositivo y la red, con su texto escrito aquí a mano; los fondos de los dos temas son los
  de la SPA (control: en claro, el del claro); la letra es la del sistema y
  la página no declara ninguna fuente (control: una añadida a mano se
  cuenta); el canario de la barra es decorativo y se ve; el select, el campo
  y los botones miden 38 px, como en la SPA (control: con la apariencia
  nativa o el interlineado del cuerpo, más), y en los colores forzados el
  select vuelve al nativo; ninguna página desborda (control: un bloque de
  400 px sí); ninguna violación de la CSP (control: una imagen de otro
  origen sí la deja).
* r) el acceso con Google en Chromium (A1-b2, docs/threat-model.md, 6.19),
  en dos partes. Con la pila real, donde los secretos de Google llevan su
  marcador: la API no anuncia ningún proveedor, /entrar no tiene botón de
  Google y Mi cuenta lo avisa sin formulario (control de los dos: con Google
  anunciado sí); ?externo=cancelado y fallido dan su aviso con el foco, y un
  valor fuera de la lista no pinta nada, y la URL queda limpia siempre;
  /entrar/codigo sin ticket da el 401 uniforme con su texto, sin
  WWW-Authenticate y sin renovar; ?vinculo=pendiente sin ticket hace un solo
  POST, recibe 401, relee /yo antes de dar el error, deja la URL limpia y al
  recargar no repite. Con respuestas simuladas por Playwright (route), con
  los cuerpos de app/rutas_externo.py: con el broker caído (503), /entrar
  no tiene botón ni aviso y Mi cuenta enseña el error sin role=alert; el
  botón de Google va después de
  "Entrar", type="button" y con la G decorativa; sin empresa no pide nada
  (control: con ella, el inicio); el 409 sin dispositivo de confianza tiene
  su texto; una URL de otro origen no se abre y lo dice (control: la de
  Google, servida también por la prueba, sí); un pageshow con persisted
  libera el botón ocupado (control: sin persisted sigue ocupado); el 409 al
  completar el vínculo enseña el detalle de la API; ninguna violación de la
  CSP ni error de JavaScript.

Lo que no prueba: Trusted Types en Firefox y Safari, que no lo aplican de la
misma forma (docs/threat-model.md, 8); el 8444 en Tor Browser, que en el
nivel Safest puede no pintar el canario (es decorativo) ni algunas fuentes; Web Locks y las cookies en otros
navegadores que no sean Chromium; accesibilidad completa (axe, bloque 6b-5);
el botón "Copiar el enlace", porque el portapapeles de Chromium sin pantalla
necesita permisos que la prueba tendría que conceder a mano. De las
denuncias, en el navegador no prueba el aviso de 20 lecturas ni el 429 del
tope (harían falta 20 y 51 denuncias; el texto del aviso tiene su prueba
unitaria y el tope, la suya en verificar_personal.py), ni "Cargar más" en una
página intermedia (harían falta más de 200). De la auditoría, el aviso de una
cadena rota: romperla exige saltarse los triggers que la hacen inmutable; el
texto tiene su prueba unitaria y la detección, la suya en
verificar_esquema.py. De los botones ocupados, el doble clic solo en el login:
las guardas de las demás acciones no tienen prueba en el navegador; y el foco
al error cuando falla una acción (asignar, cuentas y solicitudes), porque
provocar cada 404 y 409 desde la pantalla exigiría cambiar los datos por
debajo a mitad del recorrido. Del tema oscuro, en el navegador solo el fondo:
el contraste de cada pareja lo comprueba k) sobre la hoja. Del ancho de 320
px, las páginas del instructor y del auditor y el expediente de una denuncia:
usan las mismas piezas que las del admin. Las patas del canario en la barra
del tema oscuro: la barra y su texto tienen los mismos colores en los dos
temas. Y que Geist tenga todos los
caracteres del castellano: si le falta uno, el navegador lo pinta con la
fuente del sistema. Del acceso con Google, la SPA contra Google real y el
broker real (el flujo de la API lo prueba verificar_login_externo.py con
un Google falso, y contra Google real se comprueba a mano en el paso 5 de
A1-b2); la restauración real desde la bfcache, que se simula con el evento;
el vínculo completado con éxito y desvincular en el navegador (sus textos y
la relectura de /yo tienen prueba unitaria en cuenta/vinculos.spec.ts).

Cada prueba negativa lleva su control positivo: si el control falla, el
resultado es SIN CONCLUSION, nunca PASA. Los oráculos son literales.

Cómo se ejecuta (desde la raíz del repositorio, en PowerShell, con Docker en
marcha, conexión a internet y los secretos generados con
scripts/generar_secretos.py):

    python tests/security/verificar_spa.py

Necesita red para compilar la SPA (npm ci y npm audit signatures), para
descargar la imagen de Playwright y para instalar el paquete playwright con
pip (versiones exactas y hashes de PyPI). La imagen de Playwright es para
linux/amd64. Las secciones i) y j) esperan a veces al siguiente código TOTP:
cada código vale una sola vez y cambia cada 30 segundos.

Usa un proyecto de Docker propio (canario_spa). Necesita que el proyecto
canario y las demás baterías estén parados: las subredes 10.88.0.0/28,
10.88.1.0/28 y 10.88.2.0/28 y los puertos 127.0.0.1:8443, 127.0.0.1:8444 y 127.0.0.1:8445 son
fijos (si están en uso, PARADA). Al terminar lo borra todo (down -v, las
imágenes construidas, las de los mutantes y la de las pruebas unitarias). No
lee ningún secreto: el token de invitación es el que imprime gestion
alta-admin, como en las demás baterías. Los ficheros
auxiliares van a un directorio temporal del sistema, nunca al repositorio. La
salida completa se guarda en verificacion_spa.txt dentro del directorio
temporal del sistema. El código de salida es 0 solo si el resultado global es
OK.

Solo usa la biblioteca estándar.
"""
import base64
import hashlib
import hmac
import http.client
import importlib.util
import inspect
import json
import os
import pathlib
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.parse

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
PROYECTO = "canario_spa"
SALIDA = pathlib.Path(tempfile.gettempdir()) / "verificacion_spa.txt"
# Con los perfiles gestion (alta de la empresa y del admin) y desarrollo
# (Mailpit y, delante, el cartero: el correo de verificación del registro). down solo actúa
# sobre los servicios de los perfiles activos: con los dos, no queda nada.
BASE = ["docker", "compose", "-p", PROYECTO, "-f", "docker-compose.yml", "--profile", "gestion",
        "--profile", "desarrollo"]

lineas_salida = []
estado = {"falla": False, "sin_conclusion": False}

# Límites altos para esta batería (ver a), en la cabecera), los mismos que las
# secciones funcionales de tests/security/verificar_denuncia.py, y la línea
# con la que la API los anuncia al arrancar (app/limitador.py).
LIMITES_PRUEBA = ("denuncia=1000/3600,seguimiento=1000/60,mensajes=1000/3600,acceso=1000/300,otras=1000/60,"
                  "cuenta=1000/60,registro=1000/3600,destinatario=1000/900,destinatario_dia=1000/86400")
TEXTO_LIMITES_PRUEBA = ("LIMITES (configurados): acceso=1000/300 cuenta=1000/60 denuncia=1000/3600 "
                        "destinatario=1000/900 destinatario_dia=1000/86400 mensajes=1000/3600 otras=1000/60 "
                        "registro=1000/3600 seguimiento=1000/60")

# ---------------------------------------------------------------------------
# Oráculos literales
# ---------------------------------------------------------------------------
PUERTO_API = 8443
PUERTO_WEB = 8444
PUERTO_SPA = 8445
SUBRED_APP = "10.88.0.0/28"
SUBRED_EDGE = "10.88.1.0/28"
# La red canje entre la API y el broker (docker-compose.yml).
SUBRED_CANJE = "10.88.2.0/28"
# Los marcadores de Google sin configurar (scripts/generar_secretos.py). La
# batería los monta siempre en el broker: con las credenciales reales de
# secrets/, r) mediría la máquina y no el código, y el client_secret real
# llegaría a una pila de pruebas.
MARCADOR_CLIENT_ID = "sin-configurar:client-id"
MARCADOR_CLIENT_SECRET = "sin-configurar:client-secret"
SECRETOS_GOOGLE = ("google_client_id", "google_client_secret")
# Los marcadores de la credencial SMTP sin configurar (scripts/generar_secretos.py):
# con ellos el cartero entrega sin AUTH, que es lo que admite Mailpit.
MARCADOR_SMTP_USUARIO = "sin-configurar:usuario"
MARCADOR_SMTP_CONTRASENA = "sin-configurar:contrasena"
RAIZ_CA = "/data/caddy/pki/authorities/local/root.crt"
INTERMEDIA_CA = "/data/caddy/pki/authorities/local/intermediate.crt"

# La imagen base de la etapa de compilación (proxy/Dockerfile).
IMG_NODE = "node:24.20.0-alpine3.23@sha256:0388af2af070cd4736a1567cfed02469ba117848845b4165d87a333edb53d2ca"
# Playwright 1.63.0 (15 de septiembre de 2026). La imagen trae Python y los
# navegadores, pero no el paquete playwright (comprobado): se instala con pip,
# con versiones exactas y los hashes de los ficheros de PyPI. playwright exige
# pyee<14.
IMG_PLAYWRIGHT = ("mcr.microsoft.com/playwright/python:v1.63.0-noble"
                  "@sha256:72bd171a9ffc2b4b59532aaa6210e21014d07093120dc25528870c0b840da1f0")
USUARIO_PLAYWRIGHT = "1001:1001"  # pwuser
REQUISITOS_PLAYWRIGHT = (
    "playwright==1.63.0 --hash=sha256:ad21bc07516b187965a7521c5cf0df0bd657b17482eaad74335272d35a2b07de\n"
    "pyee==13.0.1 --hash=sha256:af2f8fede4171ef667dfded53f96e2ed0d6e6bd7ee3bb46437f77e3b57689228\n"
    "greenlet==3.5.6 --hash=sha256:975736b002ed080d124cf81a79cb7e05cb26d6b3f5c7a7b651c0fcce70353aa1\n"
    "typing-extensions==4.16.0 --hash=sha256:481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8\n"
)

CSP_SPA = ("default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; "
           "require-trusted-types-for 'script'; trusted-types angular; base-uri 'self'; "
           "form-action 'none'; frame-ancestors 'none'")
CABECERAS_SPA = {
    "strict-transport-security": "max-age=63072000",
    "x-content-type-options": "nosniff",
    "referrer-policy": "same-origin",
    "content-security-policy": CSP_SPA,
    "cache-control": "no-store",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
}
TIPO_HTML = "text/html; charset=utf-8"
TIPO_JS = "text/javascript; charset=utf-8"
TIPO_CSS = "text/css; charset=utf-8"
TIPO_JSON = "application/json"
# b) La fuente (spa/src/fuentes): Geist[wght].woff2 del release v1.7.2 de
# github.com/vercel/geist-font (zip con sha256 7fc800d2...b04e2, el que
# publica GitHub). Su tipo lo da /etc/mime.types de la imagen de Caddy: Go no
# lo trae en su tabla propia.
TIPO_FUENTE = "font/woff2"
SHA256_FUENTE = "a369fcf5628ea2aa4e1b9e2ec6a5b3624e365bda588e1f0f2f12b564f728fbb8"
CUERPO_404 = b'{"detalle": "recurso no encontrado"}'
CUERPO_405 = '{"detalle": "petición no válida"}'.encode()

# Lo que tiene que haber en index.html (spa/src/index.html y el build).
FRAGMENTO_SPA = b"<app-root><p>Cargando...</p></app-root>"
LANG_ES = b'<html lang="es">'
BASE_HREF = b'<base href="/">'
PATRON_MAIN = re.compile(rb'<script src="(main-[A-Z0-9]{8}\.js)" type="module"></script>')
PATRON_ESTILOS = re.compile(rb'<link rel="stylesheet" href="(styles-[A-Z0-9]{8}\.css)">')
# b) La fuente, como la referencia la hoja del build (Angular la deja en
# media/ con un hash en el nombre).
PATRON_FUENTE = re.compile(rb'url\(\s*["\']?(?:\./)?(media/geist-variable-[A-Z0-9]{8}\.woff2)["\']?\s*\)')
# d) Los únicos ficheros de /srv/spa: cinco, contando el directorio media.
PATRON_FICHERO_SPA = re.compile(r"(index\.html|main-[A-Z0-9]{8}\.js|styles-[A-Z0-9]{8}\.css|media"
                                r"|media/geist-variable-[A-Z0-9]{8}\.woff2)")
FICHEROS_SPA = 5

# c) Lo que delata algo en línea en un HTML.
EN_LINEA = {
    "script sin src": re.compile(rb"<script\b(?![^>]*\ssrc=)[^>]*>", re.IGNORECASE),
    "style": re.compile(rb"<style\b", re.IGNORECASE),
    "atributo on*": re.compile(rb"\son[a-z]+\s*=", re.IGNORECASE),
    "atributo style": re.compile(rb"\sstyle\s*=", re.IGNORECASE),
    "javascript:": re.compile(rb"javascript:", re.IGNORECASE),
}
# Mutante de c): beasties solo pone algo en línea si hay CSS que inlinar.
CSS_MUTANTE = "body { margin: 0; }\n"
CENTINELAS = ("node_modules/centinela_spa.txt", "dist/centinela_spa.txt", "centinela_spa.txt")

# f) Recorrido de rutas del 8445: (método, ruta, estado, tipo, qué cuerpo).
# "spa" es la página de la SPA (FRAGMENTO_SPA); "404" y "405", los errores de
# Caddy en JSON.
RUTAS_SPA = [
    ("GET", "/", 200, TIPO_HTML, "spa"),
    ("GET", "/index.html", 200, TIPO_HTML, "spa"),
    ("GET", "/denuncias/abc", 200, TIPO_HTML, "spa"),
    ("GET", "/a/b/c/d", 200, TIPO_HTML, "spa"),
    # Rutas con barra final: nunca son un fichero (Caddy 2.11.8, #8326 y #8352:
    # un candidato que termina en "/" solo casa con un directorio, y @fichero
    # usa la ruta tal cual), así que caen en la regla de la SPA: index.html, y
    # no un 404 ni el script. "/media/" es un directorio real de /srv/spa.
    ("GET", "/main-x.js/", 200, TIPO_HTML, "spa"),
    ("GET", "/media/", 200, TIPO_HTML, "spa"),
    ("GET", "/main-NOEXISTE.js", 404, TIPO_JSON, "404"),
    ("GET", "/media/NOEXISTE.woff2", 404, TIPO_JSON, "404"),
    ("GET", "/favicon.ico", 404, TIPO_JSON, "404"),
    ("GET", "/3rdpartylicenses.txt", 404, TIPO_JSON, "404"),
    ("GET", "/package.json", 404, TIPO_JSON, "404"),
    ("GET", "/../etc/passwd", 200, TIPO_HTML, "spa"),
    ("GET", "/..%2f..%2fetc/passwd", 200, TIPO_HTML, "spa"),
    ("GET", "/%2e%2e/%2e%2e/etc/caddy/Caddyfile", 200, TIPO_HTML, "spa"),
    ("GET", "/%2e%2e/estatico/canario.css", 404, TIPO_JSON, "404"),
    ("POST", "/", 405, TIPO_JSON, "405"),
    ("DELETE", "/index.html", 405, TIPO_JSON, "405"),
]
# El 8444 no sirve la SPA aunque /srv/spa esté al lado de /srv/estatico.
RUTAS_SPA_DESDE_8444 = ["/spa/index.html", "/estatico/../spa/index.html", "/estatico/%2e%2e/spa/index.html",
                        "/estatico/..%2fspa/index.html"]
RUTA_CSS_8444 = "/estatico/canario.css"

# g) Lo que pinta la SPA (spa/src/app). "/" lleva a /entrar.
ORIGEN_SPA = "https://localhost:8445"
H1_ENTRAR = "Entrar"
TITULO_ENTRAR = "Entrar - Canario"
H1_NO_ENCONTRADA = "Página no encontrada"
TITULO_NO_ENCONTRADA = "Página no encontrada - Canario"
RUTA_PROFUNDA = "/denuncias/abc/def"
# p) Una ruta que no existe: la 404, con Leila.
RUTA_SIN_PAGINA = "/no-existe-esta-pagina"
ERROR_TLS = "net::ERR_CERT_AUTHORITY_INVALID"
ERROR_TRUSTED_HTML = "This document requires 'TrustedHTML' assignment"
ERROR_POLITICA = "Policy \"angular#unsafe-bypass\" disallowed"

# h) Pruebas unitarias (spa/src/app/**/*.spec.ts): sus nombres, tal cual.
PRUEBAS_UNITARIAS = (
    "con un 401 de sesión renueva una vez, dentro del cerrojo, y repite la petición una vez",
    "repite también una petición que cambia algo (el 401 llega antes de que la ruta haga nada)",
    "un login fallido no renueva, aunque su 401 traiga WWW-Authenticate: Bearer",
    "un 401 sin WWW-Authenticate: Bearer no renueva",
    "si la renovación falla con 401, no repite la petición y lleva a /entrar",
    "si la renovación falla por la red, no lleva a /entrar",
    "dos peticiones con 401 a la vez comparten una sola renovación",
    "en /activacion lo toma, lo borra de la URL y lo entrega una sola vez",
    "en /registro/verificacion conserva la consulta y quita solo el fragmento",
    "el token de una ruta no se entrega a la otra",
    "en otras rutas no toca la URL ni guarda nada",
    "sin fragmento no toca la URL",
    "429 dice cuánto esperar con Retry-After, en minutos si pasa de uno",
    "429 sin un Retry-After legible no inventa un número",
    "sin red, servicio caído y el texto propio de la página",
    "el detalle de la API solo si es un texto",
    "el menú de cada rol solo lleva sus páginas",
    "un instructor que pide /cuentas vuelve a /inicio",
    "un admin abre /cuentas, y la cuenta se pide una sola vez",
    "una página sin roles no se abre para nadie",
    "si /yo falla por la red, lleva a /no-disponible y recuerda la página",
    "con un 401 no deja pasar ni lleva a otra página (lo hace el interceptor)",
    "la situación: activa, sin activar o desactivada",
    "los avisos: invitación abierta y entrada desde navegadores nuevos",
    "el enlace de activación lleva el token en el fragmento",
    "429 con una espera de más de una hora la da en horas, redondeando hacia arriba",
    "un id que no es un uuid no llega a ninguna petición",
    "sin mensaje, el cambio de estado no envía el campo",
    "los cambios de estado que se ofrecen son los de la API, sin no veraz",
    "los estados cerrados, que exigen mensaje final y no admiten más mensajes",
    "el instructor no puede declarar no veraz; el admin sí",
    "las fechas de la API se leen como día, sin pasar por Date",
    "el aviso de lecturas sale a partir de 20",
    "el autor de un mensaje: denunciante, usted u otra persona del personal",
    "la categoría con su nombre, o tal cual si no se conoce",
    "la ruta de una denuncia solo casa con un uuid",
    # Los caracteres invisibles del texto libre (denuncias/invisibles.ts).
    "un texto sin invisibles sale en un solo segmento, igual, con tabulador, saltos y CRLF",
    "el RLO se cambia por una marca que dice que invierte el texto",
    "se marcan los 12 de Bidi_Control, también el RLM y el LRM",
    "se marcan los de control salvo tabulador, LF y el CR de un CRLF; el CR suelto, sí",
    "se marcan los cuatro de ancho cero",
    "no se marcan ZWJ, ZWNJ, el guion blando, las etiquetas ni los selectores de variación",
    "una racha de invisibles seguidos es una sola marca, con cada nombre una vez",
    "una marca escrita a mano es texto: ni se cuenta ni se separa",
    "un carácter fuera del plano básico no se parte",
    "el aviso dice cuántos hay, en singular o en plural, y que lo guardado no cambia",
    "cada acción de la API tiene nombre, y una desconocida se enseña tal cual",
    "quién actúa: su email, plataforma, sistema o el id si la cuenta no se resuelve",
    "sobre qué: la cuenta por su email, la denuncia por su id y la asignación con las dos",
    "la verificación: intacta, o la fila donde se rompe",
    "la primera página va sin antes, las anteriores con él",
    "lleva a Leila decorativa y conserva el aviso y el botón de reintentar",
    "los accesos del inicio son las páginas del rol, sin el propio inicio y cada una con su descripción",
    "los plazos de la Ley 2/2023 los ven quienes instruyen, y el auditor no",
    "la ve todo el personal, con el enlace que da la API, y es la última de la página",
    "copiar avisa en una región viva que ya estaba en la página",
    "si el navegador no deja copiar, lo dice y cómo seguir",
    "la URL del proveedor solo vale si es https, de su origen exacto y sin usuario",
    "el resultado de la vuelta sale de una lista cerrada",
    "solo pasan los proveedores que la SPA conoce, y las rutas y los cuerpos son los de la API",
    "al recargar ?vinculo=pendiente con el ticket gastado, relee /yo antes de dar el error",
    "vincular no lleva a una URL que no sea de Google",
    "sin proveedores avisa; vinculada enseña solo el proveedor y la fecha",
    "mientras llega la lista de proveedores dice que está cargando, y después ya no",
    # El aviso de inactividad (nucleo/caducidad.ts y renovacion.ts).
    "la renovación pone en marcha de nuevo la cuenta atrás y se la cuenta a las demás pestañas",
    "una renovación sin los segundos falla de forma visible",
    "con la cuenta cargada, un 401 sin renovación deja en /entrar el aviso de sesión cerrada",
    "sin la cuenta cargada, el mismo 401 no deja ningún aviso (control del anterior)",
    "avisa 2 minutos antes del cierre por inactividad, y no antes",
    "al cierre por inactividad vence y deja para /entrar su aviso, una sola vez",
    "el temporizador nunca renueva: ni en el aviso ni al vencer",
    "renovar durante el aviso lo quita y la cuenta atrás vuelve a empezar",
    "cerca de las 8 horas el aviso no ofrece ampliar, y al llegar dice por qué",
    "los tiempos de otra pestaña valen; uno mal formado se descarta; sin cuenta no enciende nada",
    "al volver a la pestaña recalcula: si ya pasó la hora, vence sin esperar al temporizador",
    "el 401 de una sesión que aún no vencía no se atribuye a la inactividad",
    "solo acepta como tiempos enteros de 0 a 8 horas",
    # El código TOTP de las acciones de admin (nucleo/api-cuentas.ts).
    "invitar, reinvitar, dar de baja y aprobar mandan el código, con la sesión renovable",
    "anular y rechazar no llevan código: solo cierran",
    # La app Android (spa/src/app/movil).
    "manda el método, la ruta y el cuerpo, y no usa fetch",
    "los parámetros van aparte de la ruta",
    "un 204 sin cuerpo es un éxito",
    "un 401 del login llega a la página sin renovar",
    "con el acceso caducado renueva una vez y repite",
    "sin sesión que renovar va a la entrada",
    "un 429 conserva la espera",
    "sin red, con un rechazo o con una respuesta que no se entiende, el estado es 0",
    "un cuerpo que no es JSON solo falla si el estado era correcto",
    "respeta el tiempo de espera y no antes",
    "en la app no ofrece el registro ni pregunta por otros proveedores",
    "control: en la web, sin configurar nada, las dos cosas siguen",
    "en la app, un cierre que falla sale a /entrar con el aviso y sin la cuenta",
    "control: en la web, los mismos fallos se quedan en la página y enseñan el error",
    "en la app, el expediente se oculta al pulsar; en la web, no",
    "en la app sale a los 10 segundos sin respuesta y no antes; en la web espera",
    "en la app, un cierre confirmado sale sin aviso, y dos pulsaciones hacen una petición",
    "en la app, con la sesión ya cerrada en el servidor, /entrar dice eso y no que falta confirmar",
    "en la app, si la sesión vence mientras se cierra, queda el aviso de inactividad",
    "en la app no se invita ni se reinvita y dice dónde; anular y dar de baja siguen",
    "control: en la web están las cuatro acciones y no sale el aviso",
    "tras una baja o una aprobación, la app dice que se reinvita en la web",
    "el inicio de la app no ofrece invitar; el de la web, sí",
    "en la app, el inicio da el enlace del canal para copiarlo y no lo abre; en la web, lo abre",
)
ORDEN_PRUEBAS = "npx ng test --watch=false --reporters=verbose"
# Mutantes del interceptor, del guard, del cliente de denuncias y de los
# permisos del expediente: (qué quita, fichero, texto original, texto mutado,
# la prueba que debe fallar).
MUTANTES_UNITARIOS = (
    ("sin la marca RENOVABLE", "src/app/nucleo/renovacion.ts",
     "  if (!peticion.context.get(RENOVABLE)) {", "  if (false) {",
     "un login fallido no renueva, aunque su 401 traiga WWW-Authenticate: Bearer"),
    ("sin la renovacion compartida", "src/app/nucleo/renovacion.ts",
     "    this.enCurso ??= this.cerrojo(", "    this.enCurso = this.cerrojo(",
     "dos peticiones con 401 a la vez comparten una sola renovación"),
    ("sin la comprobacion del rol", "src/app/nucleo/permisos.ts",
     "  if (!roles.includes(yo.rol)) {", "  if (false) {",
     "un instructor que pide /cuentas vuelve a /inicio"),
    ("sin la comprobacion del uuid en el cliente de denuncias", "src/app/nucleo/api-denuncias.ts",
     "  if (!esIdDenuncia(id)) {", "  if (false) {",
     "un id que no es un uuid no llega a ninguna petición"),
    ("no veraz tambien para el instructor", "src/app/denuncias/textos.ts",
     "  return rol === 'admin';", "  return true;",
     "el instructor no puede declarar no veraz; el admin sí"),
    ("un hueco en vez del id de quien actua", "src/app/auditoria/textos.ts",
     "    return fila.actor_email ?? fila.actor.slice(PREFIJO_PERSONAL.length);", "    return fila.actor_email ?? '';",
     "quién actúa: su email, plataforma, sistema o el id si la cuenta no se resuelve"),
    ("un hueco en vez del id de la cuenta afectada", "src/app/auditoria/textos.ts",
     "      return fila.cuenta_email ?? `Cuenta ${objeto}`;", "      return fila.cuenta_email ?? '';",
     "sobre qué: la cuenta por su email, la denuncia por su id y la asignación con las dos"),
    # A1-b2: el acceso con Google.
    ("sin la comprobacion del origen del proveedor", "src/app/nucleo/api-externo.ts",
     "  return destino.origin === PROVEEDORES[proveedor].origen && destino.username === '' && destino.password === '';",
     "  return true;",
     "la URL del proveedor solo vale si es https, de su origen exacto y sin usuario"),
    ("un valor fuera de la lista cerrada de la vuelta", "src/app/nucleo/api-externo.ts",
     "  return valor !== null && RESULTADOS.includes(valor) ? valor as Resultado : null;",
     "  return valor as Resultado | null;",
     "el resultado de la vuelta sale de una lista cerrada"),
    ("sin releer /yo tras el 401 al completar el vinculo", "src/app/cuenta/vinculos.ts",
     "        if (error instanceof HttpErrorResponse && error.status === 401) {", "        if (false) {",
     "al recargar ?vinculo=pendiente con el ticket gastado, relee /yo antes de dar el error"),
    # El aviso de inactividad. El primero es el riesgo de fondo: un
    # temporizador que renueva mantendría viva una pestaña olvidada.
    ("el temporizador renueva", "src/app/nucleo/caducidad.ts",
     "      this.temporizador = setTimeout(() => this.programar(), restante);",
     ("      void fetch('/v1/personal/sesiones/renovacion', { method: 'POST' });"
      " this.temporizador = setTimeout(() => this.programar(), restante);"),
     "el temporizador nunca renueva: ni en el aviso ni al vencer"),
    ("sin descartar los mensajes mal formados de otra pestana", "src/app/nucleo/caducidad.ts",
     "      tiempos = tiemposDe(datos);", "      tiempos = datos as Tiempos;",
     "los tiempos de otra pestaña valen; uno mal formado se descarta; sin cuenta no enciende nada"),
    ("sin recalcular al volver a la pestana", "src/app/nucleo/caducidad.ts",
     "    documento.addEventListener('visibilitychange', alVolver);", "    void alVolver;",
     "al volver a la pestaña recalcula: si ya pasó la hora, vence sin esperar al temporizador"),
    ("el 401 de una sesion viva atribuido a la inactividad", "src/app/nucleo/caducidad.ts",
     "    this.aviso = cierre !== null && cierre <= this.reloj() ? this.motivo() : AVISO_CERRADA;",
     "    this.aviso = this.motivo();",
     "el 401 de una sesión que aún no vencía no se atribuye a la inactividad"),
    ("sin el aviso del 401 con la cuenta cargada", "src/app/nucleo/renovacion.ts",
     "              caducidad.anunciarCierre();", "              void caducidad;",
     "con la cuenta cargada, un 401 sin renovación deja en /entrar el aviso de sesión cerrada"),
    # El código TOTP de las acciones de admin: la API respondería 422 a la
    # baja sin él, pero la prueba lo tiene que ver antes.
    ("la baja sin el codigo", "src/app/nucleo/api-cuentas.ts",
     "    return this.http.post(`${BASE}/usuarios/${usuarioId}/baja`, { codigo_totp: codigoTotp }, conSesion());",
     "    return this.http.post(`${BASE}/usuarios/${usuarioId}/baja`, {}, conSesion());",
     "invitar, reinvitar, dar de baja y aprobar mandan el código, con la sesión renovable"),
    # La app: el código nativo ya ha olvidado los tokens, y quedarse en la
    # página dejaría la denuncia a la vista.
    ("en la app, un cierre que falla se queda en la pagina", "src/app/armazon/armazon.ts",
     "    if (this.enApp) {", "    if (false) {",
     "en la app, un cierre que falla sale a /entrar con el aviso y sin la cuenta"),
    ("la app ofrece invitar", "src/app/cuentas/cuentas.ts",
     "  readonly enApp = inject(EN_APP);", "  readonly enApp = inject(EN_APP) && false;",
     "en la app no se invita ni se reinvita y dice dónde; anular y dar de baja siguen"),
    ("la app enlaza el formulario", "src/app/inicio/inicio.ts",
     "        @if (!enApp) {", "        @if (true) {",
     "en la app, el inicio da el enlace del canal para copiarlo y no lo abre; en la web, lo abre"),
)
# process.exit: el agente de Node mantiene viva la conexión y el proceso no
# terminaría solo.
PRUEBA_RED = ("require('https').get('https://registry.npmjs.org/', () => { console.log('CONECTA'); process.exit(0); })"
              ".on('error', (e) => { console.log('SIN_RED', e.code); process.exit(0); })")

# a), i) y j) La empresa, el admin y la solicitud de registro de la prueba.
PATRON_ALTA = re.compile(r"empresa creada: empresa_id=([0-9a-f-]{36}) identificador_publico=([0-9a-f]{32})")
PATRON_INVITACION = re.compile(r"token_invitacion=([0-9a-f]{32}\.[A-Za-z0-9_-]{43})\n")
EMAIL_ADMIN = "admin@spa.test"
EMAIL_REGISTRO = "nueva.persona@spa.test"
CONTRASENA_ADMIN = secrets.token_urlsafe(18)
PATRON_SECRETO_TOTP = re.compile(r"[A-Z2-7]{32}")
COOKIE_ACCESO = "__Host-canario_acceso"
COOKIE_RENOVACION = "__Host-canario_renovacion"
COOKIE_DISPOSITIVO = "__Host-canario_dispositivo"
RUTA_YO = "/v1/personal/yo"
RUTA_SESIONES = "/v1/personal/sesiones"
RUTA_RENOVACION = "/v1/personal/sesiones/renovacion"
RUTA_CIERRE = "/v1/personal/sesiones/actual"
# Lo que pide /entrar al cargarse (A1-b2): la lista de proveedores externos,
# que con Google sin configurar viene vacía. El login va después.
CARGA_ENTRAR = [("GET", "/v1/personal/externo/proveedores", 200)]
PASO_CODIGO = "Paso 2 de 2: configure la aplicación de autenticación"
H1_INICIO = "Inicio"
NOMBRE_ROL_ADMIN = "Admin"
ALERTA_LOGIN = "Empresa, email, contraseña o código incorrectos."
# El texto fijo de la SPA tras solicitar el acceso (la API responde lo mismo
# en todos los casos; su mensaje, en minúscula, ya no se enseña).
TEXTO_REGISTRO = ("Si los datos son correctos, recibirá un correo de Canario en unos minutos. "
                  "Si no le llega, mire en la carpeta de spam y, si tampoco está, vuelva a solicitarlo más tarde.")
# Pulido 2b. El error dentro de la tarjeta: [en la tarjeta, fondo, barra de
# la izquierda, borde de arriba]. "Entrar" tras activar: [etiqueta, href,
# fondo], con el amarillo del botón principal (#facc15). La salida de la
# verificación confirmada.
ERROR_EN_TARJETA = [True, "rgba(0, 0, 0, 0)", "3px", "0px"]
# Pulido 2c. Cada campo de contraseña con su botón "Mostrar", como lo
# devuelve MOSTRAR: [id, tipo, [tipo del botón, aria-pressed, nombre]].
MOSTRAR_ACTIVACION = [["activacion-contrasena", "password", ["button", "false", "Mostrar la contraseña"]],
                      ["activacion-repetir", "password", ["button", "false", "Mostrar la contraseña repetida"]]]
MOSTRAR_ENTRAR = [["entrar-contrasena", "password", ["button", "false", "Mostrar la contraseña"]]]
MOSTRAR_ENTRAR_PULSADO = [["entrar-contrasena", "text", ["button", "true", "Mostrar la contraseña"]]]
MOSTRAR_CUENTA = [["cuenta-actual", "password", ["button", "false", "Mostrar la contraseña actual"]],
                  ["cuenta-nueva", "password", ["button", "false", "Mostrar la contraseña nueva"]],
                  ["cuenta-repetir", "password", ["button", "false", "Mostrar la contraseña nueva repetida"]]]
# Mi cuenta: cada sección es una página (spa/src/app/cuenta/cuenta.ts). De
# cada una: [h1, campos "Código de autenticación" de main, enlace del menú
# lateral con aria-current, título]. Un solo código por pantalla.
SECCIONES_CUENTA = {
    "/cuenta/contrasena": ["Cambiar la contraseña", 1, "Contraseña", "Contraseña - Mi cuenta - Canario"],
    "/cuenta/externas": ["Entrar con una cuenta externa", 1, "Cuentas externas",
                         "Cuentas externas - Mi cuenta - Canario"],
}
SALIDA_ACTIVADA = ["A", "/entrar", "rgb(250, 204, 21)"]
SALIDA_VERIFICADA = "/entrar"
TEXTO_VERIFICADO = ("Email confirmado. Un admin de su empresa revisará la solicitud; si la aprueba, recibirá "
                    "otro correo para activar la cuenta.")
ASUNTO_VERIFICACION = "Confirme su email para registrarse en Canario"
PATRON_VERIFICACION = re.compile(r"https://localhost:8445/registro/verificacion#([0-9a-f]{32}\.[A-Za-z0-9_-]{43})")

# k) La base visual. Las parejas que usa spa/src/styles.css, por el nombre de
# sus variables: (primer plano, fondo, contraste mínimo). 4,5:1 para el texto
# (WCAG 2.2, 1.4.3) y 3:1 para bordes de controles y foco (1.4.11). El
# separador de las tablas no está: es decoración, la tabla se entiende sin él.
# Se comprueban en los dos temas: el claro (el :root de fuera) y el oscuro (el
# :root de @media (prefers-color-scheme: dark), sobre el claro).
ESTILOS_SPA = RAIZ / "spa" / "src" / "styles.css"
PAREJAS_CONTRASTE = (
    ("--color-texto", "--color-fondo", 4.5),
    ("--color-texto", "--color-superficie", 4.5),
    ("--color-texto", "--color-aviso-fondo", 4.5),
    ("--color-texto-suave", "--color-fondo", 4.5),
    ("--color-texto-suave", "--color-superficie", 4.5),
    ("--color-acento", "--color-fondo", 4.5),
    ("--color-acento", "--color-superficie", 4.5),
    ("--color-boton-texto", "--color-boton", 4.5),
    ("--color-peligro-texto", "--color-peligro", 4.5),
    ("--color-error-texto", "--color-error-fondo", 4.5),
    ("--color-etiqueta-texto", "--color-etiqueta-fondo", 4.5),
    ("--color-borde", "--color-fondo", 3.0),
    ("--color-acento", "--color-aviso-fondo", 3.0),
    ("--color-peligro", "--color-error-fondo", 3.0),
    # Pulido 2b: el error dentro de una tarjeta, sin su fondo, con la barra
    # roja a la izquierda.
    ("--color-error-texto", "--color-superficie", 4.5),
    ("--color-peligro", "--color-superficie", 3.0),
    # Bloque 6b-4b: el botón principal amarillo y su :hover, el secundario
    # bajo el puntero, la barra oscura (texto, email, pestaña actual y foco)
    # y la etiqueta de cada estado sobre la tabla.
    ("--color-boton-texto", "--color-boton-encima", 4.5),
    ("--color-texto", "--color-secundario-encima", 4.5),
    ("--color-barra-texto", "--color-barra", 4.5),
    ("--color-barra-texto-suave", "--color-barra", 4.5),
    ("--color-barra-texto", "--color-barra-activo", 4.5),
    ("--color-estado-nueva", "--color-fondo", 4.5),
    ("--color-estado-en-instruccion", "--color-fondo", 4.5),
    ("--color-estado-resuelta", "--color-fondo", 4.5),
    ("--color-estado-archivada", "--color-fondo", 4.5),
    ("--color-estado-inadmitida", "--color-fondo", 4.5),
    ("--color-boton-borde", "--color-fondo", 3.0),
    ("--color-foco-barra", "--color-barra", 3.0),
    ("--color-foco-barra", "--color-barra-activo", 3.0),
    # Pulido 2a: el botón de peligro en reposo, texto y borde rojos sobre el
    # fondo.
    ("--color-peligro", "--color-fondo", 4.5),
    # A1-b2: el botón de Google (su texto en reposo y con el puntero encima,
    # y su borde sobre la tarjeta de /entrar).
    ("--color-externo-texto", "--color-externo-fondo", 4.5),
    ("--color-externo-texto", "--color-externo-encima", 4.5),
    ("--color-externo-borde", "--color-superficie", 3.0),
)
# Mutantes de la hoja para los controles de k).
MUTANTE_GRIS = ("--color-texto-suave: #59636e;", "--color-texto-suave: #8a8a8a;")
# En el oscuro: el gris suave del claro sobre el fondo casi negro, y un color
# que se le olvida (heredaría el del claro).
MUTANTE_GRIS_OSCURO = ("    --color-texto-suave: #9198a1;", "    --color-texto-suave: #59636e;")
MUTANTE_OLVIDADO = ("    --color-separador: #2d333b;\n", "")
PATRON_TEMA_OSCURO = re.compile(r"@media\s*\(\s*prefers-color-scheme\s*:\s*dark\s*\)\s*\{\s*:root\s*\{(.*?)\}\s*\}",
                                re.DOTALL)
MUTANTE_COLOR_SUELTO = "\n.mutante { color: #000000; }\n"
MUTANTE_VARIABLE = "\n.mutante { color: var(--color-que-no-existe); }\n"
# k) La hoja del sitio del denunciante (8444), con las mismas comprobaciones y
# los mismos mutantes (sus textos están igual en las dos hojas), más dos
# propias: toda variable suya existe en la de la SPA con el mismo valor en
# los dos temas (el aspecto es el mismo, y así no se separan sin que se
# vea), y ninguna url(), que la CSP del 8444 bloquearía.
ESTILOS_8444 = RAIZ / "proxy" / "estatico" / "canario.css"
PAREJAS_8444 = (
    ("--color-texto", "--color-fondo", 4.5),
    ("--color-texto", "--color-superficie", 4.5),
    ("--color-texto", "--color-aviso-fondo", 4.5),
    ("--color-texto-suave", "--color-superficie", 4.5),
    ("--color-acento", "--color-fondo", 4.5),
    ("--color-boton-texto", "--color-boton", 4.5),
    ("--color-boton-texto", "--color-boton-encima", 4.5),
    ("--color-error-texto", "--color-error-fondo", 4.5),
    ("--color-peligro", "--color-fondo", 4.5),
    ("--color-barra-texto", "--color-barra", 4.5),
    ("--color-barra-texto-suave", "--color-barra", 4.5),
    ("--color-borde", "--color-fondo", 3.0),
    ("--color-boton-borde", "--color-fondo", 3.0),
    ("--color-acento", "--color-aviso-fondo", 3.0),
    ("--color-peligro", "--color-error-fondo", 3.0),
    ("--color-foco-barra", "--color-barra", 3.0),
    # La marca de un carácter invisible en el texto libre (app/invisibles.py).
    ("--color-etiqueta-texto", "--color-etiqueta-fondo", 4.5),
)
MUTANTE_8444_DISTINTO = ("  --color-acento: #0b57d0;", "  --color-acento: #0b57d1;")
MUTANTE_URL = '\n.mutante { background: url("x.png"); }\n'
# Las plantillas del 8444 (app/plantillas): sin colores escritos y con todo
# SVG decorativo o con nombre, como las de la SPA. El canario de la barra,
# en base.html, es el ancla de sus mutantes.
PLANTILLAS_8444 = RAIZ / "app" / "plantillas"
FICHERO_BASE_8444 = "base.html"
ANCLA_CANARIO_8444 = '<svg class="canario" aria-hidden="true"'
# k) Los botones ocupados (spa/src/app): cuántos llevan aria-disabled en cada
# fichero, contados a mano en el bloque 6b-3d. Ninguno lleva disabled ligado:
# a un botón disabled Chromium le quita el foco y no se lo devuelve
# (docs/threat-model.md, 6.11). Un botón ocupado nuevo se añade aquí.
APP_SPA = RAIZ / "spa" / "src" / "app"
BOTONES_OCUPADOS = {
    "acceso/activacion/activacion.ts": 2,
    "acceso/codigo/codigo.ts": 1,
    # "Entrar" y el botón de Google (A1-b2).
    "acceso/entrar/entrar.ts": 2,
    "acceso/registro/registro.ts": 1,
    "acceso/verificacion/verificacion.ts": 1,
    # "Cerrar la sesión" y "Seguir conectado" del aviso de inactividad.
    "armazon/armazon.ts": 2,
    "auditoria/auditoria.ts": 3,
    "cuenta/contrasena.ts": 1,
    # Vincular y desvincular, uno u otro según el estado.
    "cuenta/vinculos.ts": 2,
    "cuentas/cuentas.ts": 5,
    "denuncias/denuncias.ts": 2,
    "denuncias/expediente.ts": 6,
    # Aprobar y rechazar, y la confirmación de cada uno.
    "solicitudes/solicitudes.ts": 4,
}
PATRON_DISABLED = re.compile(r"\[(?:attr\.)?disabled\]")
PATRON_ARIA_DISABLED = re.compile(r"\[attr\.aria-disabled\]")
# Mutante de entrar.ts: el botón con disabled, como antes del 6b-3d. Lo usan
# k), sobre el texto, y o), compilado.
FICHERO_ENTRAR = "acceso/entrar/entrar.ts"
MUTANTE_DISABLED = ('[attr.aria-disabled]="enviando() || null"', '[disabled]="enviando()"')
# k) Colores escritos en las plantillas (bloque 6b-4b): cualquier fill,
# stroke o stop-color, atributo o [attr.], que no sea none ni currentColor,
# también un nombre de color o un rgb(). Se escapan de :root, del tema oscuro
# y del contraste. Solo el QR los lleva, negro sobre blanco en los dos temas.
COLORES_EN_PLANTILLAS = {"acceso/activacion/activacion.ts": 2}
PATRON_COLOR_PLANTILLA = re.compile(r'\b(?:fill|stroke|stop-color)\]?\s*=\s*"(?!none"|currentColor")')
# Todo <svg> es decorativo (aria-hidden="true") o tiene nombre (role="img" con
# aria-label): uno sin nada lo leería un lector de pantalla como una imagen
# sin nombre o lo recorrería por dentro.
PATRON_SVG = re.compile(r"<svg\b[^>]*>")
FICHERO_LEILA = "marca/leila.ts"
ANCLA_LEILA = '<svg class="leila" aria-hidden="true"'
MUTANTE_COLOR_PLANTILLA = (ANCLA_LEILA, ANCLA_LEILA + ' fill="#000000"')
MUTANTE_SVG_SIN_NOMBRE = (ANCLA_LEILA, '<svg class="leila"')

# l) Las pantallas por rol (spa/src/app).
EMAIL_INSTRUCTORA = "instructora@spa.test"
EMAIL_AUDITOR = "auditor@spa.test"
CONTRASENA_NUEVAS = secrets.token_urlsafe(18)
MENU_ADMIN = ["Inicio", "Denuncias", "Cuentas", "Solicitudes", "Auditoría", "Mi cuenta"]
MENU_INSTRUCTOR = ["Inicio", "Denuncias", "Mi cuenta"]
MENU_AUDITOR = ["Inicio", "Auditoría", "Mi cuenta"]
# /cuenta lleva a la primera sección, la de la contraseña.
RUTA_MI_CUENTA = "/cuenta/contrasena"
H1_MI_CUENTA = "Cambiar la contraseña"
PATRON_ENLACE = re.compile(r"https://localhost:8445/activacion#[0-9a-f]{32}\.[A-Za-z0-9_-]{43}")
TEXTO_SIN_ROL = f"Elija el rol de {EMAIL_REGISTRO} antes de aprobar."
TEXTO_APROBADA = (f"Aprobada: {EMAIL_REGISTRO} recibirá un correo para activar su cuenta como Auditor. "
                  "Si no le llega, reinvite la cuenta desde Cuentas y entréguele el enlace en mano.")
# La confirmación de la aprobación, con el rol que se eligió al abrirla.
PREGUNTA_APROBAR = f"¿Aprobar a {EMAIL_REGISTRO} como Auditor? Recibirá un correo para activar su cuenta."
# Un código de admin que no vale (spa/src/app/nucleo/codigo-admin.ts), y lo
# que queda en su campo: [valor, aria-invalid, aria-describedby].
TEXTO_CODIGO_NO_VALE = "El código no es correcto o ya se ha usado. Espere a que su aplicación muestre uno nuevo."
CAMPO_MALO_INVITAR = ["", "true", "cuentas-invitar-codigo-error cuentas-invitar-codigo-ayuda"]
CAMPO_MALO_FILA = ["", "true", "cuentas-pregunta cuentas-codigo-error cuentas-codigo-ayuda"]
CAMPO_MALO_SOLICITUD = ["", "true", "solicitudes-pregunta solicitudes-codigo-error solicitudes-codigo-ayuda"]
TEXTO_SIN_SOLICITUDES = "No hay solicitudes pendientes."
FOCO_ENLACE = f"Enlace de activación para {EMAIL_INSTRUCTORA}"
TEXTO_DUPLICADA = "Ya existe una cuenta con ese email."
AVISO_INVITACION = ("Hay una invitación abierta para su cuenta. Si no la ha pedido usted, avise a un admin de su "
                    "empresa para que la anule.")
TEXTO_ANULADA = f"Se ha anulado la invitación de {EMAIL_INSTRUCTORA}."
TEXTO_BAJA = f"{EMAIL_AUDITOR} está de baja: sus sesiones se han cerrado. Se puede reactivar con una invitación."
TEXTO_CONTRASENA_MAL = "La contraseña actual o el código no son correctos."
TEXTO_CONTRASENA_CAMBIADA = ("Contraseña cambiada. Se han cerrado sus otras sesiones y retirado los demás "
                             "dispositivos de confianza.")
ASUNTO_INVITACION = "Active su cuenta del personal en Canario"
PATRON_ENLACE_CORREO = re.compile(r"https://localhost:8445/activacion#([0-9a-f]{32}\.[A-Za-z0-9_-]{43})")
# Lo que delata una violación de la CSP o de Trusted Types en la consola de
# Chromium.
SENALES_CSP = ("Content Security Policy", "TrustedHTML", "TrustedScript", "Trusted Type")

# m) Las denuncias (spa/src/app/denuncias).
EMAIL_INSTRUCTOR_M = "instructor.m@spa.test"
H1_DENUNCIA = "Denuncia"
# Un id que el router decodifica a "../usuarios" (spa/src/app/nucleo/api-denuncias.ts).
RUTA_CSPT = "/denuncias/..%2Fusuarios"
# Lo que escribe un denunciante anónimo. Si algo se ejecutara, pondría
# window.canarioXss; MARCA_CARGA identifica las cargas en la página y en la
# consola.
MARCA_CARGA = "canario-carga-xss"
CARGA_DENUNCIA = ('<img src=x onerror="window.canarioXss=1"><script>window.canarioXss=2</script>'
                  '<svg onload="window.canarioXss=3"></svg> ' + MARCA_CARGA)
# Con caracteres invisibles que reordenan o esconden texto (CWE-451): un RLM
# al principio, que con dir="auto" pondría el párrafo de derecha a izquierda;
# una marca escrita a mano, que no debe contar; un U+202E (RIGHT-TO-LEFT
# OVERRIDE), que invertiría lo que le sigue; y una racha de un PDF y un
# espacio de ancho cero. Se escriben como escapes: un carácter bidi literal en
# el fuente reordenaría lo que se lee de esta prueba.
CARGA_MENSAJE = ("\u200f[invisible: invierte el texto] \u202e<b>negrita</b> "
                 "<a href=\"javascript:window.canarioXss=4\">enlace</a> \u202c\u200b" + MARCA_CARGA)
# Lo que debe verse (spa/src/app/denuncias/invisibles.ts), escrito a mano:
# cada racha cambiada por su marca y la marca falsa como texto.
MENSAJE_MARCADO = ("[invisible: cambia la dirección][invisible: invierte el texto] [invisible: invierte el texto]"
                   "<b>negrita</b> <a href=\"javascript:window.canarioXss=4\">enlace</a> "
                   "[2 invisibles: cambia la dirección, ancho cero]" + MARCA_CARGA)
MARCAS_MENSAJE = ["[invisible: cambia la dirección]", "[invisible: invierte el texto]",
                  "[2 invisibles: cambia la dirección, ancho cero]"]
AVISO_MENSAJE = ("Este texto tiene 4 caracteres invisibles. Pueden desordenar o esconder parte de lo que se lee, así "
                 "que se muestran marcados entre corchetes. El texto guardado no cambia.")
TEXTO_PERSONAL = "Gracias por su denuncia: la estamos revisando."
TEXTO_FINAL = "Hemos resuelto la denuncia y aplicado las medidas oportunas."
TEXTO_MENSAJE_ENVIADO = "Mensaje enviado."
TEXTO_EN_INSTRUCCION = "Estado cambiado a En instrucción."
TEXTO_CIERRE = "Estado cambiado a Resuelta. El mensaje final se ha enviado y saldrá numerado al volver a leer."
CABECERA_PENDIENTE = "Mensaje final · Usted · saldrá numerado al volver a leer"
FOCO_EXPEDIENTE = "Expediente"
FOCO_NO_VERAZ = "Confirmar: declarar no veraz"
# El control del XSS y de los invisibles: el texto libre con [innerHTML] en
# vez de los segmentos interpolados (spa/src/app/denuncias/texto-libre.ts).
# El sanitizador de Angular quita onerror, el <script> y el <svg>, pero deja
# el <img>; y los caracteres invisibles llegan a la página sin marcar.
MUTANTE_XSS = (('">@for (segmento of segmentado().segmentos; track $index) {@if (segmento.marca === null) '
                '{<ng-container>{{ segmento.valor }}</ng-container>} @else {<span class="invisible-marcado" '
                '[attr.title]="segmento.codigos">{{ segmento.marca }}</span>}}</p>'),
               '" [innerHTML]="texto()"></p>')

# n) La auditoría (spa/src/app/auditoria).
EMAIL_AUDITOR_N = "auditor.n@spa.test"
EMAIL_INSTRUCTOR_N = "instructor.n@spa.test"
EMAIL_OTRA_N = "otra.n@spa.test"
H1_AUDITORIA = "Auditoría"
# app/instruccion.py, TAMANO_PAGINA_AUDITORIA. La auditoría de la prueba se
# lleva por encima con lecturas, para que haya una segunda página.
TAMANO_PAGINA_AUDITORIA = 200
FILAS_AUDITORIA_N = TAMANO_PAGINA_AUDITORIA + 10
# Un email que validar_email admite (ASCII imprimible sin espacios) y que es
# HTML: sin espacios, "/" separa los atributos. Si se interpretara, pondría
# window.canarioxss (en minúsculas: el email se guarda así).
EMAIL_XSS = '<img/src="x"/onerror="window.canarioxss=5">@spa.test'
TEXTO_CADENA_INTACTA = "La cadena está intacta: ninguna fila se ha cambiado, borrado ni insertado."
TEXTO_PRINCIPIO = "Es el principio de la auditoría."
# Los nombres de las acciones en la pantalla (spa/src/app/auditoria/textos.ts):
# una celda "Qué" fuera de esta lista es una acción que la SPA no traduce.
NOMBRES_ACCION = {
    "Entrada", "Entrada con una cuenta externa", "Vinculación de una cuenta externa",
    "Desvinculación de una cuenta externa", "Activación de la cuenta", "Cambio de contraseña", "Invitación", "Baja", "Anulación de la invitación",
    "Invitación del primer admin", "Nueva invitación del primer admin", "Aprobación de una solicitud de registro",
    "Rechazo de una solicitud de registro", "Lectura", "Mensaje al denunciante", "Asignación",
    "Cambio de estado a En instrucción", "Cambio de estado a Resuelta", "Cambio de estado a Archivada",
    "Cambio de estado a Inadmitida", "Declaración de no veraz", "Redacción del texto de la denuncia",
    "Redacción de un mensaje", "Supresión a los tres meses sin investigar (art. 32.4)",
    "Supresión a los diez años (art. 26.2)", "Supresión por no veraz (art. 32.3)",
}
PATRON_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
PATRON_DIA = re.compile(r"\d{2}/\d{2}/\d{4}")
# El control del XSS de la auditoría: "sobre qué" con [innerHTML] en vez de
# interpolación (spa/src/app/auditoria/auditoria.ts).
MUTANTE_XSS_AUDITORIA = ('<td class="dato">{{ sobre(fila) }}</td>', '<td class="dato" [innerHTML]="sobre(fila)"></td>')

# o) Los botones ocupados (spa/src/app). Un email sin cuenta: el login falla
# con el mismo 401 y ningún fallo suma al bloqueo de una cuenta de la prueba
# (app/personal.py, FALLOS_ANTES_DE_ESPERAR = 5; i ya gastó uno del admin).
EMAIL_SIN_CUENTA = "nadie.o@spa.test"
# El control del doble clic: entrar() sin su guarda.
MUTANTE_GUARDA = ("    if (this.enviando()) {\n      return;\n    }\n    this.enviando.set(true);",
                  "    this.enviando.set(true);")
# app/instruccion.py, TAMANO_PAGINA_DENUNCIAS. o) crea una página entera más
# por la API pública, para que haya una segunda.
TAMANO_PAGINA_DENUNCIAS = 100
DENUNCIAS_O = TAMANO_PAGINA_DENUNCIAS
TEXTO_FINAL_LISTA = "Es el final de la lista."

# p) La fuente y el tema oscuro. El fondo de la página en cada tema
# (spa/src/styles.css, --color-fondo), como lo da getComputedStyle.
FONDO_CLARO = "rgb(255, 255, 255)"
FONDO_OSCURO = "rgb(11, 13, 16)"
FUENTES_ESPERADAS = [["Geist", "loaded"]]
# Las páginas del admin que se miran a 320 px, además de /entrar.
RUTAS_ANCHO = ["/inicio", "/denuncias", "/cuentas", "/solicitudes", "/auditoria", "/cuenta/contrasena",
               "/cuenta/externas"]
# p) Pulido 1. A 1280 px, lo que queda entre el botón de cerrar la sesión y el
# borde derecho: el relleno de la barra (--espacio-6, 1.5rem). Los títulos de
# /cuentas (h1 y h2) y un h3, con su tamaño y su peso. Y el contraste mínimo de
# las patas del canario con lo que tienen detrás (WCAG 2.2, 1.4.11).
ANCHO_ESCRITORIO = 1280
HUECO_BARRA = 24
# p) La barra en dos filas (6 de noviembre de 2026). Con un email largo en su
# sitio (el peor caso), a cada ancho: el botón de cerrar la sesión acaba a
# HUECO_BARRA del borde derecho, el menú va debajo de la marca y de la cuenta,
# el botón va antes que el menú en el DOM y nada desborda. Desde 1000 px, la
# cuenta comparte fila con la marca; por debajo, con este email, baja entera a
# la línea siguiente. Medido en Chromium con la hoja real.
EMAIL_LARGO_BARRA = "nombre.apellido.segundoapellido.largo@departamento-juridico.es"
ANCHOS_BARRA = [320, 640, 1000, 1280, 1600]
ANCHOS_BARRA_FILA = [1000, 1280, 1600]
# Los controles. A 1000 px con el email largo, la cuenta suelta
# (.cuenta-barra con display: contents, como en la barra de una fila de antes)
# deja el botón lejos del borde. A 1600 px con el email del admin, el menú sin
# su fila entera sube junto a la cuenta.
ANCHO_CONTROL_BARRA = 1000
ANCHO_CONTROL_MENU = 1600
TITULOS_ESPERADOS = ["24px 600", "20px 600", "18px 600"]
CONTRASTE_PATAS = 3.0
# p) Pulido 2a. El alto de un control de una línea: 20 px de línea (1.25 de
# 16), 8 + 8 de relleno y 1 + 1 de borde. El peso del h1 de las páginas de
# acceso. Lo que hay del borde de main al h1 en una página del armazón: el
# relleno de main (1.5rem) y nada del h1. El descuadre máximo, en px, entre
# el email de una fila y sus botones. El botón de peligro en reposo y con el
# puntero encima, [fondo, texto], con #b91c1c (--color-peligro del claro).
# La última línea del texto de la lista vacía, como parte de la primera. Y
# la medida de la entradilla, en ch. Las líneas de cada email de /cuentas
# con la confirmación de una baja abierta. El descuadre máximo, en px, entre
# el centro del dibujo del canario de la barra y el de las mayúsculas de
# "Canario", y el viewBox de antes, que lo dejaba unos 2 px más bajo.
ALTO_CONTROL = 38
# Pulido 2c: el relleno [izquierda, derecha] de un select de tabla, en px:
# 12 de aire y, a la derecha, 12 de aire, 12 del chevron y 8 de hueco. La
# apariencia del select sin y con colores forzados.
RELLENO_SELECT_TABLA = [12, 32]
APARIENCIA_SELECT = ["none", "auto"]
PESO_H1_ACCESO = "600"
HUECO_H1 = 24
DESCUADRE_FILA = 1
PELIGRO_REPOSO = ["rgb(255, 255, 255)", "rgb(185, 28, 28)"]
PELIGRO_ENCIMA = ["rgb(185, 28, 28)", "rgb(255, 255, 255)"]
ULTIMA_LINEA_MINIMA = 0.5
MEDIDA_ENTRADILLA = "65ch"
LINEAS_EMAIL = 1
# La pregunta de la baja, que describe el campo del código de su
# confirmación, con el email de su fila.
PREGUNTA_BAJA = "¿Dar de baja a {}? Se cerrarán sus sesiones."
DESCUADRE_MARCA = 1
VIEWBOX_ANTERIOR = "0 0 48 48"

# q) El sitio del denunciante (8444) en Chromium. El h1 de cada página que
# recorre, los consejos de anonimato (app/plantillas/macros.html), cada
# párrafo y cada punto escrito aquí a mano, y el texto de la denuncia que
# envía.
H1_WEB = {"inicio": "Canal de denuncias anónimo", "formulario": "Nueva denuncia", "creada": "Denuncia enviada",
          "seguimiento": "Consultar una denuncia", "expediente": "Su denuncia"}
AVISO_DISPOSITIVO = [
    "Para proteger su anonimato:",
    "Use su móvil personal u otro dispositivo que no sea de la empresa.",
    "Conéctese con datos móviles o desde casa, no con la wifi del trabajo.",
    "Si puede, use Tor Browser (torproject.org), que oculta desde dónde se conecta.",
    "No escriba en la denuncia datos que le identifiquen.",
    "Desde un equipo o una red de la empresa se puede saber que alguien ha entrado en este canal, y cuándo.",
]
TEXTO_DENUNCIA_WEB = "Denuncia de prueba del 8444, enviada desde Chromium a 320 px."
# La primera familia de la hoja del 8444: la del sistema, sin fuente propia.
FAMILIA_8444 = "system-ui"
CANARIO_8444 = ["canario", "true", True]

# r) El acceso con Google (A1-b2). Lo que anuncia la API sin Google
# configurado, los botones de /entrar sin y con Google, los textos de la
# página (escritos aquí a mano) y la ruta del login externo.
PROVEEDORES_SIN_CONFIGURAR = {"proveedores": []}
BOTON_ENTRAR = ["submit", "ancho-completo", "Entrar"]
BOTONES_SIN_GOOGLE = [BOTON_ENTRAR]
BOTONES_CON_GOOGLE = [BOTON_ENTRAR, ["button", "externo ancho-completo", "Iniciar sesión con Google"]]
TEXTO_VUELTA_CANCELADO = "Ha cancelado el acceso con Google. Puede entrar con su contraseña o volver a intentarlo."
TEXTO_VUELTA_FALLIDO = "No se ha podido completar el acceso con Google. Vuelva a intentarlo o entre con su contraseña."
TEXTO_CODIGO_NO_VALIDO = "El código no es válido o el acceso con Google ha caducado. Si ha caducado, vuelva a empezar."
TEXTO_SIN_PROVEEDORES = ("El acceso con cuentas externas no está configurado en este servidor: se entra con la "
                         "contraseña y el código.")
TEXTO_VINCULO_CADUCADO = ("No se ha podido completar la vinculación: el acceso con Google ha caducado. "
                          "Vuelva a vincularla.")
TEXTO_SIN_DISPOSITIVO = ("No se puede entrar con Google en esa empresa desde este navegador. Revise la empresa "
                         "o, la primera vez, entre con su contraseña y su código.")
TEXTO_INESPERADO_SPA = "Ha ocurrido un error inesperado. Inténtelo de nuevo."
TEXTO_NO_DISPONIBLE_SPA = "El servicio no está disponible ahora mismo. Inténtelo de nuevo en unos minutos."
# app/rutas_externo.py, MENSAJES_DUPLICADO["identidad"]: la SPA lo enseña tal cual.
DETALLE_DUPLICADO = "esa cuenta externa ya está vinculada a otra cuenta de la empresa"
RUTA_SESION_EXTERNA = "/v1/personal/sesiones/externa"
RUTA_VINCULO = "/v1/personal/externo/google/vinculo"
ORIGEN_GOOGLE = "https://accounts.google.com/"

# Script del navegador (se escribe en el directorio temporal). Recibe los dos
# SPKI y escribe un JSON con lo que ve.
NAVEGADOR = r'''
import json, sys
sys.path.insert(0, "/tmp/pw")
from playwright.sync_api import Error, sync_playwright

spki_intermedia, spki_raiz = sys.argv[1], sys.argv[2]
ORIGEN = "https://localhost:8445"
res = {}


def intento(pagina, js):
    try:
        pagina.evaluate(js)
        return "permitido"
    except Error as e:
        return "bloqueado: " + str(e)


def visitar(pagina, ruta, recargar=False):
    pagina.goto(ORIGEN + ruta, wait_until="load")
    if recargar:
        pagina.reload(wait_until="load")
    pagina.wait_for_selector("main h1", timeout=15000)
    return {"h1": pagina.inner_text("main h1"), "titulo": pagina.title(), "url": pagina.url,
            "lang": pagina.evaluate("document.documentElement.lang"),
            "cargando": pagina.evaluate("document.body.innerText.includes('Cargando...')")}


with sync_playwright() as pw:
    navegador = pw.chromium.launch(args=[f"--ignore-certificate-errors-spki-list={spki_intermedia}"])
    pagina = navegador.new_page()
    consola, errores = [], []
    pagina.on("console", lambda m: consola.append(f"{m.type}: {m.text}"))
    pagina.on("pageerror", lambda e: errores.append(str(e)))
    res["inicio"] = visitar(pagina, "/")
    res["profunda"] = visitar(pagina, sys.argv[3], recargar=True)
    res["consola"], res["errores"] = list(consola), list(errores)
    res["innerHTML"] = intento(pagina, "document.body.innerHTML = '<b>x</b>'")
    res["politica"] = intento(pagina, "trustedTypes.createPolicy('angular#unsafe-bypass', {createHTML: s => s})")
    pagina.goto("about:blank")
    res["control_innerHTML"] = intento(pagina, "document.body.innerHTML = '<b>x</b>'")
    navegador.close()

    navegador = pw.chromium.launch(args=[f"--ignore-certificate-errors-spki-list={spki_raiz}"])
    pagina = navegador.new_page()
    try:
        pagina.goto(ORIGEN + "/", wait_until="load")
        res["con_spki_raiz"] = "cargada"
    except Error as e:
        res["con_spki_raiz"] = "error: " + str(e)
    navegador.close()
print(json.dumps(res, ensure_ascii=False))
'''

# C2d (plan diez v3.4, §5.1; v3.5, §3 y §4 Q5; v3.6, commit 4): la red /v1/
# en reposo antes de una marca y la ventana de una navegación. Copias
# literales de las de tests/security/ejecutar_ci.py, que las prueba su
# autoprueba; verificar_ci.py exige que sean iguales por AST. Van aquí, en
# el host, para que el script del navegador lleve esta misma
# peticiones_abiertas (inspect.getsource) y el host juzgue la ventana con
# ventana_navegacion.
def peticiones_abiertas(eventos):
    """Las peticiones a /v1/ de eventos que aún no tienen su cierre, como
    [método, ruta], en orden. Lista vacía: la red /v1/ está en reposo. Cada
    evento lleva en "id" la identidad del objeto Request de Playwright, que
    es el mismo en "request", en response.request y en "requestfailed": así
    se empareja cada petición con su cierre sin confundir dos GET iguales.
    Cierran una petición su respuesta y también su fallo (requestfailed): sin
    él, una petición abortada no se cerraría nunca y el reposo vencería sin
    motivo. Un evento sin id no se puede emparejar y cuenta como abierto: un
    fallo visible, nunca un reposo supuesto."""
    cerradas = {e.get("id") for e in eventos if e.get("tipo") in ("respuesta", "fallo")}
    return [[e.get("metodo"), e.get("ruta")] for e in eventos
            if e.get("tipo") == "peticion" and str(e.get("ruta")).startswith("/v1/")
            and (e.get("id") is None or e.get("id") not in cerradas)]


def ventana_navegacion(eventos, esperados):
    """El oráculo de la ventana de una navegación (plan diez v3.4, §5.1): los
    eventos /v1/ entre la marca de antes de navegar y la marca del clic son
    exactamente las parejas de esperados, una por cada (método, ruta,
    estado), ni una más ni una menos, en cualquier orden. Una pareja es la
    petición y su cierre con el mismo id; si el cierre es un fallo, su estado
    es "fallo".
    SIN CONCLUSION (la ventana no se puede juzgar): un evento mal formado, o
    una petición de la ventana sin su cierre, porque entonces la marca del
    clic se tomó sin la red en reposo y la respuesta puede caer en el oráculo
    de esa marca. FALLA: cualquier otro desajuste, también un cierre cuya
    petición salió antes de la marca de antes de navegar (un evento de más,
    la carrera de l) del run 49232412255), o un cierre de más del mismo id.
    Un "fallo_cuerpo" (requestfailed de una petición que ya tuvo respuesta,
    QA M1) se ignora siempre, como en api_desde: no es una petición nueva y
    su estado ya lo dio la respuesta. Se mira el tipo exacto y después de
    emparejar respuesta y fallo, así que un "fallo" corriente nunca se
    ignora. Devuelve (veredicto, parejas vistas en orden)."""
    if any(not isinstance(e, dict) or any(e.get(c) is None for c in ("tipo", "metodo", "ruta", "id"))
           for e in eventos):
        return "SIN CONCLUSION", []
    api = [e for e in eventos if str(e["ruta"]).startswith("/v1/")]
    if peticiones_abiertas(api):
        return "SIN CONCLUSION", []
    pendientes, vistas, de_mas = {}, [], 0
    for e in api:
        if e["tipo"] == "peticion" and e["id"] not in pendientes:
            pendientes[e["id"]] = e
        elif e["tipo"] in ("respuesta", "fallo") and e["id"] in pendientes:
            peticion = pendientes.pop(e["id"])
            cierre = e.get("estado") if e["tipo"] == "respuesta" else "fallo"
            vistas.append([peticion["metodo"], peticion["ruta"], cierre])
        elif e["tipo"] == "fallo_cuerpo":
            continue
        else:
            de_mas += 1
    # Una petición que sigue pendiente aquí tuvo su cierre antes que ella (ya
    # contado como evento de más): un desajuste, no una red sin reposo.
    if de_mas or pendientes:
        return "FALLA", vistas
    if sorted(map(tuple, vistas), key=repr) != sorted(map(tuple, esperados), key=repr):
        return "FALLA", vistas
    return "PASA", vistas


# C2d (plan diez v3.3, §5.1, Q7; v3.4, §5.1): el inventario de las 33 marcas
# de los scripts del navegador, una fila por cada "marca = await
# marca_antes(...)", en el orden del fichero. Todas esperan a la red /v1/ en
# reposo. "navegacion" es la llamada (como la escribe ast.unparse) que la
# precede desde la marca anterior, o None si no la precede ninguna (o la que
# hay es la ventana medida por el oráculo de la marca anterior). Para las que
# la tienen, "esperados" es el conjunto exacto de (método, ruta, estado) de la
# API entre la marca de antes de navegar (marca_antes("<marca>_nav")) y la
# del clic, sacado de spa/src (las referencias van en cada fila), y "linea"
# el texto de su oráculo. "{d2}" lo sustituye el host por el id de la
# denuncia D2. [S] marca lo que no se pudo confirmar leyendo el código: lo
# confirma el ensayo local con spa. verificar_ci.py comprueba que el
# inventario casa con las marcas y que cada navegación va después de su
# marca_antes.
INVENTARIO_MARCAS = (
    # i) El recorrido del personal (NAVEGADOR_SESION, pasos).
    # Tras el clic de "Activar la cuenta" (POST, sin cambiar de ruta).
    {"marca": "login_fallido", "script": "NAVEGADOR_SESION", "funcion": "pasos", "navegacion": None},
    # Tras el login fallido (POST); su /entrar es la ventana de login_fallido.
    {"marca": "codigo_corto", "script": "NAVEGADOR_SESION", "funcion": "pasos", "navegacion": None},
    # Su /entrar es la ventana medida por codigo_corto (CARGA_ENTRAR). Marca
    # sin oráculo (Seguridad 3 de la segunda vuelta): solo la lee
    # marca_del_fallo si el recorrido se corta antes de la renovación;
    # verificar_ci.py la exime, con su motivo, de la regla de en_reposo.
    {"marca": "login_correcto", "script": "NAVEGADOR_SESION", "funcion": "pasos", "navegacion": None,
     "oraculo": None},
    # /entrar carga la lista (acceso/entrar/entrar.ts:181), el login da 201
    # (el mismo 201 que j) por la API) y /inicio pide /yo por el guard
    # (nucleo/permisos.ts:60, nucleo/sesion.ts:31-33). [S] que no salga nada más.
    {"marca": "renovacion", "script": "NAVEGADOR_SESION", "funcion": "pasos",
     "navegacion": "entrar(pagina, contrasena, await codigo_libre(secreto))",
     "esperados": (("GET", "/v1/personal/externo/proveedores", 200), ("POST", "/v1/personal/sesiones", 201),
                   ("GET", "/v1/personal/yo", 200)),
     "linea": "i) entrar con el codigo bueno pide solo la lista de proveedores, el login (201) y /yo (200)"},
    # La segunda pestaña carga la SPA entera: el guard pide /yo una vez. [S]
    # que sea 200 y no un 401 con renovación (el acceso aún vale).
    {"marca": "pestanas", "script": "NAVEGADOR_SESION", "funcion": "pasos",
     "navegacion": "pagina_b.goto(ORIGEN + '/inicio')", "esperados": (("GET", "/v1/personal/yo", 200),),
     "linea": "i) abrir /inicio en la segunda pestana pide solo /yo (GET 200)"},
    # Tras dos fetch de /yo ya resueltos; las recargas son la ventana de pestanas.
    {"marca": "cierre", "script": "NAVEGADOR_SESION", "funcion": "pasos", "navegacion": None},
    # j) La verificación del registro (NAVEGADOR_VERIFICACION, pasos).
    # /registro/verificacion no pasa por el guard (app.routes.ts:43) y solo
    # envía al pulsar (acceso/verificacion/verificacion.ts:66-72).
    {"marca": "antes_del_boton", "script": "NAVEGADOR_VERIFICACION", "funcion": "pasos",
     "navegacion": "pagina.goto(enlace)", "esperados": (),
     "linea": "j) cargar el enlace de verificacion no pide nada a la API"},
    # l) Las pantallas por rol (NAVEGADOR_ROLES, pasos_roles).
    # La lista se pide en el constructor (solicitudes/solicitudes.ts:161-167,
    # nucleo/api-cuentas.ts:73); /yo ya está cargado (nucleo/sesion.ts:31-33).
    {"marca": "sin_rol", "script": "NAVEGADOR_ROLES", "funcion": "pasos_roles",
     "navegacion": "ir_por_menu(admin, 'Solicitudes')", "esperados": (("GET", "/v1/personal/solicitudes", 200),),
     "linea": "l) abrir Solicitudes pide solo la lista (GET 200)"},
    # Tras clics que no envían nada (lo mide codigo_malo_ok: una sola petición).
    {"marca": "aprobar_malo", "script": "NAVEGADOR_ROLES", "funcion": "pasos_roles", "navegacion": None},
    # Tras el 401 de la aprobación (POST; sin recarga: solicitudes.ts:267-273).
    {"marca": "aprobada", "script": "NAVEGADOR_ROLES", "funcion": "pasos_roles", "navegacion": None},
    # La lista se pide en el constructor (cuentas/cuentas.ts:228-234,
    # nucleo/api-cuentas.ts:52).
    {"marca": "invitar_malo", "script": "NAVEGADOR_ROLES", "funcion": "pasos_roles",
     "navegacion": "ir_por_menu(admin, 'Cuentas')", "esperados": (("GET", "/v1/personal/usuarios", 200),),
     "linea": "l) abrir Cuentas pide solo la lista (GET 200)"},
    # Tras anular (DELETE y la recarga de la lista en la misma devolución,
    # cuentas.ts:329-335, que ya ha salido cuando se pinta el aviso) y abrir
    # la confirmación de la baja, que no envía nada.
    {"marca": "baja_malo", "script": "NAVEGADOR_ROLES", "funcion": "pasos_roles", "navegacion": None},
    # Mi cuenta y su sección de contraseña no piden nada (cuenta/cuenta.ts,
    # cuenta/contrasena.ts: solo el POST al enviar) y /yo ya está cargado.
    {"marca": "contrasena_mal", "script": "NAVEGADOR_ROLES", "funcion": "pasos_roles",
     "navegacion": "ir_por_menu(instructora, 'Mi cuenta')", "esperados": (),
     "linea": "l) abrir Mi cuenta no pide nada a la API"},
    # m) Las denuncias (NAVEGADOR_DENUNCIAS, pasos_denuncias).
    # El admin pide la lista y las cuentas (denuncias/denuncias.ts:206-216 y
    # 316-318); la consulta no cuenta en la ruta (ruta() la quita).
    {"marca": "asignar", "script": "NAVEGADOR_DENUNCIAS", "funcion": "pasos_denuncias",
     "navegacion": "ir_por_menu(admin, 'Denuncias')",
     "esperados": (("GET", "/v1/personal/denuncias", 200), ("GET", "/v1/personal/usuarios", 200)),
     "linea": "m) abrir Denuncias como admin pide solo la lista y las cuentas (GET 200)"},
    # El instructor no es admin: solo la lista (denuncias.ts:206-209).
    {"marca": "cspt", "script": "NAVEGADOR_DENUNCIAS", "funcion": "pasos_denuncias",
     "navegacion": "ir_por_menu(instructor, 'Denuncias')", "esperados": (("GET", "/v1/personal/denuncias", 200),),
     "linea": "m) abrir Denuncias como instructor pide solo la lista (GET 200)"},
    # Su navegación (la ruta cspt) es la ventana medida por cspt.
    {"marca": "directa", "script": "NAVEGADOR_DENUNCIAS", "funcion": "pasos_denuncias", "navegacion": None},
    # Tras el fetch de la auditoría ya resuelto; la lectura del expediente la
    # mide marca_abrir (fuera de las 33: abrir_lecturas).
    {"marca": "mensaje", "script": "NAVEGADOR_DENUNCIAS", "funcion": "pasos_denuncias", "navegacion": None},
    # Tras el POST del mensaje, que no vuelve a leer.
    {"marca": "estado_1", "script": "NAVEGADOR_DENUNCIAS", "funcion": "pasos_denuncias", "navegacion": None},
    # Tras el POST del estado, que no vuelve a leer.
    {"marca": "cierre_sin_mensaje", "script": "NAVEGADOR_DENUNCIAS", "funcion": "pasos_denuncias",
     "navegacion": None},
    # Tras un clic que no envía (falta el mensaje final).
    {"marca": "cierre_final", "script": "NAVEGADOR_DENUNCIAS", "funcion": "pasos_denuncias", "navegacion": None},
    # El admin ya está en /denuncias (desde asignar, que mide la carga del
    # listado): un ir_por_menu a la misma URL no recarga (provideRouter sin
    # onSameUrlNavigation, app.config.ts:10). La navegación es el enlace a D2,
    # que no pide nada (denuncias/expediente.ts:157-171), y "Abrir el
    # expediente", que lo lee (expediente.ts:178). "Declarar no veraz" solo
    # abre la confirmación (expediente.ts:232).
    {"marca": "no_veraz", "script": "NAVEGADOR_DENUNCIAS", "funcion": "pasos_denuncias",
     "navegacion": "admin.get_by_role('link', name='Ir a la denuncia ' + D2, exact=True).click()",
     "esperados": (("GET", "/v1/personal/denuncias/{d2}", 200),),
     "linea": "m) abrir la denuncia propia del admin y su expediente pide solo el expediente (GET 200)"},
    # o) Los botones (NAVEGADOR_BOTONES, posts_al_pulsar): una fila y tres
    # llamadas. /entrar carga la lista (entrar.ts:181; CARGA_ENTRAR de i). [S]
    # que la página del mutante de la guarda la pida igual.
    {"marca": "posts_al_pulsar", "script": "NAVEGADOR_BOTONES", "funcion": "posts_al_pulsar",
     "navegacion": "login_fallido(pagina)", "esperados": (("GET", "/v1/personal/externo/proveedores", 200),),
     "linea": "o) cargar /entrar pide solo la lista de proveedores (GET 200)",
     "vueltas": ("un_clic", "doble_clic", "doble_clic_mutante")},
    # s) La inactividad (NAVEGADOR_INACTIVIDAD, pasos_inactividad).
    # La pestaña b carga la SPA entera: el guard pide /yo. [S] que sea 200.
    {"marca": "renovaciones_solas", "script": "NAVEGADOR_INACTIVIDAD", "funcion": "pasos_inactividad",
     "navegacion": "abrir(b, '/inicio')", "esperados": (("GET", "/v1/personal/yo", 200),),
     "linea": "s) abrir /inicio en la segunda pestana pide solo /yo (GET 200)"},
    # Tras adelantar el reloj, sin navegación.
    {"marca": "seguir", "script": "NAVEGADOR_INACTIVIDAD", "funcion": "pasos_inactividad", "navegacion": None},
    # Tras "Seguir conectado" (POST de la renovación).
    {"marca": "vencida", "script": "NAVEGADOR_INACTIVIDAD", "funcion": "pasos_inactividad", "navegacion": None},
    # r) El acceso con Google (NAVEGADOR_EXTERNO, pasos_externo).
    # Página nueva: su /entrar es la ventana de su propio oráculo.
    {"marca": "proveedores_real", "script": "NAVEGADOR_EXTERNO", "funcion": "pasos_externo", "navegacion": None},
    # /entrar/codigo no pasa por el guard (app.routes.ts:41) y solo envía al
    # pulsar (acceso/codigo/codigo.ts:63).
    {"marca": "codigo", "script": "NAVEGADOR_EXTERNO", "funcion": "pasos_externo",
     "navegacion": "real.goto(ORIGEN + '/entrar/codigo')", "esperados": (),
     "linea": "r) cargar /entrar/codigo no pide nada a la API"},
    # Carga entera: el guard pide /yo y la sección la lista (cuenta/vinculos.ts:140).
    {"marca": "pendiente", "script": "NAVEGADOR_EXTERNO", "funcion": "pasos_externo",
     "navegacion": "abrir(admin, '/cuenta/externas')",
     "esperados": (("GET", "/v1/personal/yo", 200), ("GET", "/v1/personal/externo/proveedores", 200)),
     "linea": "r) abrir /cuenta/externas pide solo /yo y la lista de proveedores (GET 200)"},
    # Su navegación (?vinculo=pendiente) es la ventana medida por pendiente.
    {"marca": "recarga", "script": "NAVEGADOR_EXTERNO", "funcion": "pasos_externo", "navegacion": None},
    # Igual que pendiente, con la lista simulada en 503 (simular: route.fulfill
    # da su respuesta, como ve el control de caida_entrar).
    {"marca": "caida_entrar", "script": "NAVEGADOR_EXTERNO", "funcion": "pasos_externo",
     "navegacion": "abrir(admin, '/cuenta/externas')",
     "esperados": (("GET", "/v1/personal/yo", 200), ("GET", "/v1/personal/externo/proveedores", 503)),
     "linea": "r) con la lista simulada en 503, abrir /cuenta/externas pide solo /yo (200) y la lista (503)"},
    # /entrar con la lista simulada con Google.
    {"marca": "sin_empresa", "script": "NAVEGADOR_EXTERNO", "funcion": "pasos_externo",
     "navegacion": "sim.goto(ORIGEN + '/entrar')", "esperados": (("GET", "/v1/personal/externo/proveedores", 200),),
     "linea": "r) cargar /entrar con Google simulado pide solo la lista de proveedores (GET 200)"},
    # Tras un clic que no envía (falta la empresa).
    {"marca": "con_empresa", "script": "NAVEGADOR_EXTERNO", "funcion": "pasos_externo", "navegacion": None},
    # Tras el 409 simulado del inicio (POST).
    {"marca": "ajena", "script": "NAVEGADOR_EXTERNO", "funcion": "pasos_externo", "navegacion": None},
)


# Parte común de los scripts de i) y j): TOTP propio de la batería (RFC 6238
# sobre RFC 4226, independiente de app/cripto.py), el registro de peticiones y
# de mensajes de cada página, y las cookies sin su valor. Asíncrono: i) tiene
# que recargar dos pestañas a la vez y retrasar una respuesta.
NAVEGADOR_COMUN = r'''
import asyncio, base64, hashlib, hmac, json, sys, time
sys.path.insert(0, "/tmp/pw")
from playwright.async_api import async_playwright

ORIGEN = "https://localhost:8445"
CODIGO = "Código de autenticación"
CLAVE_OCULTA = "¿No puede escanear el código QR?"
# Pulido 2c. Cada campo de main que es de contraseña o tiene un botón que
# lo controla (aria-controls): [id, tipo, [tipo del botón, aria-pressed,
# su texto]], o None en vez del botón si no lo tiene.
MOSTRAR = ("() => [...document.querySelectorAll('main input')].map((c) => "
           "[c, document.querySelector('main button[aria-controls=\"' + c.id + '\"]')])"
           ".filter(([c, b]) => c.type === 'password' || b !== null).map(([c, b]) => "
           "[c.id, c.type, b === null ? null : [b.type, b.getAttribute('aria-pressed'), b.textContent.trim()]])")
# Una sección de Mi cuenta: [h1 de main, campos "Código de autenticación" de
# main, textos de los enlaces de main con aria-current="page" (el menú lateral;
# el de la barra está en header) unidos con "|", título del documento].
SECCION = ("() => [document.querySelector('main h1')?.textContent.trim() ?? null, "
           "[...document.querySelectorAll('main label')]"
           ".filter((e) => e.textContent.trim() === 'Código de autenticación').length, "
           "[...document.querySelectorAll('main nav a[aria-current=\"page\"]')]"
           ".map((a) => a.textContent.trim()).join('|') || null, document.title]")
res = {}
eventos, consola, errores = [], [], []
ultimo = {"paso": -1}


def totp(secreto, paso):
    mac = hmac.new(base64.b32decode(secreto), paso.to_bytes(8, "big"), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    return f"{(int.from_bytes(mac[o:o + 4], 'big') & 0x7FFFFFFF) % 10 ** 6:06d}"


async def codigo_libre(secreto):
    # Un código vale una sola vez: si el paso actual ya se usó, al siguiente.
    while True:
        actual = int(time.time()) // 30
        if actual > ultimo["paso"]:
            ultimo["paso"] = actual
            return totp(secreto, actual)
        await asyncio.sleep(30 - time.time() % 30 + 0.5)


def ruta(url):
    return url.removeprefix(ORIGEN).split("?")[0]


# C2d (plan diez v3.4, §5.1): cada evento lleva en "id" el id() del objeto
# Request de Playwright, que es el mismo en "request", en response.request y
# en "requestfailed" (playwright/_impl/_connection.py, from_channel: un objeto
# por guid). Los objetos se guardan aquí mientras dura el script: uno liberado
# podría dejar su id() a otro, y una petición se emparejaría con un cierre
# ajeno.
peticiones_vivas = []
# QA M1 (segunda vuelta de C2d): los id de las peticiones que ya tienen su
# respuesta. Un requestfailed de una de ellas (cabeceras recibidas, cuerpo
# abortado) no es una petición nueva ni un cierre: se anota como
# "fallo_cuerpo" (ver api_desde y ventana_navegacion).
respondidas = set()


def anotar_evento(tipo, peticion, nombre, **extra):
    peticiones_vivas.append(peticion)
    eventos.append({"tipo": tipo, "metodo": peticion.method, "ruta": ruta(peticion.url), **extra,
                    "t": time.monotonic(), "pagina": nombre, "id": id(peticion)})


def vigilar(pagina, nombre):
    pagina.on("console", lambda m: consola.append(f"{nombre} {m.type}: {m.text}"))
    pagina.on("pageerror", lambda e: errores.append(f"{nombre}: {e}"))
    pagina.on("request", lambda r: anotar_evento("peticion", r, nombre))

    def al_responder(respuesta):
        respondidas.add(id(respuesta.request))
        anotar_evento("respuesta", respuesta.request, nombre, estado=respuesta.status)

    pagina.on("response", al_responder)
    # C2d (plan diez v3.5, §3): una petición que falla (abortada, sin red, una
    # ruta con abort) no tiene respuesta. Su requestfailed la cierra: sin él
    # quedaría abierta para siempre y el reposo vencería sin motivo. Si ya
    # tenía respuesta, es "fallo_cuerpo" (QA M1).
    pagina.on("requestfailed",
              lambda r: anotar_evento("fallo_cuerpo" if id(r) in respondidas else "fallo", r, nombre))


def api_desde(marca):
    # QA M1: sin "fallo_cuerpo". vigilar solo lo anota para una petición cuya
    # respuesta ya se anotó: no es nada que la página envíe. Toda petición
    # enviada después de la marca tiene su evento "peticion", que sigue aquí,
    # así que ningún oráculo "nada después de la marca" se afloja; y el estado
    # ya lo dio su "respuesta". Sin esto, el cuerpo abortado de algo anterior
    # daría una FALLA falsa en sin_rol_api, cspt_api y los demás "== []".
    # El evento se queda en eventos (lo ve diagnostico_corte).
    return [e for e in eventos[marca:] if e["ruta"].startswith("/v1/") and e["tipo"] != "fallo_cuerpo"]


async def cookies(contexto):
    # Nunca el valor: solo el nombre y los atributos.
    return {c["name"]: {"httpOnly": c["httpOnly"], "secure": c["secure"], "sameSite": c["sameSite"],
                        "path": c["path"]} for c in await contexto.cookies()}


async def foco(pagina):
    return await pagina.evaluate("document.activeElement ? document.activeElement.textContent.trim() : null")


async def almacenamiento(pagina):
    return await pagina.evaluate("[localStorage.length, sessionStorage.length]")


async def ejecutar(spki, pasos):
    async with async_playwright() as pw:
        navegador = await pw.chromium.launch(args=[f"--ignore-certificate-errors-spki-list={spki}"])
        contexto = await navegador.new_context()
        try:
            await pasos(contexto)
        except Exception as e:
            # Entero: el host lo pasa por el detector de forma antes de
            # recortarlo (texto_excepcion), para que un recorte no deje el
            # trozo de un token de una URL (activar() navega al enlace).
            res["excepcion"] = f"{type(e).__name__}: {e}"
        res["consola"], res["errores"] = consola, errores
        await navegador.close()
    print(json.dumps(res, ensure_ascii=False))


''' + inspect.getsource(peticiones_abiertas) + r'''

# C2d (plan diez v3.3, §5.1; v3.4, §5.1; v3.5, §3): cuánto se espera, como
# mucho, a que la red /v1/ quede en reposo antes de una marca o a que llegue
# la respuesta de una navegación. Literal: si vence, el host da SIN
# CONCLUSION de los oráculos de esa marca, nunca un PASA.
PLAZO_REPOSO_S = 10


async def marca_antes(nombre, vuelta=None):
    # La marca de un oráculo, tomada con la red /v1/ en reposo: toda petición
    # anotada tiene ya su respuesta o su fallo (peticiones_abiertas). Sin
    # reposo, la respuesta de algo anterior puede caer después de la marca y
    # el oráculo la cuenta como suya (la carrera de l) del run 49232412255).
    # Solo mira /v1/, como api_desde. Las peticiones que siguen abiertas al
    # vencer el plazo quedan en res["reposo"] con la clave de la marca, y el
    # host da SIN CONCLUSION de sus oráculos (lista vacía: en reposo). Entre
    # la última comprobación y len(eventos) no hay ningún await: ningún
    # evento puede colarse entre las dos.
    clave = nombre if vuelta is None else f"{nombre}/{vuelta}"
    limite = time.monotonic() + PLAZO_REPOSO_S
    abiertas = peticiones_abiertas(eventos)
    while abiertas and time.monotonic() < limite:
        await asyncio.sleep(0.05)
        abiertas = peticiones_abiertas(eventos)
    res.setdefault("reposo", {})[clave] = abiertas
    return len(eventos)


async def esperar_respuestas(marca_nav, rutas):
    # La pareja de una navegación: espera, como mucho PLAZO_REPOSO_S, a que
    # cada ruta tenga su respuesta (o su fallo) desde marca_nav. Un GET que la
    # página lanza después de pintar su h1 no se ve en el reposo, porque aún
    # no ha salido; esto lo espera. Si no llega, no se para aquí: la ventana
    # de esa marca da FALLA (le falta la pareja) en el host.
    limite = time.monotonic() + PLAZO_REPOSO_S
    while time.monotonic() < limite:
        cerradas = {e["ruta"] for e in eventos[marca_nav:] if e["tipo"] in ("respuesta", "fallo")}
        if all(r in cerradas for r in rutas):
            return
        await asyncio.sleep(0.05)


def guardar_ventana(nombre, marca_nav, marca, vuelta=None):
    # Los eventos /v1/ entre la marca de antes de navegar y la del clic, para
    # que el host los juzgue con ventana_navegacion y el inventario.
    clave = nombre if vuelta is None else f"{nombre}/{vuelta}"
    res.setdefault("ventanas", {})[clave] = [e for e in eventos[marca_nav:marca] if e["ruta"].startswith("/v1/")]
'''

# i) El recorrido del personal. Recibe el SPKI, el identificador de la
# empresa, el token de invitación, el email y la contraseña del admin y el
# email de la solicitud de registro.
NAVEGADOR_SESION = NAVEGADOR_COMUN + r'''
spki, identificador, invitacion, email, contrasena, email_registro = sys.argv[1:7]
RENOVACION = "/v1/personal/sesiones/renovacion"
ACCESO = "__Host-canario_acceso"
# El aviso de error de la página: [dentro de una tarjeta, fondo, barra de la
# izquierda, borde de arriba], con una regla de más al final de la hoja de la
# SPA si se pide (el control), que se quita al medir.
ERROR_TARJETA = ("(regla) => { const h = [...document.styleSheets].find((s) => s.href !== null "
                 "&& new URL(s.href).pathname.startsWith('/styles-')); "
                 "const i = regla === null ? -1 : h.insertRule(regla, h.cssRules.length); try { "
                 "const e = document.querySelector('main [role=\"alert\"]'); const c = getComputedStyle(e); "
                 "return [e.closest('.tarjeta') !== null, c.backgroundColor, c.borderInlineStartWidth, c.borderTopWidth]; "
                 "} finally { if (i >= 0) h.deleteRule(i); } }")
MUTANTE_ERROR_TARJETA = ".tarjeta .error { background: var(--color-error-fondo); border: 1px solid var(--color-peligro); }"


async def entrar(pagina, clave, codigo, mostrar=False):
    await pagina.goto(ORIGEN + "/entrar")
    await pagina.get_by_label("Empresa").fill(identificador)
    await pagina.get_by_label("Email").fill(email)
    await pagina.get_by_label("Contraseña", exact=True).fill(clave)
    await pagina.get_by_label(CODIGO).fill(codigo)
    if mostrar:
        # Pulido 2c: el botón del campo, antes de pulsarlo y pulsado, como
        # haría quien quiere ver lo que ha escrito antes de enviarlo.
        res["mostrar_entrar"] = await pagina.evaluate(MOSTRAR)
        await pagina.get_by_role("button", name="Mostrar la contraseña", exact=True).click()
        # La SPA va sin zone.js: aria-pressed sale en el siguiente repintado,
        # no en el mismo instante del clic. Se espera a que la página lo
        # muestre, como mucho 5 s; si no llega, la lectura de abajo lo deja
        # a la vista y el control falla.
        try:
            await pagina.wait_for_function(
                "() => document.querySelector('main button[aria-controls=\"entrar-contrasena\"]')"
                "?.getAttribute('aria-pressed') === 'true'", timeout=5000)
        except Exception:
            pass
        res["mostrar_pulsado"] = await pagina.evaluate(MOSTRAR)
    await pagina.get_by_role("button", name="Entrar", exact=True).click()


async def en_inicio(pagina):
    # El email y el rol de /yo, en la barra del armazón (el inicio ya no los
    # repite). Un solo elemento de cada: el modo estricto de Playwright falla
    # si hubiera dos.
    await pagina.wait_for_url(ORIGEN + "/inicio")
    await pagina.locator(".quien-email").wait_for()
    return [await pagina.locator(".quien-email").inner_text(), await pagina.locator(".quien-rol").inner_text()]


async def renovar_a_mano(pagina):
    return await pagina.evaluate(
        "fetch('" + RENOVACION + "', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'})"
        ".then(r => r.status)")


async def pasos(contexto):
    pagina = await contexto.new_page()
    vigilar(pagina, "A")

    # Control de las comprobaciones de la URL: en otra ruta, el fragmento se queda.
    await pagina.goto(ORIGEN + "/no-existe#abc")
    await pagina.wait_for_selector("main h1")
    res["control_fragmento"] = await pagina.evaluate("location.hash")

    # Activación desde el enlace del correo.
    await pagina.goto(ORIGEN + "/activacion#" + invitacion)
    await pagina.wait_for_selector("main h1")
    res["url_activacion"] = pagina.url
    res["token_en_pagina"] = await pagina.evaluate(
        "document.documentElement.outerHTML.includes(" + json.dumps(invitacion) + ")")
    res["almacen_activacion"] = await almacenamiento(pagina)
    res["mostrar_activacion"] = await pagina.evaluate(MOSTRAR)
    await pagina.get_by_label("Contraseña", exact=True).fill(contrasena)
    await pagina.get_by_label("Repita la contraseña").fill(contrasena)
    await pagina.get_by_role("button", name="Continuar", exact=True).click()
    await pagina.get_by_role("heading", name="Paso 2 de 2: configure la aplicación de autenticación").wait_for()
    res["foco_paso"] = await foco(pagina)
    res["qr"] = await pagina.get_by_role("img", name="Código QR para la aplicación de autenticación").count()
    # Pulido 2b: la clave, oculta hasta abrir su <details>, como haría una
    # persona que no puede escanear el QR.
    res["clave_cerrada"] = await pagina.locator("#activacion-secreto").is_visible()
    await pagina.get_by_text(CLAVE_OCULTA, exact=True).click()
    res["clave_abierta"] = await pagina.locator("#activacion-secreto").is_visible()
    secreto = (await pagina.locator("#activacion-secreto").inner_text()).replace(" ", "")
    res["secreto"] = secreto
    await pagina.get_by_label(CODIGO).fill(await codigo_libre(secreto))
    await pagina.get_by_role("button", name="Activar la cuenta", exact=True).click()
    await pagina.get_by_role("heading", name="Cuenta activada").wait_for()
    res["activada"] = True
    res["cookies_activacion"] = await cookies(contexto)
    res["salida_activada"] = await pagina.evaluate(
        "() => { const e = [...document.querySelectorAll('main .tarjeta a, main .tarjeta button')]"
        ".find((x) => x.textContent.trim() === 'Entrar'); "
        "return e === undefined ? null : [e.tagName, e.getAttribute('href'), getComputedStyle(e).backgroundColor]; }")

    # Login fallido: una sola petición y ninguna renovación, también con la
    # contraseña a la vista (el botón no envía nada). Al enviar, el campo
    # vuelve a ser de contraseña.
    marca = await marca_antes("login_fallido")
    await entrar(pagina, contrasena + "-mal", "000000", mostrar=True)
    alerta = pagina.get_by_role("alert")
    await alerta.wait_for()
    await asyncio.sleep(1)
    res["login_fallido"] = {"alerta": await alerta.inner_text(), "api": api_desde(marca)}
    res["mostrar_enviado"] = await pagina.evaluate(MOSTRAR)
    # Pulido 2b: el error dentro de la tarjeta, sin caja propia; el control
    # le devuelve la caja de antes con una regla añadida con el CSSOM.
    res["error_tarjeta"] = await pagina.evaluate(ERROR_TARJETA, None)
    res["error_tarjeta_mutante"] = await pagina.evaluate(ERROR_TARJETA, MUTANTE_ERROR_TARJETA)
    # Un código de 5 cifras: el pattern lo para antes de enviarlo.
    marca = await marca_antes("codigo_corto")
    await entrar(pagina, contrasena + "-mal", "12345")
    await asyncio.sleep(1)
    res["codigo_corto"] = {"api": api_desde(marca), "patron": await pagina.evaluate(
        "() => document.querySelector('#entrar-codigo').validity.patternMismatch")}

    # Login correcto. La navegación a /inicio precede a la marca de la
    # renovación: su ventana es la del inventario (C2d).
    marca = await marca_antes("login_correcto")
    marca_nav = await marca_antes("renovacion_nav")
    await entrar(pagina, contrasena, await codigo_libre(secreto))
    await esperar_respuestas(marca_nav, ["/v1/personal/yo"])
    res["inicio"] = await en_inicio(pagina)
    res["foco_inicio"] = await foco(pagina)
    res["document_cookie"] = await pagina.evaluate("document.cookie")
    res["cookies_sesion"] = await cookies(contexto)
    res["almacen_sesion"] = await almacenamiento(pagina)

    # Acceso caducado (sin su cookie): /yo da 401, se renueva y se repite.
    await contexto.clear_cookies(name=ACCESO)
    marca = await marca_antes("renovacion")
    guardar_ventana("renovacion", marca_nav, marca)
    await pagina.reload()
    res["inicio_renovado"] = await en_inicio(pagina)
    res["renovacion"] = api_desde(marca)

    # Dos pestañas con el acceso caducado a la vez. La renovación se retrasa
    # 1,5 s para que la segunda pestaña reciba su 401 mientras la primera
    # renueva.
    pagina_b = await contexto.new_page()
    vigilar(pagina_b, "B")
    marca_nav = await marca_antes("pestanas_nav")
    await pagina_b.goto(ORIGEN + "/inicio")
    await esperar_respuestas(marca_nav, ["/v1/personal/yo"])
    await en_inicio(pagina_b)
    await contexto.clear_cookies(name=ACCESO)

    async def lenta(peticion_retenida):
        await asyncio.sleep(1.5)
        await peticion_retenida.continue_()

    await contexto.route("**" + RENOVACION, lenta)
    marca = await marca_antes("pestanas")
    guardar_ventana("pestanas", marca_nav, marca)
    await asyncio.gather(pagina.reload(), pagina_b.reload())
    await asyncio.gather(en_inicio(pagina), en_inicio(pagina_b))
    await contexto.unroute("**" + RENOVACION, lenta)
    res["pestanas"] = api_desde(marca)
    res["pestanas_yo"] = [await p.evaluate("fetch('/v1/personal/yo').then(r => r.status)") for p in (pagina, pagina_b)]
    await pagina_b.close()

    # Cerrar la sesión.
    marca = await marca_antes("cierre")
    await pagina.get_by_role("button", name="Cerrar la sesión", exact=True).click()
    await pagina.wait_for_url(ORIGEN + "/entrar")
    res["cookies_cierre"] = await cookies(contexto)
    await pagina.goto(ORIGEN + "/inicio")
    await pagina.wait_for_url(ORIGEN + "/entrar")
    res["cierre"] = api_desde(marca)

    # Control: con una sesión nueva, dos renovaciones a la vez la cierran.
    await entrar(pagina, contrasena, await codigo_libre(secreto))
    await en_inicio(pagina)
    res["control_paralelas"] = await pagina.evaluate(
        "Promise.all([1, 2].map(() => fetch('" + RENOVACION + "', {method: 'POST', "
        "headers: {'Content-Type': 'application/json'}, body: '{}'}).then(r => r.status)))")
    res["control_despues"] = await renovar_a_mano(pagina)

    # Solicitud de registro.
    await pagina.goto(ORIGEN + "/registro")
    await pagina.get_by_label("Empresa").fill(identificador)
    await pagina.get_by_label("Email").fill(email_registro)
    await pagina.get_by_role("button", name="Solicitar acceso", exact=True).click()
    estado_registro = pagina.get_by_role("status")
    await estado_registro.wait_for()
    res["registro"] = await estado_registro.inner_text()

    # Control de la consola: una conexión a otro origen sí deja su violación.
    res["consola_antes_del_control"] = len(consola)
    await pagina.evaluate("fetch('https://ejemplo.invalid/').catch(() => null)")
    await asyncio.sleep(1)
    res["ultimo_paso"] = ultimo["paso"]


asyncio.run(ejecutar(spki, pasos))
'''

# j) La verificación del registro desde el enlace del correo. Recibe el SPKI
# y el enlace.
NAVEGADOR_VERIFICACION = NAVEGADOR_COMUN + r'''
spki, enlace = sys.argv[1:3]


async def pasos(contexto):
    pagina = await contexto.new_page()
    vigilar(pagina, "A")
    marca_nav = await marca_antes("antes_del_boton_nav")
    await pagina.goto(enlace)
    await esperar_respuestas(marca_nav, [])
    await pagina.wait_for_selector("main h1")
    res["url"] = pagina.url
    res["fragmento"] = await pagina.evaluate("location.hash")
    res["token_en_pagina"] = await pagina.evaluate(
        "document.documentElement.outerHTML.includes(" + json.dumps(enlace.split("#", 1)[1]) + ")")
    res["almacen"] = await almacenamiento(pagina)
    marca = await marca_antes("antes_del_boton")
    guardar_ventana("antes_del_boton", marca_nav, marca)
    await asyncio.sleep(1)
    res["api_antes_del_boton"] = api_desde(marca)
    # Pulido 2a: [el botón, uno type="button" sin la clase puesto en la
    # tarjeta y quitado enseguida, el ancho del contenido de la tarjeta].
    res["anchos_boton"] = await pagina.evaluate(
        "() => { const t = document.querySelector('main .tarjeta'); const c = getComputedStyle(t); "
        "const b = document.createElement('button'); b.type = 'button'; b.textContent = 'x'; t.append(b); "
        "const otro = b.getBoundingClientRect().width; b.remove(); "
        "return [t.querySelector('button').getBoundingClientRect().width, otro, "
        "t.clientWidth - parseFloat(c.paddingLeft) - parseFloat(c.paddingRight)].map(Math.round); }")
    await pagina.get_by_role("button", name="Confirmar mi email", exact=True).click()
    estado = pagina.get_by_role("status")
    await estado.wait_for()
    res["texto"] = await estado.inner_text()
    res["api"] = api_desde(marca)
    # [el aviso dentro de la tarjeta, cajas .aviso dentro de ella].
    res["caja"] = await pagina.evaluate(
        "() => [document.querySelectorAll('main .tarjeta [role=\"status\"]').length, "
        "document.querySelectorAll('main .tarjeta .aviso').length]")
    # Pulido 2b: la página confirmada tiene salida.
    salida = pagina.get_by_role("link", name="Volver a la entrada", exact=True)
    res["salida"] = await salida.get_attribute("href") if await salida.count() == 1 else None


asyncio.run(ejecutar(spki, pasos))
'''

def marca_del_fallo(error, pasos):
    """La última marca de un corte: la variable local marca de la función de
    pasos en el momento del fallo, leída del marco que guarda la traza, sin
    tocar las marcas del recorrido. None si el fallo llega antes de la
    primera. Va en el host, y no solo en el script del navegador, para que la
    autoprueba de l) pruebe esta misma función: NAVEGADOR_PERSONAL lleva su
    código fuente (inspect.getsource)."""
    marca, traza = None, error.__traceback__
    while traza is not None:
        if traza.tb_frame.f_code is pasos.__code__:
            marca = traza.tb_frame.f_locals.get("marca")
        traza = traza.tb_next
    return marca if isinstance(marca, int) else None


# Parte común de los scripts de l) y m): varias cuentas del personal, cada una
# en su contexto (con sus cookies). Las funciones usan spki, identificador y
# contrasena, que cada script define antes de llamarlas, y usados, donde cada
# script pone el último paso TOTP del admin.
NAVEGADOR_PERSONAL = NAVEGADOR_COMUN + inspect.getsource(marca_del_fallo) + r'''
import re
ENLACE = re.compile(r"https://localhost:8445/activacion#[0-9a-f]{32}\.[A-Za-z0-9_-]{43}")
# El último paso TOTP usado por cada secreto: cada cuenta lleva el suyo, así
# que no hay que esperar al código de otra.
usados = {}
# La pila de la batería no configura Google: l) y r) simulan esta lista.
PROVEEDORES = "/v1/personal/externo/proveedores"


# Responde a una ruta de la API con un estado y un cuerpo fijos (route de
# Playwright en el contexto de la página). Está aquí, y no en r), porque cada
# sección es un script aparte y l) también la usa.
async def simular(pagina, ruta_api, estado, cuerpo):
    async def servir(peticion_ruta):
        await peticion_ruta.fulfill(status=estado, content_type="application/json",
                                    body=json.dumps(cuerpo, ensure_ascii=False))

    await pagina.context.unroute(ORIGEN + ruta_api)
    await pagina.context.route(ORIGEN + ruta_api, servir)


async def codigo_de(secreto):
    while True:
        actual = int(time.time()) // 30
        if actual > usados.get(secreto, -1):
            usados[secreto] = actual
            return totp(secreto, actual)
        await asyncio.sleep(30 - time.time() % 30 + 0.5)


def codigo_malo(secreto):
    # Un código que la API no acepta ahora: ninguno de los pasos que admite
    # (app/personal.py, DESFASE_TOTP = 1), con uno más a cada lado. No gasta
    # ningún paso: no se anota en usados.
    actual = int(time.time()) // 30
    validos = {totp(secreto, actual + d) for d in range(-2, 3)}
    return next(c for c in ("000000", "111111", "222222", "333333", "444444", "555555") if c not in validos)


# El campo de un código tras la respuesta: [valor, aria-invalid,
# aria-describedby], o None si no está.
ESTADO_CODIGO = ("(s) => { const e = document.querySelector(s); return e === null ? null : "
                 "[e.value, e.getAttribute('aria-invalid'), e.getAttribute('aria-describedby')]; }")


async def foco_id(pagina):
    # El id del elemento con el foco: un campo no tiene texto que leer.
    return await pagina.evaluate("document.activeElement ? document.activeElement.id : null")


paginas = {}


async def pagina_nueva(navegador, nombre):
    contexto = await navegador.new_context()
    pagina = await contexto.new_page()
    vigilar(pagina, nombre)
    paginas[nombre] = pagina
    return pagina


async def avisos_visibles():
    # Si el recorrido se corta, lo que cada página enseña en role=alert (un
    # 429, un código no válido...): el informe dice qué ha pasado en vez de
    # dejar solo un timeout.
    vistos = {}
    for nombre, pagina in paginas.items():
        try:
            vistos[nombre] = await pagina.get_by_role("alert").all_inner_texts()
        except Exception as e:
            vistos[nombre] = [f"no se pudo leer: {type(e).__name__}"]
    return vistos


# Diagnóstico de un corte (plan v3.3 §5.2): cuántos eventos de la API se
# guardan. Son los más recientes, los más cerca del fallo; el total va aparte
# para que se vea si hubo más. Los textos van enteros: los recorta el host
# después de pasarlos por el detector de forma, porque un recorte aquí podría
# dejar pasar el trozo de un secreto más corto que lo que el detector mira.
EVENTOS_CORTE = 20
# Los botones de envío (texto, aria-disabled y disabled), checkValidity() de
# cada formulario (id o null) y el id (o la etiqueta) de cada elemento
# :invalid. Nunca el valor de un campo: separa ocupado() (aria-disabled y
# "Invitando..."), la validación nativa (un form que no valida) y un clic que
# no llegó (todo válido y sin POST).
FORMULARIOS = """() => ({
  botones: [...document.querySelectorAll('button[type=submit], form button:not([type]), input[type=submit]')]
    .map((b) => [b.textContent.trim(), b.getAttribute('aria-disabled'), b.disabled]),
  formularios: [...document.forms].map((f) => [f.id || null, f.checkValidity()]),
  invalidos: [...document.querySelectorAll(':invalid')].map((e) => e.id || e.tagName.toLowerCase())
})"""


async def leer_corto(lectura):
    # all_inner_texts y evaluate no esperan a que un elemento aparezca, y el
    # plazo de 3 s acota una página que no responde: leer el DOM tras un fallo
    # no puede colgar el informe ni lanzar otra excepción que tape la original.
    try:
        return await asyncio.wait_for(lectura, 3)
    except Exception as e:
        return [f"no se pudo leer: {type(e).__name__}"]


async def diagnostico_corte(error, pasos, corte):
    # Lo que distingue las causas de un timeout esperando un aviso (plan v3.3
    # §5.2): qué pidió la página desde la última marca y qué le respondió la
    # API (método, ruta sin consulta y estado; nunca cuerpos ni cabeceras), si
    # salió algún POST, qué dicen #cuentas-error y cada role=alert, y el estado
    # de los botones y formularios (FORMULARIOS). Cada evento lleva su página:
    # en l) hay varias. corte es len(eventos) al entrar en el except: lo que
    # llega después no cuenta.
    marca = marca_del_fallo(error, pasos)
    api = [e for e in eventos[marca or 0:corte] if e["ruta"].startswith("/v1/")]
    textos = {}
    for nombre, pagina in paginas.items():
        textos[nombre] = {"cuentas_error": await leer_corto(pagina.locator("#cuentas-error").all_inner_texts()),
                          "alertas": await leer_corto(pagina.get_by_role("alert").all_inner_texts()),
                          "formularios": await leer_corto(pagina.evaluate(FORMULARIOS))}
    return {"marca": marca, "eventos_api": len(api),
            "api": [[e["pagina"], e["metodo"], e["ruta"]] + ([e["estado"]] if e["tipo"] == "respuesta" else [])
                    for e in api[-EVENTOS_CORTE:]],
            "post": any(e["tipo"] == "peticion" and e["metodo"] == "POST" for e in api),
            "textos": textos}


async def h1(pagina):
    await pagina.locator("main h1").wait_for()
    return await pagina.inner_text("main h1")


async def abrir(pagina, ruta_pedida):
    # Carga directa, como un enlace o la barra de direcciones; espera a que
    # el guard decida y la página se pinte.
    await pagina.goto(ORIGEN + ruta_pedida)
    titulo = await h1(pagina)
    await pagina.wait_for_load_state("networkidle")
    return {"ruta": ruta(pagina.url), "h1": titulo}


async def entrar(pagina, email, clave, secreto):
    await pagina.goto(ORIGEN + "/entrar")
    await pagina.get_by_label("Empresa").fill(identificador)
    await pagina.get_by_label("Email").fill(email)
    await pagina.get_by_label("Contraseña", exact=True).fill(clave)
    await pagina.get_by_label(CODIGO).fill(await codigo_de(secreto))
    await pagina.get_by_role("button", name="Entrar", exact=True).click()
    await pagina.wait_for_url(ORIGEN + "/inicio")
    await pagina.locator(".quien-email").wait_for()


async def menu(pagina):
    return await pagina.get_by_role("navigation", name="Principal").get_by_role("link").all_inner_texts()


async def ir_por_menu(pagina, texto):
    await pagina.get_by_role("navigation", name="Principal").get_by_role("link", name=texto, exact=True).click()
    return await h1(pagina)


async def activar(pagina, enlace):
    await pagina.goto(enlace)
    await pagina.get_by_label("Contraseña", exact=True).fill(contrasena)
    await pagina.get_by_label("Repita la contraseña").fill(contrasena)
    await pagina.get_by_role("button", name="Continuar", exact=True).click()
    await pagina.get_by_role("heading", name="Paso 2 de 2: configure la aplicación de autenticación").wait_for()
    await pagina.get_by_text(CLAVE_OCULTA, exact=True).click()
    secreto = (await pagina.locator("#activacion-secreto").inner_text()).replace(" ", "")
    await pagina.get_by_label(CODIGO).fill(await codigo_de(secreto))
    await pagina.get_by_role("button", name="Activar la cuenta", exact=True).click()
    await pagina.get_by_role("heading", name="Cuenta activada").wait_for()
    return secreto


async def estado_api(pagina, ruta_api):
    return await pagina.evaluate("fetch('" + ruta_api + "').then(r => r.status)")


async def html(pagina):
    return await pagina.evaluate("document.documentElement.outerHTML")


async def fila(pagina, email):
    return await pagina.get_by_role("row").filter(has_text=email).inner_text()


async def invitar(pagina, email, rol, secreto):
    await pagina.get_by_label("Email").fill(email)
    await pagina.get_by_label("Rol", exact=True).select_option(rol)
    # Por su id: con una confirmación abierta en la tabla hay dos campos
    # "Código de autenticación".
    await pagina.locator("#cuentas-invitar-codigo").fill(await codigo_de(secreto))
    await pagina.get_by_role("button", name="Invitar", exact=True).click()


async def esperar_texto(pagina, selector):
    elemento = pagina.locator(selector)
    await elemento.wait_for()
    return await elemento.inner_text()


async def esperar_otro(pagina, selector, anterior):
    # Un aviso de la acción anterior sigue a la vista hasta que llega el
    # nuevo: se espera a que cambie su texto.
    await pagina.wait_for_function(
        "([s, a]) => { const e = document.querySelector(s); return e !== null && e.textContent.trim() !== a; }",
        arg=[selector, anterior])
    return await pagina.locator(selector).inner_text()


async def ejecutar_personal(pasos):
    async with async_playwright() as pw:
        navegador = await pw.chromium.launch(args=[f"--ignore-certificate-errors-spki-list={spki}"])
        try:
            await pasos(navegador)
        except Exception as e:
            # Entero: el host lo pasa por el detector de forma antes de
            # recortarlo (texto_excepcion), para que un recorte no deje el
            # trozo de un token de una URL (activar() navega al enlace).
            res["excepcion"] = f"{type(e).__name__}: {e}"
            corte = len(eventos)
            # Un fallo del diagnóstico queda marcado en él y no tapa la
            # excepción del recorrido, que ya está guardada.
            try:
                res["diagnostico"] = await diagnostico_corte(e, pasos, corte)
            except Exception as fallo:
                res["diagnostico"] = {"fallo": type(fallo).__name__}
            res["avisos_visibles"] = await avisos_visibles()
        res["consola"], res["errores"] = consola, errores
        await navegador.close()
    print(json.dumps(res, ensure_ascii=False))
'''

# l) La tarjeta del canal en el inicio, igual para los tres roles: el título,
# el enlace al formulario de la empresa en el 8444 (sin CANARIO_ORIGEN_WEB,
# el origen por defecto de la API), y "Abrir el formulario" con su texto,
# pestaña nueva y rel. El identificador se añade al usarlo: es el del alta.
PREFIJO_CANAL = "https://localhost:8444/empresas/"
TITULO_CANAL = "Canal de denuncias de su empresa"
ABRIR_CANAL = "Abrir el formulario (se abre en una pestaña nueva)"
H1_FORMULARIO_WEB = "Nueva denuncia"

# l) Las pantallas por rol, con tres cuentas. Recibe el SPKI, el
# identificador, el email, la contraseña, el secreto TOTP y el último paso
# usado del admin, el email de la solicitud de j), los emails de la
# instructora y del auditor y la contraseña de las dos. Nunca devuelve un
# token ni un secreto: solo si tienen la forma esperada.
NAVEGADOR_ROLES = NAVEGADOR_PERSONAL + r'''
(spki, identificador, email_admin, contrasena_admin, secreto_admin, paso_admin, email_registro,
 email_instructora, email_auditor, contrasena) = sys.argv[1:11]
USUARIOS = "/v1/personal/usuarios"
# La tarjeta del canal en el inicio: [título, enlace en texto, y del enlace
# "Abrir el formulario": texto, href, target y rel], o None si no está.
CANAL = """() => {
  const s = document.querySelector('main section.canal');
  if (s === null) return null;
  const a = s.querySelector('a');
  return [s.querySelector('h2').textContent.trim(), s.querySelector('code.enlace').textContent.trim(),
          a.textContent.trim(), a.getAttribute('href'), a.getAttribute('target'), a.getAttribute('rel')];
}"""
# El estado HTTP de la navegación de la página (Navigation Timing).
ESTADO_NAVEGACION = "() => performance.getEntriesByType('navigation')[0].responseStatus"
usados[secreto_admin] = int(paso_admin)


async def pasos_roles(navegador):
    admin = await pagina_nueva(navegador, "admin")
    await entrar(admin, email_admin, contrasena_admin, secreto_admin)
    res["menu_admin"] = await menu(admin)

    # Solicitudes: sin rol no se envía nada; con rol, se aprueba.
    # C2d (plan diez v3.3, §5.1): la lista llega después del h1. La marca de
    # antes de navegar, la pareja del GET y la ventana del inventario; y la
    # marca del clic, con la red en reposo.
    marca_nav = await marca_antes("sin_rol_nav")
    res["h1_solicitudes"] = await ir_por_menu(admin, "Solicitudes")
    await esperar_respuestas(marca_nav, ["/v1/personal/solicitudes"])
    marca = await marca_antes("sin_rol")
    guardar_ventana("sin_rol", marca_nav, marca)
    await admin.get_by_role("button", name="Aprobar a " + email_registro, exact=True).click()
    res["sin_rol"] = await admin.get_by_role("alert").inner_text()
    await asyncio.sleep(1)
    res["sin_rol_api"] = api_desde(marca)
    await admin.get_by_label("Rol para " + email_registro).select_option("auditor")
    await admin.get_by_role("button", name="Aprobar a " + email_registro, exact=True).click()
    await admin.get_by_role("button", name="Aprobar a " + email_registro, exact=True).wait_for(state="detached")
    res["foco_aprobar"] = await foco_id(admin)
    res["pregunta_aprobar"] = (await admin.locator("#solicitudes-pregunta").inner_text()).strip()
    # El rol se fija al abrir: cambiar el desplegable no cambia lo que se
    # aprueba (TEXTO_APROBADA dice Auditor).
    await admin.get_by_label("Rol para " + email_registro).select_option("instructor")
    # Con un código que no vale: la confirmación sigue abierta.
    marca = await marca_antes("aprobar_malo")
    await admin.locator("#solicitudes-codigo").fill(codigo_malo(secreto_admin))
    await admin.get_by_role("button", name="Confirmar la aprobación", exact=True).click()
    res["aprobar_malo"] = await esperar_texto(admin, "#solicitudes-codigo-error")
    await asyncio.sleep(1)
    res["aprobar_malo_api"] = api_desde(marca)
    res["aprobar_malo_campo"] = await admin.evaluate(ESTADO_CODIGO, "#solicitudes-codigo")
    res["aprobar_malo_foco"] = await foco_id(admin)
    res["aprobar_malo_ruta"] = ruta(admin.url)
    res["aprobar_malo_abierta"] = await admin.get_by_role("button", name="Confirmar la aprobación",
                                                          exact=True).count()
    marca = await marca_antes("aprobada")
    await admin.locator("#solicitudes-codigo").fill(await codigo_de(secreto_admin))
    await admin.get_by_role("button", name="Confirmar la aprobación", exact=True).click()
    res["aprobada"] = await esperar_texto(admin, "#solicitudes-hecho")
    await admin.get_by_text("No hay solicitudes pendientes.").wait_for()
    res["aprobada_api"] = api_desde(marca)
    res["aprobada_token"] = "/activacion#" in await html(admin)

    # Cuentas: dos invitaciones con su enlace a la vista.
    marca_nav = await marca_antes("invitar_malo_nav")
    res["h1_cuentas"] = await ir_por_menu(admin, "Cuentas")
    await esperar_respuestas(marca_nav, [USUARIOS])
    # Con un código que no vale: el email y el rol se quedan.
    await admin.get_by_label("Email").fill(email_instructora)
    await admin.get_by_label("Rol", exact=True).select_option("instructor")
    await admin.locator("#cuentas-invitar-codigo").fill(codigo_malo(secreto_admin))
    marca = await marca_antes("invitar_malo")
    guardar_ventana("invitar_malo", marca_nav, marca)
    await admin.get_by_role("button", name="Invitar", exact=True).click()
    res["invitar_malo"] = await esperar_texto(admin, "#cuentas-invitar-codigo-error")
    await asyncio.sleep(1)
    res["invitar_malo_api"] = api_desde(marca)
    res["invitar_malo_campo"] = await admin.evaluate(ESTADO_CODIGO, "#cuentas-invitar-codigo")
    res["invitar_malo_foco"] = await foco_id(admin)
    res["invitar_malo_email"] = await admin.get_by_label("Email").input_value()
    await invitar(admin, email_instructora, "instructor", secreto_admin)
    enlace_instructora = await esperar_texto(admin, "#cuentas-enlace")
    res["foco_enlace"] = await foco(admin)
    res["enlace_instructora"] = bool(ENLACE.fullmatch(enlace_instructora))
    res["enlaces_a"] = await admin.locator("a[href*='activacion']").count()
    res["ruta_con_enlace"] = ruta(admin.url) + ("#" if "#" in admin.url else "")
    res["almacen_admin"] = await almacenamiento(admin)
    await invitar(admin, email_auditor, "auditor", secreto_admin)
    await admin.get_by_role("heading", name="Enlace de activación para " + email_auditor).wait_for()
    enlace_auditor = await admin.locator("#cuentas-enlace").inner_text()
    res["enlace_auditor"] = bool(ENLACE.fullmatch(enlace_auditor))
    token = enlace_auditor.split("#", 1)[-1]
    res["token_antes_de_salir"] = token in await html(admin)
    await ir_por_menu(admin, "Inicio")
    await ir_por_menu(admin, "Cuentas")
    await admin.get_by_role("row").filter(has_text=email_auditor).wait_for()
    res["token_tras_salir"] = token in await html(admin)
    await invitar(admin, email_instructora, "instructor", secreto_admin)
    res["duplicada"] = await admin.get_by_role("alert").inner_text()
    res["usuarios_admin"] = await estado_api(admin, USUARIOS)

    # Instructora: activa la cuenta con su enlace y entra.
    instructora = await pagina_nueva(navegador, "instructora")
    secreto_instructora = await activar(instructora, enlace_instructora)
    await entrar(instructora, email_instructora, contrasena, secreto_instructora)
    res["menu_instructora"] = await menu(instructora)
    res["instructora_cuentas"] = await abrir(instructora, "/cuentas")
    res["instructora_solicitudes"] = await abrir(instructora, "/solicitudes")
    # La pila de la batería no anuncia Google (r): sin él, la sección de las
    # cuentas externas no tiene formulario y no habría campo de código que
    # medir. Se simula solo mientras se mide.
    await simular(instructora, PROVEEDORES, 200, {"proveedores": ["google"]})
    # /cuenta sola: el guard la deja pasar y lleva a la primera sección.
    res["instructora_cuenta"] = await abrir(instructora, "/cuenta")
    res["mostrar_cuenta"] = await instructora.evaluate(MOSTRAR)
    secciones = {"/cuenta/contrasena": await instructora.evaluate(SECCION)}
    # Por su URL: una sección hija sin roles propios iría a /inicio.
    res["instructora_externas"] = await abrir(instructora, "/cuenta/externas")
    # La sección se rellena al llegar la lista de proveedores. Si no llega,
    # se mide igual y la prueba lo dirá.
    try:
        await instructora.wait_for_selector("#vinculos-codigo-google", timeout=10000)
    except Exception:
        pass
    secciones["/cuenta/externas"] = await instructora.evaluate(SECCION)
    res["secciones_cuenta"] = secciones
    await instructora.context.unroute(ORIGEN + PROVEEDORES)
    res["usuarios_instructora"] = await estado_api(instructora, USUARIOS)

    # Auditor: igual.
    auditor = await pagina_nueva(navegador, "auditor")
    secreto_auditor = await activar(auditor, enlace_auditor)
    await entrar(auditor, email_auditor, contrasena, secreto_auditor)
    res["menu_auditor"] = await menu(auditor)
    res["auditor_cuentas"] = await abrir(auditor, "/cuentas")
    res["auditor_externas"] = await abrir(auditor, "/cuenta/externas")
    res["auditor_inicio_antes"] = await abrir(auditor, "/inicio")

    # El canal de la empresa en el inicio de los tres roles.
    for nombre, pagina in (("admin", admin), ("instructora", instructora), ("auditor", auditor)):
        await abrir(pagina, "/inicio")
        res["canal_" + nombre] = await pagina.evaluate(CANAL)
    # Seguir el enlace con un clic, como el personal: pestaña nueva y una
    # navegación same-site del 8445 al 8444, que el GET del formulario acepta
    # (Sec-Fetch-Site solo se comprueba en los POST).
    async with auditor.context.expect_page() as nueva:
        await auditor.get_by_role("link", name="Abrir el formulario (se abre en una pestaña nueva)", exact=True).click()
    formulario = await nueva.value
    await formulario.wait_for_load_state()
    res["canal_formulario"] = {"url": formulario.url, "estado": await formulario.evaluate(ESTADO_NAVEGACION),
                               "h1": (await formulario.locator("h1").inner_text()).strip()}
    await formulario.close()

    # Admin: reinvitar, anular y dar de baja.
    await abrir(admin, "/cuentas")
    res["fila_instructora"] = await fila(admin, email_instructora)
    res["baja_propia"] = await admin.get_by_role("button", name="Dar de baja a " + email_admin, exact=True).count()
    res["baja_otra"] = await admin.get_by_role("button", name="Dar de baja a " + email_auditor, exact=True).count()
    await admin.get_by_role("button", name="Reinvitar a " + email_instructora, exact=True).click()
    await admin.locator("#cuentas-codigo").fill(await codigo_de(secreto_admin))
    await admin.get_by_role("button", name="Confirmar la reinvitación", exact=True).click()
    res["reinvitada_enlace"] = bool(ENLACE.fullmatch(await esperar_texto(admin, "#cuentas-enlace")))
    await admin.get_by_role("button", name="Anular la invitación de " + email_instructora, exact=True).wait_for()
    res["fila_reinvitada"] = await fila(admin, email_instructora)
    await abrir(instructora, "/inicio")
    res["aviso_instructora"] = [t for t in await instructora.get_by_role("alert").all_inner_texts()]
    await admin.get_by_role("button", name="Anular la invitación de " + email_instructora, exact=True).click()
    res["anulada"] = await esperar_texto(admin, "#cuentas-hecho")
    await admin.get_by_role("button", name="Anular la invitación de " + email_instructora, exact=True).wait_for(
        state="detached")
    res["fila_anulada"] = await fila(admin, email_instructora)
    await admin.get_by_role("button", name="Dar de baja a " + email_auditor, exact=True).click()
    # Leer el foco justo después del clic mide el DOM viejo: el botón pulsado
    # sigue ahí y tiene el foco. Angular repinta y ejecuta afterNextRender
    # (que mueve el foco) en la misma tarea (ApplicationRef, synchronizeOnce),
    # así que cuando el botón ha desaparecido el foco ya está donde lo dejó la
    # página.
    await admin.get_by_role("button", name="Dar de baja a " + email_auditor, exact=True).wait_for(state="detached")
    res["foco_confirmar"] = await foco_id(admin)
    # Con un código que no vale: la confirmación sigue abierta y el auditor,
    # dentro (auditor_inicio_despues lo dice tras la baja buena).
    marca = await marca_antes("baja_malo")
    await admin.locator("#cuentas-codigo").fill(codigo_malo(secreto_admin))
    await admin.get_by_role("button", name="Confirmar la baja", exact=True).click()
    res["baja_malo"] = await esperar_texto(admin, "#cuentas-codigo-error")
    await asyncio.sleep(1)
    res["baja_malo_api"] = api_desde(marca)
    res["baja_malo_campo"] = await admin.evaluate(ESTADO_CODIGO, "#cuentas-codigo")
    res["baja_malo_foco"] = await foco_id(admin)
    res["baja_malo_ruta"] = ruta(admin.url)
    res["baja_malo_abierta"] = await admin.get_by_role("button", name="Confirmar la baja", exact=True).count()
    await admin.locator("#cuentas-codigo").fill(await codigo_de(secreto_admin))
    await admin.get_by_role("button", name="Confirmar la baja", exact=True).click()
    # El aviso de la anulación sigue a la vista hasta que la baja lo cambia.
    await admin.wait_for_function(
        "([s, a]) => { const e = document.querySelector(s); return e !== null && e.textContent.trim() !== a; }",
        arg=["#cuentas-hecho", res["anulada"]])
    res["baja"] = await esperar_texto(admin, "#cuentas-hecho")
    await admin.get_by_role("button", name="Dar de baja a " + email_auditor, exact=True).wait_for(state="detached")
    res["fila_baja"] = await fila(admin, email_auditor)
    res["auditor_inicio_despues"] = await abrir(auditor, "/inicio")

    # Instructora: cambiar la contraseña, primero con la actual mal.
    marca_nav = await marca_antes("contrasena_mal_nav")
    await ir_por_menu(instructora, "Mi cuenta")
    await esperar_respuestas(marca_nav, [])
    await instructora.get_by_label("Contraseña actual").fill(contrasena + "-mal")
    await instructora.get_by_label("Contraseña nueva", exact=True).fill(contrasena + "-2")
    await instructora.get_by_label("Repita la contraseña nueva").fill(contrasena + "-2")
    await instructora.get_by_label(CODIGO).fill("000000")
    marca = await marca_antes("contrasena_mal")
    guardar_ventana("contrasena_mal", marca_nav, marca)
    await instructora.get_by_role("button", name="Cambiar la contraseña", exact=True).click()
    res["contrasena_mal"] = await instructora.get_by_role("alert").inner_text()
    await asyncio.sleep(1)
    res["contrasena_mal_api"] = api_desde(marca)
    await instructora.get_by_label("Contraseña actual").fill(contrasena)
    await instructora.get_by_label(CODIGO).fill(await codigo_de(secreto_instructora))
    await instructora.get_by_role("button", name="Cambiar la contraseña", exact=True).click()
    res["contrasena_cambiada"] = await esperar_texto(instructora, "#cuenta-hecho")
    res["yo_tras_cambio"] = await estado_api(instructora, "/v1/personal/yo")

    # Control de la consola: una conexión a otro origen sí deja su violación.
    res["consola_antes_del_control"] = len(consola)
    await admin.evaluate("fetch('https://ejemplo.invalid/').catch(() => null)")
    await asyncio.sleep(1)
    res["ultimo_paso_admin"] = usados[secreto_admin]


asyncio.run(ejecutar_personal(pasos_roles))
'''

# m) Las denuncias. Recibe el SPKI, el identificador, el email, la
# contraseña, el secreto TOTP y el último paso usado del admin, el email y la
# contraseña de un instructor nuevo y el nombre del main-*.js servido. Lee de
# /prueba/datos.json los ids de las dos denuncias, las cargas y sus textos (en
# un fichero y no en la línea de órdenes: llevan U+202E y comillas), y de
# /prueba/mutante.js el main-*.js del mutante con [innerHTML].
NAVEGADOR_DENUNCIAS = NAVEGADOR_PERSONAL + r'''
(spki, identificador, email_admin, contrasena_admin, secreto_admin, paso_admin, email_instructor, contrasena,
 principal) = sys.argv[1:10]
with open("/prueba/datos.json", encoding="utf-8") as fichero:
    datos = json.load(fichero)
D1, D2, MARCA = datos["d1"], datos["d2"], datos["marca"]
with open("/prueba/mutante.js", "rb") as fichero:
    MUTANTE = fichero.read()
usados[secreto_admin] = int(paso_admin)
RUTA_D1 = "/v1/personal/denuncias/" + D1
# Los caracteres invisibles que la SPA marca (spa/src/app/denuncias/
# invisibles.ts), escritos a mano: los de control salvo tabulador y LF, los 12
# de Bidi_Control y los cuatro de ancho cero. Si uno llega al texto de la
# página, no se marcó.
INVISIBLES = ("/[\\u0000-\\u0008\\u000b-\\u001f\\u007f-\\u009f\\u061c\\u180e\\u200b\\u200e"
              "\\u200f\\u202a-\\u202e\\u2060\\u2066-\\u2069\\ufeff]/u")
TEXTOS_LIBRES = """() => {
  const bloques = [...document.querySelectorAll('main .texto-libre')];
  return {
    textos: bloques.map((b) => b.textContent),
    ajenos: bloques.reduce((n, b) => n + [...b.children].filter((e) => !e.matches('span.invisible-marcado')).length, 0),
    marcas: bloques.map((b) => [...b.querySelectorAll('span.invisible-marcado')].map((e) => e.textContent)),
    invisibles: bloques.map((b) => """ + INVISIBLES + """.test(b.textContent)),
    avisos: bloques.map((b) => {
      const id = b.getAttribute('aria-describedby');
      const aviso = id === null ? null : document.getElementById(id);
      return aviso === null ? null : aviso.textContent;
    }),
    peligrosos: document.querySelectorAll('main img, main script, main svg, main iframe, main a[href^="javascript"]').length,
    bandera: typeof window.canarioXss,
  };
}"""


def lecturas_d1(marca):
    return len([e for e in eventos[marca:] if e["tipo"] == "peticion" and e["metodo"] == "GET" and e["ruta"] == RUTA_D1])


async def auditadas(pagina, denuncia_id):
    # Filas lectura_denuncia de la auditoría sobre una denuncia, leídas por la
    # API como admin (la auditoría tiene una sola página en esta prueba).
    return await pagina.evaluate("""async (d) => {
      const r = await fetch('/v1/personal/auditoria');
      const j = await r.json();
      return j.filas.filter((f) => f.accion === 'lectura_denuncia' && f.objeto_id === d).length;
    }""", denuncia_id)


async def abrir_expediente(pagina):
    await pagina.get_by_role("button", name="Abrir el expediente", exact=True).click()
    await pagina.locator("#expediente-texto").wait_for()


async def enlaces_a(pagina, denuncia):
    return await pagina.get_by_role("link", name="Ir a la denuncia " + denuncia, exact=True).count()


async def pasos_denuncias(navegador):
    admin = await pagina_nueva(navegador, "admin")
    await entrar(admin, email_admin, contrasena_admin, secreto_admin)
    res["menu_admin"] = await menu(admin)

    # Un instructor propio de m: l no devuelve el secreto TOTP de los suyos.
    await ir_por_menu(admin, "Cuentas")
    await invitar(admin, email_instructor, "instructor", secreto_admin)
    enlace = await esperar_texto(admin, "#cuentas-enlace")
    instructor = await pagina_nueva(navegador, "instructor")
    secreto_instructor = await activar(instructor, enlace)
    await entrar(instructor, email_instructor, contrasena, secreto_instructor)
    res["menu_instructor"] = await menu(instructor)

    # Admin: el listado entero; sin enlace a las que no tiene asignadas.
    marca_nav = await marca_antes("asignar_nav")
    res["h1_listado"] = await ir_por_menu(admin, "Denuncias")
    await esperar_respuestas(marca_nav, ["/v1/personal/denuncias", "/v1/personal/usuarios"])
    await admin.get_by_role("row").filter(has_text=D2).wait_for()
    res["filas_admin"] = sorted(await admin.locator("tbody th[scope=row]").all_inner_texts())
    res["enlaces_admin_antes"] = [await enlaces_a(admin, D1), await enlaces_a(admin, D2)]
    await admin.get_by_label("Asignar la denuncia " + D1 + " a", exact=True).select_option(label=email_instructor)
    marca = await marca_antes("asignar")
    guardar_ventana("asignar", marca_nav, marca)
    await admin.get_by_role("button", name="Asignar la denuncia " + D1, exact=True).click()
    res["asignada_d1"] = await esperar_texto(admin, "#denuncias-hecho")
    await admin.get_by_role("row").filter(has_text=D1).filter(has_text=email_instructor).wait_for()
    res["asignar_api"] = api_desde(marca)
    res["fila_d1_admin"] = await fila(admin, D1)
    await admin.get_by_label("Asignar la denuncia " + D2 + " a", exact=True).select_option(label=email_admin)
    await admin.get_by_role("button", name="Asignar la denuncia " + D2, exact=True).click()
    res["asignada_d2"] = await esperar_otro(admin, "#denuncias-hecho", res["asignada_d1"])
    await admin.get_by_role("link", name="Ir a la denuncia " + D2, exact=True).wait_for()
    res["enlaces_admin_despues"] = [await enlaces_a(admin, D1), await enlaces_a(admin, D2)]

    # Instructor: solo la suya.
    marca_nav = await marca_antes("cspt_nav")
    res["h1_listado_instructor"] = await ir_por_menu(instructor, "Denuncias")
    await esperar_respuestas(marca_nav, ["/v1/personal/denuncias"])
    await instructor.get_by_role("link", name="Ir a la denuncia " + D1, exact=True).wait_for()
    res["filas_instructor"] = await instructor.locator("tbody th[scope=row]").all_inner_texts()

    # Un id que no es un uuid: "no encontrada" sin pedir nada a la API
    # (control: con el uuid, la página de la denuncia).
    marca = await marca_antes("cspt")
    guardar_ventana("cspt", marca_nav, marca)
    res["cspt"] = await abrir(instructor, "/denuncias/..%2Fusuarios")
    res["cspt_api"] = [e for e in api_desde(marca)
                       if e["ruta"].startswith(("/v1/personal/usuarios", "/v1/personal/denuncias"))]

    # Carga directa: la página no lee nada (control: el botón, una lectura y
    # una fila de auditoría).
    marca = await marca_antes("directa")
    res["directa"] = await abrir(instructor, "/denuncias/" + D1)
    res["directa_boton"] = await instructor.get_by_role("button", name="Abrir el expediente", exact=True).count()
    res["directa_lecturas"] = lecturas_d1(marca)
    res["auditadas_antes"] = await auditadas(admin, D1)
    marca_abrir = len(eventos)
    await abrir_expediente(instructor)
    res["foco_abrir"] = await foco(instructor)
    res["abrir_lecturas"] = lecturas_d1(marca_abrir)
    res["auditadas_despues"] = await auditadas(admin, D1)

    # Las cargas salen como texto.
    res["xss"] = await instructor.evaluate(TEXTOS_LIBRES)
    res["almacen_instructor"] = await almacenamiento(instructor)
    res["no_veraz_instructor"] = await instructor.get_by_role("button", name="Declarar no veraz", exact=True).count()

    # Un mensaje: se añade sin volver a leer.
    await instructor.get_by_label("Mensaje para el denunciante", exact=True).fill(datos["texto_personal"])
    marca = await marca_antes("mensaje")
    await instructor.get_by_role("button", name="Enviar el mensaje", exact=True).click()
    res["mensaje_hecho"] = await esperar_texto(instructor, "#expediente-hecho")
    await asyncio.sleep(1)
    res["mensaje_api"] = api_desde(marca)
    res["mensajes_vistos"] = await instructor.locator(".mensajes > li").all_inner_texts()

    # Estados: en instrucción, y cerrar sin mensaje final (no envía nada) y
    # con él.
    await instructor.get_by_label("Estado nuevo", exact=True).select_option("en_instruccion")
    marca = await marca_antes("estado_1")
    await instructor.get_by_role("button", name="Cambiar el estado", exact=True).click()
    res["estado_1"] = await esperar_otro(instructor, "#expediente-hecho", res["mensaje_hecho"])
    await asyncio.sleep(1)
    res["estado_1_api"] = api_desde(marca)
    res["estado_visto_1"] = await instructor.inner_text("#expediente-estado")
    await instructor.get_by_label("Estado nuevo", exact=True).select_option("resuelta")
    await instructor.get_by_label("Mensaje final para el denunciante", exact=True).wait_for()
    marca = await marca_antes("cierre_sin_mensaje")
    await instructor.get_by_role("button", name="Cambiar el estado", exact=True).click()
    await asyncio.sleep(1)
    res["cierre_sin_mensaje_api"] = api_desde(marca)
    res["cierre_sin_mensaje_falta"] = await instructor.locator("#expediente-final").evaluate("e => e.validity.valueMissing")
    await instructor.get_by_label("Mensaje final para el denunciante", exact=True).fill(datos["texto_final"])
    marca = await marca_antes("cierre_final")
    await instructor.get_by_role("button", name="Cambiar el estado", exact=True).click()
    res["cierre"] = await esperar_otro(instructor, "#expediente-hecho", res["estado_1"])
    await asyncio.sleep(1)
    res["cierre_api"] = api_desde(marca)
    res["estado_visto_2"] = await instructor.inner_text("#expediente-estado")
    res["mensajes_tras_cierre"] = await instructor.locator(".mensajes > li").all_inner_texts()
    res["formularios_tras_cierre"] = await instructor.locator("main textarea, #expediente-destino").count()
    res["lecturas_tras_acciones"] = lecturas_d1(marca_abrir)

    # Admin: la suya se abre, tiene "no veraz" y pide confirmación. El admin
    # sigue en /denuncias desde la asignación: un ir_por_menu a la misma URL
    # no recarga nada (provideRouter sin onSameUrlNavigation,
    # spa/src/app/app.config.ts:10). La navegación de esta marca es el enlace
    # a D2, que no pide nada (denuncias/expediente.ts:157-171), y "Abrir el
    # expediente", que lo lee (expediente.ts:178).
    marca_nav = await marca_antes("no_veraz_nav")
    await admin.get_by_role("link", name="Ir a la denuncia " + D2, exact=True).click()
    await admin.get_by_role("button", name="Abrir el expediente", exact=True).wait_for()
    await abrir_expediente(admin)
    await esperar_respuestas(marca_nav, ["/v1/personal/denuncias/" + D2])
    res["no_veraz_admin"] = await admin.get_by_role("button", name="Declarar no veraz", exact=True).count()
    await admin.get_by_role("button", name="Declarar no veraz", exact=True).click()
    await admin.get_by_role("button", name="Declarar no veraz", exact=True).wait_for(state="detached")
    res["foco_no_veraz"] = await foco(admin)
    marca = await marca_antes("no_veraz")
    guardar_ventana("no_veraz", marca_nav, marca)
    await admin.get_by_role("button", name="Confirmar: declarar no veraz", exact=True).click()
    res["no_veraz_hecho"] = await esperar_texto(admin, "#expediente-hecho")
    res["no_veraz_api"] = api_desde(marca)
    await ir_por_menu(admin, "Denuncias")
    await admin.get_by_role("row").filter(has_text=D1).wait_for()
    res["filas_admin_final"] = await admin.locator("tbody th[scope=row]").all_inner_texts()

    # Lo que sigue deja mensajes en la consola a propósito: el mutante (el
    # aviso del sanitizador y la violación de la CSP de su <img>) y el control
    # de la CSP. La comprobación de la consola mira solo hasta aquí.
    res["consola_antes_del_control"] = len(consola)

    # Control de la prueba del XSS: el mismo expediente con el main-*.js del
    # mutante ([innerHTML]). Solo se sustituye el script: la página
    # (index.html) llega de Caddy sin tocar, y la CSP y Trusted Types se
    # aplican con las cabeceras de la página, no con las del script. Sin
    # route.fetch: esa petición la hace Playwright fuera de Chromium, sin el
    # SPKI de la CA de Caddy, y el TLS falla (la primera versión de esta
    # prueba se quedaba colgada así).
    async def servir_mutante(peticion_ruta):
        await peticion_ruta.fulfill(status=200, content_type="text/javascript; charset=utf-8", body=MUTANTE)

    await instructor.context.route(ORIGEN + "/" + principal, servir_mutante)
    await abrir(instructor, "/denuncias/" + D1)
    await abrir_expediente(instructor)
    res["mutante"] = await instructor.evaluate(
        "() => { const t = document.querySelector('#expediente-texto'); "
        "const bloques = [...document.querySelectorAll('main .texto-libre')]; "
        "return {img: t.querySelectorAll('img').length, hijos: t.childElementCount, "
        "invisibles: bloques.map((b) => " + INVISIBLES + ".test(b.textContent))}; }")
    await asyncio.sleep(1)
    await instructor.context.unroute(ORIGEN + "/" + principal)
    # Que la CSP seguía puesta con el mutante: bloquea la carga de su <img>.
    # El texto es el que escribe Chromium (Playwright 1.63.0), visto en su
    # consola.
    res["mutante_csp"] = [m for m in consola[res["consola_antes_del_control"]:]
                          if "Loading the image" in m and "violates the following Content Security Policy directive" in m]

    # "Atrás" tras cerrar la sesión: no vuelve el expediente (control: antes
    # de cerrarla estaba en la página).
    await abrir(instructor, "/denuncias")
    await instructor.get_by_role("link", name="Ir a la denuncia " + D1, exact=True).click()
    await instructor.get_by_role("button", name="Abrir el expediente", exact=True).wait_for()
    await abrir_expediente(instructor)
    res["atras_antes"] = MARCA in await html(instructor)
    await instructor.get_by_role("button", name="Cerrar la sesión", exact=True).click()
    await instructor.wait_for_url(ORIGEN + "/entrar")
    # Las rutas por las que pasa la pestaña: "atrás" tiene que llevar de
    # verdad a /denuncias, o la prueba no demostraría nada.
    visitadas = []
    instructor.on("framenavigated", lambda marco: visitadas.append(ruta(marco.url)) if marco.parent_frame is None else None)
    await instructor.go_back()
    # Una función y no una expresión: Playwright evalúa las expresiones con
    # eval en la página, y la CSP sin 'unsafe-eval' lo bloquea (EvalError).
    await instructor.wait_for_function("() => location.pathname === '/entrar'")
    res["atras_visitadas"] = visitadas
    res["atras_h1"] = await h1(instructor)
    await instructor.wait_for_load_state("networkidle")
    res["atras_ruta"] = ruta(instructor.url)
    res["atras_marca"] = MARCA in await html(instructor)

    # Control de la consola: una conexión a otro origen sí deja su violación.
    await admin.evaluate("fetch('https://ejemplo.invalid/').catch(() => null)")
    await asyncio.sleep(1)
    # Para n), que vuelve a entrar como admin: un código TOTP vale una vez.
    res["ultimo_paso_admin"] = usados[secreto_admin]


asyncio.run(ejecutar_personal(pasos_denuncias))
'''

# n) La auditoría. Recibe el SPKI, el identificador, el email, la contraseña,
# el secreto TOTP y el último paso usado del admin, los emails de un auditor,
# un instructor y una tercera cuenta nuevos, su contraseña y el nombre del
# main-*.js servido. Lee de /prueba/mutante.js el main-*.js del mutante con
# [innerHTML]. Las filas de la tabla salen como texto: [nº, día, quién, qué,
# sobre qué].
NAVEGADOR_AUDITORIA = NAVEGADOR_PERSONAL + r'''
(spki, identificador, email_admin, contrasena_admin, secreto_admin, paso_admin, email_auditor, email_instructor,
 email_otra, contrasena, principal) = sys.argv[1:12]
with open("/prueba/mutante.js", "rb") as fichero:
    MUTANTE = fichero.read()
usados[secreto_admin] = int(paso_admin)
RECIENTES = "/v1/personal/auditoria/recientes"
FILAS = "() => [...document.querySelectorAll('main tbody tr')].map((tr) => [...tr.children].map((c) => c.textContent.trim()))"
EMAIL_COMO_TEXTO = """() => {
  const datos = [...document.querySelectorAll('main tbody td.dato')];
  return {
    celdas: datos.map((c) => c.textContent).filter((t) => t.includes('onerror')),
    hijos: datos.reduce((n, c) => n + c.childElementCount, 0),
    peligrosos: document.querySelectorAll('main img, main script, main svg, main iframe').length,
    bandera: typeof window.canarioxss,
  };
}"""


async def tabla(pagina):
    await pagina.locator("main tbody tr").first.wait_for()
    return await pagina.evaluate(FILAS)


async def pasos_auditoria(navegador):
    admin = await pagina_nueva(navegador, "admin")
    await entrar(admin, email_admin, contrasena_admin, secreto_admin)
    res["menu_admin"] = await menu(admin)

    # Un auditor y un instructor nuevos: el auditor de l está de baja.
    await ir_por_menu(admin, "Cuentas")
    await invitar(admin, email_auditor, "auditor", secreto_admin)
    enlace_auditor = await esperar_texto(admin, "#cuentas-enlace")
    await invitar(admin, email_instructor, "instructor", secreto_admin)
    await admin.get_by_role("heading", name="Enlace de activación para " + email_instructor).wait_for()
    enlace_instructor = await admin.locator("#cuentas-enlace").inner_text()
    auditor = await pagina_nueva(navegador, "auditor")
    await entrar(auditor, email_auditor, contrasena, await activar(auditor, enlace_auditor))
    res["menu_auditor"] = await menu(auditor)
    instructor = await pagina_nueva(navegador, "instructor")
    await entrar(instructor, email_instructor, contrasena, await activar(instructor, enlace_instructor))
    res["menu_instructor"] = await menu(instructor)

    # Por su URL: el instructor vuelve a /inicio y la API le da 403 (control:
    # el auditor la abre y la API le da 200).
    res["instructor_url"] = await abrir(instructor, "/auditoria")
    res["api_instructor"] = await estado_api(instructor, RECIENTES)
    res["auditor_url"] = await abrir(auditor, "/auditoria")
    res["api_auditor"] = await estado_api(auditor, RECIENTES)

    # Desde el menú: la primera página y, después, todas las anteriores.
    await abrir(auditor, "/inicio")
    res["h1_auditoria"] = await ir_por_menu(auditor, "Auditoría")
    res["pagina_1"] = await tabla(auditor)
    res["boton_anteriores"] = await auditor.get_by_role("button", name="Cargar anteriores", exact=True).count()
    hecho, clics = None, 0
    while clics < 5 and await auditor.get_by_role("button", name="Cargar anteriores", exact=True).count() == 1:
        await auditor.get_by_role("button", name="Cargar anteriores", exact=True).click()
        hecho = (await esperar_texto(auditor, "#auditoria-hecho") if hecho is None
                 else await esperar_otro(auditor, "#auditoria-hecho", hecho))
        clics += 1
    res["hecho_anteriores"], res["clics"] = hecho, clics
    try:
        # Una función y no una expresión: la CSP sin 'unsafe-eval' bloquea eval.
        await auditor.wait_for_function(
            "() => document.activeElement !== null && document.activeElement.id === 'auditoria-hecho'", timeout=5000)
    except Exception:
        pass
    res["foco_final"] = await foco(auditor)
    res["todas"] = await auditor.evaluate(FILAS)
    res["enlaces_tabla"] = await auditor.locator("main table a").count()
    res["email_como_texto"] = await auditor.evaluate(EMAIL_COMO_TEXTO)
    res["almacen_auditor"] = await almacenamiento(auditor)

    # Actualizar: una fila nueva del admin llega arriba, y el foco sigue en el botón.
    await ir_por_menu(admin, "Cuentas")
    await invitar(admin, email_otra, "instructor", secreto_admin)
    await admin.get_by_role("heading", name="Enlace de activación para " + email_otra).wait_for()
    await auditor.get_by_role("button", name="Actualizar", exact=True).click()
    res["actualizada"] = await esperar_otro(auditor, "#auditoria-hecho", hecho or "")
    res["foco_actualizar"] = await foco(auditor)
    res["tras_actualizar"] = await auditor.evaluate(FILAS)

    # Verificar la cadena.
    await auditor.get_by_role("button", name="Verificar la cadena", exact=True).click()
    res["cadena"] = await auditor.get_by_role("status").filter(has_text="La cadena").inner_text()

    # El admin la ve igual, con su última acción arriba.
    res["h1_admin"] = await ir_por_menu(admin, "Auditoría")
    res["admin_primera"] = (await tabla(admin))[:1]
    res["ultimo_paso_admin"] = usados[secreto_admin]

    # Lo que sigue deja mensajes en la consola a propósito: el mutante y el
    # control de la CSP. La comprobación de la consola mira solo hasta aquí.
    res["consola_antes_del_control"] = len(consola)

    # Control del email como texto: la misma página con el main-*.js del
    # mutante ([innerHTML] en "sobre qué"), como en m).
    async def servir_mutante(peticion_ruta):
        await peticion_ruta.fulfill(status=200, content_type="text/javascript; charset=utf-8", body=MUTANTE)

    await auditor.context.route(ORIGEN + "/" + principal, servir_mutante)
    await abrir(auditor, "/auditoria")
    await auditor.locator("main tbody tr").first.wait_for()
    res["mutante"] = await auditor.evaluate("() => document.querySelectorAll('main tbody img').length")
    await asyncio.sleep(1)
    await auditor.context.unroute(ORIGEN + "/" + principal)
    res["mutante_csp"] = [m for m in consola[res["consola_antes_del_control"]:]
                          if "Loading the image" in m and "violates the following Content Security Policy directive" in m]

    # Control de la consola: una conexión a otro origen sí deja su violación.
    await admin.evaluate("fetch('https://ejemplo.invalid/').catch(() => null)")
    await asyncio.sleep(1)


asyncio.run(ejecutar_personal(pasos_auditoria))
'''

# o) Los botones ocupados. Recibe el SPKI, el identificador, el email, la
# contraseña, el secreto TOTP y el último paso usado del admin, el email sin
# cuenta y el nombre del main-*.js servido. Lee de /prueba/foco.js y
# /prueba/guarda.js los main-*.js de los mutantes de entrar.ts (con disabled y
# sin la guarda).
NAVEGADOR_BOTONES = NAVEGADOR_PERSONAL + r'''
(spki, identificador, email_admin, contrasena_admin, secreto_admin, paso_admin, email_sin_cuenta,
 principal) = sys.argv[1:9]
with open("/prueba/foco.js", "rb") as fichero:
    MUTANTE_FOCO = fichero.read()
with open("/prueba/guarda.js", "rb") as fichero:
    MUTANTE_GUARDA = fichero.read()
usados[secreto_admin] = int(paso_admin)
SESIONES = "/v1/personal/sesiones"
# El elemento con el foco, por su etiqueta y su texto (el del <body>, vacío:
# sería la página entera).
ACTIVO = ("() => { const e = document.activeElement; "
          "return e === null ? null : [e.tagName, e === document.body ? '' : e.textContent.trim()]; }")


async def con_mutante(pagina, cuerpo):
    # Solo se sustituye el main-*.js, como en m): la página y su CSP llegan
    # de Caddy sin tocar.
    async def servir(peticion_ruta):
        await peticion_ruta.fulfill(status=200, content_type="text/javascript; charset=utf-8", body=cuerpo)

    await pagina.context.route(ORIGEN + "/" + principal, servir)


async def login_fallido(pagina):
    # El formulario de /entrar con el email sin cuenta. Devuelve el botón.
    await pagina.goto(ORIGEN + "/entrar")
    await pagina.get_by_label("Empresa").fill(identificador)
    await pagina.get_by_label("Email").fill(email_sin_cuenta)
    await pagina.get_by_label("Contraseña", exact=True).fill("una-contrasena-que-no-vale")
    await pagina.get_by_label(CODIGO).fill("000000")
    return pagina.get_by_role("button", name="Entrar", exact=True)


async def foco_tras_enter(pagina):
    # Con el teclado: el foco en "Entrar" y Enter. El foco de antes es el
    # control (estaba en el botón); el de después se lee cuando la página ha
    # repintado con el error.
    boton = await login_fallido(pagina)
    await boton.focus()
    antes = await pagina.evaluate(ACTIVO)
    await pagina.keyboard.press("Enter")
    alerta = pagina.get_by_role("alert")
    await alerta.wait_for()
    await asyncio.sleep(0.5)
    return {"antes": antes, "despues": await pagina.evaluate(ACTIVO), "alerta": await alerta.inner_text()}


async def posts_al_pulsar(pagina, veces, vuelta):
    # Los POST /sesiones que salen al pulsar "Entrar" una vez o con un doble
    # clic. vuelta distingue las tres llamadas en el reposo y la ventana.
    marca_nav = await marca_antes("posts_al_pulsar_nav", vuelta)
    boton = await login_fallido(pagina)
    await esperar_respuestas(marca_nav, [PROVEEDORES])
    marca = await marca_antes("posts_al_pulsar", vuelta)
    guardar_ventana("posts_al_pulsar", marca_nav, marca, vuelta)
    if veces == 2:
        await boton.dblclick()
    else:
        await boton.click()
    await pagina.get_by_role("alert").wait_for()
    await asyncio.sleep(1.5)
    return len([e for e in eventos[marca:]
                if e["tipo"] == "peticion" and e["metodo"] == "POST" and e["ruta"] == SESIONES])


async def pasos_botones(navegador):
    # El login con la SPA real.
    visita = await pagina_nueva(navegador, "visita")
    res["foco_real"] = await foco_tras_enter(visita)
    res["un_clic"] = await posts_al_pulsar(visita, 1, "un_clic")
    res["doble_clic"] = await posts_al_pulsar(visita, 2, "doble_clic")

    # "Cargar más" con el teclado hasta el final, como admin, que ve todas.
    admin = await pagina_nueva(navegador, "admin")
    await entrar(admin, email_admin, contrasena_admin, secreto_admin)
    await ir_por_menu(admin, "Denuncias")
    await admin.locator("main tbody tr").first.wait_for()
    res["primera"] = await admin.locator("tbody th[scope=row]").all_inner_texts()
    boton = admin.get_by_role("button", name="Cargar más", exact=True)
    res["boton"] = await boton.count()
    hecho, pulsaciones = None, 0
    while pulsaciones < 3 and await boton.count() == 1:
        await boton.focus()
        await admin.keyboard.press("Enter")
        hecho = (await esperar_texto(admin, "#denuncias-hecho") if hecho is None
                 else await esperar_otro(admin, "#denuncias-hecho", hecho))
        pulsaciones += 1
    res["hecho"], res["pulsaciones"] = hecho, pulsaciones
    try:
        # Una función y no una expresión: la CSP sin 'unsafe-eval' bloquea eval.
        await admin.wait_for_function(
            "() => document.activeElement !== null && document.activeElement.id === 'denuncias-hecho'", timeout=5000)
    except Exception:
        pass
    res["foco_final"] = await admin.evaluate(ACTIVO)
    res["boton_final"] = await boton.count()
    res["todas"] = await admin.locator("tbody th[scope=row]").all_inner_texts()
    res["ultimo_paso_admin"] = usados[secreto_admin]

    # Lo que sigue deja mensajes en la consola a propósito: los mutantes y el
    # control de la CSP. La comprobación de la consola mira solo hasta aquí.
    res["consola_antes_del_control"] = len(consola)

    # Los controles, cada uno en su contexto con el main-*.js de su mutante.
    pagina_foco = await pagina_nueva(navegador, "mutante_foco")
    await con_mutante(pagina_foco, MUTANTE_FOCO)
    res["foco_mutante"] = await foco_tras_enter(pagina_foco)
    pagina_guarda = await pagina_nueva(navegador, "mutante_guarda")
    await con_mutante(pagina_guarda, MUTANTE_GUARDA)
    res["doble_clic_mutante"] = await posts_al_pulsar(pagina_guarda, 2, "doble_clic_mutante")

    # Control de la consola: una conexión a otro origen sí deja su violación.
    await admin.evaluate("fetch('https://ejemplo.invalid/').catch(() => null)")
    await asyncio.sleep(1)


asyncio.run(ejecutar_personal(pasos_botones))
'''


# p) La fuente, el tema oscuro y el ancho de 320 px. Recibe el SPKI, el
# identificador, el email, la contraseña, el secreto TOTP y el último paso
# usado del admin, las rutas que se miran, el ancho de escritorio, la medida
# de la entradilla y el viewBox de antes del canario. Cada contexto lleva su tema y su
# ancho: Playwright los emula como lo haría el sistema.
NAVEGADOR_ESTETICA = NAVEGADOR_PERSONAL + r'''
spki, identificador, email_admin, contrasena_admin, secreto_admin, paso_admin = sys.argv[1:7]
rutas_ancho = json.loads(sys.argv[7])
ruta_sin_pagina = sys.argv[8]
ancho_escritorio = int(sys.argv[9])
medida_entradilla = sys.argv[10]
viewbox_anterior = sys.argv[11]
anchos_barra = json.loads(sys.argv[12])
email_largo = sys.argv[13]
ancho_control_barra = int(sys.argv[14])
ancho_control_menu = int(sys.argv[15])
usados[secreto_admin] = int(paso_admin)
# La familia sin comillas, las ponga Chromium o no.
FUENTES = "() => [...document.fonts].map((f) => [f.family.replace(/[\"']/g, ''), f.status])"
FONDO = "() => getComputedStyle(document.body).backgroundColor"
ANCHO = "() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]"
# La lista vacía: su título y cada SVG con su clase y su aria-hidden.
VACIO = ("() => { const v = document.querySelector('main .vacio'); if (v === null) return null; "
         "const t = v.querySelector('.vacio-titulo'); const s = v.querySelector('svg'); "
         "return {titulo: t === null ? null : t.textContent.trim(), "
         "svg: [...v.querySelectorAll('svg')].map((e) => [e.getAttribute('class'), e.getAttribute('aria-hidden')]), "
         "alto: s === null ? 0 : s.getBoundingClientRect().height}; }")
# Una página suelta (la 404): su h1 y cada SVG de main con su clase y su
# aria-hidden.
SUELTA = ("() => { const h = document.querySelector('main h1'); const s = document.querySelector('main svg'); "
          "return {h1: h === null ? null : h.textContent.trim(), "
          "svg: [...document.querySelectorAll('main svg')].map((e) => [e.getAttribute('class'), e.getAttribute('aria-hidden')]), "
          "alto: s === null ? 0 : s.getBoundingClientRect().height}; }")
# Pulido 1. La hoja de la SPA (styles-*.css, del mismo origen) para los
# controles: se les añade una regla al final con el CSSOM y se quita después.
HOJA = ("[...document.styleSheets].find((s) => s.href !== null "
        "&& new URL(s.href).pathname.startsWith('/styles-'))")
INSERTAR = "(regla) => { const h = " + HOJA + "; return h.insertRule(regla, h.cssRules.length); }"
QUITAR = "(i) => { " + HOJA + ".deleteRule(i); }"
# Lo que queda entre el botón de cerrar la sesión y el borde derecho.
BARRA = ("() => { const b = document.querySelector('.barra button'); "
         "return Math.round(document.documentElement.clientWidth - b.getBoundingClientRect().right); }")
# Tamaño y peso de h1 y h2 de la página, y de un h3 puesto en main y quitado
# enseguida (las páginas del admin sin denuncias no tienen ninguno).
TITULOS = ("() => { const m = document.querySelector('main'); const h3 = document.createElement('h3'); "
           "h3.textContent = 'x'; m.append(h3); "
           "const t = (s) => { const c = getComputedStyle(m.querySelector(s)); return c.fontSize + ' ' + c.fontWeight; }; "
           "const r = [t('h1'), t('h2'), t('h3')]; h3.remove(); return r; }")
# El color de las patas del canario y el fondo que tienen detrás.
PATAS = ("(fondo) => [getComputedStyle(document.querySelector('.canario-patas')).stroke, "
         "getComputedStyle(document.querySelector(fondo)).backgroundColor]")
# La barra de una fila de antes: la cuenta y el botón sueltos en la barra.
MUTANTE_BARRA = ".cuenta-barra { display: contents; }"
MUTANTE_MENU = ".barra > nav { flex-basis: auto; }"
# La forma de la barra: el hueco del botón al borde derecho; si el botón y el
# email están en la fila de la marca (su centro dentro de la caja de la
# marca); si el menú empieza por debajo de la marca, el email y el botón; si
# el botón va antes que el primer enlace del menú en el DOM; y si la página
# desborda.
FORMA_BARRA = ("() => { const b = document.querySelector('.barra button'); const q = document.querySelector('.quien'); "
               "const m = document.querySelector('.marca'); const n = document.querySelector('.barra nav'); "
               "const a = document.querySelector('.barra nav a'); const r = (e) => e.getBoundingClientRect(); "
               "const c = (x) => (x.top + x.bottom) / 2; const rm = r(m), rb = r(b), rq = r(q), rn = r(n); "
               "return {hueco: Math.round(document.documentElement.clientWidth - rb.right), "
               "fila: Math.abs(c(rb) - c(rm)) < rm.height / 2 && Math.abs(c(rq) - c(rm)) < rm.height / 2, "
               "debajo: rn.top >= Math.max(rm.bottom, rb.bottom, rq.bottom) - 0.5, "
               "orden: (b.compareDocumentPosition(a) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0, "
               "desborda: document.documentElement.scrollWidth > document.documentElement.clientWidth}; }")
# El email de la barra: se cambia por uno largo con el DOM y se deja como
# estaba (es solo texto; la cuenta no cambia).
PONER_EMAIL = "(t) => { document.querySelector('.quien-email').textContent = t; }"
LEER_EMAIL = "() => document.querySelector('.quien-email').textContent"
MUTANTE_H2 = "h2 { font-size: 1.5em; font-weight: 700; }"
MUTANTE_PATAS = ".canario-patas { stroke: var(--color-canario-contorno); }"
# Pulido 2a. El alto de cada control, con dos decimales.
ALTOS = ("(selectores) => selectores.map((s) => { const e = document.querySelector(s); "
         "return e === null ? null : Math.round(e.getBoundingClientRect().height * 100) / 100; })")
PESO_H1 = "() => getComputedStyle(document.querySelector('main h1')).fontWeight"
# Del borde de arriba de main al del h1: no depende de que haya un aviso
# de error entre la barra y main.
HUECO_MAIN_H1 = ("() => Math.round((document.querySelector('main h1').getBoundingClientRect().top "
                 "- document.querySelector('main').getBoundingClientRect().top) * 100) / 100")
# La fila de una cuenta que no es la propia y tiene botones: la distancia
# entre el centro del texto del email (un Range, solo el texto) y el centro
# del bloque de sus botones, del primero al último (si no caben en una
# línea, pasan a dos, y el primero solo ya no está en el centro).
FILA = ("(propio) => { const f = [...document.querySelectorAll('main tbody tr')].find((t) => "
        "t.querySelector('th').textContent.trim() !== propio && t.querySelector('td.acciones button') !== null); "
        "if (f === undefined) return null; const r = document.createRange(); r.selectNodeContents(f.querySelector('th')); "
        "const t = r.getBoundingClientRect(); "
        "const b = [...f.querySelector('td.acciones').children].map((e) => e.getBoundingClientRect()); "
        "const arriba = Math.min(...b.map((x) => x.top)); const abajo = Math.max(...b.map((x) => x.bottom)); "
        "return Math.round(Math.abs((t.top + t.bottom) / 2 - (arriba + abajo) / 2) * 100) / 100; }")
# El primer "Dar de baja" de la tabla (la propia cuenta no lo tiene).
PELIGRO = "main tbody button.peligro"
COLORES = ("(s) => { const e = document.querySelector(s); if (e === null) return null; "
           "const c = getComputedStyle(e); return [c.backgroundColor, c.color]; }")
# El ancho de cada línea del texto de la lista vacía: un rectángulo por
# línea de su único nodo de texto.
LINEAS = ("() => { const p = document.querySelector('main .vacio-texto'); if (p === null) return null; "
          "const r = document.createRange(); r.selectNodeContents(p); "
          "return [...r.getClientRects()].map((x) => Math.round(x.width)); }")
# El ancho de la entradilla y el de la medida pedida, con un bloque de ese
# ancho dentro de ella (misma fuente y tamaño), quitado enseguida.
ENTRADILLA = ("(medida) => { const p = document.querySelector('main .entradilla'); if (p === null) return null; "
              "const m = document.createElement('span'); m.style.display = 'block'; m.style.width = medida; "
              "p.append(m); const w = m.getBoundingClientRect().width; m.remove(); "
              "return [Math.round(p.getBoundingClientRect().width), Math.round(w)]; }")
# Las líneas del texto de cada email de la tabla: los rectángulos de su
# texto, contados por su borde de arriba (una línea, una altura).
EMAILS = ("() => [...document.querySelectorAll('main tbody th.dato')].map((th) => { "
          "const r = document.createRange(); r.selectNodeContents(th); "
          "return new Set([...r.getClientRects()].map((x) => Math.round(x.top))).size; })")
# La distancia entre el centro del dibujo del canario de la barra (de lo
# más alto de la cabeza a lo más bajo de las patas) y el de las mayúsculas
# de "Canario" (de la altura de la C a la línea base, con las métricas de
# la fuente en un canvas). Con un viewBox, lo mide con ese marco y deja el
# suyo: es el control, y no se puede poner con el CSSOM.
MARCA = ("(caja) => { const svg = document.querySelector('.marca svg'); const antes = svg.getAttribute('viewBox'); "
         "if (caja !== null) svg.setAttribute('viewBox', caja); try { "
         "const r = [...svg.children].map((e) => e.getBoundingClientRect()); "
         "const dibujo = (Math.min(...r.map((x) => x.top)) + Math.max(...r.map((x) => x.bottom))) / 2; "
         "const p = document.querySelector('.marca'); "
         "const texto = [...p.childNodes].find((n) => n.nodeType === 3 && n.textContent.trim() !== ''); "
         "const rango = document.createRange(); rango.selectNodeContents(texto); const t = rango.getBoundingClientRect(); "
         "const c = getComputedStyle(p); const lienzo = document.createElement('canvas').getContext('2d'); "
         "lienzo.font = c.fontWeight + ' ' + c.fontSize + ' ' + c.fontFamily; "
         "const base = t.top + lienzo.measureText(texto.textContent).fontBoundingBoxAscent; "
         "const alto = lienzo.measureText('C').actualBoundingBoxAscent; "
         "return Math.round(Math.abs(dibujo - (base - alto / 2)) * 100) / 100; "
         "} finally { svg.setAttribute('viewBox', antes); } }")
MUTANTE_ALTO = "input, select, button { line-height: 1.5; }"
MUTANTE_SELECT_NATIVO = "select { appearance: auto; }"
# Un select dentro de una celda, puesto en main y quitado enseguida (las
# tablas con select solo salen con datos): su relleno [izquierda, derecha].
# Con createElement y no con innerHTML: Trusted Types lo bloquearía.
SELECT_TABLA = ("() => { const t = document.createElement('table'); const s = document.createElement('select'); "
                "t.append(document.createElement('tr')); t.firstChild.append(document.createElement('td')); "
                "t.firstChild.firstChild.append(s); document.querySelector('main').append(t); "
                "const c = getComputedStyle(s); "
                "const r = [parseFloat(c.paddingInlineStart), parseFloat(c.paddingInlineEnd)]; t.remove(); return r; }")
MUTANTE_SELECT_TABLA = "td select { padding: var(--espacio-1) var(--espacio-3); }"
APARIENCIA = "() => getComputedStyle(document.querySelector('main select')).appearance"
# El formulario de invitar: el borde de arriba y el alto del email, del rol,
# del código y del botón.
INVITAR = ("() => ['#cuentas-email', '#cuentas-rol', '#cuentas-invitar-codigo', "
           "'form.invitar button[type=submit]'].map((s) => { "
           "const r = document.querySelector(s).getBoundingClientRect(); "
           "return [Math.round(r.top * 100) / 100, Math.round(r.height * 100) / 100]; })")
MUTANTE_INVITAR = ".invitar { display: block; }"
MUTANTE_PESO_H1 = ".acceso > h1 { font-weight: 300; }"
MUTANTE_HUECO_H1 = "h1 { margin-top: 0.67em; }"
MUTANTE_FILA = "th, td { vertical-align: top; }"
MUTANTE_PELIGRO = "button.peligro { background: var(--color-peligro); color: var(--color-peligro-texto); }"
MUTANTE_LINEAS = ".vacio-texto { text-wrap: wrap; }"
MUTANTE_ENTRADILLA = ".entradilla { max-width: none; }"
MUTANTE_EMAILS = ".dato { overflow-wrap: anywhere; }"
# [la primera descripción del campo del código de la confirmación
# (aria-describedby), el email de su fila]. La pregunta, el campo y los
# botones van en párrafos de un formulario: cada uno en su línea por
# estructura, sin regla que medir.
PREGUNTA = ("() => { const c = document.querySelector('#cuentas-codigo'); "
            "const d = document.getElementById((c.getAttribute('aria-describedby') || '').split(' ')[0]); "
            "return [d === null ? null : d.textContent.trim(), c.closest('tr').querySelector('th').textContent.trim()]; }")


async def con_regla(pagina, regla, medida, argumento=None):
    # Mide con una regla de más al final de la hoja, y la quita.
    indice = await pagina.evaluate(INSERTAR, regla)
    try:
        return await pagina.evaluate(medida, argumento)
    finally:
        await pagina.evaluate(QUITAR, indice)


async def pagina_con(navegador, nombre, tema):
    contexto = await navegador.new_context(viewport={"width": 320, "height": 640}, color_scheme=tema)
    pagina = await contexto.new_page()
    vigilar(pagina, nombre)
    paginas[nombre] = pagina
    return pagina


async def pasos_estetica(navegador):
    claro = await pagina_con(navegador, "claro", "light")
    await claro.goto(ORIGEN + "/entrar")
    await h1(claro)
    # Una función que devuelve la promesa: Playwright espera a que se cumpla.
    await claro.evaluate("() => document.fonts.ready.then(() => null)")
    res["fuentes"] = await claro.evaluate(FUENTES)
    res["fondo_claro"] = await claro.evaluate(FONDO)
    res["patas_entrar_claro"] = await claro.evaluate(PATAS, "body")
    # Pulido 2a: el alto no depende del ancho de la pantalla. Pulido 2c: el
    # campo de la contraseña y su botón "Mostrar" también; el botón de
    # enviar, por su tipo, porque ya no es el primero del formulario.
    controles_entrar = ["#entrar-email", "#entrar-contrasena", "main form button.mostrar",
                        "main form button[type=submit]"]
    res["altos_entrar"] = await claro.evaluate(ALTOS, controles_entrar)
    res["altos_entrar_mutante"] = await con_regla(claro, MUTANTE_ALTO, ALTOS, controles_entrar)
    res["peso_h1"] = await claro.evaluate(PESO_H1)
    res["peso_h1_mutante"] = await con_regla(claro, MUTANTE_PESO_H1, PESO_H1)
    anchos = {"/entrar": await claro.evaluate(ANCHO)}
    await entrar(claro, email_admin, contrasena_admin, secreto_admin)
    # El texto de la barra tal cual, sin depender del ancho: textContent.
    res["quien"] = await claro.evaluate("() => document.querySelector('.quien').textContent.trim()")
    for ruta_pedida in rutas_ancho:
        await abrir(claro, ruta_pedida)
        anchos[ruta_pedida] = await claro.evaluate(ANCHO)
        # abrir() espera a que la red se calme: la lista ya está pintada.
        if ruta_pedida == "/solicitudes":
            res["solicitudes_vacia"] = await claro.evaluate(VACIO)
        if ruta_pedida == "/cuentas" and await claro.locator(PELIGRO).count() > 0:
            # Con la confirmación de una baja abierta (pregunta, campo, ayuda
            # y botones en la celda): la tabla se desplaza dentro de su
            # región, la página no. Se cancela sin dar de baja a nadie.
            await claro.locator(PELIGRO).first.click()
            await claro.locator("#cuentas-codigo").wait_for()
            res["ancho_confirmacion"] = await claro.evaluate(ANCHO)
            await claro.locator("main tbody button.secundario", has_text="Cancelar").click()
            await claro.locator("#cuentas-codigo").wait_for(state="detached")
        if ruta_pedida == "/denuncias":
            # Pulido 2c: el select y su botón, a 38 como los demás
            # controles; con la apariencia nativa, Chromium le fuerza
            # line-height: normal. En los colores forzados vuelve la nativa,
            # con su flecha: el chevron de gradientes no se pintaría.
            controles_filtro = [".filtro select", ".filtro button"]
            res["altos_filtro"] = await claro.evaluate(ALTOS, controles_filtro)
            res["altos_filtro_mutante"] = await con_regla(claro, MUTANTE_SELECT_NATIVO, ALTOS, controles_filtro)
            res["apariencia"] = [await claro.evaluate(APARIENCIA)]
            await claro.emulate_media(forced_colors="active")
            res["apariencia"].append(await claro.evaluate(APARIENCIA))
            await claro.emulate_media(forced_colors="none")
            res["select_tabla"] = await claro.evaluate(SELECT_TABLA)
            res["select_tabla_mutante"] = await con_regla(claro, MUTANTE_SELECT_TABLA, SELECT_TABLA)
    await abrir(claro, ruta_sin_pagina)
    anchos[ruta_sin_pagina] = await claro.evaluate(ANCHO)
    res["sin_pagina"] = await claro.evaluate(SUELTA)
    res["anchos"] = anchos
    res["ultimo_paso_admin"] = usados[secreto_admin]

    # Pulido 1, en una pantalla de escritorio: la barra, los títulos y las
    # patas del canario sobre la barra; cada uno con su control.
    await claro.set_viewport_size({"width": ancho_escritorio, "height": 800})
    await abrir(claro, "/cuentas")
    res["hueco_barra"] = await claro.evaluate(BARRA)
    res["titulos"] = await claro.evaluate(TITULOS)
    res["patas_barra"] = await claro.evaluate(PATAS, ".barra")
    res["hueco_barra_mutante"] = await con_regla(claro, MUTANTE_BARRA, BARRA)
    res["titulos_mutante"] = await con_regla(claro, MUTANTE_H2, TITULOS)
    res["patas_barra_mutante"] = await con_regla(claro, MUTANTE_PATAS, PATAS, ".barra")
    # La barra en dos filas, a cada ancho con el email largo, y sus dos
    # controles; después, el email del admin y el ancho de escritorio, como
    # estaban.
    await claro.evaluate(PONER_EMAIL, email_largo)
    res["email_barra"] = await claro.evaluate(LEER_EMAIL)
    res["forma_barra"] = {}
    for ancho in anchos_barra:
        await claro.set_viewport_size({"width": ancho, "height": 800})
        res["forma_barra"][str(ancho)] = await claro.evaluate(FORMA_BARRA)
    await claro.set_viewport_size({"width": ancho_control_barra, "height": 800})
    res["forma_barra_mutante"] = await con_regla(claro, MUTANTE_BARRA, FORMA_BARRA)
    await claro.evaluate(PONER_EMAIL, email_admin)
    await claro.set_viewport_size({"width": ancho_control_menu, "height": 800})
    res["forma_menu"] = await claro.evaluate(FORMA_BARRA)
    res["forma_menu_mutante"] = await con_regla(claro, MUTANTE_MENU, FORMA_BARRA)
    await claro.set_viewport_size({"width": ancho_escritorio, "height": 800})
    # Pulido 2c: el email, el rol y su botón en una fila.
    res["invitar"] = await claro.evaluate(INVITAR)
    res["invitar_mutante"] = await con_regla(claro, MUTANTE_INVITAR, INVITAR)
    # Pulido 2a, en la misma página: el hueco sobre el h1, la fila de otra
    # cuenta y su "Dar de baja", en reposo y con el puntero encima.
    res["marca"] = await claro.evaluate(MARCA, None)
    res["marca_mutante"] = await claro.evaluate(MARCA, viewbox_anterior)
    res["hueco_h1"] = await claro.evaluate(HUECO_MAIN_H1)
    res["hueco_h1_mutante"] = await con_regla(claro, MUTANTE_HUECO_H1, HUECO_MAIN_H1)
    res["fila"] = await claro.evaluate(FILA, email_admin)
    res["fila_mutante"] = await con_regla(claro, MUTANTE_FILA, FILA, email_admin)
    res["peligro"] = await claro.evaluate(COLORES, PELIGRO)
    res["peligro_mutante"] = await con_regla(claro, MUTANTE_PELIGRO, COLORES, PELIGRO)
    if res["peligro"] is not None:
        await claro.locator(PELIGRO).first.hover()
        res["peligro_encima"] = await claro.evaluate(COLORES, PELIGRO)
        await claro.mouse.move(0, 0)
        # Con la confirmación abierta, que no da de baja a nadie hasta
        # pulsar "Confirmar la baja": los emails de la tabla, y se cancela.
        await claro.locator(PELIGRO).first.click()
        await claro.locator("#cuentas-confirmar").wait_for()
        res["emails"] = await claro.evaluate(EMAILS)
        res["emails_mutante"] = await con_regla(claro, MUTANTE_EMAILS, EMAILS)
        res["pregunta"] = await claro.evaluate(PREGUNTA)
        await claro.locator("main tbody button.secundario", has_text="Cancelar").click()
        await claro.locator("#cuentas-confirmar").wait_for(state="detached")
    # La lista vacía y la entradilla, al ancho en que se veía la palabra
    # suelta.
    await abrir(claro, "/solicitudes")
    res["lineas"] = await claro.evaluate(LINEAS)
    res["lineas_mutante"] = await con_regla(claro, MUTANTE_LINEAS, LINEAS)
    res["entradilla"] = await claro.evaluate(ENTRADILLA, medida_entradilla)
    res["entradilla_mutante"] = await con_regla(claro, MUTANTE_ENTRADILLA, ENTRADILLA, medida_entradilla)
    # De vuelta a 320 px: el control del ancho de abajo se mide en esta página.
    await claro.set_viewport_size({"width": 320, "height": 640})

    oscuro = await pagina_con(navegador, "oscuro", "dark")
    await oscuro.goto(ORIGEN + "/entrar")
    await h1(oscuro)
    res["fondo_oscuro"] = await oscuro.evaluate(FONDO)
    res["patas_entrar_oscuro"] = await oscuro.evaluate(PATAS, "body")

    # Lo que sigue deja mensajes en la consola a propósito. La comprobación
    # de la consola mira solo hasta aquí.
    res["consola_antes_del_control"] = len(consola)
    # Control del ancho: un elemento de 400 px, puesto con el CSSOM, que la
    # CSP no limita (un atributo style sí lo bloquearía).
    await claro.evaluate("() => { const d = document.createElement('div'); d.style.width = '400px'; "
                         "d.style.height = '1px'; document.body.append(d); }")
    res["ancho_control"] = await claro.evaluate(ANCHO)
    # Control de la consola: una fuente de otro origen deja su violación de
    # font-src.
    await claro.evaluate("() => new FontFace('Ajena', 'url(https://ejemplo.invalid/ajena.woff2)')"
                         ".load().then(() => null, () => null)")
    await asyncio.sleep(1)


asyncio.run(ejecutar_personal(pasos_estetica))
'''

# q) El sitio del denunciante (8444) en Chromium, a 320 px: la hoja de
# proxy/estatico/canario.css aplicada a sus páginas. Recibe el SPKI, el
# identificador de la empresa y el texto de la denuncia que envía por el
# formulario (así también se miran la página de enviada y el expediente). El
# código de seguimiento no sale del navegador.
NAVEGADOR_WEB = NAVEGADOR_COMUN + r'''
spki, identificador, texto_denuncia = sys.argv[1:4]
WEB = "https://localhost:8444"
ANCHO = "() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]"
H1 = "() => document.querySelector('main h1').textContent.trim()"
# Los consejos de anonimato: el texto de cada párrafo y de cada punto, en orden.
AVISO = ("() => { const a = document.querySelector('main div.aviso'); "
         "return a === null ? null : [...a.querySelectorAll('p, li')].map((e) => e.textContent.trim()); }")
FONDO = "() => getComputedStyle(document.body).backgroundColor"
FAMILIA = "() => getComputedStyle(document.body).fontFamily"
# Las fuentes declaradas por la página (@font-face o FontFace).
FUENTES = "() => document.fonts.size"
CANARIO = ("() => { const s = document.querySelector('.barra svg'); "
           "return s === null ? null : [s.getAttribute('class'), s.getAttribute('aria-hidden'), "
           "s.getBoundingClientRect().height > 0]; }")
HOJA = ("[...document.styleSheets].find((s) => s.href !== null "
        "&& new URL(s.href).pathname === '/estatico/canario.css')")
INSERTAR = "(regla) => { const h = " + HOJA + "; return h.insertRule(regla, h.cssRules.length); }"
QUITAR = "(i) => { " + HOJA + ".deleteRule(i); }"
ALTOS = ("(selectores) => selectores.map((s) => { const e = document.querySelector(s); "
         "return e === null ? null : Math.round(e.getBoundingClientRect().height * 100) / 100; })")
APARIENCIA = "() => getComputedStyle(document.querySelector('main select')).appearance"
# Un bloque de 400 px en main, quitado enseguida: a 320 px tiene que desbordar.
DESBORDE = ("() => { const d = document.createElement('div'); d.style.width = '400px'; d.style.height = '1px'; "
            "document.querySelector('main').append(d); "
            "const r = [document.documentElement.scrollWidth, document.documentElement.clientWidth]; "
            "d.remove(); return r; }")
MUTANTE_ALTO = "input, select, button { line-height: 1.5; }"
MUTANTE_SELECT_NATIVO = "select { appearance: auto; }"


async def con_regla(pagina, regla, medida, argumento=None):
    # Mide con una regla de más al final de la hoja, y la quita.
    indice = await pagina.evaluate(INSERTAR, regla)
    try:
        return await pagina.evaluate(medida, argumento)
    finally:
        await pagina.evaluate(QUITAR, indice)


async def mirar(pagina, nombre):
    res["h1"][nombre] = await pagina.evaluate(H1)
    res["anchos"][nombre] = await pagina.evaluate(ANCHO)


async def enviar(pagina):
    async with pagina.expect_navigation():
        await pagina.click("main form button[type=submit]")


async def pasos(contexto):
    res["h1"], res["anchos"], res["avisos"] = {}, {}, {}
    pagina = await contexto.new_page()
    vigilar(pagina, "web")
    await pagina.set_viewport_size({"width": 320, "height": 640})
    await pagina.emulate_media(color_scheme="light")
    await pagina.goto(WEB + "/")
    await mirar(pagina, "inicio")
    res["avisos"]["inicio"] = await pagina.evaluate(AVISO)
    res["fondo_claro"] = await pagina.evaluate(FONDO)
    res["familia"] = await pagina.evaluate(FAMILIA)
    res["fuentes"] = await pagina.evaluate(FUENTES)
    # Control: una fuente añadida a mano sí se cuenta.
    res["fuentes_control"] = await pagina.evaluate(
        "() => { const f = new FontFace('Control', 'local(Arial)'); document.fonts.add(f); "
        "const n = document.fonts.size; document.fonts.delete(f); return n; }")
    res["canario"] = await pagina.evaluate(CANARIO)
    await pagina.emulate_media(color_scheme="dark")
    res["fondo_oscuro"] = await pagina.evaluate(FONDO)
    await pagina.emulate_media(color_scheme="light")

    await pagina.goto(WEB + "/empresas/" + identificador)
    await mirar(pagina, "formulario")
    res["avisos"]["formulario"] = await pagina.evaluate(AVISO)
    controles = ["#categoria", "main form button[type=submit]"]
    res["altos_formulario"] = await pagina.evaluate(ALTOS, controles)
    res["altos_formulario_mutante"] = await con_regla(pagina, MUTANTE_SELECT_NATIVO, ALTOS, controles)
    res["apariencia"] = [await pagina.evaluate(APARIENCIA)]
    await pagina.emulate_media(forced_colors="active")
    res["apariencia"].append(await pagina.evaluate(APARIENCIA))
    await pagina.emulate_media(forced_colors="none")
    await pagina.select_option("#categoria", index=1)
    await pagina.fill("#texto", texto_denuncia)
    await enviar(pagina)
    await mirar(pagina, "creada")
    codigo = (await pagina.text_content(".codigo code")).strip()

    await pagina.goto(WEB + "/seguimiento")
    await mirar(pagina, "seguimiento")
    res["avisos"]["seguimiento"] = await pagina.evaluate(AVISO)
    controles = ["#codigo", "main form button[type=submit]"]
    res["altos_seguimiento"] = await pagina.evaluate(ALTOS, controles)
    res["altos_seguimiento_mutante"] = await con_regla(pagina, MUTANTE_ALTO, ALTOS, controles)
    await pagina.fill("#codigo", codigo)
    await enviar(pagina)
    await mirar(pagina, "expediente")
    res["texto_expediente"] = (await pagina.text_content("main .texto")).strip()
    res["ancho_control"] = await pagina.evaluate(DESBORDE)

    # Control de la consola: una imagen de otro origen deja su violación de
    # la CSP (default-src 'none').
    res["consola_antes_del_control"] = len(consola)
    await pagina.evaluate("() => { const i = document.createElement('img'); "
                          "i.src = 'https://ejemplo.invalid/x.png'; document.querySelector('main').append(i); }")
    await asyncio.sleep(1)


asyncio.run(ejecutar(spki, pasos))
'''


# s) El aviso de inactividad en Chromium. Recibe el SPKI, el identificador,
# el email, la contraseña, el secreto TOTP y el último paso usado del admin.
# El reloj de las páginas es el de Playwright (clock.install, antes de abrir
# ninguna): avanza solo y fast_forward lo adelanta. El del servidor no se
# toca: la sesión sigue viva en la base de datos y "Seguir conectado" renueva
# de verdad. Dos pestañas del mismo contexto comparten las cookies y el
# BroadcastChannel, como dos pestañas del mismo navegador.
NAVEGADOR_INACTIVIDAD = NAVEGADOR_PERSONAL + r'''
spki, identificador, email_admin, contrasena_admin, secreto_admin, paso_admin = sys.argv[1:7]
usados[secreto_admin] = int(paso_admin)
RENOVACION = "/v1/personal/sesiones/renovacion"
CIERRE = "/v1/personal/sesiones/actual"
DIALOGO = "dialog.aviso-sesion"
# El elemento con el foco: etiqueta, id y texto (el del <body>, vacío).
ACTIVO = ("() => { const e = document.activeElement; "
          "return e === null ? null : [e.tagName, e.id, e === document.body ? '' : e.textContent.trim()]; }")


def contar(marca, metodo, ruta_api):
    return len([e for e in eventos[marca:]
                if e["tipo"] == "peticion" and e["metodo"] == metodo and e["ruta"] == ruta_api])


async def abierto(pagina):
    return await pagina.evaluate("(s) => { const d = document.querySelector(s); return d === null ? null : d.open; }",
                                 DIALOGO)


async def esperar_abierto(pagina, valor):
    # Lo que haya al cabo de 10 s: si no llega, el informe dice qué había.
    try:
        await pagina.wait_for_function(
            "([s, v]) => { const d = document.querySelector(s); return d !== null && d.open === v; }",
            arg=[DIALOGO, valor], timeout=10000)
    except Exception:
        pass
    return await abierto(pagina)


async def aviso_entrar(pagina):
    await pagina.wait_for_url(ORIGEN + "/entrar", timeout=15000)
    aviso = pagina.locator("#entrar-cierre")
    await aviso.wait_for()
    try:
        await pagina.wait_for_function(
            "() => document.activeElement !== null && document.activeElement.id === 'entrar-cierre'", timeout=5000)
    except Exception:
        pass
    return [await aviso.get_attribute("role"), await aviso.inner_text(), await pagina.evaluate(ACTIVO)]


async def pasos_inactividad(navegador):
    contexto = await navegador.new_context()
    await contexto.clock.install()
    a = await contexto.new_page()
    vigilar(a, "a")
    paginas["a"] = a
    b = await contexto.new_page()
    vigilar(b, "b")
    paginas["b"] = b
    await entrar(a, email_admin, contrasena_admin, secreto_admin)
    marca_nav = await marca_antes("renovaciones_solas_nav")
    res["inicio_b"] = await abrir(b, "/inicio")
    await esperar_respuestas(marca_nav, ["/v1/personal/yo"])

    # 12:50 sin peticiones: aún no hay aviso. 13:05: en las dos pestañas.
    marca = await marca_antes("renovaciones_solas")
    guardar_ventana("renovaciones_solas", marca_nav, marca)
    await contexto.clock.fast_forward(770000)
    await asyncio.sleep(1)
    res["antes"] = [await abierto(a), await abierto(b)]
    await contexto.clock.fast_forward(15000)
    await a.bring_to_front()
    res["aviso"] = [await esperar_abierto(a, True), await esperar_abierto(b, True)]
    res["dialogo"] = await a.get_by_role("dialog", name="¿Sigue ahí?").count()
    res["texto_aviso"] = await a.locator("#aviso-sesion-texto").inner_text()
    res["foco_aviso"] = await a.evaluate(ACTIVO)
    res["renovaciones_solas"] = contar(marca, "POST", RENOVACION)

    # "Seguir conectado" en a: una renovación, y el aviso se va de las dos.
    marca = await marca_antes("seguir")
    await a.get_by_role("button", name="Seguir conectado", exact=True).click()
    res["tras_seguir"] = [await esperar_abierto(a, False), await esperar_abierto(b, False)]
    res["renovaciones_seguir"] = contar(marca, "POST", RENOVACION)
    res["rutas_tras_seguir"] = [ruta(a.url), ruta(b.url)]

    # Pasados los 15 minutos desde esa renovación: las dos a /entrar.
    marca = await marca_antes("vencida")
    await contexto.clock.fast_forward(901000)
    res["vencida_a"] = await aviso_entrar(a)
    res["vencida_b"] = await aviso_entrar(b)
    res["vencida_peticiones"] = [contar(marca, "POST", RENOVACION), contar(marca, "DELETE", CIERRE)]
    await a.reload()
    await h1(a)
    res["tras_recargar"] = await a.locator("#entrar-cierre").count()

    # Una sesión cerrada por otra causa: la cierra a propósito la pestaña a.
    await entrar(a, email_admin, contrasena_admin, secreto_admin)
    res["control_b"] = await abrir(b, "/denuncias")
    await a.get_by_role("button", name="Cerrar la sesión", exact=True).click()
    await a.wait_for_url(ORIGEN + "/entrar")
    await h1(a)
    res["cierre_propio"] = await a.locator("#entrar-cierre").count()
    await ir_por_menu(b, "Auditoría")
    res["cerrada_b"] = await aviso_entrar(b)
    res["ultimo_paso_admin"] = usados[secreto_admin]

    # Control de la consola: una conexión a otro origen sí deja su violación.
    res["consola_antes_del_control"] = len(consola)
    await a.evaluate("fetch('https://ejemplo.invalid/').catch(() => null)")
    await asyncio.sleep(1)


asyncio.run(ejecutar_personal(pasos_inactividad))
'''
# Los textos, literales (spa/src/app/armazon y nucleo/caducidad.ts).
TEXTO_AVISO_S = "Por inactividad, su sesión se cerrará en menos de 2 minutos."
AVISO_INACTIVIDAD_S = "Su sesión se ha cerrado por inactividad. Vuelva a entrar."
AVISO_CERRADA_S = "Su sesión se ha cerrado. Vuelva a entrar."


# r) El acceso con Google en Chromium. Recibe el SPKI, el identificador, el
# email, la contraseña, el secreto TOTP y el último paso usado del admin. Dos
# partes: con la pila real, donde Google no está configurado, y con
# respuestas simuladas (route de Playwright) de las rutas que dependen de
# Google, con los cuerpos copiados del contrato de app/rutas_externo.py. La
# página de Google también se simula: ninguna petición sale a internet.
NAVEGADOR_EXTERNO = NAVEGADOR_PERSONAL + r'''
import urllib.parse
spki, identificador, email_admin, contrasena_admin, secreto_admin, paso_admin = sys.argv[1:7]
usados[secreto_admin] = int(paso_admin)
INICIO = "/v1/personal/externo/google/inicio"
SESION_EXTERNA = "/v1/personal/sesiones/externa"
VINCULO = "/v1/personal/externo/google/vinculo"
GOOGLE = "https://accounts.google.com/o/oauth2/v2/auth?client_id=prueba&state=prueba"
AJENA = "https://evil.invalid/o/oauth2/v2/auth?state=prueba"
# app/rutas_externo.py: MENSAJE_SIN_DISPOSITIVO y MENSAJES_DUPLICADO["identidad"].
SIN_DISPOSITIVO = ("no se puede entrar con ese proveedor en esa empresa desde este navegador; "
                   "revise la empresa o, la primera vez, entre con su contraseña y su código")
DUPLICADO = "esa cuenta externa ya está vinculada a otra cuenta de la empresa"
# El 503 de la API con el broker parado (primera ejecución de r, 25 oct).
NO_DISPONIBLE = "servicio ocupado; inténtelo de nuevo en unos segundos"
# Los botones de primer nivel del formulario de /entrar, en orden: [tipo,
# clases, texto]. El "Mostrar" va dentro de su campo y no cuenta.
BOTONES = ("() => [...document.querySelectorAll('main form > button')]"
           ".map((b) => [b.type, b.className, b.textContent.trim()])")
# El aviso de la vuelta: [role, texto, si tiene el foco], o None.
VUELTA = ("() => { const e = document.querySelector('#entrar-vuelta'); return e === null ? null : "
          "[e.getAttribute('role'), e.textContent.trim(), document.activeElement === e]; }")
URL = "() => location.pathname + location.search"
OCUPADO = "() => document.querySelector('main button.externo').getAttribute('aria-disabled')"


async def google_falso(peticion_ruta):
    await peticion_ruta.fulfill(status=200, content_type="text/html; charset=utf-8",
                                body="<!doctype html><title>Google simulado</title><p>Google simulado</p>")


def peticiones_api(marca):
    return [[e["metodo"], e["ruta"]] for e in api_desde(marca) if e["tipo"] == "peticion"]


def respuestas_api(marca):
    return [[e["metodo"], e["ruta"], e["estado"]] for e in api_desde(marca) if e["tipo"] == "respuesta"]


async def resultado_vinculo(pagina):
    aviso = pagina.locator("#vinculos-resultado")
    await aviso.wait_for()
    return [await aviso.get_attribute("role"), (await aviso.inner_text()).strip()]


async def pasos_externo(navegador):
    # 1. La pila real: los secretos de Google llevan su marcador
    # (scripts/generar_secretos.py) y la API no anuncia ningún proveedor.
    real = await pagina_nueva(navegador, "real")
    marca = await marca_antes("proveedores_real")
    await real.goto(ORIGEN + "/entrar")
    await h1(real)
    await real.wait_for_load_state("networkidle")
    res["proveedores_real"] = [e[2] for e in respuestas_api(marca) if e[1] == PROVEEDORES]
    res["proveedores_cuerpo"] = await real.evaluate("fetch('" + PROVEEDORES + "').then((r) => r.json())")
    res["botones_real"] = await real.evaluate(BOTONES)

    # La vuelta: dos valores de la lista y dos que no están en ella.
    for clave, valor in (("cancelado", "cancelado"), ("fallido", "fallido"),
                         ("script", "<script>alert(1)</script>"), ("pendiente", "pendiente")):
        await real.goto(ORIGEN + "/entrar?externo=" + urllib.parse.quote(valor))
        await h1(real)
        await asyncio.sleep(0.5)
        res["vuelta_" + clave] = await real.evaluate(VUELTA)
        res["url_" + clave] = await real.evaluate(URL)

    # /entrar/codigo sin ticket: el 401 uniforme.
    marca_nav = await marca_antes("codigo_nav")
    await real.goto(ORIGEN + "/entrar/codigo")
    await esperar_respuestas(marca_nav, [])
    await h1(real)
    marca = await marca_antes("codigo")
    guardar_ventana("codigo", marca_nav, marca)
    async with real.expect_response(lambda r: ruta(r.url) == SESION_EXTERNA) as info:
        await real.get_by_label(CODIGO).fill("000000")
        await real.get_by_role("button", name="Entrar", exact=True).click()
    respuesta = await info.value
    res["codigo_estado"] = respuesta.status
    res["codigo_www"] = await respuesta.header_value("www-authenticate")
    await real.get_by_role("alert").wait_for()
    res["codigo_alerta"] = (await real.get_by_role("alert").inner_text()).strip()
    await asyncio.sleep(1)
    res["codigo_api"] = peticiones_api(marca)

    # Mi cuenta sin proveedores, y la vuelta de un vínculo sin ticket.
    admin = await pagina_nueva(navegador, "admin")
    await entrar(admin, email_admin, contrasena_admin, secreto_admin)
    marca_nav = await marca_antes("pendiente_nav")
    await abrir(admin, "/cuenta/externas")
    await esperar_respuestas(marca_nav, ["/v1/personal/yo", PROVEEDORES])
    res["cuenta_avisos_real"] = await admin.locator("app-vinculos .aviso").all_inner_texts()
    res["cuenta_formularios_real"] = await admin.locator("app-vinculos form").count()
    marca = await marca_antes("pendiente")
    guardar_ventana("pendiente", marca_nav, marca)
    await admin.goto(ORIGEN + "/cuenta/externas?vinculo=pendiente")
    await h1(admin)
    res["pendiente_real"] = await resultado_vinculo(admin)
    res["pendiente_url"] = await admin.evaluate(URL)
    await admin.wait_for_load_state("networkidle")
    res["pendiente_api"] = respuestas_api(marca)
    # Recargar con la URL ya limpia no repite el POST.
    marca = await marca_antes("recarga")
    await admin.reload()
    await h1(admin)
    await admin.wait_for_load_state("networkidle")
    res["recarga_api"] = peticiones_api(marca)

    # 2. Respuestas simuladas. El broker caído: la API da 503 a la lista
    # (el cuerpo es el que da con el broker parado). /entrar no pinta botón
    # ni error; Mi cuenta enseña el error sin role=alert.
    await simular(admin, PROVEEDORES, 503, {"detalle": NO_DISPONIBLE})
    marca_nav = await marca_antes("caida_entrar_nav")
    await abrir(admin, "/cuenta/externas")
    await esperar_respuestas(marca_nav, ["/v1/personal/yo", PROVEEDORES])
    lista = admin.locator("#vinculos-lista")
    await lista.wait_for()
    res["caida_cuenta"] = [(await lista.inner_text()).strip(), await lista.get_attribute("role"),
                           await admin.locator("app-vinculos [role=alert]").count(),
                           await admin.locator("app-vinculos form").count()]
    caida = await pagina_nueva(navegador, "caida")
    await simular(caida, PROVEEDORES, 503, {"detalle": NO_DISPONIBLE})
    marca = await marca_antes("caida_entrar")
    guardar_ventana("caida_entrar", marca_nav, marca)
    await caida.goto(ORIGEN + "/entrar")
    await h1(caida)
    await caida.wait_for_load_state("networkidle")
    res["caida_entrar"] = [[e[2] for e in respuestas_api(marca) if e[1] == PROVEEDORES], await caida.evaluate(BOTONES),
                           await caida.locator("main .error, main .aviso, main [role=alert]").count()]

    # Mi cuenta con Google anunciado y un 409 al completar el vínculo.
    await simular(admin, PROVEEDORES, 200, {"proveedores": ["google"]})
    await simular(admin, VINCULO, 409, {"detalle": DUPLICADO})
    await admin.goto(ORIGEN + "/cuenta/externas?vinculo=pendiente")
    await h1(admin)
    res["vinculo_409"] = await resultado_vinculo(admin)
    await admin.locator("app-vinculos form").first.wait_for()
    res["cuenta_avisos_simulada"] = await admin.locator("app-vinculos .aviso").all_inner_texts()
    res["cuenta_formularios_simulada"] = await admin.locator("app-vinculos form").count()

    # /entrar con Google anunciado.
    sim = await pagina_nueva(navegador, "simulada")
    await simular(sim, PROVEEDORES, 200, {"proveedores": ["google"]})
    marca_nav = await marca_antes("sin_empresa_nav")
    await sim.goto(ORIGEN + "/entrar")
    await esperar_respuestas(marca_nav, [PROVEEDORES])
    await h1(sim)
    boton = sim.get_by_role("button", name="Iniciar sesión con Google")
    await boton.wait_for()
    res["botones_simulada"] = await sim.evaluate(BOTONES)
    res["g_oculta"] = await sim.evaluate(
        "document.querySelector('main button.externo svg')?.getAttribute('aria-hidden') ?? null")
    # Sin empresa: el aviso nativo del campo y ninguna petición.
    marca = await marca_antes("sin_empresa")
    guardar_ventana("sin_empresa", marca_nav, marca)
    await boton.click()
    await asyncio.sleep(0.5)
    res["sin_empresa_api"] = peticiones_api(marca)
    res["sin_empresa_falta"] = await sim.evaluate("document.querySelector('#entrar-empresa').validity.valueMissing")
    # Con empresa y sin dispositivo de confianza: el 409.
    await simular(sim, INICIO, 409, {"detalle": SIN_DISPOSITIVO})
    await sim.get_by_label("Empresa").fill(identificador)
    marca = await marca_antes("con_empresa")
    await boton.click()
    await sim.get_by_role("alert").wait_for()
    res["con_empresa_api"] = peticiones_api(marca)
    res["inicio_409"] = (await sim.get_by_role("alert").inner_text()).strip()
    # Una URL de otro origen: no se navega.
    await simular(sim, INICIO, 200, {"url": AJENA})
    marca = await marca_antes("ajena")
    await boton.click()
    res["ajena_alerta"] = (await esperar_otro(sim, "main [role=alert]", res["inicio_409"])).strip()
    await asyncio.sleep(0.5)
    res["ajena_url"] = await sim.evaluate(URL)
    res["ajena_salidas"] = [e["ruta"] for e in eventos[marca:]
                            if e["tipo"] == "peticion" and e["ruta"].startswith("https://evil.invalid")]
    # Control: la de Google sí (la página de Google es la simulada).
    await simular(sim, INICIO, 200, {"url": GOOGLE})
    await sim.context.route("https://accounts.google.com/**", google_falso)
    await boton.click()
    await sim.wait_for_url("https://accounts.google.com/**")
    res["google_url"] = sim.url

    # bfcache: el botón ocupado se libera con pageshow persisted. Se simula
    # el evento: si Chromium restaura o no de la bfcache una página no-store
    # no depende de la SPA.
    bf = await pagina_nueva(navegador, "bfcache")
    await simular(bf, PROVEEDORES, 200, {"proveedores": ["google"]})
    retenidas = []

    async def retener(peticion_ruta):
        retenidas.append(peticion_ruta)

    await bf.context.route(ORIGEN + INICIO, retener)
    await bf.goto(ORIGEN + "/entrar")
    await h1(bf)
    await bf.get_by_role("button", name="Iniciar sesión con Google").wait_for()
    await bf.get_by_label("Empresa").fill(identificador)
    await bf.get_by_role("button", name="Iniciar sesión con Google").click()
    # Con un locator y no con wait_for_function: una expresión en texto se
    # evalúa con eval dentro de la página, y la CSP (sin 'unsafe-eval') y
    # Trusted Types la bloquean.
    await bf.locator("main button.externo[aria-disabled='true']").wait_for()
    res["bf_ocupado"] = await bf.evaluate(OCUPADO)
    await bf.evaluate("window.dispatchEvent(new PageTransitionEvent('pageshow', {persisted: false}))")
    await asyncio.sleep(0.3)
    res["bf_no_persistida"] = await bf.evaluate(OCUPADO)
    await bf.evaluate("window.dispatchEvent(new PageTransitionEvent('pageshow', {persisted: true}))")
    await asyncio.sleep(0.3)
    res["bf_persistida"] = await bf.evaluate(OCUPADO)
    for retenida in retenidas:
        await retenida.abort()

    res["ultimo_paso_admin"] = usados[secreto_admin]
    # Control de la consola: una conexión a otro origen sí deja su violación.
    res["consola_antes_del_control"] = len(consola)
    await admin.evaluate("fetch('https://ejemplo.invalid/').catch(() => null)")
    await asyncio.sleep(1)


asyncio.run(ejecutar_personal(pasos_externo))
'''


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


def ejecutar(args, timeout=900, entrada=None):
    # check=False explícito: el código de salida se comprueba en cada llamada.
    r = subprocess.run(args, capture_output=True, timeout=timeout, check=False, input=entrada)
    return R(r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace"))


def dc(*args, timeout=900):
    return ejecutar(BASE + list(args), timeout=timeout)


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


def montaje(origen, destino):
    return ["--mount", f"type=bind,src={origen},dst={destino},readonly"]


TEMPORAL = None
CA_LOCAL = None
IMAGEN_PROXY = ""
IMAGEN_API = ""
IMAGEN_MUTANTE = f"{PROYECTO}_mutante"
IMAGEN_MUTANTE_XSS = f"{PROYECTO}_mutante_xss"
IMAGEN_MUTANTE_XSS_AUDITORIA = f"{PROYECTO}_mutante_xss_auditoria"
IMAGEN_MUTANTE_FOCO = f"{PROYECTO}_mutante_foco"
IMAGEN_MUTANTE_GUARDA = f"{PROYECTO}_mutante_guarda"
IMAGEN_PRUEBAS = f"{PROYECTO}_pruebas"
SPKI_INTERMEDIA = ""
SPKI_RAIZ = ""
IDENTIFICADOR = ""
INVITACION = ""
# Lo que i) deja para j): el secreto TOTP del admin (nunca se escribe en la
# salida) y el último paso TOTP usado.
SECRETO_ADMIN = ""
ULTIMO_PASO = -1


def peticion(metodo, ruta, puerto=PUERTO_SPA, cabeceras=None, datos=None):
    """Petición al proxy publicado en 127.0.0.1 con SNI localhost y TLS
    validado contra la raíz de Caddy. Devuelve (estado, {cabecera en
    minúsculas: [valores]}, cuerpo). La ruta se envía tal cual. datos, si lo
    hay, va como cuerpo JSON."""
    cuerpo = b"" if datos is None else json.dumps(datos).encode("utf-8")
    contexto = ssl.create_default_context(cafile=str(CA_LOCAL))
    s = socket.create_connection(("127.0.0.1", puerto), timeout=30)
    c = http.client.HTTPConnection("localhost", puerto, timeout=30)
    c.sock = contexto.wrap_socket(s, server_hostname="localhost")
    c.putrequest(metodo, ruta, skip_host=True, skip_accept_encoding=True)
    c.putheader("Host", f"localhost:{puerto}")
    c.putheader("Content-Length", str(len(cuerpo)))
    if datos is not None:
        c.putheader("Content-Type", "application/json")
    for nombre, valor in (cabeceras or {}).items():
        c.putheader(nombre, valor)
    c.endheaders(cuerpo or None)
    r = c.getresponse()
    leido = r.read()
    valores = {}
    for nombre, valor in r.getheaders():
        valores.setdefault(nombre.lower(), []).append(valor)
    c.close()
    return r.status, valores, leido


def una(cabeceras, nombre):
    """El valor de una cabecera que debe aparecer una sola vez, o None."""
    lista = cabeceras.get(nombre) or []
    return lista[0] if len(lista) == 1 else None


def en_linea(html):
    """Lo que hay en línea en un HTML: [(qué, cuántas veces)]."""
    return [(nombre, len(patron.findall(html))) for nombre, patron in EN_LINEA.items() if patron.search(html)]


def spki_de(pem):
    """SHA-256 en base64 del SubjectPublicKeyInfo de un certificado PEM, el
    formato de --ignore-certificate-errors-spki-list. Recorre el DER a mano:
    Certificate > tbsCertificate > [version], serial, firma, emisor, validez,
    sujeto y, después, la clave pública."""
    der = base64.b64decode("".join(linea for linea in pem.splitlines() if linea and not linea.startswith("-----")))

    def elemento(i):
        longitud = der[i + 1]
        i += 2
        if longitud & 0x80:
            octetos = longitud & 0x7F
            longitud = int.from_bytes(der[i:i + octetos], "big")
            i += octetos
        return i, i + longitud

    i, _ = elemento(0)
    i, _ = elemento(i)
    if der[i] == 0xA0:
        i = elemento(i)[1]
    for _ in range(5):
        i = elemento(i)[1]
    fin = elemento(i)[1]
    return base64.b64encode(hashlib.sha256(der[i:fin]).digest()).decode()


def en_imagen(imagen, orden, timeout=120):
    """Una orden de shell en un contenedor desechable de la imagen, sin red y
    con la raíz de solo lectura."""
    return ejecutar(["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
                     "--security-opt", "no-new-privileges", "--entrypoint", "sh", imagen, "-c", orden], timeout=timeout)


def pruebas_unitarias(imagen, red="none"):
    """Vitest en la etapa de compilación. Sin red: un paquete de pruebas
    malicioso no puede sacar nada (docs/threat-model.md, 6.11). Sin --read-only:
    Angular y Vitest escriben su caché en /spa, que es del usuario node."""
    return ejecutar(["docker", "run", "--rm", "--network", red, "--cap-drop", "ALL", "--security-opt",
                     "no-new-privileges", "--entrypoint", "sh", imagen, "-c", ORDEN_PRUEBAS], timeout=900)


def compilacion(contexto_spa, etiqueta):
    """Construye la etapa de compilación del proxy con contexto_spa como
    contexto spa (el repositorio no se toca)."""
    r = ejecutar(["docker", "build", "-q", "--target", "compilacion", "--build-context", f"spa={contexto_spa}",
                  "-f", str(RAIZ / "proxy" / "Dockerfile"), "-t", etiqueta, str(RAIZ / "proxy")], timeout=1800)
    if r.rc != 0:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-500:]!r}")
        raise Parada(f"no se pudo construir la etapa de compilacion ({etiqueta})")


def certificados_correo(destino):
    """Escribe en destino la CA de la batería (ca_correo.pem), el certificado de
    Mailpit (nombre mailpit, firmado por esa CA) y su clave. Se generan aquí,
    en el directorio temporal, y nunca se usan los ficheros de secrets/: el
    cartero solo confía en esta CA, y la clave de la CA se descarta al firmar.
    Lleva SKI y AKI porque el contexto por defecto de Python puede exigirlos."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    def nombre(texto):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, texto)])

    ahora = datetime.datetime.now(datetime.UTC)
    desde, hasta = ahora - datetime.timedelta(minutes=5), ahora + datetime.timedelta(days=1)
    clave_ca = ec.generate_private_key(ec.SECP256R1())
    ca = (x509.CertificateBuilder().subject_name(nombre("Canario bateria CA del correo"))
          .issuer_name(nombre("Canario bateria CA del correo"))
          .public_key(clave_ca.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(desde).not_valid_after(hasta)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                       crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(clave_ca.public_key()), critical=False)
          .sign(clave_ca, hashes.SHA256()))
    clave = ec.generate_private_key(ec.SECP256R1())
    certificado = (x509.CertificateBuilder().subject_name(nombre("mailpit")).issuer_name(ca.subject)
                   .public_key(clave.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(desde).not_valid_after(hasta)
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName("mailpit")]), critical=False)
                   .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                   .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(clave_ca.public_key()),
                                  critical=False)
                   .sign(clave_ca, hashes.SHA256()))
    (destino / "ca_correo.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (destino / "mailpit_certificado.pem").write_bytes(certificado.public_bytes(serialization.Encoding.PEM))
    (destino / "mailpit_clave.pem").write_bytes(clave.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def copia_de_spa(nombre):
    """Copia de spa/ sin lo que genera un build o una instalación local."""
    copia = TEMPORAL / nombre
    shutil.copytree(RAIZ / "spa", copia, ignore=shutil.ignore_patterns("node_modules", "dist", ".angular"))
    return copia


def navegador(nombre, script, argumentos, ficheros=None):
    """Ejecuta un script de Playwright en Chromium y devuelve su JSON, o None.
    El navegador comparte la red del contenedor de Caddy: localhost:8445 es
    Caddy, con el mismo Host y el mismo SNI que desde el host. Mínimo
    privilegio: pwuser, raíz de solo lectura y sin capacidades (Playwright
    lanza Chromium sin su sandbox por defecto). La red la usa pip. Si falla,
    solo se informa de stderr: stdout puede llevar el secreto TOTP de i).
    ficheros ({nombre: bytes}) van junto al script, en /prueba."""
    directorio = TEMPORAL / nombre
    directorio.mkdir()
    (directorio / "navegador.py").write_text(script, encoding="utf-8", newline="\n")
    (directorio / "requisitos.txt").write_text(REQUISITOS_PLAYWRIGHT, encoding="utf-8", newline="\n")
    for nombre_fichero, contenido in (ficheros or {}).items():
        (directorio / nombre_fichero).write_bytes(contenido)
    caddy = dc("ps", "-q", "caddy").out.strip()
    # C1: modos del directorio del script de Playwright, recién escrito y
    # montado de solo lectura en /prueba.
    fijar_modos([directorio])
    r = ejecutar(["docker", "run", "--rm", "--network", f"container:{caddy}", "--user", USUARIO_PLAYWRIGHT,
                  "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--shm-size", "512m",
                  "--tmpfs", "/tmp:size=600m,exec", "-e", "HOME=/tmp", *montaje(directorio, "/prueba"),
                  "--entrypoint", "sh", IMG_PLAYWRIGHT, "-c",
                  ("pip install -q --disable-pip-version-check --no-deps --only-binary :all: --require-hashes "
                   "--target /tmp/pw -r /prueba/requisitos.txt && python3 -I /prueba/navegador.py \"$@\""),
                  "navegador", *argumentos], timeout=1200)
    try:
        return json.loads(r.out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        p(f"   el navegador no devolvio resultado (codigo {r.rc}): {r.err.strip()[-800:]!r}")
        return None


def totp(clave, paso, digitos=6):
    """TOTP propio de la batería (RFC 6238 sobre RFC 4226), independiente de
    app/cripto.py."""
    mac = hmac.new(clave, paso.to_bytes(8, "big"), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    return f"{(int.from_bytes(mac[o:o + 4], 'big') & 0x7FFFFFFF) % 10 ** digitos:0{digitos}d}"


def codigo_tras(secreto, paso_usado):
    """El código del primer paso posterior a paso_usado (un código solo vale
    una vez): espera si hace falta."""
    while int(time.time()) // 30 <= paso_usado:
        time.sleep(30 - time.time() % 30 + 0.5)
    return totp(base64.b32decode(secreto), int(time.time()) // 30)


def respuestas(eventos):
    """(método, ruta, estado) de las respuestas de la API, en orden."""
    return [(e["metodo"], e["ruta"], e["estado"]) for e in eventos if e["tipo"] == "respuesta"]


def en_reposo(res, *claves):
    """C2d (plan diez v3.4, §5.1): las marcas de claves se tomaron con la red
    /v1/ en reposo (marca_antes dejó su lista vacía en res["reposo"]). Una
    marca que falta (el recorrido se cortó antes) o con peticiones abiertas
    al vencer PLAZO_REPOSO_S no lo está: sus oráculos dan SIN CONCLUSION,
    nunca PASA ni FALLA."""
    reposo = res.get("reposo") or {}
    return all(reposo.get(clave) == [] for clave in claves)


def oraculos_ventana(script, res, rutas=None):
    """C2d (plan diez v3.3, §5.1; v3.4, §5.1; v3.5, §4 Q5): una línea por
    navegación del inventario de script (y por vuelta, si la fila las tiene):
    los eventos /v1/ entre la marca de antes de navegar y la del clic son
    exactamente los esperados, según ventana_navegacion. rutas sustituye las
    rutas con un hueco del inventario ("{d2}"). Control: la ventana existe,
    ventana_navegacion puede juzgarla y las dos marcas se tomaron con la red
    en reposo; si no, SIN CONCLUSION."""
    sustituir = rutas or {}
    ventanas, reposo = res.get("ventanas") or {}, res.get("reposo") or {}
    # QA M2: cada marca que no llegó al reposo se publica con la primera
    # petición abierta (método y ruta, sin cuerpos), para diagnosticar al
    # vuelo una petición huérfana. Sus oráculos ya son SIN CONCLUSION.
    seccion = next((f["linea"].split(")")[0] for f in INVENTARIO_MARCAS if f["script"] == script and "linea" in f), "?")
    for clave, abiertas in sorted(reposo.items()):
        if abiertas:
            sinc(f"{seccion}) la marca {clave} no llego al reposo en su plazo: {abiertas[0][0]} {abiertas[0][1]} "
                 f"sin cierre (y {len(abiertas) - 1} mas)")
    for fila in INVENTARIO_MARCAS:
        if fila["script"] != script or fila["navegacion"] is None:
            continue
        esperados = [(metodo, sustituir.get(ruta_api, ruta_api), estado)
                     for metodo, ruta_api, estado in fila["esperados"]]
        for vuelta in fila.get("vueltas", (None,)):
            clave = fila["marca"] if vuelta is None else f"{fila['marca']}/{vuelta}"
            clave_nav = fila["marca"] + "_nav" if vuelta is None else f"{fila['marca']}_nav/{vuelta}"
            texto = fila["linea"] if vuelta is None else f"{fila['linea']}, {vuelta}"
            eventos_ventana = ventanas.get(clave)
            veredicto_ventana, vistos = ventana_navegacion(eventos_ventana or [], esperados)
            negativo(f"{texto} ({vistos})", veredicto_ventana == "PASA",
                     eventos_ventana is not None and veredicto_ventana != "SIN CONCLUSION"
                     and en_reposo(res, clave_nav, clave),
                     f"control: ventana {eventos_ventana is not None}, veredicto {veredicto_ventana}, "
                     f"abiertas {reposo.get(clave_nav)} y {reposo.get(clave)}")


def senales_csp(mensajes):
    return [m for m in mensajes if any(s in m for s in SENALES_CSP)]


# Lector del buzón de Mailpit por su API HTTP, desde la red correo (la única
# donde está), como en tests/security/verificar_registro.py. Los correos
# llegan por el cartero, con su pie al final del texto: las comprobaciones
# buscan con regex el enlace y no comparan el texto entero.
LECTOR_CORREO = r'''
import json, urllib.request
base = "http://mailpit:8025/api/v1"
lista = json.load(urllib.request.urlopen(base + "/messages?limit=1000", timeout=10))
salida = []
for m in lista.get("messages") or []:
    d = json.load(urllib.request.urlopen(base + "/message/" + m["ID"], timeout=10))
    salida.append({"para": [a["Address"] for a in d.get("To") or []], "asunto": d.get("Subject"),
                   "texto": d.get("Text")})
print(json.dumps(salida))
'''


def buzon():
    r = ejecutar(["docker", "run", "--rm", "--network", f"{PROYECTO}_correo", "--read-only", "--cap-drop", "ALL",
                  "--security-opt", "no-new-privileges", "--entrypoint", "python", IMAGEN_API, "-c", LECTOR_CORREO])
    try:
        return json.loads(r.out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-400:]!r}")
        raise Parada("no se pudo leer el buzon de Mailpit") from None


# ---------------------------------------------------------------------------
# Secciones
# ---------------------------------------------------------------------------
INDICE = b""
MAIN = ""
ESTILOS = ""


def imagen_de(servicio):
    return ejecutar(["docker", "inspect", "--format", "{{.Config.Image}}",
                     dc("ps", "-q", servicio).out.strip()]).out.strip()


def seccion_a():
    global CA_LOCAL, IMAGEN_PROXY, IMAGEN_API, IDENTIFICADOR, INVITACION
    p("=== a) arranque de la pila (la imagen del proxy compila la SPA) y alta de la empresa y su admin")
    pasa(totp(b"12345678901234567890", 59 // 30, 8) == "94287082", "a) el TOTP de la bateria cumple RFC 6238")
    # Antes de arrancar: los secretos de Google salen del directorio temporal
    # y no de secrets/. Si no, PARADA y no se levanta nada, para que las
    # credenciales reales no lleguen a la pila de pruebas. Solo se imprimen
    # las dos rutas, nunca la configuración entera.
    r = dc("config", "--format", "json")
    try:
        definidos = json.loads(r.out)["secrets"]
        rutas = {nombre: definidos[nombre]["file"] for nombre in SECRETOS_GOOGLE}
    except (ValueError, KeyError, TypeError):
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-300:]!r}")
        raise Parada("docker compose config no da los secretos de Google") from None
    temporales = all(pathlib.Path(ruta).resolve() == (TEMPORAL / "secretos_google" / nombre).resolve()
                      for nombre, ruta in rutas.items())
    if not temporales:
        raise Parada(f"los secretos de Google no salen del directorio temporal: {rutas}")
    pasa(True, f"a) el broker monta los marcadores de Google del directorio temporal ({sorted(rutas)})")
    # El broker también: sin él, la API responde 503 a la lista de
    # proveedores, y la pila no sería la de producción (r).
    # C1: modos de db/ (postgres), de los secretos de compose y de los del temporal
    # (Google, correo y la CA del cartero); secrets/ solo se comprueba.
    fijar_modos([RAIZ / "db", RAIZ / "secrets", TEMPORAL / "secretos_google", TEMPORAL / "correo"],
                excluir=("secrets",))
    r = dc("up", "-d", "--build", "--wait", "api", "caddy", "mailpit", "cartero", "broker", timeout=1800)
    p(f"up -d --build --wait api caddy mailpit cartero broker -> codigo {r.rc}")
    if r.rc != 0:
        p(f"   {r.todo.strip()[-1500:]!r}")
        raise Parada("no arranca la pila")
    IMAGEN_PROXY, IMAGEN_API = imagen_de("caddy"), imagen_de("api")
    p(f"imagen del proxy: {IMAGEN_PROXY}")
    registro = dc("logs", "--no-color", "--no-log-prefix", "api").todo
    pasa(TEXTO_LIMITES_PRUEBA in registro,
         f"a) la API usa los limites de prueba y el log lo dice ({TEXTO_LIMITES_PRUEBA!r})")
    CA_LOCAL = TEMPORAL / "root.crt"
    r = dc("cp", f"caddy:{RAIZ_CA}", str(CA_LOCAL))
    if r.rc != 0 or not CA_LOCAL.is_file():
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[:200]!r}")
        raise Parada("no se pudo copiar el certificado raiz del CA de Caddy")
    r = dc("run", "--rm", "-T", "gestion", "alta-empresa", "--nombre", "Empresa SPA", "--zona", "Europe/Madrid")
    alta = PATRON_ALTA.search(r.out)
    if r.rc != 0 or alta is None:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-300:]!r}")
        raise Parada("no se pudo dar de alta la empresa de prueba")
    IDENTIFICADOR = alta.group(2)
    r = dc("run", "--rm", "-T", "gestion", "alta-admin", "--identificador", IDENTIFICADOR, "--email", EMAIL_ADMIN)
    invitacion = PATRON_INVITACION.search(r.out)
    if r.rc != 0 or invitacion is None:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-300:]!r}")
        raise Parada("no se pudo emitir la invitacion del admin")
    INVITACION = invitacion.group(1)
    p(f"   empresa de prueba: {IDENTIFICADOR}")


def seccion_b():
    global INDICE, MAIN, ESTILOS
    p("=== b) cabeceras y tipos del 8445")
    codigo, cab, INDICE = peticion("GET", "/")
    main, estilos = PATRON_MAIN.search(INDICE), PATRON_ESTILOS.search(INDICE)
    if codigo != 200 or main is None or estilos is None:
        raise Parada(f"GET / no devuelve el index.html del build ({codigo}, {INDICE[:200]!r})")
    MAIN, ESTILOS = main.group(1).decode(), estilos.group(1).decode()
    p(f"   index.html carga {MAIN} y {ESTILOS}")
    for etiqueta, ruta, tipo in (("pagina", "/", TIPO_HTML), ("script", f"/{MAIN}", TIPO_JS),
                                 ("estilos", f"/{ESTILOS}", TIPO_CSS), ("error 404", "/main-NOEXISTE.js", TIPO_JSON)):
        _, cab, _ = peticion("GET", ruta)
        pasa(una(cab, "content-type") == tipo, f"b) {etiqueta}: content-type: {cab.get('content-type')!r}")
        for nombre, valor in CABECERAS_SPA.items():
            pasa(una(cab, nombre) == valor, f"b) {etiqueta}: {nombre}: {cab.get(nombre)!r}")
        pasa("server" not in cab, f"b) {etiqueta}: sin cabecera Server")

    # La fuente: la referencia la hoja del build, y Caddy la sirve con su
    # tipo, las mismas cabeceras y los bytes del release fijado.
    _, _, hoja = peticion("GET", f"/{ESTILOS}")
    fuente = PATRON_FUENTE.search(hoja)
    if fuente is None:
        pasa(False, f"b) la hoja {ESTILOS} referencia media/geist-variable-*.woff2 "
                    f"({re.findall(rb'url[(][^)]*[)]', hoja)[:5]})")
        return
    ruta_fuente = "/" + fuente.group(1).decode()
    codigo, cab, cuerpo = peticion("GET", ruta_fuente)
    p(f"   la hoja carga {ruta_fuente}")
    pasa(codigo == 200 and una(cab, "content-type") == TIPO_FUENTE,
         f"b) fuente: {codigo}, content-type: {cab.get('content-type')!r}")
    for nombre, valor in CABECERAS_SPA.items():
        pasa(una(cab, nombre) == valor, f"b) fuente: {nombre}: {cab.get(nombre)!r}")
    pasa("server" not in cab, "b) fuente: sin cabecera Server")
    huella = hashlib.sha256(cuerpo).hexdigest()
    pasa(huella == SHA256_FUENTE, f"b) fuente: es la del release fijado (sha256 {huella[:16]}..., {len(cuerpo)} bytes)")


def seccion_c_e():
    p("=== c) index.html sin nada en linea y e) contexto de compilacion aislado")
    pasa(LANG_ES in INDICE and BASE_HREF in INDICE and FRAGMENTO_SPA in INDICE,
         "c) index.html declara lang=\"es\", <base href=\"/\"> y el aviso de carga dentro de app-root")

    # Mutante y centinelas en una copia de spa/ sin lo que genera un build
    # local. La etapa de compilación se construye con esa copia como contexto
    # spa: el repositorio no se toca.
    copia = TEMPORAL / "spa"
    shutil.copytree(RAIZ / "spa", copia, ignore=shutil.ignore_patterns("node_modules", "dist", ".angular"))
    angular = json.loads((copia / "angular.json").read_text(encoding="utf-8"))
    optimizacion = angular["projects"]["canario-spa"]["architect"]["build"]["configurations"]["production"]["optimization"]
    if optimizacion["styles"].get("inlineCritical") is not False:
        raise Parada("spa/angular.json no tiene inlineCritical en false: el mutante no se puede construir")
    optimizacion["styles"]["inlineCritical"] = True
    (copia / "angular.json").write_text(json.dumps(angular, indent=2), encoding="utf-8", newline="\n")
    with (copia / "src" / "styles.css").open("a", encoding="utf-8", newline="\n") as f:
        f.write(CSS_MUTANTE)
    for centinela in CENTINELAS:
        (copia / centinela).parent.mkdir(parents=True, exist_ok=True)
        (copia / centinela).write_text("centinela\n", encoding="utf-8", newline="\n")
    r = ejecutar(["docker", "build", "-q", "--target", "compilacion", "--build-context", f"spa={copia}",
                  "-f", str(RAIZ / "proxy" / "Dockerfile"), "-t", IMAGEN_MUTANTE, str(RAIZ / "proxy")], timeout=1800)
    if r.rc != 0:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-500:]!r}")
        raise Parada("no se pudo construir la etapa de compilacion del mutante")
    mutante = en_imagen(IMAGEN_MUTANTE, "cat /spa/dist/canario-spa/browser/index.html").out.encode("utf-8")
    real = en_linea(INDICE)
    control = en_linea(mutante)
    p(f"   mutante: {control}")
    negativo(f"c) index.html servido: nada en linea {real}", not real, bool(control),
             f"control: el mutante no tiene nada en linea ({mutante[:200]!r})")

    r = en_imagen(IMAGEN_MUTANTE, "find /spa -name 'centinela*'; test -f /spa/package.json && echo PACKAGE_JSON")
    hallados = [linea for linea in r.out.splitlines() if "centinela" in linea]
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {r.todo.strip()[-200:]!r}")
    negativo(f"e) ningun centinela de la copia de spa/ llega a la compilacion {hallados}", not hallados,
             r.rc == 0 and "PACKAGE_JSON" in r.out, "control")


def seccion_d():
    p("=== d) la imagen final: sin Node y /srv/spa solo con el build, de root")
    orden = "command -v node npm npx corepack; true"
    final, control = en_imagen(IMAGEN_PROXY, orden), en_imagen(IMG_NODE, orden)
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {final.out.split()!r}")
    p(f"   {control.out.split()!r}")
    negativo("d) sin node, npm, npx ni corepack en la imagen final", not final.out.split(),
             "/usr/local/bin/node" in control.out, "control")

    # /srv/spa con un nivel más (media/ y su fuente); de /data/caddy, solo él.
    r = en_imagen(IMAGEN_PROXY, "find /srv/spa -maxdepth 2 -exec stat -c '%u:%g %a %n' {} + ; "
                                "find /data/caddy -maxdepth 0 -exec stat -c '%u:%g %a %n' {} +")
    filas = [linea.split(" ", 2) for linea in r.out.splitlines() if linea.count(" ") >= 2]
    datos = {nombre: (dueno, int(modo, 8)) for dueno, modo, nombre in filas}
    control = datos.get("/data/caddy", ("", 0))[0] == "10002:10002" and "/srv/spa/index.html" in datos
    spa = {nombre: v for nombre, v in datos.items() if nombre.startswith("/srv/spa/")}
    nombres = sorted(n.removeprefix("/srv/spa/") for n in spa)
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {r.todo.strip()[-300:]!r}")
    negativo(f"d) /srv/spa solo contiene index.html, un main-*.js, un styles-*.css y media/ con la fuente "
             f"({nombres})",
             len(nombres) == FICHEROS_SPA and all(PATRON_FICHERO_SPA.fullmatch(n) for n in nombres), control,
             "control")
    de_otro = sorted(n for n, (dueno, modo) in {**spa, "/srv/spa": datos.get("/srv/spa", ("", 0))}.items()
                     if dueno != "0:0" or modo & 0o022)
    negativo(f"d) /srv/spa y sus ficheros son de root y solo root escribe {de_otro}", not de_otro, control,
             "; ".join(f"{n}: {spa.get(n, datos.get(n, ('?', 0)))[0]} {spa.get(n, datos.get(n, ('?', 0)))[1]:o}"
                       for n in de_otro))


def seccion_f():
    p("=== f) recorrido de rutas del 8445; el 8444 y el 8443 no sirven la SPA")
    codigo, _, cuerpo = peticion("GET", f"/{MAIN}")
    control = codigo == 200 and len(cuerpo) > 1000
    pasa(control, f"f) control: GET /{MAIN} -> {codigo}, {len(cuerpo)} bytes")
    esperados = {"spa": FRAGMENTO_SPA, "404": CUERPO_404, "405": CUERPO_405}
    for metodo, ruta, estado_esperado, tipo, cuerpo_esperado in RUTAS_SPA:
        codigo, cab, cuerpo = peticion(metodo, ruta)
        ok = (codigo == estado_esperado and una(cab, "content-type") == tipo
              and (esperados[cuerpo_esperado] in cuerpo if cuerpo_esperado == "spa"
                   else cuerpo == esperados[cuerpo_esperado])
              and b"root:" not in cuerpo and "via" not in cab)
        negativo(f"f) {metodo} {ruta} -> {estado_esperado} {cuerpo_esperado} ({codigo}, {una(cab, 'content-type')!r})",
                 ok, control, f"{cuerpo[:120]!r}")
    # El script real con una barra final no es un fichero: index.html, no el
    # script (#8326). Control: sin la barra, el mismo script se sirve (arriba).
    codigo, cab, cuerpo = peticion("GET", f"/{MAIN}/")
    negativo(f"f) /{MAIN}/ (con barra final) -> index.html, no el script ({codigo}, {una(cab, 'content-type')!r})",
             codigo == 200 and una(cab, "content-type") == TIPO_HTML and FRAGMENTO_SPA in cuerpo, control)

    codigo, _, _ = peticion("GET", RUTA_CSS_8444, puerto=PUERTO_WEB)
    control_web = codigo == 200
    pasa(control_web, f"f) control: el 8444 sirve {RUTA_CSS_8444} ({codigo})")
    for ruta in RUTAS_SPA_DESDE_8444:
        codigo, cab, cuerpo = peticion("GET", ruta, puerto=PUERTO_WEB)
        negativo(f"f) 8444 GET {ruta} -> 404, sin la SPA ({codigo})",
                 codigo == 404 and una(cab, "content-type") == TIPO_HTML and FRAGMENTO_SPA not in cuerpo, control_web)
    codigo, cab, cuerpo = peticion("GET", "/index.html", puerto=PUERTO_API)
    negativo(f"f) 8443 GET /index.html -> 404 de la API, sin la SPA ({codigo})",
             codigo == 404 and cuerpo == CUERPO_404 and FRAGMENTO_SPA not in cuerpo, control)


def seccion_g():
    global SPKI_INTERMEDIA, SPKI_RAIZ
    p("=== g) la SPA en Chromium: CSP sin violaciones y Trusted Types")
    pem_intermedia = dc("exec", "-T", "caddy", "cat", INTERMEDIA_CA).out
    pem_raiz = CA_LOCAL.read_text(encoding="utf-8")
    if "BEGIN CERTIFICATE" not in pem_intermedia:
        raise Parada("no se pudo leer el certificado de la CA intermedia de Caddy")
    SPKI_INTERMEDIA, SPKI_RAIZ = spki_de(pem_intermedia), spki_de(pem_raiz)
    res = navegador("navegador_g", NAVEGADOR, [SPKI_INTERMEDIA, SPKI_RAIZ, RUTA_PROFUNDA])
    if res is None:
        sinc("g) no se pudo ejecutar el navegador")
        return
    inicio, profunda = res.get("inicio") or {}, res.get("profunda") or {}
    p(f"   inicio {inicio}; profunda {profunda}")
    control = inicio.get("h1") == H1_ENTRAR
    pasa(control, f"g) control: Chromium carga / y Angular pinta la entrada ({inicio.get('h1')!r})")
    negativo(f"g) Chromium sin el SPKI de la intermedia no acepta el certificado ({res.get('con_spki_raiz', '')[:80]!r})",
             ERROR_TLS in res.get("con_spki_raiz", ""), control)
    pasa(inicio.get("url") == ORIGEN_SPA + "/entrar" and inicio.get("titulo") == TITULO_ENTRAR
         and inicio.get("lang") == "es" and inicio.get("cargando") is False,
         f"g) / lleva a /entrar: url {inicio.get('url')!r}, titulo {inicio.get('titulo')!r}, "
         f"lang {inicio.get('lang')!r} y sin el aviso de carga")
    pasa(profunda.get("h1") == H1_NO_ENCONTRADA and profunda.get("titulo") == TITULO_NO_ENCONTRADA,
         f"g) {RUTA_PROFUNDA} en recarga directa: {profunda.get('h1')!r}, titulo {profunda.get('titulo')!r}")
    consola, errores = res.get("consola") or [], res.get("errores") or []
    negativo(f"g) ningun mensaje de consola ni error de JavaScript al cargar ({len(consola)}, {len(errores)})",
             not consola and not errores, control, f"consola {consola}; errores {errores}")
    control_tt = res.get("control_innerHTML") == "permitido"
    pasa(control_tt, f"g) control: en about:blank un innerHTML con texto se permite ({res.get('control_innerHTML')!r})")
    negativo("g) Trusted Types bloquea un innerHTML con texto en la SPA", ERROR_TRUSTED_HTML in res.get("innerHTML", ""),
             control_tt, res.get("innerHTML", "")[:200])
    negativo("g) Trusted Types no deja crear la politica 'angular#unsafe-bypass'",
             ERROR_POLITICA in res.get("politica", ""), control_tt, res.get("politica", "")[:200])


def falla_la_prueba(salida, nombre):
    """Si Vitest marca como fallida la prueba nombre: una línea con su nombre
    y la marca de fallo del reporter (FAIL o ×)."""
    return any(nombre in linea and ("FAIL" in linea or "×" in linea) for linea in salida.splitlines())


def seccion_h():
    p("=== h) pruebas unitarias de la SPA (Vitest) sin red, con mutantes del interceptor")
    compilacion(copia_de_spa("spa_pruebas"), IMAGEN_PRUEBAS)
    orden_red = ["docker", "run", "--rm", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                 "--entrypoint", "node", IMAGEN_PRUEBAS, "-e", PRUEBA_RED]
    sin_red = ejecutar(orden_red[:3] + ["--network", "none"] + orden_red[3:], timeout=60)
    con_red = ejecutar(orden_red, timeout=60)
    # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
    p(f"   {sin_red.out.strip()!r}")
    p(f"   {con_red.todo.strip()[-200:]!r}")
    negativo("h) el contenedor de las pruebas no tiene red",
             sin_red.out.startswith("SIN_RED"), con_red.out.strip() == "CONECTA",
             "control con red")

    r = pruebas_unitarias(IMAGEN_PRUEBAS)
    salida = r.todo
    pasa(r.rc == 0, f"h) Vitest termina sin fallos (codigo {r.rc})")
    if r.rc != 0:
        # Con !r y sangrado: la salida no puede formar una línea publicable (K5d).
        p(f"   {salida.strip()[-2000:]!r}")
    faltan = [nombre for nombre in PRUEBAS_UNITARIAS if nombre not in salida]
    pasa(not faltan, f"h) se ejecutan las {len(PRUEBAS_UNITARIAS)} pruebas unitarias esperadas {faltan if faltan else ''}"
         .rstrip())

    for i, (que, fichero, original, mutado, vigilante) in enumerate(MUTANTES_UNITARIOS, start=1):
        copia = copia_de_spa(f"spa_mutante_unitario_{i}")
        ruta = copia / fichero
        texto = ruta.read_text(encoding="utf-8")
        if texto.count(original) != 1:
            sinc(f"h) mutante {que}: el texto original no aparece una sola vez en {fichero}")
            continue
        ruta.write_text(texto.replace(original, mutado), encoding="utf-8", newline="\n")
        etiqueta = f"{IMAGEN_MUTANTE}_unitario_{i}"
        compilacion(copia, etiqueta)
        m = pruebas_unitarias(etiqueta)
        pasa(m.rc != 0 and falla_la_prueba(m.todo, vigilante),
             f"h) mutante {que}: Vitest falla en \"{vigilante}\" (codigo {m.rc})")
        if not falla_la_prueba(m.todo, vigilante):
            p(f"   {m.todo.strip()[-1200:]!r}")


def seccion_i():
    global SECRETO_ADMIN, ULTIMO_PASO
    p("=== i) recorrido del personal en Chromium: activacion, login, renovacion, pestanas, cierre y registro")
    res = navegador("navegador_i", NAVEGADOR_SESION,
                    [SPKI_INTERMEDIA, IDENTIFICADOR, INVITACION, EMAIL_ADMIN, CONTRASENA_ADMIN, EMAIL_REGISTRO])
    if res is None:
        sinc("i) no se pudo ejecutar el navegador")
        return
    if "excepcion" in res:
        pasa(False, f"i) el recorrido se interrumpe: {texto_excepcion(res['excepcion'])}")
    SECRETO_ADMIN, ULTIMO_PASO = res.get("secreto", ""), res.get("ultimo_paso", -1)

    # Activación.
    control_url = res.get("control_fragmento") == "#abc"
    pasa(control_url, f"i) control: en /no-existe#abc el fragmento se queda ({res.get('control_fragmento')!r})")
    negativo(f"i) tras abrir el enlace, la URL es /activacion sin el token ({res.get('url_activacion')!r})",
             res.get("url_activacion") == ORIGEN_SPA + "/activacion", control_url)
    pasa(res.get("token_en_pagina") is False and res.get("almacen_activacion") == [0, 0],
         f"i) el token no queda en la pagina ni en localStorage o sessionStorage "
         f"({res.get('token_en_pagina')}, {res.get('almacen_activacion')})")
    pasa(res.get("foco_paso") == PASO_CODIGO, f"i) el foco pasa al encabezado del paso 2 ({res.get('foco_paso')!r})")
    pasa(res.get("qr") == 1 and PATRON_SECRETO_TOTP.fullmatch(SECRETO_ADMIN) is not None,
         f"i) la activacion muestra el QR con su nombre accesible y el secreto en texto ({res.get('qr')})")
    negativo(f"i) la clave en texto esta oculta hasta abrir su desplegable ({res.get('clave_cerrada')})",
             res.get("clave_cerrada") is False, res.get("clave_abierta") is True,
             f"control: al abrirlo se ve ({res.get('clave_abierta')})")
    pasa(res.get("salida_activada") == SALIDA_ACTIVADA,
         f"i) tras activar, \"Entrar\" es un enlace con los colores del boton principal ({res.get('salida_activada')})")
    dispositivo = (res.get("cookies_activacion") or {}).get(COOKIE_DISPOSITIVO)
    pasa(res.get("activada") is True and dispositivo == {"httpOnly": True, "secure": True, "sameSite": "Strict",
                                                         "path": "/"},
         f"i) la cuenta se activa y deja la cookie del dispositivo con HttpOnly, Secure y SameSite=Strict ({dispositivo})")

    # Login fallido frente a la renovación (su control).
    fallido = res.get("login_fallido") or {}
    renovacion = respuestas(res.get("renovacion") or [])
    # C2d: cada oráculo de una marca exige que se tomara con la red /v1/ en
    # reposo (en_reposo); si no, SIN CONCLUSION.
    control_renovacion = renovacion == [("GET", RUTA_YO, 401), ("POST", RUTA_RENOVACION, 200), ("GET", RUTA_YO, 200)]
    negativo(f"i) control: sin la cookie de acceso, /yo da 401, se renueva una vez y se repite ({renovacion})",
             control_renovacion and res.get("inicio_renovado") == res.get("inicio"), en_reposo(res, "renovacion"))
    control_renovacion = control_renovacion and en_reposo(res, "renovacion")
    api_fallido = fallido.get("api") or []
    negativo(f"i) un login fallido hace una sola peticion y ninguna renovacion, tras la carga de /entrar "
             f"({respuestas(api_fallido)})",
             respuestas(api_fallido) == CARGA_ENTRAR + [("POST", RUTA_SESIONES, 401)]
             and not any(e["ruta"] == RUTA_RENOVACION for e in api_fallido),
             control_renovacion and en_reposo(res, "login_fallido"))
    pasa(fallido.get("alerta") == ALERTA_LOGIN, f"i) el login fallido se anuncia con role=alert ({fallido.get('alerta')!r})")

    # Pulido 2c: "Mostrar la contraseña". El login fallido de arriba se envió
    # con la contraseña a la vista, así que su "una sola peticion" prueba
    # también que el botón no envía el formulario.
    pasa(res.get("mostrar_activacion") == MOSTRAR_ACTIVACION,
         f"i) en la activacion, cada campo de contrasena tiene su boton Mostrar, sin pulsar ({res.get('mostrar_activacion')})")
    pasa(res.get("mostrar_entrar") == MOSTRAR_ENTRAR,
         f"i) en /entrar, el campo de contrasena tiene su boton Mostrar, sin pulsar ({res.get('mostrar_entrar')})")
    control_mostrar = res.get("mostrar_pulsado") == MOSTRAR_ENTRAR_PULSADO
    pasa(control_mostrar, f"i) control: al pulsarlo, la contrasena se ve y el boton queda pulsado "
                          f"({res.get('mostrar_pulsado')})")
    negativo(f"i) al enviar el login, el campo vuelve a ser de contrasena y el boton a sin pulsar "
             f"({res.get('mostrar_enviado')})",
             res.get("mostrar_enviado") == MOSTRAR_ENTRAR, control_mostrar)
    error_tarjeta, error_mutante = res.get("error_tarjeta"), res.get("error_tarjeta_mutante")
    negativo(f"i) el error va dentro de la tarjeta, sin caja propia y con la barra roja "
             f"([en la tarjeta, fondo, barra, borde] {error_tarjeta})",
             error_tarjeta == ERROR_EN_TARJETA,
             isinstance(error_mutante, list) and error_mutante[1] != ERROR_EN_TARJETA[1],
             f"control: con la caja de antes, {error_mutante}")
    corto = res.get("codigo_corto") or {}
    negativo(f"i) un codigo de 5 cifras no sale de la pagina ({respuestas(corto.get('api') or [])}, "
             f"patternMismatch {corto.get('patron')})",
             respuestas(corto.get("api") or []) == CARGA_ENTRAR and corto.get("patron") is True,
             respuestas(api_fallido) == CARGA_ENTRAR + [("POST", RUTA_SESIONES, 401)]
             and en_reposo(res, "login_fallido", "codigo_corto"),
             "control: el de 6 cifras de arriba si hace la peticion, y las dos marcas con la red en reposo")

    # Login correcto.
    pasa(res.get("inicio") == [EMAIL_ADMIN, NOMBRE_ROL_ADMIN], f"i) /inicio muestra en la barra el email y el rol ({res.get('inicio')})")
    pasa(res.get("foco_inicio") == H1_INICIO, f"i) al cambiar de pagina el foco va al h1 ({res.get('foco_inicio')!r})")
    sesion = res.get("cookies_sesion") or {}
    atributos = {"httpOnly": True, "secure": True, "sameSite": "Strict", "path": "/"}
    pasa(all(sesion.get(nombre) == atributos for nombre in (COOKIE_ACCESO, COOKIE_RENOVACION, COOKIE_DISPOSITIVO))
         and sorted(sesion) == sorted([COOKIE_ACCESO, COOKIE_RENOVACION, COOKIE_DISPOSITIVO]),
         f"i) las tres cookies de la sesion son __Host- con HttpOnly, Secure y SameSite=Strict ({sesion})")
    # document.cookie traería el valor de las cookies que un script pudiera
    # ver, y el filtro del CI publica esta línea: solo se dice su longitud.
    visto = res.get("document_cookie")
    longitud = len(visto) if isinstance(visto, str) else type(visto).__name__
    negativo(f"i) ningun script ve las cookies: document.cookie vacio (longitud {longitud})",
             visto == "", bool(sesion))
    pasa(res.get("almacen_sesion") == [0, 0], f"i) nada en localStorage ni sessionStorage ({res.get('almacen_sesion')})")

    # Dos pestañas frente a dos renovaciones a la vez (su control).
    eventos = res.get("pestanas") or []
    caducadas = [e for e in eventos if e["tipo"] == "respuesta" and e["ruta"] == RUTA_YO and e["estado"] == 401]
    renov_pet = [e for e in eventos if e["tipo"] == "peticion" and e["ruta"] == RUTA_RENOVACION]
    renov_resp = [e for e in eventos if e["tipo"] == "respuesta" and e["ruta"] == RUTA_RENOVACION]
    paralelas = sorted(res.get("control_paralelas") or [])
    control_pestanas = paralelas == [200, 401] and res.get("control_despues") == 401
    pasa(control_pestanas, f"i) control: dos renovaciones a la vez cierran la sesion ({paralelas}, despues "
                           f"{res.get('control_despues')})")
    if len(caducadas) != 2 or {e["pagina"] for e in caducadas} != {"A", "B"}:
        sinc(f"i) las dos pestanas no recibieron su 401 a la vez: no se ha probado el cerrojo ({respuestas(eventos)})")
    else:
        de_una_en_una = (len(renov_pet) == 2 and len(renov_resp) == 2
                         and all(r["estado"] == 200 for r in renov_resp) and renov_pet[1]["t"] >= renov_resp[0]["t"])
        negativo(f"i) dos pestanas con el acceso caducado renuevan de una en una ({respuestas(eventos)})",
                 de_una_en_una, control_pestanas and en_reposo(res, "pestanas"))
        negativo(f"i) y la sesion sigue viva en las dos ({res.get('pestanas_yo')})",
                 res.get("pestanas_yo") == [200, 200], control_pestanas)

    # Cierre de la sesión.
    cierre = respuestas(res.get("cierre") or [])
    negativo(f"i) cerrar la sesion borra el acceso y la renovacion y deja el dispositivo "
             f"({sorted(res.get('cookies_cierre') or {})})",
             ("DELETE", RUTA_CIERRE, 204) in cierre and sorted(res.get("cookies_cierre") or {}) == [COOKIE_DISPOSITIVO],
             en_reposo(res, "cierre"))
    negativo(f"i) tras cerrarla, /inicio lleva a /entrar sin sesion que renovar ({cierre[-2:]})",
             cierre[-2:] == [("GET", RUTA_YO, 401), ("POST", RUTA_RENOVACION, 401)], en_reposo(res, "cierre"))
    oraculos_ventana("NAVEGADOR_SESION", res)

    # Registro.
    pasa(res.get("registro") == TEXTO_REGISTRO,
         f"i) la solicitud de registro muestra el texto fijo de la SPA ({res.get('registro')!r})")

    # Consola: sin violaciones de la CSP ni errores de JavaScript.
    consola, errores = res.get("consola") or [], res.get("errores") or []
    corte = res.get("consola_antes_del_control", len(consola))
    control_csp = bool(senales_csp(consola[corte:]))
    pasa(control_csp, f"i) control: una conexion a otro origen deja su violacion de la CSP en la consola ({senales_csp(consola[corte:])[:1]})")
    negativo(f"i) en todo el recorrido, ninguna violacion de la CSP ni error de JavaScript "
             f"({len(senales_csp(consola[:corte]))}, {len(errores)})",
             not senales_csp(consola[:corte]) and not errores, control_csp,
             f"{senales_csp(consola[:corte])[:3]} {errores[:3]}")


def seccion_j():
    global ULTIMO_PASO
    p("=== j) verificacion del registro desde el enlace del correo")
    enlace = None
    for _ in range(30):
        for correo in buzon():
            encaje = PATRON_VERIFICACION.search(correo.get("texto") or "")
            if EMAIL_REGISTRO in correo.get("para", []) and correo.get("asunto") == ASUNTO_VERIFICACION and encaje:
                enlace = encaje.group(0)
        if enlace:
            break
        time.sleep(1)
    if enlace is None:
        raise Parada("no llego el correo de verificacion del registro")
    pasa(True, "j) llega el correo de verificacion con el enlace a la SPA")
    res = navegador("navegador_j", NAVEGADOR_VERIFICACION, [SPKI_INTERMEDIA, enlace])
    if res is None:
        sinc("j) no se pudo ejecutar el navegador")
        return
    if "excepcion" in res:
        pasa(False, f"j) la verificacion se interrumpe: {texto_excepcion(res['excepcion'])}")
    pasa(res.get("url") == ORIGEN_SPA + "/registro/verificacion" and res.get("fragmento") == ""
         and res.get("token_en_pagina") is False and res.get("almacen") == [0, 0],
         f"j) tras abrir el enlace, el token no queda en la URL, la pagina ni el almacenamiento ({res.get('url')!r})")
    negativo(f"j) abrir el enlace no envia nada ({res.get('api_antes_del_boton')})",
             res.get("api_antes_del_boton") == [], en_reposo(res, "antes_del_boton"))
    negativo(f"j) el boton confirma el email ({respuestas(res.get('api') or [])}, {res.get('texto')!r})",
             respuestas(res.get("api") or []) == [("POST", "/v1/personal/registro/verificacion", 204)]
             and res.get("texto") == TEXTO_VERIFICADO, en_reposo(res, "antes_del_boton"))
    oraculos_ventana("NAVEGADOR_VERIFICACION", res)
    # Pulido 2a. El botón es type="button" a propósito: el ancho lo da su
    # clase, no el tipo.
    anchos = res.get("anchos_boton")
    control_ancho = isinstance(anchos, list) and anchos[1] < anchos[2]
    negativo(f"j) \"Confirmar mi email\" ocupa el ancho de la tarjeta ([boton, sin la clase, tarjeta] {anchos})",
             control_ancho and anchos[0] == anchos[2], control_ancho,
             "control: un boton sin la clase no lo ocupa")
    caja = res.get("caja")
    negativo(f"j) la confirmacion va en la tarjeta sin otra caja dentro ([aviso, cajas] {caja})",
             caja == [1, 0], isinstance(caja, list) and caja[0] == 1,
             "control: el aviso esta dentro de la tarjeta")
    pasa(res.get("salida") == SALIDA_VERIFICADA,
         f"j) con el email confirmado, la pagina tiene \"Volver a la entrada\" ({res.get('salida')!r})")
    errores, csp = res.get("errores") or [], senales_csp(res.get("consola") or [])
    pasa(not errores and not csp, f"j) ninguna violacion de la CSP ni error de JavaScript ({csp[:2]} {errores[:2]})")

    # El admin ve la solicitud verificada (por la API del 8443, con Bearer).
    if not PATRON_SECRETO_TOTP.fullmatch(SECRETO_ADMIN):
        sinc("j) sin el secreto TOTP del admin (i no termino) no se puede comprobar la solicitud")
        return
    codigo_totp = codigo_tras(SECRETO_ADMIN, ULTIMO_PASO)
    # Para l): el paso de este código ya está usado. Leído después de
    # calcularlo, así que como mucho es el siguiente, nunca uno anterior.
    ULTIMO_PASO = int(time.time()) // 30
    codigo, _, cuerpo = peticion("POST", RUTA_SESIONES, puerto=PUERTO_API, datos={
        "empresa": IDENTIFICADOR, "email": EMAIL_ADMIN, "contrasena": CONTRASENA_ADMIN,
        "codigo_totp": codigo_totp})
    acceso = (json.loads(cuerpo) if codigo == 201 else {}).get("token_acceso")
    if not acceso:
        sinc(f"j) el admin no pudo iniciar sesion por la API ({codigo})")
        return
    codigo, _, cuerpo = peticion("GET", "/v1/personal/solicitudes", puerto=PUERTO_API,
                                 cabeceras={"Authorization": f"Bearer {acceso}"})
    emails = [s.get("email") for s in (json.loads(cuerpo) if codigo == 200 else {}).get("solicitudes", [])]
    pasa(emails == [EMAIL_REGISTRO], f"j) el admin ve la solicitud verificada ({codigo}, {emails})")


def luminancia(color):
    """Luminancia relativa de un #rrggbb (WCAG 2.2, definiciones)."""
    canales = [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    lineales = [c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4 for c in canales]
    return 0.2126 * lineales[0] + 0.7152 * lineales[1] + 0.0722 * lineales[2]


def contraste(a, b):
    claro, oscuro = sorted((luminancia(a), luminancia(b)), reverse=True)
    return (claro + 0.05) / (oscuro + 0.05)


def contraste_rgb(pareja):
    """El contraste de [primer plano, fondo] tal como los da getComputedStyle
    ("rgb(r, g, b)"), o None si alguno no tiene esa forma (otro formato, un
    color con transparencia o nada)."""
    if not isinstance(pareja, list) or len(pareja) != 2:
        return None
    colores = []
    for texto in pareja:
        m = re.fullmatch(r"rgb\((\d+), (\d+), (\d+)\)", texto if isinstance(texto, str) else "")
        if m is None:
            return None
        colores.append("#" + "".join(f"{int(c):02x}" for c in m.groups()))
    return contraste(*colores)


def temas_hoja(css, nombre):
    """Las piezas de una hoja que k) mira: (la hoja sin comentarios, que
    pueden nombrar colores; las variables del :root claro; las que redefine
    el oscuro; el texto fuera de los dos :root)."""
    sin_comentarios = re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)
    oscuro = PATRON_TEMA_OSCURO.search(sin_comentarios)
    if oscuro is None:
        raise Parada(f"{nombre} no tiene el :root de @media (prefers-color-scheme: dark)")
    resto = sin_comentarios[:oscuro.start()] + sin_comentarios[oscuro.end():]
    raices = list(re.finditer(r":root\s*\{(.*?)\}", resto, re.DOTALL))
    if len(raices) != 1:
        raise Parada(f"{nombre} debe tener un solo :root fuera del tema oscuro (tiene {len(raices)})")
    raiz = raices[0]
    claro = dict(re.findall(r"(--[a-z0-9-]+)\s*:\s*([^;]+);", raiz.group(1)))
    propias = dict(re.findall(r"(--[a-z0-9-]+)\s*:\s*([^;]+);", oscuro.group(1)))
    return sin_comentarios, claro, propias, resto[:raiz.start()] + resto[raiz.end():]


def revisar_hoja(css, parejas=PAREJAS_CONTRASTE, nombre="spa/src/styles.css"):
    """Lo que k) comprueba de una hoja: (parejas sin contraste suficiente en
    algún tema, colores fuera de los dos :root, variables usadas que no
    existen, colores del claro que el oscuro no redefine)."""
    sin_comentarios, claro, propias, fuera = temas_hoja(css, nombre)
    flojas = []
    for tema, variables in (("claro", claro), ("oscuro", {**claro, **propias})):
        for frente, fondo, minimo in parejas:
            a, b = variables.get(frente, ""), variables.get(fondo, "")
            if not (re.fullmatch(r"#[0-9a-f]{6}", a) and re.fullmatch(r"#[0-9a-f]{6}", b)):
                flojas.append(f"{tema} {frente}/{fondo}: no son #rrggbb ({a!r}, {b!r})")
            elif contraste(a, b) < minimo:
                flojas.append(f"{tema} {frente}/{fondo}: {contraste(a, b):.2f} < {minimo}")
    sueltos = re.findall(r"#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(", fuera)
    usadas = set(re.findall(r"var\((--[a-z0-9-]+)\)", sin_comentarios))
    olvidados = sorted(n for n in claro if n.startswith("--color-") and n not in propias)
    return flojas, sueltos, sorted(usadas - set(claro) - set(propias)), olvidados


def revisar_comunes(css_8444, css_spa):
    """Las variables de la hoja del 8444 que no están en la de la SPA o valen
    otra cosa, en algún tema: ["tema --nombre: 8444 / SPA"]."""
    _, claro, propias, _ = temas_hoja(css_8444, "proxy/estatico/canario.css")
    _, claro_spa, propias_spa, _ = temas_hoja(css_spa, "spa/src/styles.css")
    distintas = []
    for tema, de_8444, de_spa in (("claro", claro, claro_spa),
                                  ("oscuro", {**claro, **propias}, {**claro_spa, **propias_spa})):
        for nombre, valor in sorted(de_8444.items()):
            if de_spa.get(nombre) != valor:
                distintas.append(f"{tema} {nombre}: {valor} / {de_spa.get(nombre)}")
    return distintas


def urls_hoja(css):
    """Las url() de una hoja, sin contar los comentarios."""
    return re.findall(r"\burl\(", re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL))


def revisar_botones(textos):
    """Lo que k) comprueba de los componentes ({ruta relativa: texto}):
    (ficheros con disabled ligado, ficheros cuyo número de aria-disabled no es
    el de BOTONES_OCUPADOS)."""
    con_disabled = sorted(f for f, texto in textos.items() if PATRON_DISABLED.search(texto))
    cuentas = {f: len(PATRON_ARIA_DISABLED.findall(texto)) for f, texto in textos.items()}
    distintos = sorted(f for f in set(cuentas) | set(BOTONES_OCUPADOS)
                       if cuentas.get(f, 0) != BOTONES_OCUPADOS.get(f, 0))
    return con_disabled, distintos


def revisar_plantillas(textos, inventario=COLORES_EN_PLANTILLAS):
    """Lo que k) comprueba de los dibujos de las plantillas ({ruta relativa:
    texto}): (ficheros cuyo número de colores escritos no es el de su
    inventario, ficheros con un <svg> sin aria-hidden ni nombre)."""
    cuentas = {f: len(PATRON_COLOR_PLANTILLA.findall(texto)) for f, texto in textos.items()}
    distintos = sorted(f for f in set(cuentas) | set(inventario)
                       if cuentas.get(f, 0) != inventario.get(f, 0))
    sin_nombre = sorted(f for f, texto in textos.items() for svg in PATRON_SVG.findall(texto)
                        if 'aria-hidden="true"' not in svg and not ('role="img"' in svg and "aria-label=" in svg))
    return distintos, sin_nombre


def seccion_k():
    p("=== k) base visual: contraste de los colores en los dos temas, sin colores sueltos y sin variables que no existen; "
      "botones ocupados con aria-disabled")
    control = round(contraste("#767676", "#ffffff"), 2) == 4.54 and round(contraste("#777777", "#ffffff"), 2) == 4.48
    pasa(control, "k) control: la formula de contraste da 4,54:1 con #767676 y 4,48:1 con #777777 sobre blanco")
    css = ESTILOS_SPA.read_text(encoding="utf-8")
    css_8444 = ESTILOS_8444.read_text(encoding="utf-8")
    revisar_base("spa/src/styles.css", css, PAREJAS_CONTRASTE, control)
    revisar_base("proxy/estatico/canario.css", css_8444, PAREJAS_8444, control)

    # El 8444 con los valores de la SPA, con un color cambiado como control.
    distintas = revisar_comunes(css_8444, css)
    if css_8444.count(MUTANTE_8444_DISTINTO[0]) != 1:
        sinc("k) el mutante de las variables comunes no encuentra su texto en proxy/estatico/canario.css")
        control_comunes = False
    else:
        control_comunes = bool(revisar_comunes(css_8444.replace(*MUTANTE_8444_DISTINTO), css))
    negativo(f"k) cada variable del 8444 existe en la SPA con el mismo valor en los dos temas {distintas}".rstrip(),
             not distintas, control_comunes, "control: un color distinto en el 8444 no se detecta")
    negativo(f"k) la hoja del 8444 no tiene url() {urls_hoja(css_8444)}".rstrip(), not urls_hoja(css_8444),
             bool(urls_hoja(css_8444 + MUTANTE_URL)), "control: una url() no se detecta")

    # Los botones ocupados, con el mutante de entrar.ts como control.
    textos = {f.relative_to(APP_SPA).as_posix(): f.read_text(encoding="utf-8") for f in APP_SPA.rglob("*.ts")}
    con_disabled, distintos = revisar_botones(textos)
    if textos.get(FICHERO_ENTRAR, "").count(MUTANTE_DISABLED[0]) != 1:
        sinc(f"k) el mutante de los botones no encuentra su texto en {FICHERO_ENTRAR}")
        control_botones = False
    else:
        mutado = {**textos, FICHERO_ENTRAR: textos[FICHERO_ENTRAR].replace(*MUTANTE_DISABLED)}
        control_botones = revisar_botones(mutado) == ([FICHERO_ENTRAR], [FICHERO_ENTRAR])
    negativo(f"k) ningun boton de la SPA lleva disabled ligado {con_disabled}".rstrip(), not con_disabled,
             control_botones, "control: entrar.ts con disabled no se detecta")
    negativo(f"k) cada fichero lleva los aria-disabled de su inventario "
             f"({sum(BOTONES_OCUPADOS.values())} en {len(BOTONES_OCUPADOS)}) {distintos}".rstrip(),
             not distintos, control_botones, "control: entrar.ts sin aria-disabled no se detecta")

    # Los dibujos: colores escritos y SVG sin nombre, con dos mutantes de
    # Leila como control.
    colores, sin_nombre = revisar_plantillas(textos)
    if textos.get(FICHERO_LEILA, "").count(ANCLA_LEILA) != 1:
        sinc(f"k) los mutantes de los dibujos no encuentran su texto en {FICHERO_LEILA}")
        control_colores = control_svg = False
    else:
        con_color = {**textos, FICHERO_LEILA: textos[FICHERO_LEILA].replace(*MUTANTE_COLOR_PLANTILLA)}
        control_colores = FICHERO_LEILA in revisar_plantillas(con_color)[0]
        sin_aria = {**textos, FICHERO_LEILA: textos[FICHERO_LEILA].replace(*MUTANTE_SVG_SIN_NOMBRE)}
        control_svg = FICHERO_LEILA in revisar_plantillas(sin_aria)[1]
    negativo(f"k) las plantillas solo escriben los colores de su inventario "
             f"({sum(COLORES_EN_PLANTILLAS.values())}, los del QR) {colores}".rstrip(),
             not colores, control_colores, 'control: un fill="#000000" en Leila no se detecta')
    negativo(f"k) todo SVG de las plantillas es decorativo o tiene nombre {sin_nombre}".rstrip(),
             not sin_nombre, control_svg, "control: Leila sin aria-hidden no se detecta")

    # Las plantillas del 8444, sin ningún color en su inventario, con dos
    # mutantes del canario de la barra como control.
    html = {f.name: f.read_text(encoding="utf-8") for f in PLANTILLAS_8444.glob("*.html")}
    colores, sin_nombre = revisar_plantillas(html, {})
    if html.get(FICHERO_BASE_8444, "").count(ANCLA_CANARIO_8444) != 1:
        sinc(f"k) los mutantes del canario no encuentran su texto en app/plantillas/{FICHERO_BASE_8444}")
        control_colores = control_svg = False
    else:
        base = html[FICHERO_BASE_8444]
        con_color = {**html, FICHERO_BASE_8444: base.replace(ANCLA_CANARIO_8444, ANCLA_CANARIO_8444 + ' fill="#000000"')}
        control_colores = FICHERO_BASE_8444 in revisar_plantillas(con_color, {})[0]
        sin_aria = {**html, FICHERO_BASE_8444: base.replace(ANCLA_CANARIO_8444, '<svg class="canario"')}
        control_svg = FICHERO_BASE_8444 in revisar_plantillas(sin_aria, {})[1]
    negativo(f"k) las plantillas del 8444 no escriben colores ({len(html)} ficheros) {colores}".rstrip(),
             not colores and len(html) > 0, control_colores, 'control: un fill="#000000" en el canario no se detecta')
    negativo(f"k) todo SVG de las plantillas del 8444 es decorativo o tiene nombre {sin_nombre}".rstrip(),
             not sin_nombre, control_svg, "control: el canario sin aria-hidden no se detecta")


def revisar_base(nombre, css, parejas, control_formula):
    """Las cuatro comprobaciones de k) sobre una hoja, cada una con su
    mutante como control."""
    flojas, sueltos, inexistentes, olvidados = revisar_hoja(css, parejas, nombre)
    # Cada mutante, con el índice de lo que debe hacer saltar en revisar_hoja.
    controles = {}
    for caso, mutante, indice in (("gris claro", MUTANTE_GRIS, 0), ("gris del oscuro", MUTANTE_GRIS_OSCURO, 0),
                                  ("color olvidado", MUTANTE_OLVIDADO, 3)):
        if css.count(mutante[0]) != 1:
            sinc(f"k) el mutante del {caso} no encuentra su texto en {nombre}")
            controles[caso] = False
        else:
            controles[caso] = bool(revisar_hoja(css.replace(*mutante), parejas, nombre)[indice])
    control_suelto = bool(revisar_hoja(css + MUTANTE_COLOR_SUELTO, parejas, nombre)[1])
    control_variable = bool(revisar_hoja(css + MUTANTE_VARIABLE, parejas, nombre)[2])
    negativo(f"k) {nombre}: las {len(parejas)} parejas de colores llegan a su contraste minimo en los dos temas "
             f"{flojas}".rstrip(),
             not flojas, control_formula and controles["gris claro"] and controles["gris del oscuro"],
             "control: con un gris claro en uno de los temas la comprobacion no salta")
    negativo(f"k) {nombre}: el tema oscuro redefine todos los colores del claro {olvidados}".rstrip(), not olvidados,
             controles["color olvidado"], "control: un color que falta en el oscuro no se detecta")
    negativo(f"k) {nombre}: ningun color fuera de los dos :root {sueltos}".rstrip(), not sueltos, control_suelto,
             "control: un color suelto no se detecta")
    negativo(f"k) {nombre}: toda variable usada esta definida {inexistentes}".rstrip(), not inexistentes,
             control_variable, "control: una variable que no existe no se detecta")


# Detector de forma (plan v3.3 §5.2, condición de seguridad): copia literal del
# de tests/security/ejecutar_ci.py, que lo prueba su autoprueba, para el
# diagnóstico de un corte de l). verificar_ci.py exige que las dos funciones
# y las seis constantes sean iguales por AST (COPIAS_FILTRO), como con las
# funciones MEDIDA: se copia y no se carga para que spa no dependa de
# ejecutar_ci.py.
SUBCADENAS_SECRETO = ("otpauth://", "secret=", "token_invitacion=", "-----BEGIN")
PATRON_URLSAFE = re.compile(r"[A-Za-z0-9_-]{43,}")
PATRON_HEX = re.compile(r"[0-9a-fA-F]{64,}")
PATRON_BASE32 = re.compile(r"[A-Z2-7]{32,}")
PATRON_DIGEST = re.compile(r"[0-9a-f]{64}")
PREFIJO_DIGEST = "sha256:"


def _tras_digest(linea, inicio, texto):
    """Un hex de 64 justo detrás de "sha256:" es un digest, no un secreto."""
    return linea[max(0, inicio - len(PREFIJO_DIGEST)):inicio] == PREFIJO_DIGEST and PATRON_DIGEST.fullmatch(texto)


def detector_forma(linea):
    """Devuelve el motivo si la línea tiene forma de secreto, o None."""
    for subcadena in SUBCADENAS_SECRETO:
        if subcadena in linea:
            return subcadena
    for m in PATRON_HEX.finditer(linea):
        if not _tras_digest(linea, m.start(), m.group()):
            return "hex de 64 fuera de sha256:"
    for m in PATRON_URLSAFE.finditer(linea):
        if not _tras_digest(linea, m.start(), m.group()):
            return "base64url de 43 o mas"
    if PATRON_BASE32.search(linea):
        return "base32 de 32 o mas"
    return None


# l) Topes del diagnóstico de un corte en la línea FALLA. La línea "avisos a
# la vista" va sangrada y el filtro del CI no la publica: lo que distingue un
# 401 de otro estado, de ocupado() o de un envío que no sale tiene que ir en la
# propia FALLA. Cada texto se recorta a LARGO_AVISO y la línea entera a
# LARGO_DIAGNOSTICO: queda legible en el log aunque la página entre en un
# bucle de peticiones o enseñe un texto enorme; si se recorta, lo dice.
LARGO_AVISO = 200
LARGO_DIAGNOSTICO = 1500
# El mensaje de la excepción de un recorrido, con el mismo tope que tenía en el
# script del navegador.
LARGO_EXCEPCION = 600
OMITIDO = "[omitido]"
# Lo único que se publica de los formularios de una página (FORMULARIOS, en
# el script del navegador): una clave de más, aunque la trajera el script, no
# sale.
CLAVES_FORMULARIOS = ("botones", "formularios", "invalidos")


def sin_forma_de_secreto(valor, largo=LARGO_AVISO):
    """Cada texto del diagnóstico, antes de recortarlo: si su forma publicada
    (ascii(), la de !a) tiene forma de secreto para el detector del filtro,
    se cambia por OMITIDO; si no, se recorta a LARGO_AVISO. El detector va
    antes del recorte porque un recorte podría dejar un trozo de secreto más
    corto que lo que el detector mira, y sobre ascii() porque es lo que llega
    al log (un escape \\xe1 junto a letras alarga la racha), y también sobre
    el texto tal cual, que es como sale el mensaje de una excepción. Recortar
    después solo quita caracteres y no puede crear una racha nueva."""
    if isinstance(valor, str):
        if detector_forma(valor) is not None or detector_forma(ascii(valor)) is not None:
            return OMITIDO
        return valor[:largo]
    if isinstance(valor, list):
        return [sin_forma_de_secreto(v, largo) for v in valor]
    if isinstance(valor, dict):
        return {sin_forma_de_secreto(k, largo): sin_forma_de_secreto(v, largo) for k, v in valor.items()}
    return valor


def texto_excepcion(excepcion):
    """El mensaje de la excepción de un recorrido para su línea FALLA: por el
    detector de forma entero y después recortado a LARGO_EXCEPCION.
    Límite declarado: aquí solo se aplica el detector de forma. El detector
    exacto (los valores de secrets/*.txt) se aplica únicamente en el filtro
    del CI, sobre la línea ya recortada, así que un valor exacto corto partido
    justo en el corte no lo vería ninguno de los dos. Hoy es residual: los
    mensajes de Playwright no incluyen el valor que se pasa a fill()."""
    return sin_forma_de_secreto(excepcion, LARGO_EXCEPCION)


def solo_estados(formularios):
    """De los formularios de una página, solo CLAVES_FORMULARIOS. Si la
    lectura falló, llega la lista con su "no se pudo leer" y sale tal cual."""
    if isinstance(formularios, dict):
        return {clave: formularios.get(clave) for clave in CLAVES_FORMULARIOS}
    return formularios


def texto_diagnostico(diagnostico):
    """El diagnóstico de un corte de l), en ASCII (!a) para la línea FALLA:
    página, método, ruta y estado de cada evento de la API desde la última
    marca, si salió un POST, los textos de #cuentas-error y de cada role=alert,
    y por página los botones de envío, checkValidity() de cada formulario y
    los id de los elementos :invalid."""
    if not isinstance(diagnostico, dict):
        return " | diagnostico: ninguno"
    diagnostico = sin_forma_de_secreto(diagnostico)
    if "fallo" in diagnostico:
        return f" | diagnostico: no se pudo leer ({diagnostico['fallo']!a})"
    marca = diagnostico.get("marca")
    api = diagnostico.get("api") or []
    textos = diagnostico.get("textos") or {}
    texto = (f" | api desde la marca {marca if marca is not None else 'inicial (sin marca)'}"
             f" ({diagnostico.get('eventos_api')} eventos, los {len(api)} ultimos): {api!a}"
             f" | sale un POST: {'si' if diagnostico.get('post') else 'no'}"
             f" | #cuentas-error: {({n: t.get('cuentas_error') for n, t in textos.items()})!a}"
             f" | role=alert: {({n: t.get('alertas') for n, t in textos.items()})!a}"
             f" | formularios: {({n: solo_estados(t.get('formularios')) for n, t in textos.items()})!a}")
    if len(texto) > LARGO_DIAGNOSTICO:
        texto = texto[:LARGO_DIAGNOSTICO] + " ...(recortado)"
    return texto


def autoprueba_diagnostico():
    """Autoprueba de l), sin Docker ni navegador: texto_diagnostico (fallo,
    None, recorte, detector) y marca_del_fallo con una excepción lanzada desde
    una corrutina. Cada caso de detección lleva su control. Devuelve si todo
    pasa."""
    resultados = []

    # anotar y no caso: caso() es un ayudante de K5 con otra firma.
    def anotar(cond, texto):
        pasa(cond, "l) autoprueba del diagnostico: " + texto)
        resultados.append(cond)

    anotar(texto_diagnostico({"fallo": "TimeoutError"}) == " | diagnostico: no se pudo leer ('TimeoutError')",
           "un fallo de la lectura se dice como tal")
    anotar(texto_diagnostico(None) == " | diagnostico: ninguno", "sin diagnostico lo dice")
    base = {"marca": 3, "eventos_api": 1, "api": [["admin", "POST", "/v1/personal/usuarios", 409]], "post": True,
            "textos": {"admin": {"cuentas_error": ["Ya existe."], "alertas": ["Ya existe."],
                                 "formularios": {"botones": [["Invitar", None, False]], "formularios": [[None, True]],
                                                 "invalidos": []}}}}
    corto = texto_diagnostico(base)
    largo = texto_diagnostico(dict(base, eventos_api=200,
                                   api=[["admin", "GET", "/v1/personal/yo", 200]] * 100))
    anotar(len(corto) < LARGO_DIAGNOSTICO and not corto.endswith("(recortado)")
           and len(largo) == LARGO_DIAGNOSTICO + len(" ...(recortado)") and largo.endswith(" ...(recortado)"),
           f"la linea se recorta a {LARGO_DIAGNOSTICO} y lo dice; control: una corta no se recorta")
    # Sin rachas largas, para que no lo omita el detector.
    frase = "ab " * 100
    recortado = texto_diagnostico(dict(base, textos={"admin": dict(base["textos"]["admin"], alertas=[frase])}))
    anotar(frase[:LARGO_AVISO] + "'" in recortado and frase[:LARGO_AVISO + 1] not in recortado,
           f"cada texto se recorta a {LARGO_AVISO}")
    # Una racha de 60 letras y cifras que el recorte a LARGO_AVISO dejaría en
    # 20, por debajo de lo que mira el detector: se omite porque el detector
    # va antes. Control: recortada, el detector no la ve.
    secreto = "." * (LARGO_AVISO - 20) + "Zq9" * 20
    marcado = texto_diagnostico(dict(base, textos={"admin": dict(base["textos"]["admin"], alertas=[secreto])}))
    anotar(OMITIDO in marcado and "Zq9" not in marcado and OMITIDO not in corto
           and detector_forma(secreto[:LARGO_AVISO]) is None,
           "un texto con forma de secreto se omite antes de recortarlo; control: un texto normal se publica")
    # Con el ascii() de lo publicado: 40 letras tras una "á" son 43 con su escape.
    escapado = texto_diagnostico(dict(base, textos={"admin": dict(base["textos"]["admin"],
                                                                  cuentas_error=["\u00e1" + "b" * 40])}))
    anotar(OMITIDO in escapado and "b" * 40 not in escapado,
           "el detector mira la forma publicada (\\xe1 junto a letras alarga la racha)")

    # La excepción, entera por el detector antes del recorte a LARGO_EXCEPCION:
    # un Timeout de Playwright con la URL de activación y un token falso de 43,
    # que el recorte dejaría en 13. Control: un mensaje normal sale tal cual.
    timeout = ("TimeoutError: Page.goto: Timeout 30000ms exceeded. Call log: navigating to "
               "\"https://localhost:8445/activacion#" + "0123456789abcdef" * 2 + "." + "Ab9_-" * 9 + "\"")
    timeout = "." * (LARGO_EXCEPCION - len(timeout) + 13) + timeout
    normal = "TimeoutError: Locator.wait_for: Timeout 30000ms exceeded."
    anotar(texto_excepcion(timeout) == OMITIDO and detector_forma(timeout[:LARGO_EXCEPCION]) is None
           and texto_excepcion(normal) == normal,
           "un Timeout con un token en la URL se omite antes del recorte; control: uno normal se publica")
    # De los formularios solo salen las claves de CLAVES_FORMULARIOS (textos de
    # botones, ids y estados): una clave "valores" sintética con lo escrito en
    # un campo no llega a la línea. Control: las claves de la lista, sí.
    con_valor = texto_diagnostico(dict(base, textos={"admin": dict(
        base["textos"]["admin"], formularios={"botones": [["Invitar", "true", False]],
                                             "formularios": [["cuentas-invitar", False]],
                                             "invalidos": ["cuentas-invitar-codigo"],
                                             "valores": ["escrito-en-el-campo"]})}))
    anotar("escrito-en-el-campo" not in con_valor and "valores" not in con_valor
           and "cuentas-invitar-codigo" in con_valor and "'true'" in con_valor,
           "de los formularios solo se publican ids, textos de botones y estados, nunca valores")

    # marca_del_fallo: la marca vigente al fallar, desde una corrutina anidada.
    async def hondo():
        raise TimeoutError("sintetica")

    async def pasos_prueba():
        marca = 3
        marca = 7
        await hondo()
        return marca

    async def sin_marca():
        await hondo()

    def lanzar(corrutina, pasos):
        try:
            corrutina.send(None)
        except TimeoutError as e:
            return marca_del_fallo(e, pasos)
        return "sin excepcion"

    anotar(lanzar(pasos_prueba(), pasos_prueba) == 7 and lanzar(sin_marca(), sin_marca) is None,
           "marca_del_fallo lee la ultima marca de la corrutina que falla; control: sin marca, None")
    return all(resultados)


def seccion_l():
    global ULTIMO_PASO
    p("=== l) pantallas por rol en Chromium: menu, guard, solicitudes, cuentas y contrasena")
    # Antes que nada, y aunque i) no terminara: el diagnóstico de un corte
    # de l) se publica en el log y tiene que estar probado (como la autoprueba
    # de auditar_dependencias.py al empezar cada suborden).
    autoprueba_diagnostico()
    if not PATRON_SECRETO_TOTP.fullmatch(SECRETO_ADMIN):
        sinc("l) sin el secreto TOTP del admin (i no termino) no se pueden probar las pantallas")
        return
    res = navegador("navegador_l", NAVEGADOR_ROLES,
                    [SPKI_INTERMEDIA, IDENTIFICADOR, EMAIL_ADMIN, CONTRASENA_ADMIN, SECRETO_ADMIN, str(ULTIMO_PASO),
                     EMAIL_REGISTRO, EMAIL_INSTRUCTORA, EMAIL_AUDITOR, CONTRASENA_NUEVAS])
    if res is None:
        sinc("l) no se pudo ejecutar el navegador")
        return
    if "excepcion" in res:
        pasa(False, f"l) el recorrido se interrumpe: {texto_excepcion(res['excepcion'])}"
                    f"{texto_diagnostico(res.get('diagnostico'))}")
        p(f"   avisos a la vista en cada pagina: {res.get('avisos_visibles')}")
    ULTIMO_PASO = res.get("ultimo_paso_admin", ULTIMO_PASO)

    # Menú y guard por rol, con la página propia como control.
    pasa(res.get("menu_admin") == MENU_ADMIN, f"l) el menu del admin ({res.get('menu_admin')})")
    pasa(res.get("menu_instructora") == MENU_INSTRUCTOR and res.get("menu_auditor") == MENU_AUDITOR,
         f"l) el menu de la instructora y del auditor ({res.get('menu_instructora')}, {res.get('menu_auditor')})")
    propia = res.get("instructora_cuenta") or {}
    control_guard = propia == {"ruta": RUTA_MI_CUENTA, "h1": H1_MI_CUENTA}
    pasa(control_guard, f"l) control: la instructora abre /cuenta por su URL y llega a {RUTA_MI_CUENTA} ({propia})")
    negativo(f"l) en Mi cuenta, cada campo de contrasena tiene su boton Mostrar, sin pulsar "
             f"({res.get('mostrar_cuenta')})", res.get("mostrar_cuenta") == MOSTRAR_CUENTA, control_guard)
    # Las secciones hijas declaran sus roles (app.routes.ts): sin ellos, el
    # guard las mandaría a /inicio.
    for clave in ("instructora_externas", "auditor_externas"):
        negativo(f"l) {clave.split('_')[0]} abre /cuenta/externas por su URL sin volver a /inicio ({res.get(clave)})",
                 res.get(clave) == {"ruta": "/cuenta/externas", "h1": SECCIONES_CUENTA["/cuenta/externas"][0]},
                 control_guard)
    negativo(f"l) cada seccion de Mi cuenta tiene su h1, un solo campo de codigo, su enlace del menu lateral con "
             f"aria-current y su titulo ({res.get('secciones_cuenta')})",
             res.get("secciones_cuenta") == SECCIONES_CUENTA, control_guard)
    for clave, ruta_pedida in (("instructora_cuentas", "/cuentas"), ("instructora_solicitudes", "/solicitudes"),
                               ("auditor_cuentas", "/cuentas")):
        negativo(f"l) {clave.split('_')[0]} pide {ruta_pedida} por su URL y vuelve a /inicio ({res.get(clave)})",
                 res.get(clave) == {"ruta": "/inicio", "h1": H1_INICIO}, control_guard)
    # El canal de la empresa: lo ve todo el personal, también quien no instruye.
    enlace = PREFIJO_CANAL + IDENTIFICADOR
    canal_esperado = [TITULO_CANAL, enlace, ABRIR_CANAL, enlace, "_blank", "noopener noreferrer"]
    for nombre in ("admin", "instructora", "auditor"):
        pasa(res.get("canal_" + nombre) == canal_esperado,
             f"l) {nombre} ve en /inicio la tarjeta del canal con el enlace de su empresa ({res.get('canal_' + nombre)})")
    formulario = res.get("canal_formulario") or {}
    pasa(formulario.get("url") == enlace and formulario.get("estado") == 200
         and formulario.get("h1") == H1_FORMULARIO_WEB,
         f"l) el clic en Abrir el formulario abre el formulario de la empresa en el 8444 ({formulario})")
    # Sin prueba de window.opener: la COOP same-origin de los dos sitios ya lo
    # corta, con noopener o sin él, y no habría control que lo distinguiera.
    # El rel se comprueba arriba, como literal.
    negativo(f"l) y la API responde 403 a la instructora en /usuarios ({res.get('usuarios_instructora')})",
             res.get("usuarios_instructora") == 403, res.get("usuarios_admin") == 200,
             f"control: el admin recibe {res.get('usuarios_admin')}")

    # Solicitudes.
    aprobada_api = res.get("aprobada_api") or []
    aprobacion = [e for e in aprobada_api if e["tipo"] == "respuesta" and e["ruta"].endswith("/aprobacion")]
    control_aprobar = [e["estado"] for e in aprobacion] == [201] and res.get("aprobada") == TEXTO_APROBADA
    # C2d: cada oráculo de una marca exige que se tomara con la red /v1/ en
    # reposo (en_reposo); si no, SIN CONCLUSION.
    negativo(f"l) control: con el rol elegido, la solicitud se aprueba ({respuestas(aprobada_api)}, "
             f"{res.get('aprobada')!r})", control_aprobar, en_reposo(res, "aprobada"))
    control_aprobar = control_aprobar and en_reposo(res, "aprobada")
    negativo(f"l) sin rol, aprobar no envia nada y lo dice ({res.get('sin_rol')!r}, {res.get('sin_rol_api')})",
             res.get("sin_rol") == TEXTO_SIN_ROL and res.get("sin_rol_api") == [],
             control_aprobar and en_reposo(res, "sin_rol"))
    negativo("l) el token de la invitacion aprobada no pasa por la pagina", res.get("aprobada_token") is False,
             control_aprobar)
    pasa(res.get("foco_aprobar") == "solicitudes-codigo" and res.get("pregunta_aprobar") == PREGUNTA_APROBAR,
         f"l) aprobar pide confirmacion con el rol elegido y el foco va al campo del codigo "
         f"({res.get('foco_aprobar')!r}, {res.get('pregunta_aprobar')!r})")
    codigo_malo_ok("l) aprobar", res, "aprobar_malo", CAMPO_MALO_SOLICITUD, "solicitudes-codigo",
                   "/solicitudes", "/aprobacion", control_aprobar)
    enlace_correo = None
    for _ in range(30):
        for correo in buzon():
            encaje = PATRON_ENLACE_CORREO.search(correo.get("texto") or "")
            if EMAIL_REGISTRO in correo.get("para", []) and correo.get("asunto") == ASUNTO_INVITACION and encaje:
                enlace_correo = encaje.group(0)
        if enlace_correo:
            break
        time.sleep(1)
    pasa(enlace_correo is not None, "l) la invitacion de la solicitud aprobada llega al correo verificado")

    # El enlace de una invitación.
    pasa(res.get("enlace_instructora") is True and res.get("enlace_auditor") is True
         and res.get("reinvitada_enlace") is True,
         "l) invitar y reinvitar muestran un enlace con la forma de la activacion")
    pasa(res.get("foco_enlace") == FOCO_ENLACE, f"l) el foco va al encabezado del enlace ({res.get('foco_enlace')!r})")
    pasa(res.get("enlaces_a") == 0, f"l) el enlace se muestra como texto, sin <a> que lo abra ({res.get('enlaces_a')})")
    pasa(res.get("ruta_con_enlace") == "/cuentas" and res.get("almacen_admin") == [0, 0],
         f"l) el token no va a la URL ni al almacenamiento ({res.get('ruta_con_enlace')!r}, {res.get('almacen_admin')})")
    negativo("l) al salir de la pagina y volver, el enlace ya no esta", res.get("token_tras_salir") is False,
             res.get("token_antes_de_salir") is True, "control: antes de salir no estaba en la pagina")
    pasa(res.get("duplicada") == TEXTO_DUPLICADA, f"l) invitar un email que ya tiene cuenta ({res.get('duplicada')!r})")
    codigo_malo_ok("l) invitar", res, "invitar_malo", CAMPO_MALO_INVITAR, "cuentas-invitar-codigo", "/cuentas",
                   "/v1/personal/usuarios", res.get("enlace_instructora") is True)
    pasa(res.get("invitar_malo_email") == EMAIL_INSTRUCTORA,
         f"l) con el codigo malo, el email de la invitacion se queda ({res.get('invitar_malo_email')!r})")

    # Reinvitar, anular y dar de baja.
    pasa("Activa" in (res.get("fila_instructora") or ""), f"l) la instructora sale activa ({res.get('fila_instructora')!r})")
    control_reinvitada = "Invitación abierta" in (res.get("fila_reinvitada") or "")
    pasa(control_reinvitada, f"l) control: tras reinvitar, la fila avisa de la invitacion ({res.get('fila_reinvitada')!r})")
    pasa(res.get("aviso_instructora") == [AVISO_INVITACION],
         f"l) y la instructora ve el aviso en /inicio ({res.get('aviso_instructora')})")
    negativo(f"l) anular quita el aviso de la fila ({res.get('anulada')!r})",
             res.get("anulada") == TEXTO_ANULADA and "Invitación abierta" not in (res.get("fila_anulada") or "x"),
             control_reinvitada)
    negativo(f"l) la propia cuenta no tiene boton de baja ({res.get('baja_propia')})", res.get("baja_propia") == 0,
             res.get("baja_otra") == 1, f"control: la del auditor tiene {res.get('baja_otra')}")
    pasa(res.get("foco_confirmar") == "cuentas-codigo",
         f"l) la baja pide confirmacion y el foco va al campo del codigo ({res.get('foco_confirmar')!r})")
    control_baja_hecha = res.get("baja") == TEXTO_BAJA and "Desactivada" in (res.get("fila_baja") or "")
    pasa(control_baja_hecha, f"l) la baja se confirma y la cuenta sale desactivada ({res.get('baja')!r})")
    codigo_malo_ok("l) la baja", res, "baja_malo", CAMPO_MALO_FILA, "cuentas-codigo", "/cuentas", "/baja",
                   control_baja_hecha)
    antes = res.get("auditor_inicio_antes") or {}
    control_baja = antes == {"ruta": "/inicio", "h1": H1_INICIO}
    negativo(f"l) tras la baja, el auditor no entra y va a /entrar ({res.get('auditor_inicio_despues')})",
             res.get("auditor_inicio_despues") == {"ruta": "/entrar", "h1": H1_ENTRAR}, control_baja,
             f"control: antes de la baja {antes}")

    # Cambiar la contraseña.
    control_cambio = res.get("contrasena_cambiada") == TEXTO_CONTRASENA_CAMBIADA and res.get("yo_tras_cambio") == 200
    pasa(control_cambio, f"l) control: con la contrasena actual, se cambia y la sesion sigue viva "
                         f"({res.get('contrasena_cambiada')!r}, {res.get('yo_tras_cambio')})")
    mal = respuestas(res.get("contrasena_mal_api") or [])
    negativo(f"l) con la actual mal, lo dice y no renueva la sesion ({res.get('contrasena_mal')!r}, {mal})",
             res.get("contrasena_mal") == TEXTO_CONTRASENA_MAL and mal == [("POST", "/v1/personal/contrasena", 401)],
             control_cambio and en_reposo(res, "contrasena_mal"))
    oraculos_ventana("NAVEGADOR_ROLES", res)

    # Consola.
    consola, errores = res.get("consola") or [], res.get("errores") or []
    corte = res.get("consola_antes_del_control", len(consola))
    control_csp = bool(senales_csp(consola[corte:]))
    pasa(control_csp, f"l) control: una conexion a otro origen deja su violacion de la CSP ({senales_csp(consola[corte:])[:1]})")
    negativo(f"l) en todo el recorrido, ninguna violacion de la CSP ni error de JavaScript "
             f"({len(senales_csp(consola[:corte]))}, {len(errores)})",
             not senales_csp(consola[:corte]) and not errores, control_csp,
             f"{senales_csp(consola[:corte])[:3]} {errores[:3]}")


def codigo_malo_ok(nombre, res, clave, campo, foco_esperado, ruta_esperada, fin_ruta, control):
    """Una acción de admin con un código que no vale (l): el texto junto al
    campo, el campo vacío, con aria-invalid y el error en su descripción, el
    foco en él, la confirmación abierta (si la hay), la página en su sitio y
    una sola petición, el 401, sin renovar la sesión. El control: la misma
    acción con el código bueno se hace. clave es también el nombre de su
    marca: sin la red /v1/ en reposo en ella, SIN CONCLUSION (C2d)."""
    api = respuestas(res.get(clave + "_api") or [])
    una = len(api) == 1 and api[0][0] == "POST" and api[0][1].endswith(fin_ruta) and api[0][2] == 401
    abierta = res.get(clave + "_abierta", 1) == 1
    negativo(f"{nombre} con un codigo malo: lo dice junto al campo, lo vacia y deja el foco en el, sin salir "
             f"({res.get(clave)!r}, {res.get(clave + '_campo')}, {res.get(clave + '_foco')!r}, "
             f"{res.get(clave + '_ruta', ruta_esperada)!r}, {api})",
             res.get(clave) == TEXTO_CODIGO_NO_VALE and res.get(clave + "_campo") == campo
             and res.get(clave + "_foco") == foco_esperado and abierta
             and res.get(clave + "_ruta", ruta_esperada) == ruta_esperada and una,
             control and en_reposo(res, clave),
             "control: con el codigo bueno no se hizo, o la marca no se tomo con la red en reposo")


def ids_denuncias(acceso):
    """Los ids de las denuncias de la empresa, por la API del 8443 con el
    token del admin (Bearer)."""
    codigo, _, cuerpo = peticion("GET", "/v1/personal/denuncias", puerto=PUERTO_API,
                                 cabeceras={"Authorization": f"Bearer {acceso}"})
    if codigo != 200:
        raise Parada(f"m) el admin no puede listar las denuncias por la API ({codigo})")
    return {d["denuncia_id"] for d in json.loads(cuerpo)["denuncias"]}


def crear_denuncia(acceso, texto):
    """Crea una denuncia por la API pública del 8443, como un denunciante, y
    devuelve (id, código de seguimiento). La API no da el id al denunciante:
    sale del listado del admin, antes y después."""
    antes = ids_denuncias(acceso)
    codigo, _, cuerpo = peticion("POST", f"/v1/empresas/{IDENTIFICADOR}/denuncias", puerto=PUERTO_API,
                                 datos={"categoria": "fraude", "texto": texto})
    seguimiento = (json.loads(cuerpo) if codigo == 201 else {}).get("codigo_seguimiento")
    nuevas = ids_denuncias(acceso) - antes
    if not seguimiento or len(nuevas) != 1:
        raise Parada(f"m) no se pudo crear una denuncia de preparacion ({codigo})")
    return nuevas.pop(), seguimiento


def main_de_mutante(seccion, fichero_relativo, mutacion, imagen):
    """El main-*.js de la SPA con una mutación (texto original, texto mutado)
    en un fichero, de una copia de spa/ (el repositorio no se toca)."""
    copia = copia_de_spa(f"spa_{imagen.removeprefix(PROYECTO + '_')}")
    fichero = copia / fichero_relativo
    texto = fichero.read_text(encoding="utf-8")
    if texto.count(mutacion[0]) != 1:
        raise Parada(f"{seccion}) el mutante {imagen} no encuentra su texto en {fichero_relativo}")
    fichero.write_text(texto.replace(*mutacion), encoding="utf-8", newline="\n")
    compilacion(copia, imagen)
    r = en_imagen(imagen, "cat /spa/dist/canario-spa/browser/main-*.js")
    if r.rc != 0 or len(r.out) < 1000:
        # La salida de la orden va en una línea sangrada, que el filtro del CI no publica.
        p(f"   {r.err.strip()[-300:]!r}")
        raise Parada(f"{seccion}) no se pudo leer el main-*.js del mutante {imagen}")
    return r.out.encode("utf-8")


def main_del_mutante_xss():
    """El main-*.js de la SPA con el texto libre en [innerHTML]."""
    return main_de_mutante("m", pathlib.Path("src", "app", "denuncias", "texto-libre.ts"), MUTANTE_XSS,
                           IMAGEN_MUTANTE_XSS)


def seccion_m():
    global ULTIMO_PASO
    p("=== m) denuncias en Chromium: listado, asignacion, expediente sin lectura automatica, XSS, mensajes y estados")
    if not PATRON_SECRETO_TOTP.fullmatch(SECRETO_ADMIN):
        sinc("m) sin el secreto TOTP del admin (i no termino) no se pueden probar las denuncias")
        return

    # Preparación por la API del 8443: el admin con Bearer (para saber los
    # ids) y el denunciante, que escribe las cargas en la denuncia y en un
    # mensaje.
    codigo_totp = codigo_tras(SECRETO_ADMIN, ULTIMO_PASO)
    ULTIMO_PASO = int(time.time()) // 30
    codigo, _, cuerpo = peticion("POST", RUTA_SESIONES, puerto=PUERTO_API, datos={
        "empresa": IDENTIFICADOR, "email": EMAIL_ADMIN, "contrasena": CONTRASENA_ADMIN, "codigo_totp": codigo_totp})
    acceso = (json.loads(cuerpo) if codigo == 201 else {}).get("token_acceso")
    if not acceso:
        raise Parada(f"m) el admin no pudo iniciar sesion por la API ({codigo})")
    d1, seguimiento = crear_denuncia(acceso, CARGA_DENUNCIA)
    d2, _ = crear_denuncia(acceso, "Denuncia sin cargas, para el admin.")
    codigo, _, _ = peticion("POST", "/v1/seguimiento/mensajes", puerto=PUERTO_API,
                            datos={"codigo": seguimiento, "texto": CARGA_MENSAJE})
    if codigo != 201:
        raise Parada(f"m) el denunciante no pudo escribir su mensaje ({codigo})")
    mutante = main_del_mutante_xss()

    datos = {"d1": d1, "d2": d2, "marca": MARCA_CARGA, "texto_personal": TEXTO_PERSONAL, "texto_final": TEXTO_FINAL}
    res = navegador("navegador_m", NAVEGADOR_DENUNCIAS,
                    [SPKI_INTERMEDIA, IDENTIFICADOR, EMAIL_ADMIN, CONTRASENA_ADMIN, SECRETO_ADMIN, str(ULTIMO_PASO),
                     EMAIL_INSTRUCTOR_M, CONTRASENA_NUEVAS, MAIN],
                    {"datos.json": json.dumps(datos, ensure_ascii=False).encode("utf-8"), "mutante.js": mutante})
    if res is None:
        sinc("m) no se pudo ejecutar el navegador")
        return
    if "excepcion" in res:
        pasa(False, f"m) el recorrido se interrumpe: {texto_excepcion(res['excepcion'])}")
        p(f"   avisos a la vista en cada pagina: {res.get('avisos_visibles')}")
    ULTIMO_PASO = res.get("ultimo_paso_admin", ULTIMO_PASO)
    ruta_d1 = f"/v1/personal/denuncias/{d1}"

    # Menú y listado.
    pasa(res.get("menu_admin") == MENU_ADMIN and res.get("menu_instructor") == MENU_INSTRUCTOR,
         f"m) el menu del admin y del instructor lleva Denuncias ({res.get('menu_admin')}, {res.get('menu_instructor')})")
    control_listado = res.get("filas_admin") == sorted([d1, d2])
    pasa(control_listado, f"m) control: el admin ve las dos denuncias ({res.get('filas_admin')})")
    negativo(f"m) el instructor solo ve la que tiene asignada ({res.get('filas_instructor')})",
             res.get("filas_instructor") == [d1], control_listado)
    control_enlace = res.get("enlaces_admin_despues") == [0, 1]
    pasa(control_enlace, f"m) control: tras asignarse una, el admin tiene su enlace ({res.get('enlaces_admin_despues')})")
    negativo(f"m) sin asignar, el admin no tiene enlace a la denuncia ({res.get('enlaces_admin_antes')})",
             res.get("enlaces_admin_antes") == [0, 0], control_enlace)
    asignar = respuestas(res.get("asignar_api") or [])
    # C2d: cada oráculo de una marca exige que se tomara con la red /v1/ en
    # reposo (en_reposo); si no, SIN CONCLUSION.
    negativo(f"m) el admin asigna desde el listado y la fila dice a quien ({res.get('asignada_d1')!r}, {asignar})",
             res.get("asignada_d1") == f"La denuncia {d1} está asignada a {EMAIL_INSTRUCTOR_M}."
             and ("PUT", f"{ruta_d1}/asignacion", 204) in asignar
             and EMAIL_INSTRUCTOR_M in (res.get("fila_d1_admin") or ""), en_reposo(res, "asignar"))

    # Un id que no es un uuid y la carga directa.
    control_directa = (res.get("directa") == {"ruta": f"/denuncias/{d1}", "h1": H1_DENUNCIA}
                       and res.get("directa_boton") == 1)
    pasa(control_directa, f"m) control: /denuncias/<uuid> abre la pagina de la denuncia ({res.get('directa')})")
    negativo(f"m) {RUTA_CSPT} es 'no encontrada' y no pide nada a la API ({res.get('cspt')}, "
             f"{respuestas(res.get('cspt_api') or [])})",
             res.get("cspt") == {"ruta": RUTA_CSPT, "h1": H1_NO_ENCONTRADA} and res.get("cspt_api") == [],
             control_directa and en_reposo(res, "cspt"))
    control_lectura = res.get("abrir_lecturas") == 1 and res.get("auditadas_despues") == 1
    pasa(control_lectura, f"m) control: el boton lee una vez y deja una fila de auditoria "
                          f"({res.get('abrir_lecturas')}, {res.get('auditadas_despues')})")
    negativo(f"m) la carga directa no lee nada ni deja fila ({res.get('directa_lecturas')}, {res.get('auditadas_antes')})",
             res.get("directa_lecturas") == 0 and res.get("auditadas_antes") == 0,
             control_lectura and en_reposo(res, "directa"))
    pasa(res.get("foco_abrir") == FOCO_EXPEDIENTE, f"m) al abrir, el foco va al expediente ({res.get('foco_abrir')!r})")

    # XSS almacenado, con el mutante como control.
    mutado = res.get("mutante") or {}
    control_xss = mutado.get("img") == 1 and bool(res.get("mutante_csp"))
    pasa(control_xss, f"m) control: con [innerHTML], la carga crea un <img> aunque la CSP siga puesta y bloquee su "
                      f"carga ({mutado}, {(res.get('mutante_csp') or [''])[0][:120]!r})")
    xss = res.get("xss") or {}
    negativo(f"m) las cargas salen como texto literal, sin crear ningun elemento ni ejecutar nada "
             f"({xss.get('ajenos')}, {xss.get('peligrosos')}, {xss.get('bandera')})",
             xss.get("textos") == [CARGA_DENUNCIA, MENSAJE_MARCADO] and xss.get("ajenos") == 0
             and xss.get("peligrosos") == 0 and xss.get("bandera") == "undefined", control_xss,
             f"textos {[ascii(t) for t in xss.get('textos') or []]}")
    # Los invisibles, con el mismo mutante como control: sin marcar, el
    # carácter llega a la página y la comprobación lo ve. El mutante abre el
    # expediente al final del recorrido, con cuatro textos: la denuncia, el
    # mensaje del denunciante (el único con invisibles), el del personal y el
    # mensaje final.
    control_invisibles = mutado.get("invisibles") == [False, True, False, False]
    pasa(control_invisibles, f"m) control: sin marcar, los invisibles del mensaje llegan a la pagina y se detectan "
                             f"({mutado.get('invisibles')})")
    negativo(f"m) ningun caracter invisible llega a la pagina: cada racha sale como su marca, y la marca escrita "
             f"a mano no es una ({xss.get('invisibles')}, {xss.get('marcas')})",
             xss.get("invisibles") == [False, False] and xss.get("marcas") == [[], MARCAS_MENSAJE], control_invisibles)
    pasa(xss.get("avisos") == [None, AVISO_MENSAJE],
         f"m) el aviso de invisibles va unido al texto que los tiene, con su numero, y no al que no tiene "
         f"({xss.get('avisos')})")
    consola, errores = res.get("consola") or [], res.get("errores") or []
    corte = res.get("consola_antes_del_control", len(consola))
    pasa(res.get("almacen_instructor") == [0, 0] and not any(MARCA_CARGA in m for m in consola[:corte]),
         f"m) el expediente no va al almacenamiento ni a la consola ({res.get('almacen_instructor')})")

    # Mensajes y estados, sin volver a leer.
    mensaje = respuestas(res.get("mensaje_api") or [])
    vistos = res.get("mensajes_vistos") or [""]
    negativo(f"m) el mensaje se envia y se anade con su numero, sin volver a leer ({mensaje}, {vistos[-1]!r})",
             res.get("mensaje_hecho") == TEXTO_MENSAJE_ENVIADO and mensaje == [("POST", f"{ruta_d1}/mensajes", 201)]
             and "Mensaje 2 · Usted" in vistos[-1] and TEXTO_PERSONAL in vistos[-1], en_reposo(res, "mensaje"))
    estado_1 = respuestas(res.get("estado_1_api") or [])
    negativo(f"m) pasa a En instruccion ({res.get('estado_1')!r}, {estado_1})",
             res.get("estado_1") == TEXTO_EN_INSTRUCCION and estado_1 == [("POST", f"{ruta_d1}/estado", 204)]
             and res.get("estado_visto_1") == "En instrucción", en_reposo(res, "estado_1"))
    cierre = respuestas(res.get("cierre_api") or [])
    control_cierre = cierre == [("POST", f"{ruta_d1}/estado", 204)]
    negativo(f"m) control: con el mensaje final, cerrar se envia ({cierre})", control_cierre,
             en_reposo(res, "cierre_final"))
    control_cierre = control_cierre and en_reposo(res, "cierre_final")
    negativo(f"m) cerrar sin mensaje final no envia nada ({respuestas(res.get('cierre_sin_mensaje_api') or [])}, "
             f"falta {res.get('cierre_sin_mensaje_falta')})",
             res.get("cierre_sin_mensaje_api") == [] and res.get("cierre_sin_mensaje_falta") is True,
             control_cierre and en_reposo(res, "cierre_sin_mensaje"))
    tras_cierre = res.get("mensajes_tras_cierre") or [""]
    pasa(res.get("cierre") == TEXTO_CIERRE and res.get("estado_visto_2") == "Resuelta"
         and CABECERA_PENDIENTE in tras_cierre[-1] and TEXTO_FINAL in tras_cierre[-1]
         and res.get("formularios_tras_cierre") == 0,
         f"m) tras cerrar: el estado, el mensaje final pendiente de numero y sin formularios ({res.get('cierre')!r})")
    pasa(res.get("lecturas_tras_acciones") == 1,
         f"m) mensaje y estados no vuelven a leer el expediente ({res.get('lecturas_tras_acciones')} lectura)")

    # No veraz: solo el admin, con confirmación.
    control_no_veraz = res.get("no_veraz_admin") == 1
    pasa(control_no_veraz, f"m) control: el admin tiene 'Declarar no veraz' en la suya ({res.get('no_veraz_admin')})")
    negativo(f"m) el instructor no tiene 'Declarar no veraz' ({res.get('no_veraz_instructor')})",
             res.get("no_veraz_instructor") == 0, control_no_veraz)
    no_veraz = respuestas(res.get("no_veraz_api") or [])
    negativo(f"m) no veraz pide confirmacion, se declara y sale del listado ({res.get('foco_no_veraz')!r}, "
             f"{no_veraz}, {res.get('filas_admin_final')})",
             res.get("foco_no_veraz") == FOCO_NO_VERAZ
             and no_veraz == [("POST", f"/v1/personal/denuncias/{d2}/estado", 204)]
             and res.get("no_veraz_hecho") == (f"La denuncia {d2} está declarada no veraz: ya no existe para el canal "
                                               "y se suprimirá en la siguiente ejecución de la supresión.")
             and res.get("filas_admin_final") == [d1], en_reposo(res, "no_veraz"))
    oraculos_ventana("NAVEGADOR_DENUNCIAS", res,
                     {"/v1/personal/denuncias/{d2}": f"/v1/personal/denuncias/{d2}"})

    # "Atrás" tras cerrar la sesión.
    control_atras = res.get("atras_antes") is True and "/denuncias" in (res.get("atras_visitadas") or [])
    pasa(control_atras, f"m) control: antes de cerrar la sesion el expediente esta en la pagina, y 'atras' pasa por "
                        f"/denuncias ({res.get('atras_visitadas')})")
    negativo(f"m) tras cerrar la sesion, 'atras' acaba en /entrar sin el expediente ({res.get('atras_ruta')!r}, "
             f"{res.get('atras_h1')!r})",
             res.get("atras_ruta") == "/entrar" and res.get("atras_h1") == H1_ENTRAR and res.get("atras_marca") is False,
             control_atras)

    # Consola.
    control_csp = bool(senales_csp(consola[corte:]))
    pasa(control_csp, f"m) control: el mutante y una conexion a otro origen dejan su violacion de la CSP "
                      f"({senales_csp(consola[corte:])[:1]})")
    negativo(f"m) en todo el recorrido, ninguna violacion de la CSP ni error de JavaScript "
             f"({len(senales_csp(consola[:corte]))}, {len(errores)})",
             not senales_csp(consola[:corte]) and not errores, control_csp,
             f"{senales_csp(consola[:corte])[:3]} {errores[:3]}")


def ultima_secuencia(cabeceras):
    """La secuencia más reciente de la auditoría de la empresa, por la API del
    8443 (la primera fila de /auditoria/recientes)."""
    codigo, _, cuerpo = peticion("GET", "/v1/personal/auditoria/recientes", puerto=PUERTO_API, cabeceras=cabeceras)
    filas = json.loads(cuerpo)["filas"] if codigo == 200 else []
    if not filas:
        raise Parada(f"n) el admin no puede leer la auditoria por la API ({codigo})")
    return filas[0]["secuencia"]


def seccion_n():
    global ULTIMO_PASO
    p("=== n) auditoria en Chromium: menu por rol, emails, paginas, actualizar, verificacion y un email con HTML")
    if not PATRON_SECRETO_TOTP.fullmatch(SECRETO_ADMIN):
        sinc("n) sin el secreto TOTP del admin (i no termino) no se puede probar la auditoria")
        return

    # Preparación por la API del 8443, con el admin (Bearer): más de una
    # página de auditoría, releyendo una denuncia que se asigna (cada lectura
    # deja una fila y releer no cuenta para el tope), y después la cuenta con
    # el email que es HTML, para que su fila quede en la primera página.
    codigo_totp = codigo_tras(SECRETO_ADMIN, ULTIMO_PASO)
    ULTIMO_PASO = int(time.time()) // 30
    codigo, _, cuerpo = peticion("POST", RUTA_SESIONES, puerto=PUERTO_API, datos={
        "empresa": IDENTIFICADOR, "email": EMAIL_ADMIN, "contrasena": CONTRASENA_ADMIN, "codigo_totp": codigo_totp})
    acceso = (json.loads(cuerpo) if codigo == 201 else {}).get("token_acceso")
    if not acceso:
        raise Parada(f"n) el admin no pudo iniciar sesion por la API ({codigo})")
    cabeceras = {"Authorization": f"Bearer {acceso}"}
    codigo, _, cuerpo = peticion("GET", RUTA_YO, puerto=PUERTO_API, cabeceras=cabeceras)
    if codigo != 200:
        raise Parada(f"n) el admin no puede leer su cuenta por la API ({codigo})")
    admin_id = json.loads(cuerpo)["usuario_id"]
    denuncia, _ = crear_denuncia(acceso, "Denuncia para llenar la auditoria.")
    ruta_denuncia = f"/v1/personal/denuncias/{denuncia}"
    codigo, _, _ = peticion("PUT", f"{ruta_denuncia}/asignacion", puerto=PUERTO_API, cabeceras=cabeceras,
                            datos={"usuario_id": admin_id})
    if codigo != 204:
        raise Parada(f"n) el admin no pudo asignarse la denuncia de relleno ({codigo})")
    for _ in range(max(0, FILAS_AUDITORIA_N - ultima_secuencia(cabeceras))):
        codigo, _, _ = peticion("GET", ruta_denuncia, puerto=PUERTO_API, cabeceras=cabeceras)
        if codigo != 200:
            raise Parada(f"n) no se pudo leer la denuncia de relleno ({codigo})")
    # Invitar pide un código TOTP recién escrito (app/personal.py,
    # transaccion_con_codigo): el del login ya está gastado.
    codigo_totp = codigo_tras(SECRETO_ADMIN, ULTIMO_PASO)
    ULTIMO_PASO = int(time.time()) // 30
    codigo, _, cuerpo = peticion("POST", "/v1/personal/usuarios", puerto=PUERTO_API, cabeceras=cabeceras,
                                 datos={"email": EMAIL_XSS, "rol": "instructor", "codigo_totp": codigo_totp})
    if codigo != 201:
        # Si la API lo rechaza, la suposición (validar_email admite este
        # email) es falsa y la prueba no tiene sentido: se para y se dice.
        raise Parada(f"n) la API no admite el email con HTML ({codigo}): revisar la suposicion de la prueba")
    mutante = main_de_mutante("n", pathlib.Path("src", "app", "auditoria", "auditoria.ts"), MUTANTE_XSS_AUDITORIA,
                              IMAGEN_MUTANTE_XSS_AUDITORIA)

    res = navegador("navegador_n", NAVEGADOR_AUDITORIA,
                    [SPKI_INTERMEDIA, IDENTIFICADOR, EMAIL_ADMIN, CONTRASENA_ADMIN, SECRETO_ADMIN, str(ULTIMO_PASO),
                     EMAIL_AUDITOR_N, EMAIL_INSTRUCTOR_N, EMAIL_OTRA_N, CONTRASENA_NUEVAS, MAIN],
                    {"mutante.js": mutante})
    if res is None:
        sinc("n) no se pudo ejecutar el navegador")
        return
    if "excepcion" in res:
        pasa(False, f"n) el recorrido se interrumpe: {texto_excepcion(res['excepcion'])}")
        p(f"   avisos a la vista en cada pagina: {res.get('avisos_visibles')}")
    ULTIMO_PASO = res.get("ultimo_paso_admin", ULTIMO_PASO)

    # Menú y guard por rol, con el auditor como control.
    pasa(res.get("menu_admin") == MENU_ADMIN and res.get("menu_auditor") == MENU_AUDITOR,
         f"n) el menu del admin y del auditor lleva Auditoria ({res.get('menu_admin')}, {res.get('menu_auditor')})")
    pasa(res.get("menu_instructor") == MENU_INSTRUCTOR, f"n) el del instructor no ({res.get('menu_instructor')})")
    control_guard = (res.get("auditor_url") == {"ruta": "/auditoria", "h1": H1_AUDITORIA}
                     and res.get("api_auditor") == 200)
    pasa(control_guard, f"n) control: el auditor abre /auditoria por su URL y la API le da 200 "
                        f"({res.get('auditor_url')}, {res.get('api_auditor')})")
    negativo(f"n) el instructor vuelve a /inicio y la API le da 403 ({res.get('instructor_url')}, "
             f"{res.get('api_instructor')})",
             res.get("instructor_url") == {"ruta": "/inicio", "h1": H1_INICIO} and res.get("api_instructor") == 403,
             control_guard)

    # Páginas.
    pagina_1, todas = res.get("pagina_1") or [], res.get("todas") or []
    numeros_1 = [int(f[0]) for f in pagina_1 if f and f[0].isdigit()]
    numeros = [int(f[0]) for f in todas if f and f[0].isdigit()]
    control_paginas = (len(pagina_1) == TAMANO_PAGINA_AUDITORIA == len(numeros_1) and res.get("boton_anteriores") == 1
                       and numeros_1 == list(range(numeros_1[0], numeros_1[0] - TAMANO_PAGINA_AUDITORIA, -1)))
    pasa(control_paginas, f"n) la primera pagina son {TAMANO_PAGINA_AUDITORIA} filas, de la mas reciente hacia atras, "
                          f"con 'Cargar anteriores' ({len(pagina_1)}, {numeros_1[:1]})")
    negativo(f"n) 'Cargar anteriores' completa la tabla sin huecos hasta la fila 1 ({res.get('clics')} clics, "
             f"{len(todas)} filas)",
             len(numeros) == len(todas) and numeros == list(range(numeros_1[0] if numeros_1 else 0, 0, -1)),
             control_paginas)
    hecho = res.get("hecho_anteriores") or ""
    pasa(hecho.endswith(TEXTO_PRINCIPIO) and res.get("foco_final") == hecho,
         f"n) al llegar al principio lo dice y el foco va al aviso ({hecho!r}, foco {res.get('foco_final')!r})")
    pasa(all(len(f) == 5 and PATRON_DIA.fullmatch(f[1]) for f in todas),
         "n) cada fila tiene numero, dia (dd/mm/aaaa), quien, que y sobre que")

    # Quién y sobre qué, con emails.
    triples = [f[2:] for f in todas]
    pasa([EMAIL_ADMIN, "Invitación", EMAIL_AUDITOR_N] in triples,
         "n) la invitacion del auditor dice quien la hizo y a quien, por su email")
    pasa(["Plataforma", "Invitación del primer admin", EMAIL_ADMIN] in triples,
         "n) la invitacion del primer admin la hizo la plataforma y dice a quien")
    pasa(any(q == EMAIL_ADMIN and a == "Asignación" and s.startswith("Denuncia ") and s.endswith(f", a {EMAIL_INSTRUCTOR_M}")
             for q, a, s in triples), "n) la asignacion de m dice la denuncia y la cuenta, por su email")
    pasa([EMAIL_ADMIN, "Baja", EMAIL_AUDITOR] in triples, "n) la baja de l dice a quien se dio de baja, por su email")
    sin_traducir = sorted({a for _, a, _ in triples} - NOMBRES_ACCION)
    pasa(bool(triples) and not sin_traducir, f"n) ninguna accion sale sin traducir {sin_traducir if sin_traducir else ''}"
         .rstrip())
    sin_email = [q for q, _, _ in triples if not q or PATRON_UUID.fullmatch(q)]
    pasa(bool(triples) and not sin_email, f"n) quien actua sale siempre con su email o su nombre ({sin_email[:3]})")
    pasa(res.get("enlaces_tabla") == 0, f"n) la tabla no tiene enlaces ({res.get('enlaces_tabla')})")
    pasa(res.get("almacen_auditor") == [0, 0], f"n) nada va al almacenamiento ({res.get('almacen_auditor')})")

    # Actualizar y verificar.
    tras = res.get("tras_actualizar") or [[""] * 5]
    nueva = tras[0]
    pasa(len(tras) == TAMANO_PAGINA_AUDITORIA and nueva[2:] == [EMAIL_ADMIN, "Invitación", EMAIL_OTRA_N]
         and numeros_1 and int(nueva[0]) > numeros_1[0]
         and res.get("actualizada") == f"Auditoría actualizada: la fila más reciente es la nº {nueva[0]}.",
         f"n) 'Actualizar' vuelve a la primera pagina con la fila nueva arriba ({res.get('actualizada')!r}, {nueva})")
    pasa(res.get("foco_actualizar") == "Actualizar",
         f"n) y el foco sigue en el boton ({res.get('foco_actualizar')!r})")
    pasa(res.get("cadena") == TEXTO_CADENA_INTACTA, f"n) la verificacion dice que la cadena esta intacta "
                                                   f"({res.get('cadena')!r})")
    pasa(res.get("h1_admin") == H1_AUDITORIA and (res.get("admin_primera") or [[""] * 5])[0][2:]
         == [EMAIL_ADMIN, "Invitación", EMAIL_OTRA_N],
         f"n) el admin la ve igual, con su ultima accion arriba ({res.get('admin_primera')})")

    # El email con HTML, con el mutante como control.
    control_xss = (res.get("mutante") or 0) >= 1 and bool(res.get("mutante_csp"))
    pasa(control_xss, f"n) control: con [innerHTML], el email crea un <img> aunque la CSP siga puesta y bloquee su "
                      f"carga ({res.get('mutante')}, {(res.get('mutante_csp') or [''])[0][:120]!r})")
    como_texto = res.get("email_como_texto") or {}
    negativo(f"n) el email sale como texto literal, sin crear ningun elemento ni ejecutar nada "
             f"({como_texto.get('hijos')}, {como_texto.get('peligrosos')}, {como_texto.get('bandera')})",
             como_texto.get("celdas") == [EMAIL_XSS] and como_texto.get("hijos") == 0
             and como_texto.get("peligrosos") == 0 and como_texto.get("bandera") == "undefined", control_xss,
             f"celdas {como_texto.get('celdas')}")

    # Consola.
    consola, errores = res.get("consola") or [], res.get("errores") or []
    corte = res.get("consola_antes_del_control", len(consola))
    control_csp = bool(senales_csp(consola[corte:]))
    pasa(control_csp, f"n) control: el mutante y una conexion a otro origen dejan su violacion de la CSP "
                      f"({senales_csp(consola[corte:])[:1]})")
    negativo(f"n) en todo el recorrido, ninguna violacion de la CSP ni error de JavaScript "
             f"({len(senales_csp(consola[:corte]))}, {len(errores)})",
             not senales_csp(consola[:corte]) and not errores, control_csp,
             f"{senales_csp(consola[:corte])[:3]} {errores[:3]}")


def ids_paginados(cabeceras):
    """Los ids de todas las denuncias que ve el admin, página a página por la
    API del 8443: el oráculo de "Cargar más", que no pasa por la SPA."""
    ids, cursor = [], None
    for _ in range(20):
        ruta = "/v1/personal/denuncias"
        if cursor is not None:
            ruta += "?cursor=" + urllib.parse.quote(cursor, safe="")
        codigo, _, cuerpo = peticion("GET", ruta, puerto=PUERTO_API, cabeceras=cabeceras)
        if codigo != 200:
            raise Parada(f"o) el admin no puede listar las denuncias por la API ({codigo})")
        pagina = json.loads(cuerpo)
        ids += [d["denuncia_id"] for d in pagina["denuncias"]]
        cursor = pagina["siguiente"]
        if cursor is None:
            return ids
    raise Parada("o) el listado de denuncias de la API no termina en 20 paginas")


def seccion_o():
    global ULTIMO_PASO
    p("=== o) botones ocupados en Chromium: el foco tras un login fallido, el doble clic y 'Cargar mas' hasta el final")
    if not PATRON_SECRETO_TOTP.fullmatch(SECRETO_ADMIN):
        sinc("o) sin el secreto TOTP del admin (i no termino) no se pueden probar los botones")
        return

    # Preparación por la API del 8443: una página entera de denuncias más,
    # como un denunciante, y la lista completa que ve el admin (Bearer).
    codigo_totp = codigo_tras(SECRETO_ADMIN, ULTIMO_PASO)
    ULTIMO_PASO = int(time.time()) // 30
    codigo, _, cuerpo = peticion("POST", RUTA_SESIONES, puerto=PUERTO_API, datos={
        "empresa": IDENTIFICADOR, "email": EMAIL_ADMIN, "contrasena": CONTRASENA_ADMIN, "codigo_totp": codigo_totp})
    acceso = (json.loads(cuerpo) if codigo == 201 else {}).get("token_acceso")
    if not acceso:
        raise Parada(f"o) el admin no pudo iniciar sesion por la API ({codigo})")
    for i in range(DENUNCIAS_O):
        codigo, _, _ = peticion("POST", f"/v1/empresas/{IDENTIFICADOR}/denuncias", puerto=PUERTO_API,
                                datos={"categoria": "fraude", "texto": f"Denuncia {i + 1} para la segunda pagina."})
        if codigo != 201:
            raise Parada(f"o) no se pudo crear la denuncia de relleno {i + 1} ({codigo})")
    visibles = ids_paginados({"Authorization": f"Bearer {acceso}"})
    entrar = pathlib.Path("src", "app", *FICHERO_ENTRAR.split("/"))
    mutante_foco = main_de_mutante("o", entrar, MUTANTE_DISABLED, IMAGEN_MUTANTE_FOCO)
    mutante_guarda = main_de_mutante("o", entrar, MUTANTE_GUARDA, IMAGEN_MUTANTE_GUARDA)

    res = navegador("navegador_o", NAVEGADOR_BOTONES,
                    [SPKI_INTERMEDIA, IDENTIFICADOR, EMAIL_ADMIN, CONTRASENA_ADMIN, SECRETO_ADMIN, str(ULTIMO_PASO),
                     EMAIL_SIN_CUENTA, MAIN],
                    {"foco.js": mutante_foco, "guarda.js": mutante_guarda})
    if res is None:
        sinc("o) no se pudo ejecutar el navegador")
        return
    if "excepcion" in res:
        pasa(False, f"o) el recorrido se interrumpe: {texto_excepcion(res['excepcion'])}")
        p(f"   avisos a la vista en cada pagina: {res.get('avisos_visibles')}")
    ULTIMO_PASO = res.get("ultimo_paso_admin", ULTIMO_PASO)

    # El foco tras un login fallido con Enter, con el mutante con disabled
    # como control.
    boton = ["BUTTON", "Entrar"]
    real, mutado = res.get("foco_real") or {}, res.get("foco_mutante") or {}
    control_foco = mutado.get("antes") == boton and mutado.get("despues") == ["BODY", ""]
    pasa(control_foco, f"o) control: con disabled, tras un login fallido con Enter el foco acaba en el <body> "
                       f"({mutado.get('antes')}, {mutado.get('despues')})")
    negativo(f"o) con aria-disabled, el foco sigue en 'Entrar' ({real.get('antes')}, {real.get('despues')})",
             real.get("antes") == boton and real.get("despues") == boton, control_foco)
    pasa(real.get("alerta") == ALERTA_LOGIN, f"o) el fallo se anuncia con role=alert ({real.get('alerta')!r})")

    # El doble clic, con el mutante sin la guarda como control.
    # C2d: cada oráculo de una marca exige que se tomara con la red /v1/ en
    # reposo (en_reposo); si no, SIN CONCLUSION.
    control_guarda = res.get("doble_clic_mutante") == 2
    negativo(f"o) control: sin la guarda, un doble clic en 'Entrar' hace dos peticiones "
             f"({res.get('doble_clic_mutante')})", control_guarda,
             en_reposo(res, "posts_al_pulsar/doble_clic_mutante"))
    control_guarda = control_guarda and en_reposo(res, "posts_al_pulsar/doble_clic_mutante")
    negativo(f"o) un doble clic en 'Entrar' hace una sola peticion ({res.get('doble_clic')}; con un clic, "
             f"{res.get('un_clic')})",
             res.get("doble_clic") == 1 and res.get("un_clic") == 1,
             control_guarda and en_reposo(res, "posts_al_pulsar/un_clic", "posts_al_pulsar/doble_clic"))
    oraculos_ventana("NAVEGADOR_BOTONES", res)

    # "Cargar más" hasta el final, contra la lista de la API.
    if len(visibles) <= TAMANO_PAGINA_DENUNCIAS:
        sinc(f"o) el admin ve {len(visibles)} denuncias: no hay segunda pagina que cargar")
    else:
        primera, todas = res.get("primera") or [], res.get("todas") or []
        control_paginas = primera == visibles[:TAMANO_PAGINA_DENUNCIAS] and res.get("boton") == 1
        pasa(control_paginas, f"o) control: la primera pagina son las {TAMANO_PAGINA_DENUNCIAS} primeras de la API, "
                              f"con 'Cargar mas' ({len(primera)}, {res.get('boton')})")
        negativo(f"o) 'Cargar mas' completa la lista con las mismas {len(visibles)} filas que la API, sin repetir "
                 f"({res.get('pulsaciones')} pulsaciones, {len(todas)} filas)",
                 todas == visibles, control_paginas)
        ultima = len(visibles) - TAMANO_PAGINA_DENUNCIAS * ((len(visibles) - 1) // TAMANO_PAGINA_DENUNCIAS)
        cargadas = "Se ha cargado 1 denuncia más." if ultima == 1 else f"Se han cargado {ultima} denuncias más."
        esperado = f"{cargadas} {TEXTO_FINAL_LISTA}"
        pasa(res.get("hecho") == esperado and res.get("foco_final") == ["P", esperado] and res.get("boton_final") == 0,
             f"o) al final lo dice, el boton desaparece y el foco va al aviso ({res.get('hecho')!r}, "
             f"foco {res.get('foco_final')})")

    # Consola.
    consola, errores = res.get("consola") or [], res.get("errores") or []
    corte = res.get("consola_antes_del_control", len(consola))
    control_csp = bool(senales_csp(consola[corte:]))
    pasa(control_csp, f"o) control: una conexion a otro origen deja su violacion de la CSP ({senales_csp(consola[corte:])[:1]})")
    negativo(f"o) en todo el recorrido, ninguna violacion de la CSP ni error de JavaScript "
             f"({len(senales_csp(consola[:corte]))}, {len(errores)})",
             not senales_csp(consola[:corte]) and not errores, control_csp,
             f"{senales_csp(consola[:corte])[:3]} {errores[:3]}")


def seccion_p():
    global ULTIMO_PASO
    p("=== p) la fuente y el tema oscuro en Chromium, y la SPA a 320 px sin desbordar")
    if not PATRON_SECRETO_TOTP.fullmatch(SECRETO_ADMIN):
        sinc("p) sin el secreto TOTP del admin (i no termino) no se pueden mirar sus paginas")
        return
    res = navegador("navegador_p", NAVEGADOR_ESTETICA,
                    [SPKI_INTERMEDIA, IDENTIFICADOR, EMAIL_ADMIN, CONTRASENA_ADMIN, SECRETO_ADMIN, str(ULTIMO_PASO),
                     json.dumps(RUTAS_ANCHO), RUTA_SIN_PAGINA, str(ANCHO_ESCRITORIO), MEDIDA_ENTRADILLA, VIEWBOX_ANTERIOR,
                     json.dumps(ANCHOS_BARRA), EMAIL_LARGO_BARRA, str(ANCHO_CONTROL_BARRA), str(ANCHO_CONTROL_MENU)])
    if res is None:
        sinc("p) no se pudo ejecutar el navegador")
        return
    if "excepcion" in res:
        pasa(False, f"p) el recorrido se interrumpe: {texto_excepcion(res['excepcion'])}")
        p(f"   avisos a la vista en cada pagina: {res.get('avisos_visibles')}")
    ULTIMO_PASO = res.get("ultimo_paso_admin", ULTIMO_PASO)

    pasa(res.get("fuentes") == FUENTES_ESPERADAS,
         f"p) la pagina usa una sola fuente, Geist, y esta cargada ({res.get('fuentes')})")

    # El tema: el fondo en claro es el control de que se lee el de la hoja.
    control_tema = res.get("fondo_claro") == FONDO_CLARO
    pasa(control_tema, f"p) control: con el sistema en claro, el fondo es el del claro ({res.get('fondo_claro')!r})")
    negativo(f"p) con el sistema en oscuro, el fondo es el del oscuro ({res.get('fondo_oscuro')!r})",
             res.get("fondo_oscuro") == FONDO_OSCURO, control_tema)

    # La barra separa el email del rol: Angular quita los espacios entre
    # elementos y salían pegados.
    pasa(res.get("quien") == f"{EMAIL_ADMIN} {NOMBRE_ROL_ADMIN}",
         f"p) la barra separa el email del rol ({res.get('quien')!r})")

    # 320 px, con un elemento de 400 px como control.
    ancho_control = res.get("ancho_control") or [0, 0]
    control_ancho = ancho_control[0] > ancho_control[1] > 0
    pasa(control_ancho, f"p) control: un elemento de 400 px desborda a 320 px ({ancho_control})")
    anchos = res.get("anchos") or {}
    anchas = {r: a for r, a in anchos.items() if not 0 < a[0] <= a[1]}
    mirar = ["/entrar", *RUTAS_ANCHO, RUTA_SIN_PAGINA]
    negativo(f"p) a 320 px ninguna pagina desborda en horizontal ({len(anchos)} de {len(mirar)}) "
             f"{anchas if anchas else ''}".rstrip(),
             sorted(anchos) == sorted(mirar) and not anchas, control_ancho, f"{anchos}")
    confirmacion = res.get("ancho_confirmacion")
    if confirmacion is None:
        sinc("p) en /cuentas no hay ningun \"Dar de baja\" a 320 px: no se puede mirar la confirmacion abierta")
    else:
        negativo(f"p) a 320 px, /cuentas con la confirmacion de una baja abierta no desborda ({confirmacion})",
                 0 < confirmacion[0] <= confirmacion[1], control_ancho)

    # Leila en la lista vacía: decorativa (aria-hidden) y a la vista. Solo
    # se puede mirar si la lista de solicitudes está vacía de verdad.
    vacia = res.get("solicitudes_vacia")
    if not vacia or vacia.get("titulo") != TEXTO_SIN_SOLICITUDES:
        sinc(f"p) la lista de solicitudes no esta vacia ({vacia}): no se puede mirar a Leila")
    else:
        pasa(vacia.get("svg") == [["leila", "true"]] and vacia.get("alto", 0) > 0,
             f"p) con las solicitudes vacias, Leila sale decorativa (aria-hidden) y se ve ({vacia})")

    # Leila en la 404, que está fuera del armazón. Solo se puede mirar si la
    # página que sale es de verdad la 404.
    suelta = res.get("sin_pagina")
    if not suelta or suelta.get("h1") != H1_NO_ENCONTRADA:
        sinc(f"p) {RUTA_SIN_PAGINA} no da la pagina no encontrada ({suelta}): no se puede mirar a Leila")
    else:
        pasa(suelta.get("svg") == [["leila", "true"]] and suelta.get("alto", 0) > 0,
             f"p) en la pagina no encontrada, Leila sale decorativa (aria-hidden) y se ve ({suelta})")

    # Pulido 1: la barra, los títulos y las patas del canario, cada uno con
    # su regla de antes como control.
    hueco, hueco_mutante = res.get("hueco_barra"), res.get("hueco_barra_mutante")
    negativo(f"p) a {ANCHO_ESCRITORIO} px el boton de cerrar la sesion acaba en el borde derecho de la barra "
             f"(hueco {hueco}, esperado {HUECO_BARRA})",
             hueco == HUECO_BARRA, isinstance(hueco_mutante, int) and hueco_mutante != HUECO_BARRA,
             f"control: con la cuenta suelta (.cuenta-barra {{ display: contents }}) el hueco sigue siendo "
             f"{hueco_mutante}")
    # La barra en dos filas, a cada ancho con un email largo.
    formas, forma_mutante = res.get("forma_barra") or {}, res.get("forma_barra_mutante")
    control_forma = isinstance(forma_mutante, dict) and forma_mutante.get("hueco") != HUECO_BARRA
    pasa(control_forma, f"p) control: a {ANCHO_CONTROL_BARRA} px, con la cuenta suelta (.cuenta-barra "
                        f"{{ display: contents }}), el boton no acaba en el borde ({forma_mutante})")
    menu, menu_mutante = res.get("forma_menu"), res.get("forma_menu_mutante")
    control_menu = isinstance(menu_mutante, dict) and menu_mutante.get("debajo") is False
    pasa(control_menu, f"p) control: a {ANCHO_CONTROL_MENU} px, con el menu sin su fila entera "
                       f"(flex-basis: auto), el menu sube junto a la cuenta ({menu_mutante})")
    negativo(f"p) a {ANCHO_CONTROL_MENU} px, con el email del admin, el menu va debajo de la marca y la cuenta ({menu})",
             isinstance(menu, dict) and menu.get("debajo") is True, control_menu)
    if res.get("email_barra") != EMAIL_LARGO_BARRA:
        sinc(f"p) el email largo no quedo en la barra ({res.get('email_barra')!r}): no se puede mirar su forma")
    else:
        mal = {ancho: forma for ancho, forma in formas.items()
               if not (isinstance(forma, dict) and forma.get("hueco") == HUECO_BARRA and forma.get("debajo") is True
                       and forma.get("orden") is True and forma.get("desborda") is False
                       and (forma.get("fila") is True or int(ancho) not in ANCHOS_BARRA_FILA))}
        negativo(f"p) con un email de {len(EMAIL_LARGO_BARRA)} caracteres, a {ANCHOS_BARRA} px: el boton acaba en el "
                 f"borde, el menu va debajo y despues en el DOM, nada desborda y desde {ANCHOS_BARRA_FILA[0]} px la "
                 f"cuenta va en la fila de la marca {mal if mal else ''}".rstrip(),
                 sorted(int(a) for a in formas) == ANCHOS_BARRA and not mal, control_forma and control_menu,
                 f"{formas}")
    titulos, titulos_mutante = res.get("titulos"), res.get("titulos_mutante")
    negativo(f"p) h1, h2 y h3 con su tamano y su peso {titulos} (esperado {TITULOS_ESPERADOS})",
             titulos == TITULOS_ESPERADOS,
             isinstance(titulos_mutante, list) and titulos_mutante != TITULOS_ESPERADOS,
             f"control: con el h2 del navegador no cambia nada ({titulos_mutante})")
    patas = {sitio: contraste_rgb(res.get(clave)) for sitio, clave in (
        ("barra", "patas_barra"), ("/entrar en claro", "patas_entrar_claro"),
        ("/entrar en oscuro", "patas_entrar_oscuro"))}
    patas_mutante = contraste_rgb(res.get("patas_barra_mutante"))
    control_patas = patas_mutante is not None and patas_mutante < CONTRASTE_PATAS
    if any(v is None for v in patas.values()):
        sinc(f"p) no se pudo leer el color de las patas o de su fondo ({res.get('patas_barra')}, "
             f"{res.get('patas_entrar_claro')}, {res.get('patas_entrar_oscuro')})")
    else:
        negativo(f"p) las patas del canario contrastan al menos {CONTRASTE_PATAS}:1 con su fondo "
                 f"{ {s: round(v, 2) for s, v in patas.items()} }",
                 all(v >= CONTRASTE_PATAS for v in patas.values()), control_patas,
                 f"control: con el contorno casi negro, en la barra da {patas_mutante}")

    # Pulido 2a, cada medida con la regla de antes como control.
    altos, altos_mutante = res.get("altos_entrar"), res.get("altos_entrar_mutante")
    negativo(f"p) los controles de /entrar (email, contrasena, Mostrar y Entrar) miden {ALTO_CONTROL} px ({altos})",
             altos == [ALTO_CONTROL] * 4,
             isinstance(altos_mutante, list) and None not in altos_mutante
             and all(a > ALTO_CONTROL for a in altos_mutante),
             f"control: con el interlineado del cuerpo miden {altos_mutante}")
    # Pulido 2c: el select sin la apariencia nativa, cada medida con su
    # control.
    altos, altos_mutante = res.get("altos_filtro"), res.get("altos_filtro_mutante")
    negativo(f"p) el select del filtro de /denuncias y su boton miden {ALTO_CONTROL} px ({altos})",
             altos == [ALTO_CONTROL] * 2,
             isinstance(altos_mutante, list) and None not in altos_mutante
             and altos_mutante[0] > ALTO_CONTROL,
             f"control: con la apariencia nativa, a la que Chromium fuerza line-height: normal, "
             f"el select mide {altos_mutante}")
    apariencia = res.get("apariencia")
    negativo(f"p) en los colores forzados el select vuelve a la apariencia nativa ([sin, con] {apariencia})",
             apariencia == APARIENCIA_SELECT,
             isinstance(apariencia, list) and len(apariencia) == 2 and apariencia[0] != apariencia[1],
             "control: sin colores forzados la apariencia no es la misma")
    tabla, tabla_mutante = res.get("select_tabla"), res.get("select_tabla_mutante")
    negativo(f"p) un select de tabla deja a la derecha sitio para su flecha ([izquierda, derecha] {tabla})",
             tabla == RELLENO_SELECT_TABLA,
             isinstance(tabla_mutante, list) and tabla_mutante != RELLENO_SELECT_TABLA,
             f"control: con el atajo de antes el relleno es {tabla_mutante}")
    invitar, invitar_mutante = res.get("invitar"), res.get("invitar_mutante")
    en_fila = (isinstance(invitar, list) and len({t for t, _ in invitar}) == 1
               and all(a == ALTO_CONTROL for _, a in invitar))
    negativo(f"p) en /cuentas, el email, el rol, el codigo e Invitar van en una fila y miden {ALTO_CONTROL} px "
             f"([arriba, alto] {invitar})", en_fila,
             isinstance(invitar_mutante, list) and len({t for t, _ in invitar_mutante}) == 4,
             f"control: apilados, {invitar_mutante}")
    peso, peso_mutante = res.get("peso_h1"), res.get("peso_h1_mutante")
    negativo(f"p) el h1 de /entrar va a {PESO_H1_ACCESO} ({peso!r})", peso == PESO_H1_ACCESO,
             peso_mutante is not None and peso_mutante != PESO_H1_ACCESO,
             f"control: con el peso de antes va a {peso_mutante!r}")
    marca, marca_mutante = res.get("marca"), res.get("marca_mutante")
    negativo(f"p) el canario de la barra esta centrado con las mayusculas de \"Canario\" "
             f"(descuadre {marca} px, maximo {DESCUADRE_MARCA})",
             isinstance(marca, (int, float)) and marca <= DESCUADRE_MARCA,
             isinstance(marca_mutante, (int, float)) and marca_mutante > DESCUADRE_MARCA,
             f"control: con el viewBox {VIEWBOX_ANTERIOR} el descuadre es {marca_mutante}")
    hueco_h1, hueco_h1_mutante = res.get("hueco_h1"), res.get("hueco_h1_mutante")
    negativo(f"p) el h1 de /cuentas empieza {HUECO_H1} px por debajo del borde de main ({hueco_h1})",
             hueco_h1 == HUECO_H1, isinstance(hueco_h1_mutante, (int, float)) and hueco_h1_mutante > HUECO_H1,
             f"control: con el margen del navegador empieza a {hueco_h1_mutante}")
    fila, fila_mutante = res.get("fila"), res.get("fila_mutante")
    if fila is None:
        sinc("p) en /cuentas no hay ninguna fila de otra cuenta con botones: no se puede mirar el centrado")
    else:
        negativo(f"p) en la fila de otra cuenta, el email y sus botones estan centrados entre si "
                 f"(descuadre {fila} px, maximo {DESCUADRE_FILA})",
                 fila <= DESCUADRE_FILA, isinstance(fila_mutante, (int, float)) and fila_mutante > DESCUADRE_FILA,
                 f"control: con vertical-align: top el descuadre es {fila_mutante}")
    peligro, peligro_mutante = res.get("peligro"), res.get("peligro_mutante")
    if peligro is None:
        sinc("p) en /cuentas no hay ningun \"Dar de baja\": no se puede mirar el boton de peligro")
    else:
        negativo(f"p) \"Dar de baja\" va en rojo sobre el fondo {peligro} y se rellena con el puntero encima "
                 f"{res.get('peligro_encima')}",
                 peligro == PELIGRO_REPOSO and res.get("peligro_encima") == PELIGRO_ENCIMA,
                 isinstance(peligro_mutante, list) and peligro_mutante[0] != PELIGRO_REPOSO[0],
                 f"control: con la regla de antes, en reposo {peligro_mutante}")
        emails, emails_mutante = res.get("emails"), res.get("emails_mutante")
        if not (isinstance(emails_mutante, list) and any(n > LINEAS_EMAIL for n in emails_mutante)):
            sinc(f"p) con overflow-wrap: anywhere ningun email de /cuentas se parte al confirmar una baja "
                 f"({emails_mutante}): no se puede mirar")
        else:
            pasa(isinstance(emails, list) and len(emails) > 0 and all(n == LINEAS_EMAIL for n in emails),
                 f"p) con la confirmacion de una baja abierta, cada email de /cuentas sigue en una linea "
                 f"({emails}; control con anywhere: {emails_mutante})")
        pregunta = res.get("pregunta")
        pasa(isinstance(pregunta, list) and pregunta[0] == PREGUNTA_BAJA.format(pregunta[1]),
             f"p) el campo del codigo de la baja lleva la pregunta con el email de su fila como descripcion "
             f"({pregunta})")
    lineas, lineas_mutante = res.get("lineas"), res.get("lineas_mutante")
    corta = (isinstance(lineas_mutante, list) and len(lineas_mutante) >= 2
             and lineas_mutante[-1] < ULTIMA_LINEA_MINIMA * lineas_mutante[0])
    if not corta:
        sinc(f"p) sin text-wrap: balance la ultima linea de la lista vacia no queda corta ({lineas_mutante}): "
             f"no se puede mirar el reparto")
    else:
        pasa(isinstance(lineas, list) and len(lineas) >= 2 and lineas[-1] >= ULTIMA_LINEA_MINIMA * lineas[0],
             f"p) el texto de la lista vacia reparte sus lineas ({lineas} px; control sin balance: {lineas_mutante})")
    entradilla, entradilla_mutante = res.get("entradilla"), res.get("entradilla_mutante")
    negativo(f"p) la entradilla de /solicitudes no pasa de {MEDIDA_ENTRADILLA} ([ancho, medida] {entradilla})",
             isinstance(entradilla, list) and entradilla[0] <= entradilla[1],
             isinstance(entradilla_mutante, list) and entradilla_mutante[0] > entradilla_mutante[1],
             f"control: sin el limite, {entradilla_mutante}")

    # Consola.
    consola, errores = res.get("consola") or [], res.get("errores") or []
    corte = res.get("consola_antes_del_control", len(consola))
    control_csp = any("font-src" in m for m in senales_csp(consola[corte:]))
    pasa(control_csp, f"p) control: una fuente de otro origen deja su violacion de font-src "
                      f"({senales_csp(consola[corte:])[:1]})")
    negativo(f"p) en todo el recorrido, ninguna violacion de la CSP ni error de JavaScript "
             f"({len(senales_csp(consola[:corte]))}, {len(errores)})",
             not senales_csp(consola[:corte]) and not errores, control_csp,
             f"{senales_csp(consola[:corte])[:3]} {errores[:3]}")


# ---------------------------------------------------------------------------
# Limpieza, precondiciones y arranque
# ---------------------------------------------------------------------------
def limpiar():
    unitarios = [f"{IMAGEN_MUTANTE}_unitario_{i}" for i in range(1, len(MUTANTES_UNITARIOS) + 1)]
    ejecutar(["docker", "image", "rm", "-f", IMAGEN_MUTANTE, IMAGEN_MUTANTE_XSS, IMAGEN_MUTANTE_XSS_AUDITORIA,
              IMAGEN_MUTANTE_FOCO, IMAGEN_MUTANTE_GUARDA, IMAGEN_PRUEBAS, *unitarios])
    return dc("down", "-v", "--rmi", "local")


def seccion_q():
    p("=== q) el sitio del denunciante (8444) en Chromium: la hoja, el aviso del dispositivo y 320 px sin desbordar")
    if not IDENTIFICADOR:
        sinc("q) sin la empresa de i) no se puede abrir su formulario")
        return
    res = navegador("navegador_q", NAVEGADOR_WEB, [SPKI_INTERMEDIA, IDENTIFICADOR, TEXTO_DENUNCIA_WEB])
    if res is None:
        sinc("q) no se pudo ejecutar el navegador")
        return
    if "excepcion" in res:
        pasa(False, f"q) el recorrido se interrumpe: {texto_excepcion(res['excepcion'])}")

    # El recorrido: cada página es la que se espera, y la denuncia enviada
    # por el formulario se lee en el expediente.
    pasa(res.get("h1") == H1_WEB, f"q) el recorrido pasa por las cinco paginas ({res.get('h1')})")
    pasa(res.get("texto_expediente") == TEXTO_DENUNCIA_WEB,
         f"q) la denuncia enviada por el formulario se lee en el expediente ({res.get('texto_expediente')!r})")
    avisos = res.get("avisos") or {}
    pasa(avisos == {"inicio": AVISO_DISPOSITIVO, "formulario": AVISO_DISPOSITIVO, "seguimiento": AVISO_DISPOSITIVO},
         f"q) el inicio, el formulario y la consulta llevan los consejos de anonimato ({avisos})")

    # El tema, con el claro como control de que se lee el de la hoja: los
    # mismos fondos que la SPA en p).
    control_tema = res.get("fondo_claro") == FONDO_CLARO
    pasa(control_tema, f"q) control: con el sistema en claro, el fondo es el del claro ({res.get('fondo_claro')!r})")
    negativo(f"q) con el sistema en oscuro, el fondo es el del oscuro ({res.get('fondo_oscuro')!r})",
             res.get("fondo_oscuro") == FONDO_OSCURO, control_tema)

    # La fuente del sistema y ninguna declarada; una añadida a mano, sí.
    familia = res.get("familia") or ""
    pasa(familia.split(",")[0].strip() == FAMILIA_8444,
         f"q) la letra es la del sistema ({familia!r})")
    negativo(f"q) la pagina no declara ninguna fuente ({res.get('fuentes')})", res.get("fuentes") == 0,
             res.get("fuentes_control") == 1, f"control: una fuente anadida a mano da {res.get('fuentes_control')}")
    pasa(res.get("canario") == CANARIO_8444,
         f"q) el canario de la barra es decorativo (aria-hidden) y se ve ({res.get('canario')})")

    # Los controles a 38 px, como en la SPA, cada medida con su control.
    for nombre, clave, causa in (("el select y el boton del formulario", "altos_formulario",
                                  "con la apariencia nativa"),
                                 ("el campo y el boton de la consulta", "altos_seguimiento",
                                  "con el interlineado del cuerpo")):
        altos, mutante = res.get(clave), res.get(f"{clave}_mutante")
        negativo(f"q) {nombre} miden {ALTO_CONTROL} px ({altos})", altos == [ALTO_CONTROL] * 2,
                 isinstance(mutante, list) and None not in mutante and mutante[0] > ALTO_CONTROL,
                 f"control: {causa} miden {mutante}")
    apariencia = res.get("apariencia")
    negativo(f"q) en los colores forzados el select vuelve a la apariencia nativa ([sin, con] {apariencia})",
             apariencia == APARIENCIA_SELECT,
             isinstance(apariencia, list) and len(apariencia) == 2 and apariencia[0] != apariencia[1],
             "control: la apariencia no cambia con los colores forzados")

    # 320 px, con un bloque de 400 px como control.
    ancho_control = res.get("ancho_control") or [0, 0]
    control_ancho = ancho_control[0] > ancho_control[1] > 0
    pasa(control_ancho, f"q) control: un bloque de 400 px desborda a 320 px ({ancho_control})")
    anchos = res.get("anchos") or {}
    anchas = {n: a for n, a in anchos.items() if not 0 < a[0] <= a[1]}
    negativo(f"q) a 320 px ninguna pagina del 8444 desborda en horizontal ({len(anchos)} de {len(H1_WEB)}) "
             f"{anchas if anchas else ''}".rstrip(),
             sorted(anchos) == sorted(H1_WEB) and not anchas, control_ancho, f"{anchos}")

    consola = res.get("consola") or []
    corte = res.get("consola_antes_del_control", len(consola))
    control_csp = bool(senales_csp(consola[corte:]))
    pasa(control_csp,
         f"q) control: una imagen de otro origen deja su violacion de la CSP ({senales_csp(consola[corte:])[:1]})")
    negativo(f"q) en todo el recorrido, ninguna violacion de la CSP ({len(senales_csp(consola[:corte]))})",
             not senales_csp(consola[:corte]), control_csp, f"{senales_csp(consola[:corte])[:3]}")


def seccion_r():
    global ULTIMO_PASO
    p("=== r) el acceso con Google en Chromium: boton, vuelta, codigo y vinculos, con la pila real y con respuestas "
      "simuladas")
    if not PATRON_SECRETO_TOTP.fullmatch(SECRETO_ADMIN):
        sinc("r) sin el secreto TOTP del admin (i no termino) no se puede abrir Mi cuenta")
        return
    res = navegador("navegador_r", NAVEGADOR_EXTERNO,
                    [SPKI_INTERMEDIA, IDENTIFICADOR, EMAIL_ADMIN, CONTRASENA_ADMIN, SECRETO_ADMIN, str(ULTIMO_PASO)])
    if res is None:
        sinc("r) no se pudo ejecutar el navegador")
        return
    if "excepcion" in res:
        pasa(False, f"r) el recorrido se interrumpe: {texto_excepcion(res['excepcion'])}")
        p(f"   avisos a la vista en cada pagina: {res.get('avisos_visibles')}")
    ULTIMO_PASO = res.get("ultimo_paso_admin", ULTIMO_PASO)

    # El botón: sin Google configurado no sale; con Google anunciado (control),
    # sale después de "Entrar", type="button" y con la G decorativa.
    # C2d: cada oráculo de una marca exige que se tomara con la red /v1/ en
    # reposo (en_reposo); si no, SIN CONCLUSION.
    negativo(f"r) con los secretos de Google sin configurar, la API no anuncia ningun proveedor "
             f"({res.get('proveedores_real')}, {res.get('proveedores_cuerpo')})",
             res.get("proveedores_real") == [200] and res.get("proveedores_cuerpo") == PROVEEDORES_SIN_CONFIGURAR,
             en_reposo(res, "proveedores_real"))
    control_boton = res.get("botones_simulada") == BOTONES_CON_GOOGLE
    pasa(control_boton, f"r) control: con Google anunciado, su boton va despues de Entrar y es type=button "
                        f"({res.get('botones_simulada')})")
    negativo(f"r) sin proveedores, /entrar no tiene boton de Google ({res.get('botones_real')})",
             res.get("botones_real") == BOTONES_SIN_GOOGLE, control_boton)
    pasa(res.get("g_oculta") == "true", f"r) la G del boton es decorativa ({res.get('g_oculta')!r})")

    # La vuelta: solo los valores de la lista pintan algo, y la URL se limpia
    # siempre.
    control_vuelta = (res.get("vuelta_cancelado") == ["status", TEXTO_VUELTA_CANCELADO, True]
                      and res.get("url_cancelado") == "/entrar")
    pasa(control_vuelta, f"r) control: ?externo=cancelado da su aviso con el foco y limpia la URL "
                         f"({res.get('vuelta_cancelado')}, {res.get('url_cancelado')!r})")
    pasa(res.get("vuelta_fallido") == ["alert", TEXTO_VUELTA_FALLIDO, True] and res.get("url_fallido") == "/entrar",
         f"r) ?externo=fallido es un error ({res.get('vuelta_fallido')}, {res.get('url_fallido')!r})")
    for clave in ("script", "pendiente"):
        negativo(f"r) ?externo= con un valor fuera de la lista ({clave}) no pinta nada y limpia la URL "
                 f"({res.get('vuelta_' + clave)}, {res.get('url_' + clave)!r})",
                 res.get("vuelta_" + clave) is None and res.get("url_" + clave) == "/entrar", control_vuelta)

    # /entrar/codigo sin ticket: el 401 uniforme, sin WWW-Authenticate y sin
    # renovar (la petición ha llegado y ha dado 401: es el control).
    control_codigo = res.get("codigo_estado") == 401
    pasa(control_codigo and res.get("codigo_alerta") == TEXTO_CODIGO_NO_VALIDO,
         f"r) /entrar/codigo sin ticket da el 401 con su texto ({res.get('codigo_estado')}, {res.get('codigo_alerta')!r})")
    negativo(f"r) ese 401 no lleva WWW-Authenticate ni renueva la sesion ({res.get('codigo_www')!r}, "
             f"{res.get('codigo_api')})",
             res.get("codigo_www") is None and res.get("codigo_api") == [["POST", RUTA_SESION_EXTERNA]],
             control_codigo and en_reposo(res, "codigo"))

    # Mi cuenta: sin proveedores avisa y no hay formulario; con Google
    # anunciado (control), el formulario y sin aviso.
    control_cuenta = res.get("cuenta_formularios_simulada") == 1 and res.get("cuenta_avisos_simulada") == []
    pasa(control_cuenta, f"r) control: con Google anunciado, Mi cuenta tiene su formulario "
                         f"({res.get('cuenta_formularios_simulada')}, {res.get('cuenta_avisos_simulada')})")
    negativo(f"r) sin proveedores, Mi cuenta lo avisa y no tiene formulario ({res.get('cuenta_avisos_real')}, "
             f"{res.get('cuenta_formularios_real')})",
             res.get("cuenta_avisos_real") == [TEXTO_SIN_PROVEEDORES] and res.get("cuenta_formularios_real") == 0,
             control_cuenta)

    # El broker caído (503 simulado): /entrar sigue sin botón y sin ningún
    # aviso, porque la entrada con contraseña no depende de la lista; Mi
    # cuenta sí lo dice, visible y sin role=alert.
    caida_entrar = res.get("caida_entrar") or []
    control_caida = caida_entrar[:1] == [[503]]
    negativo(f"r) control: con el broker caido simulado, la lista da 503 ({caida_entrar[:1]})", control_caida,
             en_reposo(res, "caida_entrar"))
    control_caida = control_caida and en_reposo(res, "caida_entrar")
    negativo(f"r) con el broker caido, /entrar no tiene boton de Google ni aviso ({caida_entrar[1:]})",
             caida_entrar[1:] == [BOTONES_SIN_GOOGLE, 0], control_caida)
    pasa(res.get("caida_cuenta") == [TEXTO_NO_DISPONIBLE_SPA, None, 0, 0],
         f"r) con el broker caido, Mi cuenta lo dice sin role=alert y sin formulario ({res.get('caida_cuenta')})")

    # La vuelta de un vínculo sin ticket: un solo POST, 401, y /yo releído
    # después antes de dar el error; la URL limpia y recargar no lo repite.
    pendiente = res.get("pendiente_api") or []
    posts = [i for i, (metodo, ruta_api, _) in enumerate(pendiente) if metodo == "POST" and ruta_api == RUTA_VINCULO]
    control_pendiente = len(posts) == 1 and pendiente[posts[0]][2] == 401
    negativo(f"r) control: ?vinculo=pendiente completa el vinculo una vez y la API da 401 sin ticket "
             f"({pendiente})", control_pendiente, en_reposo(res, "pendiente"))
    control_pendiente = control_pendiente and en_reposo(res, "pendiente")
    releido = control_pendiente and ["GET", RUTA_YO, 200] in pendiente[posts[0] + 1:]
    negativo("r) tras ese 401 relee /yo, sin renovar la sesion",
             releido and not any(r[1] == RUTA_RENOVACION for r in pendiente), en_reposo(res, "pendiente"))
    pasa(res.get("pendiente_real") == ["alert", TEXTO_VINCULO_CADUCADO] and res.get("pendiente_url") == "/cuenta/externas",
         f"r) y da el error con la URL limpia ({res.get('pendiente_real')}, {res.get('pendiente_url')!r})")
    negativo(f"r) recargar /cuenta no repite el POST del vinculo ({res.get('recarga_api')})",
             ["POST", RUTA_VINCULO] not in (res.get("recarga_api") or []),
             control_pendiente and en_reposo(res, "recarga"))
    pasa(res.get("vinculo_409") == ["alert", DETALLE_DUPLICADO],
         f"r) el 409 al completar el vinculo ensena el detalle de la API ({res.get('vinculo_409')})")

    # El inicio: sin empresa no sale nada; con ella (control), sale el POST.
    control_empresa = res.get("con_empresa_api") == [["POST", "/v1/personal/externo/google/inicio"]]
    negativo(f"r) control: con la empresa, el boton pide el inicio ({res.get('con_empresa_api')})", control_empresa,
             en_reposo(res, "con_empresa"))
    control_empresa = control_empresa and en_reposo(res, "con_empresa")
    negativo(f"r) sin la empresa, el boton no pide nada y el campo se marca ({res.get('sin_empresa_api')}, "
             f"{res.get('sin_empresa_falta')})",
             res.get("sin_empresa_api") == [] and res.get("sin_empresa_falta") is True,
             control_empresa and en_reposo(res, "sin_empresa"))
    pasa(res.get("inicio_409") == TEXTO_SIN_DISPOSITIVO,
         f"r) sin dispositivo de confianza, el 409 explica la primera vez ({res.get('inicio_409')!r})")
    control_google = (res.get("google_url") or "").startswith(ORIGEN_GOOGLE)
    pasa(control_google, f"r) control: una URL de Google si se abre ({res.get('google_url')!r})")
    negativo(f"r) una URL de otro origen no se abre y lo dice ({res.get('ajena_url')!r}, {res.get('ajena_salidas')}, "
             f"{res.get('ajena_alerta')!r})",
             res.get("ajena_url") == "/entrar" and res.get("ajena_salidas") == []
             and res.get("ajena_alerta") == TEXTO_INESPERADO_SPA, control_google and en_reposo(res, "ajena"))
    oraculos_ventana("NAVEGADOR_EXTERNO", res)

    # bfcache: pageshow con persisted libera el botón; sin persisted (control)
    # sigue ocupado.
    control_bf = res.get("bf_ocupado") == "true" and res.get("bf_no_persistida") == "true"
    pasa(control_bf, f"r) control: el boton sigue ocupado tras un pageshow sin persisted "
                     f"({res.get('bf_ocupado')!r}, {res.get('bf_no_persistida')!r})")
    negativo(f"r) un pageshow persisted (bfcache) libera el boton ({res.get('bf_persistida')!r})",
             res.get("bf_persistida") is None, control_bf)

    # Consola.
    consola, errores = res.get("consola") or [], res.get("errores") or []
    corte = res.get("consola_antes_del_control", len(consola))
    control_csp = bool(senales_csp(consola[corte:]))
    pasa(control_csp, f"r) control: una conexion a otro origen deja su violacion de la CSP ({senales_csp(consola[corte:])[:1]})")
    negativo(f"r) en todo el recorrido, ninguna violacion de la CSP ni error de JavaScript "
             f"({len(senales_csp(consola[:corte]))}, {len(errores)})",
             not senales_csp(consola[:corte]) and not errores, control_csp,
             f"{senales_csp(consola[:corte])[:3]} {errores[:3]}")


def seccion_s():
    global ULTIMO_PASO
    p("=== s) aviso de inactividad en Chromium: el aviso 2 minutos antes, 'Seguir conectado', el cierre y su aviso "
      "en /entrar")
    if not PATRON_SECRETO_TOTP.fullmatch(SECRETO_ADMIN):
        sinc("s) sin el secreto TOTP del admin (i no termino) no se puede entrar")
        return
    res = navegador("navegador_s", NAVEGADOR_INACTIVIDAD,
                    [SPKI_INTERMEDIA, IDENTIFICADOR, EMAIL_ADMIN, CONTRASENA_ADMIN, SECRETO_ADMIN, str(ULTIMO_PASO)])
    if res is None:
        sinc("s) no se pudo ejecutar el navegador")
        return
    if "excepcion" in res:
        pasa(False, f"s) el recorrido se interrumpe: {texto_excepcion(res['excepcion'])}")
        p(f"   avisos a la vista en cada pagina: {res.get('avisos_visibles')}")
    ULTIMO_PASO = res.get("ultimo_paso_admin", ULTIMO_PASO)

    # El aviso: a las 13:05 sí y a las 12:50 no, cada uno control del otro.
    aviso = res.get("aviso") == [True, True]
    antes = res.get("antes") == [False, False]
    pasa(aviso and res.get("dialogo") == 1 and res.get("texto_aviso") == TEXTO_AVISO_S
         and res.get("foco_aviso") == ["BUTTON", "", "Seguir conectado"],
         f"s) a los 13 minutos sin renovar, las dos pestanas avisan en un dialogo con nombre y el foco en "
         f"'Seguir conectado' ({res.get('aviso')}, {res.get('dialogo')}, {res.get('texto_aviso')!r}, "
         f"{res.get('foco_aviso')})")
    negativo(f"s) a los 12:50 no avisa ninguna ({res.get('antes')})", antes, aviso)

    # El temporizador no renueva; la persona sí.
    # C2d: cada oráculo de una marca exige que se tomara con la red /v1/ en
    # reposo (en_reposo); si no, SIN CONCLUSION.
    control_renovar = res.get("renovaciones_seguir") == 1
    negativo(f"s) control: 'Seguir conectado' hace una renovacion ({res.get('renovaciones_seguir')})",
             control_renovar, en_reposo(res, "seguir"))
    control_renovar = control_renovar and en_reposo(res, "seguir")
    negativo(f"s) hasta el aviso, el temporizador no renueva ({res.get('renovaciones_solas')} renovaciones)",
             res.get("renovaciones_solas") == 0, control_renovar and en_reposo(res, "renovaciones_solas"))
    pasa(res.get("tras_seguir") == [False, False] and res.get("rutas_tras_seguir") == ["/inicio", "/inicio"],
         f"s) tras renovar en una pestana, el aviso se cierra en las dos y siguen dentro "
         f"({res.get('tras_seguir')}, {res.get('rutas_tras_seguir')})")

    # Al vencer: /entrar dice por qué, sin DELETE (el acceso ya caducó) ni
    # renovación.
    esperado = ["status", AVISO_INACTIVIDAD_S, ["P", "entrar-cierre", AVISO_INACTIVIDAD_S]]
    vencida = res.get("vencida_a") == esperado and res.get("vencida_b") == esperado
    pasa(vencida, f"s) a los 15 minutos, las dos pestanas van a /entrar con el aviso y el foco en el "
                  f"({res.get('vencida_a')}, {res.get('vencida_b')})")
    negativo(f"s) al vencer no se llama a la API: ni renovacion ni DELETE ({res.get('vencida_peticiones')})",
             res.get("vencida_peticiones") == [0, 0], control_renovar and en_reposo(res, "vencida"))
    oraculos_ventana("NAVEGADOR_INACTIVIDAD", res)
    negativo(f"s) recargar /entrar no repite el aviso ({res.get('tras_recargar')})",
             res.get("tras_recargar") == 0, vencida)

    # Una sesión cerrada por otra causa.
    control_b = (res.get("control_b") or {}).get("h1") == "Denuncias"
    pasa(control_b, f"s) control: con la sesion abierta, la otra pestana abre Denuncias ({res.get('control_b')})")
    pasa(res.get("cerrada_b") == ["status", AVISO_CERRADA_S, ["P", "entrar-cierre", AVISO_CERRADA_S]],
         f"s) cerrada la sesion en una pestana, la otra va a /entrar con su aviso al pedir algo "
         f"({res.get('cerrada_b')})")
    negativo(f"s) quien cierra la sesion a proposito no ve aviso ({res.get('cierre_propio')})",
             res.get("cierre_propio") == 0, vencida)

    # Consola.
    consola, errores = res.get("consola") or [], res.get("errores") or []
    corte = res.get("consola_antes_del_control", len(consola))
    control_csp = bool(senales_csp(consola[corte:]))
    pasa(control_csp, f"s) control: una conexion a otro origen deja su violacion de la CSP ({senales_csp(consola[corte:])[:1]})")
    negativo(f"s) en todo el recorrido, ninguna violacion de la CSP ni error de JavaScript "
             f"({len(senales_csp(consola[:corte]))}, {len(errores)})",
             not senales_csp(consola[:corte]) and not errores, control_csp,
             f"{senales_csp(consola[:corte])[:3]} {errores[:3]}")


def seccion_t():
    p("=== t) limpieza")
    r = limpiar()
    p(f"down -v --rmi local -> codigo {r.rc}")
    for etiqueta, orden in [
        ("contenedor", ["docker", "ps", "-a", "--format", "{{.Names}}"]),
        ("red", ["docker", "network", "ls", "--format", "{{.Name}}"]),
        ("volumen", ["docker", "volume", "ls", "--format", "{{.Name}}"]),
        ("imagen", ["docker", "image", "ls", "--format", "{{.Repository}}"]),
    ]:
        restos = [n for n in ejecutar(orden).out.split() if n.startswith(PROYECTO)]
        pasa(not restos, f"t) ningun {etiqueta} con prefijo {PROYECTO} {restos if restos else ''}".strip())
    final = estado_git()
    if ESTADO_GIT_ARRANQUE is None or final is None:
        sinc("t) no se pudo comparar el estado de Git (git no disponible, fallo o el directorio no es un repositorio)")
    else:
        iguales = final == ESTADO_GIT_ARRANQUE
        pasa(iguales, "t) la bateria no ha modificado el repo (git status igual al del arranque)")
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
    """Redes ajenas que ya usan alguna de las subredes fijas del compose."""
    ocupadas = []
    for red in ejecutar(["docker", "network", "ls", "-q"]).out.split():
        r = ejecutar(["docker", "network", "inspect", "--format",
                      "{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}", red])
        partes = r.out.split()
        if partes and set(partes[1:]) & {SUBRED_APP, SUBRED_EDGE, SUBRED_CANJE}:
            ocupadas.append(partes[0])
    return ocupadas


def puertos_ocupados():
    ocupados = []
    for puerto in (PUERTO_API, PUERTO_WEB, PUERTO_SPA):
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
    # Sola con autoprueba: la del diagnóstico de l), sin Docker, sin Git y sin
    # navegador (como auditar_dependencias.py autoprueba).
    if sys.argv[1:] == ["autoprueba"]:
        p("=== l) autoprueba del diagnostico de un corte, sin Docker")
        autoprueba_diagnostico()
        terminar()
    # Estado de Git al arrancar, antes de levantar Docker: t) lo compara con el final.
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
        p(f"PARADA: las subredes {SUBRED_APP}, {SUBRED_EDGE} o {SUBRED_CANJE} ya estan en uso por {ocupadas} "
          "(pare el proyecto canario)")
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
    TEMPORAL = pathlib.Path(tempfile.mkdtemp(prefix="canario_spa_"))
    # Los límites de prueba, solo para la API de este proyecto temporal: el
    # fichero vive en el directorio temporal y docker-compose.yml no cambia.
    limites = TEMPORAL / "limites_prueba.yml"
    limites.write_text(f"services:\n  api:\n    environment:\n      CANARIO_LIMITES: \"{LIMITES_PRUEBA}\"\n",
                       encoding="utf-8", newline="\n")
    BASE.extend(["-f", str(limites)])
    # Google sin configurar, sea cual sea secrets/ (ver a). Sin salto final:
    # el broker exige ASCII imprimible (app/proveedores_externos.py). Mismo
    # patrón que verificar_login_externo.py.
    secretos_google = TEMPORAL / "secretos_google"
    secretos_google.mkdir()
    lineas = ["secrets:"]
    for nombre, valor in zip(SECRETOS_GOOGLE, (MARCADOR_CLIENT_ID, MARCADOR_CLIENT_SECRET)):
        (secretos_google / nombre).write_bytes(valor.encode("ascii"))
        lineas += [f"  {nombre}:", f"    file: \"{(secretos_google / nombre).as_posix()}\""]
    marcadores = TEMPORAL / "secretos_google.yml"
    marcadores.write_text("\n".join(lineas) + "\n", encoding="utf-8", newline="\n")
    BASE.extend(["-f", str(marcadores)])
    # El correo pasa por el cartero, que entrega a Mailpit por TLS implícito.
    # Todo sale del directorio temporal, sea cual sea el contenido de secrets/:
    # una CA y un certificado de Mailpit de la batería, y la credencial SMTP
    # falsa con los marcadores de scripts/generar_secretos.py (con ellos el
    # cartero entrega sin autenticarse). El override monta la CA en el cartero
    # sobre su único almacén de confianza (/usr/lib/ssl/cert.pem); compose une
    # los volúmenes por destino y el origen de este sustituye al de
    # docker-compose.yml.
    correo = TEMPORAL / "correo"
    correo.mkdir()
    try:
        certificados_correo(correo)
    except ImportError:
        p("PARADA: falta cryptography en el Python que ejecuta la bateria (pip install -r requirements.txt)")
        terminar_con_parada()
    (correo / "smtp_usuario").write_bytes(MARCADOR_SMTP_USUARIO.encode("ascii"))
    (correo / "smtp_contrasena").write_bytes(MARCADOR_SMTP_CONTRASENA.encode("ascii"))
    lineas = ["secrets:"]
    for nombre, fichero in (("smtp_usuario", "smtp_usuario"), ("smtp_contrasena", "smtp_contrasena"),
                            ("mailpit_certificado", "mailpit_certificado.pem"),
                            ("mailpit_clave", "mailpit_clave.pem")):
        lineas += [f"  {nombre}:", f"    file: \"{(correo / fichero).as_posix()}\""]
    secretos_correo = TEMPORAL / "secretos_correo.yml"
    secretos_correo.write_text("\n".join(lineas) + "\n", encoding="utf-8", newline="\n")
    ca_cartero = TEMPORAL / "ca_cartero.yml"
    ca_cartero.write_text(
        "services:\n"
        "  cartero:\n"
        "    volumes:\n"
        "      - type: bind\n"
        f"        source: \"{(correo / 'ca_correo.pem').as_posix()}\"\n"
        "        target: /usr/lib/ssl/cert.pem\n"
        "        read_only: true\n",
        encoding="utf-8", newline="\n")
    BASE.extend(["-f", str(secretos_correo), "-f", str(ca_cartero)])
    parada = None
    try:
        for seccion in (seccion_a, seccion_b, seccion_c_e, seccion_d, seccion_f, seccion_g, seccion_h, seccion_i,
                        seccion_j, seccion_k, seccion_l, seccion_m, seccion_n, seccion_o, seccion_p, seccion_q,
                        seccion_r, seccion_s):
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
            seccion_t()
        shutil.rmtree(TEMPORAL, ignore_errors=True)
    if parada is not None:
        estado["falla"] = True
    terminar()


if __name__ == "__main__":
    main()
