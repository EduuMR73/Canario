# Pruebas de producción (P0 a P6)

`lanzar.py` implementa el plan v3 de las pruebas de producción de `docs/informe-pruebas.md` (§2, "En producción"). Solo biblioteca estándar de Python 3.12. Todos los comandos son de **PowerShell 5, desde la raíz del repo**, salvo los marcados como **sesión `ssh ovh`**.

## Qué impone el script

- **Destino local por defecto.** Producción solo con `--destino produccion --franja-autorizada HH:MM-HH:MM` (UTC). Fuera de la franja, `PARADA`. P6 exige además empezar entre las 22:00:00 y las 22:47:00 UTC del servidor y caber entero (12,6 min) en la franja.
- **Topes fijos** (no se cambian por argumentos): A 20/s, 120 s, 2400 peticiones y 10 en vuelo en P6; B 0,5/s; sondas cada 1 s como mínimo; P1 70 + 5; P1b 70; P2 11; P3 2; P5 600 s; A1 10 peticiones de CSS.
- **Antes de cualquier prueba de producción:** árbol limpio (`git status --porcelain` vacío) y `git ls-remote origin refs/heads/main` igual a `HEAD` (el push hecho, comprobado contra el remoto y no contra la referencia local `origin/main`), `--p0-revisado` (salvo en P0, P4 y Q-12) y `ssh -G ovh` legible (solo se leen `user` y `hostname`, para el anti-fuga; nunca se imprimen).
- **Nunca** ejecuta `sudo` ni abre `ssh` hacia el VPS, ni recibe contraseñas. Lo que necesita `sudo` se hace en el modo manual de abajo.
- **Salida** en `%TEMP%\canario_produccion_salida_<UTC>_<prueba>\`: `salida.txt`, `peticiones.csv` y `resumen.json`. La ruta se imprime solo por consola. El anti-fuga (con centinela) busca las IP públicas y locales de A y B, la IP del VPS, `user` y `hostname` de `ssh -G ovh`, las URL de las vecinas y su sal (hexadecimal en minúsculas y mayúsculas), `[sudo]`, el patrón de los códigos de seguimiento y la carpeta personal de Windows. Si no da `PASA`, la salida dice `NO PUBLICAR`.
- **Carpeta privada** `%TEMP%\canario_produccion_privado\`: IP completas (`ips.txt`), bloques pegados del VPS, fichero de vecinas y su sal. **No se publica nada de aquí.**
- `RESULTADO GLOBAL: OK` (código 0) solo si todas las pruebas pedidas dan `PASA` (o `HECHO` en P0), el anti-fuga da `PASA` y `git status --short -uall` no ha cambiado.

## Unitarias (sin red ni Docker)

```powershell
python -m unittest tests.produccion.test_lanzar -v
```

## Ensayo local (pila `canario` en marcha)

La CA local de Caddy (dato público) para verificar el TLS de `localhost`, como en `docs/operacion.md:28`. El script nunca desactiva la verificación:

```powershell
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt "$env:TEMP\canario-ca.crt"
python tests\produccion\lanzar.py --prueba p3 --ca-local "$env:TEMP\canario-ca.crt"
python tests\produccion\lanzar.py --prueba p2 --ca-local "$env:TEMP\canario-ca.crt"
python tests\produccion\lanzar.py --prueba p5 --duracion-p5 60 --ca-local "$env:TEMP\canario-ca.crt"
```

**Control de P4** (pila temporal `canario_produccion_p4`: solo `api`, `postgres` y `redis`, con `CANARIO_LIMITES` relajado, y `down -v --rmi local` al final). Necesita los secretos generados (`scripts/generar_secretos.py`) y **la pila `canario` parada** (`docker compose -p canario down`, sin `-v`), porque comparten subredes fijas:

```powershell
python tests\produccion\lanzar.py --prueba p4
```

Anote la carpeta de salida: P4 en producción la pide con `--p4-control`. El control solo vale para el mismo `lanzar.py` (se comprueba su SHA-256).

P1, P1b, P0 y P6 no tienen ensayo local: con un solo origen, A y B compartirían contador.

## Modo manual de `sudo` (P4, relectura antes de P6, bloque C4 y Q-12)

1. **Portapapeles.** Antes de copiar nada: Configuración > Sistema > Portapapeles, apagar el **historial** (Win+V) y la **sincronización entre dispositivos**. Se confirma con `--portapapeles-sin-historial`, que queda escrito en la salida. Además, el script lee con `winreg` lo único que Microsoft documenta: las políticas `AllowClipboardHistory` (Experience Policy CSP) y `AllowCrossDeviceClipboard` (Privacy Policy CSP), en `HKLM\Software\Policies\Microsoft\Windows\System`, donde 0 es "no permitido". Si las dos valen 0, lo da por comprobado. Si no existen (lo normal en Windows Home, donde esas políticas no se aplican) o valen 1, escribe un `AVISO PORTAPAPELES` visible y queda solo la declaración del autor. El interruptor de usuario de Configuración no tiene clave documentada, así que no se lee.
2. **Sesión `ssh ovh`** propia, con `ForwardAgent no` (compruébelo antes en PowerShell: `ssh -G ovh | Select-String '^forwardagent'`). Primero `sudo -v` (así el aviso de contraseña no cae dentro del bloque) y después el comando fijo:

   **Sesión `ssh ovh`:**
   ```bash
   cd ~/apps/canario && c=$(sudo docker compose -f docker-compose.yml -f compose.produccion.yaml ps -q api) && echo CANARIO_P4_INICIO && sudo docker inspect --format 'API {{.State.StartedAt}} {{.RestartCount}} {{.Image}}' "$c" && echo "PRIMERA_MARCA $(sudo docker logs --timestamps "$c" 2>&1 | head -n 1 | cut -d' ' -f1)" && sudo docker logs --timestamps "$c" 2>&1 | grep -F 'canario.arranque: LIMITES ('; echo CANARIO_P4_FIN
   ```
   El filtro se aplica en el VPS: las líneas `EVENTO` con UUID no salen nunca.
3. Copie **solo** el bloque, de `CANARIO_P4_INICIO` a `CANARIO_P4_FIN`, y guárdelo:

   ```powershell
   New-Item -ItemType Directory -Force "$env:TEMP\canario_produccion_privado" | Out-Null
   Get-Clipboard | Set-Content -Encoding ascii "$env:TEMP\canario_produccion_privado\p4.txt"
   ```
   **Aviso:** `-Encoding ascii` cambia cualquier carácter no ASCII por `?`. El bloque esperado es ASCII puro, así que un `?` delata texto ajeno y el analizador da `SIN CONCLUSION`. Cualquier línea fuera de formato (el aviso de `sudo`, "Sorry, try again") también da `SIN CONCLUSION`, y ese bloque no se publica. Un bloque con el formato exacto se publica tal cual en `salida.txt` (solo lleva marcas, `StartedAt`, `RestartCount`, `Image` y líneas `LIMITES`). En §7 del informe constará que P4 se basa en un bloque pegado a mano.

**Q-12.** Tras cada bloque de pruebas, el script construye el segundo comando a partir de las ventanas del servidor de cada salida (marcas validadas como `AAAA-MM-DDTHH:MM:SSZ`, 5 s de margen y `grep -F` fijo). Se imprime con `--salidas` y se analiza con `--q12-entrada`:

```powershell
python tests\produccion\lanzar.py --prueba q12 --destino produccion --franja-autorizada <F> --salidas <dir P3> <dir P1> <dir P1b> <dir P2>
# pegar el comando impreso en la sesión ssh ovh (tras sudo -v), copiar el bloque y:
Get-Clipboard | Set-Content -Encoding ascii "$env:TEMP\canario_produccion_privado\q12.txt"
python tests\produccion\lanzar.py --prueba q12 --destino produccion --franja-autorizada <F> --salidas <dir P3> <dir P1> <dir P1b> <dir P2> --q12-entrada "$env:TEMP\canario_produccion_privado\q12.txt" --portapapeles-sin-historial
```

### Bloque C4: lo que corre en el VPS es el HEAD (P0 y P6)

P0 lo pide como historia con `--c4-entrada` (sin bloque, o si no coincide, P0 da `SIN CONCLUSION` con el motivo). P6 lo pide **nuevo**, leído justo después de la relectura de la API (Q-5), dentro de `relectura_api`: si no coincide, `PARADA` y P6 no se lanza. No se vuelve a leer el de P0, que es un fichero editable.

El lanzador compara el bloque con lo que saca de git en el PC (árbol limpio e igual a `origin/main`): el `HEAD`; el hash de `app/`, con el mismo script sobre los blobs de `HEAD` (`git ls-tree -r -z` y `git cat-file blob`, sin tar ni sistema de ficheros); el `ENTRYPOINT` en forma exec de `git show HEAD:Dockerfile`; y el `command` de la API que resuelve `docker compose -f docker-compose.yml -f compose.produccion.yaml config --format json` en el PC (de esa salida solo se extrae `services.api.command`: ni se imprime ni se guarda). La línea `IMAGEN` tiene que ser la `{{.Image}}` de la línea `API` del mismo bloque y, en P6, la línea `API` tiene que ser la de la relectura de P4.

**Sesión `ssh ovh`** (tras `sudo -v`), la orden fija. El script va entre comillas simples y no lleva ninguna:

```bash
cd ~/apps/canario && c=$(sudo docker compose -f docker-compose.yml -f compose.produccion.yaml ps -q api) && [ -n "$c" ] && [ "$(printf '%s\n' "$c" | wc -l)" -eq 1 ] && p=$(git status --porcelain -uall) && h=$(git rev-parse HEAD) && l=$(sudo docker inspect --format 'API {{.State.StartedAt}} {{.RestartCount}} {{.Image}}' "$c") && i=$(sudo docker inspect --format '{{.Image}}' "$c") && m=$(sudo docker inspect --format 'CMD {{json .Config.Entrypoint}} {{json .Config.Cmd}}' "$c") && k=$(sudo docker exec "$c" python -I -B -c 'import hashlib
import os
import stat
import sys

SUFIJOS = (b".pyc", b".pem", b".key", b".p12", b".pfx")
NOMBRES = (b"__pycache__", b".gitkeep", b".env")


def fallar(motivo):
    sys.stderr.write("HASH_APP: " + motivo + "\n")
    sys.exit(2)


def excluido(ruta):
    for c in ruta.split(b"/"):
        if c in NOMBRES or c.startswith(b".env.") or c.endswith(SUFIJOS):
            return True
    return False


def resumen(entradas):
    vistas = sorted((e for e in entradas if not excluido(e[0])), key=lambda e: e[0])
    h = hashlib.sha256()
    for ruta, contenido in vistas:
        h.update(ruta + b"\x00" + str(len(contenido)).encode("ascii") + b"\x00" + contenido)
    return len(vistas), h.hexdigest()


def es_enlace(p):
    return os.path.islink(p) or os.path.isjunction(p)


def no_se_puede_leer(error):
    fallar("no se puede recorrer: " + type(error).__name__)


def leer_arbol(raiz):
    if es_enlace(raiz) or not os.path.isdir(raiz):
        fallar("la raiz no es un directorio normal")
    entradas = []
    for actual, dirs, ficheros in os.walk(raiz, onerror=no_se_puede_leer):
        for nombre in dirs:
            p = os.path.join(actual, nombre)
            if es_enlace(p):
                fallar("enlace a directorio: " + os.path.relpath(p, raiz))
        dirs[:] = [d for d in dirs if not excluido(os.fsencode(d))]
        for nombre in ficheros:
            p = os.path.join(actual, nombre)
            if not stat.S_ISREG(os.lstat(p).st_mode) or es_enlace(p):
                fallar("no es un fichero normal (enlace u otro tipo): " + os.path.relpath(p, raiz))
            relativa = os.fsencode(os.path.relpath(p, raiz).replace(os.sep, "/"))
            with open(p, "rb") as f:
                entradas.append((relativa, f.read()))
    return entradas


def leer_lista(datos):
    entradas, vistas, i = [], set(), 0
    while i < len(datos):
        fin_ruta = datos.find(b"\x00", i)
        fin_longitud = datos.find(b"\x00", fin_ruta + 1) if fin_ruta >= 0 else -1
        if fin_longitud < 0:
            fallar("registro incompleto o bytes de mas")
        ruta, texto = datos[i:fin_ruta], datos[fin_ruta + 1:fin_longitud]
        if not texto.isdigit() or (texto != b"0" and texto.startswith(b"0")):
            fallar("longitud que no es decimal canonico")
        inicio, n = fin_longitud + 1, int(texto)
        if inicio + n > len(datos):
            fallar("registro incompleto o bytes de mas")
        if not ruta or ruta.startswith(b"/") or any(c in (b"", b".", b"..") for c in ruta.split(b"/")):
            fallar("ruta vacia, absoluta o con . o ..")
        if ruta in vistas:
            fallar("ruta duplicada")
        vistas.add(ruta)
        entradas.append((ruta, datos[inicio:inicio + n]))
        i = inicio + n
    return entradas


def principal(argumentos):
    if argumentos == ["--control"]:
        n, h = resumen([(b"a.py", b"x\n"), (b"b/c.py", "\u00f3\n".encode("utf-8"))])
        print("CONTROL_HASH_APP " + h)
    elif argumentos == ["--lista"]:
        n, h = resumen(leer_lista(sys.stdin.buffer.read()))
        print("HASH_APP %d %s" % (n, h))
    elif len(argumentos) == 1 and not argumentos[0].startswith("-"):
        n, h = resumen(leer_arbol(argumentos[0]))
        print("HASH_APP %d %s" % (n, h))
    else:
        fallar("uso: --control, --lista o la raiz que se hashea")


if __name__ == "__main__":
    principal(sys.argv[1:])
' --control) && a=$(sudo docker exec "$c" python -I -B -c 'import hashlib
import os
import stat
import sys

SUFIJOS = (b".pyc", b".pem", b".key", b".p12", b".pfx")
NOMBRES = (b"__pycache__", b".gitkeep", b".env")


def fallar(motivo):
    sys.stderr.write("HASH_APP: " + motivo + "\n")
    sys.exit(2)


def excluido(ruta):
    for c in ruta.split(b"/"):
        if c in NOMBRES or c.startswith(b".env.") or c.endswith(SUFIJOS):
            return True
    return False


def resumen(entradas):
    vistas = sorted((e for e in entradas if not excluido(e[0])), key=lambda e: e[0])
    h = hashlib.sha256()
    for ruta, contenido in vistas:
        h.update(ruta + b"\x00" + str(len(contenido)).encode("ascii") + b"\x00" + contenido)
    return len(vistas), h.hexdigest()


def es_enlace(p):
    return os.path.islink(p) or os.path.isjunction(p)


def no_se_puede_leer(error):
    fallar("no se puede recorrer: " + type(error).__name__)


def leer_arbol(raiz):
    if es_enlace(raiz) or not os.path.isdir(raiz):
        fallar("la raiz no es un directorio normal")
    entradas = []
    for actual, dirs, ficheros in os.walk(raiz, onerror=no_se_puede_leer):
        for nombre in dirs:
            p = os.path.join(actual, nombre)
            if es_enlace(p):
                fallar("enlace a directorio: " + os.path.relpath(p, raiz))
        dirs[:] = [d for d in dirs if not excluido(os.fsencode(d))]
        for nombre in ficheros:
            p = os.path.join(actual, nombre)
            if not stat.S_ISREG(os.lstat(p).st_mode) or es_enlace(p):
                fallar("no es un fichero normal (enlace u otro tipo): " + os.path.relpath(p, raiz))
            relativa = os.fsencode(os.path.relpath(p, raiz).replace(os.sep, "/"))
            with open(p, "rb") as f:
                entradas.append((relativa, f.read()))
    return entradas


def leer_lista(datos):
    entradas, vistas, i = [], set(), 0
    while i < len(datos):
        fin_ruta = datos.find(b"\x00", i)
        fin_longitud = datos.find(b"\x00", fin_ruta + 1) if fin_ruta >= 0 else -1
        if fin_longitud < 0:
            fallar("registro incompleto o bytes de mas")
        ruta, texto = datos[i:fin_ruta], datos[fin_ruta + 1:fin_longitud]
        if not texto.isdigit() or (texto != b"0" and texto.startswith(b"0")):
            fallar("longitud que no es decimal canonico")
        inicio, n = fin_longitud + 1, int(texto)
        if inicio + n > len(datos):
            fallar("registro incompleto o bytes de mas")
        if not ruta or ruta.startswith(b"/") or any(c in (b"", b".", b"..") for c in ruta.split(b"/")):
            fallar("ruta vacia, absoluta o con . o ..")
        if ruta in vistas:
            fallar("ruta duplicada")
        vistas.add(ruta)
        entradas.append((ruta, datos[inicio:inicio + n]))
        i = inicio + n
    return entradas


def principal(argumentos):
    if argumentos == ["--control"]:
        n, h = resumen([(b"a.py", b"x\n"), (b"b/c.py", "\u00f3\n".encode("utf-8"))])
        print("CONTROL_HASH_APP " + h)
    elif argumentos == ["--lista"]:
        n, h = resumen(leer_lista(sys.stdin.buffer.read()))
        print("HASH_APP %d %s" % (n, h))
    elif len(argumentos) == 1 and not argumentos[0].startswith("-"):
        n, h = resumen(leer_arbol(argumentos[0]))
        print("HASH_APP %d %s" % (n, h))
    else:
        fallar("uso: --control, --lista o la raiz que se hashea")


if __name__ == "__main__":
    principal(sys.argv[1:])
' /srv/app) && echo CANARIO_C4_INICIO && echo "HEAD $h" && echo "PORCELANA_BYTES ${#p}" && echo "$l" && echo "IMAGEN $i" && echo "$m" && echo "$k" && echo "$a"; echo CANARIO_C4_FIN
```

Copie **solo** el bloque, de `CANARIO_C4_INICIO` a `CANARIO_C4_FIN`, y guárdelo con el mismo procedimiento de portapapeles que P4 (`c4_p0.txt` para P0 y `c4_p6.txt` para P6):

```powershell
Get-Clipboard | Set-Content -Encoding ascii "$env:TEMP\canario_produccion_privado\c4_p6.txt"
```

El bloque tiene 7 líneas, en este orden: `HEAD <40 hex>`, `PORCELANA_BYTES <n>` (cuenta caracteres de `git status --porcelain -uall`: solo 0 es limpio), `API <StartedAt> <RestartCount> <Image>` (el formato de P4), `IMAGEN sha256:<64 hex>`, `CMD <json Entrypoint> <json Cmd>`, `CONTROL_HASH_APP eed2618e9f202072c6aeedfab339405f26c7f193e9bff181cf4f145d72db3c68` y `HASH_APP <n> <64 hex>`. Con `&&`, cualquier fallo (también que `ps -q api` no dé exactamente un id) deja el bloque sin líneas y se rechaza.

Lo que se declara:

- El `docker exec` nunca lleva `-u root` (corre con el usuario 10001 de la imagen) y la raíz es siempre `/srv/app` (el `COPY app/ /srv/app/` del Dockerfile). Es un segundo proceso python de solo lectura dentro del contenedor de la API (read_only, unos MB dentro de 256m y 1 de 64 pids) y queda en `docker events`. Se lanza antes del P5 de control y nunca durante P6.
- `CONTROL_HASH_APP` no autentica: detecta otro script o una versión vieja de este. El bloque lo pega el autor, con la misma confianza que P4.
- C4 no ve el venv (`/opt/venv`, fijado por `requirements.txt` con `--require-hashes` en la construcción: una imagen construida antes de un cambio de `requirements.txt`, con el mismo `app/`, no se detecta) ni la imagen del proxy.
- Que `docker compose config` funcione en el PC con Docker Desktop parado es un supuesto sin comprobar: si falla, P0 da `SIN CONCLUSION` y P6, `PARADA`.
- El script termina con un código distinto de 0 y el motivo en stderr ante cualquier enlace (también a un directorio, o una junction de Windows) o lo que no sea un fichero normal. Hoy `app/` no tiene enlaces: sus 35 ficheros son `100644` en git, y un `120000` o un `160000` bajo `app/` da `PARADA` al sacar la referencia.

**Ensayo antes de la campaña (sesión `ssh ovh`), con el resultado publicado.** La orden de arriba tiene que dar las 7 líneas, el `CONTROL_HASH_APP` literal y `PORCELANA_BYTES 0`. Además, el oráculo real de los enlaces, con el `python3` del anfitrión (3.12 o posterior; el contenedor es read_only y no tiene dónde crear un enlace): en un directorio temporal con un fichero y un enlace a él, tiene que salir `HASH_APP: no es un fichero normal (enlace u otro tipo): l` y `codigo 2`, sin ninguna línea `HASH_APP <n> <hex>`:

```bash
d=$(mktemp -d) && printf 'x\n' > "$d/f" && ln -s f "$d/l" && python3 --version && { python3 -I -B -c 'import hashlib
import os
import stat
import sys

SUFIJOS = (b".pyc", b".pem", b".key", b".p12", b".pfx")
NOMBRES = (b"__pycache__", b".gitkeep", b".env")


def fallar(motivo):
    sys.stderr.write("HASH_APP: " + motivo + "\n")
    sys.exit(2)


def excluido(ruta):
    for c in ruta.split(b"/"):
        if c in NOMBRES or c.startswith(b".env.") or c.endswith(SUFIJOS):
            return True
    return False


def resumen(entradas):
    vistas = sorted((e for e in entradas if not excluido(e[0])), key=lambda e: e[0])
    h = hashlib.sha256()
    for ruta, contenido in vistas:
        h.update(ruta + b"\x00" + str(len(contenido)).encode("ascii") + b"\x00" + contenido)
    return len(vistas), h.hexdigest()


def es_enlace(p):
    return os.path.islink(p) or os.path.isjunction(p)


def no_se_puede_leer(error):
    fallar("no se puede recorrer: " + type(error).__name__)


def leer_arbol(raiz):
    if es_enlace(raiz) or not os.path.isdir(raiz):
        fallar("la raiz no es un directorio normal")
    entradas = []
    for actual, dirs, ficheros in os.walk(raiz, onerror=no_se_puede_leer):
        for nombre in dirs:
            p = os.path.join(actual, nombre)
            if es_enlace(p):
                fallar("enlace a directorio: " + os.path.relpath(p, raiz))
        dirs[:] = [d for d in dirs if not excluido(os.fsencode(d))]
        for nombre in ficheros:
            p = os.path.join(actual, nombre)
            if not stat.S_ISREG(os.lstat(p).st_mode) or es_enlace(p):
                fallar("no es un fichero normal (enlace u otro tipo): " + os.path.relpath(p, raiz))
            relativa = os.fsencode(os.path.relpath(p, raiz).replace(os.sep, "/"))
            with open(p, "rb") as f:
                entradas.append((relativa, f.read()))
    return entradas


def leer_lista(datos):
    entradas, vistas, i = [], set(), 0
    while i < len(datos):
        fin_ruta = datos.find(b"\x00", i)
        fin_longitud = datos.find(b"\x00", fin_ruta + 1) if fin_ruta >= 0 else -1
        if fin_longitud < 0:
            fallar("registro incompleto o bytes de mas")
        ruta, texto = datos[i:fin_ruta], datos[fin_ruta + 1:fin_longitud]
        if not texto.isdigit() or (texto != b"0" and texto.startswith(b"0")):
            fallar("longitud que no es decimal canonico")
        inicio, n = fin_longitud + 1, int(texto)
        if inicio + n > len(datos):
            fallar("registro incompleto o bytes de mas")
        if not ruta or ruta.startswith(b"/") or any(c in (b"", b".", b"..") for c in ruta.split(b"/")):
            fallar("ruta vacia, absoluta o con . o ..")
        if ruta in vistas:
            fallar("ruta duplicada")
        vistas.add(ruta)
        entradas.append((ruta, datos[inicio:inicio + n]))
        i = inicio + n
    return entradas


def principal(argumentos):
    if argumentos == ["--control"]:
        n, h = resumen([(b"a.py", b"x\n"), (b"b/c.py", "\u00f3\n".encode("utf-8"))])
        print("CONTROL_HASH_APP " + h)
    elif argumentos == ["--lista"]:
        n, h = resumen(leer_lista(sys.stdin.buffer.read()))
        print("HASH_APP %d %s" % (n, h))
    elif len(argumentos) == 1 and not argumentos[0].startswith("-"):
        n, h = resumen(leer_arbol(argumentos[0]))
        print("HASH_APP %d %s" % (n, h))
    else:
        fallar("uso: --control, --lista o la raiz que se hashea")


if __name__ == "__main__":
    principal(sys.argv[1:])
' "$d"; echo "codigo $?"; }; rm -rf "$d"
```

**Solución de fondo (bloque posterior, no ahora):** un script fijo `/usr/local/sbin/canario-leer-arranque` de root, modo 0755, sin argumentos, con una regla `NOPASSWD` solo para él, llamado con `ssh -T ovh sudo -n /usr/local/sbin/canario-leer-arranque`. Toca la configuración del VPS: necesita el visto bueno del autor.

## Traefik, antes de P0 (§5.3)

La configuración completa **no sale del VPS** (puede traer `basicAuth`, el email de ACME o tokens de las vecinas). **Sesión `ssh ovh`:**

```bash
sudo less <ruta de la configuración estática de Traefik>      # parámetro T, por confirmar
sudo less /etc/dokploy/traefik/dynamic/<cada fichero>.yml
sudo docker inspect --format '{{.Config.Image}} {{json .Args}}' dokploy-traefik
sudo sha256sum /etc/dokploy/traefik/dynamic/canario.yml ~/apps/canario/despliegue/traefik/canario.yml
```

Busque los middlewares del entrypoint `websecure`, `rateLimit`, `forwardedHeaders` (`trustedIPs`, `insecure`), `respondingTimeouts`, `proxyProtocol` y `accessLog`. Al PC solo llegan las claves relevantes, anotadas a mano o con este filtro fijo, y por el portapapeles con las mismas precauciones a `canario_produccion_privado\traefik.txt`:

```bash
sudo grep -n -E '(entryPoints|websecure|middlewares|rateLimit|forwardedHeaders|trustedIPs|insecure|respondingTimeouts|readTimeout|writeTimeout|idleTimeout|proxyProtocol|accessLog)' <ficheros> | grep -v -i -E '(users|password|token|email)'
```

El autor decide P0 a mano: `--p0-revisado` y, si quiere, `--p0-nota "<texto>"`, una nota libre que sale como `P0, nota del autor:` (lo único de Traefik que se publica). Si hay un `rateLimit` delante de Canario, no se sigue.

## Producción, en orden (dentro de la franja F)

`<A>` y `<B>` son las IPv4 **locales** de la fibra y del móvil por USB (`Get-NetIPAddress -AddressFamily IPv4 | Format-Table InterfaceAlias, IPAddress`). `<F>` es la franja acordada, por ejemplo `19:00-21:00`.

```powershell
python tests\produccion\lanzar.py --prueba p0 --destino produccion --franja-autorizada <F> --origen-a <A> --origen-b <B> --p0-revisado --p0-nota "<nota>" --c4-entrada "$env:TEMP\canario_produccion_privado\c4_p0.txt" --portapapeles-sin-historial
python tests\produccion\lanzar.py --prueba p4 --destino produccion --franja-autorizada <F> --p4-entrada "$env:TEMP\canario_produccion_privado\p4.txt" --p4-control <dir del control local> --portapapeles-sin-historial
python tests\produccion\lanzar.py --prueba p3 --destino produccion --franja-autorizada <F> --origen-a <A> --p0-revisado
python tests\produccion\lanzar.py --prueba p1 --destino produccion --franja-autorizada <F> --origen-a <A> --origen-b <B> --p0-revisado
python tests\produccion\lanzar.py --prueba p1b --destino produccion --franja-autorizada <F> --origen-a <A> --p0-revisado
python tests\produccion\lanzar.py --prueba p2 --destino produccion --franja-autorizada <F> --origen-a <A> --p0-revisado
# Q-12 del bloque (arriba)
python tests\produccion\lanzar.py --prueba p5 --destino produccion --franja-autorizada <F> --origen-b <B> --p0-revisado
```

`p1b` ejecuta P1b-c y P1b en dos ventanas seguidas (el control de P1b es P1b-c en `PASA`). P2 deja la IP de A sin cupo de denuncias hasta el fin de la hora UTC.

### Antes de P6

1. **Vecinas** (parámetro V). Una por línea, `<URL https> <estado esperado 2xx o 3xx>`, en UTF-8 **sin BOM** y con LF (PowerShell 5 pone BOM con `-Encoding utf8`; use esto):

   ```powershell
   [IO.File]::WriteAllText("$env:TEMP\canario_produccion_privado\vecinas.txt", "https://<vecina>/<ruta barata> 200`n", (New-Object Text.UTF8Encoding $false))
   python tests\produccion\lanzar.py --prueba hmac-vecinas --vecinas "$env:TEMP\canario_produccion_privado\vecinas.txt"
   ```
   La sal (32 bytes) se crea una vez en la carpeta privada y no se pisa nunca. El HMAC impreso va al commit de congelación.
2. **Commit de congelación** (abajo), con push. Antes de las 23:00, compruebe las constantes sin red: `python tests\produccion\lanzar.py --prueba verificar-congelacion` (`CONGELACION PASA` y código 0, o `PARADA` con el motivo).
3. **Relectura de la API (Q-5)**, a las 22:40 de Madrid: el mismo comando fijo de P4 en la sesión `ssh ovh`, guardado en `p4_relectura.txt`, y justo después la orden del bloque C4, guardada en `c4_p6.txt`.

### P6 (22:00-22:47 UTC; termina a las 22:59:36 UTC como tarde)

```powershell
python tests\produccion\lanzar.py --prueba p6 --destino produccion --franja-autorizada 22:00-23:00 --origen-a <A> --origen-b <B> --p0-revisado --vecinas "$env:TEMP\canario_produccion_privado\vecinas.txt" --p4-anterior "$env:TEMP\canario_produccion_privado\p4.txt" --p4-entrada "$env:TEMP\canario_produccion_privado\p4_relectura.txt" --c4-entrada "$env:TEMP\canario_produccion_privado\c4_p6.txt" --portapapeles-sin-historial
```

Después, la lectura de Q-12 con `--salidas <dir P6>`.

## Plan B: dos máquinas (Q-15, si el PC no puede tener las dos redes)

Cada máquina con su A1 y su `--rol`. P1 y P6 necesitan una frontera común `--frontera-utc HH:MM` (UTC del servidor; en P6, después de la línea base de 5 min). En P1, B envía en la segunda mitad del minuto de A. Cada rol da `SIN CONCLUSION: el veredicto sale de --combinar`; el veredicto lo da:

```powershell
python tests\produccion\lanzar.py --combinar <dir rol a> <dir rol b> --ips-a <ips.txt privado de A> --ips-b <ips.txt privado de B> --p0-revisado
```

`--combinar` se niega si los dos roles no están en el mismo commit o algún árbol no estaba limpio.

## Commit de congelación de P6 (texto propuesto)

Lo hace Eduardo, con push **antes** de medir (E3). Mensaje:

```
docs: congelacion de p6 con las cifras de p5, d10 y el hmac de las vecinas
```

Cambios:

1. En `tests/produccion/lanzar.py`, las constantes literales que imprime P5 al dar `PASA` y el HMAC de `--prueba hmac-vecinas`:
   ```python
   P5_P50_MS = <p50 de P5>
   P5_P95_MS = <p95 de P5>
   P5_MAX_MS = <máximo de P5>
   P6_P50_B_MAX_MS = <2 x p50 de P5, escrito como literal>
   HMAC_VECINAS = "<hexadecimal>"
   ```
   Mientras alguna valga `None`, P6 da `PARADA`. Las cifras van con un decimal como mucho, y `P6_P50_B_MAX_MS` tiene que ser exactamente 2 × `P5_P50_MS` ya redondeado (p50 de 41,26 ms: `P5_P50_MS = 41.3` y `P6_P50_B_MAX_MS = 82.6`, no 82.5). P5 imprime las constantes ya así.
2. En `docs/informe-pruebas.md`, la desviación D10:

   > **D10, guarda de frontera.** En P6, A solo lanza una llegada en el instante local t si t + d_min >= F_anterior y t + d_max + 1,0 s + 0,001 s <= F_siguiente, con F las fronteras de minuto del servidor y [d_min, d_max] el desfase medido con el `Date` de Caddy (A1). Las llegadas omitidas se registran, no se reenvían y no cuentan como descartes ni en el control de retraso. Es una desviación del perfil de "2 minutos" de l.100: la pausa es de unos 1 + (d_max - d_min) s por minuto. Una aceptada (404) ambigua da `SIN CONCLUSION`; un 429 ambiguo no invalida. En producción **no se mide el caso "120 si cruza la frontera"** de l.100: la guarda lo evita a propósito. Ese defecto de la ventana fija lo mide L3 en local (`maximo_deslizante`, l.192 y l.448); en P6 `maximo_deslizante` se da como información. Las vecinas se fijan con HMAC-SHA256(sal, bytes del fichero), con la sal de 32 bytes fuera del repositorio; quien evalúe puede recibir del autor la sal y el fichero para recalcularlo.

## Interpretaciones del plan

- **Error en el oráculo de P1b y P2.** El plan dice "FALLA si no" para las peticiones 61 a 70 de P1b y para la 11.ª de P2. Un estado 0 (sin respuesta) o un 5xx ahí da `SIN CONCLUSION`, no `FALLA`: no es un fallo del límite ni del `X-Forwarded-For`, porque no se sabe qué habría contestado el limitador. Cualquier otra respuesta que no sea el 429 literal sigue siendo `FALLA`.
- **FALLA de A en P6.** Más de 60 aceptadas no ambiguas en una ventana es `FALLA` en cualquier ventana, también en la que corta una parada. El control (`control_l3` y un `es_429` en cada ventana con más de 60 no ambiguas) solo se exige en las ventanas completas. Una `FALLA` gana a la parada.
- **P5, mínimo de muestras.** P5 da `SIN CONCLUSION` si no se lanzaron las 300 llegadas o hubo menos de 290 respuestas (en el ensayo local corto, la misma proporción).
- **Redondeo al microsegundo.** El intervalo del servidor de cada petición (`[t_inicio + d_min, t_fin + d_max]`) y la guarda D10 se redondean al microsegundo antes de compararlos con la frontera. Así la coma flotante no decide si 119,99999999999999 cruza la de las 120 (el borde de QA6: 1,000 s lanzada en el último instante no es ambigua y 1,001 s sí). Ningún reloj de aquí resuelve por debajo del microsegundo.
- **Q-12.** El evento `limitador_no_disponible` lo escriben tres loggers, y se aceptan los tres: `canario.limitador` (`app/limitador.py:96`), `canario.personal` (`app/rutas_personal.py:126`, en la l.936) y `canario.externo` (`app/rutas_externo.py:70`, en la l.323).

## Lo que no se comprueba

- `Connection: close` del 413 a través de Traefik (D1): P3 lo anota como información.
- El caso "120 si cruza la frontera" de l.100 (D10): lo cubre L3 en local.
- Que el log de acceso del Traefik de Dokploy no guarde las IP de A y B (S11): se deriva a `docs/threat-model.md`.
