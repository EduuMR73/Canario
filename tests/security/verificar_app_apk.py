"""Los APK de la app del personal, mirados por dentro: qué lleva cada versión.

La CA local y el resto de lo que es solo para el Canario del PC viven en debug
y en demo, y no pueden llegar a release. demo, que es el que se entrega, no es
depurable. No compila ni modifica nada: lee los tres APK ya compilados.

Uso (PowerShell, desde la raíz del repositorio), después de compilar con
gradlew :app:assembleDebug :app:assembleDemo :app:assembleRelease:
    python -I -X utf8 tests\\security\\verificar_app_apk.py

Se mira la tabla de recursos y no los nombres de fichero: al compilar release y
demo, los ficheros de res/ pueden cambiar de nombre. La tabla la lee aapt2, del
SDK de Android.

El origen de la API se busca en el código compilado (classes*.dex): debug y demo
llaman al Canario del PC, y release, a ninguno. Cuando release tenga el suyo,
habrá que ponerlo aquí a mano.
"""

import hashlib
import json
import os
import pathlib
import re
import subprocess
import sys
import zipfile

RAIZ = pathlib.Path(__file__).resolve().parent.parent.parent
SALIDA_APK = RAIZ / "movil" / "android" / "app" / "build" / "outputs" / "apk"
APKS = {
    "debug": SALIDA_APK / "debug" / "app-debug.apk",
    "demo": SALIDA_APK / "demo" / "app-demo.apk",
    # Sin clave de firma de producción, que no existe todavía.
    "release": SALIDA_APK / "release" / "app-release-unsigned.apk",
}
SDK = pathlib.Path(os.environ.get("ANDROID_HOME") or pathlib.Path.home() / "AppData" / "Local" / "Android" / "Sdk")
AAPT2 = SDK / "build-tools" / "36.1.0" / ("aapt2.exe" if os.name == "nt" else "aapt2")

# Oráculos escritos a mano: lo que tiene que llevar cada versión.
PAQUETE = {
    "debug": "dev.eduumr.canario.personal.dev",
    "demo": "dev.eduumr.canario.personal.dev",
    "release": "dev.eduumr.canario.personal",
}
ORIGENES_LOCALES = {
    "debug": ["https://localhost:8443"],
    "demo": ["https://localhost:8443"],
    "release": [],
}
RED_LOCAL = [
    "E: network-security-config",
    "E: base-config",
    "A: cleartextTrafficPermitted=false",
    "E: domain-config",
    "A: cleartextTrafficPermitted=false",
    "E: domain",
    "A: includeSubdomains=false",
    "T: 'localhost'",
    "E: trust-anchors",
    "E: certificates",
    "A: src=@raw/ca_local",
]
RED_RELEASE = [
    "E: network-security-config",
    "E: base-config",
    "A: cleartextTrafficPermitted=false",
    "E: domain-config",
    "A: cleartextTrafficPermitted=false",
    "E: domain",
    "A: includeSubdomains=false",
    "T: 'localhost'",
]

estado = {"falla": False, "sin_conclusion": False}


class Parada(Exception):
    pass


def p(texto=""):
    # Un salto de línea o un retorno de carro dentro de texto no puede crear
    # otra línea en el log: el filtro del CI publica línea a línea (K5c).
    texto = texto.replace("\r", "\\r").replace("\n", "\\n")
    print(texto, flush=True)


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
        sinc(f"{nombre}: el control positivo fallo")
        if detalle:
            p(f"   {detalle}")
        return
    pasa(cond, nombre)
    if not cond and detalle:
        p(f"   {detalle}")


def aapt2(*argumentos):
    r = subprocess.run([str(AAPT2), "dump", *argumentos], capture_output=True, timeout=120, check=False)
    if r.returncode != 0:
        raise Parada(f"aapt2 dump {argumentos[0]} ha salido con {r.returncode}")
    return r.stdout.decode("utf-8", "replace")


def leer_recursos(texto):
    """(id -> nombre, nombre -> ficheros) de la tabla de recursos."""
    nombres, ficheros, actual = {}, {}, None
    for linea in texto.splitlines():
        recurso = re.match(r"\s*resource (0x[0-9a-f]{8}) (\S+)", linea)
        if recurso:
            actual = recurso.group(2)
            nombres[recurso.group(1)] = actual
            ficheros[actual] = []
            continue
        fichero = re.search(r"\(file\) (\S+)", linea)
        if fichero and actual:
            ficheros[actual].append(fichero.group(1))
    return nombres, ficheros


def normalizar_xml(texto, nombres):
    """El árbol de aapt2 sin números de línea y con los id cambiados por su nombre."""
    lineas = []
    for linea in texto.splitlines():
        limpia = re.sub(r" \(line=\d+\)$", "", linea.strip())
        limpia = re.sub(r"@(0x[0-9a-f]{8})", lambda m: "@" + nombres.get(m.group(1), m.group(1)), limpia)
        if limpia:
            lineas.append(limpia)
    return lineas


def leer_apk(ruta):
    nombres, ficheros = leer_recursos(aapt2("resources", str(ruta)))
    red = ficheros.get("xml/seguridad_red", [])
    if len(red) != 1:
        raise Parada(f"{ruta.name}: xml/seguridad_red aparece {len(red)} veces en la tabla, se esperaba 1")
    insignia = aapt2("badging", str(ruta))
    paquete = re.search(r"^package: name='([^']+)'", insignia, re.MULTILINE)
    if not paquete:
        raise Parada(f"{ruta.name}: aapt2 no da el nombre del paquete")
    with zipfile.ZipFile(ruta) as apk:
        opciones = json.loads(apk.read("assets/capacitor.config.json"))
        certificados = [apk.read(f) for f in ficheros.get("raw/ca_local", [])]
        codigo = [apk.read(f) for f in apk.namelist() if re.fullmatch(r"classes\d*\.dex", f)]
    if not codigo:
        raise Parada(f"{ruta.name}: no lleva ningun classes.dex")
    # 10.0.2.2 es el PC visto desde el emulador.
    locales = re.findall(rb"https?://(?:localhost|127\.0\.0\.1|10\.0\.2\.2)(?::\d+)?", b"\n".join(codigo))
    return {
        "paquete": paquete.group(1),
        "depurable": re.search(r"^application-debuggable", insignia, re.MULTILINE) is not None,
        "ca_en_tabla": "raw/ca_local" in ficheros,
        "certificados": certificados,
        "origenes_locales": sorted({origen.decode("ascii") for origen in locales}),
        "red": normalizar_xml(aapt2("xmltree", "--file", red[0], str(ruta)), nombres),
        "depuracion_web": opciones.get("android", {}).get("webContentsDebuggingEnabled", "<ausente>"),
    }


def solo_certificado(contenido):
    """Un certificado en PEM y nada más: nunca una clave privada."""
    return (contenido.count(b"-----BEGIN ") == 1 and contenido.count(b"-----BEGIN CERTIFICATE-----") == 1)


def comprobar(datos):
    debug, demo, release = datos["debug"], datos["demo"], datos["release"]
    for nombre, version in datos.items():
        pasa(version["paquete"] == PAQUETE[nombre], f"{nombre}: el paquete es {PAQUETE[nombre]}")
        pasa(version["depuracion_web"] is False, f"{nombre}: webContentsDebuggingEnabled es false")

    negativo("demo: no es depurable (control: debug si)", not demo["depurable"], debug["depurable"])
    negativo("release: no es depurable (control: debug si)", not release["depurable"], debug["depurable"])

    for nombre in ("debug", "demo"):
        red = datos[nombre]["red"]
        pasa(red == RED_LOCAL, f"{nombre}: la CA local vale solo para localhost y no hay trafico en claro")
        if red != RED_LOCAL:
            p(f"   {red!r}")
        certificados = datos[nombre]["certificados"]
        pasa(len(certificados) == 1 and solo_certificado(certificados[0]),
             f"{nombre}: raw/ca_local es un certificado y no lleva ninguna clave")

    # El control es la misma comprobación sobre demo, que sí lleva la CA.
    negativo("release: sin raw/ca_local en la tabla de recursos (control: demo si)",
             not release["ca_en_tabla"], demo["ca_en_tabla"])
    negativo("release: ningun certificado propio en seguridad_red (control: demo si)",
             "E: certificates" not in release["red"] and "E: trust-anchors" not in release["red"],
             "E: certificates" in demo["red"])
    negativo("release: sin sufijo .dev (control: demo si)",
             not release["paquete"].endswith(".dev"), demo["paquete"].endswith(".dev"))
    for nombre in ("debug", "demo"):
        pasa(datos[nombre]["origenes_locales"] == ORIGENES_LOCALES[nombre],
             f"{nombre}: la API es {ORIGENES_LOCALES[nombre]} {datos[nombre]['origenes_locales']}")
    negativo("release: ningun origen local en el codigo (control: demo si)",
             release["origenes_locales"] == ORIGENES_LOCALES["release"], bool(demo["origenes_locales"]),
             str(release["origenes_locales"]))
    pasa(release["red"] == RED_RELEASE, "release: seguridad_red es el de main, sin trafico en claro")
    if release["red"] != RED_RELEASE:
        p(f"   {release['red']!r}")


def main():
    try:
        if not AAPT2.is_file():
            raise Parada(f"no esta aapt2 en {AAPT2}")
        for nombre, ruta in APKS.items():
            if not ruta.is_file():
                raise Parada(f"falta el APK de {nombre}: compilelo antes")
            p(f"sha256 de {nombre}: {hashlib.sha256(ruta.read_bytes()).hexdigest()}")
        comprobar({nombre: leer_apk(ruta) for nombre, ruta in APKS.items()})
    except Parada as error:
        p(f"PARADA: {error}")
        p("RESULTADO GLOBAL: NO OK (PARADA)")
        return 1
    ok = not estado["falla"] and not estado["sin_conclusion"]
    p("RESULTADO GLOBAL: " + ("OK" if ok else "NO OK"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
