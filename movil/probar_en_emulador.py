"""Lo que la app deja en el disco y lo que hace "Atrás", en el emulador y sobre el APK demo.

Uso (PowerShell, desde la raíz del repositorio), con un solo emulador encendido
y los APK ya compilados (gradlew :app:assembleDemo :app:assembleDemoAndroidTest):
    python -I -X utf8 movil\\probar_en_emulador.py preparar
    (entrar en la app con una cuenta inventada, abrir una denuncia)
    python -I -X utf8 movil\\probar_en_emulador.py sesion correo@inventado,identificador
    python -I -X utf8 movil\\probar_en_emulador.py almacen
    python -I -X utf8 movil\\probar_en_emulador.py atras

atras no necesita sesión, pero reinicia la app: la que hubiera se pierde.

preparar BORRA los datos de la app en el emulador: así, lo que mira "sesion" es
de esa sesión y no de una anterior.

El veredicto se decide aquí y no con el código de salida de am, que es 0 también
cuando el proceso muere: PASA solo si llegan la línea final y todas las pruebas
esperadas, cada una una vez.
"""

import os
import pathlib
import re
import subprocess
import sys

RAIZ = pathlib.Path(__file__).resolve().parent.parent
APKS = RAIZ / "movil" / "android" / "app" / "build" / "outputs" / "apk"
APK_APP = APKS / "demo" / "app-demo.apk"
APK_PRUEBA = APKS / "androidTest" / "demo" / "app-demo-androidTest.apk"
PAQUETE = "dev.eduumr.canario.personal.dev"
ACTIVIDAD = f"{PAQUETE}/dev.eduumr.canario.personal.MainActivity"
EJECUTOR = f"{PAQUETE}.test/dev.eduumr.canario.personal.Ejecutor"
ADB = pathlib.Path(os.environ["LOCALAPPDATA"]) / "Android" / "Sdk" / "platform-tools" / "adb.exe"

# Los mismos nombres que en Ejecutor.java, escritos otra vez a propósito.
ESPERADAS = {
    "almacen": {
        "elBuscadorMiraEnTodosLosSitios",
        "elFicheroSoloLlevaIvCifradoYEtiqueta",
        "elTokenNoQuedaLegibleEnNingunFichero",
        "laClaveNoSePuedeSacarDelKeystore",
        "unFicheroAlteradoNoSeAceptaYSeBorra",
    },
    "sesion": {"trasUnaSesionNoQuedaNadaEnDisco"},
    "atras": {
        "cierraElAvisoYNoSale",
        "conLaPaginaBloqueadaSaleQuienInsiste",
        "sinAvisoSaleDesdeEntrar",
    },
}


def adb(*orden, plazo=60):
    r = subprocess.run([str(ADB), *orden], capture_output=True, text=True, encoding="utf-8", errors="replace",
                       timeout=plazo, check=False)
    if r.returncode:
        raise SystemExit(f"RESULTADO GLOBAL: SIN CONCLUSION (adb {orden[0]}: {(r.stdout + r.stderr).strip()[:300]})")
    return r.stdout.replace("\r", "")


def veredicto(salida, esperadas):
    """PASA, FALLA o SIN CONCLUSION a partir de lo que escribe am instrument -r."""
    pruebas = re.findall(r"^INSTRUMENTATION_STATUS: canario=(PASA|FALLA|SIN CONCLUSION)(?: a medias)? (\S+)$", salida,
                         re.MULTILINE)
    finales = re.findall(r"^INSTRUMENTATION_RESULT: RESULTADO=(.*)$", salida, re.MULTILINE)
    if any(estado == "FALLA" for estado, _ in pruebas) or any(f.startswith("FALLA") for f in finales):
        return "FALLA"
    completas = sorted(nombre for _, nombre in pruebas) == sorted(esperadas)
    if finales == ["PASA"] and completas and all(estado == "PASA" for estado, _ in pruebas):
        return "PASA"
    return "SIN CONCLUSION"


def controlar_veredicto():
    """Que veredicto() distingue los tres casos, antes de fiarse de él."""
    una = "INSTRUMENTATION_STATUS: canario=PASA a\n"
    dos = una + "INSTRUMENTATION_STATUS: canario=PASA b\n"
    fin = "INSTRUMENTATION_RESULT: RESULTADO=PASA\n"
    casos = [
        (dos + fin, "PASA"),
        (dos, "SIN CONCLUSION"),
        (una + fin, "SIN CONCLUSION"),
        (dos + una + fin, "SIN CONCLUSION"),
        (una + "INSTRUMENTATION_STATUS: canario=SIN CONCLUSION b\n" + fin, "SIN CONCLUSION"),
        (una + "INSTRUMENTATION_STATUS: canario=FALLA b\n" + fin, "FALLA"),
        ("INSTRUMENTATION_RESULT: shortMsg=Process crashed.\nINSTRUMENTATION_CODE: 0\n", "SIN CONCLUSION"),
        ("", "SIN CONCLUSION"),
    ]
    return all(veredicto(salida, {"a", "b"}) == esperado for salida, esperado in casos)


def un_emulador():
    lineas = [linea.split() for linea in adb("devices").splitlines()[1:] if linea.strip()]
    if len(lineas) != 1 or lineas[0][1] != "device" or not lineas[0][0].startswith("emulator-"):
        raise SystemExit(f"RESULTADO GLOBAL: SIN CONCLUSION (hace falta un solo emulador autorizado: {lineas})")


def preparar():
    for apk in (APK_APP, APK_PRUEBA):
        if not apk.is_file():
            raise SystemExit(f"PARADA: falta {apk}")
        adb("install", "-r", str(apk))
    adb("shell", "pm", "clear", PAQUETE)
    adb("reverse", "tcp:8443", "tcp:8443")
    adb("shell", "am", "start", "-W", "-a", "android.intent.action.MAIN", "-c", "android.intent.category.LAUNCHER",
        "-n", ACTIVIDAD)
    print("Instalada y sin datos. Entre en la app con la cuenta inventada y abra una denuncia.")
    return 0


def main():
    modo = sys.argv[1] if len(sys.argv) > 1 else ""
    # Sin espacios ni signos del shell: adb vuelve a pasar la línea por el del móvil.
    con_datos = len(sys.argv) == 3 and re.fullmatch(r"[A-Za-z0-9@._-]{8,}(,[A-Za-z0-9@._-]{8,})*", sys.argv[2])
    if not (modo in ("preparar", "almacen", "atras") and len(sys.argv) == 2 or modo == "sesion" and con_datos):
        print(__doc__)
        return 2
    un_emulador()
    if modo == "preparar":
        return preparar()
    if not controlar_veredicto():
        print("RESULTADO GLOBAL: SIN CONCLUSION (el control del veredicto falla)")
        return 1
    if modo == "sesion":
        # A segundo plano, para que el WebView escriba lo que tenga pendiente.
        adb("shell", "input", "keyevent", "KEYCODE_HOME")
        adb("shell", "sleep", "5")
    orden = ["shell", "am", "instrument", "-w", "-r"]
    if modo == "sesion":
        orden += ["-e", "buscar", sys.argv[2]]
    if modo == "atras":
        orden += ["-e", "modo", "atras"]
    try:
        salida = adb(*orden, EJECUTOR, plazo=120)
    except subprocess.TimeoutExpired:
        salida = ""
        print("am instrument no ha terminado en 120 s")
    for linea in salida.splitlines():
        if re.match(r"INSTRUMENTATION_(STATUS: canario|RESULT|FAILED)", linea):
            print(linea.split(": ", 1)[-1])
    final = veredicto(salida, ESPERADAS[modo])
    print("RESULTADO GLOBAL:", "OK" if final == "PASA" else "NO OK" if final == "FALLA" else final)
    return 0 if final == "PASA" else 1


if __name__ == "__main__":
    sys.exit(main())
