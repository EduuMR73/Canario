"""Crea la clave con la que se firma el APK de demostración (tipo demo).

Uso (PowerShell, desde la raíz del repositorio), una sola vez:
    python movil\\crear_clave_demo.py

Deja en la carpeta .canario-firma del usuario, fuera del repositorio:
* demo.p12: la clave privada y su certificado.
* demo.properties: la contraseña del almacén, que lee app/build.gradle.

La contraseña es aleatoria y no se imprime ni se pasa por la línea de órdenes
ni por el entorno: keytool la lee de un fichero. Nunca sobrescribe: Android
solo actualiza una app si la versión nueva lleva la misma clave.
"""

import os
import pathlib
import secrets
import shutil
import subprocess
import sys
import tempfile

DESTINO = pathlib.Path.home() / ".canario-firma"
JAVA_ESTUDIO = pathlib.Path(r"C:\Program Files\Android\Android Studio\jbr")
ALIAS = "demo"


def keytool():
    raiz = pathlib.Path(os.environ.get("JAVA_HOME") or JAVA_ESTUDIO)
    for nombre in ("keytool.exe", "keytool"):
        if (raiz / "bin" / nombre).is_file():
            return str(raiz / "bin" / nombre)
    raise SystemExit(f"PARADA: no hay keytool en {raiz}")


def ejecutar(orden):
    r = subprocess.run(orden, capture_output=True, timeout=120, check=False)
    if r.returncode != 0:
        # Sin la salida de keytool: podría citar lo que ha leído.
        raise SystemExit(f"PARADA: keytool {orden[1]} ha salido con {r.returncode}")


def main():
    if DESTINO.exists():
        print(f"Ya existe {DESTINO}: no se toca nada.")
        return 1
    herramienta = keytool()
    # Se prepara al lado y se renombra al final: o queda todo o no queda nada.
    preparacion = pathlib.Path(tempfile.mkdtemp(prefix=".canario-firma-", dir=DESTINO.parent))
    try:
        contrasena = secrets.token_hex(32)
        fichero = preparacion / "contrasena"
        fichero.write_text(contrasena + "\n", encoding="ascii", newline="\n")
        almacen = ["-keystore", str(preparacion / "demo.p12"), "-storetype", "PKCS12",
                   "-storepass:file", str(fichero), "-alias", ALIAS]
        ejecutar([herramienta, "-genkeypair", *almacen, "-keyalg", "RSA", "-keysize", "3072",
                  "-sigalg", "SHA256withRSA", "-validity", "3650", "-dname", "CN=Canario demo"])
        # Se vuelve a abrir con la misma contraseña antes de darla por buena.
        ejecutar([herramienta, "-list", *almacen])
        fichero.unlink()
        (preparacion / "demo.properties").write_text(f"contrasena={contrasena}\n", encoding="ascii", newline="\n")
        preparacion.rename(DESTINO)
    finally:
        shutil.rmtree(preparacion, ignore_errors=True)
    print(f"Clave de demostración creada en {DESTINO}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
