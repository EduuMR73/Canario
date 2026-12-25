"""Casos literales de errores_tls.py. Se ejecuta en el host o en Linux, sin
Docker, Playwright ni pytest:

    python tests\\funcionales\\comprobar_errores_tls.py

lanzar.py toma los casos de aquí y los comprueba antes de levantar la pila: un
run en verde no pasa por la función, y sin esto un fallo suyo no se vería
hasta el día en que hiciera falta. No se llama test_*.py a propósito: pytest
lo recogería y cambiaría los recuentos de lanzar.py.
"""
import sys

# Escrito a mano: si un caso desapareciera, no pasaría en silencio.
CASOS_ESPERADOS = 29
CENTINELA = "centinela-fuga-7d1e"

# (nombre, motor, error, esperado): el error fijado da None. El primero de cada
# motor es además el control positivo de los demás casos de ese motor: si ni el
# error fijado diera None, que otro error dé motivo no demostraría nada.
FIJADOS = (
    ("firefox: el error fijado da None", "firefox",
     "Page.goto: SEC_ERROR_UNKNOWN_ISSUER\nCall log:\n  - navigating", "SEC_ERROR_UNKNOWN_ISSUER"),
    ("webkit: el error fijado da None", "webkit",
     "Page.goto: Unacceptable TLS certificate\nCall log:\n  - navigating", "Unacceptable TLS certificate"),
    ("webkit: el error fijado se busca en el error entero", "webkit",
     "Page.goto: otra cosa\nUnacceptable TLS certificate", "Unacceptable TLS certificate"),
)

# (nombre, motor, error, esperado, motivo). El motivo va entero y a mano, sin
# derivarlo de errores_tls.py.
CASOS = (
    ("firefox: plazo", "firefox",
     "plazo", "SEC_ERROR_UNKNOWN_ISSUER",
     "firefox falla sin ignore_https_errors, pero no con el error de certificado fijado (categoria: plazo)"),
    ("webkit: plazo", "webkit",
     "plazo", "Unacceptable TLS certificate",
     "webkit falla sin ignore_https_errors, pero no con el error de certificado fijado (categoria: plazo)"),
    ("webkit: plazo no es el error fijado aunque el esperado este en el", "webkit",
     "plazo", "plazo",
     "webkit falla sin ignore_https_errors, pero no con el error de certificado fijado (categoria: plazo)"),
    ("firefox: navegador cerrado", "firefox",
     "Page.goto: Target page, context or browser has been closed", "SEC_ERROR_UNKNOWN_ISSUER",
     ("firefox falla sin ignore_https_errors, pero no con el error de certificado fijado "
      "(categoria: navegador_cerrado)")),
    ("webkit: navegador cerrado", "webkit",
     "Page.goto: Target page, context or browser has been closed", "Unacceptable TLS certificate",
     "webkit falla sin ignore_https_errors, pero no con el error de certificado fijado (categoria: navegador_cerrado)"),
    ("firefox: pagina caida", "firefox",
     "Page.goto: Page crashed", "SEC_ERROR_UNKNOWN_ISSUER",
     ("firefox falla sin ignore_https_errors, pero no con el error de certificado fijado "
      "(categoria: navegador_cerrado)")),
    ("webkit: pagina caida", "webkit",
     "Page.goto: Page crashed", "Unacceptable TLS certificate",
     "webkit falla sin ignore_https_errors, pero no con el error de certificado fijado (categoria: navegador_cerrado)"),
    ("firefox: conexion", "firefox",
     "Page.goto: NS_ERROR_CONNECTION_REFUSED", "SEC_ERROR_UNKNOWN_ISSUER",
     "firefox falla sin ignore_https_errors, pero no con el error de certificado fijado (categoria: conexion)"),
    ("webkit: conexion", "webkit",
     "Page.goto: Could not connect to localhost", "Unacceptable TLS certificate",
     "webkit falla sin ignore_https_errors, pero no con el error de certificado fijado (categoria: conexion)"),
    ("webkit: operacion cancelada no es el error fijado", "webkit",
     "Page.goto: Operation was cancelled", "Unacceptable TLS certificate",
     ("webkit falla sin ignore_https_errors, pero no con el error de certificado fijado "
      "(categoria: operacion_cancelada)")),
    ("webkit: operacion cancelada con su coletilla", "webkit",
     "Page.goto: Operation was cancelled; maybe frame was detached?", "Unacceptable TLS certificate",
     ("webkit falla sin ignore_https_errors, pero no con el error de certificado fijado "
      "(categoria: operacion_cancelada)")),
    ("firefox: otro texto de TLS", "firefox",
     "Page.goto: SSL_ERROR_UNKNOWN", "SEC_ERROR_UNKNOWN_ISSUER",
     "firefox falla sin ignore_https_errors, pero no con el error de certificado fijado (categoria: tls_otro_texto)"),
    ("firefox: otro error de certificado", "firefox",
     "Page.goto: SEC_ERROR_EXPIRED_CERTIFICATE", "SEC_ERROR_UNKNOWN_ISSUER",
     "firefox falla sin ignore_https_errors, pero no con el error de certificado fijado (categoria: tls_otro_texto)"),
    ("webkit: otro texto de TLS", "webkit",
     "Page.goto: Unacceptable TLS certificate", "literal que no casa",
     "webkit falla sin ignore_https_errors, pero no con el error de certificado fijado (categoria: tls_otro_texto)"),
    ("firefox: desconocida", "firefox",
     "Page.goto: algo que nadie ha visto", "SEC_ERROR_UNKNOWN_ISSUER",
     "firefox falla sin ignore_https_errors, pero no con el error de certificado fijado (categoria: desconocida)"),
    ("webkit: desconocida", "webkit",
     "Page.goto: algo que nadie ha visto", "Unacceptable TLS certificate",
     "webkit falla sin ignore_https_errors, pero no con el error de certificado fijado (categoria: desconocida)"),
    ("webkit: error vacio", "webkit",
     "", "Unacceptable TLS certificate",
     "webkit falla sin ignore_https_errors, pero no con el error de certificado fijado (categoria: desconocida)"),
    ("webkit: el Call log no se clasifica", "webkit",
     "Page.goto: algo que nadie ha visto\nCall log:\n  - Could not connect", "Unacceptable TLS certificate",
     "webkit falla sin ignore_https_errors, pero no con el error de certificado fijado (categoria: desconocida)"),
    ("precedencia: navegador cerrado antes que conexion", "webkit",
     "Page.goto: Could not connect: Page crashed", "Unacceptable TLS certificate",
     "webkit falla sin ignore_https_errors, pero no con el error de certificado fijado (categoria: navegador_cerrado)"),
    ("precedencia: conexion antes que operacion cancelada", "webkit",
     "Page.goto: Operation was cancelled: Could not connect", "Unacceptable TLS certificate",
     "webkit falla sin ignore_https_errors, pero no con el error de certificado fijado (categoria: conexion)"),
    ("precedencia: operacion cancelada antes que otro texto de TLS", "webkit",
     "Page.goto: Unacceptable TLS certificate: Operation was cancelled", "literal que no casa",
     ("webkit falla sin ignore_https_errors, pero no con el error de certificado fijado "
      "(categoria: operacion_cancelada)")),
    ("firefox: un esperado vacio nunca da None", "firefox",
     "Page.goto: SEC_ERROR_UNKNOWN_ISSUER", "",
     "firefox falla sin ignore_https_errors, pero no con el error de certificado fijado (categoria: tls_otro_texto)"),
    ("webkit: un esperado vacio nunca da None", "webkit",
     "Page.goto: Unacceptable TLS certificate", "",
     "webkit falla sin ignore_https_errors, pero no con el error de certificado fijado (categoria: tls_otro_texto)"),
)

# (nombre, motor, error): el texto crudo del error nunca llega al motivo, que
# se publica en el log del CI.
FUGAS = (
    ("fuga: centinela en la primera linea", "webkit", "Page.goto: centinela-fuga-7d1e"),
    ("fuga: centinela en otra linea", "webkit",
     "Page.goto: Operation was cancelled\nCall log:\n  - centinela-fuga-7d1e"),
    ("fuga: centinela dentro de un texto reconocido", "firefox",
     "Page.goto: SEC_ERROR_centinela-fuga-7d1e_ISSUER"),
)


def comprobar(motivo_error_tls):
    """Lista de (nombre, cumple, control_ok). Recibe la función en vez de
    importarla porque lanzar.py la carga por ruta. Quien la llama da SIN
    CONCLUSION si algún control falla o si no hay CASOS_ESPERADOS casos."""
    resultados = []
    controles = {}
    for nombre, motor, error, esperado in FIJADOS:
        cumple = motivo_error_tls(motor, error, esperado) is None
        controles.setdefault(motor, cumple)
        resultados.append((nombre, cumple, True))
    for nombre, motor, error, esperado, motivo in CASOS:
        resultados.append((nombre, motivo_error_tls(motor, error, esperado) == motivo, controles[motor]))
    for nombre, motor, error in FUGAS:
        # Con un motivo vacío o None, "no lo lleva" se cumpliría sin probar nada.
        motivo = motivo_error_tls(motor, error, "literal que no casa")
        resultados.append((nombre, bool(motivo) and CENTINELA not in motivo, CENTINELA in error))
    return resultados


def main():
    # Aquí y no arriba: lanzar.py carga este fichero por ruta, también con
    # python -I, y ahí un import normal del módulo vecino fallaría.
    from errores_tls import motivo_error_tls

    resultados = comprobar(motivo_error_tls)
    bien = 0
    for nombre, cumple, control_ok in resultados:
        if not control_ok:
            print(f"SIN CONCLUSION {nombre}: el control positivo fallo")
        elif cumple:
            print(f"PASA  {nombre}")
            bien += 1
        else:
            print(f"FALLA {nombre}")
    ok = bien == len(resultados) == CASOS_ESPERADOS
    print(f"RESULTADO: {'OK' if ok else 'NO OK'} ({bien} de {len(resultados)} casos; se esperaban {CASOS_ESPERADOS})")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
