"""Categoría del error con el que un motor falla al cargar el 8444 sin
ignore_https_errors (control negativo de TLS del humo, conftest.py).

Por qué existe. El filtro del CI no publica el texto crudo del error, y sin él
un SIN CONCLUSION del humo no dice qué pasó. Aquí se reduce a una categoría de
una lista cerrada, que sí se puede publicar: el texto crudo nunca entra en el
motivo, porque su contenido no lo controla Canario. Sigue en humo.json y en la
línea sangrada de lanzar.py.

La categoría solo informa: con cualquiera de ellas el resultado es SIN
CONCLUSION. Sin Playwright ni pytest, para que los casos de
comprobar_errores_tls.py corran también en el host.
"""

# El valor que conftest.py pone en lugar del error cuando salta el plazo.
PLAZO = "plazo"
# En orden de precedencia: si la línea encaja en varias, gana la primera. Van
# antes las causas ajenas al certificado: con el navegador cerrado o sin
# conexión, lo demás que diga el error no habla del certificado.
CATEGORIAS = ("plazo", "navegador_cerrado", "conexion", "operacion_cancelada", "tls_otro_texto", "desconocida")
# Textos que identifican cada categoría. plazo se compara entero y desconocida
# es lo que queda, así que no llevan ninguno. COMPROBADO: leído en las fuentes
# de Playwright 1.63.0. SUPUESTO: no se ha comprobado ahí.
TEXTOS = {
    # COMPROBADOS, en los dos motores.
    "navegador_cerrado": ("Target page, context or browser has been closed", "Page crashed"),
    # COMPROBADOS: webkit y firefox, en ese orden.
    "conexion": ("Could not connect", "NS_ERROR_CONNECTION_REFUSED"),
    # COMPROBADO, en webkit; puede llevar detrás "; maybe frame was detached?".
    # Sale con un certificado malo y también por causas ajenas a él: por eso
    # tiene su categoría y no cuenta como error de certificado.
    "operacion_cancelada": ("Operation was cancelled",),
    # COMPROBADOS: webkit y firefox, en ese orden. SUPUESTO: que los demás
    # errores de certificado de firefox empiecen por SEC_ERROR_ (el humo solo
    # ha observado SEC_ERROR_UNKNOWN_ISSUER, el fijado en conftest.py).
    "tls_otro_texto": ("Unacceptable TLS certificate", "SSL_ERROR_UNKNOWN", "SEC_ERROR_"),
}


def categoria_error_tls(error):
    """La categoría del error. Solo mira la primera línea: el resto es el
    registro de llamadas de Playwright (Call log), que no es el error."""
    if error == PLAZO:
        return "plazo"
    primera = error.partition("\n")[0]
    for categoria in CATEGORIAS:
        if any(texto in primera for texto in TEXTOS.get(categoria, ())):
            return categoria
    return "desconocida"


def motivo_error_tls(motor, error, esperado):
    """None si el error es el de certificado fijado; si no, el motivo del SIN
    CONCLUSION, con la categoría y sin el texto crudo. esperado se busca en el
    error entero. Un esperado vacío está en cualquier texto y daría por bueno
    cualquier error: nunca da None."""
    if esperado and error != PLAZO and esperado in error:
        return None
    return (f"{motor} falla sin ignore_https_errors, pero no con el error de certificado fijado "
            f"(categoria: {categoria_error_tls(error)})")
