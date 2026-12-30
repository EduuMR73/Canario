package dev.eduumr.canario.personal;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Set;

/**
 * Qué hace "Atrás": cerrar el aviso que haya abierto, volver a la pantalla
 * anterior o salir de la app.
 *
 * Solo la página sabe si hay un aviso, y contesta más tarde o nunca. Aquí se
 * decide, sin nada de Android, para poder probarlo en la JVM; MainActivity
 * pregunta y obedece.
 */
final class Atras {

    enum Paso { PREGUNTAR, NADA, VOLVER, SALIR }

    /**
     * Cierra el aviso abierto con showModal(), como Escape: sin renovar la
     * sesión. Buscar y cerrar van juntos para que el aviso no cambie entre
     * medias. Es una constante: aquí nunca se junta un dato.
     */
    static final String PREGUNTA = "(function () {"
        + " var aviso = document.querySelector('dialog:modal');"
        + " if (aviso === null) { return 'nada'; }"
        + " aviso.close();"
        + " return aviso.open ? 'abierto' : 'cerrado';"
        + " })()";

    // evaluateJavascript entrega el resultado en JSON: las comillas llegan.
    private static final String CERRADO = "\"cerrado\"";
    private static final String SIN_AVISO = "\"nada\"";

    /** Desde aquí, la página no responde y quien insiste puede salir. */
    static final long PLAZO_MS = 2000;

    /**
     * Desde estas pantallas se sale, aunque haya historial. En /entrar, lo
     * anterior puede ser de una sesión ya cerrada. En /inicio y en
     * /no-disponible, lo anterior es /entrar, que con la sesión abierta no
     * pinta nada.
     */
    private static final Set<String> RAICES = Set.of("/", "/entrar", "/inicio", "/no-disponible");

    private boolean pendiente;
    private boolean falloLaAnterior;
    private long numero;
    private long desde;

    /** La pregunta en curso. Va con la respuesta, para reconocer la que sobra. */
    long numero() {
        return numero;
    }

    /**
     * Una pregunta cada vez. Con una sin contestar no se sale solo: en un móvil
     * lento se perdería lo que se esté escribiendo. Sale quien vuelve a pulsar.
     */
    Paso alPulsar(long ahora) {
        if (pendiente) {
            return ahora - desde >= PLAZO_MS ? Paso.SALIR : Paso.NADA;
        }
        pendiente = true;
        desde = ahora;
        numero++;
        return Paso.PREGUNTAR;
    }

    /** La dirección y el historial, los de este momento y no los de la pulsación. */
    Paso alResponder(long cual, String respuesta, long ahora, String url, boolean hayHistorial) {
        if (!pendiente || cual != numero) {
            return Paso.NADA;
        }
        pendiente = false;
        // Tarde ya no se navega ni se sale: la persona puede estar en otra cosa.
        boolean tarde = ahora - desde >= PLAZO_MS;
        if (CERRADO.equals(respuesta)) {
            falloLaAnterior = false;
            return Paso.NADA;
        }
        if (SIN_AVISO.equals(respuesta)) {
            falloLaAnterior = false;
            if (tarde) {
                return Paso.NADA;
            }
            return vuelve(url, hayHistorial) ? Paso.VOLVER : Paso.SALIR;
        }
        // Una respuesta que no se entiende no deja navegar: podría haber un
        // aviso abierto, y la página de debajo renovaría la sesión. Si se
        // repite, se sale, para que nadie se quede atrapado.
        boolean repetido = falloLaAnterior;
        falloLaAnterior = true;
        return repetido && !tarde ? Paso.SALIR : Paso.NADA;
    }

    /** Ante una dirección que no se entiende, no se vuelve: se sale. */
    static boolean vuelve(String url, boolean hayHistorial) {
        if (url == null || !hayHistorial) {
            return false;
        }
        try {
            String ruta = new URI(url).getPath();
            return ruta != null && !ruta.isEmpty() && !RAICES.contains(ruta);
        } catch (URISyntaxException e) {
            return false;
        }
    }
}
