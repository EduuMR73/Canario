package dev.eduumr.canario.personal;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Set;

/** Qué hace "Atrás": volver a la pantalla anterior o salir de la app. */
final class Atras {

    /**
     * Desde estas pantallas se sale, aunque haya historial. En /entrar, lo
     * anterior puede ser de una sesión ya cerrada. En /inicio, lo anterior es
     * /entrar, que con la sesión abierta no pinta nada.
     */
    private static final Set<String> RAICES = Set.of("/", "/entrar", "/inicio");

    private Atras() {}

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
