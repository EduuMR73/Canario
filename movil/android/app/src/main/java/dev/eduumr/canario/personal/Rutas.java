package dev.eduumr.canario.personal;

import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

/**
 * Lo único que la app puede pedir a la API: método y ruta, uno a uno. Un script
 * colado en la página podría llamar al plugin, así que aquí no hay prefijos ni
 * comodines. Fuera a propósito: las rutas del denunciante, el registro, el
 * login externo y la activación.
 */
final class Rutas {

    /** Qué hace el cliente con los tokens en cada operación. */
    enum Tipo { LOGIN, RENOVACION, CIERRE, CONTRASENA, NORMAL }

    static final class Destino {
        final Tipo tipo;
        final String rutaConConsulta;

        private Destino(Tipo tipo, String rutaConConsulta) {
            this.tipo = tipo;
            this.rutaConConsulta = rutaConConsulta;
        }
    }

    private static final class Permitida {
        final String metodo;
        final Pattern ruta;
        final Tipo tipo;
        final List<String> parametros;

        Permitida(String metodo, String plantilla, Tipo tipo, String... parametros) {
            this.metodo = metodo;
            this.ruta = Pattern.compile(BASE + plantilla.replace("{id}", UUID));
            this.tipo = tipo;
            this.parametros = Arrays.asList(parametros);
        }
    }

    private static final String BASE = "/v1/personal";
    private static final String UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

    private static final Permitida[] PERMITIDAS = {
        new Permitida("POST", "/sesiones", Tipo.LOGIN),
        new Permitida("POST", "/sesiones/renovacion", Tipo.RENOVACION),
        new Permitida("DELETE", "/sesiones/actual", Tipo.CIERRE),
        new Permitida("GET", "/yo", Tipo.NORMAL),
        new Permitida("POST", "/contrasena", Tipo.CONTRASENA),
        new Permitida("GET", "/usuarios", Tipo.NORMAL),
        new Permitida("POST", "/usuarios", Tipo.NORMAL),
        new Permitida("POST", "/usuarios/{id}/invitacion", Tipo.NORMAL),
        new Permitida("DELETE", "/usuarios/{id}/invitacion", Tipo.NORMAL),
        new Permitida("POST", "/usuarios/{id}/baja", Tipo.NORMAL),
        new Permitida("GET", "/solicitudes", Tipo.NORMAL),
        new Permitida("POST", "/solicitudes/{id}/aprobacion", Tipo.NORMAL),
        new Permitida("DELETE", "/solicitudes/{id}", Tipo.NORMAL),
        new Permitida("GET", "/denuncias", Tipo.NORMAL, "estado", "cursor"),
        new Permitida("GET", "/denuncias/{id}", Tipo.NORMAL),
        new Permitida("POST", "/denuncias/{id}/mensajes", Tipo.NORMAL),
        new Permitida("POST", "/denuncias/{id}/estado", Tipo.NORMAL),
        new Permitida("PUT", "/denuncias/{id}/asignacion", Tipo.NORMAL),
        new Permitida("GET", "/auditoria/recientes", Tipo.NORMAL, "antes"),
        new Permitida("GET", "/auditoria/verificacion", Tipo.NORMAL),
    };

    private Rutas() {}

    /** null si no está en la lista. Los parámetros van aparte y los codifica esta clase. */
    static Destino resolver(String metodo, String ruta, Map<String, String> consulta) {
        if (metodo == null || ruta == null) {
            return null;
        }
        for (Permitida permitida : PERMITIDAS) {
            // matches() exige la ruta entera: nada delante ni detrás.
            if (permitida.metodo.equals(metodo) && permitida.ruta.matcher(ruta).matches()) {
                for (Map.Entry<String, String> parametro : consulta.entrySet()) {
                    if (!permitida.parametros.contains(parametro.getKey()) || parametro.getValue() == null) {
                        return null;
                    }
                }
                return new Destino(permitida.tipo, ruta + codificar(consulta));
            }
        }
        return null;
    }

    private static String codificar(Map<String, String> consulta) {
        List<String> partes = new ArrayList<>();
        for (Map.Entry<String, String> parametro : new TreeMap<>(consulta).entrySet()) {
            try {
                partes.add(parametro.getKey() + "=" + URLEncoder.encode(parametro.getValue(), "UTF-8"));
            } catch (UnsupportedEncodingException e) {
                throw new AssertionError(e);
            }
        }
        return partes.isEmpty() ? "" : "?" + String.join("&", partes);
    }
}
