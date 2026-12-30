package dev.eduumr.canario.personal;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Map;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Habla con la API del personal con Bearer, el transporte de los clientes que
 * no son navegadores (docs/threat-model.md, 6.3). Los tokens entran y salen
 * aquí: la página recibe las respuestas sin ellos, como en la web, donde van en
 * cookies HttpOnly.
 *
 * Acceso y renovación viven solo en la memoria de este objeto. Ningún mensaje
 * de error lleva datos de la petición ni de la respuesta.
 */
final class ClienteApi {

    interface Conector {
        HttpURLConnection abrir(URL url) throws IOException;
    }

    /** La operación no está en la lista (Rutas): no se ha abierto ninguna conexión. */
    static final class PeticionRechazada extends Exception {
        PeticionRechazada() {
            super("petición no permitida");
        }
    }

    static final class Respuesta {
        final int estado;
        final String cuerpo;
        final String autenticacion;
        final String reintentarTras;

        Respuesta(int estado, String cuerpo, String autenticacion, String reintentarTras) {
            this.estado = estado;
            this.cuerpo = cuerpo;
            this.autenticacion = autenticacion;
            this.reintentarTras = reintentarTras;
        }
    }

    private static final int ESPERA_CONEXION_MS = 10_000;
    private static final int ESPERA_LECTURA_MS = 30_000;
    private static final int MAXIMO_RESPUESTA = 16 * 1024 * 1024;

    private static final String RUTA_RENOVACION = "/v1/personal/sesiones/renovacion";
    private static final String ACCESO = "token_acceso";
    private static final String RENOVACION = "token_renovacion";
    private static final String DISPOSITIVO = "token_dispositivo";

    private final String origen;
    private final GuardaDispositivo dispositivo;
    private final Conector conector;

    private String tokenAcceso;
    private String tokenRenovacion;

    /** origen vacío: una versión sin API asignada, que lo rechaza todo. */
    ClienteApi(String origen, GuardaDispositivo dispositivo, Conector conector) {
        this.origen = origen;
        this.dispositivo = dispositivo;
        this.conector = conector;
    }

    /**
     * De una en una. Presentar un token de renovación ya usado cierra la sesión
     * (app/personal.py, renovar): dos renovaciones a la vez harían justo eso.
     * IOException: sin respuesta de la API.
     */
    synchronized Respuesta pedir(String metodo, String ruta, Map<String, String> consulta, JSONObject cuerpo)
        throws PeticionRechazada, IOException {
        Rutas.Destino destino = origen.isEmpty() ? null : Rutas.resolver(metodo, ruta, consulta);
        boolean conCuerpo = "POST".equals(metodo) || "PUT".equals(metodo);
        if (destino == null || (cuerpo != null && !conCuerpo)) {
            throw new PeticionRechazada();
        }
        if (destino.tipo != Rutas.Tipo.LOGIN && tokenRenovacion == null) {
            // Lo mismo que respondería la API sin sesión, sin preguntarle.
            return new Respuesta(401, null, "Bearer", null);
        }
        if (destino.tipo == Rutas.Tipo.CIERRE) {
            return cerrar(destino);
        }
        Respuesta respuesta = enviar(metodo, destino, conCuerpo ? preparar(destino.tipo, cuerpo) : null);
        return asimilar(destino.tipo, respuesta);
    }

    /**
     * El cierre entero, en una sola llamada. Con el acceso caducado hay que
     * renovar para poder cerrar en el servidor; si de eso se encargara la
     * página, otra petición podría colarse en medio, o la página dejar de
     * esperar y quedar aquí una sesión recién renovada.
     *
     * Pase lo que pase, al volver no queda ningún token: cerrar la sesión vale
     * también sin red.
     */
    private Respuesta cerrar(Rutas.Destino destino) throws IOException {
        try {
            Respuesta respuesta = asimilar(destino.tipo, enviar("DELETE", destino, null));
            if (respuesta.estado != 401) {
                return respuesta;
            }
            Rutas.Destino renovacion = Rutas.resolver("POST", RUTA_RENOVACION, Collections.emptyMap());
            Respuesta renovada = asimilar(renovacion.tipo,
                enviar("POST", renovacion, preparar(renovacion.tipo, null)));
            if (renovada.estado < 200 || renovada.estado >= 300) {
                // Este fallo y no el 401 de antes: con un 503 no se sabe si la
                // sesión sigue abierta en el servidor, y la página lo dice.
                return renovada;
            }
            return asimilar(destino.tipo, enviar("DELETE", destino, null));
        } finally {
            olvidar();
        }
    }

    private byte[] preparar(Rutas.Tipo tipo, JSONObject cuerpo) throws IOException {
        try {
            JSONObject envio = cuerpo == null ? new JSONObject() : new JSONObject(cuerpo.toString());
            if (tipo == Rutas.Tipo.LOGIN) {
                // Sale de aquí o no sale: el que venga de la página no cuenta.
                envio.remove(DISPOSITIVO);
                String guardado = dispositivo.leer();
                if (guardado != null) {
                    envio.put(DISPOSITIVO, guardado);
                }
            } else if (tipo == Rutas.Tipo.RENOVACION) {
                envio = new JSONObject().put(RENOVACION, tokenRenovacion);
            }
            return envio.toString().getBytes(StandardCharsets.UTF_8);
        } catch (JSONException e) {
            // Sin la causa: su mensaje puede citar el cuerpo.
            throw new IOException("cuerpo no válido");
        }
    }

    private Respuesta enviar(String metodo, Rutas.Destino destino, byte[] cuerpo) throws IOException {
        HttpURLConnection conexion = conector.abrir(new URL(origen + destino.rutaConConsulta));
        try {
            conexion.setRequestMethod(metodo);
            conexion.setConnectTimeout(ESPERA_CONEXION_MS);
            conexion.setReadTimeout(ESPERA_LECTURA_MS);
            // Una redirección llevaría los tokens a otro sitio.
            conexion.setInstanceFollowRedirects(false);
            conexion.setUseCaches(false);
            // El valor por defecto lleva el modelo y la versión del móvil.
            conexion.setRequestProperty("User-Agent", "CanarioPersonal");
            conexion.setRequestProperty("Accept", "application/json");
            // Una conexión reutilizada que el servidor ya cerró haría fallar la
            // petición siguiente, que no se puede repetir (ver abajo).
            conexion.setRequestProperty("Connection", "close");
            if (destino.tipo != Rutas.Tipo.LOGIN && destino.tipo != Rutas.Tipo.RENOVACION) {
                conexion.setRequestProperty("Authorization", "Bearer " + tokenAcceso);
            }
            if (cuerpo != null) {
                conexion.setDoOutput(true);
                conexion.setRequestProperty("Content-Type", "application/json");
                // Con la longitud fijada no se guarda copia del cuerpo, así que
                // HttpURLConnection no puede repetir la petición por su cuenta:
                // una renovación repetida cerraría la sesión.
                conexion.setFixedLengthStreamingMode(cuerpo.length);
                try (OutputStream salida = conexion.getOutputStream()) {
                    salida.write(cuerpo);
                }
            }
            int estado = conexion.getResponseCode();
            if (estado < 100) {
                throw new IOException("respuesta no válida");
            }
            InputStream entrada = estado >= 400 ? conexion.getErrorStream() : conexion.getInputStream();
            return new Respuesta(estado, leer(entrada), conexion.getHeaderField("WWW-Authenticate"),
                conexion.getHeaderField("Retry-After"));
        } finally {
            conexion.disconnect();
        }
    }

    private static String leer(InputStream entrada) throws IOException {
        if (entrada == null) {
            return null;
        }
        try (InputStream origen = entrada) {
            ByteArrayOutputStream leido = new ByteArrayOutputStream();
            byte[] trozo = new byte[8192];
            int n;
            while ((n = origen.read(trozo)) != -1) {
                if (leido.size() + n > MAXIMO_RESPUESTA) {
                    throw new IOException("respuesta demasiado grande");
                }
                leido.write(trozo, 0, n);
            }
            return leido.size() == 0 ? null : new String(leido.toByteArray(), StandardCharsets.UTF_8);
        }
    }

    /** Guarda los tokens que traiga la respuesta y la devuelve sin ellos. */
    private Respuesta asimilar(Rutas.Tipo tipo, Respuesta respuesta) throws IOException {
        boolean correcta = respuesta.estado >= 200 && respuesta.estado < 300;
        if (tipo == Rutas.Tipo.RENOVACION && respuesta.estado == 401) {
            olvidar();
        }
        JSONObject datos = objeto(respuesta.cuerpo);
        if (correcta && (tipo == Rutas.Tipo.LOGIN || tipo == Rutas.Tipo.RENOVACION
            || tipo == Rutas.Tipo.CONTRASENA)) {
            String acceso = texto(datos, ACCESO);
            String renovacion = texto(datos, RENOVACION);
            if (acceso == null || renovacion == null) {
                olvidar();
                throw new IOException("respuesta sin sesión");
            }
            tokenAcceso = acceso;
            tokenRenovacion = renovacion;
            // Solo el login entrega dispositivo, y solo si entró sin uno de
            // confianza: si no viene, el guardado sigue valiendo.
            String nuevo = tipo == Rutas.Tipo.LOGIN ? texto(datos, DISPOSITIVO) : null;
            if (nuevo != null) {
                dispositivo.guardar(nuevo);
            }
        }
        if (datos == null || !(datos.has(ACCESO) || datos.has(RENOVACION) || datos.has(DISPOSITIVO))) {
            return respuesta;
        }
        datos.remove(ACCESO);
        datos.remove(RENOVACION);
        datos.remove(DISPOSITIVO);
        return new Respuesta(respuesta.estado, datos.toString(), respuesta.autenticacion, respuesta.reintentarTras);
    }

    private void olvidar() {
        tokenAcceso = null;
        tokenRenovacion = null;
    }

    private static JSONObject objeto(String cuerpo) {
        if (cuerpo == null) {
            return null;
        }
        try {
            return new JSONObject(cuerpo);
        } catch (JSONException e) {
            return null;
        }
    }

    private static String texto(JSONObject datos, String clave) {
        Object valor = datos == null ? null : datos.opt(clave);
        return valor instanceof String && !((String) valor).isEmpty() ? (String) valor : null;
    }
}
