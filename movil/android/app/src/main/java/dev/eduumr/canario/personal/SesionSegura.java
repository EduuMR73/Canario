package dev.eduumr.canario.personal;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLConnection;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.net.ssl.HttpsURLConnection;

/**
 * La única salida a la red de la página, que tiene connect-src 'none'. Recibe
 * qué pedir, nunca a quién: el origen se fija al compilar.
 */
@CapacitorPlugin(name = "SesionSegura")
public class SesionSegura extends Plugin {

    // Un solo hilo: las peticiones salen en el orden en que se piden.
    private final ExecutorService hilo = Executors.newSingleThreadExecutor();
    private ClienteApi cliente;

    @Override
    public void load() {
        cliente = new ClienteApi(BuildConfig.ORIGEN_API, new AlmacenDispositivo(getContext()), SesionSegura::abrir);
    }

    private static HttpURLConnection abrir(URL url) throws IOException {
        URLConnection conexion = url.openConnection();
        if (!(conexion instanceof HttpsURLConnection)) {
            throw new IOException("solo HTTPS");
        }
        return (HttpsURLConnection) conexion;
    }

    /**
     * {metodo, ruta, consulta?, cuerpo?} -> {estado, cuerpo, autenticacion,
     * reintentar_tras}. estado 0: sin respuesta de la API, como en el navegador.
     */
    @PluginMethod
    public void peticion(PluginCall llamada) {
        hilo.execute(() -> {
            try {
                ClienteApi.Respuesta respuesta = cliente.pedir(llamada.getString("metodo"),
                    llamada.getString("ruta"), consulta(llamada.getObject("consulta")), llamada.getObject("cuerpo"));
                llamada.resolve(aJs(respuesta));
            } catch (IOException e) {
                llamada.resolve(aJs(new ClienteApi.Respuesta(0, null, null, null)));
            } catch (ClienteApi.PeticionRechazada | RuntimeException e) {
                // Sin la excepción: Capacitor la escribiría en el log.
                llamada.reject("petición no permitida");
            }
        });
    }

    @Override
    protected void handleOnDestroy() {
        hilo.shutdown();
    }

    private static Map<String, String> consulta(JSObject datos) {
        Map<String, String> parametros = new HashMap<>();
        if (datos != null) {
            for (Iterator<String> claves = datos.keys(); claves.hasNext();) {
                String clave = claves.next();
                Object valor = datos.opt(clave);
                parametros.put(clave, valor instanceof String ? (String) valor : null);
            }
        }
        return parametros;
    }

    private static JSObject aJs(ClienteApi.Respuesta respuesta) {
        JSObject datos = new JSObject();
        datos.put("estado", respuesta.estado);
        datos.put("cuerpo", respuesta.cuerpo);
        datos.put("autenticacion", respuesta.autenticacion);
        datos.put("reintentar_tras", respuesta.reintentarTras);
        return datos;
    }
}
