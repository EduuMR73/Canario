package dev.eduumr.canario.personal;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.util.Arrays;
import java.util.Collections;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import org.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

public class ClienteApiTest {

    private static final Map<String, String> NADA = Collections.emptyMap();
    private static final String TIEMPOS = "\"expira_en\":300,\"inactividad_en\":900,\"caduca_en\":28800";

    private static final class DispositivoDePrueba implements GuardaDispositivo {
        String guardado;

        @Override
        public String leer() {
            return guardado;
        }

        @Override
        public boolean guardar(String token) {
            guardado = token;
            return true;
        }
    }

    private final DispositivoDePrueba dispositivo = new DispositivoDePrueba();
    private ServidorDePrueba servidor;
    private ClienteApi cliente;

    @Before
    public void arrancar() throws IOException {
        servidor = new ServidorDePrueba();
        cliente = nuevo(servidor.origen());
    }

    @After
    public void parar() throws IOException {
        servidor.close();
    }

    private ClienteApi nuevo(String origen) {
        return new ClienteApi(origen, dispositivo, url -> (HttpURLConnection) url.openConnection());
    }

    private static String sesion(String n, String dispositivo) {
        return "{\"token_acceso\":\"ACCESO-" + n + "\",\"token_renovacion\":\"RENOVACION-" + n + "\"," + TIEMPOS
            + (dispositivo == null ? "" : ",\"token_dispositivo\":" + dispositivo) + "}";
    }

    private ClienteApi.Respuesta pedir(String metodo, String ruta, String cuerpo) throws Exception {
        return cliente.pedir(metodo, "/v1/personal" + ruta, NADA, cuerpo == null ? null : new JSONObject(cuerpo));
    }

    private ClienteApi.Respuesta entrar(String n, String dispositivoNuevo) throws Exception {
        servidor.responder("201 Created", sesion(n, dispositivoNuevo));
        return pedir("POST", "/sesiones", "{\"empresa\":\"e\",\"email\":\"a@b.es\"}");
    }

    private static void sinTokens(ClienteApi.Respuesta respuesta) {
        for (String prohibido : new String[] {"token_", "ACCESO-", "RENOVACION-", "DISPOSITIVO-"}) {
            assertFalse(respuesta.cuerpo, respuesta.cuerpo.contains(prohibido));
        }
    }

    @Test
    public void elLoginSaleSinCredencialesYVuelveSinTokens() throws Exception {
        ClienteApi.Respuesta respuesta = entrar("1", "\"DISPOSITIVO-1\"");
        assertEquals(201, respuesta.estado);
        assertEquals("POST /v1/personal/sesiones HTTP/1.1", servidor.ultima().linea);
        assertFalse(servidor.ultima().cabeceras.containsKey("authorization"));
        assertFalse(servidor.ultima().cabeceras.containsKey("cookie"));
        assertFalse(servidor.ultima().cuerpo.contains("token_dispositivo"));
        assertEquals("CanarioPersonal", servidor.ultima().cabeceras.get("user-agent"));
        sinTokens(respuesta);
        assertEquals(900, new JSONObject(respuesta.cuerpo).getInt("inactividad_en"));
        assertEquals("DISPOSITIVO-1", dispositivo.guardado);
        // Control: los tokens sí llegaron, porque /yo sale con el suyo.
        pedir("GET", "/yo", null);
        assertEquals("Bearer ACCESO-1", servidor.ultima().cabeceras.get("authorization"));
    }

    @Test
    public void elDispositivoDeLaPaginaNoCuentaYElGuardadoSi() throws Exception {
        servidor.responder("201 Created", sesion("1", "null"));
        pedir("POST", "/sesiones", "{\"empresa\":\"e\",\"token_dispositivo\":\"DE-LA-PAGINA\"}");
        assertFalse(servidor.ultima().cuerpo.contains("DE-LA-PAGINA"));
        dispositivo.guardado = "DISPOSITIVO-1";
        servidor.responder("201 Created", sesion("2", "null"));
        pedir("POST", "/sesiones", "{\"empresa\":\"e\",\"token_dispositivo\":\"DE-LA-PAGINA\"}");
        assertEquals("DISPOSITIVO-1", new JSONObject(servidor.ultima().cuerpo).getString("token_dispositivo"));
    }

    @Test
    public void soloUnDispositivoNuevoSustituyeAlGuardado() throws Exception {
        dispositivo.guardado = "DISPOSITIVO-1";
        entrar("1", null);
        assertEquals("ausente", "DISPOSITIVO-1", dispositivo.guardado);
        entrar("2", "null");
        assertEquals("nulo", "DISPOSITIVO-1", dispositivo.guardado);
        servidor.responder("401 Unauthorized", "{\"token_dispositivo\":\"DISPOSITIVO-X\"}");
        pedir("POST", "/sesiones", "{}");
        assertEquals("en un 401", "DISPOSITIVO-1", dispositivo.guardado);
        entrar("3", "\"DISPOSITIVO-2\"");
        assertEquals("control", "DISPOSITIVO-2", dispositivo.guardado);
    }

    @Test
    public void sinSesionNoSeConecta() throws Exception {
        for (String[] peticion : new String[][] {
            {"GET", "/yo"}, {"POST", "/sesiones/renovacion"}, {"DELETE", "/sesiones/actual"}, {"POST", "/contrasena"},
        }) {
            ClienteApi.Respuesta respuesta = pedir(peticion[0], peticion[1], null);
            assertEquals(401, respuesta.estado);
            assertEquals("Bearer", respuesta.autenticacion);
        }
        assertEquals(0, servidor.conexiones());
        entrar("1", null);
        assertEquals("control", 1, servidor.conexiones());
    }

    @Test
    public void loProhibidoNoSeConecta() throws Exception {
        entrar("1", null);
        for (String ruta : new String[] {
            "/v1/empresas/x", "/v1/personal/../empresas", "//evil.test/v1/personal/yo", "/v1/personal/%2e%2e/empresas",
            "/v1/personal/activacion", "/v1/personal/externo/proveedores",
        }) {
            assertThrows(ruta, ClienteApi.PeticionRechazada.class, () -> cliente.pedir("GET", ruta, NADA, null));
        }
        assertThrows("GET con cuerpo", ClienteApi.PeticionRechazada.class,
            () -> cliente.pedir("GET", "/v1/personal/yo", NADA, new JSONObject()));
        assertEquals(1, servidor.conexiones());
        pedir("GET", "/yo", null);
        assertEquals("control", 2, servidor.conexiones());
    }

    @Test
    public void sinOrigenLoRechazaTodo() {
        cliente = nuevo("");
        assertThrows(ClienteApi.PeticionRechazada.class, () -> pedir("POST", "/sesiones", "{}"));
    }

    @Test
    public void laRenovacionUsaCadaVezElTokenNuevo() throws Exception {
        entrar("1", null);
        servidor.responder("200 OK", sesion("2", null));
        ClienteApi.Respuesta respuesta = pedir("POST", "/sesiones/renovacion", "{}");
        sinTokens(respuesta);
        assertEquals("{\"token_renovacion\":\"RENOVACION-1\"}", servidor.ultima().cuerpo);
        assertFalse(servidor.ultima().cabeceras.containsKey("authorization"));
        servidor.responder("200 OK", sesion("3", null));
        pedir("POST", "/sesiones/renovacion", "{}");
        assertEquals("{\"token_renovacion\":\"RENOVACION-2\"}", servidor.ultima().cuerpo);
        pedir("GET", "/yo", null);
        assertEquals("Bearer ACCESO-3", servidor.ultima().cabeceras.get("authorization"));
    }

    @Test
    public void unaRenovacionRechazadaOlvidaLaSesionYUn503No() throws Exception {
        entrar("1", null);
        servidor.responder("503 Service Unavailable", "{}");
        assertEquals(503, pedir("POST", "/sesiones/renovacion", "{}").estado);
        pedir("GET", "/yo", null);
        assertEquals("control: con el 503 sigue", 3, servidor.conexiones());
        servidor.responder("401 Unauthorized", "{}", "WWW-Authenticate: Bearer");
        assertEquals("Bearer", pedir("POST", "/sesiones/renovacion", "{}").autenticacion);
        assertEquals(401, pedir("GET", "/yo", null).estado);
        assertEquals("tras el 401 ya no pregunta", 4, servidor.conexiones());
    }

    @Test
    public void trasCambiarLaContrasenaSigueConLaSesionNueva() throws Exception {
        entrar("1", null);
        servidor.responder("200 OK", sesion("2", null));
        sinTokens(pedir("POST", "/contrasena", "{\"contrasena_actual\":\"x\"}"));
        assertEquals("Bearer ACCESO-1", servidor.ultima().cabeceras.get("authorization"));
        pedir("GET", "/yo", null);
        assertEquals("Bearer ACCESO-2", servidor.ultima().cabeceras.get("authorization"));
    }

    @Test
    public void unaSesionSinTokensEsUnErrorYNoSeQuedaConLaAnterior() throws Exception {
        entrar("1", null);
        servidor.responder("201 Created", "{" + TIEMPOS + "}");
        assertThrows(IOException.class, () -> pedir("POST", "/sesiones", "{}"));
        assertEquals(401, pedir("GET", "/yo", null).estado);
        assertEquals(2, servidor.conexiones());
    }

    @Test
    public void cerrarOlvidaLaSesionTambienSinRed() throws Exception {
        entrar("1", null);
        servidor.responder("204 No Content", "");
        ClienteApi.Respuesta respuesta = pedir("DELETE", "/sesiones/actual", null);
        assertEquals(204, respuesta.estado);
        assertNull(respuesta.cuerpo);
        assertEquals("Bearer ACCESO-1", servidor.ultima().cabeceras.get("authorization"));
        assertEquals(401, pedir("GET", "/yo", null).estado);
        assertEquals(2, servidor.conexiones());

        dispositivo.guardado = "DISPOSITIVO-1";
        entrar("2", null);
        servidor.close();
        assertThrows(IOException.class, () -> pedir("GET", "/yo", null));
        // Control: sin red, lo que no es cerrar conserva la sesión y vuelve a intentarlo.
        assertThrows(IOException.class, () -> pedir("GET", "/yo", null));
        assertThrows(IOException.class, () -> pedir("DELETE", "/sesiones/actual", null));
        assertEquals(401, pedir("GET", "/yo", null).estado);
        assertEquals("el equipo sigue siendo de confianza", "DISPOSITIVO-1", dispositivo.guardado);
    }

    @Test
    public void cerrarConElAccesoCaducadoRenuevaYCierraEnUnaLlamada() throws Exception {
        entrar("1", null);
        servidor.responder("401 Unauthorized", "{}", "WWW-Authenticate: Bearer");
        servidor.responder("200 OK", sesion("2", null));
        servidor.responder("204 No Content", "");
        ClienteApi.Respuesta respuesta = pedir("DELETE", "/sesiones/actual", null);
        assertEquals(204, respuesta.estado);
        assertNull(respuesta.cuerpo);
        assertEquals(Arrays.asList("POST /v1/personal/sesiones HTTP/1.1",
            "DELETE /v1/personal/sesiones/actual HTTP/1.1", "POST /v1/personal/sesiones/renovacion HTTP/1.1",
            "DELETE /v1/personal/sesiones/actual HTTP/1.1"), servidor.lineas());
        assertEquals("Bearer ACCESO-2", servidor.ultima().cabeceras.get("authorization"));
        assertEquals(401, pedir("GET", "/yo", null).estado);
        assertEquals(4, servidor.conexiones());
    }

    @Test
    public void cerrarOlvidaLaSesionFalleLoQueFalle() throws Exception {
        String[] caducado = {"401 Unauthorized", "{}", "WWW-Authenticate: Bearer"};
        String[] renovada = {"200 OK", sesion("2", null), "X-Otra: 1"};
        String[] caido = {"503 Service Unavailable", "{}", "X-Otra: 1"};
        String[] limite = {"429 Too Many Requests", "{}", "X-Otra: 1"};
        String[] sinSesion = {"200 OK", "{" + TIEMPOS + "}", "X-Otra: 1"};
        String[] cortada = {ServidorDePrueba.CORTAR, "", "X-Otra: 1"};
        // Lo que llega a la página (0, sin respuesta) y lo que responde el servidor a cada conexión.
        // Un DELETE cortado son dos: Java lo repite una vez por su cuenta. No hace daño, porque
        // cerrar dos veces es cerrar. La renovación, que es un POST, no se repite.
        Object[][] casos = {
            {503, caido}, {429, limite}, {0, cortada, cortada},
            {401, caducado, caducado}, {503, caducado, caido}, {0, caducado, cortada}, {0, caducado, sinSesion},
            {401, caducado, renovada, caducado}, {503, caducado, renovada, caido}, {0, caducado, renovada, cortada, cortada},
        };
        for (int i = 0; i < casos.length; i++) {
            String caso = "caso " + i;
            entrar("1", null);
            // Control: antes de cerrar, la sesión se usa, y un 503 no la borra.
            servidor.responder(caido[0], caido[1]);
            assertEquals(caso, 503, pedir("GET", "/yo", null).estado);
            assertEquals(caso, 200, pedir("GET", "/yo", null).estado);
            int antes = servidor.conexiones();
            for (int paso = 1; paso < casos[i].length; paso++) {
                String[] respuesta = (String[]) casos[i][paso];
                servidor.responder(respuesta[0], respuesta[1], respuesta[2]);
            }
            int estado;
            try {
                estado = pedir("DELETE", "/sesiones/actual", null).estado;
            } catch (IOException e) {
                estado = 0;
            }
            assertEquals(caso, casos[i][0], estado);
            assertEquals(caso, antes + casos[i].length - 1, servidor.conexiones());
            assertEquals(caso, 401, pedir("GET", "/yo", null).estado);
            assertEquals(caso, 401, pedir("POST", "/sesiones/renovacion", "{}").estado);
            assertEquals(caso + ": ya no pregunta", antes + casos[i].length - 1, servidor.conexiones());
        }
    }

    /** Quien entra mientras el cierre anterior sigue en marcha no pierde su sesión. */
    @Test
    public void unCierreLentoNoCierraLaSesionSiguiente() throws Exception {
        entrar("1", null);
        CountDownLatch permiso = new CountDownLatch(1);
        servidor.retener(permiso);
        servidor.responder("401 Unauthorized", "{}", "WWW-Authenticate: Bearer");
        servidor.responder("200 OK", sesion("2", null));
        servidor.responder("204 No Content", "");
        servidor.responder("201 Created", sesion("3", null));
        FutureTask<Integer> cierre = new FutureTask<>(() -> pedir("DELETE", "/sesiones/actual", null).estado);
        FutureTask<Integer> login = new FutureTask<>(() -> pedir("POST", "/sesiones", "{}").estado);
        Thread hiloDelLogin = new Thread(login);
        try {
            new Thread(cierre).start();
            esperar(() -> servidor.conexiones() == 2);
            hiloDelLogin.start();
            // El login está esperando a que termine el cierre, no en la red.
            esperar(() -> hiloDelLogin.getState() == Thread.State.BLOCKED);
        } finally {
            permiso.countDown();
        }
        assertEquals(204, (int) cierre.get(10, TimeUnit.SECONDS));
        assertEquals(201, (int) login.get(10, TimeUnit.SECONDS));
        assertEquals("POST /v1/personal/sesiones HTTP/1.1", servidor.ultima().linea);
        pedir("GET", "/yo", null);
        assertEquals("Bearer ACCESO-3", servidor.ultima().cabeceras.get("authorization"));
    }

    private static void esperar(BooleanSupplier condicion) throws InterruptedException {
        for (int i = 0; i < 500 && !condicion.getAsBoolean(); i++) {
            Thread.sleep(10);
        }
        assertTrue("no ha llegado a tiempo", condicion.getAsBoolean());
    }

    @Test
    public void unaConexionCortadaNoSeRepite() throws Exception {
        entrar("1", null);
        servidor.responder(ServidorDePrueba.CORTAR, "");
        assertThrows(IOException.class, () -> pedir("POST", "/sesiones/renovacion", "{}"));
        // Un reintento llegaría enseguida: se le da tiempo antes de contar.
        Thread.sleep(300);
        assertEquals(2, servidor.conexiones());
        servidor.responder("200 OK", sesion("2", null));
        assertEquals("control", 200, pedir("POST", "/sesiones/renovacion", "{}").estado);
        assertEquals(3, servidor.conexiones());
    }

    @Test
    public void noSigueRedirecciones() throws Exception {
        entrar("1", null);
        try (ServidorDePrueba otro = new ServidorDePrueba()) {
            servidor.responder("302 Found", "", "Location: " + otro.origen() + "/v1/personal/yo");
            assertEquals(302, pedir("GET", "/yo", null).estado);
            assertEquals(0, otro.conexiones());
            // Control: el otro servidor sí recibe cuando se le llama.
            otro.responder("401 Unauthorized", "{}");
            cliente = nuevo(otro.origen());
            pedir("POST", "/sesiones", "{}");
            assertEquals(1, otro.conexiones());
        }
    }

    @Test
    public void pasaElEstadoLasDosCabecerasYLasTildes() throws Exception {
        entrar("1", null);
        servidor.responder("429 Too Many Requests", "{\"detalle\":\"ñandú\"}", "Retry-After: 120", "X-Otra: 1");
        ClienteApi.Respuesta respuesta = cliente.pedir("GET", "/v1/personal/denuncias",
            Map.of("estado", "en trámite"), null);
        assertEquals("GET /v1/personal/denuncias?estado=en+tr%C3%A1mite HTTP/1.1", servidor.ultima().linea);
        assertEquals(429, respuesta.estado);
        assertEquals("120", respuesta.reintentarTras);
        assertNull(respuesta.autenticacion);
        assertEquals("{\"detalle\":\"ñandú\"}", respuesta.cuerpo);

        String mensaje = "¿Mañana? \"sí\" 😀";
        pedir("POST", "/denuncias/0f8fad5b-d9cb-469f-a165-70867728950e/mensajes",
            new JSONObject().put("texto", mensaje).toString());
        assertEquals(mensaje, new JSONObject(servidor.ultima().cuerpo).getString("texto"));
    }

    @Test
    public void losErroresNoLlevanDatos() throws Exception {
        entrar("1", null);
        servidor.responder(ServidorDePrueba.CORTAR, "");
        IOException error = assertThrows(IOException.class,
            () -> pedir("POST", "/contrasena", "{\"contrasena_actual\":\"CENTINELA\"}"));
        assertFalse(String.valueOf(error).contains("CENTINELA"));
        assertFalse(String.valueOf(error).contains("ACCESO-1"));
        assertTrue("control", servidor.ultima().cuerpo.contains("CENTINELA"));
    }
}
