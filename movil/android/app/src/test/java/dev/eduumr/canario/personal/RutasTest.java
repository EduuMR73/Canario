package dev.eduumr.canario.personal;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

import java.util.Collections;
import java.util.Map;
import org.junit.Test;

public class RutasTest {

    private static final String ID = "0f8fad5b-d9cb-469f-a165-70867728950e";
    private static final Map<String, String> NADA = Collections.emptyMap();

    /** La lista escrita a mano: si Rutas pierde o gana una, falla aquí. */
    private static final String[][] PERMITIDAS = {
        {"POST", "/v1/personal/sesiones"},
        {"POST", "/v1/personal/sesiones/renovacion"},
        {"DELETE", "/v1/personal/sesiones/actual"},
        {"GET", "/v1/personal/yo"},
        {"POST", "/v1/personal/contrasena"},
        {"GET", "/v1/personal/usuarios"},
        {"DELETE", "/v1/personal/usuarios/" + ID + "/invitacion"},
        {"POST", "/v1/personal/usuarios/" + ID + "/baja"},
        {"GET", "/v1/personal/solicitudes"},
        {"POST", "/v1/personal/solicitudes/" + ID + "/aprobacion"},
        {"DELETE", "/v1/personal/solicitudes/" + ID},
        {"GET", "/v1/personal/denuncias"},
        {"GET", "/v1/personal/denuncias/" + ID},
        {"POST", "/v1/personal/denuncias/" + ID + "/mensajes"},
        {"POST", "/v1/personal/denuncias/" + ID + "/estado"},
        {"PUT", "/v1/personal/denuncias/" + ID + "/asignacion"},
        {"GET", "/v1/personal/auditoria/recientes"},
        {"GET", "/v1/personal/auditoria/verificacion"},
    };

    @Test
    public void aceptaLasDieciochoYSoloConSuMetodo() {
        int aceptadas = 0;
        for (String[] permitida : PERMITIDAS) {
            Rutas.Destino destino = Rutas.resolver(permitida[0], permitida[1], NADA);
            assertNotNull(permitida[0] + " " + permitida[1], destino);
            assertEquals(permitida[1], destino.rutaConConsulta);
        }
        for (String[] permitida : PERMITIDAS) {
            for (String metodo : new String[] {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "get", ""}) {
                aceptadas += Rutas.resolver(metodo, permitida[1], NADA) == null ? 0 : 1;
            }
        }
        // Cada ruta, con un solo método.
        assertEquals(18, aceptadas);
    }

    /** Se hacen desde la web. En las mismas rutas, ver las cuentas y anular siguen. */
    @Test
    public void noSePuedeInvitarNiReinvitar() {
        String cuentas = "/v1/personal/usuarios";
        String invitacion = cuentas + "/" + ID + "/invitacion";
        assertNull(Rutas.resolver("POST", cuentas, NADA));
        assertNull(Rutas.resolver("POST", invitacion, NADA));
        assertNotNull("control", Rutas.resolver("GET", cuentas, NADA));
        assertNotNull("control", Rutas.resolver("DELETE", invitacion, NADA));
    }

    @Test
    public void rechazaLoDemas() {
        String[] prohibidas = {
            "/v1/empresas/x",
            "/v1/denuncias",
            "/v1/personal/../empresas",
            "/v1/personal/%2e%2e/empresas",
            "/v1/personal/%79o",
            "//evil.test/v1/personal/yo",
            "https://evil.test/v1/personal/yo",
            "@evil.test/v1/personal/yo",
            "\\\\evil.test\\v1\\personal\\yo",
            "/v1/personal/yo/",
            "/v1/personal/yo?x=1",
            "/v1/personal/yo#x",
            "/v1/personal/yo\n",
            "/v1/personal/yo\r\nX: 1",
            " /v1/personal/yo",
            "/v1/personal//yo",
            "/v1/personal",
            "",
            "/v1/personal/activacion",
            "/v1/personal/activacion/confirmar",
            "/v1/personal/registro",
            "/v1/personal/registro/verificacion",
            "/v1/personal/externo/proveedores",
            "/v1/personal/externo/google/inicio",
            "/v1/personal/sesiones/externa",
            "/v1/personal/auditoria",
            "/v1/personal/denuncias/" + ID + "/redaccion",
            "/v1/personal/denuncias/1",
            "/v1/personal/denuncias/" + ID + "0",
            "/v1/personal/denuncias/" + ID.toUpperCase(java.util.Locale.ROOT),
            "/v1/personal/denuncias/{id}",
        };
        for (String ruta : prohibidas) {
            for (String metodo : new String[] {"GET", "POST", "PUT", "DELETE"}) {
                assertNull(metodo + " " + ruta, Rutas.resolver(metodo, ruta, NADA));
            }
        }
        assertNull(Rutas.resolver(null, "/v1/personal/yo", NADA));
        assertNull(Rutas.resolver("GET", null, NADA));
        assertNotNull("control", Rutas.resolver("GET", "/v1/personal/yo", NADA));
    }

    @Test
    public void codificaLosParametrosYSoloLosSuyos() {
        String lista = "/v1/personal/denuncias";
        assertEquals(lista + "?cursor=a%26b%3Dc%23%2F..%0D%0A&estado=recibida",
            Rutas.resolver("GET", lista, Map.of("estado", "recibida", "cursor", "a&b=c#/..\r\n")).rutaConConsulta);
        assertNull(Rutas.resolver("GET", lista, Map.of("antes", "3")));
        assertNull(Rutas.resolver("GET", "/v1/personal/yo", Map.of("estado", "recibida")));
        assertNull(Rutas.resolver("GET", lista, Collections.singletonMap("estado", null)));
        assertEquals("/v1/personal/auditoria/recientes?antes=3",
            Rutas.resolver("GET", "/v1/personal/auditoria/recientes", Map.of("antes", "3")).rutaConConsulta);
    }
}
