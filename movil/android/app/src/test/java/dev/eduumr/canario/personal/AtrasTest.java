package dev.eduumr.canario.personal;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class AtrasTest {

    @Test
    public void vuelveDesdeLasPantallasInteriores() {
        assertTrue(Atras.vuelve("https://localhost/denuncias", true));
        assertTrue(Atras.vuelve("https://localhost/denuncias/1bf7266b-534b-4832-956e-e7010547ff2a", true));
        assertTrue(Atras.vuelve("https://localhost/cuenta/contrasena", true));
    }

    @Test
    public void saleDesdeEntrarAunqueHayaHistorial() {
        // Tras cerrar la sesión, el historial aún tiene sus páginas.
        assertFalse(Atras.vuelve("https://localhost/entrar", true));
        assertFalse(Atras.vuelve("https://localhost/entrar?externo=cancelado", true));
    }

    @Test
    public void saleDesdeInicioAunqueHayaHistorial() {
        assertFalse(Atras.vuelve("https://localhost/inicio", true));
        assertFalse(Atras.vuelve("https://localhost/", true));
    }

    @Test
    public void saleDesdeNoDisponibleAunqueHayaHistorial() {
        assertFalse(Atras.vuelve("https://localhost/no-disponible", true));
    }

    @Test
    public void conElAvisoCerradoNoNavegaNiSale() {
        assertEquals(Atras.Paso.NADA, responde("\"cerrado\"", 100, "https://localhost/denuncias"));
        assertEquals(Atras.Paso.NADA, responde("\"cerrado\"", 100, "https://localhost/inicio"));
    }

    @Test
    public void sinAvisoDecideLaPantalla() {
        assertEquals(Atras.Paso.VOLVER, responde("\"nada\"", 100, "https://localhost/denuncias"));
        assertEquals(Atras.Paso.SALIR, responde("\"nada\"", 100, "https://localhost/inicio"));
        assertEquals(Atras.Paso.SALIR, responde("\"nada\"", 100, "https://localhost/no-disponible"));
    }

    @Test
    public void unaRespuestaTardiaNoNavegaNiSale() {
        assertEquals(Atras.Paso.VOLVER, responde("\"nada\"", 1999, "https://localhost/denuncias"));
        assertEquals(Atras.Paso.NADA, responde("\"nada\"", 2000, "https://localhost/denuncias"));
        assertEquals(Atras.Paso.NADA, responde("\"nada\"", 2000, "https://localhost/inicio"));
    }

    @Test
    public void conUnaPreguntaPendienteSoloSaleQuienInsisteALosDosSegundos() {
        Atras atras = new Atras();
        assertEquals(Atras.Paso.PREGUNTAR, atras.alPulsar(5000));
        assertEquals(Atras.Paso.NADA, atras.alPulsar(5001));
        assertEquals(Atras.Paso.NADA, atras.alPulsar(6999));
        assertEquals(Atras.Paso.SALIR, atras.alPulsar(7000));
    }

    @Test
    public void unaRespuestaTardiaDejaPreguntarOtraVez() {
        Atras atras = new Atras();
        atras.alPulsar(0);
        atras.alResponder(1, "\"nada\"", 9000, "https://localhost/denuncias", true);
        assertEquals(Atras.Paso.PREGUNTAR, atras.alPulsar(9001));
    }

    @Test
    public void unaRespuestaDeOtraPreguntaNoCuenta() {
        Atras atras = new Atras();
        atras.alPulsar(0);
        atras.alResponder(1, "\"cerrado\"", 10, "https://localhost/denuncias", true);
        // Sin ninguna pendiente.
        assertEquals(Atras.Paso.NADA, atras.alResponder(1, "\"nada\"", 20, "https://localhost/denuncias", true));
        // Con la segunda pendiente, la primera repetida; y el control, la segunda.
        assertEquals(Atras.Paso.PREGUNTAR, atras.alPulsar(30));
        assertEquals(Atras.Paso.NADA, atras.alResponder(1, "\"nada\"", 40, "https://localhost/denuncias", true));
        assertEquals(Atras.Paso.VOLVER, atras.alResponder(2, "\"nada\"", 50, "https://localhost/denuncias", true));
    }

    @Test
    public void loQueNoEntiendeNoNavegaYALaSegundaSale() {
        for (String rara : new String[] {null, "null", "\"abierto\"", "nada", "cerrado", "true", ""}) {
            Atras atras = new Atras();
            atras.alPulsar(0);
            assertEquals(Atras.Paso.NADA, atras.alResponder(1, rara, 10, "https://localhost/denuncias", true));
            atras.alPulsar(20);
            assertEquals(Atras.Paso.SALIR, atras.alResponder(2, rara, 30, "https://localhost/denuncias", true));
        }
    }

    @Test
    public void unaRespuestaBuenaOlvidaElFalloAnterior() {
        Atras atras = new Atras();
        atras.alPulsar(0);
        atras.alResponder(1, "null", 10, "https://localhost/denuncias", true);
        atras.alPulsar(20);
        atras.alResponder(2, "\"cerrado\"", 30, "https://localhost/denuncias", true);
        atras.alPulsar(40);
        assertEquals(Atras.Paso.NADA, atras.alResponder(3, "null", 50, "https://localhost/denuncias", true));
    }

    /** La primera pulsación, en 0, y su respuesta en el milisegundo que se diga. */
    private static Atras.Paso responde(String respuesta, long cuando, String url) {
        Atras atras = new Atras();
        assertEquals(Atras.Paso.PREGUNTAR, atras.alPulsar(0));
        return atras.alResponder(1, respuesta, cuando, url, true);
    }

    @Test
    public void saleSinHistorial() {
        assertFalse(Atras.vuelve("https://localhost/denuncias", false));
    }

    @Test
    public void saleSiNoEntiendeLaDireccion() {
        assertFalse(Atras.vuelve(null, true));
        assertFalse(Atras.vuelve("", true));
        assertFalse(Atras.vuelve("about:blank", true));
        assertFalse(Atras.vuelve("https://localhost/con espacio", true));
    }
}
