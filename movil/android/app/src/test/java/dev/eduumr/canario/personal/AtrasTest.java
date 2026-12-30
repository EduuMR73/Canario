package dev.eduumr.canario.personal;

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
