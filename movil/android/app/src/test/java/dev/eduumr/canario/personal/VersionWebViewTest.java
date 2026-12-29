package dev.eduumr.canario.personal;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class VersionWebViewTest {

    private static String agente(String chrome) {
        return "Mozilla/5.0 (Linux; Android 10; X; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 "
            + chrome + " Mobile Safari/537.36";
    }

    @Test
    public void aceptaDesdeLa119() {
        assertTrue(VersionWebView.suficiente(agente("Chrome/119.0.6045.66")));
        assertTrue(VersionWebView.suficiente(agente("Chrome/143.0.7499.34")));
    }

    @Test
    public void rechazaLasAnteriores() {
        assertFalse(VersionWebView.suficiente(agente("Chrome/118.0.5993.111")));
        // El WebView del Huawei de pruebas.
        assertFalse(VersionWebView.suficiente(agente("Chrome/92.0.4515.105")));
    }

    @Test
    public void rechazaLoQueNoEntiende() {
        assertFalse(VersionWebView.suficiente(null));
        assertFalse(VersionWebView.suficiente(""));
        assertFalse(VersionWebView.suficiente(agente("HuaweiBrowser/12.1.2.326")));
        assertFalse(VersionWebView.suficiente(agente("NoChrome/143.0.7499.34")));
        assertFalse(VersionWebView.suficiente(agente("Chrome/99999.0")));
    }
}
