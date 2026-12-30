package dev.eduumr.canario.personal;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Intent;
import android.os.SystemClock;
import android.view.KeyEvent;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.WebView;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

/**
 * "Atrás" en la app de verdad, con su CSP y su WebView, en la pantalla de
 * entrada: no hace falta iniciar sesión. El aviso es un dialog cualquiera
 * abierto con showModal(), como el de la caducidad de la sesión.
 *
 * Si la pantalla no carga o el aviso no se abre, no hay nada que probar: la
 * prueba queda SIN CONCLUSION.
 */
public class AtrasEnPantallaTest {

    private final Instrumentation instrumentacion = Ejecutor.instrumentacion();
    private Activity pantalla;
    private WebView pagina;

    @Before
    public void abrir() throws Exception {
        // Por su nombre y no por su clase: R8 no la conserva para las pruebas.
        Intent intent = new Intent(Intent.ACTION_MAIN)
            .setClassName(Ejecutor.app(), "dev.eduumr.canario.personal.MainActivity")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        pantalla = instrumentacion.startActivitySync(intent);
        instrumentacion.runOnMainSync(() -> pagina = buscar(pantalla.getWindow().getDecorView()));
        assumeTrue("no hay WebView", pagina != null);
        // Más que el bucle de la página bloqueada: las dos comparten proceso.
        long limite = SystemClock.elapsedRealtime() + 20000;
        String titulo = null;
        while (!"\"Entrar\"".equals(titulo) && SystemClock.elapsedRealtime() < limite) {
            SystemClock.sleep(200);
            titulo = evaluar("(document.querySelector('h1') || {}).textContent", 1000);
        }
        assumeTrue("no carga la pantalla de entrada", "\"Entrar\"".equals(titulo));
    }

    @After
    public void cerrar() {
        if (pantalla != null) {
            instrumentacion.runOnMainSync(pantalla::finish);
            espera(pantalla::isDestroyed, 5000);
        }
    }

    @Test
    public void cierraElAvisoYNoSale() throws Exception {
        String abierto = evaluar("(function () { var d = document.createElement('dialog'); d.id = 'aviso-de-prueba';"
            + " document.body.appendChild(d); d.showModal(); return d.matches(':modal'); })()", 5000);
        assumeTrue("el aviso no se abre", "true".equals(abierto));
        atras();
        SystemClock.sleep(1500);
        assertFalse("ha salido de la app", pantalla.isFinishing());
        assertEquals("false", evaluar("document.getElementById('aviso-de-prueba').open", 5000));
        // Control: sin aviso, la misma tecla sí sale.
        atras();
        assertTrue("sin aviso no sale", espera(pantalla::isFinishing, 1500));
    }

    @Test
    public void sinAvisoSaleDesdeEntrar() {
        atras();
        assertTrue(espera(pantalla::isFinishing, 1500));
    }

    @Test
    public void conLaPaginaBloqueadaSaleQuienInsiste() throws Exception {
        evaluar("setTimeout(function () { var fin = Date.now() + 10000; while (Date.now() < fin) { } }, 0)", 5000);
        // Control: la página está bloqueada de verdad.
        assumeTrue("la página responde", evaluar("1", 700) == null);
        atras();
        SystemClock.sleep(2500);
        assertFalse("sale sola", pantalla.isFinishing());
        atras();
        assertTrue("no deja salir", espera(pantalla::isFinishing, 1500));
    }

    /** La tecla, por el sistema: el mismo camino que el botón. */
    private void atras() {
        instrumentacion.sendKeyDownUpSync(KeyEvent.KEYCODE_BACK);
    }

    /** El resultado en JSON, o null si la página no contesta a tiempo. */
    private String evaluar(String script, long plazo) throws InterruptedException {
        AtomicReference<String> resultado = new AtomicReference<>();
        CountDownLatch hecho = new CountDownLatch(1);
        instrumentacion.runOnMainSync(() -> pagina.evaluateJavascript(script, valor -> {
            resultado.set(valor);
            hecho.countDown();
        }));
        return hecho.await(plazo, TimeUnit.MILLISECONDS) ? resultado.get() : null;
    }

    private static boolean espera(BooleanSupplier condicion, long plazo) {
        long limite = SystemClock.elapsedRealtime() + plazo;
        while (!condicion.getAsBoolean()) {
            if (SystemClock.elapsedRealtime() >= limite) {
                return false;
            }
            SystemClock.sleep(50);
        }
        return true;
    }

    private static WebView buscar(View vista) {
        if (vista instanceof WebView) {
            return (WebView) vista;
        }
        if (vista instanceof ViewGroup) {
            ViewGroup grupo = (ViewGroup) vista;
            for (int i = 0; i < grupo.getChildCount(); i++) {
                WebView dentro = buscar(grupo.getChildAt(i));
                if (dentro != null) {
                    return dentro;
                }
            }
        }
        return null;
    }
}
