package dev.eduumr.canario.personal;

import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

import org.junit.Ignore;
import org.junit.Test;

/** Un caso de cada resultado. Si Ejecutor no los distingue, lo demás no vale. */
public class ControlDelEjecutor {

    @Test
    public void pasa() {
        assertTrue(true);
    }

    @Test
    public void falla() {
        assertTrue("fallo a propósito", false);
    }

    @Test
    public void omitida() {
        assumeTrue(false);
    }

    @Test
    @Ignore("a propósito")
    public void ignorada() {}
}
