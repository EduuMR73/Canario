package dev.eduumr.canario.personal;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Bundle;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.junit.runner.Description;
import org.junit.runner.JUnitCore;
import org.junit.runner.Request;
import org.junit.runner.manipulation.Filter;
import org.junit.runner.notification.Failure;
import org.junit.runner.notification.RunListener;

/**
 * Ejecuta DiscoTest o AtrasEnPantallaTest con JUnit a secas y da un resultado por prueba: PASA, FALLA
 * o SIN CONCLUSION. No usa Result.wasSuccessful(), que da por bueno que las
 * pruebas se omitan. El veredicto lo da movil/probar_en_emulador.py, y solo si
 * llega la línea final: si el proceso muere, no llega.
 */
public class Ejecutor extends Instrumentation {

    private static final String PASA = "PASA";
    private static final String FALLA = "FALLA";
    private static final String SIN_CONCLUSION = "SIN CONCLUSION";

    // Los nombres, como literales: una prueba que desaparezca o cambie de nombre
    // tiene que notarse.
    private static final List<String> DE_ALMACEN = Arrays.asList(
        "elBuscadorMiraEnTodosLosSitios",
        "elFicheroSoloLlevaIvCifradoYEtiqueta",
        "elTokenNoQuedaLegibleEnNingunFichero",
        "laClaveNoSePuedeSacarDelKeystore",
        "unFicheroAlteradoNoSeAceptaYSeBorra");
    private static final List<String> DE_SESION = Collections.singletonList("trasUnaSesionNoQuedaNadaEnDisco");
    private static final List<String> DE_ATRAS = Arrays.asList(
        "cierraElAvisoYNoSale",
        "conLaPaginaBloqueadaSaleQuienInsiste",
        "sinAvisoSaleDesdeEntrar");

    private static Instrumentation instrumentacion;
    private static Context app;
    private static String buscar;
    private boolean soloAtras;

    static Instrumentation instrumentacion() {
        return instrumentacion;
    }

    static Context app() {
        return app;
    }

    /** Lo que se pasa con -e buscar, o null. */
    static String buscar() {
        return buscar;
    }

    @Override
    public void onCreate(Bundle argumentos) {
        super.onCreate(argumentos);
        buscar = argumentos == null ? null : argumentos.getString("buscar");
        soloAtras = argumentos != null && "atras".equals(argumentos.getString("modo"));
        instrumentacion = this;
        start();
    }

    @Override
    public void onStart() {
        super.onStart();
        String resultado;
        try {
            waitForIdleSync();
            app = getTargetContext();
            resultado = probar();
        } catch (Throwable e) {
            // Sin su mensaje, que podría llevar un dato: basta con la clase.
            resultado = SIN_CONCLUSION + " el ejecutor falló: " + e.getClass().getName();
        }
        Bundle fin = new Bundle();
        fin.putString("RESULTADO", resultado);
        finish(Activity.RESULT_OK, fin);
    }

    private String probar() throws Exception {
        // El APK que se entrega, y no el de desarrollo.
        if (!"dev.eduumr.canario.personal.dev".equals(app.getPackageName())
            || (app.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
            return SIN_CONCLUSION + " no es el APK demo";
        }

        Map<String, String> esperado = new TreeMap<>();
        esperado.put("pasa", PASA);
        esperado.put("falla", FALLA);
        esperado.put("omitida", SIN_CONCLUSION);
        esperado.put("ignorada", SIN_CONCLUSION);
        if (!esperado.equals(ejecutar(ControlDelEjecutor.class, null))) {
            return SIN_CONCLUSION + " el control del ejecutor no da lo esperado";
        }

        List<String> deDisco = new ArrayList<>(DE_ALMACEN);
        deDisco.addAll(DE_SESION);
        if (!sonLasDe(DiscoTest.class, deDisco) || !sonLasDe(AtrasEnPantallaTest.class, DE_ATRAS)) {
            return FALLA + " las pruebas no son las de la lista";
        }

        List<String> elegidas = soloAtras ? DE_ATRAS : buscar == null ? DE_ALMACEN : DE_SESION;
        Map<String, String> resultados = ejecutar(soloAtras ? AtrasEnPantallaTest.class : DiscoTest.class, elegidas);
        for (Map.Entry<String, String> uno : resultados.entrySet()) {
            informar(uno.getValue() + " " + uno.getKey());
        }
        if (resultados.containsValue(FALLA)) {
            return FALLA;
        }
        boolean completas = resultados.keySet().equals(new java.util.TreeSet<>(elegidas));
        return completas && !resultados.containsValue(SIN_CONCLUSION) ? PASA : SIN_CONCLUSION;
    }

    private static boolean sonLasDe(Class<?> clase, List<String> esperadas) {
        List<String> todas = new ArrayList<>(esperadas);
        List<String> hay = new ArrayList<>();
        for (Description prueba : Request.aClass(clase).getRunner().getDescription().getChildren()) {
            hay.add(prueba.getMethodName());
        }
        Collections.sort(todas);
        Collections.sort(hay);
        return todas.equals(hay);
    }

    /** Las pruebas de la clase, o solo las elegidas, con su resultado. */
    private Map<String, String> ejecutar(Class<?> clase, List<String> elegidas) {
        Map<String, String> resultados = new TreeMap<>();
        boolean esControl = clase == ControlDelEjecutor.class;
        JUnitCore junit = new JUnitCore();
        junit.addListener(new RunListener() {
            @Override
            public void testStarted(Description prueba) {
                // Hasta que termine, no hay conclusión.
                resultados.put(nombre(prueba), SIN_CONCLUSION + " a medias");
            }

            @Override
            public void testFailure(Failure fallo) {
                resultados.put(nombre(fallo.getDescription()), FALLA);
                if (!esControl) {
                    informar("detalle " + nombre(fallo.getDescription()) + ": " + fallo.getException());
                }
            }

            @Override
            public void testAssumptionFailure(Failure omitida) {
                resultados.put(nombre(omitida.getDescription()), SIN_CONCLUSION);
            }

            @Override
            public void testIgnored(Description prueba) {
                resultados.put(nombre(prueba), SIN_CONCLUSION);
            }

            @Override
            public void testFinished(Description prueba) {
                resultados.replace(nombre(prueba), SIN_CONCLUSION + " a medias", PASA);
            }
        });
        Request peticion = Request.aClass(clase);
        if (elegidas != null) {
            peticion = peticion.filterWith(new Filter() {
                @Override
                public boolean shouldRun(Description prueba) {
                    return !prueba.isTest() || elegidas.contains(prueba.getMethodName());
                }

                @Override
                public String describe() {
                    return "las elegidas";
                }
            });
        }
        junit.run(peticion);
        return resultados;
    }

    /** Un fallo de la clase entera no tiene método: sale con el nombre de la clase. */
    private static String nombre(Description prueba) {
        return prueba.getMethodName() == null ? prueba.getDisplayName() : prueba.getMethodName();
    }

    private void informar(String linea) {
        Bundle estado = new Bundle();
        estado.putString("canario", linea);
        sendStatus(0, estado);
    }
}
