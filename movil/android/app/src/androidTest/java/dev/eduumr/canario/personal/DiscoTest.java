package dev.eduumr.canario.personal;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

import android.content.Context;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.Key;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.regex.Pattern;
import javax.crypto.spec.SecretKeySpec;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

/**
 * Lo que la app deja en el disco del móvil, mirado desde dentro de su propio
 * proceso: es la única forma de leer sus ficheros sin que sea depurable.
 *
 * Se lanza con movil/probar_en_emulador.py y no con connectedAndroidTest, que
 * al terminar desinstala la app y borra lo que hay que mirar.
 *
 * Lo que este buscador no ve: datos comprimidos, base64 dentro de un bloque
 * mayor, JSON con escapes Unicode y tokens que no se conocen, en UTF-16.
 * El registro del sistema, el teclado, el autorrelleno y el portapapeles quedan
 * fuera de esta prueba.
 *
 * Si el proceso muere a mitad de una prueba, el token del dispositivo se pierde
 * y habrá que entrar otra vez como la primera: no expone nada.
 */
public class DiscoTest {

    private static final String TOKEN = "centinela@del-disco-0123456789";
    // El de acceso es un JWT. El de renovación es el identificador de la
    // empresa, un punto y 43 caracteres (app/personal.py, token_compuesto).
    private static final Pattern FORMA_DE_TOKEN = Pattern.compile(
        "eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}|[0-9a-f]{32}\\.[A-Za-z0-9_-]{43}");
    // El del dispositivo son los 43 caracteres sueltos (app/cripto.py,
    // generar_token): una forma demasiado común para buscarla, así que se busca
    // el token exacto.
    private static final Pattern FORMA_DE_DISPOSITIVO = Pattern.compile("[A-Za-z0-9_-]{43}");

    private final Context app = Ejecutor.app();
    private final AlmacenDispositivo almacen = new AlmacenDispositivo(app);
    // Los nombres, como literales: si cambian en la app, esto tiene que fallar.
    private final File fichero = new File(app.getNoBackupFilesDir(), "dispositivo");
    private final File plantado = new File(app.getCacheDir(), "control-del-disco");
    private byte[] anterior;

    /** El token de una sesión de verdad se aparta y se devuelve al terminar. */
    @Before
    public void apartar() throws IOException {
        // Por si una ejecución anterior se cortó.
        Files.deleteIfExists(plantado.toPath());
        anterior = fichero.exists() ? Files.readAllBytes(fichero.toPath()) : null;
    }

    @After
    public void devolver() throws IOException {
        Files.deleteIfExists(plantado.toPath());
        if (anterior == null) {
            Files.deleteIfExists(fichero.toPath());
        } else {
            Files.write(fichero.toPath(), anterior);
        }
    }

    @Test
    public void elTokenNoQuedaLegibleEnNingunFichero() throws IOException {
        assertTrue(almacen.guardar(TOKEN));
        assertEquals(TOKEN, almacen.leer());
        assertEquals(Collections.emptyList(), ficherosCon(TOKEN));
        // Control: en claro, el mismo buscador lo encuentra en todas las formas.
        for (byte[] forma : formas(TOKEN)) {
            Files.write(plantado.toPath(), forma);
            assertEquals(Collections.singletonList(plantado), ficherosCon(TOKEN));
        }
    }

    /** Control de los sitios: lo que se deje en cualquiera de ellos aparece. */
    @Test
    @SuppressWarnings("deprecation")
    public void elBuscadorMiraEnTodosLosSitios() throws IOException {
        Context previo = app.createDeviceProtectedStorageContext();
        List<File> carpetas = new ArrayList<>(Arrays.asList(app.getFilesDir(), app.getNoBackupFilesDir(),
            app.getCacheDir(), app.getCodeCacheDir(), previo.getFilesDir()));
        File delWebView = new File(app.getDataDir(), "app_webview");
        if (delWebView.exists()) {
            carpetas.add(delWebView);
        }
        for (File[] grupo : Arrays.asList(app.getExternalFilesDirs(null), app.getExternalCacheDirs(),
                app.getExternalMediaDirs(), app.getObbDirs())) {
            carpetas.addAll(montadas(grupo));
        }
        for (File carpeta : carpetas) {
            File control = new File(carpeta, "control-del-disco-sitio");
            try {
                Files.write(control.toPath(), TOKEN.getBytes(StandardCharsets.UTF_8));
                assertEquals(Collections.singletonList(control), ficherosCon(TOKEN));
            } finally {
                Files.deleteIfExists(control.toPath());
            }
        }
        assertEquals(Collections.emptyList(), ficherosCon(TOKEN));
    }

    @Test
    public void elFicheroSoloLlevaIvCifradoYEtiqueta() throws IOException {
        assertTrue(almacen.guardar(TOKEN));
        byte[] primero = Files.readAllBytes(fichero.toPath());
        assertEquals(12 + 30 + 16, primero.length);
        // Mismo token, otro IV: dos copias del fichero no dicen si es el mismo.
        assertTrue(almacen.guardar(TOKEN));
        byte[] segundo = Files.readAllBytes(fichero.toPath());
        assertFalse(Arrays.equals(Arrays.copyOf(primero, 12), Arrays.copyOf(segundo, 12)));
        assertFalse(Arrays.equals(primero, segundo));
    }

    @Test
    public void unFicheroAlteradoNoSeAceptaYSeBorra() throws IOException {
        assertTrue(almacen.guardar(TOKEN));
        byte[] datos = Files.readAllBytes(fichero.toPath());
        // Control: sin tocar, se lee.
        assertEquals(TOKEN, almacen.leer());
        datos[datos.length - 1] ^= 1;
        Files.write(fichero.toPath(), datos);
        assertNull(almacen.leer());
        assertFalse(fichero.exists());
    }

    @Test
    public void laClaveNoSePuedeSacarDelKeystore() throws Exception {
        assertTrue(almacen.guardar(TOKEN));
        KeyStore keystore = KeyStore.getInstance("AndroidKeyStore");
        keystore.load(null);
        Key clave = keystore.getKey("canario_dispositivo", null);
        assertNotNull(clave);
        assertNull(clave.getEncoded());
        // Control: una clave que no vive en el Keystore sí se deja sacar.
        assertNotNull(new SecretKeySpec(new byte[32], "AES").getEncoded());
    }

    /**
     * Después de una sesión de verdad: ningún token ni los datos que se pasen
     * con -e buscar "uno,otro". Sin ese argumento se omite, para que no parezca
     * que se ha mirado. Solo datos inventados: quedan en la línea de órdenes.
     */
    @Test
    public void trasUnaSesionNoQuedaNadaEnDisco() throws IOException {
        String buscar = Ejecutor.buscar();
        assumeTrue("falta -e buscar", buscar != null);
        // Que hubo sesión: está el token que entregó la API, no el de estas
        // pruebas, y el WebView ha escrito en su carpeta.
        String dispositivo = almacen.leer();
        assertNotNull("no ha habido sesión: falta el token del dispositivo", dispositivo);
        assertNotEquals("queda el token de otra prueba: hay que entrar otra vez", TOKEN, dispositivo);
        assertTrue("el token del dispositivo no tiene la forma esperada",
            FORMA_DE_DISPOSITIVO.matcher(dispositivo).matches());
        List<File> delWebView = new ArrayList<>();
        recorrer(new File(app.getDataDir(), "app_webview"), delWebView);
        assertFalse("el WebView no ha escrito nada", delWebView.isEmpty());

        // Con -1, una coma suelta da datos vacíos, que fallan por la longitud.
        String[] datos = buscar.split(",", -1);
        for (int i = 0; i < datos.length; i++) {
            // Por su posición: el dato no sale en los mensajes.
            String cual = "dato " + (i + 1);
            assertTrue(cual + " demasiado corto", datos[i].length() >= 8);
            assertEquals(cual, Collections.emptyList(), ficherosCon(datos[i]));
            Files.write(plantado.toPath(), datos[i].getBytes(StandardCharsets.UTF_8));
            assertEquals(cual + ", control", Collections.singletonList(plantado), ficherosCon(datos[i]));
            Files.delete(plantado.toPath());
        }
        // El token de verdad se busca, pero no se planta: escribirlo en claro
        // sería justo lo que no debe pasar. El control de este buscador, con otro
        // texto, está en elTokenNoQuedaLegibleEnNingunFichero.
        assertTrue("el token del dispositivo está legible", ficherosCon(dispositivo).isEmpty());

        assertEquals(Collections.emptyList(), ficherosConTokens());
        for (String falso : Arrays.asList("eyJ" + repetido("a", 20) + "." + repetido("b", 20),
                repetido("0", 32) + "." + repetido("c", 43))) {
            Files.write(plantado.toPath(), falso.getBytes(StandardCharsets.UTF_8));
            assertEquals("control", Collections.singletonList(plantado), ficherosConTokens());
        }
    }

    private static String repetido(String texto, int veces) {
        return String.join("", Collections.nCopies(veces, texto));
    }

    private static List<byte[]> formas(String texto) {
        byte[] utf8 = texto.getBytes(StandardCharsets.UTF_8);
        return Arrays.asList(utf8, texto.getBytes(StandardCharsets.UTF_16LE),
            texto.getBytes(StandardCharsets.ISO_8859_1),
            texto.replace("@", "%40").getBytes(StandardCharsets.UTF_8), Base64.getEncoder().encode(utf8));
    }

    private List<File> ficherosCon(String texto) throws IOException {
        List<File> encontrados = new ArrayList<>();
        for (File candidato : ficheros()) {
            String contenido = enBruto(Files.readAllBytes(candidato.toPath()));
            for (byte[] forma : formas(texto)) {
                if (contenido.contains(enBruto(forma))) {
                    encontrados.add(candidato);
                    break;
                }
            }
        }
        return encontrados;
    }

    private List<File> ficherosConTokens() throws IOException {
        List<File> encontrados = new ArrayList<>();
        for (File candidato : ficheros()) {
            if (FORMA_DE_TOKEN.matcher(enBruto(Files.readAllBytes(candidato.toPath()))).find()) {
                encontrados.add(candidato);
            }
        }
        return encontrados;
    }

    /** Un carácter por byte: sirve para buscar en ficheros binarios. */
    private static String enBruto(byte[] datos) {
        return new String(datos, StandardCharsets.ISO_8859_1);
    }

    /** Todo lo que la app puede escribir: sus datos, los de antes del desbloqueo y los externos. */
    @SuppressWarnings("deprecation")
    private List<File> ficheros() {
        List<File> todos = new ArrayList<>();
        recorrer(app.getDataDir(), todos);
        recorrer(app.createDeviceProtectedStorageContext().getDataDir(), todos);
        // La madre de files es Android/data/<paquete>: ahí está también cache.
        List<File> deDatos = montadas(app.getExternalFilesDirs(null));
        assertFalse("no hay almacenamiento externo que mirar", deDatos.isEmpty());
        for (File carpeta : deDatos) {
            recorrer(carpeta.getParentFile(), todos);
        }
        for (File[] grupo : Arrays.asList(app.getExternalMediaDirs(), app.getObbDirs())) {
            for (File carpeta : montadas(grupo)) {
                recorrer(carpeta, todos);
            }
        }
        return todos;
    }

    /** Sin los null, que son volúmenes sin montar: la app tampoco puede escribir en ellos. */
    private static List<File> montadas(File[] carpetas) {
        List<File> hay = new ArrayList<>();
        for (File carpeta : carpetas) {
            if (carpeta != null) {
                hay.add(carpeta);
            }
        }
        return hay;
    }

    private static void recorrer(File carpeta, List<File> todos) {
        File[] hijos = carpeta.listFiles();
        // Una carpeta que no se puede leer es algo sin mirar, no algo vacío.
        assertNotNull("no se puede leer " + carpeta, hijos);
        for (File hijo : hijos) {
            if (hijo.isDirectory()) {
                recorrer(hijo, todos);
            } else {
                assertTrue("ni fichero ni carpeta: " + hijo, hijo.isFile());
                todos.add(hijo);
            }
        }
    }
}
