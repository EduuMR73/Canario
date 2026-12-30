package dev.eduumr.canario.personal;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CountDownLatch;

/**
 * Un servidor HTTP mínimo que responde lo que se le prepara y apunta lo que
 * recibe. Con sockets y no con una biblioteca para poder cortar la conexión y
 * contar cada una.
 */
final class ServidorDePrueba implements AutoCloseable {

    static final class Recibida {
        String linea;
        final Map<String, String> cabeceras = new TreeMap<>();
        String cuerpo;
    }

    /** Lee la petición y cierra sin responder. */
    static final String CORTAR = null;

    private final ServerSocket escucha = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
    private final Deque<String[]> respuestas = new ArrayDeque<>();
    private final List<Recibida> recibidas = Collections.synchronizedList(new ArrayList<>());
    private volatile CountDownLatch permiso = new CountDownLatch(0);

    ServidorDePrueba() throws IOException {
        Thread hilo = new Thread(this::atender);
        hilo.setDaemon(true);
        hilo.start();
    }

    String origen() {
        return "http://127.0.0.1:" + escucha.getLocalPort();
    }

    /** estado: "201 Created". cabeceras: líneas completas. Sin nada preparado, 200 con {}. */
    ServidorDePrueba responder(String estado, String cuerpo, String... cabeceras) {
        synchronized (respuestas) {
            respuestas.add(new String[] {estado, cuerpo, String.join("\r\n", cabeceras)});
        }
        return this;
    }

    /** Desde ahora recibe, pero no responde hasta que se le deje. */
    void retener(CountDownLatch hasta) {
        permiso = hasta;
    }

    List<String> lineas() {
        List<String> lineas = new ArrayList<>();
        synchronized (recibidas) {
            for (Recibida recibida : recibidas) {
                lineas.add(recibida.linea);
            }
        }
        return lineas;
    }

    int conexiones() {
        return recibidas.size();
    }

    Recibida ultima() {
        return recibidas.get(recibidas.size() - 1);
    }

    private void atender() {
        while (!escucha.isClosed()) {
            try (Socket conexion = escucha.accept()) {
                conexion.setSoTimeout(5000);
                Recibida recibida = new Recibida();
                // Antes de leer: una conexión sin petición también cuenta.
                recibidas.add(recibida);
                leer(conexion.getInputStream(), recibida);
                permiso.await();
                String[] respuesta;
                synchronized (respuestas) {
                    respuesta = respuestas.isEmpty() ? new String[] {"200 OK", "{}", ""} : respuestas.remove();
                }
                if (respuesta[0] != CORTAR) {
                    byte[] cuerpo = respuesta[1].getBytes(StandardCharsets.UTF_8);
                    String cabecera = "HTTP/1.1 " + respuesta[0] + "\r\nConnection: close\r\n"
                        + (respuesta[2].isEmpty() ? "" : respuesta[2] + "\r\n")
                        + (respuesta[0].startsWith("204") ? "" : "Content-Length: " + cuerpo.length + "\r\n") + "\r\n";
                    conexion.getOutputStream().write(cabecera.getBytes(StandardCharsets.US_ASCII));
                    conexion.getOutputStream().write(cuerpo);
                    conexion.getOutputStream().flush();
                }
            } catch (InterruptedException e) {
                return;
            } catch (IOException e) {
                // El cliente se ha ido o la prueba ha terminado: lo recibido ya está apuntado.
            }
        }
    }

    private static void leer(InputStream entrada, Recibida recibida) throws IOException {
        ByteArrayOutputStream cabecera = new ByteArrayOutputStream();
        while (!cabecera.toString("ISO-8859-1").endsWith("\r\n\r\n")) {
            int octeto = entrada.read();
            if (octeto == -1) {
                throw new IOException("petición incompleta");
            }
            cabecera.write(octeto);
        }
        String[] lineas = cabecera.toString("ISO-8859-1").split("\r\n");
        recibida.linea = lineas[0];
        for (int i = 1; i < lineas.length; i++) {
            String[] partes = lineas[i].split(": ", 2);
            recibida.cabeceras.put(partes[0].toLowerCase(Locale.ROOT), partes[1]);
        }
        byte[] cuerpo = new byte[Integer.parseInt(recibida.cabeceras.getOrDefault("content-length", "0"))];
        for (int leido = 0; leido < cuerpo.length;) {
            int n = entrada.read(cuerpo, leido, cuerpo.length - leido);
            if (n == -1) {
                throw new IOException("cuerpo incompleto");
            }
            leido += n;
        }
        recibida.cuerpo = new String(cuerpo, StandardCharsets.UTF_8);
    }

    @Override
    public void close() throws IOException {
        escucha.close();
    }
}
