package dev.eduumr.canario.personal;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * El token del dispositivo, cifrado con AES-GCM. La clave vive en el Android
 * Keystore y no se puede exportar: una copia del fichero no sirve en otro
 * móvil. noBackupFilesDir queda fuera de las copias de seguridad.
 */
final class AlmacenDispositivo implements GuardaDispositivo {

    static final String FICHERO = "dispositivo";
    static final String ALIAS = "canario_dispositivo";

    private static final String PROVEEDOR = "AndroidKeyStore";
    private static final String CIFRADO = "AES/GCM/NoPadding";
    private static final int BYTES_IV = 12;
    private static final int BITS_ETIQUETA = 128;

    // Escribe aparte y renombra: un corte a mitad deja el fichero anterior.
    private final AtomicFile fichero;

    AlmacenDispositivo(Context contexto) {
        fichero = new AtomicFile(new File(contexto.getNoBackupFilesDir(), FICHERO));
    }

    @Override
    public String leer() {
        if (!fichero.getBaseFile().exists()) {
            return null;
        }
        try {
            byte[] guardado = fichero.readFully();
            Cipher cifrador = Cipher.getInstance(CIFRADO);
            cifrador.init(Cipher.DECRYPT_MODE, clave(), new GCMParameterSpec(BITS_ETIQUETA, guardado, 0, BYTES_IV));
            byte[] claro = cifrador.doFinal(guardado, BYTES_IV, guardado.length - BYTES_IV);
            return new String(claro, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            // Alterado, o con la clave perdida: no volverá a servir. Se entra
            // sin dispositivo de confianza y la API entregará otro.
            fichero.delete();
            return null;
        }
    }

    @Override
    public boolean guardar(String token) {
        FileOutputStream salida = null;
        try {
            Cipher cifrador = Cipher.getInstance(CIFRADO);
            // El Keystore elige el IV, distinto en cada cifrado.
            cifrador.init(Cipher.ENCRYPT_MODE, clave());
            byte[] iv = cifrador.getIV();
            if (iv.length != BYTES_IV) {
                return false;
            }
            byte[] cifrado = cifrador.doFinal(token.getBytes(StandardCharsets.UTF_8));
            salida = fichero.startWrite();
            salida.write(iv);
            salida.write(cifrado);
            fichero.finishWrite(salida);
            return true;
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            fichero.failWrite(salida);
            return false;
        }
    }

    private static SecretKey clave() throws GeneralSecurityException, IOException {
        KeyStore almacen = KeyStore.getInstance(PROVEEDOR);
        almacen.load(null);
        SecretKey existente = (SecretKey) almacen.getKey(ALIAS, null);
        if (existente != null) {
            return existente;
        }
        KeyGenerator generador = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVEEDOR);
        generador.init(new KeyGenParameterSpec.Builder(ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build());
        return generador.generateKey();
    }
}
