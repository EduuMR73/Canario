package dev.eduumr.canario.personal;

import android.net.Uri;
import com.getcapacitor.Plugin;
import com.getcapacitor.annotation.CapacitorPlugin;

/**
 * Ocupa el nombre del plugin WebView de Capacitor, que se registra siempre y no
 * se puede desactivar por configuración. El de fábrica deja que un script
 * cambie la carpeta desde la que se carga la app y que el cambio sobreviva al
 * reinicio. Este no tiene métodos: el último registrado con un nombre sustituye
 * al anterior (Bridge.java, registerAllPlugins).
 */
@CapacitorPlugin(name = "WebView")
public class WebViewCerrado extends Plugin {

    /**
     * Sin esto, Capacitor abre lo externo en el navegador del sistema y un
     * script podría sacar datos en la URL. null deja seguir a Capacitor; true
     * corta la navegación. Nunca false: la abriría dentro de la app.
     */
    @Override
    public Boolean shouldOverrideLoad(Uri url) {
        boolean propia = "https".equals(url.getScheme()) && "localhost".equals(url.getAuthority());
        return propia ? null : Boolean.TRUE;
    }
}
