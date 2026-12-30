package dev.eduumr.canario.personal;

import android.content.Context;
import android.os.Bundle;
import android.os.SystemClock;
import android.view.Gravity;
import android.view.WindowManager;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.widget.TextView;
import androidx.activity.EdgeToEdge;
import androidx.activity.OnBackPressedCallback;
import androidx.webkit.WebViewFeature;
import com.getcapacitor.BridgeActivity;

public class MainActivity extends BridgeActivity {

    private final Atras atras = new Atras();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        // Antes de crear ninguna vista: sin capturas, sin grabación y sin
        // miniatura en la lista de aplicaciones recientes.
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
        // Capacitor arranca desde la ruta que haya guardada aquí, que un script
        // podría haber puesto. Se borra antes de que exista el puente, con
        // commit() y no con apply(): tiene que estar hecho al volver.
        getSharedPreferences(com.getcapacitor.plugin.WebView.WEBVIEW_PREFS_NAME, Context.MODE_PRIVATE)
            .edit().clear().commit();
        registerPlugin(WebViewCerrado.class);
        registerPlugin(SesionSegura.class);
        super.onCreate(savedInstanceState);
        EdgeToEdge.enable(this);
        // Capacitor no hace nada con "Atrás", y Android cerraría la app en
        // medio de un expediente.
        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override
            public void handleOnBackPressed() {
                atras();
            }
        });
    }

    private void atras() {
        // Sin puente (WebView antiguo) solo está el aviso: se sale.
        WebView pagina = bridge == null ? null : bridge.getWebView();
        if (pagina == null) {
            finish();
            return;
        }
        Atras.Paso paso = atras.alPulsar(SystemClock.elapsedRealtime());
        if (paso != Atras.Paso.PREGUNTAR) {
            hacer(paso, pagina);
            return;
        }
        long numero = atras.numero();
        pagina.evaluateJavascript(Atras.PREGUNTA, respuesta -> {
            if (isFinishing() || isDestroyed()) {
                return;
            }
            hacer(atras.alResponder(numero, respuesta, SystemClock.elapsedRealtime(), pagina.getUrl(),
                pagina.canGoBack()), pagina);
        });
    }

    private void hacer(Atras.Paso paso, WebView pagina) {
        if (paso == Atras.Paso.VOLVER) {
            pagina.goBack();
        } else if (paso == Atras.Paso.SALIR) {
            // finish() y no pasar a segundo plano: la sesión vive en memoria, y
            // al salir hay que volver a entrar.
            finish();
        }
    }

    /**
     * Capacitor crea aquí el puente y carga la página. La opción
     * minWebViewVersion no sirve de barrera: sin una página de error, carga la
     * app igual, y en Huawei compara la versión del paquete y no la de
     * Chromium.
     */
    @Override
    protected void load() {
        String motivo = motivoDeRechazo();
        if (motivo == null) {
            super.load();
            return;
        }
        // Sin puente: el ciclo de vida de BridgeActivity ya cuenta con que sea null.
        TextView aviso = new TextView(this);
        aviso.setText(motivo);
        aviso.setTextSize(18);
        aviso.setGravity(Gravity.CENTER);
        int margen = Math.round(24 * getResources().getDisplayMetrics().density);
        aviso.setPadding(margen, margen, margen, margen);
        setContentView(aviso);
    }

    private String motivoDeRechazo() {
        // Sin estas dos funciones, Capacitor usa addJavascriptInterface, que no
        // mira el origen ni el marco de quien llama, e inyecta su script en el HTML.
        boolean funciones = WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)
            && WebViewFeature.isFeatureSupported(WebViewFeature.DOCUMENT_START_SCRIPT);
        if (VersionWebView.suficiente(WebSettings.getDefaultUserAgent(this)) && funciones) {
            return null;
        }
        return getString(R.string.webview_antiguo);
    }
}
