package dev.eduumr.canario.personal;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** La versión de Chromium del WebView, leída de su user agent. */
final class VersionWebView {

    /**
     * Angular 22 admite los navegadores de la Baseline "widely available" del 7
     * de mayo de 2026, que son 30 meses: Chrome 119, del 31 de octubre de 2023.
     */
    static final int MINIMA = 119;

    private static final Pattern CHROME = Pattern.compile("(?:^| )Chrome/(\\d{1,4})\\.");

    private VersionWebView() {}

    /** Falla cerrado: sin user agent, o con uno que no se entiende, no es suficiente. */
    static boolean suficiente(String userAgent) {
        if (userAgent == null) {
            return false;
        }
        Matcher version = CHROME.matcher(userAgent);
        return version.find() && Integer.parseInt(version.group(1)) >= MINIMA;
    }
}
