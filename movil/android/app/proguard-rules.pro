# Add project specific ProGuard rules here.
# You can control the set of applied configuration files using the
# proguardFiles setting in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# If your project uses WebView with JS, uncomment the following
# and specify the fully qualified class name to the JavaScript interface
# class:
#-keepclassmembers class fqcn.of.javascript.interface.for.webview {
#   public *;
#}

# Uncomment this to preserve the line number information for
# debugging stack traces.
#-keepattributes SourceFile,LineNumberTable

# If you keep the line number information, uncomment this to
# hide the original source file name.
#-renamesourcefileattribute SourceFile

# R8 la fusiona con otra clase, y DiscoTest la llama desde el APK de prueba. Va
# aquí, para demo y para release, porque demo tiene que ser igual que release.
# Solo deja a la vista el nombre: lo que protege el token es la clave del
# Keystore.
-keep class dev.eduumr.canario.personal.AlmacenDispositivo {
    <init>(android.content.Context);
    java.lang.String leer();
    boolean guardar(java.lang.String);
}
