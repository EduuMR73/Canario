package dev.eduumr.canario.personal;

/** Dónde se guarda el token del dispositivo de confianza, lo único que va a disco. */
interface GuardaDispositivo {

    /** null si no hay ninguno o si el guardado no se puede leer. */
    String leer();

    /** false si no se ha podido guardar. */
    boolean guardar(String token);
}
