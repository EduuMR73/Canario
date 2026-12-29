import { InjectionToken } from '@angular/core';

// true solo en la app Android (main-app.ts). La app no ofrece el registro ni
// el acceso con Google: el código nativo rechaza sus rutas
// (movil/android, Rutas.java). Va en su propio fichero para que las páginas
// pregunten por ella sin llevarse a la web el código de la app.
export const EN_APP = new InjectionToken<boolean>('EN_APP', {
  providedIn: 'root',
  factory: () => false,
});
