import { HttpBackend } from '@angular/common/http';
import { mergeApplicationConfig } from '@angular/core';
import { bootstrapApplication } from '@angular/platform-browser';
import { appConfig } from './app/app.config';
import { App } from './app/app';
import { BackendNativo } from './app/movil/backend-nativo';
import { EN_APP } from './app/movil/plataforma';

// Arranque de la app Android (movil/). La web arranca por main.ts, que además
// saca de la URL el token de los enlaces de correo: en la app esos enlaces no
// abren nada, porque no hay deep links, así que aquí no se lee la URL.
// Lo único distinto es por dónde salen las peticiones y lo que no se ofrece.
const configuracion = mergeApplicationConfig(appConfig, {
  providers: [
    { provide: HttpBackend, useClass: BackendNativo },
    { provide: EN_APP, useValue: true },
  ],
});

bootstrapApplication(App, configuracion)
  .catch((err) => console.error(err));
