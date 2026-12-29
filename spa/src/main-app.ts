import { bootstrapApplication } from '@angular/platform-browser';
import { appConfig } from './app/app.config';
import { App } from './app/app';

// Arranque de la app Android (movil/). La web arranca por main.ts, que además
// saca de la URL el token de los enlaces de correo: en la app esos enlaces no
// abren nada, porque no hay deep links, así que aquí no se lee la URL.
bootstrapApplication(App, appConfig)
  .catch((err) => console.error(err));
