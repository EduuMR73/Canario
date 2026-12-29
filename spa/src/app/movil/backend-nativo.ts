import {
  HttpBackend, HttpErrorResponse, HttpEvent, HttpEventType, HttpHeaders, HttpRequest, HttpResponse,
} from '@angular/common/http';
import { Injectable, InjectionToken, inject } from '@angular/core';
import { Observable } from 'rxjs';

// En la app, HttpClient no usa fetch: cada petición va al plugin
// SesionSegura (movil/android), que decide si está permitida, le pone los
// tokens y los quita de la respuesta. Por aquí no pasa ninguno, y la CSP de la
// app (index-app.html, connect-src 'none') cierra cualquier otra salida.
// El resto de la SPA no nota la diferencia: mismos estados, mismas cabeceras y
// mismos errores que en el navegador.

// La respuesta del plugin (SesionSegura.java, aJs). Lo que falta no viene.
interface RespuestaNativa {
  estado: number;
  cuerpo?: string;
  autenticacion?: string;
  reintentar_tras?: string;
}

export interface Puente {
  nativePromise(plugin: string, metodo: string, opciones: Record<string, unknown>): Promise<unknown>;
}

// Lo inyecta Capacitor antes de cargar la página. Se usa directamente, sin la
// biblioteca @capacitor/core: una dependencia menos en la SPA.
export const PUENTE = new InjectionToken<Puente>('PUENTE', {
  providedIn: 'root',
  factory: () => {
    const puente = (globalThis as { Capacitor?: Puente }).Capacitor;
    if (puente === undefined) {
      throw new Error('la app se ha cargado sin el puente de Capacitor');
    }
    return puente;
  },
});

function esRespuesta(valor: unknown): valor is RespuestaNativa {
  return typeof valor === 'object' && valor !== null && 'estado' in valor && Number.isInteger(valor.estado);
}

function cabecerasDe(respuesta: RespuestaNativa): HttpHeaders {
  let cabeceras = new HttpHeaders();
  if (respuesta.autenticacion !== undefined) {
    cabeceras = cabeceras.set('WWW-Authenticate', respuesta.autenticacion);
  }
  if (respuesta.reintentar_tras !== undefined) {
    cabeceras = cabeceras.set('Retry-After', respuesta.reintentar_tras);
  }
  return cabeceras;
}

function aEvento(peticion: HttpRequest<unknown>, valor: unknown): HttpResponse<unknown> {
  const url = peticion.url;
  if (!esRespuesta(valor) || valor.estado === 0) {
    // 0 es lo que da el navegador sin red (nucleo/errores.ts).
    throw new HttpErrorResponse({ status: 0, url });
  }
  const headers = cabecerasDe(valor);
  const status = valor.estado;
  const correcta = status >= 200 && status < 300;
  let body: unknown = null;
  if (valor.cuerpo !== undefined) {
    try {
      body = JSON.parse(valor.cuerpo);
    } catch (error) {
      // Como el navegador: con un estado de error vale el texto tal cual; con
      // uno correcto, un cuerpo que no se entiende es un fallo.
      if (correcta) {
        throw new HttpErrorResponse({ error, headers, status, url });
      }
      body = valor.cuerpo;
    }
  }
  if (!correcta) {
    throw new HttpErrorResponse({ error: body, headers, status, url });
  }
  return new HttpResponse({ body, headers, status, url });
}

@Injectable()
export class BackendNativo implements HttpBackend {
  private readonly puente = inject(PUENTE);

  handle(peticion: HttpRequest<unknown>): Observable<HttpEvent<unknown>> {
    return new Observable((observador) => {
      // Cancelar o agotar el tiempo deja de esperar, pero no detiene la
      // petición nativa. En una renovación es lo que conviene: el plugin
      // guarda el token nuevo aunque la página ya no lo espere.
      let reloj: ReturnType<typeof setTimeout> | undefined;
      if (peticion.timeout) {
        reloj = setTimeout(() => {
          const error = new DOMException('signal timed out', 'TimeoutError');
          observador.error(new HttpErrorResponse({ error, status: 0, url: peticion.url }));
        }, peticion.timeout);
      }
      observador.next({ type: HttpEventType.Sent });
      const consulta = Object.fromEntries(peticion.params.keys().map((clave) => [clave, peticion.params.get(clave)]));
      this.puente.nativePromise('SesionSegura', 'peticion', {
        metodo: peticion.method,
        ruta: peticion.url,
        consulta,
        cuerpo: peticion.body,
      }).then(
        (valor) => {
          observador.next(aEvento(peticion, valor));
          observador.complete();
        },
      ).catch((error: unknown) => {
        // Un rechazo del plugin (ruta fuera de la lista) también llega aquí.
        observador.error(error instanceof HttpErrorResponse
          ? error : new HttpErrorResponse({ error, status: 0, url: peticion.url }));
      });
      return () => clearTimeout(reloj);
    });
  }
}
