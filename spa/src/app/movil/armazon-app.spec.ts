import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, TestRequest, provideHttpClientTesting } from '@angular/common/http/testing';
import { Component } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Entrar } from '../acceso/entrar/entrar';
import { Armazon } from '../armazon/armazon';
import { CANAL, RELOJ } from '../nucleo/caducidad';
import { CERROJO, renovarSesion } from '../nucleo/renovacion';
import { Sesion } from '../nucleo/sesion';
import { EN_APP } from './plataforma';

// El armazón y la página de entrada de verdad; solo es de mentira el
// expediente. Oráculos literales: los textos que lee la persona.
const YO = '/v1/personal/yo';
const CIERRE = '/v1/personal/sesiones/actual';
const RENOVACION = '/v1/personal/sesiones/renovacion';
const SECRETO = 'Texto de la denuncia';
const SIN_CONFIRMAR = 'Ha salido de la app, pero no se ha podido confirmar el cierre en el servidor. '
  + 'Si la sesión sigue abierta allí, se cerrará sola en unos 15 minutos.';
const INACTIVIDAD = 'Su sesión se ha cerrado por inactividad. Vuelva a entrar.';
const CERRADA = 'Su sesión se ha cerrado. Vuelva a entrar.';
const BEARER = { status: 401, statusText: 'x', headers: { 'WWW-Authenticate': 'Bearer' } };

@Component({ selector: 'app-expediente-de-prueba', template: `<p>${SECRETO}</p>` })
class ExpedienteDePrueba {}

class Pantalla {
  constructor(private readonly pagina: RouterTestingHarness, readonly http: HttpTestingController) {}

  get raiz(): HTMLElement {
    return this.pagina.fixture.nativeElement as HTMLElement;
  }

  // Deja que terminen las promesas de la navegación y pinta. Con ms, además
  // pasa el tiempo.
  async pasan(ms: number): Promise<void> {
    await vi.advanceTimersByTimeAsync(ms);
    this.pagina.detectChanges();
    await vi.advanceTimersByTimeAsync(0);
    this.pagina.detectChanges();
  }

  boton(): HTMLButtonElement {
    const boton = this.raiz.querySelector<HTMLButtonElement>('.cuenta-barra button');
    if (boton === null) {
      throw new Error('no está el botón de cerrar la sesión');
    }
    return boton;
  }

  async cerrar(): Promise<TestRequest> {
    this.boton().click();
    await this.pasan(0);
    return this.http.expectOne({ method: 'DELETE', url: CIERRE });
  }

  // El expediente está y no lo tapa ningún hidden: jsdom no calcula estilos.
  expedienteALaVista(): boolean {
    const expediente = this.raiz.querySelector('app-expediente-de-prueba');
    return expediente !== null && expediente.textContent === SECRETO && expediente.closest('[hidden]') === null;
  }

  aviso(): string | null {
    return this.raiz.querySelector('#entrar-cierre')?.textContent?.trim() ?? null;
  }

  error(): string | null {
    return this.raiz.querySelector('.barra-error')?.textContent?.trim() ?? null;
  }
}

async function abrir(enApp: boolean, inactividad = 900): Promise<Pantalla> {
  TestBed.resetTestingModule();
  TestBed.configureTestingModule({
    providers: [
      provideHttpClient(withInterceptors([renovarSesion])),
      provideHttpClientTesting(),
      provideRouter([
        { path: 'entrar', component: Entrar },
        { path: '', component: Armazon, children: [{ path: 'expediente', component: ExpedienteDePrueba }] },
      ]),
      { provide: EN_APP, useValue: enApp },
      { provide: RELOJ, useValue: () => Date.now() },
      { provide: CERROJO, useValue: <T>(_: string, trabajo: () => Promise<T>) => trabajo() },
      { provide: CANAL, useValue: { enviar: () => undefined, alRecibir: () => undefined, cerrar: () => undefined } },
    ],
  });
  const http = TestBed.inject(HttpTestingController);
  const cuenta = TestBed.inject(Sesion).cargar();
  http.expectOne(YO).flush({
    usuario_id: 'u', email: 'a@canario.test', rol: 'admin', invitacion_pendiente: false, enlace_canal: '',
    vinculos: [], inactividad_en: inactividad, caduca_en: 28800,
  });
  await cuenta;
  const pantalla = new Pantalla(await RouterTestingHarness.create('/expediente'), http);
  await pantalla.pasan(0);
  // Control de todas las pruebas: antes de cerrar, el expediente se ve.
  expect(pantalla.expedienteALaVista()).toBe(true);
  return pantalla;
}

describe('cerrar la sesión en la app y en la web', () => {
  const dialogo = HTMLDialogElement.prototype;
  const deJsdom = { showModal: dialogo.showModal, close: dialogo.close };

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] });
    // jsdom no los trae. Aquí solo importa que el aviso se abra y se cierre.
    dialogo.showModal = function (this: HTMLDialogElement): void { this.open = true; };
    dialogo.close = function (this: HTMLDialogElement): void { this.open = false; };
  });

  afterEach(() => {
    TestBed.resetTestingModule();
    dialogo.showModal = deJsdom.showModal;
    dialogo.close = deJsdom.close;
    vi.useRealTimers();
  });

  it('en la app, un cierre que falla sale a /entrar con el aviso y sin la cuenta', async () => {
    for (const estado of [0, 429, 503]) {
      const pantalla = await abrir(true);
      const peticion = await pantalla.cerrar();
      if (estado === 0) {
        peticion.error(new ProgressEvent('error'));
      } else {
        peticion.flush({}, { status: estado, statusText: 'x' });
      }
      await pantalla.pasan(0);
      expect(TestBed.inject(Router).url, `con ${estado}`).toBe('/entrar');
      expect(pantalla.aviso(), `con ${estado}`).toBe(SIN_CONFIRMAR);
      expect(TestBed.inject(Sesion).yo(), `con ${estado}`).toBeNull();
      expect(pantalla.raiz.textContent).not.toContain(SECRETO);
    }
  });

  it('control: en la web, los mismos fallos se quedan en la página y enseñan el error', async () => {
    const textos: [number, string][] = [
      [0, 'No hay conexión con el servidor. Compruebe la red e inténtelo de nuevo.'],
      [429, 'Demasiadas peticiones seguidas. Espere unos minutos y vuelva a intentarlo.'],
      [503, 'El servicio no está disponible ahora mismo. Inténtelo de nuevo en unos minutos.'],
    ];
    for (const [estado, texto] of textos) {
      const pantalla = await abrir(false);
      const peticion = await pantalla.cerrar();
      if (estado === 0) {
        peticion.error(new ProgressEvent('error'));
      } else {
        peticion.flush({}, { status: estado, statusText: 'x' });
      }
      await pantalla.pasan(0);
      expect(TestBed.inject(Router).url).toBe('/expediente');
      expect(pantalla.error()).toBe(texto);
      expect(pantalla.expedienteALaVista()).toBe(true);
      expect(TestBed.inject(Sesion).yo()).not.toBeNull();
    }
  });

  it('en la app, el expediente se oculta al pulsar; en la web, no', async () => {
    for (const enApp of [true, false]) {
      const pantalla = await abrir(enApp);
      await pantalla.cerrar();
      expect(pantalla.boton().textContent?.trim()).toBe('Cerrando la sesión...');
      expect(pantalla.expedienteALaVista()).toBe(!enApp);
    }
  });

  it('en la app sale a los 10 segundos sin respuesta y no antes; en la web espera', async () => {
    const pantalla = await abrir(true);
    await pantalla.cerrar();
    await pantalla.pasan(9999);
    expect(TestBed.inject(Router).url).toBe('/expediente');
    await pantalla.pasan(1);
    expect(TestBed.inject(Router).url).toBe('/entrar');
    expect(pantalla.aviso()).toBe(SIN_CONFIRMAR);

    const web = await abrir(false);
    await web.cerrar();
    await web.pasan(60_000);
    expect(TestBed.inject(Router).url).toBe('/expediente');
    expect(web.error()).toBeNull();
  });

  it('en la app, un cierre confirmado sale sin aviso, y dos pulsaciones hacen una petición', async () => {
    const pantalla = await abrir(true);
    pantalla.boton().click();
    // expectOne, dentro de cerrar(), falla si hay dos.
    const peticion = await pantalla.cerrar();
    peticion.flush(null, { status: 204, statusText: 'x' });
    await pantalla.pasan(0);
    expect(TestBed.inject(Router).url).toBe('/entrar');
    expect(pantalla.aviso()).toBeNull();
  });

  it('en la app, con la sesión ya cerrada en el servidor, /entrar dice eso y no que falta confirmar', async () => {
    const pantalla = await abrir(true);
    const peticion = await pantalla.cerrar();
    peticion.flush({}, BEARER);
    await pantalla.pasan(0);
    pantalla.http.expectOne(RENOVACION).flush({}, BEARER);
    await pantalla.pasan(0);
    expect(TestBed.inject(Router).url).toBe('/entrar');
    expect(pantalla.aviso()).toBe(CERRADA);
  });

  it('en la app, si la sesión vence mientras se cierra, queda el aviso de inactividad', async () => {
    const pantalla = await abrir(true, 5);
    const peticion = await pantalla.cerrar();
    await pantalla.pasan(5000);
    expect(TestBed.inject(Router).url).toBe('/entrar');
    expect(pantalla.aviso()).toBe(INACTIVIDAD);
    // La respuesta tardía ya no la escucha nadie.
    expect(peticion.cancelled).toBe(true);
    await pantalla.pasan(10_000);
    await TestBed.inject(Router).navigateByUrl('/expediente');
    await TestBed.inject(Router).navigateByUrl('/entrar');
    await pantalla.pasan(0);
    expect(pantalla.aviso()).toBeNull();
  });
});
