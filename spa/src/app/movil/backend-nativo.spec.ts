import { HttpBackend, HttpClient, HttpErrorResponse, provideHttpClient, withInterceptors } from '@angular/common/http';
import { TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';
import { firstValueFrom } from 'rxjs';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiPersonal } from '../nucleo/api';
import { CANAL } from '../nucleo/caducidad';
import { textoDeError } from '../nucleo/errores';
import { CERROJO, renovarSesion } from '../nucleo/renovacion';
import { BackendNativo, PUENTE } from './backend-nativo';

// Oráculos literales: lo que espera y lo que devuelve SesionSegura.java.
const LOGIN = { empresa: 'e', email: 'ñ@canario.test', contrasena: 'x', codigo_totp: '000000' };
const TIEMPOS = '{"expira_en":300,"inactividad_en":900,"caduca_en":28800}';
const CADUCADA = { estado: 401, cuerpo: '{"detalle":"x"}', autenticacion: 'Bearer' };

describe('peticiones de la app por el plugin nativo', () => {
  const puente = { nativePromise: vi.fn<(...a: unknown[]) => Promise<unknown>>() };
  let api: ApiPersonal;

  beforeEach(() => {
    puente.nativePromise.mockReset();
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(withInterceptors([renovarSesion])),
        provideRouter([]),
        { provide: HttpBackend, useClass: BackendNativo },
        { provide: PUENTE, useValue: puente },
        { provide: CERROJO, useValue: <T>(_: string, trabajo: () => Promise<T>) => trabajo() },
        { provide: CANAL, useValue: { enviar: () => undefined, alRecibir: () => undefined, cerrar: () => undefined } },
      ],
    });
    api = TestBed.inject(ApiPersonal);
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  async function falla(promesa: Promise<unknown>): Promise<HttpErrorResponse> {
    const error: unknown = await promesa.then(() => null, (e: unknown) => e);
    expect(error).toBeInstanceOf(HttpErrorResponse);
    return error as HttpErrorResponse;
  }

  it('manda el método, la ruta y el cuerpo, y no usa fetch', async () => {
    const red = vi.spyOn(globalThis, 'fetch');
    puente.nativePromise.mockResolvedValue({ estado: 201, cuerpo: TIEMPOS });
    expect(await firstValueFrom(api.iniciarSesion(LOGIN))).toEqual(
      { expira_en: 300, inactividad_en: 900, caduca_en: 28800 });
    expect(puente.nativePromise.mock.calls).toEqual([['SesionSegura', 'peticion',
      { metodo: 'POST', ruta: '/v1/personal/sesiones', consulta: {}, cuerpo: LOGIN }]]);
    expect(red).not.toHaveBeenCalled();
  });

  it('los parámetros van aparte de la ruta', async () => {
    puente.nativePromise.mockResolvedValue({ estado: 200, cuerpo: '{"denuncias":[],"siguiente":null}' });
    await firstValueFrom(TestBed.inject(HttpClient).get('/v1/personal/denuncias',
      { params: { estado: 'a&b=c', cursor: 'z' } }));
    expect(puente.nativePromise.mock.calls[0][2]).toEqual(
      { metodo: 'GET', ruta: '/v1/personal/denuncias', consulta: { estado: 'a&b=c', cursor: 'z' }, cuerpo: null });
  });

  it('un 204 sin cuerpo es un éxito', async () => {
    puente.nativePromise.mockResolvedValue({ estado: 204 });
    expect(await firstValueFrom(api.cerrarSesion())).toBeNull();
  });

  it('un 401 del login llega a la página sin renovar', async () => {
    puente.nativePromise.mockResolvedValue({ estado: 401, cuerpo: '{"detalle":"x"}' });
    const error = await falla(firstValueFrom(api.iniciarSesion(LOGIN)));
    expect(error.status).toBe(401);
    expect(error.error).toEqual({ detalle: 'x' });
    expect(puente.nativePromise).toHaveBeenCalledTimes(1);
  });

  it('con el acceso caducado renueva una vez y repite', async () => {
    puente.nativePromise.mockResolvedValueOnce(CADUCADA)
      .mockResolvedValueOnce({ estado: 200, cuerpo: TIEMPOS })
      .mockResolvedValueOnce({ estado: 200, cuerpo: '{"email":"a"}' });
    expect(await firstValueFrom(api.yo())).toEqual({ email: 'a' });
    expect(puente.nativePromise.mock.calls.map((c) => (c[2] as { ruta: string }).ruta)).toEqual(
      ['/v1/personal/yo', '/v1/personal/sesiones/renovacion', '/v1/personal/yo']);
  });

  it('sin sesión que renovar va a la entrada', async () => {
    const navegar = vi.spyOn(TestBed.inject(Router), 'navigateByUrl').mockResolvedValue(true);
    puente.nativePromise.mockResolvedValue(CADUCADA);
    await falla(firstValueFrom(api.yo()));
    expect(navegar.mock.calls).toEqual([['/entrar']]);
    expect(puente.nativePromise).toHaveBeenCalledTimes(2);
  });

  it('un 429 conserva la espera', async () => {
    puente.nativePromise.mockResolvedValue({ estado: 429, cuerpo: '{}', reintentar_tras: '120' });
    const error = await falla(firstValueFrom(api.iniciarSesion(LOGIN)));
    expect(textoDeError(error)).toBe('Demasiadas peticiones seguidas. Espere 2 minutos y vuelva a intentarlo.');
  });

  it('sin red, con un rechazo o con una respuesta que no se entiende, el estado es 0', async () => {
    const casos: (() => Promise<unknown>)[] = [
      () => Promise.resolve({ estado: 0 }),
      () => Promise.reject(new Error('petición no permitida')),
      () => Promise.resolve(undefined),
      () => Promise.resolve({ estado: '201' }),
    ];
    for (const caso of casos) {
      puente.nativePromise.mockImplementationOnce(caso);
      const error = await falla(firstValueFrom(api.iniciarSesion(LOGIN)));
      expect(error.status).toBe(0);
      expect(textoDeError(error)).toBe('No hay conexión con el servidor. Compruebe la red e inténtelo de nuevo.');
    }
  });

  it('un cuerpo que no es JSON solo falla si el estado era correcto', async () => {
    puente.nativePromise.mockResolvedValueOnce({ estado: 200, cuerpo: '<html>' });
    expect((await falla(firstValueFrom(api.iniciarSesion(LOGIN)))).status).toBe(200);
    puente.nativePromise.mockResolvedValueOnce({ estado: 502, cuerpo: '<html>' });
    const error = await falla(firstValueFrom(api.iniciarSesion(LOGIN)));
    expect([error.status, error.error]).toEqual([502, '<html>']);
  });

  it('respeta el tiempo de espera y no antes', async () => {
    vi.useFakeTimers();
    puente.nativePromise.mockReturnValue(new Promise(() => undefined));
    const errores: HttpErrorResponse[] = [];
    TestBed.inject(HttpClient).post('/v1/personal/sesiones/renovacion', {}, { timeout: 15000 })
      .subscribe({ error: (e: HttpErrorResponse) => errores.push(e) });
    vi.advanceTimersByTime(14999);
    expect(errores).toEqual([]);
    vi.advanceTimersByTime(1);
    expect(errores.map((e) => [e.status, (e.error as DOMException).name])).toEqual([[0, 'TimeoutError']]);
  });
});
