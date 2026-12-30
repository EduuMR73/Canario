import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Type } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { describe, expect, it } from 'vitest';
import { Cuentas } from '../cuentas/cuentas';
import { Inicio } from '../inicio/inicio';
import { CANAL } from '../nucleo/caducidad';
import { Sesion } from '../nucleo/sesion';
import { Solicitudes } from '../solicitudes/solicitudes';
import { EN_APP } from './plataforma';

// Oráculos literales: lo que lee el admin en la app y en la web.
const USUARIOS = '/v1/personal/usuarios';
const SOLICITUDES = '/v1/personal/solicitudes';
const AVISO = 'Para invitar o reinvitar a una persona, entre en Canario desde un navegador. También vale el de este móvil.';
// Con una invitación abierta y la entrada cerrada: salen todas las acciones.
const CUENTA = {
  usuario_id: 'c', email: 'c@canario.test', rol: 'instructor', activo: true, activado: true,
  camino_sin_confianza_cerrado: true, en_espera: false, invitacion_pendiente: true,
};

function preparar(enApp: boolean): HttpTestingController {
  TestBed.resetTestingModule();
  TestBed.configureTestingModule({
    providers: [
      provideHttpClient(),
      provideHttpClientTesting(),
      provideRouter([]),
      { provide: EN_APP, useValue: enApp },
      { provide: CANAL, useValue: { enviar: () => undefined, alRecibir: () => undefined, cerrar: () => undefined } },
    ],
  });
  return TestBed.inject(HttpTestingController);
}

function texto(pagina: ComponentFixture<unknown>): string {
  return ((pagina.nativeElement as HTMLElement).textContent ?? '').replace(/\s+/g, ' ');
}

function botones(pagina: ComponentFixture<unknown>): string[] {
  return [...(pagina.nativeElement as HTMLElement).querySelectorAll('button')]
    .map((boton) => (boton.textContent ?? '').replace(/\s+/g, ' ').trim());
}

function pulsar(pagina: ComponentFixture<unknown>, nombre: string): void {
  const boton = [...(pagina.nativeElement as HTMLElement).querySelectorAll('button')]
    .find((b) => (b.textContent ?? '').replace(/\s+/g, ' ').trim() === nombre);
  if (boton === undefined) {
    throw new Error(`no está el botón "${nombre}"`);
  }
  boton.click();
  pagina.detectChanges();
}

// Escribe el código en la confirmación abierta y la envía.
function confirmar(pagina: ComponentFixture<unknown>): void {
  const formulario = (pagina.nativeElement as HTMLElement).querySelector('form.confirmacion');
  const campo = formulario?.querySelector('input');
  if (!formulario || !campo) {
    throw new Error('no hay ninguna confirmación abierta');
  }
  campo.value = '123456';
  campo.dispatchEvent(new Event('input'));
  formulario.dispatchEvent(new Event('submit'));
  pagina.detectChanges();
}

function abrir<T>(tipo: Type<T>, http: HttpTestingController, ruta: string, datos: object): ComponentFixture<T> {
  const pagina = TestBed.createComponent(tipo);
  pagina.detectChanges();
  http.expectOne({ method: 'GET', url: ruta }).flush(datos);
  pagina.detectChanges();
  return pagina;
}

describe('invitar, solo desde la web', () => {
  it('en la app no se invita ni se reinvita y dice dónde; anular y dar de baja siguen', () => {
    const pagina = abrir(Cuentas, preparar(true), USUARIOS, { usuarios: [CUENTA] });
    expect((pagina.nativeElement as HTMLElement).querySelectorAll('form.invitar')).toHaveLength(0);
    expect(botones(pagina)).toEqual(['Anular la invitación de c@canario.test', 'Dar de baja a c@canario.test']);
    expect(texto(pagina)).toContain(AVISO);
    expect(texto(pagina)).toContain('se reabre con una invitación desde la web');
  });

  it('control: en la web están las cuatro acciones y no sale el aviso', () => {
    const pagina = abrir(Cuentas, preparar(false), USUARIOS, { usuarios: [CUENTA] });
    expect((pagina.nativeElement as HTMLElement).querySelectorAll('form.invitar')).toHaveLength(1);
    expect(botones(pagina)).toEqual(['Invitar', 'Reinvitar a c@canario.test',
      'Anular la invitación de c@canario.test', 'Dar de baja a c@canario.test']);
    expect(texto(pagina)).not.toContain(AVISO);
    expect(texto(pagina)).toContain('se reabre con una invitación');
    expect(texto(pagina)).not.toContain('desde la web');
  });

  it('tras una baja o una aprobación, la app dice que se reinvita en la web', () => {
    const casos: [boolean, string, string][] = [
      [true, 'c@canario.test está de baja: sus sesiones se han cerrado. Se puede reactivar con una invitación desde la web.',
        'Si no le llega, reinvite la cuenta desde Cuentas, en la web, y entréguele el enlace en mano.'],
      [false, 'c@canario.test está de baja: sus sesiones se han cerrado. Se puede reactivar con una invitación.',
        'Si no le llega, reinvite la cuenta desde Cuentas y entréguele el enlace en mano.'],
    ];
    for (const [enApp, baja, aprobada] of casos) {
      let http = preparar(enApp);
      const cuentas = abrir(Cuentas, http, USUARIOS, { usuarios: [CUENTA] });
      pulsar(cuentas, 'Dar de baja a c@canario.test');
      confirmar(cuentas);
      http.expectOne({ method: 'POST', url: `${USUARIOS}/c/baja` }).flush(null, { status: 204, statusText: 'x' });
      cuentas.detectChanges();
      expect((cuentas.nativeElement as HTMLElement).querySelector('#cuentas-hecho')?.textContent).toBe(baja);

      http = preparar(enApp);
      const solicitudes = abrir(Solicitudes, http, SOLICITUDES,
        { solicitudes: [{ solicitud_id: 's', email: 's@canario.test' }], hay_mas: false });
      const rol = (solicitudes.nativeElement as HTMLElement).querySelector('select');
      expect(rol).not.toBeNull();
      rol!.value = 'auditor';
      pulsar(solicitudes, 'Aprobar a s@canario.test');
      confirmar(solicitudes);
      http.expectOne({ method: 'POST', url: `${SOLICITUDES}/s/aprobacion` }).flush({}, { status: 201, statusText: 'x' });
      solicitudes.detectChanges();
      expect((solicitudes.nativeElement as HTMLElement).querySelector('#solicitudes-hecho')?.textContent)
        .toBe(`Aprobada: s@canario.test recibirá un correo para activar su cuenta como Auditor. ${aprobada}`);
    }
  });

  it('el inicio de la app no ofrece invitar; el de la web, sí', async () => {
    for (const [enApp, descripcion] of [
      [true, 'Anular una invitación o dar de baja.'], [false, 'Invitar, repetir una invitación o dar de baja.'],
    ] as const) {
      const http = preparar(enApp);
      const cuenta = TestBed.inject(Sesion).cargar();
      http.expectOne('/v1/personal/yo').flush({
        usuario_id: 'u', email: 'a@canario.test', rol: 'admin', invitacion_pendiente: false, enlace_canal: '',
        vinculos: [], inactividad_en: 900, caduca_en: 28800,
      });
      await cuenta;
      const pagina = TestBed.createComponent(Inicio);
      pagina.detectChanges();
      const enlace = (pagina.nativeElement as HTMLElement).querySelector('a[href="/cuentas"]');
      expect(enlace?.parentElement?.querySelector('p')?.textContent).toBe(descripcion);
    }
    TestBed.resetTestingModule();
  });
});
