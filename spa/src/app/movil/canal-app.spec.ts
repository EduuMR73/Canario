import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Inicio } from '../inicio/inicio';
import { Rol } from '../nucleo/api';
import { Sesion } from '../nucleo/sesion';
import { EN_APP } from './plataforma';

// Oráculos literales: lo que lee el personal en la app y en la web.
const ENLACE = 'https://localhost:8444/empresas/0123456789abcdef0123456789abcdef';
const PUBLICAR = 'La empresa debe publicar este enlace en la página de inicio de su web (art. 25 de la Ley 2/2023).';
const COMO_ABRIRLO = 'Para abrir el formulario, copie el enlace y péguelo en un navegador.';
const ES_REAL = 'Lo que envíe desde ahí llega como una denuncia real de su empresa.';

function pintar(enApp: boolean, rol: Rol): HTMLElement {
  TestBed.resetTestingModule();
  const yo = signal({
    usuario_id: 'u', email: 'persona@canario.test', rol, invitacion_pendiente: false, enlace_canal: ENLACE,
    vinculos: [], inactividad_en: 900, caduca_en: 28800,
  });
  TestBed.configureTestingModule({
    providers: [provideRouter([]), { provide: Sesion, useValue: { yo } }, { provide: EN_APP, useValue: enApp }],
  });
  const pagina = TestBed.createComponent(Inicio);
  pagina.detectChanges();
  return pagina.nativeElement as HTMLElement;
}

function textos(raiz: HTMLElement, selector: string): string[] {
  return [...raiz.querySelectorAll(selector)].map((nodo) => (nodo.textContent ?? '').trim());
}

// Las direcciones de la página que no son rutas de la propia SPA.
function haciaFuera(raiz: HTMLElement): string[] {
  return [...raiz.querySelectorAll('[href]')]
    .map((nodo) => nodo.getAttribute('href') ?? '')
    .filter((href) => !/^\/(?!\/)/.test(href));
}

describe('el canal de denuncias en la app', () => {
  // Solo el portapapeles, no el navigator entero: el resto lo usa Angular.
  afterEach(() => Reflect.deleteProperty(navigator, 'clipboard'));

  it('en la app, el inicio da el enlace del canal para copiarlo y no lo abre; en la web, lo abre', () => {
    const escribir = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: escribir }, configurable: true });

    for (const rol of ['admin', 'instructor', 'auditor'] as const) {
      const app = pintar(true, rol);
      // La tarjeta está entera: sin esto, la falta de enlaces no diría nada.
      expect(textos(app, 'section.canal code.enlace')).toEqual([ENLACE]);
      expect(textos(app, 'section.canal .ayuda')).toEqual([PUBLICAR, COMO_ABRIRLO, ES_REAL]);
      expect(textos(app, 'section.canal button')).toEqual(['Copiar el enlace']);
      expect(app.querySelectorAll('section.canal a')).toHaveLength(0);
      expect(haciaFuera(app)).toEqual([]);
      escribir.mockClear();
      (app.querySelector('section.canal button') as HTMLButtonElement).click();
      expect(escribir.mock.calls).toEqual([[ENLACE]]);

      // Control: en la web sigue el enlace, y el mismo buscador lo encuentra.
      const web = pintar(false, rol);
      expect(haciaFuera(web)).toEqual([ENLACE]);
      expect([...web.querySelectorAll('section.canal a')].map((a) => [
        a.textContent?.trim(), a.getAttribute('href'), a.getAttribute('target'), a.getAttribute('rel'),
      ])).toEqual([['Abrir el formulario (se abre en una pestaña nueva)', ENLACE, '_blank', 'noopener noreferrer']]);
      expect(textos(web, 'section.canal .ayuda')).toEqual([PUBLICAR, ES_REAL]);
    }
  });
});
