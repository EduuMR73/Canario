import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { describe, expect, it } from 'vitest';
import { Entrar } from '../acceso/entrar/entrar';
import { CANAL } from '../nucleo/caducidad';
import { EN_APP } from './plataforma';

const PROVEEDORES = '/v1/personal/externo/proveedores';

function crear(enApp: boolean | null): { texto: string; enlaces: number; http: HttpTestingController } {
  TestBed.configureTestingModule({
    providers: [
      provideHttpClient(),
      provideHttpClientTesting(),
      provideRouter([]),
      { provide: CANAL, useValue: { enviar: () => undefined, alRecibir: () => undefined, cerrar: () => undefined } },
      ...(enApp === null ? [] : [{ provide: EN_APP, useValue: enApp }]),
    ],
  });
  const pagina = TestBed.createComponent(Entrar);
  pagina.detectChanges();
  const raiz = pagina.nativeElement as HTMLElement;
  return {
    texto: raiz.textContent ?? '',
    enlaces: raiz.querySelectorAll('a[href="/registro"]').length,
    http: TestBed.inject(HttpTestingController),
  };
}

describe('la página de entrada en la app y en la web', () => {
  it('en la app no ofrece el registro ni pregunta por otros proveedores', () => {
    const { texto, enlaces, http } = crear(true);
    expect(texto).toContain('Código de autenticación');
    expect(texto).not.toContain('Solicitar acceso');
    expect(enlaces).toBe(0);
    http.expectNone(PROVEEDORES);
  });

  it('control: en la web, sin configurar nada, las dos cosas siguen', () => {
    const { texto, enlaces, http } = crear(null);
    expect(texto).toContain('¿No tiene cuenta? Solicitar acceso');
    expect(enlaces).toBe(1);
    http.expectOne(PROVEEDORES);
  });
});
