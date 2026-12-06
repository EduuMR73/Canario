// Sonda directa de /salud (plan H7-L2 v5, F2.4, condiciones C2 y A3), para k6
// v2.3.0 (imagen fijada por digest en tests/estres/lanzar.py).
//
// POST /salud a la API SIN pasar por Caddy, a 5/s. Solo admite GET, así que
// responde 405 sin tocar la base de datos ni el limitador, igual que
// sonda_salud de fases.js. Es información: el veredicto de H7-L2 lo decide
// sonda_salud, la que pasa por Caddy (desviación declarada en F1).
//
// k6 corre en la red interna app con una IP fija propia (10.88.0.5), nunca la
// de Caddy (10.88.0.2): es la única en la que confía uvicorn
// (--forwarded-allow-ips) y con ella aceptaría las cabeceras X-Forwarded-* de
// k6. El lanzador comprueba la orden antes de lanzar y la IP real después. Sin
// puertos publicados.
//
// El lanzador deja /datos/sonda_directa.json (tasa y duración) y para el
// contenedor en cuanto termina la carga principal: la duración es solo un tope.

import http from 'k6/http';

const datos = JSON.parse(open('/datos/sonda_directa.json'));

// La IP fija de la API en la red app y su puerto (docker-compose.yml: --host
// 10.88.0.4 y el --port 8000 del ENTRYPOINT del Dockerfile).
const URL_SALUD = 'http://10.88.0.4:8000/salud';
const PLAZO = '15s';

function exigir(condicion, texto) {
  if (!condicion) {
    throw new Error(`sonda_directa.json no valido: ${texto}`);
  }
}

exigir(datos.tasa === 5, 'tasa');
exigir(Number.isInteger(datos.duracion_s) && datos.duracion_s > 0, 'duracion_s');

export const options = {
  scenarios: {
    // Modelo abierto, como fases.js: la tasa no baja aunque la API se frene.
    // VUs = tasa x 15 s de plazo: bastan aunque todas agoten el plazo.
    sonda_directa: {
      executor: 'constant-arrival-rate', rate: datos.tasa, timeUnit: '1s', duration: `${datos.duracion_s}s`,
      preAllocatedVUs: datos.tasa * 15, maxVUs: datos.tasa * 15, gracefulStop: '0s', exec: 'sonda_directa',
    },
  },
  discardResponseBodies: true,
  systemTags: ['status', 'error_code', 'scenario', 'proto', 'method', 'name', 'expected_response'],
  summaryTrendStats: ['min', 'med', 'p(95)', 'p(99)', 'max', 'count'],
  userAgent: 'canario-estres-sonda-directa',
  noUsageReport: true,
};

export function sonda_directa() {
  http.post(URL_SALUD, null, { timeout: PLAZO, tags: { name: 'sonda_directa', ruta: 'sonda_directa' } });
}
