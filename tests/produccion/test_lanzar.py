"""Pruebas de las funciones puras de tests/produccion/lanzar.py (plan v3, §6),
sin red ni Docker: ninguna abre un socket real. Desde la raíz del repo:

    python -m unittest tests.produccion.test_lanzar -v

Cada oráculo es un literal escrito aquí (t_1 = 0,878 s, t_629 = 59,950 s,
t_630 = 60,000 s, 1830 llegadas, [0,270; 0,400], la línea LIMITES de
tests/security/verificar_denuncia.py:386-387, los cuerpos de las baterías),
no derivado de las constantes del lanzador. Cada comprobación negativa lleva
su control positivo en la misma prueba.
"""
import ast
import contextlib
import copy
import datetime
import hashlib
import io
import json
import math
import os
import pathlib
import random
import re
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from typing import ClassVar
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import lanzar as L

# Literales de las baterías (tests/security/verificar_denuncia.py:317, 324-330,
# 347, 396 y verificar_despliegue.py:146), escritos aquí otra vez.
C404 = '{"detalle": "código de seguimiento no válido"}'.encode()
C422 = '{"detalle": "petición no válida"}'.encode()
C429 = '{"detalle": "demasiadas peticiones; inténtelo de nuevo más tarde"}'.encode()
C413 = '{"detalle": "cuerpo de la petición demasiado grande"}'.encode()
SEGURIDAD = {
    "strict-transport-security": "max-age=63072000",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
    "cache-control": "no-store",
}
LINEA_LIMITES = ("LIMITES (por defecto): acceso=10/300 cuenta=60/60 denuncia=10/3600 destinatario=3/900 "
                 "destinatario_dia=10/86400 mensajes=30/3600 otras=60/60 registro=10/3600 seguimiento=60/60")
LINEA_CONFIGURADOS = ("LIMITES (configurados): acceso=1000/300 cuenta=1000/60 denuncia=1000/3600 "
                      "destinatario=1000/900 destinatario_dia=1000/86400 mensajes=1000/3600 otras=1000/60 "
                      "registro=1000/3600 seguimiento=1000/60")
DIA = datetime.datetime(2026, 11, 25, tzinfo=datetime.UTC).timestamp()


def r404(t, dur=0.05, red="A"):
    return {"estado": 404, "cuerpo": C404, "cabeceras": {}, "inicio": t, "fin": t + dur, "red": red}


def r429(t, ra="30", dur=0.05, cuerpo=C429, red="A"):
    cab = dict(SEGURIDAD)
    if ra is not None:
        cab["retry-after"] = ra
    return {"estado": 429, "cuerpo": cuerpo, "cabeceras": cab, "inicio": t, "fin": t + dur, "red": red}


def r(estado, t, cuerpo=b"", dur=0.05, red="A"):
    return {"estado": estado, "cuerpo": cuerpo, "cabeceras": {}, "inicio": t, "fin": t + dur, "red": red}


# ---------------------------------------------------------------------------
class Topes(unittest.TestCase):
    def test_por_encima_de_los_topes_es_parada_y_en_el_tope_construye(self):
        for args in ((21, 120, 2400, 10), (20, 121, 2400, 10), (20, 120, 2401, 10), (20, 120, 2400, 11)):
            with self.assertRaises(L.Parada, msg=args):
                L.construir_plan_a(*args)
        # Control: en los topes exactos construye el plan de 1830 llegadas.
        self.assertEqual(len(L.construir_plan_a(20, 120, 2400, 10)), 1830)

    def test_b_y_sondas_por_encima_del_tope(self):
        with self.assertRaises(L.Parada):
            L.validar_topes(20, 120, 2400, 10, tasa_b=0.6)
        with self.assertRaises(L.Parada):
            L.validar_topes(20, 120, 2400, 10, periodo_sonda=0.9)
        L.validar_topes(20, 120, 2400, 10, tasa_b=0.5, periodo_sonda=1.0)

    def test_destino_por_defecto_local(self):
        self.assertEqual(L.analizar_argumentos(["--prueba", "p3"]).destino, "local")

    def test_produccion_sin_franja_es_parada(self):
        sin = L.analizar_argumentos(["--prueba", "p3", "--destino", "produccion", "--origen-a", "192.168.1.20"])
        with self.assertRaises(L.Parada):
            L.validar_argumentos(sin)
        # Control: con la franja, pasa la validación.
        con = L.analizar_argumentos(["--prueba", "p3", "--destino", "produccion", "--origen-a", "192.168.1.20",
                                     "--franja-autorizada", "19:00-21:00"])
        L.validar_argumentos(con)

    def test_p1_local_no_existe(self):
        with self.assertRaises(L.Parada):
            L.validar_argumentos(L.analizar_argumentos(["--prueba", "p1"]))
        L.validar_argumentos(L.analizar_argumentos(["--prueba", "p2"]))


class Rampa(unittest.TestCase):
    def test_tiempos_literales(self):
        t = L.tiempos_rampa()
        self.assertEqual(len(t), 1830)
        for k, esperado in ((0, 0.000), (1, 0.878), (629, 59.950), (630, 60.000), (1829, 119.950)):
            self.assertAlmostEqual(t[k], esperado, delta=0.001, msg=f"t_{k}")
        # Control: el hueco entre t_629 y t_630 es de unos 0,05 s.
        self.assertAlmostEqual(t[630] - t[629], 0.05, delta=0.001)


class RelojA1(unittest.TestCase):
    def muestras_qa5(self):
        # d real 0,35 s, RTT 0,03 s, 10 muestras en t_i = 100 + 1,1 i, Date = suelo
        # de la hora del servidor en el punto medio (modelo de la prueba).
        res = []
        for i in range(10):
            t = 100.0 + 1.1 * i
            res.append((t, t + 0.03, math.floor(t + 0.015 + 0.35)))
        return res

    def test_una_muestra(self):
        doce = DIA + 12 * 3600
        d_min, d_max = L.intervalo_a1([(doce - 0.4, doce - 0.3, int(doce))])
        self.assertAlmostEqual(d_min, 0.3, delta=1e-6)
        self.assertAlmostEqual(d_max, 1.4, delta=1e-6)

    def test_date_atrasado_vacia_la_interseccion(self):
        muestras = self.muestras_qa5()
        self.assertEqual(L.evaluar_a1(muestras)[0], "PASA")
        t, f, fecha = muestras[8]
        muestras[8] = (t, f, fecha - 1)
        self.assertEqual(L.evaluar_a1(muestras)[0], "SIN CONCLUSION")

    def test_anchura_qa5(self):
        v, (d_min, d_max), _ = L.evaluar_a1(self.muestras_qa5())
        self.assertEqual(v, "PASA")
        self.assertAlmostEqual(d_min, 0.270, delta=0.001)
        self.assertAlmostEqual(d_max, 0.400, delta=0.001)
        self.assertTrue(d_min <= 0.35 <= d_max)
        self.assertAlmostEqual(d_max - d_min, 0.13, delta=0.001)

    def test_mas_ancho_de_1_5_es_sin_conclusion(self):
        self.assertEqual(L.evaluar_a1([(100.0, 100.6, 100)])[0], "SIN CONCLUSION")   # [-0,6; 1,0]: 1,6 s
        self.assertEqual(L.evaluar_a1([(100.0, 100.4, 100)])[0], "PASA")             # 1,4 s

    def test_a1_inicial_y_final(self):
        self.assertIsNone(L.combinar_a1((0.1, 0.3), (0.4, 0.6)))
        self.assertEqual(L.combinar_a1((0.1, 0.3), (0.2, 0.5)), (0.1, 0.5))


class GuardaD10(unittest.TestCase):
    T0 = 1_000_020.0   # 1000020 / 60 = 16667: frontera exacta del servidor en t0 con d = 0

    def test_a_20_por_segundo_sin_ambiguas_y_control_sin_guarda(self):
        tiempos = [i * 0.05 for i in range(3600)]           # 180 s a 20/s: 3 fronteras
        for guarda, esperado_cero in ((True, True), (False, False)):
            lanzadas, _ = L.planificar_guarda(tiempos, self.T0 + 0.5, 0.0, 0.3, guarda=guarda)
            # Petición de 0,2 s con el desfase real 0,15 dentro de [0; 0,3].
            ambiguas = [plan for _, plan in lanzadas if L.clasificar(plan, plan + 0.2, 0.0, 0.3, 60)[1]]
            if esperado_cero:
                self.assertEqual(ambiguas, [])
            else:
                fronteras = {math.floor((p + 0.6) / 60) for p in ambiguas}
                self.assertEqual(len(fronteras), 3, "sin la guarda hay ambiguas en cada frontera")

    def test_bordes_de_la_guarda_b1(self):
        # B1(i): [t + d_min - 1,5 ; t + d_max + 1,5 + 1,0 + 0,001] entero en una ventana.
        # d = [0,0; 0,3]: a = t - 1,5 y b = t + 2,801.
        self.assertTrue(L.permite_guarda(61.5, 0.0, 0.3))          # a = 60,000000: ya en la ventana 1
        self.assertFalse(L.permite_guarda(61.499999, 0.0, 0.3))    # a = 59,999999: ventana 0
        self.assertTrue(L.permite_guarda(117.198, 0.0, 0.3))       # b = 119,999
        self.assertFalse(L.permite_guarda(117.199, 0.0, 0.3))      # b = 120,000: la frontera rechaza
        # Pausa por minuto: de 117,199 a 121,5 (sin incluir), 4,301 s.
        # d = [0,0; 1,5]: b = t + 4,001.
        self.assertTrue(L.permite_guarda(115.998, 0.0, 1.5))       # b = 119,999
        self.assertFalse(L.permite_guarda(115.999, 0.0, 1.5))      # b = 120,000
        # Pausa por minuto: de 115,999 a 121,5, 5,501 s.

    def test_derivacion_de_la_guarda_con_deriva_del_a1(self):
        # A1 inicial [0; w], w en [0; 1,5]; final de anchura <= 1,5 que solapa con el
        # inicial; envolvente con combinar_a1. Para todo t que la guarda nueva deja
        # lanzar con el A1 inicial y dur en {0,0; 0,5; 1,0}, la petición no es ambigua
        # con la envolvente. 200 casos, 60 s con paso de 0,01 s, semilla literal.
        def guarda_vieja(t, d_min, d_max, ventana=60):
            # Mutante: la fórmula de antes de B1(i), copiada aquí (4ec7d90).
            temprano = round(t + d_min, 6)
            f_anterior = math.floor(temprano / ventana) * ventana
            return temprano >= f_anterior and round(t + d_max + 1.0 + 0.001, 6) <= f_anterior + ventana

        rnd = random.Random(20261126)
        base = 1_000_020.0      # 1000020 / 60 = 16667: frontera exacta
        ambiguas_nueva, ambiguas_vieja = [], 0
        for _ in range(200):
            w = rnd.uniform(0.0, 1.5)
            ancho = rnd.uniform(0.0, 1.5)
            desde = rnd.uniform(-ancho, w)          # [desde, desde + ancho] solapa con [0, w]
            env = L.combinar_a1((0.0, w), (desde, desde + ancho))
            self.assertIsNotNone(env)
            for k in range(6000):
                t = base + k / 100
                nueva, vieja = L.permite_guarda(t, 0.0, w), guarda_vieja(t, 0.0, w)
                if not (nueva or vieja):
                    continue
                for dur in (0.0, 0.5, 1.0):
                    ambigua = L.clasificar(t, t + dur, env[0], env[1], 60)[1]
                    if nueva and ambigua:
                        ambiguas_nueva.append((w, desde, ancho, t, dur))
                    if vieja and ambigua:
                        ambiguas_vieja += 1
        # Control: la guarda vieja con la misma deriva fabrica ambiguas. Si no, el
        # escenario no prueba nada.
        if not ambiguas_vieja:
            self.fail("SIN CONCLUSION: la deriva sintetica no fabrica ambiguas con la guarda vieja")
        self.assertEqual(ambiguas_nueva[:3], [])

    def test_omitidas_no_se_reenvian(self):
        tiempos = L.tiempos_rampa()
        t0 = self.T0 + 30.0     # la frontera de t0 + 30 s cae en mitad de la rampa
        lanzadas, omitidas = L.planificar_guarda(tiempos, t0, 0.0, 0.3)
        self.assertTrue(omitidas, "control: con fronteras dentro de la carga hay omitidas")
        self.assertEqual(len(lanzadas), 1830 - len(omitidas))
        self.assertEqual(len({k for k, _ in lanzadas} | {k for k, _ in omitidas}), 1830)
        self.assertTrue(all(L.permite_guarda(plan, 0.0, 0.3) for _, plan in lanzadas))
        self.assertFalse(any(L.permite_guarda(plan, 0.0, 0.3) for _, plan in omitidas))

    def test_omitidas_no_cuentan_en_el_retraso(self):
        reloj, parada, registro, conexiones = L.Reloj(), L.EstadoParada(), [], []
        t0 = reloj.ahora() + 0.05
        llegadas = [i * 0.01 for i in range(20)]

        def enviar(con, reloj_, inicio):
            return {"estado": 404, "inicio": inicio, "fin": reloj_.ahora(), "ms": 1.0}

        omitidas, descartes = L.ejecutar_a(llegadas, t0, reloj, Falsa, enviar, parada, 2.0, 10, 2400, registro,
                                           conexiones, permite=lambda t: not (t0 + 0.05 <= t < t0 + 0.10))
        k_lanzadas = {f["k"] for f in registro}
        k_omitidas = {k for k, _ in omitidas}
        self.assertTrue(k_omitidas, "control: la guarda simulada omite algo")
        self.assertFalse(k_lanzadas & k_omitidas)
        self.assertEqual(k_lanzadas | k_omitidas | {k for k, _ in descartes}, set(range(20)))
        # El control de retraso solo ve las lanzadas.
        retrasos = [f["real"] - f["planeada"] for f in registro]
        self.assertEqual(len(retrasos), len(k_lanzadas))

    def test_la_guarda_decide_en_el_trabajador(self):
        # B1(i). El reloj falso adelanta 0,06 s en los hilos trabajadores y no en el del
        # despachador, que es el hilo que llama a ejecutar_a (el de esta prueba): así un
        # trabajador "recoge tarde" la llegada. Se guarda get_ident() al crearlo, justo
        # antes de llamar a ejecutar_a, sin suponer que la prueba corre en el hilo principal.
        class RelojFalso(L.Reloj):
            def __init__(self):
                super().__init__()
                self.despachador = threading.get_ident()

            def ahora(self):
                return super().ahora() + (0.0 if threading.get_ident() == self.despachador else 0.06)

        parada, registro, conexiones = L.EstadoParada(), [], []
        reloj = RelojFalso()
        t0 = reloj.ahora() + 0.05
        llegadas = [i * 0.01 for i in range(20)]

        def permite(t):
            return not (t0 + 0.05 <= t < t0 + 0.10)

        def enviar(con, reloj_, inicio):
            return {"estado": 404, "inicio": inicio, "fin": inicio, "ms": 1.0}

        omitidas, descartes = L.ejecutar_a(llegadas, t0, reloj, Falsa, enviar, parada, 2.0, 10, 2400, registro,
                                           conexiones, permite=permite)
        k_lanzadas = [f["k"] for f in registro]
        k_omitidas = [k for k, _ in omitidas]
        k_descartes = [k for k, _ in descartes]
        # La lista omitidas mezcla las del despachador (prefiltro) y las del
        # trabajador. Por eso el control exige k = 0, que el despachador nunca omite
        # (la ve en t0, permitido), y no "alguna omitida": el trabajador la ve en
        # t0 + 0,06 o más tarde, dentro de [t0 + 0,05; t0 + 0,10), y la omite. Con la
        # guarda solo en el despachador se habría lanzado dentro de la franja.
        if 0 not in k_omitidas:
            self.fail("SIN CONCLUSION: el escenario no separa despachador y trabajador")
        # Negativa: toda petición lanzada empieza en el instante en el que el trabajador
        # comprobó la guarda, y ese instante está permitido.
        for f in registro:
            self.assertEqual(f["inicio"], f["real"])
            self.assertTrue(permite(f["real"]), f)
        # Lanzadas, omitidas y descartes reparten las 20 llegadas sin solaparse.
        self.assertEqual(sorted(k_lanzadas + k_omitidas + k_descartes), list(range(20)))


class Falsa:
    """Conexión falsa: nunca abre un socket."""

    def __init__(self):
        self.cerrada = False

    def close(self):
        self.cerrada = True


class Franja(unittest.TestCase):
    AMPLIA = (21 * 3600, 23 * 3600)

    def test_borde_de_las_22_47(self):
        L.comprobar_franja_p6(DIA + 22 * 3600 + 46 * 60 + 59.5, 0.4, 0.4, self.AMPLIA)
        with self.assertRaises(L.Parada):
            L.comprobar_franja_p6(DIA + 22 * 3600 + 46 * 60 + 59.7, 0.4, 0.4, self.AMPLIA)

    def test_antes_de_las_22_rechazada(self):
        with self.assertRaises(L.Parada):
            L.comprobar_franja_p6(DIA + 21 * 3600 + 59 * 60, 0.4, 0.4, self.AMPLIA)
        L.comprobar_franja_p6(DIA + 22 * 3600 + 1, 0.4, 0.4, self.AMPLIA)

    def test_n7_franja_autorizada(self):
        with self.assertRaises(L.Parada):
            L.comprobar_franja_p6(DIA + 22 * 3600 + 30 * 60, 0.0, 0.0, L.leer_franja("21:00-22:35"))
        L.comprobar_franja_p6(DIA + 22 * 3600 + 30 * 60, 0.0, 0.0, L.leer_franja("21:00-23:00"))

    def test_franja_mal_escrita(self):
        for texto in ("21:00", "22:00-21:00", "25:00-26:00", None):
            with self.assertRaises(L.Parada):
                L.leer_franja(texto)
        self.assertEqual(L.leer_franja("19:00-21:00"), (19 * 3600, 21 * 3600))


def bloque(started="2026-11-25T19:03:05.5Z", primera="2026-11-25T19:03:06.000000001Z",
           lineas=(("2026-11-25T19:03:07.123456789Z", LINEA_LIMITES),), extra=(), salto="\n"):
    imagen = "sha256:" + "ab" * 32
    filas = ["CANARIO_P4_INICIO", f"API {started} 0 {imagen}", f"PRIMERA_MARCA {primera}"]
    filas += list(extra) + [f"{m} INFO canario.arranque: {t}" for m, t in lineas] + ["CANARIO_P4_FIN"]
    return salto.join(filas) + salto


class P4(unittest.TestCase):
    def test_literal_con_crlf_y_nueve_decimales_pasa(self):
        self.assertEqual(L.analizar_bloque_p4(bloque(salto="\r\n"))["veredicto"], "PASA")

    def test_configurados_o_una_regla_de_menos_es_falla(self):
        self.assertEqual(L.analizar_bloque_p4(bloque())["veredicto"], "PASA")   # control
        configurados = bloque(lineas=(("2026-11-25T19:03:07Z", LINEA_LIMITES.replace("por defecto", "configurados")),))
        self.assertEqual(L.analizar_bloque_p4(configurados)["veredicto"], "FALLA")
        de_menos = bloque(lineas=(("2026-11-25T19:03:07Z", LINEA_LIMITES.replace(" seguimiento=60/60", "")),))
        self.assertEqual(L.analizar_bloque_p4(de_menos)["veredicto"], "FALLA")

    def test_aviso_de_sudo_es_sin_conclusion(self):
        for ajena in ("[sudo] password for x:", "Sorry, try again."):
            a = L.analizar_bloque_p4(bloque(extra=(ajena,)))
            self.assertEqual(a["veredicto"], "SIN CONCLUSION", ajena)
            self.assertFalse(a["formato_valido"])

    def test_interrogacion_es_sin_conclusion_qa3(self):
        self.assertEqual(L.analizar_bloque_p4(bloque(lineas=(("2026-11-25T19:03:07Z",
                                                              LINEA_LIMITES.replace("é", "?")
                                                              .replace("acceso", "acc?so")),)))["veredicto"],
                         "SIN CONCLUSION")

    def test_rotacion_y_ausencia(self):
        rotado = bloque(primera="2026-11-25T19:03:06Z", started="2026-11-25T19:03:05Z", lineas=())
        self.assertEqual(L.analizar_bloque_p4(rotado)["veredicto"], "SIN CONCLUSION")
        cubierto = bloque(primera="2026-11-25T19:03:04Z", started="2026-11-25T19:03:05Z", lineas=())
        self.assertEqual(L.analizar_bloque_p4(cubierto)["veredicto"], "FALLA")

    def test_linea_anterior_al_arranque_es_falla(self):
        vieja = bloque(primera="2026-11-25T18:00:00Z", lineas=(("2026-11-25T18:00:01Z", LINEA_LIMITES),))
        self.assertEqual(L.analizar_bloque_p4(vieja)["veredicto"], "FALLA")

    def test_relectura_con_otro_started_at(self):
        a = L.analizar_bloque_p4(bloque())
        self.assertTrue(L.comparar_relectura(a, L.analizar_bloque_p4(bloque()))[0])
        otro = L.analizar_bloque_p4(bloque(started="2026-11-25T19:03:05.6Z"))
        iguales, motivo = L.comparar_relectura(a, otro)
        self.assertFalse(iguales)
        self.assertIn("repetir P4", motivo)

    def test_control_local(self):
        local = L.analizar_bloque_p4(bloque(lineas=(("2026-11-25T19:03:07Z", LINEA_CONFIGURADOS),)))
        self.assertEqual(local["veredicto"], "FALLA")
        self.assertTrue(L.control_p4_correcto(local))
        self.assertFalse(L.control_p4_correcto(L.analizar_bloque_p4(bloque())))


def filas_p1_a(inicio=62.0, malo=None):
    filas = [r404(inicio + i * 0.05) for i in range(60)] + [r429(inicio + 3 + i * 0.05) for i in range(10)]
    if malo is not None:
        filas[malo - 1] = r429(filas[malo - 1]["inicio"])
    return filas


class P1(unittest.TestCase):
    def ips_distintas(self):
        return "198.51.100.10", "203.0.113.20"

    def test_pasa_sin_consultar_ips(self):
        llamadas = []
        b = [r404(65.0 + i * 0.05, red="B") for i in range(5)]
        v, _ = L.veredicto_p1(filas_p1_a(), b, 0.0, 0.3, lambda: llamadas.append(1) or self.ips_distintas())
        self.assertEqual(v, "PASA")
        self.assertEqual(llamadas, [])

    def test_b_con_429(self):
        b = [r404(65.0 + i * 0.05, red="B") for i in range(4)] + [r429(65.3, red="B")]
        self.assertEqual(L.veredicto_p1(filas_p1_a(), b, 0.0, 0.3, self.ips_distintas)[0], "FALLA")
        self.assertEqual(L.veredicto_p1(filas_p1_a(), b, 0.0, 0.3, lambda: ("x", "x"))[0], "SIN CONCLUSION")

    def test_b_ambigua_o_fuera_de_la_ventana(self):
        # [119,7; 119,75 + 0,3 = 120,05]: cruza la frontera de las 120.
        ambigua = [r404(65.0 + i * 0.05, red="B") for i in range(4)] + [r404(119.7, red="B")]
        fuera = [r404(65.0 + i * 0.05, red="B") for i in range(4)] + [r404(125.0, red="B")]
        for b in (ambigua, fuera):
            self.assertEqual(L.veredicto_p1(filas_p1_a(), b, 0.0, 0.3, self.ips_distintas)[0], "SIN CONCLUSION")

    def test_a_con_429_en_la_30(self):
        b = [r404(65.0 + i * 0.05, red="B") for i in range(5)]
        self.assertEqual(L.veredicto_p1(filas_p1_a(malo=30), b, 0.0, 0.3, self.ips_distintas)[0], "SIN CONCLUSION")


class P1b(unittest.TestCase):
    def test_429_de_otro_es_falla(self):
        buenas = filas_p1_a()
        self.assertEqual(L.veredicto_p1b(buenas, True, 0.0, 0.3)[0], "PASA")
        malas = filas_p1_a()
        malas[64] = r429(malas[64]["inicio"], cuerpo=b"Too Many Requests")
        self.assertEqual(L.veredicto_p1b(malas, True, 0.0, 0.3)[0], "FALLA")

    def test_502_en_la_10_es_sin_conclusion(self):
        filas = filas_p1_a()
        filas[9] = r(502, filas[9]["inicio"])
        v, texto = L.veredicto_p1b(filas, True, 0.0, 0.3)
        self.assertEqual(v, "SIN CONCLUSION")
        self.assertIn("control de P1b, peticion 10 = 502", texto)

    def test_error_en_61_a_70_es_sin_conclusion(self):
        for estado in (0, 502):
            filas = filas_p1_a()
            filas[65] = r(estado, filas[65]["inicio"])
            self.assertEqual(L.veredicto_p1b(filas, True, 0.0, 0.3)[0], "SIN CONCLUSION", estado)
        # Control: un 200 ahí sí es FALLA (el límite no actuó).
        filas = filas_p1_a()
        filas[65] = r(200, filas[65]["inicio"])
        self.assertEqual(L.veredicto_p1b(filas, True, 0.0, 0.3)[0], "FALLA")

    def test_sin_p1b_c_en_pasa(self):
        self.assertEqual(L.veredicto_p1b(filas_p1_a(), False, 0.0, 0.3)[0], "SIN CONCLUSION")
        self.assertEqual(L.veredicto_p1b_c(filas_p1_a(), 0.0, 0.3)[0], "PASA")

    def test_lista_xff(self):
        lista = L.lista_xff()
        self.assertEqual(len(lista), 70)
        self.assertTrue(L.validar_xff(lista))
        self.assertFalse(L.validar_xff(lista[:-1] + ["198.18.0.1"]))
        self.assertFalse(L.validar_xff(lista[:-1] + [lista[0]]))


class P2(unittest.TestCase):
    def filas(self, ultima, malo=None):
        filas = [r(422, 7200.0 + i * 0.1, C422) for i in range(10)] + [ultima]
        if malo is not None:
            filas[malo] = r429(filas[malo]["inicio"], ra="3599")
        return filas

    def test_veredictos(self):
        self.assertEqual(L.veredicto_p2(self.filas(r429(7202.0, ra="3599")), 0.0, 0.3)[0], "PASA")
        for ra in ("0", "3601", None):
            self.assertEqual(L.veredicto_p2(self.filas(r429(7202.0, ra=ra)), 0.0, 0.3)[0], "FALLA", ra)
        self.assertEqual(L.veredicto_p2(self.filas(r429(7202.0, ra="3599"), malo=4), 0.0, 0.3)[0],
                         "SIN CONCLUSION")

    def test_error_en_la_11_es_sin_conclusion(self):
        for estado in (0, 503):
            self.assertEqual(L.veredicto_p2(self.filas(r(estado, 7202.0)), 0.0, 0.3)[0], "SIN CONCLUSION", estado)
        self.assertEqual(L.veredicto_p2(self.filas(r(422, 7202.0, C422)), 0.0, 0.3)[0], "FALLA")

    def test_599_s_no_arranca(self):
        restantes = L.segundos_restantes_hora(DIA + 3001, 0.0)
        self.assertAlmostEqual(restantes, 599, delta=1e-6)
        self.assertFalse(L.p2_puede_arrancar(restantes))
        self.assertTrue(L.p2_puede_arrancar(601))


class P3(unittest.TestCase):
    JUSTO: ClassVar[dict] = {"estado": 405, "cuerpo": b"", "cabeceras": {"via": "1.1 Caddy"}}

    def grande(self, cabeceras=None):
        return {"estado": 413, "cuerpo": C413, "cabeceras": cabeceras or {"connection": "close"}}

    def test_veredictos(self):
        self.assertEqual(L.veredicto_p3(self.JUSTO, self.grande(), 0.30)[0], "PASA")
        self.assertEqual(L.veredicto_p3(self.JUSTO, self.grande(), 0.51)[0], "FALLA")
        self.assertEqual(L.veredicto_p3({"estado": 405, "cabeceras": {}}, self.grande(), 0.30)[0], "SIN CONCLUSION")

    def test_sin_connection_close_sigue_pasa_y_lo_anota(self):
        v, texto, conexion = L.veredicto_p3(self.JUSTO, self.grande({"content-type": "application/json"}), 0.30)
        self.assertEqual(v, "PASA")
        self.assertEqual(conexion, "")
        self.assertIn("D1", texto)


def filas_p6_a(ventana=1, n404=60, n429=10, extra=()):
    base = ventana * 60 + 1.0
    filas = [{"inicio": base + i * 0.4, "fin": base + i * 0.4 + 0.05, "estado": 404, "es_429": False,
              "retry_after": -1} for i in range(n404)]
    filas += [{"inicio": base + 30 + i * 0.1, "fin": base + 30 + i * 0.1 + 0.05, "estado": 429, "es_429": True,
               "retry_after": 30} for i in range(n429)]
    return filas + list(extra)


def filas_b(n=60, ms=50.0, estados=None):
    return [{"estado": (estados or {}).get(i, 404), "ms": ms} for i in range(n)]


class P6(unittest.TestCase):
    def v(self, a, b, parada=None, retraso=True, descartes=0):
        return L.veredicto_p6(a, b, 0.0, 0.3, parada, descartes, retraso, 100.0)[0]

    def test_61_aceptadas_falla_y_60_pasa(self):
        self.assertEqual(self.v(filas_p6_a(n404=60), filas_b()), "PASA")
        self.assertEqual(self.v(filas_p6_a(n404=61), filas_b()), "FALLA")

    def test_ninguna_429_de_a(self):
        self.assertEqual(self.v(filas_p6_a(n429=0), filas_b()), "SIN CONCLUSION")

    def test_ambigua_aceptada_y_ambigua_429(self):
        cruza_404 = {"inicio": 119.9, "fin": 119.95, "estado": 404, "es_429": False, "retry_after": -1}
        cruza_429 = {"inicio": 119.9, "fin": 119.95, "estado": 429, "es_429": True, "retry_after": 30}
        self.assertEqual(self.v(filas_p6_a(extra=[cruza_404]), filas_b()), "SIN CONCLUSION")
        self.assertEqual(self.v(filas_p6_a(extra=[cruza_429]), filas_b()), "PASA")

    def test_ambiguas_aceptadas_separadas_por_duracion_b1(self):
        # B1(i): duración LOCAL de más de 1,0 s (119,0 a 120,2: 1,2 s) es la esperada por D10.
        larga = {"inicio": 119.0, "fin": 120.2, "estado": 404, "es_429": False, "retry_after": -1}
        v, motivos, _ = L.veredicto_p6(filas_p6_a(extra=[larga]), filas_b(), 0.0, 0.3, None, 0, True, 100.0)
        self.assertEqual(v, "SIN CONCLUSION")
        self.assertTrue(any("ambiguas de mas de 1,0 s: esperadas por D10" in m for m in motivos), motivos)
        # De 1,0 s o menos (119,9 a 119,95: 0,05 s, ambigua por el desfase): fallo del instrumento.
        corta = {"inicio": 119.9, "fin": 119.95, "estado": 404, "es_429": False, "retry_after": -1}
        v, motivos, _ = L.veredicto_p6(filas_p6_a(extra=[corta]), filas_b(), 0.0, 0.3, None, 0, True, 100.0)
        self.assertEqual(v, "SIN CONCLUSION")
        self.assertTrue(any("ambiguas de 1,0 s o menos: fallo del instrumento" in m for m in motivos), motivos)
        # Control: sin ambiguas, PASA.
        self.assertEqual(self.v(filas_p6_a(), filas_b()), "PASA")

    def test_parada_por_sondas(self):
        self.assertIsNotNone(L.evaluar_sondas([(200, 5.01), (200, 5.01)], 2.0))
        self.assertIsNone(L.evaluar_sondas([(200, 5.00), (200, 5.00)], 2.0))
        self.assertIsNone(L.evaluar_sondas([(200, 0.1), (200, 5.01)], 2.0))
        self.assertIsNotNone(L.evaluar_sondas([(200, 0.1), (200, 0.61)], 0.2))
        self.assertIsNone(L.evaluar_sondas([(200, 0.1), (200, 0.59)], 0.2))
        self.assertIsNotNone(L.evaluar_sondas([(503, 0.1), (0, 0.1)], 2.0))

    def test_error_de_b_gana_a_la_parada(self):
        parada = {"causa": "vecina", "motivo": "vecina_1: x", "instante": 100.0}
        self.assertEqual(self.v(filas_p6_a(), filas_b(20, estados={3: 0}), parada), "FALLA")
        self.assertEqual(self.v(filas_p6_a(), filas_b(20), parada), "SIN CONCLUSION")

    def test_p50_con_parada_y_sin_ella_qa2(self):
        parada = {"causa": "vecina", "motivo": "vecina_1: x", "instante": 100.0}
        self.assertEqual(self.v(filas_p6_a(), filas_b(20, ms=500.0), parada), "SIN CONCLUSION")
        self.assertEqual(self.v(filas_p6_a(), filas_b(60, ms=500.0)), "FALLA")
        self.assertEqual(self.v(filas_p6_a(), filas_b(60, ms=50.0)), "PASA")

    def test_retraso_y_descartes(self):
        self.assertEqual(self.v(filas_p6_a(), filas_b(), retraso=False), "SIN CONCLUSION")
        self.assertEqual(self.v(filas_p6_a(), filas_b(), descartes=1), "SIN CONCLUSION")

    def test_retraso_del_planificador(self):
        self.assertFalse(L.control_retraso([0.6] * 2 + [0.0] * 98)[0])
        self.assertTrue(L.control_retraso([0.6] * 1 + [0.0] * 99)[0])
        self.assertFalse(L.control_retraso([2.1] + [0.0] * 999)[0])

    def test_hmac_y_bytes_del_fichero(self):
        for malo in (b"\xef\xbb\xbfhttps://a.invalid/ 200\n", b"https://a.invalid/ 200\r\n"):
            with self.assertRaises(L.Parada):
                L.validar_bytes_vecinas(malo)
        self.assertEqual(L.validar_bytes_vecinas(b"https://a.invalid/ 200\n"), "https://a.invalid/ 200\n")
        # RFC 4231, caso 2: clave "Jefe", datos "what do ya want for nothing?".
        self.assertEqual(L.hmac_vecinas(b"Jefe", b"what do ya want for nothing?"),
                         "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")

    def test_vecinas_alias(self):
        vecinas = L.leer_vecinas("https://a.invalid/ 200\nhttps://b.invalid:8443/x 301\n")
        self.assertEqual([v["alias"] for v in vecinas], ["vecina_1", "vecina_2"])
        with self.assertRaises(L.Parada):
            L.leer_vecinas("http://a.invalid/ 200\n")

    def test_marca_q12(self):
        self.assertEqual(L.validar_marca_q12("2026-11-25T21:00:00Z"), "2026-11-25T21:00:00Z")
        for mala in ("2026-11-25 21:00:00", "2026-11-25T21:00:00Z; rm", "2026-11-25T21:00:00Z\n"):
            with self.assertRaises(L.Parada):
                L.validar_marca_q12(mala)
        comando = L.comando_q12(DIA + 21 * 3600, DIA + 21 * 3600 + 60)
        self.assertIn("--since 2026-11-25T20:59:55Z --until 2026-11-25T21:01:05Z", comando)
        self.assertIn("grep -F 'EVENTO limitador_no_disponible: '", comando)

    def test_analisis_q12(self):
        ventanas = {"p1": (DIA + 100, DIA + 200)}
        evento = "2026-11-25T00:02:30.5Z ERROR canario.limitador: EVENTO limitador_no_disponible: X causa=plazo espera=<0.25"
        texto = "CANARIO_Q12_INICIO\n" + evento + "\nCANARIO_Q12_FIN\n"
        self.assertEqual(L.analizar_q12(texto, ventanas)[0], "SIN CONCLUSION")
        self.assertEqual(L.analizar_q12("CANARIO_Q12_INICIO\nCANARIO_Q12_FIN\n", ventanas)[0], "PASA")
        self.assertEqual(L.analizar_q12("CANARIO_Q12_INICIO\nbasura\nCANARIO_Q12_FIN\n", ventanas)[0], "SIN CONCLUSION")

    def test_congelacion_sin_rellenar_es_parada(self):
        # Las cinco constantes sin rellenar se pasan como valores explícitos:
        # antes se leían las del módulo, y la prueba solo podía pasar antes del
        # commit de congelación.
        vacias = dict.fromkeys(("P5_P50_MS", "P5_P95_MS", "P5_MAX_MS", "P6_P50_B_MAX_MS", "P5_CONTROL_P50_MAX_MS",
                                "HMAC_VECINAS"))
        with self.assertRaises(L.Parada):
            L.comprobar_congelacion(vacias)
        self.assertEqual(L.verificar_congelacion(vacias)[0], "PARADA")

    def test_congelacion_del_25_11_es_la_de_p5_y_pasa(self):
        # Control positivo: las constantes del módulo son las congeladas el
        # 25/11/2026 con P5 en producción (literales, no derivadas del código)
        # y verificar_congelacion las da por buenas.
        self.assertEqual(L.valores_congelados(), {
            "P5_P50_MS": 428.0, "P5_P95_MS": 634.4, "P5_MAX_MS": 961.7, "P6_P50_B_MAX_MS": 856.0,
            "P5_CONTROL_P50_MAX_MS": 642.0,
            "HMAC_VECINAS": "210d0bba62fb47aca06fded4221abf56685b24cf31f2c17c84740b040abd16d2"})
        self.assertEqual(L.verificar_congelacion()[0], "PASA")

    def test_falla_de_a_en_ventana_incompleta(self):
        # Parada a los 40 s de la ventana 1 (instante 100): la ventana no es
        # completa, pero 61 aceptadas no ambiguas ya son FALLA.
        parada = {"causa": "vecina", "motivo": "vecina_1: x", "instante": 100.0}
        self.assertEqual(self.v(filas_p6_a(n404=61), filas_b(), parada), "FALLA")
        # Control: con 60, la misma parada da SIN CONCLUSION (ventana incompleta).
        self.assertEqual(self.v(filas_p6_a(n404=60), filas_b(), parada), "SIN CONCLUSION")


class Congelacion(unittest.TestCase):
    HMAC = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"

    def valores(self, **cambios):
        v = {"P5_P50_MS": 41.3, "P5_P95_MS": 60.2, "P5_MAX_MS": 95.0, "P6_P50_B_MAX_MS": 82.6,
             "P5_CONTROL_P50_MAX_MS": 62.0, "HMAC_VECINAS": self.HMAC}
        v.update(cambios)
        return v

    def test_umbral_del_p5_de_control_entre_p5_y_p6(self):
        # Control: 62,0 pasa, y 82,6 también (frontera incluida por arriba).
        if L.verificar_congelacion(self.valores())[0] != "PASA":
            self.fail("SIN CONCLUSION: los valores de control no pasan")
        self.assertEqual(L.verificar_congelacion(self.valores(P5_CONTROL_P50_MAX_MS=82.6))[0], "PASA")
        # 41,3 (igual a P5_P50_MS, excluido), 82,7 (por encima de P6) y None: PARADA.
        for valor in (41.3, 82.7, None):
            self.assertEqual(L.verificar_congelacion(self.valores(P5_CONTROL_P50_MAX_MS=valor))[0], "PARADA", valor)

    def test_texto_que_imprime_p5_es_coherente(self):
        texto = L.texto_congelacion({"p50": 41.26, "p95": 60.21, "max": 95.04})
        self.assertEqual(texto, "P5_P50_MS = 41.3, P5_P95_MS = 60.2, P5_MAX_MS = 95.0, P6_P50_B_MAX_MS = 82.6")

    def test_rellenas_coherentes_pasa_e_incoherentes_parada(self):
        self.assertEqual(L.verificar_congelacion(self.valores())[0], "PASA")
        for cambio in ({"P6_P50_B_MAX_MS": 82.5}, {"P5_P50_MS": 41.26, "P6_P50_B_MAX_MS": 82.52},
                       {"P5_P95_MS": 30.0}, {"HMAC_VECINAS": "ABC"}, {"P5_MAX_MS": None}):
            self.assertEqual(L.verificar_congelacion(self.valores(**cambio))[0], "PARADA", cambio)

    def test_modo_en_argumentos(self):
        self.assertEqual(L.analizar_argumentos(["--prueba", "verificar-congelacion"]).prueba, "verificar-congelacion")


class P5(unittest.TestCase):
    def filas(self, n=300, estados=None, ms=40.0):
        return [{"estado": (estados or {}).get(i, 404), "ms": ms} for i in range(n)]

    def test_veredictos(self):
        v, _, stats = L.veredicto_p5(self.filas(), True, "")
        self.assertEqual(v, "PASA")
        self.assertEqual(stats["n"], 300)
        self.assertEqual(L.veredicto_p5(self.filas(estados={7: 429}), True, "")[0], "SIN CONCLUSION")
        # Errores: con 10 sin respuesta quedan 290 (PASA, se publican); con 11, 289.
        diez = {i: 0 for i in range(10)}
        v, _texto, stats = L.veredicto_p5(self.filas(estados=diez), True, "")
        self.assertEqual((v, stats["errores"]), ("PASA", 10))
        once = {i: 0 for i in range(11)}
        self.assertEqual(L.veredicto_p5(self.filas(estados=once), True, "")[0], "SIN CONCLUSION")
        self.assertEqual(L.veredicto_p5(self.filas(n=299), True, "")[0], "SIN CONCLUSION")
        self.assertEqual(L.veredicto_p5(self.filas(), False, "lento")[0], "SIN CONCLUSION")

    def test_ensayo_local_corto(self):
        self.assertEqual(L.minimo_respuestas_p5(300), 290)
        self.assertEqual(L.veredicto_p5(self.filas(n=30), True, "", previstas=30)[0], "PASA")

    def test_hilo_de_parada_colgado(self):
        envios, conexiones, registro = [], [], []
        candado = threading.Lock()

        def enviar(con, reloj, inicio):
            with candado:
                envios.append(time.monotonic())
            time.sleep(0.01)
            return {"estado": 404, "inicio": inicio, "fin": reloj.ahora(), "ms": 10.0}

        colgado = threading.Event()
        hilo_parada = threading.Thread(target=colgado.wait, daemon=True)   # nunca avisa
        hilo_parada.start()
        reloj, parada = L.Reloj(), L.EstadoParada()
        inicio = time.monotonic()
        # 200 llegadas repartidas en 4 s y un plazo de 0,3 s: con margen holgado
        # (1 s), lo que se comprueba es que A para por su plazo y no por la
        # parada, sin depender de la precisión del reloj del sistema.
        L.ejecutar_a([i * 0.02 for i in range(200)], reloj.ahora(), reloj, Falsa, enviar, parada, 0.3, 10, 2400,
                     registro, conexiones)
        try:
            self.assertTrue(envios, "control: A llego a enviar")
            self.assertLess(max(envios), inicio + 0.3 + 1.0)
            self.assertLess(len(envios), 200 // 2, "A no llega a la mitad de las llegadas: paro por su plazo")
            self.assertEqual(len(conexiones), 10)
            self.assertTrue(all(c.cerrada for c in conexiones))
            self.assertTrue(hilo_parada.is_alive())
        finally:
            colgado.set()


def fila_p5(estado=404, ms=642.0, cuerpo=None):
    if cuerpo is None:
        cuerpo = C404 if estado == 404 else b""
    return {"estado": estado, "ms": ms, "cuerpo": cuerpo, "cabeceras": {}}


class P5DeControl(unittest.TestCase):
    """veredicto_control_p5 (plan tanda 4, §2, con C1, C8 y C13): más estricto
    que veredicto_p5. Oráculos literales: 642,0 ms y el 404 literal."""

    def filas(self, n=300, ms=642.0, cambios=None):
        filas = [fila_p5(ms=ms) for _ in range(n)]
        for i, f in (cambios or {}).items():
            filas[i] = f
        return filas

    def control(self, filas, retraso_ok=True):
        # Control positivo antes de cada negativo: 300 x 404 literal a 642,0 ms
        # (la frontera, incluida) da ok. Si no, SIN CONCLUSION.
        ok, _ = L.veredicto_control_p5(self.filas(), True, "", 300)
        if ok is not True:
            self.fail("SIN CONCLUSION: el control positivo (300 x 404 a 642,0 ms) no da ok")
        return L.veredicto_control_p5(filas, retraso_ok, "" if retraso_ok else "lento", 300)

    def test_positivo_en_la_frontera(self):
        self.assertEqual(self.control(self.filas()),
                         (True, "P5 de control: p50 642.000 ms <= 642.0, sin errores ni 429"))

    def test_p50_sin_redondear(self):
        # C8: 642,04 no se redondea a 642,0, y el texto lo dice con 3 decimales.
        self.assertEqual(self.control(self.filas(ms=642.04)), (False, "P5 de control: p50 642.040 ms > 642.0"))
        self.assertFalse(self.control(self.filas(ms=642.1))[0])

    def test_mas_estricto_que_p5(self):
        un_503 = self.filas(cambios={5: fila_p5(503)})
        v, _, stats = L.veredicto_p5(un_503, True, "", 300)
        self.assertEqual((v, stats["errores"]), ("PASA", 1))
        self.assertFalse(self.control(un_503)[0])
        # C13: un solo estado 0 de la red móvil: veredicto_p5 da PASA y el control no.
        un_0 = self.filas(cambios={5: fila_p5(0)})
        self.assertEqual(L.veredicto_p5(un_0, True, "", 300)[0], "PASA")
        self.assertFalse(self.control(un_0)[0])

    def test_no_ok(self):
        casos = {"un 429": self.filas(cambios={7: fila_p5(429, cuerpo=C429)}),
                 "11 estados 0": self.filas(cambios={i: fila_p5(0) for i in range(11)}),
                 "299 filas": self.filas(n=299)}
        for nombre, filas in casos.items():
            self.assertFalse(self.control(filas)[0], nombre)
        self.assertFalse(self.control(self.filas(), retraso_ok=False)[0])

    def test_solo_vale_el_404_literal(self):
        # C1: una respuesta rápida que no es el 404 esperado (421, 403, 200 o
        # un 404 con otro cuerpo) dice que no se midió la ruta de P6.
        for nombre, f in (("421", fila_p5(421, ms=10.0)), ("403", fila_p5(403, ms=10.0)),
                          ("200", fila_p5(200, ms=10.0)), ("404 sin el cuerpo literal", fila_p5(404, cuerpo=b"{}"))):
            ok, texto = self.control(self.filas(cambios={3: f}))
            self.assertEqual((ok, texto), (False, ("P5 de control: 1 de 300 respuestas no son el 404 literal de "
                                                   "seguimiento")), nombre)

    def test_inicio_del_p5_de_control(self):
        hora = DIA + 21 * 3600
        # Control: a las 21:51 y a las 22:30 (hora del servidor) cabe.
        L.comprobar_inicio_p5_control(hora + 51 * 60, (0.0, 0.0))
        L.comprobar_inicio_p5_control(hora + 90 * 60, (0.0, 0.0))
        for minutos in (48, 97):   # 21:48:00 (acaba antes de las 22:00) y 22:37 (pasa de las 22:47)
            with self.assertRaises(L.Parada, msg=minutos):
                L.comprobar_inicio_p5_control(hora + minutos * 60, (0.0, 0.0))


class SalidaConLineas:
    """Como SalidaFalsa, pero el veredicto también va a las líneas, como en Salida."""

    def __init__(self):
        self.lineas, self.filas, self.resumen, self.veredictos = [], [], {}, {}

    def p(self, texto):
        self.lineas.append(texto)

    def veredicto(self, prueba, v, texto):
        self.veredictos[prueba] = (v, texto)
        self.p(f"{prueba} {v}: {texto}")

    def fila(self, *args, **kwargs):
        self.filas.append(args)


class RelojQueAvanza:
    """Reloj falso: dormir_hasta lleva la hora al instante pedido."""

    def __init__(self, t):
        self.t = t

    def ahora(self):
        return self.t

    def dormir_hasta(self, instante, evento=None):
        self.t = max(self.t, instante)
        return True


class P5EnP6(unittest.TestCase):
    """prueba_p6 con el P5 de control (plan tanda 4, §2, C6, C7 y C9)."""

    def ctx(self, rol=None, revisado=False, hora=DIA + 21 * 3600 + 51 * 60, duracion_p5=600):
        args = SimpleNamespace(rol=rol, p5_control_b_revisado=revisado, duracion_p5=duracion_p5)
        return SimpleNamespace(produccion=True, args=args, reloj=RelojQueAvanza(hora), salida=SalidaConLineas(),
                               conexion=lambda red, sitio="api": Falsa())

    def parches(self, pila, orden, medida=None, respuesta=None):
        """Parchea lo que no es del P5 de control. Con medida, medir_p5 es
        falsa; sin ella corre la real con peticion falsa (respuesta)."""
        def abrir(c, prueba):
            orden.append(prueba)
            # P6 se queda en abrir_prueba (None, como un A1 sin intervalo).
            return {"a1": (0.0, 0.3), "ips": {}, "inicio_local": 0} if prueba == "p5" else None

        def peticion(con, reloj, metodo, ruta, cuerpo=None, cabeceras=(), **k):
            orden.append("peticion")
            return dict(respuesta, inicio=reloj.ahora(), fin=reloj.ahora() + 0.04)

        pila.enter_context(mock.patch.object(L, "comprobar_congelacion", lambda: True))
        pila.enter_context(mock.patch.object(L, "comprobar_diff_p6", lambda: orden.append("diff") or "P3 previa"))
        pila.enter_context(mock.patch.object(L, "preparar_vecinas", lambda c: []))
        pila.enter_context(mock.patch.object(L, "relectura_api", lambda c: orden.append("relectura")))
        pila.enter_context(mock.patch.object(L, "abrir_prueba", abrir))
        pila.enter_context(mock.patch.object(L, "cerrar_prueba", lambda c, p, e: ((0.0, 0.3), "")))
        pila.enter_context(mock.patch.object(L, "peticion", peticion))
        if medida is not None:
            pila.enter_context(mock.patch.object(L, "medir_p5", lambda c, d, control=False:
                                                 orden.append(("medir_p5", d, control)) or medida))

    def medida(self, filas):
        return filas, True, "retraso maximo 0.000 s", 300, (0.0, 0.3), ""

    def test_control_no_ok_no_abre_p6(self):
        ctx, orden = self.ctx(), []
        with contextlib.ExitStack() as pila:
            self.parches(pila, orden, self.medida([fila_p5()] * 299 + [fila_p5(503)]))
            L.prueba_p6(ctx)
        self.assertEqual(orden, ["diff", "relectura", ("medir_p5", 600, True)])
        self.assertEqual(ctx.salida.veredictos["P6"][0], "SIN CONCLUSION")
        self.assertIs(ctx.salida.resumen["p5_control"]["ok"], False)

    def test_control_ok_abre_p6_en_orden(self):
        ctx, orden = self.ctx(), []
        with contextlib.ExitStack() as pila:
            self.parches(pila, orden, self.medida([fila_p5()] * 300))
            L.prueba_p6(ctx)
        self.assertEqual(orden, ["diff", "relectura", ("medir_p5", 600, True), "p6"])
        self.assertEqual(ctx.salida.resumen["p5_control"],
                         {"ok": True, "texto": "P5 de control: p50 642.000 ms <= 642.0, sin errores ni 429"})

    def test_roles(self):
        # Rol a sin la declaración de C6: no arranca (antes de la relectura).
        ctx, orden = self.ctx(rol="a"), []
        with contextlib.ExitStack() as pila:
            self.parches(pila, orden, self.medida([fila_p5()] * 300))
            with self.assertRaises(L.Parada):
                L.prueba_p6(ctx)
        self.assertEqual(orden, ["diff"])
        # Control: con ella, no mide P5 (lo mide el rol b) y lo deja en el resumen.
        ctx, orden = self.ctx(rol="a", revisado=True), []
        with contextlib.ExitStack() as pila:
            self.parches(pila, orden, self.medida([fila_p5()] * 300))
            L.prueba_p6(ctx)
        self.assertEqual(orden, ["diff", "relectura", "p6"])
        self.assertIn("   P5 de control: lo mide el rol b", ctx.salida.lineas)
        self.assertIs(ctx.salida.resumen["p5_control_b_revisado"], True)
        # Rol b: mide el control, sin relectura.
        ctx, orden = self.ctx(rol="b"), []
        with contextlib.ExitStack() as pila:
            self.parches(pila, orden, self.medida([fila_p5()] * 300))
            L.prueba_p6(ctx)
        self.assertEqual(orden, ["diff", ("medir_p5", 600, True), "p6"])

    def test_medir_p5_real_dentro_de_p6(self):
        # C9: el control dentro de P6 no imprime la línea de la congelación.
        ctx, orden = self.ctx(), []
        with contextlib.ExitStack() as pila:
            self.parches(pila, orden, respuesta=fila_p5(ms=40.0))
            L.prueba_p6(ctx)
        self.assertEqual(orden.count("peticion"), 300)
        self.assertEqual(orden[-1], "p6")
        self.assertIn("   P5 de control: p50 40.000 ms <= 642.0, sin errores ni 429", ctx.salida.lineas)
        self.assertFalse([x for x in ctx.salida.lineas if "para el commit de congelacion" in x], ctx.salida.lineas)
        self.assertNotIn("P5", ctx.salida.veredictos)
        # C1: un 421 rápido en todas da no ok y P6 no se abre.
        ctx, orden = self.ctx(), []
        with contextlib.ExitStack() as pila:
            self.parches(pila, orden, respuesta=fila_p5(421, ms=10.0))
            L.prueba_p6(ctx)
        self.assertNotIn("p6", orden)
        self.assertEqual(ctx.salida.veredictos["P6"], ("SIN CONCLUSION", ("P5 de control: 300 de 300 respuestas no "
                                                                          "son el 404 literal de seguimiento")))

    def test_la_comprobacion_previa_va_antes_de_la_primera_peticion(self):
        # C7: a las 21:48 la comprobación da Parada después de abrir P5 y sin
        # ninguna petición de B.
        ctx, orden = self.ctx(hora=DIA + 21 * 3600 + 48 * 60), []
        with contextlib.ExitStack() as pila:
            self.parches(pila, orden, respuesta=fila_p5(ms=40.0))
            with self.assertRaises(L.Parada):
                L.prueba_p6(ctx)
        self.assertEqual(orden, ["diff", "relectura", "p5"])

    def test_prueba_p5_imprime_lo_mismo(self):
        # C9: regresión de la extracción de medir_p5. Literales de la salida de
        # prueba_p5 antes de extraerla (cbc31d4), con 10 llegadas de 40 ms.
        ctx, orden = self.ctx(duracion_p5=20), []
        ctx.produccion = False
        with contextlib.ExitStack() as pila:
            self.parches(pila, orden, respuesta=fila_p5(ms=40.0))
            L.prueba_p5(ctx)
        self.assertEqual(ctx.salida.lineas, [
            "   retraso del planificador: retraso maximo 0.000 s; 0 de 10 por encima de 0.5 s",
            "P5 PASA: p50 40.0 ms, p95 40.0 ms, max 40.0 ms, 10 respuestas, 0 errores",
            ("   para el commit de congelacion: P5_P50_MS = 40.0, P5_P95_MS = 40.0, P5_MAX_MS = 40.0, "
             "P6_P50_B_MAX_MS = 80.0")])
        self.assertEqual(len(ctx.salida.filas), 10)
        self.assertEqual(orden, ["p5"] + ["peticion"] * 10)


class IpPublica(unittest.TestCase):
    TRACE = "fl=123f45\nh=1.1.1.1\nip=203.0.113.7\nts=1764000000.123\nvisit_scheme=https\nuag=\ncolo=MAD\n"

    def test_solo_ip(self):
        self.assertEqual(L.extraer_ip_trace(self.TRACE), "203.0.113.7")
        with self.assertRaises(L.Parada):
            L.extraer_ip_trace("fl=123f45\nh=1.1.1.1\n")

    def test_global(self):
        with self.assertRaises(L.Parada):
            L.validar_ip_publica("203.0.113.7")      # documentación, no global
        with self.assertRaises(L.Parada):
            L.validar_ip_publica("192.168.1.2")
        self.assertEqual(L.validar_ip_publica("1.1.1.1"), "1.1.1.1")

    def test_ssh_g_solo_user_y_hostname(self):
        texto = "user deploy\nhostname vps.ejemplo.invalid\nport 22\nforwardagent no\n"
        self.assertEqual(L.leer_ssh_g(texto), ("deploy", "vps.ejemplo.invalid"))


class AntiFugaYGlobal(unittest.TestCase):
    def test_ip_local_plantada_se_encuentra(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "salida.txt").write_text("conexion desde 192.168.1.34.\n", encoding="utf-8")
            reales, faltan = L.escanear_con_centinela(d, {}, [("origen_a", L.patron_aislado("192.168.1.34"))])
            self.assertEqual(reales, {"salida.txt": ["origen_a"]})
            self.assertEqual(faltan, [])
            # Control: sin la IP no hay hallazgos y el centinela se sigue viendo.
            (d / "salida.txt").write_text("limpio\n", encoding="utf-8")
            reales, faltan = L.escanear_con_centinela(d, {}, [("origen_a", L.patron_aislado("192.168.1.34"))])
            self.assertEqual((reales, faltan), ({}, []))
            self.assertFalse((d / L.CARPETA_CENTINELA).exists())

    def test_patron_aislado(self):
        p = L.patron_aislado("10.0.0.1")
        self.assertIsNone(p.search(b"110.0.0.12"))
        self.assertIsNotNone(p.search(b"desde 10.0.0.1, fin"))

    def test_sin_centinela_es_sin_conclusion(self):
        self.assertEqual(L.veredicto_fuga({}, False)[0], "SIN CONCLUSION")
        self.assertEqual(L.veredicto_fuga({}, True)[0], "PASA")

    def test_prueba_no_ejecutada_es_no_ok(self):
        self.assertEqual(L.resultado_global({"P1": "NO EJECUTADA"}, "PASA", True), ("NO OK", 1))
        self.assertEqual(L.resultado_global({}, "PASA", True), ("NO OK", 1))
        self.assertEqual(L.resultado_global({"P1": "SIN CONCLUSION"}, "PASA", True), ("NO OK", 1))
        self.assertEqual(L.resultado_global({"P1": "PASA"}, "PASA", False), ("NO OK", 1))
        self.assertEqual(L.resultado_global({"P1": "PASA", "P0": "HECHO"}, "PASA", True), ("OK", 0))


class FuncionesCopiadas(unittest.TestCase):
    """Los mismos casos literales que las clases VentanasLimitador y
    EscanerAntiFuga de tests/estres/test_lanzar.py para las funciones copiadas."""

    def filas(self, ip, inicios, estado, dur=0.05):
        return [{"ip": ip, "inicio": t, "fin": t + dur, "estado": estado} for t in inicios]

    def test_ambigua_si_cruza_la_frontera(self):
        self.assertEqual(L.ventana_de_peticion(119.99, 120.05, 60), (1, True))
        self.assertEqual(L.ventana_de_peticion(100.0, 100.05, 60), (1, False))
        self.assertEqual(L.ventana_de_peticion(60.0, 60.05, 60), (1, False))

    def test_61_aceptadas_no_ambiguas_es_falla_y_60_pasa(self):
        ok = self.filas("a", [60 + i * 0.5 for i in range(60)], 404) + self.filas("a", [95 + i * 0.1 for i in range(5)], 429)
        self.assertEqual(L.veredicto_l3(L.contar_por_ip_ventana(ok, 60, 404), 60)[0], "PASA")
        malo = self.filas("a", [60 + i * 0.4 for i in range(61)], 404)
        self.assertEqual(L.veredicto_l3(L.contar_por_ip_ventana(malo, 60, 404), 60)[0], "FALLA")

    def test_solo_pasa_contando_ambiguas_es_sin_conclusion(self):
        filas = self.filas("a", [60 + i * 0.4 for i in range(60)], 404)
        filas += [{"ip": "a", "inicio": 119.99, "fin": 120.05, "estado": 404}]
        self.assertEqual(L.veredicto_l3(L.contar_por_ip_ventana(filas, 60, 404), 60)[0], "SIN CONCLUSION")

    def test_retry_after(self):
        pares = L.contar_por_ip_ventana(self.filas("a", [60 + i for i in range(10)], 404), 60, 404)
        self.assertEqual(L.veredicto_l3(pares, 60, 0)[0], "PASA")
        self.assertEqual(L.veredicto_l3(pares, 60, 1)[0], "FALLA")
        self.assertTrue(L.retry_after_valido(1, 60))
        self.assertTrue(L.retry_after_valido(60, 60))
        self.assertFalse(L.retry_after_valido(61, 60))
        self.assertFalse(L.retry_after_valido(0, 60))
        self.assertFalse(L.retry_after_valido(-1, 60))

    def test_control_positivo_j2(self):
        buenos = self.filas("a", [60 + i * 0.5 for i in range(60)], 404) + self.filas("a", [91 + i * 0.1 for i in range(3)], 429)
        self.assertTrue(L.control_l3(L.contar_por_ip_ventana(buenos, 60, 404), 60)[0])
        malos = self.filas("a", [60 + i * 0.5 for i in range(9)], 404) + self.filas("a", [65], 429)
        self.assertFalse(L.control_l3(L.contar_por_ip_ventana(malos, 60, 404), 60)[0])
        previas = self.filas("a", [60, 61], 503) + self.filas("a", [62 + i * 0.2 for i in range(56)], 404) \
            + self.filas("a", [80], 429)
        self.assertTrue(L.control_l3(L.contar_por_ip_ventana(previas, 60, 404), 60)[0])
        sin_previas = self.filas("a", [62 + i * 0.2 for i in range(56)], 404) + self.filas("a", [80], 429)
        self.assertFalse(L.control_l3(L.contar_por_ip_ventana(sin_previas, 60, 404), 60)[0])

    def test_ambiguas_al_inicio_relajan_el_control(self):
        filas = [{"ip": "a", "inicio": 59.99, "fin": 60.05, "estado": 404}]
        filas += self.filas("a", [61 + i * 0.5 for i in range(59)], 404) + self.filas("a", [95], 429)
        pares = L.contar_por_ip_ventana(filas, 60, 404)
        self.assertEqual(pares[("a", 1)]["ambiguas_inicio"], 1)
        self.assertTrue(L.control_l3(pares, 60)[0])
        self.assertFalse(L.control_l3(L.contar_por_ip_ventana(filas[1:], 60, 404), 60)[0])

    def test_maximo_deslizante(self):
        inicios = [30 + i * 0.4 for i in range(60)] + [60 + i * 0.4 for i in range(60)]
        self.assertEqual(L.maximo_deslizante({"a": inicios}, 60)[0], 120)
        self.assertEqual(L.maximo_deslizante({"a": [0.0, 1.0, 61.0]}, 60)[0], 2)

    def test_percentil(self):
        self.assertEqual(L.percentil([10, 20, 30, 40], 50), 20)
        self.assertEqual(L.percentil(list(range(1, 101)), 95), 95)
        self.assertIsNone(L.percentil([], 50))

    def test_busca_tal_cual_y_codificado(self):
        literales = {"texto": "Humo de recuperación 1"}
        for contenido in (b"xx Humo de recuperaci\xc3\xb3n 1 yy", b"Humo%20de%20recuperaci%C3%B3n%201",
                          b'{"t": "Humo de recuperaci\\u00f3n 1"}'):
            self.assertEqual(L.buscar_en_bytes(contenido, literales), ["texto"])
        self.assertEqual(L.buscar_en_bytes(b"nada que ver", literales), [])

    def test_patron_de_codigo(self):
        patrones = [("codigo", L.PATRON_CODIGO)]
        self.assertEqual(L.buscar_en_bytes(b"x ABCD-EFGH-IJKL-MNOP-QRST-UVWX-2345-6723 y", {}, patrones), ["codigo"])
        self.assertEqual(L.buscar_en_bytes(b"ABCD-EFGH-IJKL", {}, patrones), [])
        self.assertRegex(L.codigo_inexistente(), r"^[A-Z2-7]{4}(-[A-Z2-7]{4}){7}$")

    def test_escaneo_por_trozos_con_solape(self):
        with tempfile.TemporaryDirectory() as d:
            ruta = pathlib.Path(d) / "grande.txt"
            ruta.write_bytes(b"a" * 1000 + b"SECRETO-XYZ" + b"b" * 1000)
            self.assertEqual(L.escanear_fichero(ruta, {"s": "SECRETO-XYZ"}, trozo=1005, solape=64), ["s"])

    def test_es_429(self):
        self.assertTrue(L.es_429(r429(0.0, ra="60"), 60))
        self.assertFalse(L.es_429(r429(0.0, ra="61"), 60))
        sin_cabecera = r429(0.0)
        del sin_cabecera["cabeceras"]["x-content-type-options"]
        self.assertFalse(L.es_429(sin_cabecera, 60))


class Q12Loggers(unittest.TestCase):
    def test_los_tres_loggers_y_otro_no(self):
        ventanas = {"p1": (DIA + 100, DIA + 200)}
        cola = " EVENTO limitador_no_disponible: X causa=pool_agotado espera=>0.5"
        for logger in ("canario.limitador", "canario.personal", "canario.externo"):
            texto = f"CANARIO_Q12_INICIO\n2026-11-25T00:02:30Z ERROR {logger}:{cola}\nCANARIO_Q12_FIN\n"
            self.assertEqual(L.analizar_q12(texto, ventanas)[0], "SIN CONCLUSION", logger)
            self.assertEqual(L.analizar_q12(texto, ventanas)[2]["por_prueba"], {"p1": 1})
        # Control: un logger que no escribe el evento es una línea fuera de formato.
        texto = f"CANARIO_Q12_INICIO\n2026-11-25T00:02:30Z ERROR canario.otro:{cola}\nCANARIO_Q12_FIN\n"
        self.assertIn("fuera de formato", L.analizar_q12(texto, ventanas)[1])


class CarpetaYPortapapeles(unittest.TestCase):
    def test_carpeta_personal_con_las_dos_barras(self):
        lit = L.literales_carpeta_personal("C:\\Users\\Persona")
        self.assertEqual(lit["carpeta_personal_barras"], "C:/Users/Persona")
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "salida.txt").write_text("ruta C:/Users/Persona/AppData\n", encoding="utf-8")
            reales, faltan = L.escanear_con_centinela(d, lit, [])
            self.assertEqual((reales, faltan), ({"salida.txt": ["carpeta_personal_barras"]}, []))

    def test_portapapeles(self):
        self.assertTrue(L.evaluar_portapapeles({"AllowClipboardHistory": 0, "AllowCrossDeviceClipboard": 0})[0])
        for valores in ({}, {"AllowClipboardHistory": 0}, {"AllowClipboardHistory": 0, "AllowCrossDeviceClipboard": 1}):
            confirmado, texto = L.evaluar_portapapeles(valores)
            self.assertFalse(confirmado, valores)
            self.assertIn("declaracion del autor", texto)

    def test_aviso_visible_y_declaracion_obligatoria(self):
        salida = SalidaFalsa()
        ctx = SimpleNamespace(args=SimpleNamespace(portapapeles_sin_historial=True), salida=salida)
        L.confirmar_portapapeles(ctx, leer=lambda: {"AllowClipboardHistory": None, "AllowCrossDeviceClipboard": None})
        self.assertTrue(any(x.startswith("   AVISO PORTAPAPELES: ") for x in salida.lineas))
        self.assertIs(salida.resumen["portapapeles_confirmado_por_registro"], False)
        with self.assertRaises(L.Parada):
            L.confirmar_portapapeles(SimpleNamespace(args=SimpleNamespace(portapapeles_sin_historial=False),
                                                     salida=SalidaFalsa()), leer=dict)


class SalidaFalsa:
    def __init__(self):
        self.lineas, self.filas, self.resumen, self.veredictos = [], [], {}, {}

    def p(self, texto):
        self.lineas.append(texto)

    def veredicto(self, prueba, v, texto):
        self.veredictos[prueba] = (v, texto)

    def fila(self, *args, **kwargs):
        self.filas.append(args)


class ConexionRed(Falsa):
    def __init__(self, red):
        super().__init__()
        self.red = red


class OrdenP1(unittest.TestCase):
    """prueba_p1 con conexiones falsas: B abre su TLS antes y envía sus 5
    justo después de la 61.ª de A."""

    def test_orden_real(self):
        llamadas, n_a, t = [], [0], [60.5]
        reloj = SimpleNamespace(ahora=lambda: 30.0, dormir_hasta=lambda *a, **k: True)

        def peticion(con, reloj_, metodo, ruta, cuerpo=None, cabeceras=(), **k):
            llamadas.append((con.red, metodo, ruta))
            t[0] += 0.01
            if con.red == "A" and ruta == L.RUTA_SEGUIMIENTO:
                n_a[0] += 1
                res = r404(t[0]) if n_a[0] <= 60 else r429(t[0])
            else:
                res = r404(t[0], red=con.red)
            res["ms"] = 10.0
            return res

        ctx = SimpleNamespace(args=SimpleNamespace(rol=None, frontera_utc=None), reloj=reloj, salida=SalidaFalsa(),
                              conexion=lambda red, sitio="api": ConexionRed(red),
                              consultar_ip=lambda red: {"A": "198.51.100.1", "B": "203.0.113.1"}[red])
        with mock.patch.object(L, "peticion", peticion), \
                mock.patch.object(L, "abrir_prueba", lambda c, p: {"a1": (0.0, 0.3), "ips": {}, "inicio_local": 0}), \
                mock.patch.object(L, "cerrar_prueba", lambda c, p, e: ((0.0, 0.3), "")), \
                mock.patch.object(L, "esperar_frontera", lambda *a, **k: 60.0):
            L.prueba_p1(ctx)
        posts = [red for red, metodo, ruta in llamadas if ruta == L.RUTA_SEGUIMIENTO]
        self.assertEqual(llamadas[0], ("B", "GET", L.RUTA_SALUD))
        self.assertEqual(posts, ["A"] * 61 + ["B"] * 5 + ["A"] * 9)
        self.assertEqual(ctx.salida.veredictos["P1"][0], "PASA")


class RolesYCombinar(unittest.TestCase):
    def test_roles_en_argumentos(self):
        self.assertEqual(L.redes_de("p1", "a"), "A")
        self.assertEqual(L.redes_de("p6", "b"), "B")
        base = ["--destino", "produccion", "--franja-autorizada", "19:00-21:00", "--origen-a", "192.168.1.2"]
        with self.assertRaises(L.Parada):
            L.validar_argumentos(L.analizar_argumentos(["--prueba", "p1", "--rol", "a", *base]))
        with self.assertRaises(L.Parada):
            L.validar_argumentos(L.analizar_argumentos(["--prueba", "p2", "--rol", "a", *base]))
        L.validar_argumentos(L.analizar_argumentos(["--prueba", "p1", "--rol", "a", "--frontera-utc", "19:30", *base]))

    def preparar(self, d, head_b="abc", ip_b="203.0.113.20", b_429=False):
        a = [r404(62.0 + i * 0.05) for i in range(60)] + [r429(66.0 + i * 0.05) for i in range(10)]
        b = [r404(92.0 + i * 0.05, red="B") for i in range(5)]
        if b_429:
            b[4] = r429(92.3, red="B")
        for nombre, rol, head, filas in (("a", "a", "abc", a), ("b", "b", head_b, b)):
            (d / nombre).mkdir()
            resumen = {"head": head, "porcelana_vacia": True, "rol": rol, "prueba": "p1",
                       "filas_combinar": L.filas_para_combinar(filas, (0.0, 0.0))}
            (d / nombre / "resumen.json").write_text(json.dumps(resumen), encoding="utf-8")
        (d / "ips_a.txt").write_text("2026-11-25T19:00:00 p1 A 198.51.100.10\n", encoding="utf-8")
        (d / "ips_b.txt").write_text(f"2026-11-25T19:00:00 p1 B {ip_b}\n", encoding="utf-8")
        args = SimpleNamespace(combinar=(str(d / "a"), str(d / "b")), ips_a=str(d / "ips_a.txt"),
                               ips_b=str(d / "ips_b.txt"), p0_revisado=True)
        return SimpleNamespace(args=args, salida=SalidaFalsa(), patrones_fuga=[])

    def test_combinar_p1(self):
        with tempfile.TemporaryDirectory() as d:
            ctx = self.preparar(pathlib.Path(d))
            L.combinar(ctx)
            self.assertEqual(ctx.salida.veredictos["P1"][0], "PASA")
        with tempfile.TemporaryDirectory() as d:
            ctx = self.preparar(pathlib.Path(d), b_429=True)
            L.combinar(ctx)
            self.assertEqual(ctx.salida.veredictos["P1"][0], "FALLA")

    def test_combinar_se_niega(self):
        for cambios in ({"head_b": "otro"}, {"ip_b": "198.51.100.10"}):
            with tempfile.TemporaryDirectory() as d, self.assertRaises(L.Parada, msg=cambios):
                L.combinar(self.preparar(pathlib.Path(d), **cambios))

    def preparar_p6(self, d, control_b, revisado):
        """P6 con dos roles: A con 60 x 404 y 10 x 429 en una ventana, B con 60
        x 404 de 50 ms. control_b es el p5_control del resumen de b (o None
        para que no conste) y revisado, la declaración del rol a (C6)."""
        a = [r404(62.0 + i * 0.05) for i in range(60)] + [r429(66.0 + i * 0.05) for i in range(10)]
        b = [dict(r404(62.0 + i * 0.4, red="B"), ms=50.0) for i in range(60)]
        for nombre, filas in (("a", a), ("b", b)):
            (d / nombre).mkdir()
            resumen = {"head": "abc", "porcelana_vacia": True, "rol": nombre, "prueba": "p6",
                       "filas_combinar": L.filas_para_combinar(filas, (0.0, 0.0)),
                       "p6": {"parada": None}, "p6_rol": {"descartes": 0, "retraso_ok": True}}
            if nombre == "b" and control_b is not None:
                resumen["p5_control"] = control_b
            if nombre == "a" and revisado:
                resumen["p5_control_b_revisado"] = True
            (d / nombre / "resumen.json").write_text(json.dumps(resumen), encoding="utf-8")
        (d / "ips_a.txt").write_text("2026-11-25T22:00:00 p6 A 198.51.100.10\n", encoding="utf-8")
        (d / "ips_b.txt").write_text("2026-11-25T22:00:00 p6 B 203.0.113.20\n", encoding="utf-8")
        args = SimpleNamespace(combinar=(str(d / "a"), str(d / "b")), ips_a=str(d / "ips_a.txt"),
                               ips_b=str(d / "ips_b.txt"), p0_revisado=True)
        return SimpleNamespace(args=args, salida=SalidaFalsa(), patrones_fuga=[])

    def test_combinar_p6_exige_el_p5_de_control_del_rol_b(self):
        ok = {"ok": True, "texto": "P5 de control: p50 400.000 ms <= 642.0, sin errores ni 429"}
        # Control positivo: con el control de b en ok y la declaración de a,
        # el veredicto de siempre (PASA con estas filas).
        with tempfile.TemporaryDirectory() as d:
            ctx = self.preparar_p6(pathlib.Path(d), ok, True)
            L.combinar(ctx)
            if ctx.salida.veredictos.get("P6", ("",))[0] != "PASA":
                self.fail(f"SIN CONCLUSION: el control positivo no da PASA: {ctx.salida.veredictos}")
        casos = {"b sin p5_control": (None, True),
                 "b con ok False": ({"ok": False, "texto": "P5 de control: p50 700.000 ms > 642.0"}, True),
                 "a sin --p5-control-b-revisado": (ok, False)}
        for nombre, (control_b, revisado) in casos.items():
            with tempfile.TemporaryDirectory() as d:
                ctx = self.preparar_p6(pathlib.Path(d), control_b, revisado)
                L.combinar(ctx)
                self.assertEqual(ctx.salida.veredictos["P6"][0], "SIN CONCLUSION", nombre)

    def test_p5_control_b_revisado_en_argumentos(self):
        self.assertTrue(L.analizar_argumentos(["--prueba", "p6", "--p5-control-b-revisado"]).p5_control_b_revisado)
        self.assertFalse(L.analizar_argumentos(["--prueba", "p6"]).p5_control_b_revisado)


class RespuestaFalsa:
    status = 413

    def getheaders(self):
        return [("Content-Type", "application/json")]

    def read(self, n):
        return C413


class ConexionP3(Falsa):
    def __init__(self, respuesta):
        super().__init__()
        self.respuesta = respuesta

    def putrequest(self, *a, **k):
        pass

    def putheader(self, *a):
        pass

    def endheaders(self, cuerpo=None):
        raise ConnectionResetError("reset durante el envio")

    def getresponse(self):
        if self.respuesta is None:
            raise ConnectionResetError("reset al leer")
        return self.respuesta


class PeticionP3(unittest.TestCase):
    def test_reset_al_enviar_y_413_leido(self):
        con = ConexionP3(RespuestaFalsa())
        res = L.peticion_p3(con, L.Reloj(), b"x" * 10)
        self.assertEqual(res["estado"], 413)
        self.assertEqual(res["cuerpo"], C413)
        self.assertIn("envio: ConnectionResetError", res["error"])
        self.assertIsNotNone(res["segundos"])
        self.assertTrue(con.cerrada)
        # Control: si tampoco se puede leer, no hay estado ni tiempo.
        con = ConexionP3(None)
        res = L.peticion_p3(con, L.Reloj(), b"x" * 10)
        self.assertEqual((res["estado"], res["segundos"]), (0, None))
        self.assertTrue(con.cerrada)


# ---------------------------------------------------------------------------
# Tanda 2 del bloque 1: B1(i) (inicio de la petición), B1(ii) (copias) y P3
# ---------------------------------------------------------------------------
class ConexionSinRed(Falsa):
    """putrequest lanza OSError, que peticion captura: no hay respuesta."""

    def putrequest(self, *a, **k):
        raise OSError("sin red")


class RespuestaFija:
    def __init__(self, estado, cabeceras, cuerpo):
        self.status, self._cabeceras, self._cuerpo = estado, cabeceras, cuerpo

    def getheaders(self):
        return list(self._cabeceras)

    def read(self, n):
        return self._cuerpo

    def isclosed(self):
        return True


class ConexionConRespuesta(Falsa):
    def __init__(self, respuesta):
        super().__init__()
        self.respuesta = respuesta

    def putrequest(self, *a, **k):
        pass

    def putheader(self, *a):
        pass

    def endheaders(self, cuerpo=None):
        pass

    def getresponse(self):
        return self.respuesta


class InicioDeLaPeticion(unittest.TestCase):
    RELOJ = SimpleNamespace(ahora=lambda: 500.0)

    def test_peticion_con_inicio(self):
        r_ = L.peticion(ConexionSinRed(), self.RELOJ, "POST", "/x", inicio=123.0)
        self.assertEqual(r_["inicio"], 123.0)
        self.assertEqual(r_["error"], "OSError")
        # Control: sin inicio, el del reloj.
        self.assertEqual(L.peticion(ConexionSinRed(), self.RELOJ, "POST", "/x")["inicio"], 500.0)

    def test_enviar_seguimiento(self):
        cab = [(k, v) for k, v in SEGURIDAD.items()] + [("Retry-After", "30")]
        r_ = L.enviar_seguimiento(ConexionConRespuesta(RespuestaFija(429, cab, C429)), self.RELOJ, 123.0)
        self.assertEqual(r_["inicio"], 123.0)
        self.assertIs(r_["es_429"], True)
        self.assertEqual(r_["retry_after"], 30)
        # Control: con un 404, ni es_429 ni Retry-After.
        r_ = L.enviar_seguimiento(ConexionConRespuesta(RespuestaFija(404, [], C404)), self.RELOJ, 123.0)
        self.assertIs(r_["es_429"], False)
        self.assertEqual(r_["retry_after"], -1)


ESTRES_LANZAR = pathlib.Path(__file__).resolve().parent.parent / "estres" / "lanzar.py"
COPIADAS = ("ventana_de_peticion", "contar_por_ip_ventana", "retry_after_valido", "veredicto_l3", "control_l3",
            "asignacion_factible", "maximo_deslizante", "percentil", "buscar_en_bytes", "escanear_fichero",
            "veredicto_fuga")


def funciones_de(ruta):
    arbol = ast.parse(pathlib.Path(ruta).read_text(encoding="utf-8"))
    return arbol, {n.name: n for n in arbol.body if isinstance(n, ast.FunctionDef)}


def huella_funcion(nodo):
    """Argumentos y cuerpo sin la docstring, por ast.dump (sin posiciones)."""
    cuerpo = nodo.body
    if cuerpo and isinstance(cuerpo[0], ast.Expr) and isinstance(cuerpo[0].value, ast.Constant) \
            and isinstance(cuerpo[0].value.value, str):
        cuerpo = cuerpo[1:]
    return ast.dump(nodo.args) + "|" + "|".join(ast.dump(n) for n in cuerpo)


def constantes_de(arbol):
    return {t.id: ast.dump(n.value) for n in arbol.body if isinstance(n, ast.Assign)
            for t in n.targets if isinstance(t, ast.Name)}


class CopiasIgualesQueEstres(unittest.TestCase):
    """B1(ii): las funciones copiadas de tests/estres/lanzar.py son iguales (por
    ast, sin importar el otro lanzador): un cambio en una sola copia se ve aquí."""

    def test_cuerpos_y_constantes_iguales(self):
        arbol_p, propias = funciones_de(L.__file__)
        arbol_e, de_estres = funciones_de(ESTRES_LANZAR)
        mayusculas = set()
        for nombre in COPIADAS:
            self.assertIn(nombre, propias)
            self.assertIn(nombre, de_estres)
            self.assertEqual(huella_funcion(propias[nombre]), huella_funcion(de_estres[nombre]), nombre)
            mayusculas |= {n.id for n in ast.walk(propias[nombre]) if isinstance(n, ast.Name) and n.id.isupper()}
        # Si las copias usan alguna constante, vale lo mismo en los dos ficheros.
        c_p, c_e = constantes_de(arbol_p), constantes_de(arbol_e)
        for nombre in sorted(mayusculas):
            self.assertEqual(c_p.get(nombre), c_e.get(nombre), nombre)
        # Control: un mutante en memoria (el primer > cambiado por >=) da distinto.
        mutante = copy.deepcopy(propias["veredicto_l3"])
        compara = next((n for n in ast.walk(mutante) if isinstance(n, ast.Compare) and isinstance(n.ops[0], ast.Gt)),
                       None)
        if compara is None:
            self.fail("SIN CONCLUSION: el mutante no encuentra ningun >")
        compara.ops[0] = ast.GtE()
        self.assertNotEqual(huella_funcion(mutante), huella_funcion(de_estres["veredicto_l3"]))

    @staticmethod
    def asignacion(arbol, nombre):
        return next((n for n in arbol.body if isinstance(n, ast.Assign)
                     and any(isinstance(t, ast.Name) and t.id == nombre for t in n.targets)), None)

    def mutante_de_constante(self, nombre, viejo, nuevo):
        """El nodo de producción con su literal de texto cambiado (viejo por
        nuevo): tiene que dar un ast.dump distinto del de estrés."""
        arbol_p, _ = funciones_de(L.__file__)
        arbol_e, _ = funciones_de(ESTRES_LANZAR)
        nodo_p, nodo_e = self.asignacion(arbol_p, nombre), self.asignacion(arbol_e, nombre)
        if nodo_p is None or nodo_e is None:
            self.fail(f"SIN CONCLUSION: {nombre} no esta en los dos lanzadores")
        mutante = copy.deepcopy(nodo_p)
        constante = next((n for n in ast.walk(mutante) if isinstance(n, ast.Constant)
                          and isinstance(n.value, (str, bytes)) and viejo in n.value), None)
        if constante is None:
            self.fail(f"SIN CONCLUSION: el mutante de {nombre} no encuentra {viejo!r}")
        constante.value = constante.value.replace(viejo, nuevo)
        self.assertNotEqual(ast.dump(mutante.value), ast.dump(nodo_e.value), nombre)

    def test_patron_codigo_igual_con_su_mutante(self):
        c_p = constantes_de(funciones_de(L.__file__)[0])
        c_e = constantes_de(funciones_de(ESTRES_LANZAR)[0])
        self.assertIsNotNone(c_p.get("PATRON_CODIGO"))
        self.assertEqual(c_p.get("PATRON_CODIGO"), c_e.get("PATRON_CODIGO"))
        self.mutante_de_constante("PATRON_CODIGO", b"{7}", b"{6}")

    def test_patron_head_igual_con_su_mutante(self):
        c_p = constantes_de(funciones_de(L.__file__)[0])
        c_e = constantes_de(funciones_de(ESTRES_LANZAR)[0])
        self.assertIsNotNone(c_p.get("PATRON_HEAD"))
        self.assertEqual(c_p.get("PATRON_HEAD"), c_e.get("PATRON_HEAD"))
        # El literal, además, es el de 40 hexadecimales (el repo es sha1).
        self.assertEqual(L.PATRON_HEAD.pattern, "[0-9a-f]{40}")
        self.mutante_de_constante("PATRON_HEAD", "{40}", "{64}")

    def test_formas_codificadas_igual_sin_el_import_local(self):
        _, propias = funciones_de(L.__file__)
        _, de_estres = funciones_de(ESTRES_LANZAR)
        sin_import = copy.deepcopy(propias["formas_codificadas"])
        cuerpo = sin_import.body
        if cuerpo and isinstance(cuerpo[0], ast.Expr) and isinstance(cuerpo[0].value, ast.Constant):
            cuerpo = cuerpo[1:]
        primera = ast.unparse(cuerpo[0]) if cuerpo else ""
        if primera != "import urllib.parse":
            self.fail(f"la primera sentencia de formas_codificadas no es 'import urllib.parse': {primera!r}")
        sin_import.body = cuerpo[1:]
        self.assertEqual(huella_funcion(sin_import), huella_funcion(de_estres["formas_codificadas"]))
        # Mutante: sin quote_plus, distinto.
        mutante = copy.deepcopy(sin_import)
        conjunto = next((n for n in ast.walk(mutante) if isinstance(n, ast.Set)), None)
        if conjunto is None:
            self.fail("SIN CONCLUSION: el mutante no encuentra el conjunto de formas")
        conjunto.elts = [e for e in conjunto.elts if "quote_plus" not in ast.unparse(e)]
        self.assertNotEqual(huella_funcion(mutante), huella_funcion(de_estres["formas_codificadas"]))

    def test_ninguna_cita_de_lineas_de_estres(self):
        patron = re.compile(r"tests/estres/(?:test_)?lanzar\.py:\d")
        # Control: el patrón casa con una cita de las de antes.
        if patron.search("Copia de tests/estres/" + "lanzar.py:3506-3513.") is None:
            self.fail("SIN CONCLUSION: el patron no casa con una cita de lineas")
        carpeta = pathlib.Path(__file__).resolve().parent
        for nombre in ("lanzar.py", "b1_causa_p6.py", "test_lanzar.py"):
            texto = (carpeta / nombre).read_text(encoding="utf-8")
            # Esta prueba escribe la cita de control a trozos para no encontrarse a sí misma.
            self.assertIsNone(patron.search(texto), nombre)

    def test_la_copia_de_c1_da_lo_mismo(self):
        # Mismos casos literales que tests/estres/test_lanzar.py (C1EnTresNiveles).
        def filas(inicios):
            return [{"ip": "a", "inicio": t, "fin": t + 0.05, "estado": 404} for t in inicios]
        ambiguas = [{"ip": "a", "inicio": 119.99, "fin": 120.05, "estado": 404}] * 3
        v1, v2 = filas([60 + i * 0.5 for i in range(59)]), filas([121 + i * 0.5 for i in range(59)])
        self.assertEqual(L.veredicto_l3(L.contar_por_ip_ventana(v1 + v2 + ambiguas, 60, 404), 60)[0], "FALLA")
        self.assertEqual(L.veredicto_l3(L.contar_por_ip_ventana(v1 + v2 + ambiguas[:2], 60, 404), 60)[0],
                         "SIN CONCLUSION")
        self.assertEqual(L.asignacion_factible({1: 61}, [], 60), 1)
        self.assertIsNone(L.asignacion_factible({}, [(1, 2), (2, 3), (1, 2)], 1))


# Fuentes mínimas literales de app/principal.py para P3 (no se leen del repo).
PRINCIPAL_VIEJO = '''import contextlib

from app import bd


@contextlib.asynccontextmanager
async def ciclo_de_vida(app):
    pool = bd.crear_pool()
    limitador_api = None
    try:
        app.state.pool = pool
        yield
    finally:
        pool.close()


def otra():
    return 1
'''
PRINCIPAL_NUEVO = '''import contextlib

from app import bd


@contextlib.asynccontextmanager
async def ciclo_de_vida(app):
    pool = bd.crear_pool()
    limitador_api = None
    tarea_resumen = None
    try:
        # Un comentario no cuenta.
        semaforo_hash, limitador_hash = personal.crear_mamparo()
        if fallo := personal.comprobar_mamparo(semaforo_hash, limitador_hash):
            registro.error("ARRANQUE BLOQUEADO: mamparo_hashes: %s", fallo)
            raise verificacion_arranque.ArranqueBloqueado("mamparo_hashes")
        resumen_saturacion = personal.ResumenSaturacion()
        tarea_resumen = resumen_saturacion.lanzar_tarea()
        app.state.pool = pool
        app.state.semaforo_hash = semaforo_hash
        app.state.limitador_hash = limitador_hash
        app.state.resumen_saturacion = resumen_saturacion
        yield
    finally:
        if tarea_resumen is not None:
            await resumen_saturacion.parar_tarea(tarea_resumen)
        pool.close()


def otra():
    return 1
'''
H6 = "        app.state.semaforo_hash = semaforo_hash\n"
H9 = "        if tarea_resumen is not None:\n            await resumen_saturacion.parar_tarea(tarea_resumen)\n"


class ComprobacionPreviaP3(unittest.TestCase):
    def comparar(self, nuevo):
        # Control "igual": el par literal con las 9 en su sitio da (True, True). Si no,
        # el comparador no es de fiar y el resultado sería SIN CONCLUSION.
        if L.comparar_principal(PRINCIPAL_VIEJO, PRINCIPAL_NUEVO)[:2] != (True, True):
            self.fail("SIN CONCLUSION: el par de control no da igual")
        return L.comparar_principal(PRINCIPAL_VIEJO, nuevo)

    def test_viejo_frente_a_nuevo_con_las_nueve(self):
        self.assertEqual(self.comparar(PRINCIPAL_NUEVO)[:2], (True, True))

    def test_import_dentro_del_try(self):
        nuevo = PRINCIPAL_NUEVO.replace("        app.state.pool = pool\n",
                                        "        import asyncio\n        app.state.pool = pool\n")
        self.assertEqual(self.comparar(nuevo)[:2], (False, True))

    def test_import_arriba(self):
        nuevo = PRINCIPAL_NUEVO.replace("import contextlib\n", "import anyio\nimport contextlib\n")
        self.assertEqual(self.comparar(nuevo)[:2], (True, False))

    def test_else_en_la_sentencia_3(self):
        nuevo = PRINCIPAL_NUEVO.replace(
            '            raise verificacion_arranque.ArranqueBloqueado("mamparo_hashes")\n',
            '            raise verificacion_arranque.ArranqueBloqueado("mamparo_hashes")\n'
            '        else:\n            pool.max_size = 1\n')
        self.assertFalse(self.comparar(nuevo)[0])

    def test_sentencia_6_cambiada(self):
        nuevo = PRINCIPAL_NUEVO.replace(H6, "        app.state.semaforo_hash = None\n")
        dentro, _, motivo = self.comparar(nuevo)
        self.assertFalse(dentro)
        self.assertIn("sentencia 6", motivo)

    def test_sentencia_duplicada(self):
        nuevo = PRINCIPAL_NUEVO.replace(H6, H6 + H6)
        self.assertFalse(self.comparar(nuevo)[0])

    def test_huella_fuera_de_su_sitio(self):
        # La 6 fuera del try (entre la 1 y el try): la 1 ya no va justo antes del try.
        fuera = PRINCIPAL_NUEVO.replace(H6, "").replace("    tarea_resumen = None\n    try:\n",
                                                         "    tarea_resumen = None\n    app.state.semaforo_hash = "
                                                         "semaforo_hash\n    try:\n")
        self.assertFalse(self.comparar(fuera)[0])
        # La 9 en el body del try (antes del yield) en vez de en el finally.
        al_body = PRINCIPAL_NUEVO.replace(H9, "").replace("        yield\n", H9 + "        yield\n")
        self.assertFalse(self.comparar(al_body)[0])

    def git_falso(self, diff=(0, "", ""), **cambios):
        """git falso enrutado por (orden, ruta). cambios sustituye la
        respuesta de una ruta: principal_viejo, principal_nuevo, rutas_viejo,
        rutas_nuevo o blob. Una llamada no prevista hace fallar la prueba."""
        respuestas = {("show", "5bd462a:app/principal.py"): (0, PRINCIPAL_VIEJO, ""),
                      ("show", "HEAD:app/principal.py"): (0, PRINCIPAL_NUEVO, ""),
                      ("show", "5bd462a:app/rutas_personal.py"): (0, RUTAS_VIEJO, ""),
                      ("show", "HEAD:app/rutas_personal.py"): (0, RUTAS_NUEVO, ""),
                      ("rev-parse", "HEAD:app/personal.py"): (0, BLOB_PERSONAL + "\n", "")}
        claves = {"principal_viejo": ("show", "5bd462a:app/principal.py"),
                  "principal_nuevo": ("show", "HEAD:app/principal.py"),
                  "rutas_viejo": ("show", "5bd462a:app/rutas_personal.py"),
                  "rutas_nuevo": ("show", "HEAD:app/rutas_personal.py"),
                  "blob": ("rev-parse", "HEAD:app/personal.py")}
        for nombre, valor in cambios.items():
            respuestas[claves[nombre]] = valor
        llamadas = []

        def git(*args):
            llamadas.append(args)
            if args == ("diff", "--name-status", "--no-renames", "5bd462a", "HEAD"):
                return diff
            if args not in respuestas:
                raise AssertionError(f"llamada a git no prevista: {args}")
            return respuestas[args]
        return git, llamadas

    def test_diff_vacio_no_es_parada_y_show_vacio_si(self):
        git, llamadas = self.git_falso()
        self.assertIn("P3 previa", L.comprobar_diff_p6(git))
        self.assertEqual(llamadas, [("diff", "--name-status", "--no-renames", "5bd462a", "HEAD"),
                                    ("show", "5bd462a:app/principal.py"), ("show", "HEAD:app/principal.py"),
                                    ("show", "5bd462a:app/rutas_personal.py"), ("show", "HEAD:app/rutas_personal.py"),
                                    ("rev-parse", "HEAD:app/personal.py")])
        git, _ = self.git_falso(principal_nuevo=(0, "", ""))
        with self.assertRaises(L.Parada):
            L.comprobar_diff_p6(git)

    def test_rc_distinto_de_cero_es_parada(self):
        git, _ = self.git_falso(diff=(128, "", "fatal: bad revision"))
        with self.assertRaises(L.Parada):
            L.comprobar_diff_p6(git)
        git, _ = self.git_falso(principal_viejo=(128, "", "fatal: path"))
        with self.assertRaises(L.Parada):
            L.comprobar_diff_p6(git)
        # Control: con rc 0 y el diff de los tres ficheros permitidos, no hay Parada.
        git, _ = self.git_falso(diff=(0, "M\tapp/personal.py\nM\tapp/principal.py\nM\tapp/rutas_personal.py\n", ""))
        self.assertIn("P3 previa", L.comprobar_diff_p6(git))

    def test_diff_rutas_personal_y_blob_con_el_falso(self):
        # Control positivo: todo bien da el texto, con las dos partes nuevas.
        git, _ = self.git_falso()
        texto = L.comprobar_diff_p6(git)
        if "P3 previa" not in texto:
            self.fail("SIN CONCLUSION: el control con todo bien no da P3 previa")
        self.assertIn("rutas_personal: solo las 3 rutas de A2; personal.py: blob de cbc31d4", texto)
        casos = {
            "diff con app/rutas_web.py": {"diff": (0, "M\tapp/rutas_web.py\n", "")},
            "instalar_errores cambiado en HEAD": {"rutas_nuevo": (0, RUTAS_NUEVO.replace(LINEA_SATURADO, LINEA_SATURADO
                                                                                          + LINEA_EXTRA), "")},
            "blob distinto": {"blob": (0, "0" * 40 + "\n", "")},
            "blob vacio": {"blob": (0, "", "")},
            "show de rutas con rc 128": {"rutas_viejo": (128, "", "fatal: path")},
            "show de rutas vacio": {"rutas_nuevo": (0, "", "")},
        }
        for nombre, cambios in casos.items():
            git, _ = self.git_falso(**cambios)
            with self.assertRaises(L.Parada, msg=nombre):
                L.comprobar_diff_p6(git)

    def test_diff_real_de_cbc31d4(self):
        # Sobre el repo, con HEAD cambiado por cbc31d4 (el commit de A2 con el
        # que se escribieron los literales): no tiene que dar Parada.
        rc, _, _ = L.git("rev-parse", "--verify", "cbc31d4^{commit}")
        if rc != 0:
            self.fail("SIN CONCLUSION: git no disponible")
        texto = L.comprobar_diff_p6(lambda *a: L.git(*[x.replace("HEAD", "cbc31d4") for x in a]))
        self.assertIn("rutas_personal: solo las 3 rutas de A2", texto)

    def test_ficheros_prohibidos(self):
        for linea in ("M\tapp/rutas_web.py", "M\tapp/invisibles.py", "A\tapp/plantillas/x.html", "M\tdb/Dockerfile",
                      "M\tdespliegue/traefik/canario.yml", "M\t.dockerignore", "M\tproxy/x", "M\tREADME.md",
                      "M\tspa/x.ts", "D\tapp/personal.py", "T\tapp/principal.py", "A\tapp/nuevo.py", "M\tdocsx/a",
                      'M\t"app/\\303\\261.py"', "M\tCLAUDE.md", "X\tfoo"):
            self.assertTrue(L.ficheros_prohibidos([linea]), linea)
        self.assertEqual(L.ficheros_prohibidos(["D\tapp/personal.py"]), ["D app/personal.py: solo se admite M"])
        self.assertEqual(L.ficheros_prohibidos(["M\tREADME.md"]),
                         ["M README.md: fuera de lo permitido desde 5bd462a"])
        # Control: lo permitido no da motivos.
        self.assertEqual(L.ficheros_prohibidos(["M\tapp/personal.py", "M\tapp/principal.py", "M\tapp/rutas_personal.py",
                                                "M\tdocs/x.md", "A\ttests/estres/n.py", "D\ttests/x.py", ""]), [])


# Fuentes mínimas literales de app/rutas_personal.py para P3 (copiadas a mano de
# 5bd462a y cbc31d4, recortadas; no se leen del repo ni de L.RUTAS_A2).
BLOB_PERSONAL = "452d2fb078fc8397ded9b7a297de5240be9686f4"
LINEA_SATURADO = "    aplicacion.add_exception_handler(personal.Saturado, _manejador(503, MENSAJE_SATURADO))\n"
LINEA_EXTRA = "    aplicacion.add_exception_handler(Exception, _manejador(500, MENSAJE_SATURADO))\n"
RUTAS_COMUN = '''

def yo(peticion: Request, sesion: SesionPersonal):
    return JSONResponse(content={"email": sesion.email})


def instalar_errores(aplicacion):
    aplicacion.add_exception_handler(personal.CredencialesNoValidas, _manejador(401, MENSAJE_CREDENCIALES))
''' + LINEA_SATURADO
RUTAS_VIEJO = '''"""Rutas del personal.

Las rutas son síncronas (def).
"""
import logging

from app import personal


@router.post("/activacion")
def activar(datos: Activacion, peticion: Request):
    estado = peticion.app.state
    pendiente = personal.activar(estado.pool, estado.claves, datos.token, datos.contrasena)
    return JSONResponse(content={"secreto_totp": pendiente.secreto_totp, "uri_totp": pendiente.uri_totp})


@router.post("/sesiones", status_code=201)
def iniciar_sesion(datos: Login, peticion: Request):
    estado = peticion.app.state
    dispositivo = datos.token_dispositivo
    if peticion.state.navegador:
        if dispositivo is not None:
            return _error(422)
        dispositivo = peticion.state.cookies.get(COOKIE_DISPOSITIVO) or None
    acceso = personal.iniciar_sesion(estado.pool, estado.claves, datos.empresa, datos.email, datos.contrasena,
                                     datos.codigo_totp, dispositivo)
    return respuesta_con_tokens(peticion, acceso, 201)


@router.post("/contrasena")
def cambiar_contrasena(datos: CambioContrasena, peticion: Request, sesion: SesionPersonal):
    estado = peticion.app.state
    return respuesta_con_tokens(peticion, personal.cambiar_contrasena(
        estado.pool, estado.claves, sesion, datos.contrasena_actual, datos.contrasena_nueva, datos.codigo_totp))
''' + RUTAS_COMUN
ACTIVAR_NUEVO = '''@router.post("/activacion")
async def activar(datos: Activacion, peticion: Request):
    estado = peticion.app.state
    # Calcula un Argon2: por el mamparo (ver la cabecera).
    pendiente = await personal.en_mamparo(estado, personal.activar, estado.pool, estado.claves, datos.token,
                                          datos.contrasena)
    return JSONResponse(content={"secreto_totp": pendiente.secreto_totp, "uri_totp": pendiente.uri_totp})
'''
SESION_NUEVO = '''@router.post("/sesiones", status_code=201)
async def iniciar_sesion(datos: Login, peticion: Request):
    estado = peticion.app.state
    dispositivo = datos.token_dispositivo
    if peticion.state.navegador:
        # En el navegador el dispositivo viaja en su cookie; en el cuerpo
        # sería un segundo sitio del que leerlo.
        if dispositivo is not None:
            return _error(422)
        dispositivo = peticion.state.cookies.get(COOKIE_DISPOSITIVO) or None
    # Por el mamparo (ver la cabecera): un 503 por falta de turno sale aquí,
    # antes de resolver la empresa y de reservar el intento.
    acceso = await personal.en_mamparo(estado, personal.iniciar_sesion, estado.pool, estado.claves, datos.empresa,
                                       datos.email, datos.contrasena, datos.codigo_totp, dispositivo)
    return respuesta_con_tokens(peticion, acceso, 201)
'''
RUTAS_NUEVO = '''"""Rutas del personal.

Las rutas son síncronas (def). Salvo las tres que calculan un hash de
contraseña, que pasan por el mamparo global del login.
"""
import logging

from app import personal


''' + ACTIVAR_NUEVO + '''

''' + SESION_NUEVO + '''

@router.post("/contrasena")
async def cambiar_contrasena(datos: CambioContrasena, peticion: Request, sesion: SesionPersonal):
    estado = peticion.app.state
    # Dos Argon2 (verificar la actual y crear la nueva) con un solo turno del
    # mamparo: dentro van uno detrás de otro (ver la cabecera).
    acceso = await personal.en_mamparo(estado, personal.cambiar_contrasena, estado.pool, estado.claves, sesion,
                                       datos.contrasena_actual, datos.contrasena_nueva, datos.codigo_totp)
    return respuesta_con_tokens(peticion, acceso)
''' + RUTAS_COMUN


class ComparadorRutasPersonal(unittest.TestCase):
    def comparar(self, nuevo):
        # Control "igual": el par literal (cambian el docstring y las 3 rutas)
        # da igual. Si no, el comparador no es de fiar: SIN CONCLUSION.
        if L.comparar_rutas_personal(RUTAS_VIEJO, RUTAS_NUEVO)[0] is not True:
            self.fail("SIN CONCLUSION: el par de control de rutas_personal no da igual")
        return L.comparar_rutas_personal(RUTAS_VIEJO, nuevo)

    def test_control_viejo_frente_a_nuevo(self):
        self.assertEqual(self.comparar(RUTAS_NUEVO), (True, "solo cambian las 3 rutas de A2 (y el docstring del modulo)"))

    def test_solo_el_docstring_cambiado_da_igual(self):
        # Decisión documentada: la cabecera de A2 no cambia la conducta y no se vigila.
        nuevo = RUTAS_NUEVO.replace("pasan por el mamparo global del login.", "pasan por otro sitio.")
        self.assertNotEqual(nuevo, RUTAS_NUEVO)
        self.assertTrue(self.comparar(nuevo)[0])

    def test_cambios_que_dan_distinto(self):
        mutantes = {
            "instalar_errores con una linea mas": RUTAS_NUEVO.replace(LINEA_SATURADO, LINEA_SATURADO + LINEA_EXTRA),
            "Saturado con 500": RUTAS_NUEVO.replace("_manejador(503, MENSAJE_SATURADO)",
                                                    "_manejador(500, MENSAJE_SATURADO)"),
            "iniciar_sesion sin en_mamparo": RUTAS_NUEVO.replace(
                "acceso = await personal.en_mamparo(estado, personal.iniciar_sesion, estado.pool, estado.claves, "
                "datos.empresa,", "acceso = await personal.iniciar_sesion(estado.pool, estado.claves, datos.empresa,"),
            "dos rutas en otro orden": RUTAS_NUEVO.replace(ACTIVAR_NUEVO + "\n\n" + SESION_NUEVO,
                                                           SESION_NUEVO + "\n\n" + ACTIVAR_NUEVO),
            "un import arriba": RUTAS_NUEVO.replace("import logging\n", "import anyio\nimport logging\n"),
            "una cuarta ruta pasada a async": RUTAS_NUEVO.replace("\ndef yo(", "\nasync def yo("),
            "una ruta duplicada": RUTAS_NUEVO + "\n\n" + ACTIVAR_NUEVO,
        }
        for nombre, nuevo in mutantes.items():
            self.assertNotEqual(nuevo, RUTAS_NUEVO, f"el mutante no cambia nada: {nombre}")
            igual, _motivo = self.comparar(nuevo)
            self.assertFalse(igual, nombre)
        self.assertEqual(self.comparar(mutantes["dos rutas en otro orden"])[1], "las 3 rutas de A2 cambian de orden")
        self.assertEqual(self.comparar(mutantes["iniciar_sesion sin en_mamparo"])[1],
                         "la ruta iniciar_sesion no es la de A2")
        self.assertEqual(self.comparar(mutantes["instalar_errores con una linea mas"])[1],
                         "rutas_personal cambia fuera de las 3 rutas de A2")

    def test_literales_del_lanzador(self):
        self.assertEqual(L.NOMBRES_RUTAS_A2, ("activar", "iniciar_sesion", "cambiar_contrasena"))
        self.assertEqual(L.BLOB_PERSONAL_P3, BLOB_PERSONAL)
        self.assertEqual(L.LIBRES_P3, ("tests/", "docs/"))
        self.assertEqual(L.COMPARADOS_P3, ("app/personal.py", "app/principal.py", "app/rutas_personal.py"))


# ---------------------------------------------------------------------------
# C4 (tanda 4b, O2 con la enmienda v2.1). Oráculos literales escritos aquí.
# ---------------------------------------------------------------------------
CONTROL_C4 = "eed2618e9f202072c6aeedfab339405f26c7f193e9bff181cf4f145d72db3c68"
# Los bytes del control, escritos a mano (el oráculo independiente del script).
BYTES_CONTROL_C4 = b"a.py\x002\x00x\n" + b"b/c.py\x003\x00\xc3\xb3\n"
HEAD_C4 = "1" * 40
IMAGEN_C4 = "sha256:" + "ab" * 32
STARTED_C4 = "2026-11-25T19:03:05.5Z"
HASH_C4 = "c" * 64
# Dockerfile:64 y docker-compose.yml:285-290, copiados a mano.
ENTRYPOINT_C4 = ["uvicorn", "app.principal:aplicacion", "--port", "8000", "--no-access-log", "--no-server-header"]
CMD_C4 = ["--host", "10.88.0.4", "--proxy-headers", "--forwarded-allow-ips", "10.88.0.2"]
LINEA_CMD_C4 = ('CMD ["uvicorn","app.principal:aplicacion","--port","8000","--no-access-log","--no-server-header"] '
                '["--host","10.88.0.4","--proxy-headers","--forwarded-allow-ips","10.88.0.2"]')
ORDEN_C4 = ("head", "porcelana", "api", "imagen", "cmd", "control", "hash")
RAIZ_REPO = pathlib.Path(__file__).resolve().parents[2]


def bloque_c4(orden=ORDEN_C4, extra=(), **cambios):
    lineas = {"head": f"HEAD {HEAD_C4}", "porcelana": "PORCELANA_BYTES 0", "api": f"API {STARTED_C4} 0 {IMAGEN_C4}",
              "imagen": f"IMAGEN {IMAGEN_C4}", "cmd": LINEA_CMD_C4, "control": f"CONTROL_HASH_APP {CONTROL_C4}",
              "hash": f"HASH_APP 35 {HASH_C4}"}
    lineas.update(cambios)
    return "\n".join(["CANARIO_C4_INICIO", *[lineas[k] for k in orden], *extra, "CANARIO_C4_FIN"]) + "\n"


def correr_script(argumentos, entrada=None):
    """El literal SCRIPT_HASH_APP con python -I -B y lista de argumentos,
    sin pasar por las funciones del lanzador."""
    r_ = subprocess.run([sys.executable, "-I", "-B", "-c", L.SCRIPT_HASH_APP, *argumentos], input=entrada,
                        capture_output=True, timeout=120, check=False)
    return r_.returncode, r_.stdout.decode("ascii", "replace").strip(), r_.stderr.decode("utf-8", "replace")


def arbol_de_control(raiz):
    """a.py = x\\n y b/c.py = ó\\n en UTF-8: el mismo contenido que --control."""
    (raiz / "b").mkdir(parents=True)
    (raiz / "a.py").write_bytes(b"x\n")
    (raiz / "b" / "c.py").write_bytes(b"\xc3\xb3\n")


class ScriptHashApp(unittest.TestCase):
    def test_control_y_oraculo_independiente(self):
        self.assertEqual(hashlib.sha256(BYTES_CONTROL_C4).hexdigest(), CONTROL_C4)
        self.assertEqual(L.CONTROL_HASH_APP, CONTROL_C4)
        self.assertEqual(correr_script(["--control"])[:2], (0, "CONTROL_HASH_APP " + CONTROL_C4))

    def test_solo_ascii_y_sin_comillas_simples(self):
        self.assertTrue(L.SCRIPT_HASH_APP.isascii())
        self.assertNotIn("'", L.SCRIPT_HASH_APP)
        # Control: el script sí tiene lo que se busca (no es una cadena vacía).
        self.assertIn("CONTROL_HASH_APP", L.SCRIPT_HASH_APP)

    def test_arbol_y_exclusiones(self):
        with tempfile.TemporaryDirectory() as d:
            raiz = pathlib.Path(d) / "app"
            arbol_de_control(raiz)
            if correr_script([str(raiz)])[:2] != (0, "HASH_APP 2 " + CONTROL_C4):
                self.fail("SIN CONCLUSION: el arbol de control no da HASH_APP 2 con el literal")
            # Lo que excluye .dockerignore no cambia el resultado.
            (raiz / "__pycache__").mkdir()
            (raiz / "__pycache__" / "m.cpython-312.pyc").write_bytes(b"\x00pyc")
            for nombre in (".gitkeep", "x.pem", ".env", ".env.local", "x.key", "x.p12", "x.pfx", "y.pyc"):
                (raiz / "b" / nombre).write_bytes(b"secreto")
            (raiz / "b" / ".env").unlink()
            (raiz / "b" / ".env").mkdir()
            (raiz / "b" / ".env" / "z").write_bytes(b"secreto")
            self.assertEqual(correr_script([str(raiz)])[:2], (0, "HASH_APP 2 " + CONTROL_C4))

    def test_un_cambio_da_distinto(self):
        casos = {"un byte cambiado": lambda raiz: (raiz / "a.py").write_bytes(b"y\n"),
                 "un fichero mas": lambda raiz: (raiz / "d.py").write_bytes(b""),
                 "renombrado": lambda raiz: (raiz / "b" / "c.py").rename(raiz / "b" / "d.py")}
        for nombre, cambio in casos.items():
            with self.subTest(nombre), tempfile.TemporaryDirectory() as d:
                raiz = pathlib.Path(d) / "app"
                arbol_de_control(raiz)
                if correr_script([str(raiz)])[:2] != (0, "HASH_APP 2 " + CONTROL_C4):
                    self.fail("SIN CONCLUSION: el arbol de control no da el literal")
                cambio(raiz)
                rc, linea, _ = correr_script([str(raiz)])
                self.assertEqual(rc, 0)
                self.assertRegex(linea, r"^HASH_APP \d+ [0-9a-f]{64}$")
                self.assertNotIn(CONTROL_C4, linea)

    def test_lista_valida_y_rechazos(self):
        valido = b"a.py\x002\x00x\n"
        # Controles: el registro válido da su hash (hashlib sobre los mismos
        # bytes) y los dos del control dan el literal.
        if correr_script(["--lista"], valido)[:2] != (0, "HASH_APP 1 " + hashlib.sha256(valido).hexdigest()):
            self.fail("SIN CONCLUSION: el registro valido no da su hash")
        self.assertEqual(correr_script(["--lista"], BYTES_CONTROL_C4)[:2], (0, "HASH_APP 2 " + CONTROL_C4))
        # El orden de la entrada no importa: se ordena por la ruta.
        self.assertEqual(correr_script(["--lista"], b"b/c.py\x003\x00\xc3\xb3\n" + b"a.py\x002\x00x\n")[:2],
                         (0, "HASH_APP 2 " + CONTROL_C4))
        rechazos = {"bytes de mas": valido + b"zz", "contenido incompleto": b"a.py\x002\x00x",
                    "sin longitud": b"a.py\x002", "ruta vacia": b"\x002\x00x\n", "ruta absoluta": b"/a.py\x002\x00x\n",
                    "ruta con ..": b"b/../a.py\x002\x00x\n", "ruta con componente vacio": b"b//a.py\x002\x00x\n",
                    "ruta duplicada": valido + valido, "longitud con cero delante": b"a.py\x0002\x00x\n",
                    "longitud con signo": b"a.py\x00+2\x00x\n", "longitud con espacio": b"a.py\x00 2\x00x\n",
                    "longitud vacia": b"a.py\x00\x00x\n"}
        for nombre, datos in rechazos.items():
            with self.subTest(nombre):
                rc, linea, error = correr_script(["--lista"], datos)
                self.assertNotEqual(rc, 0)
                self.assertEqual(linea, "")
                self.assertIn("HASH_APP: ", error)

    def ejecutar_con_doble(self, raiz, nombre, modo):
        """(B) de S2: el literal tal cual, con exec en un espacio de nombres
        propio; os.lstat devuelve `modo` solo para `nombre`. El resto es real.

        Límite declarado (O-1 de QA): prueba la decisión del script, no que
        islink detecte un enlace real ni cómo trata el sistema de ficheros un
        enlace (eso es de la biblioteca estándar y del sistema operativo; el
        oráculo real es el ensayo del VPS). Como ntpath.islink y
        posixpath.islink llaman a os.lstat, el doble activa a la vez la rama de
        islink y la de S_ISREG, y la prueba no distingue cuál de las dos para el
        script; el mensaje es el mismo, así que el oráculo no cambia."""
        real = os.lstat

        def doble(ruta, *a, **k):
            if os.path.basename(os.fspath(ruta)) == nombre:
                return SimpleNamespace(st_mode=modo | 0o644, st_reparse_tag=0)
            return real(ruta, *a, **k)
        salida, errores, codigo = io.StringIO(), io.StringIO(), 0
        with mock.patch.object(sys, "argv", ["-c", str(raiz)]), mock.patch.object(os, "lstat", doble), \
                contextlib.redirect_stdout(salida), contextlib.redirect_stderr(errores):
            try:
                exec(L.SCRIPT_HASH_APP, {"__name__": "__main__"})  # noqa: S102 - el literal del propio repo
            except SystemExit as e:
                codigo = e.code
        return codigo, salida.getvalue().strip(), errores.getvalue()

    def test_s2_lo_que_no_es_un_fichero_normal_con_doble(self):
        with tempfile.TemporaryDirectory() as d:
            raiz = pathlib.Path(d) / "app"
            arbol_de_control(raiz)
            if self.ejecutar_con_doble(raiz, "a.py", stat.S_IFREG)[:2] != (0, "HASH_APP 2 " + CONTROL_C4):
                self.fail("SIN CONCLUSION: con el doble sobre un fichero normal el script no da el literal")
            codigo, linea, error = self.ejecutar_con_doble(raiz, "a.py", stat.S_IFLNK)
        self.assertNotIn(codigo, (0, None))
        self.assertIn("HASH_APP: no es un fichero normal (enlace u otro tipo): a.py", error)
        self.assertNotIn("HASH_APP", linea)

    def test_s2_enlace_a_directorio(self):
        with tempfile.TemporaryDirectory() as d:
            raiz, otro = pathlib.Path(d) / "app", pathlib.Path(d) / "otro"
            arbol_de_control(raiz)
            otro.mkdir()
            if correr_script([str(raiz)])[:2] != (0, "HASH_APP 2 " + CONTROL_C4):
                self.fail("SIN CONCLUSION: el arbol de control no da el literal")
            try:
                if sys.platform == "win32":
                    import _winapi
                    _winapi.CreateJunction(str(otro), str(raiz / "j"))
                else:
                    os.symlink(otro, raiz / "j", target_is_directory=True)
            except OSError:
                self.fail("SIN CONCLUSION: no se pudo crear el enlace")
            rc, linea, error = correr_script([str(raiz)])
        self.assertNotEqual(rc, 0)
        self.assertIn("HASH_APP: enlace a directorio: j", error)
        self.assertEqual(linea, "")

    def test_s2_enlace_real_a_fichero_informativo(self):
        with tempfile.TemporaryDirectory() as d:
            raiz = pathlib.Path(d) / "app"
            arbol_de_control(raiz)
            try:
                os.symlink(raiz / "a.py", raiz / "l.py")
            except OSError as e:
                if getattr(e, "winerror", None) == 1314:
                    self.skipTest("SIN CONCLUSION (informativo): sin privilegio para crear enlaces; la rama la cubre "
                                  "la prueba con doble")
                self.fail(f"SIN CONCLUSION: no se pudo crear el enlace ({type(e).__name__})")
            rc, linea, error = correr_script([str(raiz)])
        self.assertNotEqual(rc, 0)
        self.assertIn("HASH_APP: no es un fichero normal (enlace u otro tipo): l.py", error)
        self.assertEqual(linea, "")


class OrdenC4EnElReadme(unittest.TestCase):
    def setUp(self):
        self.readme = (pathlib.Path(__file__).resolve().parent / "README.md").read_text(encoding="utf-8")

    def test_sincronia_con_el_lanzador(self):
        self.assertIn(L.orden_c4_vps(), self.readme)
        self.assertIn(L.orden_ensayo_enlace_vps(), self.readme)
        orden = L.orden_c4_vps()
        for fragmento in ("CANARIO_C4_INICIO", "python -I -B -c '", "; echo CANARIO_C4_FIN", "-uall",
                          "' /srv/app)", "' --control)", "[ -n \"$c\" ]"):
            self.assertIn(fragmento, orden, fragmento)
            self.assertIn(fragmento, self.readme, fragmento)
        self.assertNotIn("-u root", orden)

    def test_el_script_del_readme_da_el_control(self):
        # Q2: oráculo independiente del lanzador. Se extrae el script del README
        # y se ejecuta con python -I -B y subprocess en lista.
        marca = "python -I -B -c '"
        if marca not in self.readme:
            self.fail("SIN CONCLUSION: el README no tiene la orden C4")
        inicio = self.readme.index(marca) + len(marca)
        extraido = self.readme[inicio:self.readme.index("'", inicio)]
        r_ = subprocess.run([sys.executable, "-I", "-B", "-c", extraido, "--control"], capture_output=True,
                            timeout=120, check=False)
        self.assertEqual(r_.returncode, 0)
        self.assertEqual(r_.stdout.decode("ascii").strip(), "CONTROL_HASH_APP " + CONTROL_C4)


class BloqueC4(unittest.TestCase):
    def test_analiza_el_bloque_valido(self):
        b = L.analizar_bloque_c4(bloque_c4())
        if not b["formato_valido"]:
            self.fail(f"SIN CONCLUSION: el bloque de control no se analiza: {b['motivo']}")
        self.assertEqual((b["head"], b["porcelana_bytes"], b["api"], b["imagen"], b["entrypoint"], b["cmd"],
                          b["control"], b["n"], b["hash"]),
                         (HEAD_C4, 0, (STARTED_C4, 0, IMAGEN_C4), IMAGEN_C4, ENTRYPOINT_C4, CMD_C4, CONTROL_C4, 35,
                          HASH_C4))
        # Con CRLF, igual que P4.
        self.assertTrue(L.analizar_bloque_c4(bloque_c4().replace("\n", "\r\n"))["formato_valido"])

    def test_rechazos(self):
        if not L.analizar_bloque_c4(bloque_c4())["formato_valido"]:
            self.fail("SIN CONCLUSION: el bloque de control no se analiza")
        casos = {
            "HEAD de 39": bloque_c4(head="HEAD " + "1" * 39),
            "HEAD de 64": bloque_c4(head="HEAD " + "1" * 64),
            "IMAGEN sin sha256:": bloque_c4(imagen="IMAGEN " + "ab" * 32),
            "una octava linea": bloque_c4(extra=("HASH_APP 35 " + HASH_C4,)),
            "orden cambiado": bloque_c4(orden=("porcelana", "head", "api", "imagen", "cmd", "control", "hash")),
            "una interrogacion": bloque_c4(porcelana="PORCELANA_BYTES 0?"),
            "sin la linea API": bloque_c4(orden=("head", "porcelana", "imagen", "cmd", "control", "hash")),
            "CMD con texto detras": bloque_c4(cmd=LINEA_CMD_C4 + " x"),
            "CMD con un solo JSON": bloque_c4(cmd='CMD ["uvicorn"]'),
            "CMD con un numero": bloque_c4(cmd='CMD ["uvicorn"] [8000]'),
            "StartedAt fuera de formato": bloque_c4(api=f"API ayer 0 {IMAGEN_C4}"),
            "PORCELANA_BYTES con cero delante": bloque_c4(porcelana="PORCELANA_BYTES 00"),
            "texto ajeno": bloque_c4(extra=("[sudo] password for x:",)),
        }
        for nombre, texto in casos.items():
            with self.subTest(nombre):
                self.assertFalse(L.analizar_bloque_c4(texto)["formato_valido"])

    def comparar(self, texto=None, head=HEAD_C4, hash_local="HASH_APP 35 " + HASH_C4, entrypoint=ENTRYPOINT_C4,
                 cmd=CMD_C4, api_p4=(STARTED_C4, 0, IMAGEN_C4)):
        b = L.analizar_bloque_c4(texto or bloque_c4())
        if not b["formato_valido"]:
            self.fail(f"SIN CONCLUSION: el bloque de la prueba no se analiza: {b['motivo']}")
        return L.comparar_c4(b, head, hash_local, list(entrypoint), list(cmd), api_p4)

    def test_comparar_control_y_cada_motivo(self):
        ok, motivo = self.comparar()
        if not ok:
            self.fail(f"SIN CONCLUSION: el control no da ok: {motivo}")
        self.assertTrue(motivo.startswith("C4: HEAD " + HEAD_C4), motivo)
        otra_imagen = "sha256:" + "ab" * 31 + "ac"
        casos = {
            "C4: el control del script de hash no da el literal: el bloque no sale de este script":
                {"texto": bloque_c4(control="CONTROL_HASH_APP " + CONTROL_C4[:-1] + "0")},
            "C4: el arbol del VPS no esta limpio (PORCELANA_BYTES 1)":
                {"texto": bloque_c4(porcelana="PORCELANA_BYTES 1")},
            "C4: el HEAD local no es un commit": {"head": "1" * 64},
            "C4: el HEAD del VPS no es el HEAD local": {"head": "2" * 40},
            "C4: la linea IMAGEN no es la {{.Image}} de la linea API del mismo bloque":
                {"texto": bloque_c4(imagen="IMAGEN " + otra_imagen)},
            "C4: la imagen en marcha no es la {{.Image}} de P4": {"api_p4": (STARTED_C4, 0, otra_imagen)},
            "C4: la linea API no es la de la relectura de P4 (StartedAt o RestartCount)":
                {"api_p4": ("2026-11-25T19:03:05.6Z", 0, IMAGEN_C4)},
            "C4: el ENTRYPOINT del contenedor no es el del Dockerfile de HEAD":
                {"entrypoint": [x for x in ENTRYPOINT_C4 if x != "--no-access-log"]},
            "C4: el Cmd del contenedor no es el command de la API de docker compose config":
                {"cmd": ["--host", "10.88.0.4", "--proxy-headers", "--forwarded-allow-ips", "*"]},
            "C4: el numero de ficheros de /srv/app (35) no es el de app/ del HEAD (36)":
                {"hash_local": "HASH_APP 36 " + HASH_C4},
            "C4: el codigo de /srv/app del contenedor no es el app/ del HEAD (hash distinto)":
                {"hash_local": "HASH_APP 35 " + "c" * 63 + "d"},
        }
        for esperado, cambios in casos.items():
            with self.subTest(esperado):
                self.assertEqual(self.comparar(**cambios), (False, esperado))
        # RestartCount distinto, con su motivo.
        self.assertEqual(self.comparar(api_p4=(STARTED_C4, 1, IMAGEN_C4))[1],
                         "C4: la linea API no es la de la relectura de P4 (StartedAt o RestartCount)")
        # Sin P4 (P0), la imagen de P4 no se mira; la del propio bloque, sí.
        self.assertTrue(self.comparar(api_p4=None)[0])
        self.assertFalse(self.comparar(texto=bloque_c4(imagen="IMAGEN " + otra_imagen), api_p4=None)[0])


class ReferenciaC4DesdeGit(unittest.TestCase):
    SHA_A, SHA_C = "1" * 40, "2" * 40

    def git_b(self, ls_tree):
        contenidos = {self.SHA_A: b"x\n", self.SHA_C: b"\xc3\xb3\n"}

        def falso(*args, entrada=None):
            if args == ("ls-tree", "-r", "-z", "HEAD", "--", "app"):
                return 0, ls_tree
            if args[:2] == ("cat-file", "blob") and args[2] in contenidos:
                return 0, contenidos[args[2]]
            raise AssertionError(f"llamada a git no prevista: {args}")
        return falso

    def ls_tree(self, modo_a=b"100644", tipo_a=b"blob"):
        return (modo_a + b" " + tipo_a + b" " + self.SHA_A.encode() + b"\tapp/a.py\x00"
                + b"100644 blob " + self.SHA_C.encode() + b"\tapp/b/c.py\x00")

    def test_registros_y_hash_de_la_lista(self):
        datos = L.registros_app_de_head(self.git_b(self.ls_tree()))
        self.assertEqual(datos, BYTES_CONTROL_C4)
        self.assertEqual(correr_script(["--lista"], datos)[:2], (0, "HASH_APP 2 " + CONTROL_C4))
        # 100755 también es un fichero normal.
        self.assertEqual(L.registros_app_de_head(self.git_b(self.ls_tree(b"100755"))), BYTES_CONTROL_C4)

    def test_enlace_o_submodulo_es_parada(self):
        if L.registros_app_de_head(self.git_b(self.ls_tree())) != BYTES_CONTROL_C4:
            self.fail("SIN CONCLUSION: el control con 100644 no da los bytes literales")
        for modo, tipo in ((b"120000", b"blob"), (b"160000", b"commit")):
            with self.subTest(modo=modo), self.assertRaises(L.Parada) as ctx:
                L.registros_app_de_head(self.git_b(self.ls_tree(modo, tipo)))
            self.assertIn("enlace o un submodulo", str(ctx.exception))
        with self.assertRaises(L.Parada):
            L.registros_app_de_head(lambda *a, entrada=None: (128, b""))

    def test_entrypoint_de_head(self):
        def git_con(texto, rc=0):
            return lambda *a: (rc, texto, "")
        control = ("FROM x\n# ENTRYPOINT en un comentario no cuenta\n"
                   'ENTRYPOINT ["uvicorn", "app.principal:aplicacion", "--port", "8000", "--no-access-log", '
                   '"--no-server-header"]\n')
        if L.entrypoint_de_head(git_con(control)) != ENTRYPOINT_C4:
            self.fail("SIN CONCLUSION: el Dockerfile de control no da el ENTRYPOINT literal")
        for nombre, texto in {"forma shell": "ENTRYPOINT uvicorn app.principal:aplicacion\n",
                              "dos lineas": control + 'ENTRYPOINT ["otro"]\n', "ninguna": "FROM x\n",
                              "lista con un numero": 'ENTRYPOINT ["uvicorn", 8000]\n'}.items():
            with self.subTest(nombre), self.assertRaises(L.Parada):
                L.entrypoint_de_head(git_con(texto))
        with self.assertRaises(L.Parada):
            L.entrypoint_de_head(git_con("", rc=128))

    def test_entrypoint_real_de_head(self):
        rc, _, _ = L.git("rev-parse", "--verify", "HEAD")
        if rc != 0:
            self.fail("SIN CONCLUSION: git no disponible")
        self.assertEqual(L.entrypoint_de_head(), ENTRYPOINT_C4)

    def test_comando_api_compose(self):
        vistas = []

        def ejecutar(salida, rc=0):
            def falso(args, timeout=120):
                vistas.append(list(args))
                return rc, salida, "no se imprime"
            return falso
        resuelto = json.dumps({"services": {"api": {"command": CMD_C4}}, "secrets": {"x": {"file": "/ruta"}}})
        if L.comando_api_compose(ejecutar(resuelto)) != CMD_C4:
            self.fail("SIN CONCLUSION: el control no da el command literal")
        self.assertEqual(vistas[0], ["docker", "compose", "-f", str(RAIZ_REPO / "docker-compose.yml"), "-f",
                                     str(RAIZ_REPO / "compose.produccion.yaml"), "config", "--format", "json"])
        for nombre, (salida, rc) in {"rc 1": (resuelto, 1), "sin api": ('{"services": {}}', 0),
                                     "no es JSON": ("x", 0),
                                     "command en texto": ('{"services": {"api": {"command": "--host x"}}}', 0)}.items():
            with self.subTest(nombre), self.assertRaises(L.Parada) as ctx:
                L.comando_api_compose(ejecutar(salida, rc))
            # S5c: ni la salida ni el stderr de compose van al motivo.
            self.assertNotIn("no se imprime", str(ctx.exception))
            self.assertNotIn("/ruta", str(ctx.exception))

    def test_hash_app_de_head_real(self):
        # Q3: con app/ sucio o con ignorados que entrarían, SIN CONCLUSION (no FALLA).
        r_ = subprocess.run(["git", "-C", str(RAIZ_REPO), "status", "--porcelain", "--", "app"], capture_output=True,
                            timeout=60, check=False)
        i_ = subprocess.run(["git", "-C", str(RAIZ_REPO), "ls-files", "--others", "--ignored", "--exclude-standard",
                             "--", "app"], capture_output=True, timeout=60, check=False)
        if r_.returncode != 0 or i_.returncode != 0:
            self.fail("SIN CONCLUSION: git no disponible")
        if r_.stdout.strip():
            self.fail("SIN CONCLUSION: app/ tiene cambios sin commitear: el arbol no es el HEAD")
        entran = [x for x in i_.stdout.decode("utf-8", "replace").splitlines()
                  if x and "__pycache__" not in x.split("/") and not x.endswith(".pyc")]
        if entran:
            self.fail(f"SIN CONCLUSION: hay ignorados en app/ que no son __pycache__: {entran}")
        linea = L.hash_app_de_head()
        self.assertRegex(linea, r"^HASH_APP 35 [0-9a-f]{64}$")
        self.assertEqual(correr_script([str(RAIZ_REPO / "app")])[:2], (0, linea))


def ctx_c4(c4_entrada="c4.txt", **args):
    base = {"rol": None, "p0_nota": None, "p0_revisado": True, "c4_entrada": c4_entrada,
            "portapapeles_sin_historial": True, "p4_anterior": "p4.txt", "p4_entrada": "p4_relectura.txt"}
    base.update(args)
    return SimpleNamespace(produccion=True, args=SimpleNamespace(**base), salida=SalidaFalsa(),
                           conexion=lambda red, sitio="api": Falsa(), reloj=SimpleNamespace(ahora=lambda: 0.0))


def parches_referencia_c4(pila, textos):
    """Lo que C4 lee del PC y del disco, sustituido por literales."""
    pila.enter_context(mock.patch.object(L, "confirmar_portapapeles", lambda c, leer=None: None))
    pila.enter_context(mock.patch.object(L, "leer_bloque", lambda ruta: textos[ruta]))
    pila.enter_context(mock.patch.object(L, "comprobar_control_hash_local", lambda: None))
    pila.enter_context(mock.patch.object(L, "head_git", lambda: HEAD_C4))
    pila.enter_context(mock.patch.object(L, "hash_app_de_head", lambda: "HASH_APP 35 " + HASH_C4))
    pila.enter_context(mock.patch.object(L, "entrypoint_de_head", lambda: list(ENTRYPOINT_C4)))
    pila.enter_context(mock.patch.object(L, "comando_api_compose", lambda: list(CMD_C4)))


class C4EnRelecturaYP0(unittest.TestCase):
    ANALISIS_P4: ClassVar[dict] = {"veredicto": "PASA", "motivo": "x", "started_at": STARTED_C4, "restart_count": 0,
                                   "image": IMAGEN_C4, "formato_valido": False}

    def relectura(self, c4):
        ctx = ctx_c4()
        with contextlib.ExitStack() as pila:
            parches_referencia_c4(pila, {"p4.txt": "", "p4_relectura.txt": "", "c4.txt": c4})
            pila.enter_context(mock.patch.object(L, "analizar_bloque_p4", lambda texto: dict(self.ANALISIS_P4)))
            L.relectura_api(ctx)
        return ctx

    def test_relectura_api_con_c4_bueno_y_malo(self):
        ctx = self.relectura(bloque_c4())
        c4 = [x for x in ctx.salida.lineas if x.startswith("   C4: ")]
        if len(c4) != 1:
            self.fail(f"SIN CONCLUSION: el control no publica la linea C4: {ctx.salida.lineas}")
        self.assertIn("   | CANARIO_C4_INICIO", ctx.salida.lineas)
        self.assertIs(ctx.salida.resumen["c4_p6"]["ok"], True)
        malos = {"C4: el HEAD del VPS no es el HEAD local": bloque_c4(head="HEAD " + "2" * 40),
                 "C4: la linea API no es la de la relectura de P4 (StartedAt o RestartCount)":
                     bloque_c4(api=f"API {STARTED_C4} 1 {IMAGEN_C4}"),
                 "C4: bloque rechazado": bloque_c4(extra=("x",))}
        for motivo, texto in malos.items():
            with self.subTest(motivo), self.assertRaises(L.Parada) as e:
                self.relectura(texto)
            self.assertTrue(str(e.exception).startswith(motivo), str(e.exception))
        # Sin --c4-entrada, también Parada.
        with contextlib.ExitStack() as pila, self.assertRaises(L.Parada):
            parches_referencia_c4(pila, {"p4.txt": "", "p4_relectura.txt": ""})
            pila.enter_context(mock.patch.object(L, "analizar_bloque_p4", lambda texto: dict(self.ANALISIS_P4)))
            L.relectura_api(ctx_c4(c4_entrada=None))

    def p0(self, c4_entrada="c4.txt", texto=None):
        ctx = ctx_c4(c4_entrada=c4_entrada, p0_nota="nota libre \xf1")
        with contextlib.ExitStack() as pila:
            parches_referencia_c4(pila, {"c4.txt": texto or bloque_c4()})
            pila.enter_context(mock.patch.object(L, "abrir_prueba", lambda c, p: {"ips": {}, "a1": (0.0, 0.3)}))
            pila.enter_context(mock.patch.object(L, "cerrar_prueba", lambda c, p, e: ((0.0, 0.3), "")))
            pila.enter_context(mock.patch.object(L, "peticion", lambda *a, **k: {"estado": 200,
                                                                                  "cuerpo": b'{"estado":"ok"}'}))
            L.prueba_p0(ctx)
        return ctx

    def test_p0_rotulo_y_c4(self):
        # Q4, control positivo: con un bloque válido, C4 no deja SIN CONCLUSION.
        ctx = self.p0()
        if ctx.salida.veredictos["P0"][0] != "HECHO":
            self.fail(f"SIN CONCLUSION: el control no da HECHO: {ctx.salida.veredictos}")
        self.assertIn("   P0, nota del autor: nota libre ", ctx.salida.lineas)
        self.assertFalse([x for x in ctx.salida.lineas if "Traefik, nota del autor" in x])
        self.assertIn("   | CANARIO_C4_INICIO", ctx.salida.lineas)
        # Sin --c4-entrada, o con un bloque que no coincide, SIN CONCLUSION con el motivo.
        sin = self.p0(c4_entrada=None)
        self.assertEqual(sin.salida.veredictos["P0"],
                         ("SIN CONCLUSION", "C4: falta --c4-entrada (el bloque C4 recien leido del VPS)"))
        otro = self.p0(texto=bloque_c4(porcelana="PORCELANA_BYTES 3"))
        self.assertEqual(otro.salida.veredictos["P0"],
                         ("SIN CONCLUSION", "C4: el arbol del VPS no esta limpio (PORCELANA_BYTES 3)"))

    def test_c4_entrada_en_argumentos(self):
        self.assertEqual(L.analizar_argumentos(["--prueba", "p6", "--c4-entrada", "x.txt"]).c4_entrada, "x.txt")
        self.assertIsNone(L.analizar_argumentos(["--prueba", "p6"]).c4_entrada)


if __name__ == "__main__":
    unittest.main()
