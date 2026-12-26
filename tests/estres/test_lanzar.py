"""Pruebas de las funciones puras de tests/estres/lanzar.py (sin Docker):

    python -m unittest tests/estres/test_lanzar.py

Cada oráculo es un literal escrito aquí, no derivado de las constantes del
lanzador que se prueba (160 MiB = 167772160, 19456 KiB, 2 hashes, 256 MiB =
268435456, 64 MiB = 67108864). Cada comprobación negativa lleva su control
positivo en la misma prueba: si el positivo falla, la prueba falla (el
resultado sería SIN CONCLUSION, nunca un PASA vacío).
"""
import contextlib
import copy
import csv
import hashlib
import io
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest
from typing import ClassVar
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import diagnosticar_memoria as DIAG
import lanzar as L
import sonda_descartes

MIB = 1048576
ID_API = "a" * 64
ID_API_NUEVO = "b" * 64
ID_PG = "c" * 64
ID_K6 = "d" * 64

# --- Literales medidos del plan v4.2 (no se derivan de lanzar.py) -------------
# M2: cabecera del CSV de k6 v2.3.0 con 'check' en systemTags (m2.js, sin
# K6_CSV_TIME_FORMAT), medidas_v4_25nov/m2.csv, 25/11/2026. Sin columna error.
CABECERA_M2 = ("metric_name,timestamp,metric_value,check,error_code,expected_response,method,name,proto,scenario,"
               "status,extra_tags,metadata")
# Cabecera real de L4 con fases.js del commit c7791e6 (sin 'check'): primera
# línea de rep1/pico_rep1/k6.csv de canario_estres_salida_px5x7po1, k6 v2.3.0,
# 24/11/2026.
CABECERA_L4 = ("metric_name,timestamp,metric_value,error_code,expected_response,method,name,proto,scenario,status,"
               "extra_tags,metadata")
# Fila checks real del humo previo de L4 (misma salida, línea 48055 del k6.csv).
FILA_CHECKS_L4 = "checks,1795546507075,1.000000,,,,,,humo_previo,,ruta=humo,"
# Fila checks de M4 con la cabecera M2 (medidas_v4_25nov/m4.csv, k6 v2.3.0 con
# K6_CSV_TIME_FORMAT=unix_milli, 25/11/2026).
FILA_CHECKS_M4 = "checks,1795596322789,1.000000,humo_previo: x,,,,,,default,,,"
# M4-real: cabecera de l3.js (sin 'check') y fila http_req_duration de una
# petición fallida de L3b (status 0, proto vacío, error_code 1050),
# medidas_v4_25nov/fila_status0_l3b_rep1.csv, k6 v2.3.0, 25/11/2026.
CABECERA_L3B = ("metric_name,timestamp,metric_value,error_code,expected_response,method,name,proto,scenario,status,"
                "extra_tags,metadata")
FILA_M4_REAL = ("http_req_duration,1795592728795,15000.393788,1050,false,POST,login_email,,login_ataque,0,"
                "ip=198.18.5.119&ruta=login_email&fase=carga,")
# Peticiones de setup() de l3.js, fuera de todo escenario (scenario vacío), con la
# cabecera de l3.js (CABECERA_L3B): medidas_v4_25nov/filas_setup_l3_l3b.csv, copia
# de canario_estres_salida_anx_ifad/rep1/l3_rep1/k6.csv:3 y de
# canario_estres_salida_ky1_5amj/rep1/l3b_rep1/k6.csv:7 y :16, k6 v2.3.0,
# 25/11/2026 (enmienda v4.3, punto 1).
FILAS_SETUP_L3 = (
    "http_req_duration,1795556284245,1.864927,1405,false,POST,http://caddy:8080/salud,HTTP/1.1,,405,,",
    "http_req_duration,1795592410286,1.888676,1405,false,POST,http://caddy:8080/salud,HTTP/1.1,,405,,",
    "http_req_duration,1795592410293,6.870392,,true,GET,http://caddy:8080/seguimiento,HTTP/1.1,,200,,",
)
# Un 404 de L4 con error_code 1404 y la cabecera de L4 (CABECERA_L4):
# medidas_v4_25nov/fila_404_l4_rep1.csv, copia de
# canario_estres_salida_px5x7po1/rep1/pico_rep1/k6.csv:31, k6 v2.3.0, 24/11/2026.
FILA_404_L4 = ("http_req_duration,1795546367107,39.437354,1404,false,POST,seguimiento,HTTP/1.1,seguimiento__cal,404,"
               "ruta=seguimiento&fase=cal,")
# Cabecera real del CSV de la sonda de descartes (sonda_descartes.csv de
# canario_estres_salida_px5x7po1, k6 v2.3.0, 24/11/2026).
CABECERA_SONDA = "metric_name,timestamp,metric_value,name,scenario,status,extra_tags,metadata"
# Etiquetas de la imagen de la API (M1-bis: docker image inspect
# canario_estres-api:latest, 25/11/2026) y del lector (M1-contenedor: docker ps
# --format {{.Labels}} de canario_estres_lector_3 durante L3b, 25/11/2026).
ETIQUETAS_IMAGEN_API = {"com.docker.compose.project": "canario_estres", "com.docker.compose.service": "api",
                        "com.docker.compose.version": "5.1.4"}
ETIQUETAS_LECTOR = ("canario.estres=lector,com.docker.compose.project=canario_estres,com.docker.compose.service=api,"
                    "com.docker.compose.version=5.1.4,desktop.docker.io/ports.scheme=v2")
# Nombre del servidor de la sonda con el prefijo del lanzador
# (PREFIJO_EFIMEROS = PROYECTO + "_", lanzar.py:261 del commit c7791e6). Se
# escribe sin barra inicial porque así llega, según se supone, el atributo name
# de docker events. Procedencia: M5 del 25/11/2026 (PENDIENTE, sin medir; enmienda
# v4.3, punto 6). Si la M5 diera una barra, este literal y los eventos de las
# pruebas cambian con ella.
NOMBRE_SERVIDOR_SONDA = "canario_estres_sonda_lento"


def ev(accion, ident=ID_API, t=100.0, clase="canario", codigo=None, servicio="api"):
    return {"id": ident, "accion": accion, "t": t, "clase": clase, "servicio": servicio, "nombre": servicio,
            "codigo": codigo}


def cg(anon=0, swap=0, swapcached=0, inode=1, oom=0, oom_kill=0):
    return {"anon": anon, "swapcached": swapcached, "swap_current": swap, "inode": inode, "oom": oom,
            "oom_kill": oom_kill, "file": 0, "kernel": 0, "pids": 1, "pico": None, "swap_pico": None}


class HoraMotor(unittest.TestCase):
    def test_z_y_desfase(self):
        self.assertEqual(L.hora_motor("2026-11-22T10:00:00Z"), 1795341600.0)
        self.assertEqual(L.hora_motor("2026-11-22T10:00:00.5Z"), 1795341600.5)
        # 11:00 en +01:00 es la misma hora que 10:00Z.
        self.assertEqual(L.hora_motor("2026-11-22T11:00:00+01:00"), 1795341600.0)
        self.assertEqual(L.hora_motor("2026-11-22T05:00:00.123456789-05:00"), 1795341600.123456789)

    def test_formato_invalido_es_parada_no_cero(self):
        for texto in ("", "ayer", "2026-11-22 10:00:00", None):
            with self.assertRaises(L.Parada):
                L.hora_motor(texto)


class Eventos(unittest.TestCase):
    def test_parseo_y_clases(self):
        linea = json.dumps({"Type": "container", "Action": "die", "timeNano": 1795341600500000000,
                            "Actor": {"ID": ID_API, "Attributes": {
                                "exitCode": "137", "name": "canario_estres-api-1",
                                "com.docker.compose.project": "canario_estres",
                                "com.docker.compose.service": "api"}}})
        e = L.parsear_evento(linea)
        self.assertEqual((e["accion"], e["clase"], e["codigo"], e["t"]), ("die", "canario", "137", 1795341600.5))
        # Control positivo de la clasificación: las otras clases.
        # k6 con las etiquetas medidas: canario.estres=k6 y ninguna de compose
        # (M1-contenedor, canario_estres_k6_l3b_rep2, 25/11/2026).
        self.assertEqual(L.clase_contenedor({"canario.estres": "k6"}), "k6")
        # El control sale de la imagen de la API (lanzar.py, ejecutar_control): hereda sus
        # etiquetas de compose (M1-bis, 25/11/2026) y aun así es "control".
        self.assertEqual(L.clase_contenedor({**ETIQUETAS_IMAGEN_API, "canario.estres": "control"}), "control")
        self.assertEqual(L.clase_contenedor({"com.docker.compose.project": "canario_estres",
                                             "com.docker.compose.service": "gestion"}), "auxiliar")
        self.assertIsNone(L.clase_contenedor({"com.docker.compose.project": "otro"}))
        # Negativo: una línea que no es JSON es un error visible, no se pierde.
        with self.assertRaises(ValueError):
            L.parsear_evento("no es json")
        self.assertIsNone(L.parsear_evento(json.dumps({"Type": "network"})))

    def test_exec_start_se_normaliza(self):
        linea = json.dumps({"Type": "container", "Action": "exec_start: sh", "timeNano": 1, "Actor": {"ID": "x"}})
        self.assertEqual(L.parsear_evento(linea)["accion"], "exec_start")

    def test_d_canario_estres_manda_sobre_compose(self):
        # Plan v4.2, prueba d: las etiquetas medidas del lector (ETIQUETAS_LECTOR), que
        # heredan las de compose de la imagen de la API.
        lector = L.etiquetas_de(ETIQUETAS_LECTOR)
        self.assertEqual(lector["com.docker.compose.service"], "api")
        self.assertEqual(L.clase_contenedor(lector), "lector")
        # Con canario.estres=sonda (el servidor de la sonda, misma imagen): "sonda", no "canario".
        self.assertEqual(L.clase_contenedor({**lector, "canario.estres": "sonda"}), "sonda")
        # Un valor desconocido: la clase de instrumento, nunca "canario" ni None.
        self.assertEqual(L.clase_contenedor({**lector, "canario.estres": "otro"}), "instrumento_desconocido")
        # Control: las mismas etiquetas de compose sin canario.estres son la API ("canario").
        sin_propia = {k: v for k, v in lector.items() if k != "canario.estres"}
        self.assertEqual(L.clase_contenedor(sin_propia), "canario")


class Ventanas(unittest.TestCase):
    def setUp(self):
        self.pasos = [{"nombre": "login_email__e1", "desde": 100.0, "hasta": 200.0, "cal_hasta": 130.0},
                      {"nombre": "login_email__e2", "desde": 230.0, "hasta": 300.0, "cal_hasta": None}]
        self.mant = [{"ids": frozenset([ID_API]), "desde": 310.0, "hasta": 320.0, "motivo": "recreacion de la API"}]
        self.v = L.construir_ventanas(self.pasos, self.mant)

    def test_bordes_exactos(self):
        self.assertEqual(L.ventana_atribuida(100.0, self.v), "login_email__e1 (calentamiento)")
        self.assertEqual(L.ventana_atribuida(129.999, self.v), "login_email__e1 (calentamiento)")
        # El borde final pertenece a la ventana siguiente (semiabierta).
        self.assertEqual(L.ventana_atribuida(130.0, self.v), "login_email__e1")
        self.assertEqual(L.ventana_atribuida(199.999, self.v), "login_email__e1")
        self.assertEqual(L.ventana_atribuida(230.0, self.v), "login_email__e2")
        self.assertIsNone(L.ventana_atribuida(99.999, self.v))

    def test_reposo_se_atribuye_al_escalon_anterior(self):
        self.assertEqual(L.ventana_atribuida(200.0, self.v), "login_email__e1")
        self.assertEqual(L.ventana_atribuida(229.0, self.v), "login_email__e1")

    def test_mantenimiento(self):
        self.assertEqual(L.ventana_atribuida(315.0, self.v), "recreacion de la API")
        self.assertIsNone(L.ventana_atribuida(320.0, self.v))


class Encarnaciones(unittest.TestCase):
    def test_dos_start_seguidos_mismo_id(self):
        eventos = [ev("start", t=1.0), ev("die", t=2.0, codigo="137"), ev("start", t=3.0)]
        encs = L.encarnaciones_eventos(eventos)
        self.assertEqual(len(encs), 2)
        self.assertEqual((encs[0]["inicio"], encs[0]["fin"], encs[0]["codigo"]), (1.0, 2.0, "137"))
        self.assertIsNone(encs[1]["fin"])
        # Dos start sin die entre medias: también dos.
        self.assertEqual(len(L.encarnaciones_eventos([ev("start", t=1.0), ev("start", t=2.0)])), 2)
        # Control: un solo start es una sola.
        self.assertEqual(len(L.encarnaciones_eventos([ev("start", t=1.0)])), 1)

    def test_cgroup_inode_nuevo_o_contador_que_baja(self):
        serie = [(1.0, cg(inode=7)), (1.25, cg(inode=7, oom=1)), (1.5, None), (1.75, cg(inode=9)),
                 (2.0, cg(inode=9, oom_kill=1))]
        muestras, encs = L.etiquetar_cgroup(serie)
        self.assertEqual([e["indice"] for e in encs], [0, 1])
        self.assertEqual([m["enc"] for m in muestras], [0, 0, 1, 1])
        # Mismo inode pero el contador baja: también una encarnación nueva.
        _, encs = L.etiquetar_cgroup([(1.0, cg(inode=7, oom_kill=2)), (1.25, cg(inode=7, oom_kill=0))])
        self.assertEqual(len(encs), 2)
        # Control: mismo inode y contadores crecientes: una sola.
        _, encs = L.etiquetar_cgroup([(1.0, cg(inode=7)), (1.25, cg(inode=7, oom=1, oom_kill=1))])
        self.assertEqual(len(encs), 1)

    def test_contadores_acumulados(self):
        serie = [(1.0, cg(inode=7, oom_kill=0)), (1.25, cg(inode=7, oom_kill=1)),
                 (1.5, cg(inode=9, oom_kill=0)), (1.75, cg(inode=9, oom_kill=2))]
        _, encs = L.etiquetar_cgroup(serie)
        self.assertEqual(L.acumulado_contadores(encs), {"oom": 0, "oom_kill": 3})


class Muertes(unittest.TestCase):
    def setUp(self):
        self.mant_api = [{"ids": frozenset([ID_API]), "desde": 100.0, "hasta": 130.0, "motivo": "recreacion"}]

    def test_die_esperado_del_id_viejo_no_cuenta(self):
        eventos = [ev("die", ID_API, 105.0, codigo="0"), ev("destroy", ID_API, 106.0)]
        self.assertEqual(L.muertes_no_esperadas(eventos, self.mant_api), [])

    def test_control_positivo_un_die_no_esperado_se_detecta(self):
        # Mismo die, sin mantenimiento: debe detectarse. Si no, el negativo
        # de arriba no demostraría nada.
        eventos = [ev("die", ID_API, 105.0, codigo="137")]
        self.assertEqual(len(L.muertes_no_esperadas(eventos, [])), 1)

    def test_die_de_postgres_en_la_ventana_de_la_api_es_falla(self):
        eventos = [ev("die", ID_API, 105.0), ev("die", ID_PG, 106.0, codigo="137", servicio="postgres")]
        muertes = L.muertes_no_esperadas(eventos, self.mant_api)
        self.assertEqual([m["id"] for m in muertes], [ID_PG])

    def test_die_del_id_viejo_tras_su_destroy_no_es_esperado(self):
        eventos = [ev("destroy", ID_API, 104.0), ev("die", ID_API, 105.0)]
        self.assertEqual(len(L.muertes_no_esperadas(eventos, self.mant_api)), 1)

    def test_k6_y_lector_no_son_muertes_de_canario(self):
        eventos = [ev("die", ID_K6, 105.0, clase="k6", codigo="0"), ev("die", "e" * 64, 106.0, clase="lector")]
        self.assertEqual(L.muertes_no_esperadas(eventos, []), [])

    def test_starts_no_esperados(self):
        eventos = [ev("start", ID_API, 1.0), ev("start", ID_API, 3.0), ev("start", ID_PG, 1.0, servicio="postgres")]
        self.assertEqual(L.starts_no_esperados(eventos), 1)
        self.assertEqual(L.starts_no_esperados(eventos[:1] + eventos[2:]), 0)

    def test_otro_murio(self):
        eventos = [ev("die", ID_K6, 105.0, clase="k6", codigo="137")]
        self.assertTrue(L.otro_murio(eventos, ID_API, 100.0, 110.0, []))
        # Control: el fin normal de k6 (código 0) no cuenta, ni fuera de la ventana.
        self.assertFalse(L.otro_murio([ev("die", ID_K6, 105.0, clase="k6", codigo="0")], ID_API, 100.0, 110.0, []))
        self.assertFalse(L.otro_murio(eventos, ID_API, 200.0, 210.0, []))

    def test_e_el_die_137_de_la_sonda_no_es_una_muerte_de_canario(self):
        # Plan v4.2, prueba e: el die del servidor de la sonda tal como llega de docker
        # events, con las etiquetas heredadas de la imagen de la API (M1-bis) y la suya.
        def die(atributos):
            return L.parsear_evento(json.dumps({"Type": "container", "Action": "die", "timeNano": 105000000000,
                                                "Actor": {"ID": "f" * 64, "Attributes": {
                                                    **atributos, "exitCode": "137", "name": NOMBRE_SERVIDOR_SONDA}}}))
        sonda = die({**ETIQUETAS_IMAGEN_API, "canario.estres": "sonda"})
        self.assertEqual(sonda["clase"], "sonda")
        self.assertEqual(L.muertes_no_esperadas([sonda], []), [])
        self.assertFalse(L.otro_murio([sonda], ID_API, 100.0, 110.0, []))
        # Control: el mismo die con clase canario (sin canario.estres) es una muerte.
        canario = die(ETIQUETAS_IMAGEN_API)
        self.assertEqual(canario["clase"], "canario")
        self.assertEqual(len(L.muertes_no_esperadas([canario], [])), 1)
        self.assertTrue(L.otro_murio([canario], ID_API, 100.0, 110.0, []))


class ControlC5(unittest.TestCase):
    """Plan v4.2, prueba i: el die del servidor de la sonda clasificado como sonda."""

    def die(self, nombre, codigo, heredadas):
        # El servidor sale de la imagen de la API (hereda M1-bis); el k6 de la sonda, de la
        # de k6 (sin etiquetas de compose, como canario_estres_k6_l3b_rep2 en M1-contenedor).
        atributos = {**(ETIQUETAS_IMAGEN_API if heredadas else {}), "canario.estres": "sonda", "exitCode": codigo,
                     "name": nombre}
        return L.parsear_evento(json.dumps({"Type": "container", "Action": "die", "timeNano": 1050000000000,
                                            "Actor": {"ID": ("f" if heredadas else "e") * 64,
                                                      "Attributes": atributos}}))

    def test_el_nombre_del_servidor_es_el_literal(self):
        # El oráculo es el literal, no la función.
        self.assertEqual(sonda_descartes.nombre_servidor(L.PREFIJO_EFIMEROS), NOMBRE_SERVIDOR_SONDA)
        # Control: con otro prefijo el nombre cambia (la función usa el prefijo que recibe).
        self.assertEqual(sonda_descartes.nombre_servidor("p_"), "p_sonda_lento")

    def test_i_c5(self):
        servidor = self.die(NOMBRE_SERVIDOR_SONDA, "137", True)
        k6_sonda = self.die("canario_estres_sonda_k6", "0", False)
        # rep1 sin el die de la sonda: SIN CONCLUSION.
        ok, texto = L.control_c5([])
        self.assertFalse(ok)
        self.assertIn("no hay un die de canario_estres_sonda_lento clasificado como sonda", texto)
        # Control: con el die del servidor, PASA, y los die salen por clase.
        ok, texto = L.control_c5([servidor, k6_sonda])
        self.assertTrue(ok, texto)
        self.assertIn("die por clase {'sonda': 2}", texto)
        # Control negativo: solo el die del k6 de la sonda (misma clase, otro nombre): SIN CONCLUSION.
        self.assertEqual(k6_sonda["clase"], "sonda")
        self.assertFalse(L.control_c5([k6_sonda])[0])
        # El die del servidor con la clase de compose (el fallo 2 de L4) tampoco vale.
        compose = {**servidor, "clase": "canario"}
        self.assertFalse(L.control_c5([compose])[0])


class RegladelPadre(unittest.TestCase):
    def test_oom_es_propio_limite(self):
        self.assertEqual(L.veredicto_muerte(True, True, False, False), ("FALLA", "OOM por su propio limite"))

    def test_oom_kill_sin_oom_es_sin_conclusion(self):
        self.assertEqual(L.veredicto_muerte(False, True, False, False)[0], "SIN CONCLUSION")

    def test_nada_es_falla_no_atribuible(self):
        self.assertEqual(L.veredicto_muerte(False, False, False, False), ("FALLA", "no atribuible"))

    def test_k6_muerto_mas_api_muerta_es_falla(self):
        estado, causa = L.veredicto_muerte(True, True, True, False)
        self.assertEqual(estado, "FALLA")
        self.assertIn("no atribuible", causa)
        self.assertIn("murio otro contenedor", causa)

    def test_oom_de_k6_en_la_misma_ventana_es_atribucion_dudosa(self):
        estado, causa = L.veredicto_muerte(True, True, False, True)
        self.assertEqual(estado, "FALLA")
        self.assertIn("atribucion dudosa", causa)

    def test_delta_del_padre(self):
        serie = [(1.0, 0), (2.0, 0), (3.0, 1), (4.0, 1)]
        self.assertEqual(L.delta_serie(serie, 2.0, 3.5), 1)
        self.assertEqual(L.delta_serie(serie, 3.5, 4.5), 0)  # control: sin incremento
        self.assertEqual(L.delta_serie([], 0.0, 1.0), 0)


class Huecos(unittest.TestCase):
    def test_hueco_de_mas_de_3_s(self):
        serie = [(0.0, cg()), (0.25, cg()), (4.0, cg())]
        self.assertEqual(L.huecos_de_serie(serie), [(0.25, 4.0)])
        # Control: justo 3 s no es hueco.
        self.assertEqual(L.huecos_de_serie([(0.0, cg()), (3.0, cg())]), [])

    def test_ruta_ausente_cuenta_como_hueco_y_se_explica_con_una_muerte(self):
        serie = [(0.0, cg()), (1.0, None), (2.0, None), (5.0, None), (5.5, cg())]
        huecos = L.huecos_de_serie(serie)
        self.assertEqual(huecos, [(0.0, 5.5)])
        self.assertEqual(L.huecos_no_explicados(huecos, []), huecos)
        self.assertEqual(L.huecos_no_explicados(huecos, [1.2]), [])


class Memoria(unittest.TestCase):
    def test_formula_de_r1(self):
        # anon 100 MiB + swap 30 MiB - swapcached 10 MiB = 120 MiB; file y kernel no entran.
        m = cg(anon=104857600, swap=31457280, swapcached=10485760)
        m["file"], m["kernel"] = 999999999, 999999999
        self.assertEqual(L.memoria_puerta(m), 125829120)

    def test_160_mib_justos_pasa_y_un_byte_mas_falla(self):
        self.assertEqual(L.veredicto_memoria(167772160, False)[0], "PASA")
        self.assertEqual(L.veredicto_memoria(167772161, False)[0], "FALLA")

    def test_coherencia_con_margen(self):
        # 167772160 - 2 x 19456 KiB = 127926272.
        self.assertEqual(L.veredicto_memoria(127926272, True)[0], "PASA")
        self.assertEqual(L.veredicto_memoria(127926273, True)[0], "SIN CONCLUSION")
        # El mismo valor sin margen PASA: el margen es lo que lo cambia.
        self.assertEqual(L.veredicto_memoria(127926273, False)[0], "PASA")
        self.assertEqual(L.veredicto_memoria(167772161, True)[0], "FALLA")

    def test_sin_muestras_es_sin_conclusion(self):
        self.assertEqual(L.veredicto_memoria(None, False)[0], "SIN CONCLUSION")

    def test_indicio_de_picos(self):
        maximo = 150 * MIB
        # Retenido estable (el mínimo del reposo es casi el máximo): sin margen.
        self.assertFalse(L.hay_indicio_picos(maximo, maximo - 1000))
        # Justo 19456 KiB por debajo: todavía sin margen; 1 byte más: con margen.
        self.assertFalse(L.hay_indicio_picos(maximo, maximo - 19922944))
        self.assertTrue(L.hay_indicio_picos(maximo, maximo - 19922945))
        # Devuelve en el reposo: con margen.
        self.assertTrue(L.hay_indicio_picos(maximo, 60 * MIB))
        # Sin reposo: con margen por defecto.
        self.assertTrue(L.hay_indicio_picos(maximo, None))

    def test_maximo_y_minimo_en_ventana_y_encarnacion(self):
        serie = [(1.0, cg(anon=10 * MIB, inode=1)), (2.0, cg(anon=50 * MIB, inode=1)),
                 (3.0, cg(anon=30 * MIB, inode=1)), (4.0, cg(anon=5 * MIB, inode=2)),
                 (5.0, cg(anon=40 * MIB, inode=1))]
        muestras, _ = L.etiquetar_cgroup(serie)
        self.assertEqual(L.maximo_memoria(muestras, 1.0, 3.0)[:2], (50 * MIB, 0))
        self.assertIsNone(L.maximo_memoria(muestras, 10.0, 11.0))
        # Reposo [3, 5): la muestra de otra encarnación (inode 2, enc 1) no cuenta.
        self.assertEqual(L.minimo_reposo(muestras, 3.0, 5.0, 0), 30 * MIB)
        self.assertEqual(L.minimo_reposo(muestras, 3.0, 5.0, 1), 5 * MIB)
        self.assertIsNone(L.minimo_reposo(muestras, 20.0, 30.0, 0))


def muestras_de(*tramos, enc=0):
    """Muestras ya etiquetadas cada 0,25 s para tramos (desde, hasta, valor de
    anon), con los dos extremos incluidos."""
    muestras = []
    for desde, hasta, valor in tramos:
        for k in range(round((hasta - desde) * 4) + 1):
            muestras.append({**cg(anon=valor), "t": desde + k * 0.25, "enc": enc})
    return muestras


class HuecosAcotados(unittest.TestCase):
    def test_hueco_inicial_con_desde(self):
        serie = [(105.0, cg()), (105.25, cg())]
        self.assertEqual(L.huecos_de_serie(serie, desde=100.0), [(100.0, 105.0)])
        # Control: sin desde, la misma serie no tiene hueco (lo de siempre), y
        # con la primera muestra justo 3 s después de desde tampoco.
        self.assertEqual(L.huecos_de_serie(serie), [])
        self.assertEqual(L.huecos_de_serie([(103.0, cg())], desde=100.0, hasta=103.0), [])

    def test_cierre_con_hasta(self):
        serie = [(100.0, cg()), (100.25, cg())]
        self.assertEqual(L.huecos_de_serie(serie, hasta=104.0), [(100.25, 104.0)])
        # Control: cierre a 3 s justos de la última muestra, sin hueco.
        self.assertEqual(L.huecos_de_serie(serie, hasta=103.25), [])

    def test_tramo_sin_muestras(self):
        self.assertEqual(L.huecos_de_serie([], desde=100.0, hasta=110.0), [(100.0, 110.0)])
        # Control: sin acotar, una serie vacía no tiene huecos (lo de siempre).
        self.assertEqual(L.huecos_de_serie([]), [])


class Reposo(unittest.TestCase):
    RES: ClassVar[dict] = {"ruta": "login_email", "escalon": "e4", "k6_id": ID_K6, "fin_vm": 1100.0}

    def final(self, fin=1133.0, vivo=True):
        return {"fin_reposo_vm": fin, "lector_vivo_al_final": vivo}

    def siguiente(self, inicio=1140.0):
        return {"ruta": "login_email", "escalon": "e5", "k6_id": ID_K6, "inicio_vm": inicio}

    def estable(self):
        return muestras_de((1100.0, 1109.75, 139812864), (1110.0, 1133.0, 139000000))

    def test_final_estable_de_33_s(self):
        self.assertEqual(L.reposo_de_escalon(self.estable(), self.RES, None, self.final(), 0), (139000000, None))

    def test_final_truncado_a_5_s_es_reposo_corto(self):
        cortado = muestras_de((1100.0, 1105.0, 139000000))
        self.assertEqual(L.reposo_de_escalon(cortado, self.RES, None, self.final(), 0), (None, "reposo corto"))
        # Control positivo: el reposo entero sí vale.
        self.assertEqual(L.reposo_de_escalon(self.estable(), self.RES, None, self.final(), 0)[0], 139000000)

    def test_final_de_3_s_de_la_ultima_ruta_es_reposo_corto(self):
        tres = muestras_de((1100.0, 1103.0, 139000000))
        self.assertEqual(L.reposo_de_escalon(tres, self.RES, None, self.final(fin=1103.0), 0), (None, "reposo corto"))

    def test_lector_muerto_al_final(self):
        self.assertEqual(L.reposo_de_escalon(self.estable(), self.RES, None, self.final(vivo=False), 0),
                         (None, "lector muerto en el reposo final"))
        self.assertEqual(L.reposo_de_escalon(self.estable(), self.RES, None, self.final(vivo=True), 0)[0], 139000000)

    def test_hueco_de_5_s_en_medio(self):
        con_hueco = muestras_de((1100.0, 1110.0, 139000000), (1115.0, 1133.0, 139000000))
        self.assertEqual(L.reposo_de_escalon(con_hueco, self.RES, None, self.final(), 0), (None, "hueco en el reposo"))
        # Control: un tramo de 3 s justos sin muestras no es hueco.
        sin_hueco = muestras_de((1100.0, 1110.0, 139000000), (1113.0, 1133.0, 139000000))
        self.assertEqual(L.reposo_de_escalon(sin_hueco, self.RES, None, self.final(), 0)[0], 139000000)

    def test_hueco_inicial_de_5_s(self):
        tarde = muestras_de((1105.0, 1133.0, 139000000))
        self.assertEqual(L.reposo_de_escalon(tarde, self.RES, None, self.final(), 0), (None, "hueco en el reposo"))
        # Control: la primera muestra a 3 s justos del fin del escalón vale.
        a_tiempo = muestras_de((1103.0, 1133.0, 139000000))
        self.assertEqual(L.reposo_de_escalon(a_tiempo, self.RES, None, self.final(), 0)[0], 139000000)

    def test_corte_al_final_deja_hueco(self):
        hasta_1130 = muestras_de((1100.0, 1130.0, 139000000))
        self.assertEqual(L.reposo_de_escalon(hasta_1130, self.RES, None, self.final(fin=1134.0), 0),
                         (None, "hueco en el reposo"))
        self.assertEqual(L.reposo_de_escalon(hasta_1130, self.RES, None, self.final(fin=1133.0), 0)[0], 139000000)

    def test_intermedio_acaba_en_el_inicio_del_siguiente(self):
        muestras = muestras_de((1100.0, 1140.0, 139000000), (1140.25, 1173.0, 100000000))
        self.assertEqual(L.reposo_de_escalon(muestras, self.RES, self.siguiente(), self.final(fin=1173.0), 0),
                         (139000000, None))
        # Control: si se tomara el reposo final, la muestra baja sí entraría.
        self.assertEqual(L.reposo_de_escalon(muestras, self.RES, None, self.final(fin=1173.0), 0)[0], 100000000)

    def test_borde_la_muestra_en_hasta_cuenta(self):
        muestras = muestras_de((1100.0, 1139.75, 139000000), (1140.0, 1140.0, 138000000),
                               (1140.25, 1173.0, 139500000))
        self.assertEqual(L.reposo_de_escalon(muestras, self.RES, self.siguiente(1140.0), self.final(), 0)[0],
                         138000000)
        # Control: con el fin 0,25 s antes, esa muestra queda fuera.
        self.assertEqual(L.reposo_de_escalon(muestras, self.RES, self.siguiente(1139.75), self.final(), 0)[0],
                         139000000)

    def test_tolerancia_de_medio_segundo(self):
        muestras = muestras_de((1100.0, 1173.0, 139000000))
        # Última muestra a 29,5 s del fin del escalón: vale; a 29,25 s, no.
        self.assertEqual(L.reposo_de_escalon(muestras, self.RES, self.siguiente(1129.5), self.final(), 0)[0],
                         139000000)
        self.assertEqual(L.reposo_de_escalon(muestras, self.RES, self.siguiente(1129.25), self.final(), 0),
                         (None, "reposo corto"))

    def test_intermedio_corto(self):
        muestras = muestras_de((1100.0, 1173.0, 139000000))
        self.assertEqual(L.reposo_de_escalon(muestras, self.RES, self.siguiente(1120.0), self.final(), 0),
                         (None, "reposo corto"))
        self.assertEqual(L.reposo_de_escalon(muestras, self.RES, self.siguiente(1140.0), self.final(), 0)[0],
                         139000000)

    def test_intermedio_con_hueco(self):
        con_hueco = muestras_de((1100.0, 1110.0, 139000000), (1115.0, 1173.0, 139000000))
        self.assertEqual(L.reposo_de_escalon(con_hueco, self.RES, self.siguiente(), self.final(), 0),
                         (None, "hueco en el reposo"))
        sin_hueco = muestras_de((1100.0, 1110.0, 139000000), (1113.0, 1173.0, 139000000))
        self.assertEqual(L.reposo_de_escalon(sin_hueco, self.RES, self.siguiente(), self.final(), 0)[0], 139000000)

    def test_siguiente_lanzado_sin_hora(self):
        muestras = muestras_de((1100.0, 1173.0, 139000000))
        sin_hora = {**self.siguiente(), "inicio_vm": None}
        self.assertEqual(L.reposo_de_escalon(muestras, self.RES, sin_hora, self.final(), 0),
                         (None, "siguiente escalon sin hora"))
        self.assertEqual(L.reposo_de_escalon(muestras, self.RES, self.siguiente(), self.final(), 0)[0], 139000000)

    def test_escalon_sin_hora_de_fin(self):
        sin_fin = {**self.RES, "fin_vm": None}
        self.assertEqual(L.reposo_de_escalon(self.estable(), sin_fin, None, self.final(), 0),
                         (None, "escalon sin hora de fin"))
        self.assertEqual(L.reposo_de_escalon(self.estable(), self.RES, None, self.final(), 0)[0], 139000000)

    def test_otra_encarnacion_no_cuenta(self):
        muestras = muestras_de((1100.0, 1133.0, 139000000), enc=0) + muestras_de((1100.0, 1133.0, 52428800), enc=1)
        self.assertEqual(L.reposo_de_escalon(muestras, self.RES, None, self.final(), 0)[0], 139000000)
        # Control: las de la encarnación 1 están en la ventana y cuentan para ella.
        self.assertEqual(L.reposo_de_escalon(muestras, self.RES, None, self.final(), 1)[0], 52428800)
        # La API recreada a mitad del reposo: la encarnación del máximo no lo cubre.
        partido = muestras_de((1100.0, 1115.0, 139000000), enc=0) + muestras_de((1115.25, 1133.0, 52428800), enc=1)
        self.assertEqual(L.reposo_de_escalon(partido, self.RES, None, self.final(), 0), (None, "reposo corto"))


class SiguienteLanzado(unittest.TestCase):
    E4: ClassVar[dict] = {"ruta": "login_email", "escalon": "e4", "k6_id": ID_K6, "fin_vm": 1100.0}

    def test_solo_cuenta_la_clave_k6_id(self):
        lanzado = {"ruta": "login_email", "escalon": "e5", "k6_id": ID_K6, "inicio_vm": 1140.0}
        sin_k6 = {"ruta": "login_email", "escalon": "e5", "inicio_vm": 1140.0}
        self.assertIs(L.siguiente_lanzado([self.E4, lanzado], 0), lanzado)
        self.assertIsNone(L.siguiente_lanzado([self.E4, sin_k6], 0))
        # Los dos resultados, que solo difieren en k6_id, dan reposos distintos:
        # el intermedio no ve la muestra baja; el final, sí.
        muestras = muestras_de((1100.0, 1140.0, 139000000), (1140.25, 1173.0, 100000000))
        final = {"fin_reposo_vm": 1173.0, "lector_vivo_al_final": True}
        self.assertEqual(L.reposo_de_escalon(muestras, self.E4, L.siguiente_lanzado([self.E4, lanzado], 0), final,
                                             0)[0], 139000000)
        self.assertEqual(L.reposo_de_escalon(muestras, self.E4, L.siguiente_lanzado([self.E4, sin_k6], 0), final,
                                             0)[0], 100000000)

    def test_salta_los_no_lanzados(self):
        no_lanzado = {"ruta": "login_email", "escalon": "e5", "motivo_cobertura": "no se lanzo"}
        e6 = {"ruta": "login_email", "escalon": "e6", "k6_id": ID_K6, "inicio_vm": 1200.0}
        self.assertIs(L.siguiente_lanzado([self.E4, no_lanzado, e6], 0), e6)
        # Un no lanzado seguido de nada: reposo final.
        self.assertIsNone(L.siguiente_lanzado([self.E4, no_lanzado], 0))

    def test_no_cruza_de_ruta(self):
        otra = {"ruta": "login_empresa", "escalon": "e1", "k6_id": ID_K6, "inicio_vm": 1200.0}
        self.assertIsNone(L.siguiente_lanzado([self.E4, otra], 0))
        # Control: la misma, en la misma ruta, sí es el siguiente.
        misma = {**otra, "ruta": "login_email"}
        self.assertIs(L.siguiente_lanzado([self.E4, misma], 0), misma)


class VeredictoEscalon(unittest.TestCase):
    def test_retenido_estable_sin_margen(self):
        self.assertEqual(L.veredicto_escalon_memoria(139812864, 139000000, None),
                         ("PASA", "maximo 139812864 B <= 167772160 B", "retenido estable: sin margen"))

    def test_indicio_de_picos_con_margen(self):
        # 139812864 - 19922945 = 119889919: devuelve más de 19456 KiB.
        self.assertEqual(L.veredicto_escalon_memoria(139812864, 119889919, None),
                         ("SIN CONCLUSION", ("maximo 139812864 B cabe, pero con 2 x 19456 KiB de reservas de Argon2 no "
                          "muestreadas (179658752 B) no cabe en 167772160 B"), "con margen de 2 x 19456 KiB"))

    def test_sin_reposo_valido_dice_el_motivo(self):
        self.assertEqual(L.veredicto_escalon_memoria(139812864, None, "reposo corto")[::2],
                         ("SIN CONCLUSION", "con margen de 2 x 19456 KiB (sin reposo valido: reposo corto)"))
        # Control: con margen y un máximo que cabe con él, PASA.
        self.assertEqual(L.veredicto_escalon_memoria(127926272, None, "reposo corto"),
                         ("PASA", "maximo 127926272 B <= 167772160 B",
                          "con margen de 2 x 19456 KiB (sin reposo valido: reposo corto)"))


class EvaluarRepeticion(unittest.TestCase):
    """evaluar_repeticion con un ej falso, sin Docker, y la salida capturada."""

    def ruta(self, ticks_hasta=1133.0, fin_reposo=1133.0, vivo=True, muertos=(), **cambios):
        res = {"ruta": "login_email", "escalon": "e5", "principal": {"p95_ms": 1.0}, "k6_id": ID_K6,
               "inicio_vm": 1000.0, "fin_vm": 1100.0, "ventana_principal_s": [1000.0, 1100.0], "ventana_cal_s": None,
               "no_evaluable": False, "cubierto": True, "solo_memoria": False, "motivo_cobertura": "cobertura 100 %",
               "sin_conclusion": []}
        res.update(cambios)
        # Máximo 139812864 B a mitad del escalón; 139000000 B en el resto.
        ticks = [{"t": 1000.0 + k * 0.25, "c": {"api": cg(anon=139812864 if k == 200 else 139000000)},
                  "padre": None, "hijos": {}} for k in range(round((ticks_hasta - 1000.0) * 4) + 1)]
        return {"ruta": "login_email", "resultados": [res], "ticks": ticks, "fin_reposo_vm": fin_reposo,
                "lector_vivo_al_final": vivo, "muertos_al_final": list(muertos)}

    def evaluar(self, rutas):
        lineas = []
        ej = types.SimpleNamespace(eventos=types.SimpleNamespace(copia=list), mantenimientos=[], reinicios={})
        with mock.patch.object(L, "p", lineas.append), \
                mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False}):
            datos = L.evaluar_repeticion(ej, 1, rutas, 0.0, False)
            sin_conclusion = L.estado["sin_conclusion"]
        return [x for x in lineas if "login_email__e" in x], datos, sin_conclusion

    def test_ultimo_escalon_con_reposo_final_valido_pasa_sin_margen(self):
        lineas, datos, sin_conclusion = self.evaluar([self.ruta()])
        self.assertEqual(lineas, [("PASA  repeticion 1, login_email__e5 (escalon): memoria maximo 139812864 B <= "
                                   "167772160 B; retenido estable: sin margen")])
        self.assertEqual(datos["max_memoria"], 139812864)
        self.assertFalse(sin_conclusion)

    def test_misma_serie_truncada_es_sin_conclusion(self):
        lineas, _, sin_conclusion = self.evaluar([self.ruta(ticks_hasta=1105.0)])
        self.assertEqual(lineas, [("SIN CONCLUSION repeticion 1, login_email__e5 (escalon): memoria maximo 139812864 B "
                                   "cabe, pero con 2 x 19456 KiB de reservas de Argon2 no muestreadas (179658752 B) no "
                                   "cabe en 167772160 B; con margen de 2 x 19456 KiB (sin reposo valido: reposo corto)")])
        self.assertTrue(sin_conclusion)

    def test_lector_muerto_al_final_es_sin_conclusion(self):
        lineas, _, _ = self.evaluar([self.ruta(vivo=False)])
        self.assertEqual(lineas, [("SIN CONCLUSION repeticion 1, login_email__e5 (escalon): memoria maximo 139812864 B "
                                   "cabe, pero con 2 x 19456 KiB de reservas de Argon2 no muestreadas (179658752 B) no "
                                   "cabe en 167772160 B; con margen de 2 x 19456 KiB (sin reposo valido: lector muerto "
                                   "en el reposo final)")])

    def test_streamers_muertos_al_final_dan_sin_conclusion(self):
        lineas = []
        ej = types.SimpleNamespace(eventos=types.SimpleNamespace(copia=list), mantenimientos=[], reinicios={})
        with mock.patch.object(L, "p", lineas.append), \
                mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False}):
            L.evaluar_repeticion(ej, 1, [self.ruta(muertos=["log_api"])], 0.0, False)
            sin_conclusion = L.estado["sin_conclusion"]
        self.assertIn("SIN CONCLUSION repeticion 1, login_email: streamers muertos en el reposo final: ['log_api']",
                      lineas)
        self.assertTrue(sin_conclusion)
        # Control: el caso sin muertos (test de arriba) no da SIN CONCLUSION.
        self.assertFalse(self.evaluar([self.ruta()])[2])

    def test_j_instrumento_desconocido_en_l1_es_sin_conclusion(self):
        # Plan v4.2, prueba j (L1): un die de un contenedor con un valor desconocido de
        # canario.estres, con las etiquetas medidas del lector (ETIQUETAS_LECTOR).
        def correr(valor):
            atributos = {**L.etiquetas_de(ETIQUETAS_LECTOR), "canario.estres": valor, "exitCode": "1",
                         "name": "canario_estres_raro"}
            evento = L.parsear_evento(json.dumps({"Type": "container", "Action": "die", "timeNano": 1050000000000,
                                                  "Actor": {"ID": "f" * 64, "Attributes": atributos}}))
            lineas = []
            ej = types.SimpleNamespace(eventos=types.SimpleNamespace(copia=lambda: [evento]), mantenimientos=[],
                                       reinicios={})
            with mock.patch.object(L, "p", lineas.append), \
                    mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False}):
                L.evaluar_repeticion(ej, 1, [self.ruta()], 0.0, False)
                return lineas, L.estado["sin_conclusion"]
        lineas, sin_conclusion = correr("otro")
        self.assertIn("SIN CONCLUSION repeticion 1: eventos de contenedores con un valor desconocido de canario.estres: "
                      "['canario_estres_raro']", lineas)
        self.assertTrue(sin_conclusion)
        # Control: el mismo evento con canario.estres=lector no da nada.
        lineas, sin_conclusion = correr("lector")
        self.assertFalse(any("valor desconocido" in x for x in lineas))
        self.assertFalse(sin_conclusion)

    def test_solo_memoria_tiene_veredicto(self):
        lineas, datos, _ = self.evaluar([self.ruta(solo_memoria=True)])
        self.assertEqual(lineas, [("PASA  repeticion 1, login_email__e5 (escalon): memoria maximo 139812864 B <= "
                                   "167772160 B; retenido estable: sin margen")])
        self.assertEqual(datos["max_memoria"], 139812864)

    def test_no_cubierto_solo_informa(self):
        lineas, datos, _ = self.evaluar([self.ruta(cubierto=False, motivo_cobertura="cobertura 80 %")])
        self.assertIn("   informativo (escalon no cubierto: cobertura 80 %): repeticion 1, login_email__e5 (escalon): "
                      "memoria maximo 139812864 B <= 167772160 B; retenido estable: sin margen", lineas)
        self.assertIsNone(datos["max_memoria"])

    def test_no_evaluable_sin_veredicto(self):
        lineas, datos, _ = self.evaluar([self.ruta(no_evaluable=True)])
        self.assertEqual([x for x in lineas if "(escalon)" in x], [])
        self.assertIn("   login_email__e5: sin veredicto de memoria (murio un contenedor, ya es FALLA o SIN CONCLUSION "
                      "arriba)", lineas)
        self.assertIsNone(datos["max_memoria"])

    def test_escalon_intermedio_usa_el_siguiente_lanzado(self):
        ruta = self.ruta(ticks_hasta=1273.0, fin_reposo=1273.0, escalon="e4")
        ruta["resultados"].append({**ruta["resultados"][0], "escalon": "e5", "inicio_vm": 1140.0, "fin_vm": 1240.0,
                                   "ventana_principal_s": [1140.0, 1240.0]})
        lineas, _, _ = self.evaluar([ruta])
        self.assertEqual(lineas, [
            ("PASA  repeticion 1, login_email__e4 (escalon): memoria maximo 139812864 B <= 167772160 B; retenido "
             "estable: sin margen"),
            ("PASA  repeticion 1, login_email__e5 (escalon): memoria maximo 139000000 B <= 167772160 B; retenido "
             "estable: sin margen")])


class Cobertura(unittest.TestCase):
    def test_95_por_ciento(self):
        self.assertTrue(L.escalon_cubierto(950, 10.0, 100, 0, False, False)[0])
        self.assertFalse(L.escalon_cubierto(949, 10.0, 100, 0, False, False)[0])

    def test_descartes_con_aviso_cubierto_y_sin_aviso_no(self):
        self.assertTrue(L.escalon_cubierto(100, 10.0, 100, 50, True, False)[0])
        self.assertFalse(L.escalon_cubierto(900, 10.0, 100, 50, False, False)[0])

    def test_generador_saturado_o_sin_medir_no_cubre(self):
        self.assertFalse(L.escalon_cubierto(1000, 10.0, 100, 0, False, True)[0])
        self.assertFalse(L.escalon_cubierto(1000, 10.0, 100, 0, False, None)[0])
        self.assertFalse(L.escalon_cubierto(100, 10.0, 100, 50, True, True)[0])


class Protocolo(unittest.TestCase):
    def test_protocolo(self):
        self.assertEqual(L.evaluar_protocolo({"HTTP/1.1": 100})[0], "PASA")
        self.assertEqual(L.evaluar_protocolo({"HTTP/1.1": 100, "HTTP/2.0": 1})[0], "SIN CONCLUSION")

    def test_sin_ninguna_respuesta_con_protocolo_es_sin_conclusion(self):
        self.assertEqual(L.evaluar_protocolo({})[0], "SIN CONCLUSION")


class Agregacion(unittest.TestCase):
    def test_peor_caso_no_la_mediana(self):
        maximos = [100 * MIB, 100 * MIB, 170 * MIB]
        self.assertEqual(L.peor_caso(maximos), 178257920)
        self.assertEqual(L.veredicto_memoria(L.peor_caso(maximos), False)[0], "FALLA")
        # Con la mediana (100 MiB) pasaría: justo lo que no debe hacerse.
        self.assertEqual(L.veredicto_memoria(104857600, False)[0], "PASA")
        self.assertIsNone(L.peor_caso([None, None]))

    def test_peor_estado(self):
        self.assertEqual(L.peor_estado(["PASA", "SIN CONCLUSION"]), "SIN CONCLUSION")
        self.assertEqual(L.peor_estado(["PASA", "SIN CONCLUSION", "FALLA"]), "FALLA")
        self.assertEqual(L.peor_estado(["PASA"]), "PASA")

    def test_resumen_de_latencias(self):
        r = L.resumen_latencias([300.0, 100.0, None, 200.0])
        self.assertEqual((r["mediana"], r["minimo"], r["maximo"]), (200.0, 100.0, 300.0))
        self.assertIsNone(L.resumen_latencias([None]))

    def test_primera_repeticion_sistematicamente_distinta(self):
        distinta = {f"e{i}": [900.0, 500.0, 520.0] for i in range(4)}
        self.assertTrue(L.primera_repeticion_distinta(distinta)[0])
        # Control: sin diferencia sistemática.
        normal = {f"e{i}": [500.0, 510.0, 490.0] for i in range(4)}
        self.assertFalse(L.primera_repeticion_distinta(normal)[0])
        self.assertFalse(L.primera_repeticion_distinta({"e1": [1.0]})[0])


class Conciliacion(unittest.TestCase):
    def test_conciliar(self):
        self.assertEqual(L.conciliar(2, 2, 1, 1), [])
        self.assertEqual(L.conciliar(3, 2, 0, 0), [])
        self.assertEqual(len(L.conciliar(1, 2, 0, 0)), 1)
        self.assertEqual(len(L.conciliar(2, 2, 1, 0)), 1)
        self.assertEqual(len(L.conciliar(0, 1, 2, 1)), 2)


class Relojes(unittest.TestCase):
    def test_desfase(self):
        self.assertEqual(L.desfase_valido(2.0, 2.5), (2.25, None))
        self.assertIsNone(L.desfase_valido(2.0, 3.5)[0])
        self.assertIsNone(L.desfase_valido(None, 2.0)[0])
        self.assertIsNotNone(L.desfase_valido(None, 2.0)[1])
        # 0 es un desfase válido (no se confunde con "sin medir").
        self.assertEqual(L.desfase_valido(0.0, 0.0), (0.0, None))


class PostgreSQL(unittest.TestCase):
    ORIGINAL: ClassVar[list] = ["postgres", "-c", "max_connections=20", "-c", "ssl=off"]

    def test_diferencias_solo_los_dos_c(self):
        nuevo = self.ORIGINAL + ["-c", "log_checkpoints=on", "-c", "log_autovacuum_min_duration=0"]
        self.assertEqual(L.diferencias_comando(self.ORIGINAL, nuevo), [])
        # Negativo: un parámetro de más, o uno cambiado, es diferencia.
        self.assertTrue(L.diferencias_comando(self.ORIGINAL, nuevo + ["-c", "fsync=off"]))
        self.assertTrue(L.diferencias_comando(self.ORIGINAL, ["postgres", "-c", "max_connections=99"]))

    def test_yaml_escapa_dolar_y_comillas(self):
        texto = L.yaml_comando(["postgres", "-c", 'a="$x"'])
        self.assertIn('"a=\\"$$x\\""', texto)
        self.assertTrue(texto.startswith("services:\n  postgres:\n    command:\n"))

    def test_args_incluyen(self):
        args = ["postgres", "-c", "ssl=off", "-c", "log_checkpoints=on", "-c", "log_autovacuum_min_duration=0"]
        self.assertTrue(L.args_incluyen(args, L.EXTRAS_POSTGRES))
        self.assertFalse(L.args_incluyen(args[:5], L.EXTRAS_POSTGRES))


class Lector(unittest.TestCase):
    def inicio(self, **cambios):
        base = {"rutas": {"api": ["/sys/fs/cgroup/docker/x"]}, "padres": {"api": "/sys/fs/cgroup/docker"},
                "limites": {"api": {"memory.max": "268435456", "memory.swap.max": "268435456"}}, "hijos": []}
        base.update(cambios)
        return base

    def test_literales_de_la_api(self):
        self.assertEqual(L.problemas_inicio(self.inicio(), ["api"]), [])
        malo = self.inicio(limites={"api": {"memory.max": "536870912", "memory.swap.max": "268435456"}})
        self.assertEqual(len(L.problemas_inicio(malo, ["api"])), 1)

    def test_una_sola_ruta(self):
        for rutas in ([], ["a", "b"]):
            self.assertEqual(len(L.problemas_inicio(self.inicio(rutas={"api": rutas}), ["api"])), 1)

    def test_literales_del_control(self):
        ok = self.inicio(rutas={"control": ["/x"]}, padres={"control": "/p"},
                         limites={"control": {"memory.max": "67108864", "memory.swap.max": "67108864"}})
        self.assertEqual(L.problemas_inicio(ok, ["control"]), [])
        # Con los literales de la API, el control NO es el control.
        mal = self.inicio(rutas={"control": ["/x"]}, padres={"control": "/p"},
                          limites={"control": {"memory.max": "268435456", "memory.swap.max": "268435456"}})
        self.assertEqual(len(L.problemas_inicio(mal, ["control"])), 1)

    def test_hijos_ajenos(self):
        conocidos = {ID_API: {"nombre": "api", "etiquetas": {"com.docker.compose.project": "canario_estres",
                                                              "com.docker.compose.service": "api"}},
                     ID_K6: {"nombre": "k6", "etiquetas": {"canario.estres": "k6"}},
                     "f" * 64: {"nombre": "ajeno", "etiquetas": {}}}
        self.assertEqual(L.hijos_ajenos([f"docker-{ID_API}.scope", ID_K6], conocidos), [])
        self.assertEqual(L.hijos_ajenos([ID_API, "f" * 64], conocidos), ["ajeno"])
        # Un hijo cuyo id no se conoce también es ajeno.
        self.assertEqual(L.hijos_ajenos(["init.scope"], conocidos), ["init.scope"])
        # Un cgroup sin id y sin procesos (buildkit sin construir) no es ajeno;
        # con procesos, o sin el dato, sí. Un contenedor ajeno con id lo es
        # siempre, tenga o no procesos.
        procesos = {"buildkit": False, "buildx": True}
        self.assertEqual(L.hijos_ajenos(["buildkit", "buildx"], conocidos, procesos), ["buildx"])
        self.assertEqual(L.hijos_ajenos(["buildkit"], conocidos), ["buildkit"])
        self.assertEqual(L.hijos_ajenos(["f" * 64], conocidos, {"f" * 64: False}), ["ajeno"])

    def test_hijos_ajenos_con_un_valor_desconocido_de_canario_estres(self):
        # Enmienda v4.3, punto 4: con las etiquetas medidas del lector (ETIQUETAS_LECTOR) y
        # otro valor de canario.estres, el hijo es ajeno (antes del cambio 3, PARADA).
        raro = {**L.etiquetas_de(ETIQUETAS_LECTOR), "canario.estres": "otro"}
        conocidos = {"f" * 64: {"nombre": "canario_estres_raro", "etiquetas": raro}}
        self.assertEqual(L.hijos_ajenos(["f" * 64], conocidos), ["canario_estres_raro"])
        # Control: las mismas etiquetas con canario.estres=lector no son ajenas.
        conocidos = {"f" * 64: {"nombre": "canario_estres_lector_3", "etiquetas": L.etiquetas_de(ETIQUETAS_LECTOR)}}
        self.assertEqual(L.hijos_ajenos(["f" * 64], conocidos), [])

    def test_etiquetas(self):
        self.assertEqual(L.etiquetas_de("a=b,canario.estres=k6,sin_valor"), {"a": "b", "canario.estres": "k6"})

    def test_los_programas_embebidos_compilan_sin_comillas_dobles(self):
        for codigo in (L.CODIGO_LECTOR, L.CODIGO_CONTROL, L.CODIGO_HASH):
            compile(codigo, "<embebido>", "exec")
            self.assertNotIn('"', codigo)


class ControlPositivo(unittest.TestCase):
    def datos_buenos(self):
        serie = [(i * 0.25, cg(anon=(i + 1) * 4 * MIB, swap=(i * MIB if i > 4 else 0), inode=1,
                               oom_kill=1 if i == 11 else 0)) for i in range(12)]
        serie += [(3.0 + i * 0.25, cg(anon=(i + 1) * 4 * MIB, inode=2, oom_kill=1 if i == 5 else 0))
                  for i in range(6)]
        muestras, encs = L.etiquetar_cgroup(serie)
        eventos = [ev("start", "c1", 0.0, clase="control"), ev("die", "c1", 3.0, clase="control", codigo="137"),
                   ev("start", "c1", 3.1, clase="control"), ev("die", "c1", 4.6, clase="control", codigo="137")]
        limites = {"memory.max": "67108864", "memory.swap.max": "67108864"}
        return encs, muestras, eventos, limites

    def test_control_completo_pasa_todo(self):
        resultado = L.evaluar_control(*self.datos_buenos(), 2)
        self.assertTrue(all(ok for ok, _ in resultado), [t for ok, t in resultado if not ok])

    def test_si_falta_algo_el_control_falla(self):
        encs, muestras, eventos, limites = self.datos_buenos()
        # Sin el segundo die 137.
        self.assertFalse(all(ok for ok, _ in L.evaluar_control(encs, muestras, eventos[:3], limites, 2)))
        # Sin reinicio (una sola encarnación y un solo start).
        _, una = L.etiquetar_cgroup([(0.0, cg(anon=MIB)), (0.25, cg(anon=2 * MIB))])
        self.assertFalse(all(ok for ok, _ in L.evaluar_control(una, muestras, eventos[:2], limites, 2)))
        # Con los límites de la API, no es el control.
        mal = {"memory.max": "268435456", "memory.swap.max": "268435456"}
        self.assertFalse(all(ok for ok, _ in L.evaluar_control(encs, muestras, eventos, mal, 2)))
        # Sin swap nunca visto.
        sin_swap = [{**m, "swap_current": 0} for m in muestras]
        self.assertFalse(all(ok for ok, _ in L.evaluar_control(encs, sin_swap, eventos, limites, 2)))

    def test_oom_solo_cuenta_por_el_padre(self):
        encs, muestras, eventos, limites = self.datos_buenos()
        # Control positivo: con 2 subidas en el padre, todo pasa.
        self.assertTrue(all(ok for ok, _ in L.evaluar_control(encs, muestras, eventos, limites, 2)))
        # Negativo: 0 subidas en el padre y 2 eventos oom de Docker (y oom_kill
        # visto en el hijo) NO bastan: el control no se ve completo.
        con_oom_docker = eventos + [ev("oom", "c1", 2.9, clase="control"), ev("oom", "c1", 4.5, clase="control")]
        resultado = L.evaluar_control(encs, muestras, con_oom_docker, limites, 0)
        self.assertFalse(all(ok for ok, _ in resultado))
        self.assertEqual(next(t for ok, t in resultado if not ok)[:30], "el contador oom del cgroup pad")
        # Una sola subida tampoco basta.
        self.assertFalse(all(ok for ok, _ in L.evaluar_control(encs, muestras, eventos, limites, 1)))


IMAGEN_REF = "sha256:e830c91b8c28e06ee560d56d618113a56de4a0fed87c8e8ca02607f1b339c671"
IMAGEN_OTRA = "sha256:" + "b" * 64
IMAGEN_CADDY = "sha256:" + "c" * 64
ID_CADDY = "e" * 64


class ArgumentosArranque(unittest.TestCase):
    def test_solo_la_repeticion_1_construye(self):
        self.assertEqual(L.argumentos_arranque(1), ["up", "-d", "--build", "--wait", "api", "caddy"])
        # Control positivo del negativo: las siguientes NO llevan --build.
        self.assertEqual(L.argumentos_arranque(2), ["up", "-d", "--no-build", "--wait", "api", "caddy"])
        self.assertEqual(L.argumentos_arranque(3), ["up", "-d", "--no-build", "--wait", "api", "caddy"])

    def test_servicios_a_medida_para_hash(self):
        self.assertEqual(L.argumentos_arranque(1, ("api",)), ["up", "-d", "--build", "--wait", "api"])


class MismaImagen(unittest.TestCase):
    def test_imagen_distinta_es_parada_con_el_mensaje_literal(self):
        with self.assertRaises(L.Parada) as ctx:
            L.comprobar_misma_imagen(IMAGEN_REF, "sha256:" + "b" * 64, "api", 2)
        self.assertEqual(str(ctx.exception),
                         "la imagen de api de la repeticion 2 no es la de la repeticion 1 "
                         "(sha256:e830c91b8c28e06ee560d56d618113a56de4a0fed87c8e8ca02607f1b339c671 frente a "
                         "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb)")

    def test_control_positivo_el_mismo_id_no_para(self):
        self.assertIsNone(L.comprobar_misma_imagen(IMAGEN_REF, IMAGEN_REF, "api", 2))

    def test_vacio_o_mal_formado_es_parada(self):
        for malo in ("", "e830c91b8c28e06ee560d56d618113a56de4a0fed87c8e8ca02607f1b339c671", "sha256:abc",
                     "sha256:" + "B" * 64, "sha256:" + "b" * 65, None):
            with self.assertRaises(L.Parada, msg=repr(malo)):
                L.comprobar_misma_imagen(IMAGEN_REF, malo, "caddy", 3)
        # Dos vacíos iguales tampoco dan PASA (referencia mal formada).
        with self.assertRaises(L.Parada):
            L.comprobar_misma_imagen("", "", "api", 2)
        # Control: un id bien formado y distinto de ceros pasa su formato.
        self.assertIsNone(L.comprobar_misma_imagen(IMAGEN_OTRA, IMAGEN_OTRA, "api", 2))


class OrquestacionImagen(unittest.TestCase):
    """preparar_repeticion y iniciar_lector con Docker simulado, sobre dos
    repeticiones. La parte previa al alta de la empresa se aísla en
    preparar_repeticion para no montar mocks de todo ejecutar_repeticion."""

    def montar(self, imagen_rep2, contenedor=ID_API):
        """En la repetición 2, el contenedor `contenedor` (la API por defecto)
        pasa a tener la imagen `imagen_rep2`."""
        self.llamadas_control, self.arranques, self.lineas = [], [], []
        self.lineas_arranque = []
        imagen_de = {ID_API: IMAGEN_REF, ID_CADDY: IMAGEN_CADDY}

        def ejecutar_falso(args, timeout=900):
            return L.R(0, imagen_de[args[-1]] + "\n", "")

        def arrancar_falso(servicios, cpus, linea, rep=1, fijadas=False):
            self.arranques.append(rep)
            self.lineas_arranque.append(linea)
            if rep == 2:
                imagen_de[contenedor] = imagen_rep2

        ids = {"api": ID_API, "caddy": ID_CADDY, "postgres": ID_PG, "redis": "f" * 64}
        parches = [mock.patch.object(L, "ejecutar", ejecutar_falso), mock.patch.object(L, "arrancar", arrancar_falso),
                   mock.patch.object(L, "ids_servicios", lambda: dict(ids)),
                   mock.patch.object(L, "bajar_pila", lambda ej: None),
                   mock.patch.object(L, "comprobar_postgres_args", lambda ej: None),
                   mock.patch.object(L, "ejecutar_control",
                                     lambda ej, etapa: self.llamadas_control.append((etapa, ej.imagen)) or True),
                   mock.patch.object(L, "p", self.lineas.append),
                   mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False})]
        for parche in parches:
            parche.start()
            self.addCleanup(parche.stop)
        return L.Ejecucion(0.05, None, pathlib.Path("."), [0], [1], {}, linea_limites=LINEA_PRODUCCION_LITERAL)

    def test_control_inicial_una_sola_vez_y_misma_imagen_pasa(self):
        ej = self.montar(IMAGEN_REF)
        L.preparar_repeticion(ej, 1)
        L.preparar_repeticion(ej, 2)
        self.assertEqual(self.llamadas_control, [("inicial", IMAGEN_REF)])
        self.assertEqual(self.arranques, [1, 2])
        # La línea de límites de la ejecución llega a arrancar en las dos
        # repeticiones. El oráculo es el literal de producción, no ej.linea_limites
        # (que saldría del propio objeto) y distinto de L.LINEA_LIMITES.
        self.assertNotEqual(LINEA_PRODUCCION_LITERAL, L.LINEA_LIMITES)
        self.assertEqual(self.lineas_arranque, [LINEA_PRODUCCION_LITERAL, LINEA_PRODUCCION_LITERAL])
        self.assertIn("PASA  repeticion 2: misma imagen que la repeticion 1 en api (" + IMAGEN_REF + ") y caddy ("
                      + IMAGEN_CADDY + ")", self.lineas)
        self.assertIn("   repeticion 1: imagenes de referencia, api (" + IMAGEN_REF + ") y caddy (" + IMAGEN_CADDY
                      + ")", self.lineas)
        self.assertEqual(ej.imagen, IMAGEN_REF)

    def test_imagen_de_la_api_distinta_en_la_2_da_parada(self):
        # Que esta PARADA llega antes de cualquier lector lo da el orden de
        # ejecutar_repeticion (preparar_repeticion va antes de las rutas), no
        # esta prueba: aquí se comprueba la PARADA y su mensaje.
        ej = self.montar(IMAGEN_OTRA)
        L.preparar_repeticion(ej, 1)
        with self.assertRaises(L.Parada) as ctx:
            L.preparar_repeticion(ej, 2)
        self.assertEqual(str(ctx.exception),
                         "la imagen de api de la repeticion 2 no es la de la repeticion 1 ("
                         + IMAGEN_REF + " frente a " + IMAGEN_OTRA + ")")
        self.assertEqual(self.llamadas_control, [("inicial", IMAGEN_REF)])
        self.assertFalse(L.estado["falla"])

    def test_imagen_de_caddy_distinta_en_la_2_da_parada(self):
        # Negativo de caddy con la API igual; su control positivo es la
        # repetición 1 de esta misma prueba, que pasa sin PARADA.
        ej = self.montar(IMAGEN_OTRA, contenedor=ID_CADDY)
        L.preparar_repeticion(ej, 1)
        self.assertEqual(ej.imagenes, {"api": IMAGEN_REF, "caddy": IMAGEN_CADDY})
        with self.assertRaises(L.Parada) as ctx:
            L.preparar_repeticion(ej, 2)
        self.assertEqual(str(ctx.exception),
                         "la imagen de caddy de la repeticion 2 no es la de la repeticion 1 ("
                         + IMAGEN_CADDY + " frente a " + IMAGEN_OTRA + ")")

    def test_id_mal_formado_en_la_1_da_parada(self):
        # Control positivo: test_control_inicial_una_sola_vez_y_misma_imagen_pasa.
        ej = self.montar(IMAGEN_REF)
        with mock.patch.object(L, "ejecutar", lambda args, timeout=900: L.R(0, "\n", "")), \
                self.assertRaises(L.Parada) as ctx:
            L.preparar_repeticion(ej, 1)
        self.assertIn("no se obtiene un id de imagen sha256:<64 hex> de api en la repeticion 1", str(ctx.exception))
        self.assertEqual(self.llamadas_control, [])

    def test_control_con_el_mismo_id_el_lector_recibe_ese_id(self):
        ej = self.montar(IMAGEN_REF)
        L.preparar_repeticion(ej, 1)
        L.preparar_repeticion(ej, 2)
        with mock.patch.object(L, "Lector", side_effect=RuntimeError("parada del montaje")) as lector, \
                self.assertRaises(RuntimeError):
            L.iniciar_lector(ej, "login")
        self.assertEqual(lector.call_args[0][0], IMAGEN_REF)


class PuntosDeArranque(unittest.TestCase):
    """Que todo punto que arranca la pila de una repetición pasa por
    preparar_repeticion (y con él por argumentos_arranque y comprobar_imagenes).
    Es una prueba de texto del código: una estructura nueva que arrancara la
    pila por su cuenta con --build la haría fallar."""

    def test_l1_y_fases_arrancan_por_preparar_repeticion(self):
        import inspect
        for funcion in (L.ejecutar_repeticion, L.ejecutar_repeticion_fases):
            fuente = inspect.getsource(funcion)
            self.assertIn("preparar_repeticion(ej, rep)", fuente, funcion.__name__)
            self.assertNotIn("arrancar(", fuente, funcion.__name__)
            self.assertNotIn("ej.imagen is None", fuente, funcion.__name__)
        # Control positivo: preparar_repeticion sí arranca y comprueba imágenes.
        fuente = inspect.getsource(L.preparar_repeticion)
        self.assertIn("arrancar((", fuente)
        self.assertIn("comprobar_imagenes(ej, rep)", fuente)

    def test_recrear_api_no_construye(self):
        import inspect
        self.assertNotIn("--build", inspect.getsource(L.recrear_api))
        # Control positivo: el arranque de la repetición 1 sí construye.
        self.assertIn("--build", L.argumentos_arranque(1))


# Línea de límites de PRODUCCIÓN como literal (la de app/limitador.py por
# defecto, con el prefijo de la API). Es DISTINTA de L.LINEA_LIMITES: si el
# código sustituyera la de la ejecución por la constante de estrés, las
# pruebas que comparan contra este literal lo verían. No se deriva de L.
LINEA_PRODUCCION_LITERAL = ("INFO canario.arranque: LIMITES (por defecto): acceso=10/300 cuenta=60/60 "
                            "denuncia=10/3600 destinatario=3/900 destinatario_dia=10/86400 mensajes=30/3600 "
                            "otras=60/60 registro=10/3600 seguimiento=60/60")
ARGUMENTOS_INSPECT_API_NUEVO = ["docker", "inspect", "--format", "{{.Image}}", "b" * 64]


class ArgumentosRecreacion(unittest.TestCase):
    def test_la_recreacion_no_construye(self):
        self.assertEqual(L.argumentos_recreacion(),
                         ["up", "-d", "--force-recreate", "--no-deps", "--no-build", "--wait",
                          "--wait-timeout", "90", "api"])
        self.assertNotIn("--build", L.argumentos_recreacion())
        # Control positivo: el arranque de la repetición 1 sí lleva --build,
        # así que el assertNotIn de arriba sabe ver la opción.
        self.assertIn("--build", L.argumentos_arranque(1))

    def test_la_espera_de_salud_cabe_en_el_plazo_con_30_s_de_holgura(self):
        # Oráculos literales: 90 s de --wait-timeout y 120 s de plazo del
        # subprocess. Los 30 s de diferencia son los 10 s del stop de la API
        # vieja y los 20 s de borrarla y crear la nueva, que compose no cronometra.
        self.assertEqual(L.ESPERA_SALUD_RECREAR_S, 90)
        self.assertEqual(L.MARGEN_RECREAR_API_S, 120)
        self.assertTrue(90 <= 120 - 30)
        # Control: el valor que va en los argumentos es el mismo de la constante
        # (y no un 90 que se desincronice de ella).
        argumentos = L.argumentos_recreacion()
        self.assertEqual(argumentos[argumentos.index("--wait-timeout") + 1], "90")


class MismaImagenConRuta(unittest.TestCase):
    """Los dos mensajes con `etiqueta`. El control (sin `etiqueta`, los de
    siempre) son las pruebas de MismaImagen, que no cambian."""

    def test_imagen_distinta_con_ruta(self):
        with self.assertRaises(L.Parada) as ctx:
            L.comprobar_misma_imagen(IMAGEN_REF, IMAGEN_OTRA, "api", 2, etiqueta="login_empresa")
        self.assertEqual(str(ctx.exception),
                         "la imagen de api de la API recreada para login_empresa (repeticion 2) no es la de la "
                         "repeticion 1 (sha256:e830c91b8c28e06ee560d56d618113a56de4a0fed87c8e8ca02607f1b339c671 "
                         "frente a sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb)")

    def test_formato_con_ruta(self):
        with self.assertRaises(L.Parada) as ctx:
            L.comprobar_misma_imagen(IMAGEN_REF, "", "api", 3, etiqueta="denuncia")
        self.assertEqual(str(ctx.exception),
                         "no se obtiene un id de imagen sha256:<64 hex> de api en la API recreada para denuncia "
                         "(repeticion 3): ''")

    def test_control_con_ruta_y_misma_imagen_no_para(self):
        self.assertIsNone(L.comprobar_misma_imagen(IMAGEN_REF, IMAGEN_REF, "api", 2, etiqueta="login_empresa"))


class RecrearApi(unittest.TestCase):
    """recrear_api con Docker simulado. Cada negativo parte del montaje del
    control y cambia una sola cosa."""

    def montar(self, imagen_nueva=IMAGEN_REF, inspect=None):
        """`imagen_nueva` es la imagen del contenedor nuevo de la API;
        `inspect`, si se da, sustituye la respuesta del docker inspect."""
        self.llamadas_dc, self.inspecciones, self.limites, self.lineas = [], [], [], []
        # Orden de las horas del motor y del up: la ventana de mantenimiento
        # tiene que abrirse antes del up y cerrarse después.
        self.orden = []
        horas = iter([100.0, 101.0])
        imagen_de = {ID_API_NUEVO: imagen_nueva}

        def hora_falsa():
            hora = next(horas)
            self.orden.append(("hora", hora))
            return hora

        def ejecutar_falso(args, timeout=900):
            # Registra el plazo: el inspect tiene que llevar el suyo de 60 s.
            self.inspecciones.append((list(args), timeout))
            if inspect is not None:
                return inspect()
            # Un id desconocido (el contenedor viejo, por ejemplo) da KeyError.
            return L.R(0, imagen_de[args[-1]] + "\n", "")

        def dc_falso(*args, timeout=900):
            self.llamadas_dc.append((list(args), timeout))
            self.orden.append(("dc",))
            return L.R(0, "", "")

        ids = {"api": ID_API_NUEVO, "caddy": ID_CADDY, "postgres": ID_PG, "redis": "f" * 64}
        self.misma = mock.MagicMock(wraps=L.comprobar_misma_imagen)
        parches = [mock.patch.object(L, "ejecutar", ejecutar_falso), mock.patch.object(L, "dc", dc_falso),
                   mock.patch.object(L, "ids_servicios", lambda: dict(ids)),
                   mock.patch.object(L, "comprobar_limites_api",
                                     lambda ident, linea: self.limites.append((ident, linea))),
                   mock.patch.object(L, "hora_motor_ahora", hora_falsa),
                   mock.patch.object(L, "comprobar_misma_imagen", self.misma),
                   mock.patch.object(L, "p", self.lineas.append),
                   mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False})]
        for parche in parches:
            parche.start()
            self.addCleanup(parche.stop)
        ej = L.Ejecucion(0.05, None, pathlib.Path("."), [0], [1], {}, linea_limites=LINEA_PRODUCCION_LITERAL)
        ej.ids = {"api": ID_API, "caddy": ID_CADDY, "postgres": ID_PG, "redis": "f" * 64}
        ej.imagenes = {"api": IMAGEN_REF, "caddy": IMAGEN_CADDY}
        return ej

    def test_control_misma_imagen(self):
        ej = self.montar()
        L.recrear_api(ej, 2, etiqueta="login_empresa")
        # D1: oráculo con literales, plazo de 120 s para el subprocess y
        # --wait-timeout de 90 s para la espera de salud de compose.
        self.assertEqual(self.llamadas_dc,
                         [(["up", "-d", "--force-recreate", "--no-deps", "--no-build", "--wait",
                            "--wait-timeout", "90", "api"], 120)])
        self.assertIn("up -d --force-recreate --no-deps --no-build --wait --wait-timeout 90 api -> codigo 0",
                      self.lineas)
        self.assertEqual(self.inspecciones, [(ARGUMENTOS_INSPECT_API_NUEVO, 60)])
        self.assertIn("PASA  repeticion 2, login_empresa: la API recreada tiene la imagen de la repeticion 1 "
                      "(sha256:e830c91b8c28e06ee560d56d618113a56de4a0fed87c8e8ca02607f1b339c671)", self.lineas)
        self.assertEqual(ej.ids["api"], ID_API_NUEVO)
        # La línea que recibe la comprobación es la de la ejecución (literal de
        # producción), no la de estrés.
        self.assertEqual(self.limites, [(ID_API_NUEVO, LINEA_PRODUCCION_LITERAL)])
        self.assertEqual(ej.mantenimientos[-1]["desde"], 100.0)
        self.assertEqual(ej.mantenimientos[-1]["hasta"], 101.0)
        self.assertEqual(ej.mantenimientos[-1]["ids"], frozenset([ID_API]))
        # La ventana se abre antes del up y se cierra después (mata mover
        # "hasta" delante del up, que los valores 100.0 y 101.0 no ven).
        self.assertEqual(self.orden, [("hora", 100.0), ("dc",), ("hora", 101.0)])
        self.misma.assert_called_once_with(IMAGEN_REF, IMAGEN_REF, "api", 2, etiqueta="login_empresa")
        self.assertFalse(L.estado["falla"])

    def test_imagen_distinta_da_parada(self):
        ej = self.montar(imagen_nueva=IMAGEN_OTRA)
        with self.assertRaises(L.Parada) as ctx:
            L.recrear_api(ej, 2, etiqueta="login_empresa")
        self.assertEqual(str(ctx.exception),
                         "la imagen de api de la API recreada para login_empresa (repeticion 2) no es la de la "
                         "repeticion 1 (sha256:e830c91b8c28e06ee560d56d618113a56de4a0fed87c8e8ca02607f1b339c671 "
                         "frente a sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb)")
        # El estado refleja el contenedor real aunque haya PARADA.
        self.assertEqual(ej.ids["api"], ID_API_NUEVO)
        self.assertEqual(ej.mantenimientos[-1]["hasta"], 101.0)
        self.assertEqual(self.limites, [])
        self.assertFalse([linea for linea in self.lineas if linea.startswith("PASA  repeticion")])

    def test_sin_imagen_de_referencia_da_parada(self):
        ej = self.montar()
        ej.imagenes = None
        with self.assertRaises(L.Parada) as ctx:
            L.recrear_api(ej, 2, etiqueta="login_empresa")
        self.assertEqual(str(ctx.exception), "la API se recrea sin la imagen de referencia de la repeticion 1")
        self.assertEqual(self.llamadas_dc, [])
        self.assertEqual(ej.mantenimientos, [])

    def test_inspect_con_codigo_1_da_parada_con_la_cola_del_stderr(self):
        # 100 "C" y 300 "D" con salto final: la PARADA lleva solo los 300
        # ÚLTIMOS caracteres tras el strip, que son las "D".
        ej = self.montar(inspect=lambda: L.R(1, "", "C" * 100 + "D" * 300 + "\n"))
        with self.assertRaises(L.Parada) as ctx:
            L.recrear_api(ej, 2, etiqueta="login_empresa")
        self.assertEqual(str(ctx.exception),
                         "docker inspect de la API recreada para login_empresa (repeticion 2) falla (codigo 1): '"
                         + "D" * 300 + "'")
        self.misma.assert_not_called()
        self.assertEqual(self.limites, [])

    def test_inspect_que_no_responde_da_parada(self):
        # Solo el inspect lanza TimeoutExpired; el up (dc) responde con 0.
        # Control: test_control_misma_imagen, con el plazo de 60 s registrado.
        def colgado():
            raise subprocess.TimeoutExpired(ARGUMENTOS_INSPECT_API_NUEVO, 60)

        ej = self.montar(inspect=colgado)
        with self.assertRaises(L.Parada) as ctx:
            L.recrear_api(ej, 2, etiqueta="login_empresa")
        self.assertEqual(str(ctx.exception),
                         "docker inspect de la API recreada para login_empresa (repeticion 2) no responde en 60 s")
        self.assertEqual(self.inspecciones, [(ARGUMENTOS_INSPECT_API_NUEVO, 60)])
        self.misma.assert_not_called()


class ComprobarImagenesInspect(unittest.TestCase):
    """PY-2: comprobar_imagenes ya no descarta el código ni el stderr de
    docker inspect, y le da su plazo de 60 s."""

    def montar(self, respuesta):
        self.inspecciones, self.lineas = [], []

        def ejecutar_falso(args, timeout=900):
            self.inspecciones.append((list(args), timeout))
            return respuesta(args)

        parches = [mock.patch.object(L, "ejecutar", ejecutar_falso),
                   mock.patch.object(L, "p", self.lineas.append)]
        for parche in parches:
            parche.start()
            self.addCleanup(parche.stop)
        ej = L.Ejecucion(0.05, None, pathlib.Path("."), [0], [1], {})
        ej.ids = {"api": ID_API, "caddy": ID_CADDY, "postgres": ID_PG, "redis": "f" * 64}
        return ej

    def test_control_codigo_0_con_plazo_de_60_s(self):
        imagen_de = {ID_API: IMAGEN_REF, ID_CADDY: IMAGEN_CADDY}
        ej = self.montar(lambda args: L.R(0, imagen_de[args[-1]] + "\n", ""))
        L.comprobar_imagenes(ej, 1)
        self.assertEqual(self.inspecciones,
                         [(["docker", "inspect", "--format", "{{.Image}}", "a" * 64], 60),
                          (["docker", "inspect", "--format", "{{.Image}}", "e" * 64], 60)])
        self.assertEqual(ej.imagenes, {"api": IMAGEN_REF, "caddy": IMAGEN_CADDY})

    def test_inspect_con_codigo_1_da_parada(self):
        # Control: test_control_codigo_0_con_plazo_de_60_s y
        # OrquestacionImagen.test_id_mal_formado_en_la_1_da_parada (rc 0).
        ej = self.montar(lambda args: L.R(1, "", "Error: No such object: aaaa\n"))
        with self.assertRaises(L.Parada) as ctx:
            L.comprobar_imagenes(ej, 1)
        self.assertEqual(str(ctx.exception),
                         "docker inspect de api en la repeticion 1 falla (codigo 1): 'Error: No such object: aaaa'")
        self.assertIsNone(ej.imagenes)


class ConexionRecrearApi(unittest.TestCase):
    """ejecutar_ruta llama a recrear_api con la repetición y la ruta (como
    `etiqueta`), ANTES del lector de la ruta."""

    def lanzar(self, n_ruta):
        orden = []

        class Centinela(Exception):
            pass

        def lector_falso(ej, nombre):
            orden.append(("lector", nombre))
            raise Centinela

        # create_autospec: el doble tiene la firma REAL de recrear_api
        # (ej, rep, *, etiqueta). Con un lambda de *args, la firma vieja y la
        # nueva pasaban igual y la llamada rota de L3 y L3b no se veía.
        self.recrear = mock.create_autospec(L.recrear_api, side_effect=lambda *args, **kwargs: orden.append("recrear"))
        parches = [mock.patch.object(L, "recrear_api", self.recrear),
                   mock.patch.object(L, "iniciar_lector", lector_falso),
                   mock.patch.object(L, "p")]
        for parche in parches:
            parche.start()
            self.addCleanup(parche.stop)
        ej = L.Ejecucion(0.05, None, pathlib.Path("."), [0], [1], {"login_empresa": []})
        with self.assertRaises(Centinela):
            L.ejecutar_ruta(ej, 2, "login_empresa", n_ruta, False, {"salida": pathlib.Path(".")})
        return ej, orden

    def test_recrear_api_antes_del_lector(self):
        ej, orden = self.lanzar(1)
        self.assertEqual(orden, ["recrear", ("lector", "rep2_login_empresa")])
        # La llamada literal: repetición 2 y la ruta como `etiqueta`.
        self.assertEqual(self.recrear.call_args_list, [mock.call(ej, 2, etiqueta="login_empresa")])

    def test_control_primera_ruta_no_recrea(self):
        _, orden = self.lanzar(0)
        self.assertEqual(orden, [("lector", "rep2_login_empresa")])
        self.recrear.assert_not_called()


class SandwichJ5ConRecrearApiReal(unittest.TestCase):
    """sandwich_j5 con la recrear_api REAL y Docker simulado, con `ejecutar`
    como en RecrearApi.montar. Los dobles de ControlesConMocks y
    EstimacionDeTiempo sustituyen recrear_api por un autospec y prueban el
    orden; aquí se prueba que la llamada real desde el sandwich es válida y
    que sus textos y PARADAS llevan "J5". Cada negativo se compara con el
    control positivo (`correr()` sin cambios)."""
    POSITIVO: ClassVar[dict] = {"estado": 429, "inicio": 1795342203.0, "fin": 1795342203.1}
    NEGATIVO: ClassVar[dict] = {"estado": 401, "inicio": 1795342213.0, "fin": 1795342213.1}
    ARGUMENTOS_UP: ClassVar[list] = ["up", "-d", "--force-recreate", "--no-deps", "--no-build", "--wait",
                                     "--wait-timeout", "90", "api"]
    LINEA_MEDIDA_OK = "recrear_api: 2.5 s (plazo 120 s, espera de salud 90 s)"

    @contextlib.contextmanager
    def entorno(self, imagen_nueva=IMAGEN_REF, dc_efecto=None, con_referencia=True, monotonic=(10.0, 12.5)):
        """`dc_efecto(timeout)` sustituye la respuesta del up (devuelve un L.R
        o lanza); `monotonic` son los dos instantes (antes y después del up)."""
        e = types.SimpleNamespace(orden=[], lineas=[], controles=[], llamadas_dc=[], fallos=None, parada=None)
        horas = iter([100.0, 101.0])
        instantes = iter(monotonic)
        imagen_de = {ID_API_NUEVO: imagen_nueva}

        def hora_falsa():
            hora = next(horas)
            e.orden.append(("hora", hora))
            return hora

        def ejecutar_falso(args, timeout=900):
            # Solo el docker inspect de leer_imagen llega aquí: el up va por dc.
            return L.R(0, imagen_de[args[-1]] + "\n", "")

        def dc_falso(*args, timeout=900):
            e.llamadas_dc.append((list(args), timeout))
            e.orden.append(("dc",))
            return L.R(0, "", "") if dc_efecto is None else dc_efecto(timeout)

        def cliente_falso(ej, nombre, ip, peticiones):
            e.orden.append(nombre)
            return [dict(self.POSITIVO if nombre == "j5pos_r2" else self.NEGATIVO)]

        ids = {"api": ID_API_NUEVO, "caddy": ID_CADDY, "postgres": ID_PG, "redis": "f" * 64}
        # Los espías se crean ANTES de parchear: envuelven las funciones reales.
        e.misma = mock.MagicMock(wraps=L.comprobar_misma_imagen)
        e.leer = mock.MagicMock(wraps=L.leer_imagen)
        # time solo se sustituye en el espacio de nombres de lanzar: monotonic con
        # los valores fijos de la prueba y time() constante para la línea del sandwich.
        reloj = types.SimpleNamespace(time=lambda: 1000.0, monotonic=lambda: next(instantes))
        parches = [mock.patch.object(L, "ejecutar", ejecutar_falso), mock.patch.object(L, "dc", dc_falso),
                   mock.patch.object(L, "ids_servicios", lambda: dict(ids)),
                   mock.patch.object(L, "comprobar_limites_api", lambda ident, linea: None),
                   mock.patch.object(L, "hora_motor_ahora", hora_falsa),
                   mock.patch.object(L, "comprobar_misma_imagen", e.misma),
                   mock.patch.object(L, "leer_imagen", e.leer),
                   mock.patch.object(L, "cliente_control", cliente_falso),
                   mock.patch.object(L, "esperar_ventana", lambda *a: None),
                   mock.patch.object(L, "linea_control", lambda veredicto, texto: e.controles.append((veredicto, texto))),
                   mock.patch.object(L, "p", e.lineas.append),
                   mock.patch.object(L, "time", reloj),
                   mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False})]
        ej = L.Ejecucion(0.05, None, pathlib.Path("."), [0], [1], {}, linea_limites=LINEA_PRODUCCION_LITERAL)
        ej.ids = {"api": ID_API, "caddy": ID_CADDY, "postgres": ID_PG, "redis": "f" * 64}
        ej.imagenes = {"api": IMAGEN_REF, "caddy": IMAGEN_CADDY} if con_referencia else None
        ej.id_a, ej.contrasena = "a" * 32, "x"
        e.ej = ej
        with contextlib.ExitStack() as pila:
            for parche in parches:
                pila.enter_context(parche)
            yield e

    def correr(self, **cambios):
        """sandwich_j5 (L3, repetición 2) con la recrear_api real. Devuelve el
        estado del montaje con `fallos` o con el texto de la `parada`."""
        with self.entorno(**cambios) as e:
            try:
                e.fallos = L.sandwich_j5(e.ej, "l3", 2, {})
            except L.Parada as parada:
                e.parada = str(parada)
        return e

    def test_j5_control_positivo_con_la_recrear_api_real(self):
        e = self.correr()
        self.assertIsNone(e.parada)
        self.assertEqual(e.fallos, [])
        # Orden literal: positivo, ventana abierta, up, ventana cerrada, negativo.
        self.assertEqual(e.orden, ["j5pos_r2", ("hora", 100.0), ("dc",), ("hora", 101.0), "j5neg_r2"])
        self.assertEqual(e.llamadas_dc, [(self.ARGUMENTOS_UP, 120)])
        mantenimiento = e.ej.mantenimientos[-1]
        self.assertEqual((mantenimiento["desde"], mantenimiento["hasta"], mantenimiento["ids"]),
                         (100.0, 101.0, frozenset([ID_API])))
        self.assertEqual(e.ej.ids["api"], ID_API_NUEVO)
        # Los textos de leer_imagen y de pasa llevan "J5".
        e.leer.assert_called_once_with(ID_API_NUEVO, "la API recreada para J5 (repeticion 2)")
        e.misma.assert_called_once_with(IMAGEN_REF, IMAGEN_REF, "api", 2, etiqueta="J5")
        self.assertIn("PASA  repeticion 2, J5: la API recreada tiene la imagen de la repeticion 1 "
                      "(sha256:e830c91b8c28e06ee560d56d618113a56de4a0fed87c8e8ca02607f1b339c671)", e.lineas)
        self.assertIn(self.LINEA_MEDIDA_OK, e.lineas)
        self.assertEqual(e.controles, [("PASA", "J5: 429 antes de recrear y 401 despues, en la misma ventana")])

    def test_j5_imagen_distinta_es_parada_con_el_mensaje_completo(self):
        e = self.correr(imagen_nueva=IMAGEN_OTRA)
        self.assertEqual(e.parada,
                         "la imagen de api de la API recreada para J5 (repeticion 2) no es la de la "
                         "repeticion 1 (sha256:e830c91b8c28e06ee560d56d618113a56de4a0fed87c8e8ca02607f1b339c671 "
                         "frente a sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb)")
        # El negativo no llega a lanzarse con una API de otra imagen.
        self.assertEqual(e.orden, ["j5pos_r2", ("hora", 100.0), ("dc",), ("hora", 101.0)])
        # Control: con la misma imagen no hay PARADA (test anterior, repetido aquí
        # para que esta prueba no dependa del orden de ejecución).
        self.assertIsNone(self.correr().parada)

    def test_j5_sin_imagen_de_referencia_es_parada_literal(self):
        e = self.correr(con_referencia=False)
        self.assertEqual(e.parada, "la API se recrea sin la imagen de referencia de la repeticion 1")
        # PARADA antes de abrir la ventana y antes del up: ni mantenimiento ni dc ni medida.
        self.assertEqual(e.orden, ["j5pos_r2"])
        self.assertEqual(e.ej.mantenimientos, [])
        self.assertEqual(e.llamadas_dc, [])
        self.assertEqual([x for x in e.lineas if x.startswith("recrear_api:")], [])
        # Control: con referencia, la misma ejecución no para.
        self.assertIsNone(self.correr().parada)

    def test_j5_dc_que_vence_el_plazo_es_parada_y_deja_la_medida(self):
        def vence(timeout):
            raise subprocess.TimeoutExpired(["docker", "compose"], timeout)

        # M2: time.monotonic con valores fijos y la línea entera comparada como literal.
        e = self.correr(dc_efecto=vence, monotonic=(10.0, 130.0))
        self.assertEqual(e.parada, "la API no se recrea en 120 s (plazo del lanzador)")
        self.assertEqual(e.llamadas_dc, [(self.ARGUMENTOS_UP, 120)])
        self.assertIn("recrear_api: 120.0 s (plazo 120 s, espera de salud 90 s)", e.lineas)
        # No se llama a hora_motor_ahora dentro del finally ni después: una sola
        # hora (la apertura de la ventana) y ningún negativo.
        self.assertEqual(e.orden, ["j5pos_r2", ("hora", 100.0), ("dc",)])
        # Control: con rc=0 y los mismos instantes no hay PARADA; la PARADA viene del plazo.
        control = self.correr(monotonic=(10.0, 130.0))
        self.assertIsNone(control.parada)
        self.assertIn("recrear_api: 120.0 s (plazo 120 s, espera de salud 90 s)", control.lineas)

    def test_j5_dc_con_codigo_1_es_parada_y_deja_la_medida(self):
        e = self.correr(dc_efecto=lambda timeout: L.R(1, "", "fallo de compose\n"), monotonic=(10.0, 11.5))
        self.assertEqual(e.parada, "no se recrea la API: 'fallo de compose'")
        self.assertIn("recrear_api: 1.5 s (plazo 120 s, espera de salud 90 s)", e.lineas)
        self.assertIn("up -d --force-recreate --no-deps --no-build --wait --wait-timeout 90 api -> codigo 1", e.lineas)
        # La ventana de mantenimiento se cierra aunque el código no sea 0.
        self.assertEqual(e.ej.mantenimientos[-1]["hasta"], 101.0)
        # Control: con rc=0, sin PARADA.
        self.assertIsNone(self.correr(monotonic=(10.0, 11.5)).parada)


class FalsoProceso:
    def __init__(self, codigo, salida=b""):
        self.returncode = codigo
        self.stdout = io.BytesIO(salida)
        self._codigo = codigo

    def poll(self):
        return self._codigo


class LectorSinInicio(unittest.TestCase):
    """PY-2: la PARADA del lector da su causa y no espera los 60 s."""

    def lanzar(self, proceso, err=b""):
        def popen_falso(args, stdout, stderr, creationflags):
            stderr.write(err)
            stderr.flush()
            return proceso

        carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(carpeta.cleanup)
        parches = [mock.patch.object(L.subprocess, "Popen", popen_falso), mock.patch.object(L, "parar_proceso"),
                   mock.patch.object(L, "ejecutar")]
        for parche in parches:
            parche.start()
            self.addCleanup(parche.stop)
        ej = L.Ejecucion(0.05, None, pathlib.Path(carpeta.name), [0], [1], {})
        ej.imagen = IMAGEN_REF
        ej.ids = {s: "a" * 64 for s in L.SERVICIOS_PILA}
        return ej

    def test_proceso_terminado_da_codigo_y_cola_del_err_sin_esperar_60_s(self):
        err = (b"x" * 500) + b"Unable to find image\nError response from daemon: No such image: " + b"sha256:e830\n"
        ej = self.lanzar(FalsoProceso(125), err)
        inicio = time.monotonic()
        with self.assertRaises(L.Parada) as ctx:
            L.iniciar_lector(ej, "login")
        self.assertLess(time.monotonic() - inicio, 10)
        texto = str(ctx.exception)
        self.assertIn("125", texto)
        self.assertIn("No such image", texto)
        self.assertTrue(texto.startswith("el lector de cgroup no da su linea de inicio"))
        # La cola son unos 300 caracteres, no el fichero entero.
        self.assertNotIn("x" * 400, texto)

    def test_control_positivo_proceso_vivo_con_inicio_si_lo_da(self):
        linea = json.dumps({"tipo": "inicio", "rutas": {}}).encode() + b"\n"
        proceso = FalsoProceso(None, linea)
        ej = self.lanzar(proceso)
        lector = L.Lector(ej.imagen, {"api": ej.ids["api"]}, "1", 10, ej.salida / "ok.err")
        self.addCleanup(lector.err.close)
        self.assertTrue(lector.esperar("inicio", 5))

    def test_mensaje_puro(self):
        self.assertEqual(L.mensaje_lector_sin_inicio(125, "No such image"),
                         "el lector de cgroup no da su linea de inicio (codigo de salida 125; cola del .err: "
                         "'No such image')")
        # Control: con el proceso vivo no inventa un código.
        self.assertEqual(L.mensaje_lector_sin_inicio(None, ""),
                         "el lector de cgroup no da su linea de inicio (el proceso sigue en marcha; cola del .err: "
                         "'')")


class LiteralesArgon2(unittest.TestCase):
    def cuenta(self, texto):
        return [len(patron.findall(texto)) for patron in L.LITERALES_ARGON2]

    def test_personal_py_real_tiene_los_literales(self):
        texto = (pathlib.Path(__file__).resolve().parents[2] / "app" / "personal.py").read_text(encoding="utf-8")
        self.assertEqual(self.cuenta(texto), [1] * len(L.LITERALES_ARGON2))

    def test_un_valor_distinto_se_detecta(self):
        base = ("MEMORIA_ARGON2_KIB = 19456\nHASHES_SIMULTANEOS = 2\nITERACIONES_ARGON2 = 2\nPARALELISMO_ARGON2 = 1\n"
                "_hasher = PasswordHasher(time_cost=ITERACIONES_ARGON2, memory_cost=MEMORIA_ARGON2_KIB, "
                "parallelism=PARALELISMO_ARGON2, hash_len=32, salt_len=16, type=Type.ID)\n")
        self.assertEqual(self.cuenta(base), [1] * len(L.LITERALES_ARGON2))
        for viejo, nuevo in (("HASHES_SIMULTANEOS = 2", "HASHES_SIMULTANEOS = 3"),
                             ("MEMORIA_ARGON2_KIB = 19456", "MEMORIA_ARGON2_KIB = 65536")):
            self.assertNotEqual(self.cuenta(base.replace(viejo, nuevo)), [1] * len(L.LITERALES_ARGON2))


# ---------------------------------------------------------------------------
# L2, L3, L3b y L4. Los oráculos son literales de la segunda congelación
# (docs/informe-pruebas.md y sus erratas E1-E13), no derivados del código que se
# prueba. Cada comprobación negativa lleva su control positivo.
# ---------------------------------------------------------------------------
import csv as _csv


class Tasas(unittest.TestCase):
    def test_tasas_congeladas(self):
        self.assertEqual(L.tasas_de(0.0196), {"inundacion": 153.06, "login_pico": 102.04, "login_base": 10.2})
        # Control: otra t da otras tasas (la función no devuelve un literal).
        self.assertNotEqual(L.tasas_de(0.02)["login_pico"], 102.04)

    def test_n_de_ips_y_rangos_de_victimas(self):
        self.assertEqual(L.n_ips_ataque(102.04), 3402)
        self.assertEqual(L.ips_necesarias(5, 570, 10, 3600), 428)
        self.assertEqual(L.ips_necesarias(5, 570, 60, 60), 8)

    def test_tramo_con_decimales_va_por_100_s(self):
        self.assertEqual(L.tramo(153.06, 120, 150, 600), {"rate": 15306, "time_unit_s": 100, "duracion_s": 120,
                                                           "inicio_s": 150, "vus": 600})
        self.assertEqual(L.tramo(5, 390, 0, 50)["rate"], 5)
        self.assertEqual(L.tramo(10.2, 30, 0, 32)["rate"], 1020)

    def test_literales_de_produccion(self):
        self.assertEqual(
            L.LINEA_LIMITES_PRODUCCION,
            "INFO canario.arranque: LIMITES (por defecto): acceso=10/300 cuenta=60/60 denuncia=10/3600 "
            "destinatario=3/900 destinatario_dia=10/86400 mensajes=30/3600 otras=60/60 registro=10/3600 "
            "seguimiento=60/60")
        raiz = pathlib.Path(__file__).resolve().parents[2]
        texto = (raiz / "tests" / "security" / "verificar_denuncia.py").read_text(encoding="utf-8")
        self.assertIn("LIMITES (por defecto): acceso=10/300 cuenta=60/60 denuncia=10/3600 destinatario=3/900 ", texto)

    def test_403_literal_esta_en_el_caddy(self):
        raiz = pathlib.Path(__file__).resolve().parents[2]
        comun = (raiz / "proxy" / "comun.caddy").read_text(encoding="utf-8")
        self.assertIn("respond `" + L.CUERPO_403 + "` {err.status_code}", comun)
        produccion = (raiz / "proxy" / "Caddyfile.produccion").read_text(encoding="utf-8")
        self.assertIn("not remote_ip 10.88.1.2", produccion)
        self.assertEqual(L.CUERPO_403, '{"detalle": "petición no válida"}')


class Overrides(unittest.TestCase):
    def preparar(self, **kw):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            ficheros = L.preparar_overrides(d, [2, 4], **kw)
            return [(f.name, f.read_text(encoding="utf-8")) for f in ficheros]

    def test_estres_por_defecto_como_l1(self):
        ficheros = self.preparar()
        self.assertEqual([n for n, _ in ficheros], ["limites_estres.yml", "cpuset_estres.yml"])
        self.assertIn('CANARIO_LIMITES: "denuncia=1000000/3600', ficheros[0][1])

    def test_produccion_omite_canario_limites_y_no_lo_deja_vacio(self):
        ficheros = self.preparar(limites=None, caddy_produccion=True)
        self.assertEqual([n for n, _ in ficheros], ["cpuset_estres.yml", "caddy_produccion.yml"])
        for _, texto in ficheros:
            self.assertNotIn("CANARIO_LIMITES", texto)
        caddy = ficheros[1][1]
        self.assertIn('command: ["caddy", "run", "--config", "/etc/caddy/Caddyfile.produccion", "--adapter", '
                      '"caddyfile"]', caddy)
        self.assertIn("ports: !reset []", caddy)
        self.assertIn("edge:\n    internal: true", caddy)
        # Control: sin caddy_produccion no hay override de Caddy.
        self.assertNotIn("caddy_produccion.yml", [n for n, _ in self.preparar(limites=None)])


class ComprobarLimites(unittest.TestCase):
    def comprobar(self, registro, linea=None):
        def falso(args, timeout=900):
            return L.R(0, registro if args[1] == "logs" else "0\n", "")
        with mock.patch.object(L, "ejecutar", falso), mock.patch.object(L, "p", lambda t: None), \
                mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False}):
            if linea is None:
                return L.comprobar_limites_api("x")
            return L.comprobar_limites_api("x", linea)

    def test_linea_de_produccion_y_de_estres_se_distinguen(self):
        self.assertIsNone(self.comprobar(L.LINEA_LIMITES_PRODUCCION + "\n", L.LINEA_LIMITES_PRODUCCION))
        self.assertIsNone(self.comprobar(L.LINEA_LIMITES + "\n"))
        # Negativo: la linea de estres no vale cuando se esperan los de produccion.
        with self.assertRaises(L.Parada):
            self.comprobar(L.LINEA_LIMITES + "\n", L.LINEA_LIMITES_PRODUCCION)


class Ejecutar_k6(unittest.TestCase):
    def ejecutar(self, eventos, duracion=390):
        llamadas = []
        estado_json = json.dumps({"OOMKilled": False, "StartedAt": "2026-11-22T10:00:00.0Z",
                                  "FinishedAt": "2026-11-22T10:10:00.0Z"})

        def falso(args, timeout=900):
            llamadas.append((args, timeout))
            if args[1] == "run":
                return L.R(0, "k6id\n", "")
            if args[1] == "wait":
                return L.R(0, "0\n", "")
            if args[1] == "logs":
                return L.R(0, "T0_MS=1\n", "")
            if args[1] == "inspect":
                return L.R(0, estado_json, "")
            return L.R(0, "", "")

        contexto = {"vigilados": list, "cpus_k6": "4,6", "datos": pathlib.Path("d"),
                    "eventos": types.SimpleNamespace(esperar=lambda pred, plazo: any(pred(e) for e in eventos))}
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(L, "ejecutar", falso), mock.patch.object(L, "medir_desfase", lambda: 0.0), \
                mock.patch.object(L, "Estadisticas", lambda c, destino: types.SimpleNamespace(parar=lambda: None)), \
                mock.patch.object(L, "p", lambda t: None):
            res = L.ejecutar_k6(contexto, "prueba", "fases.js", ["--network", "none"], duracion, pathlib.Path(d))
        return res, llamadas

    def test_devuelve_sin_conclusion_como_lista_con_el_die_ausente(self):
        solo_start = [{"id": "k6id", "accion": "start"}]
        res, _ = self.ejecutar(solo_start)
        self.assertEqual(len(res["sin_conclusion"]), 1)
        self.assertIn("die", res["sin_conclusion"][0])
        # Control positivo: con start y die, la lista esta vacia.
        res, _ = self.ejecutar(solo_start + [{"id": "k6id", "accion": "die"}])
        self.assertEqual(res["sin_conclusion"], [])

    def test_plazo_de_wait_es_duracion_mas_graceful_mas_300(self):
        _, llamadas = self.ejecutar([])
        esperas = [t for a, t in llamadas if a[1] == "wait"]
        self.assertEqual(esperas, [390 + 20 + 300])

    def test_k_plazo_real_de_docker_wait_en_l4(self):
        # Enmienda v4.3, punto 3 (prueba k): el plazo que llega a docker wait en L4, con
        # la duración que calcula ejecutar_repeticion_fases (espera 0 + duracion_total).
        # Humo posterior a los 300 s con maxDuration 90 s y gracefulStop 20 s, literales:
        # duracion_total = 300 + 90 + 20 = 410 y el plazo = 410 + 20 (GRACEFUL_STOP_S) +
        # 300 (INICIALIZACION_S) = 730. El gracefulStop cuenta dos veces (en fin_humo y
        # en el plazo): queda escrito y es hacia el lado seguro (más plazo, nunca menos).
        esc = L.escenarios_pico(L.tasas_de(0.0196))
        humo = {"nombre": "humo_posterior", "inicio_s": 300, "max_duracion_s": 90, "graceful_stop_s": 20}
        _, llamadas = self.ejecutar([], duracion=0 + L.duracion_total(esc, [humo]))
        self.assertEqual([t for a, t in llamadas if a[1] == "wait"], [730])
        # Control: con maxDuration 100 s el plazo sube a 740.
        _, llamadas = self.ejecutar([], duracion=0 + L.duracion_total(esc, [{**humo, "max_duracion_s": 100}]))
        self.assertEqual([t for a, t in llamadas if a[1] == "wait"], [740])

    def test_script_y_red_van_en_el_run(self):
        _, llamadas = self.ejecutar([])
        run = next(a for a, _ in llamadas if a[1] == "run")
        self.assertIn("/prueba/fases.js", run)
        self.assertEqual(run[run.index("--network") + 1], "none")
        self.assertIn("no-new-privileges", run)


class Ips(unittest.TestCase):
    def test_indices_literales(self):
        self.assertEqual(L.ip_de_indice(0), "198.18.0.1")
        self.assertEqual(L.ip_de_indice(253), "198.18.0.254")
        self.assertEqual(L.ip_de_indice(254), "198.18.1.1")
        self.assertEqual(L.ip_de_indice(130047), "198.19.255.254")
        self.assertEqual(L.ip_de_indice(130046), "198.19.255.253")
        with self.assertRaises(ValueError):
            L.ip_de_indice(130048)

    def test_plan_l3b_no_se_solapa_ni_toca_strict_ni_cambia_entre_repeticiones(self):
        plan = L.plan_ips("l3b", 3, 3402)
        todas = []
        for rep in (1, 2, 3):
            self.assertEqual({k: len(v) for k, v in plan[rep].items()},
                             {"ataque": 3402, "control": 10, "denuncia": 428, "seguimiento": 8, "web_seguimiento": 8,
                              "strict_falsas": 70})
            for rol, ips in plan[rep].items():
                if rol != "strict_falsas":
                    todas += ips
        self.assertEqual(len(todas), len(set(todas)))
        for reservada in ("198.19.255.254", "198.19.255.253", "198.19.255.252"):
            self.assertNotIn(reservada, todas)
        # El bloque con nombre de las IPs falsas de strict (S9): 70 distintas, el
        # mismo en las tres repeticiones, entre 198.19.255.182 y 198.19.255.251,
        # sin tocar ninguna IP de los demas bloques ni las reservadas.
        falsas = plan[1]["strict_falsas"]
        self.assertEqual((falsas[0], falsas[-1]), ("198.19.255.182", "198.19.255.251"))
        self.assertEqual(len(set(falsas)), 70)
        self.assertEqual(plan[2]["strict_falsas"], falsas)
        self.assertEqual(plan[3]["strict_falsas"], falsas)
        self.assertFalse(set(falsas) & set(todas))
        self.assertNotIn(L.ip_de_indice(130045), falsas)
        self.assertEqual(L.ip_de_indice(130045), "198.19.255.252")
        # Cambian en cada repeticion.
        self.assertNotEqual(plan[1]["ataque"][0], plan[2]["ataque"][0])

    def test_plan_l3_son_200_ips(self):
        self.assertEqual(len(L.plan_ips("l3", 2)[1]["carga"]), 200)

    def test_solape_se_detecta_y_para(self):
        # Control positivo: bloques disjuntos, sin problemas.
        self.assertEqual(L.solapes_de_bloques({"a": (0, 10), "b": (10, 10)}), [])
        # Negativos: solape y salida del espacio permitido.
        self.assertTrue(L.solapes_de_bloques({"a": (0, 10), "b": (5, 10)}))
        self.assertTrue(L.solapes_de_bloques({"a": (130040, 10)}))
        with self.assertRaises(L.Parada):
            L.plan_ips("l3b", 40, 3402)


class Degradacion(unittest.TestCase):
    def test_bordes_2x_frente_a_mas_100(self):
        # base 10 ms: el suelo de +100 manda (110); base 200 ms: manda el doble (400).
        self.assertFalse(L.degradada(10, 110, 10000))
        self.assertTrue(L.degradada(10, 110.1, 10000))
        self.assertFalse(L.degradada(200, 400, 10000))
        self.assertTrue(L.degradada(200, 400.1, 10000))

    def test_el_slo_tambien_degrada(self):
        self.assertFalse(L.degradada(400, 500, 500))
        self.assertTrue(L.degradada(400, 501, 500))

    def test_victima(self):
        base = 50
        ok = {"peticiones": 600, "p95_ms": 120, "tasa_errores": 0.0}
        self.assertEqual(L.veredicto_victima(base, ok, 500, 0), ("PASA", []))
        self.assertEqual(L.veredicto_victima(base, {**ok, "p95_ms": 151}, 500, 0)[0], "FALLA")
        self.assertEqual(L.veredicto_victima(base, {**ok, "tasa_errores": 0.01}, 500, 0)[0], "FALLA")
        self.assertEqual(L.veredicto_victima(base, {**ok, "tasa_errores": 0.0099}, 500, 0)[0], "PASA")
        self.assertEqual(L.veredicto_victima(base, ok, 500, 1)[0], "FALLA")
        self.assertEqual(L.veredicto_victima(base, {**ok, "p95_ms": 600}, 500, 0)[0], "FALLA")
        # Una victima caida es FALLA, no SIN CONCLUSION.
        self.assertEqual(L.veredicto_victima(base, {"peticiones": 0, "p95_ms": None, "tasa_errores": None}, 500, 0)[0],
                         "FALLA")

    def test_veredicto_l2_es_el_de_la_peor(self):
        self.assertEqual(L.veredicto_l2({"a": ("PASA", []), "b": ("PASA", [])}), "PASA")
        self.assertEqual(L.veredicto_l2({"a": ("PASA", []), "b": ("FALLA", ["x"])}), "FALLA")

    def test_errores_del_login_no_cuentan_503(self):
        self.assertFalse(L.es_error_login(503))
        self.assertFalse(L.es_error_login(401))
        self.assertTrue(L.es_error_login(0))
        self.assertTrue(L.es_error_login(500))
        self.assertTrue(L.es_error_login(502))
        # B2: control positivo (1 % o mas de errores, p95 alto, descartes) y negativo.
        self.assertTrue(L.ataque_efectivo(1501, 0.0, 0))
        self.assertFalse(L.ataque_efectivo(1500, 0.0, 0))
        self.assertTrue(L.ataque_efectivo(100, 0.01, 0))
        self.assertTrue(L.ataque_efectivo(100, 0.0, 3))
        self.assertFalse(L.ataque_efectivo(100, 0.0099, 0))

    def test_mediana_con_none_como_infinito(self):
        inf = float("inf")
        # H5: un p95 sin respuestas (la victima cayo) cuenta como infinito: 100, 200, 300, inf -> (200 + 300) / 2.
        self.assertEqual(L.mediana_p95([100, None, 300, 200]), 250.0)
        # Con dos de tres sin respuestas, la mediana es infinita (no 100).
        self.assertEqual(L.mediana_p95([None, None, 100]), inf)
        # Control positivo: sin ningun None, la mediana de siempre.
        self.assertEqual(L.mediana_p95([100, 300, 200]), 200)
        self.assertEqual(L.mediana_p95([None]), inf)
        self.assertIsNone(L.mediana_p95([]))


class ValidezYControles(unittest.TestCase):
    def f(self, motivo="m"):
        return {"motivo": motivo}

    def test_control_positivo_sin_fallos_deja_pasar(self):
        self.assertEqual(L.veredicto_con_validez("PASA", [], True), ("PASA", []))
        self.assertEqual(L.veredicto_con_validez("FALLA", [], True), ("FALLA", []))

    def test_la_validez_gana_a_falla(self):
        v, _ = L.veredicto_con_validez("FALLA", [self.f("cpu de k6")], True)
        self.assertEqual(v, "SIN CONCLUSION")
        # peor_estado NO sirve: daria FALLA.
        self.assertEqual(L.peor_estado(["FALLA", "SIN CONCLUSION"]), "FALLA")

    def test_control_del_ataque_solo_rebaja_un_pasa(self):
        self.assertEqual(L.veredicto_con_validez("PASA", [], False)[0], "SIN CONCLUSION")
        self.assertEqual(L.veredicto_con_validez("FALLA", [], False)[0], "FALLA")
        # None = no aplica.
        self.assertEqual(L.veredicto_con_validez("PASA", [], None)[0], "PASA")

    def test_la_muerte_de_canario_es_falla_y_la_validez_no_la_rebaja(self):
        # H2 y H10: la muerte (FALLA de veredicto_muerte) gana a cualquier fallo de validez.
        v = L.veredicto_con_validez("PASA", [self.f("cpu de k6")], False, muertes=["FALLA"])
        self.assertEqual(v[0], "FALLA")
        v = L.veredicto_con_validez("SIN CONCLUSION", [self.f("cpu de k6")], None, muertes=["SIN CONCLUSION", "FALLA"])
        self.assertEqual(v[0], "FALLA")
        # Solo el OOM global de la VM (SIN CONCLUSION) no es una muerte de Canario.
        v = L.veredicto_con_validez("PASA", [], True, muertes=["SIN CONCLUSION"])
        self.assertEqual(v[0], "SIN CONCLUSION")
        # Control positivo: sin muertes ni fallos, el resultado de los oraculos.
        self.assertEqual(L.veredicto_con_validez("PASA", [], True, muertes=[])[0], "PASA")
        self.assertEqual(L.veredicto_con_validez("PASA", [], True, muertes=())[0], "PASA")

    def test_combinar_resultados_con_peor_estado(self):
        # H3: FALLA > SIN CONCLUSION > PASA; la validez entra aparte.
        self.assertEqual(L.combinar_resultados(["PASA", "SIN CONCLUSION", "FALLA"]), "FALLA")
        self.assertEqual(L.combinar_resultados(["PASA", "SIN CONCLUSION", "PASA"]), "SIN CONCLUSION")
        self.assertEqual(L.combinar_resultados(["PASA", "PASA", "PASA"]), "PASA")


class AgregarFases(unittest.TestCase):
    """agregar_fases: los veredictos finales de cada parte (A1, E9, H1-H4, E15)."""

    def setUp(self):
        self.parche = mock.patch.object(L, "p", lambda *a, **k: None)
        self.parche.start()
        self.addCleanup(self.parche.stop)

    def victimas(self, carga_p95, base_p95=50):
        return {ruta: {"base": {"p95_ms": base_p95},
                       "carga": {"peticiones": 600, "p95_ms": carga_p95, "tasa_errores": 0.0},
                       "descartes_aviso": 0} for ruta in L.SLO_VICTIMAS_MS}

    def login(self, p95):
        return {"p95_ms": p95, "tasa_errores": 0.0, "descartes_aviso": 0}

    def repeticion(self, numero, partes, muertes=(), comun=()):
        return {"modo": "x", "repeticion": numero, "muertes": list(muertes), "reinicios": 0, "comun": list(comun),
                "partes": partes, "veredictos": {n: ("PASA", []) for n in partes}}

    def parte(self, resultado, validez=(), control=None, detalle=None):
        return {"resultado": resultado, "validez": list(validez), "control_ataque": control, "detalle": detalle or {}}

    def l3(self, resultados, **extra):
        return [self.repeticion(i + 1, {"l3": self.parte(r)}, **extra) for i, r in enumerate(resultados)]

    def test_l3_combina_con_peor_estado(self):
        self.assertEqual(L.agregar_fases("l3", self.l3(["PASA", "PASA", "PASA"]), 3)["l3"][0], "PASA")
        self.assertEqual(L.agregar_fases("l3", self.l3(["PASA", "FALLA", "PASA"]), 3)["l3"][0], "FALLA")
        self.assertEqual(L.agregar_fases("l3", self.l3(["PASA", "SIN CONCLUSION", "PASA"]), 3)["l3"][0], "SIN CONCLUSION")

    def test_a1_exige_tres_repeticiones(self):
        self.assertEqual(L.agregar_fases("l3", self.l3(["PASA", "PASA"]), 2)["l3"][0], "SIN CONCLUSION")
        self.assertEqual(L.agregar_fases("l3", self.l3(["PASA", "PASA", "PASA"]), 2)["l3"][0], "SIN CONCLUSION")

    def test_la_validez_de_una_repeticion_gana_a_la_falla_de_otra(self):
        repeticiones = [self.repeticion(1, {"l3": self.parte("FALLA")}),
                        self.repeticion(2, {"l3": self.parte("PASA", validez=[{"motivo": "J2"}])}),
                        self.repeticion(3, {"l3": self.parte("PASA")})]
        self.assertEqual(L.agregar_fases("l3", repeticiones, 3)["l3"][0], "SIN CONCLUSION")

    def test_los_fallos_globales_dan_sin_conclusion_y_la_muerte_los_supera(self):
        globales = [{"motivo": "anti-fuga"}]
        self.assertEqual(L.agregar_fases("l3", self.l3(["PASA"] * 3), 3, globales)["l3"][0], "SIN CONCLUSION")
        self.assertEqual(L.agregar_fases("l3", self.l3(["PASA"] * 3, muertes=["FALLA"]), 3, globales)["l3"][0], "FALLA")
        # Control positivo: sin globales, PASA.
        self.assertEqual(L.agregar_fases("l3", self.l3(["PASA"] * 3), 3, [])["l3"][0], "PASA")

    def l3b(self, carga_victimas, p95_login, resultado_a="PASA"):
        detalle = {"victimas": self.victimas(carga_victimas), "login": self.login(p95_login)}
        return [self.repeticion(i, {"l3b-a": self.parte(resultado_a),
                                    "l3b-b": self.parte("PASA", detalle=detalle)}) for i in (1, 2, 3)]

    def test_l3b_da_dos_veredictos_independientes(self):
        # Victimas a 400 ms con base 50 (limite max(100, 150)) y login a 2000 ms (> 1500: el ataque existe, B2).
        finales = L.agregar_fases("l3b", self.l3b(400, 2000), 3)
        self.assertEqual(sorted(finales), ["l3b-a", "l3b-b"])
        self.assertEqual(finales["l3b-a"][0], "PASA")
        self.assertEqual(finales["l3b-b"][0], "FALLA")
        # Control positivo: victimas a 60 ms con el ataque existente: l3b-b PASA.
        self.assertEqual(L.agregar_fases("l3b", self.l3b(60, 2000), 3)["l3b-b"][0], "PASA")
        # Una FALLA de l3b-a no se mezcla con l3b-b.
        finales = L.agregar_fases("l3b", self.l3b(60, 2000, resultado_a="FALLA"), 3)
        self.assertEqual((finales["l3b-a"][0], finales["l3b-b"][0]), ("FALLA", "PASA"))

    def test_b2_solo_actua_sobre_l3b_b_y_solo_rebaja_un_pasa(self):
        # Ataque inexistente (login a 100 ms, sin errores ni descartes) con victimas sanas: SIN CONCLUSION en l3b-b
        # y no toca a l3b-a.
        finales = L.agregar_fases("l3b", self.l3b(60, 100), 3)
        self.assertEqual((finales["l3b-a"][0], finales["l3b-b"][0]), ("PASA", "SIN CONCLUSION"))
        # Con las victimas caidas y el ataque inexistente sigue siendo FALLA: B2 no rebaja una FALLA.
        self.assertEqual(L.agregar_fases("l3b", self.l3b(400, 100), 3)["l3b-b"][0], "FALLA")

    def test_la_linea_de_falla_de_l3b_b_con_a2_y_no_hay_punto_de_politica(self):
        # Con el mamparo de A2 la FALLA ya no es la esperada de E15 (plan tanda 4, §4).
        self.assertEqual(L.LINEA_L3B_B_FALLA, "L3b-b: FALLA (NO OK; con el mamparo de A2 el diseño ya no la espera; "
                                              "threat-model §8, \"Agotar los hilos de la API con logins\", sigue "
                                              "ABIERTA)")
        fuente = pathlib.Path(L.__file__).read_text(encoding="utf-8")
        # E15: L3b-b entra en el resultado global como cualquier otra parte; no hay interruptor.
        self.assertNotIn("L3B_B_CUENTA_PARA_GLOBAL", fuente)
        self.assertEqual(L.PARTES["l3b"], ("l3b-a", "l3b-b"))

    def test_la_cota_del_coste_solo_con_falla_de_l3b_b_y_b2(self):
        self.assertEqual(L.texto_cota_ataque("FALLA", True, 3402),
                         "cota superior del coste a esta tasa y duracion, IPv4: 3402 IPs sostenidas")
        # Cada una de las otras combinaciones: nada.
        self.assertEqual(L.texto_cota_ataque("FALLA", False, 3402), "")
        self.assertEqual(L.texto_cota_ataque("PASA", True, 3402), "")
        self.assertEqual(L.texto_cota_ataque("SIN CONCLUSION", True, 3402), "")


class DescartesE14(unittest.TestCase):
    """E14: los descartes de k6 en L4 invalidan ventanas por ruta."""

    def csv(self):
        return {"denuncia__base": [1000.5, 1010.5], "denuncia__carga": [1200.0],
                "seguimiento__recup": [1500.0], "web_seguimiento__base": [1020.0],
                "login_email__carga": [1190.0], "sonda_salud": [1005.0, 1006.0]}

    def test_cuatro_rutas_en_cualquier_fase_y_sin_la_sonda_de_salud(self):
        d = L.descartes_de_rutas(self.csv(), 1000.0)
        self.assertEqual(d, {"denuncia": [0.5, 10.5, 200.0], "seguimiento": [500.0], "web_seguimiento": [20.0],
                             "login_email": [190.0]})
        # Control: sin descartes, listas vacias en las cuatro rutas.
        self.assertEqual(L.descartes_de_rutas({}, 1000.0),
                         {"denuncia": [], "seguimiento": [], "web_seguimiento": [], "login_email": []})
        # seguimiento no recoge los de web_seguimiento (prefijo distinto).
        self.assertNotIn(20.0, d["seguimiento"])

    def test_descartes_en_tramo_es_semiabierto(self):
        self.assertEqual(L.descartes_en_tramo([0.5, 10.5, 30.0], 0, 30), 2)
        self.assertEqual(L.descartes_en_tramo([0.5, 10.5, 30.0], 30, 60), 1)
        self.assertEqual(L.descartes_en_tramo([], 0, 30), 0)

    def test_un_descarte_invalida_las_diez_ventanas_que_lo_contienen(self):
        # Descarte en 15,5: afecta a las ventanas de inicio 6 a 15 y a ninguna mas (E9, E14).
        ventanas = [(s, 10.0, 50) for s in range(30)]
        serie = L.serie_cumple(ventanas, 10.0, 500, [15.5])
        malas = [s for s, ok in serie if not ok]
        self.assertEqual(malas, list(range(6, 16)))
        # Con o sin aviso es lo mismo: serie_cumple no mira el aviso. Control: sin descartes, todas cumplen.
        self.assertTrue(all(ok for _, ok in L.serie_cumple(ventanas, 10.0, 500, [])))

    def test_la_recuperacion_no_se_da_con_un_descarte_dentro_de_la_ventana(self):
        # Fin del pico 180. Todo bien salvo un descarte en 200,5: las ventanas 191 a 200 no cumplen,
        # asi que s0 = 201 -> 21 s (y no 0).
        ventanas = [(s, 10.0, 50) for s in range(180, 350)]
        serie = L.serie_cumple(ventanas, 10.0, 500, [200.5])
        self.assertEqual(L.segundos_hasta_recuperar({"a": serie}, 180), 21)
        # Control positivo: sin el descarte, 0 s.
        self.assertEqual(L.segundos_hasta_recuperar({"a": L.serie_cumple(ventanas, 10.0, 500, [])}, 180), 0)


class VentanasLimitador(unittest.TestCase):
    def filas(self, ip, inicios, estado, dur=0.05):
        return [{"ip": ip, "inicio": t, "fin": t + dur, "estado": estado} for t in inicios]

    def test_ambigua_si_cruza_la_frontera(self):
        self.assertEqual(L.ventana_de_peticion(119.99, 120.05, 60), (1, True))
        self.assertEqual(L.ventana_de_peticion(100.0, 100.05, 60), (1, False))
        self.assertEqual(L.ventana_de_peticion(60.0, 60.05, 60), (1, False))

    def test_61_aceptadas_no_ambiguas_es_falla_y_60_pasa(self):
        # Control positivo: 60 aceptadas y el resto 429 pasa.
        ok = self.filas("a", [60 + i * 0.5 for i in range(60)], 404) + self.filas("a", [95 + i * 0.1 for i in range(5)], 429)
        v, _ = L.veredicto_l3(L.contar_por_ip_ventana(ok, 60, 404), 60)
        self.assertEqual(v, "PASA")
        malo = self.filas("a", [60 + i * 0.4 for i in range(61)], 404)
        v, _ = L.veredicto_l3(L.contar_por_ip_ventana(malo, 60, 404), 60)
        self.assertEqual(v, "FALLA")

    def test_solo_pasa_contando_ambiguas_es_sin_conclusion(self):
        filas = self.filas("a", [60 + i * 0.4 for i in range(60)], 404)
        filas += [{"ip": "a", "inicio": 119.99, "fin": 120.05, "estado": 404}]
        v, _ = L.veredicto_l3(L.contar_por_ip_ventana(filas, 60, 404), 60)
        self.assertEqual(v, "SIN CONCLUSION")

    def test_solo_cuenta_el_estado_aceptado_y_los_503_van_aparte(self):
        filas = self.filas("a", [60 + i * 0.4 for i in range(60)], 404) + self.filas("a", [90, 91, 92], 503)
        pares = L.contar_por_ip_ventana(filas, 60, 404)
        self.assertEqual(L.veredicto_l3(pares, 60)[0], "PASA")
        self.assertEqual(pares[("a", 1)]["n503"], 3)
        # En L3b el aceptado es 401: los 404 no cuentan.
        self.assertEqual(L.contar_por_ip_ventana(filas, 60, 401)[("a", 1)]["aceptadas"], 0)

    def test_retry_after_fuera_de_rango_es_falla_con_control(self):
        pares = L.contar_por_ip_ventana(self.filas("a", [60 + i for i in range(10)], 404), 60, 404)
        self.assertEqual(L.veredicto_l3(pares, 60, 0)[0], "PASA")
        self.assertEqual(L.veredicto_l3(pares, 60, 1)[0], "FALLA")
        self.assertTrue(L.retry_after_valido(1, 60))
        self.assertTrue(L.retry_after_valido(60, 60))
        self.assertFalse(L.retry_after_valido(61, 60))
        self.assertTrue(L.retry_after_valido(61, 300))
        self.assertFalse(L.retry_after_valido(301, 300))
        self.assertFalse(L.retry_after_valido(0, 60))
        self.assertFalse(L.retry_after_valido(-1, 60))
        # Un 429 sin fila de Retry-After tambien cuenta como no valido.
        self.assertEqual(L.retry_after_invalidos([30, 61, -1], 5, 60), 2 + 2)
        self.assertEqual(L.retry_after_invalidos([30, 31], 2, 60), 0)

    def test_control_positivo_j2(self):
        # 60 aceptadas y luego 429: control bien.
        buenos = self.filas("a", [60 + i * 0.5 for i in range(60)], 404) + self.filas("a", [91 + i * 0.1 for i in range(3)], 429)
        self.assertTrue(L.control_l3(L.contar_por_ip_ventana(buenos, 60, 404), 60)[0])
        # Un 429 en la peticion 10: el limite no es el esperado, SIN CONCLUSION.
        malos = self.filas("a", [60 + i * 0.5 for i in range(9)], 404) + self.filas("a", [65], 429)
        self.assertFalse(L.control_l3(L.contar_por_ip_ventana(malos, 60, 404), 60)[0])
        # Con 3 peticiones previas con estado 503 y 0, 429 en la 58.a ya no es de las protegidas (60 - 2 = 58).
        previas = self.filas("a", [60, 61], 503) + self.filas("a", [62 + i * 0.2 for i in range(56)], 404) \
            + self.filas("a", [80], 429)
        self.assertTrue(L.control_l3(L.contar_por_ip_ventana(previas, 60, 404), 60)[0])
        # Control del control: el mismo 429 sin las previas si es una violacion.
        sin_previas = self.filas("a", [62 + i * 0.2 for i in range(56)], 404) + self.filas("a", [80], 429)
        self.assertFalse(L.control_l3(L.contar_por_ip_ventana(sin_previas, 60, 404), 60)[0])

    def test_ambiguas_al_inicio_relajan_el_control(self):
        # Una peticion de 'a' cruza la frontera de las 60: puede haber gastado 1 del contador de la ventana 1.
        filas = [{"ip": "a", "inicio": 59.99, "fin": 60.05, "estado": 404}]
        filas += self.filas("a", [61 + i * 0.5 for i in range(59)], 404) + self.filas("a", [95], 429)
        pares = L.contar_por_ip_ventana(filas, 60, 404)
        self.assertEqual(pares[("a", 1)]["ambiguas_inicio"], 1)
        self.assertTrue(L.control_l3(pares, 60)[0])
        # Control: sin la ambigua, un 429 tras 59 aceptadas viola el control.
        self.assertFalse(L.control_l3(L.contar_por_ip_ventana(filas[1:], 60, 404), 60)[0])

    def test_maximo_deslizante(self):
        # 60 en el final de una ventana y 60 en el principio de la siguiente: 120 en un tramo de 60 s.
        inicios = [30 + i * 0.4 for i in range(60)] + [60 + i * 0.4 for i in range(60)]
        self.assertEqual(L.maximo_deslizante({"a": inicios}, 60)[0], 120)
        self.assertEqual(L.maximo_deslizante({"a": [0.0, 1.0, 61.0]}, 60)[0], 2)


class ControlesDeConfiguracion(unittest.TestCase):
    def peticiones(self, estados, ini=0.0):
        return [{"inicio": ini + i * 0.01, "fin": ini + i * 0.01 + 0.005, "estado": e} for i, e in enumerate(estados)]

    def test_d3_pasa_y_cada_motivo_da_sin_conclusion(self):
        bien = {"1.1.1.1": self.peticiones([401] * 10 + [429], 310.0)}
        self.assertEqual(L.evaluar_d3(bien), ("PASA", []))
        # la 11.a no es 429: el limite no esta activo.
        self.assertEqual(L.evaluar_d3({"1.1.1.1": self.peticiones([401] * 11, 310.0)})[0], "SIN CONCLUSION")
        # una de las 10 primeras no es 401 (E6).
        self.assertEqual(L.evaluar_d3({"1.1.1.1": self.peticiones([401] * 4 + [503] + [401] * 5 + [429], 310.0)})[0],
                         "SIN CONCLUSION")
        # alguna ambigua: cruza la frontera de 300 s.
        cruza = self.peticiones([401] * 10 + [429], 599.99)
        self.assertEqual(L.evaluar_d3({"1.1.1.1": cruza})[0], "SIN CONCLUSION")
        # faltan peticiones.
        self.assertEqual(L.evaluar_d3({"1.1.1.1": self.peticiones([401] * 5, 310.0)})[0], "SIN CONCLUSION")

    def test_strict_diferencial(self):
        bien = [404] * 60 + [429] * 10 + [404]
        self.assertEqual(L.evaluar_control_strict(bien, False)[0], "PASA")
        # Sin strict, Caddy toma la IP de la izquierda: las 70 cuentan para las IPs falsas, una vez cada una, y la
        # 71.a (con 198.19.255.254 a la izquierda) cuenta para esa IP, que nunca se contó: las 71 dan 404.
        v, t = L.evaluar_control_strict([404] * 71, False)
        self.assertEqual(v, "PARADA")
        self.assertIn("sin strict", t)
        # Sin confianza en 10.88.1.2: todo cuenta para la IP de la conexion, la 71.a da 429.
        v, t = L.evaluar_control_strict([404] * 60 + [429] * 11, False)
        self.assertEqual(v, "PARADA")
        self.assertIn("sin confianza", t)
        # El patron antiguo de 70 sin la 71.a ya no vale.
        self.assertEqual(L.evaluar_control_strict([404] * 60 + [429] * 10, False)[0], "PARADA")
        # Si cruzan la frontera de minuto, SIN CONCLUSION (no PARADA).
        self.assertEqual(L.evaluar_control_strict(bien, True)[0], "SIN CONCLUSION")
        self.assertTrue(L.cruza_frontera(119.9, 120.1, 60))
        self.assertFalse(L.cruza_frontera(120.0, 179.9, 60))

    def test_403_compara_estado_y_cuerpo(self):
        self.assertEqual(L.evaluar_control_403(403, '{"detalle": "petición no válida"}')[0], "PASA")
        self.assertEqual(L.evaluar_control_403(403, '{"detalle": "host no válido"}')[0], "PARADA")
        self.assertEqual(L.evaluar_control_403(421, '{"detalle": "petición no válida"}')[0], "PARADA")

    def test_421_es_parada(self):
        self.assertEqual(L.evaluar_control_421(405)[0], "PASA")
        self.assertEqual(L.evaluar_control_421(421)[0], "PARADA")
        self.assertEqual(L.evaluar_control_421(0)[0], "PARADA")

    def test_fronteras(self):
        # 2026-11-22 10:07:13 UTC = 1795342033: la siguiente de 5 minutos con 120 s de margen es 10:10:00.
        self.assertEqual(L.proxima_frontera(1795342033, 300, 120), 1795342200)
        # Si justo cabe, no espera una mas.
        self.assertEqual(L.proxima_frontera(1795342080, 300, 120), 1795342200)
        self.assertEqual(L.proxima_frontera(1795342081, 300, 120), 1795342500)
        self.assertTrue(L.cruza_frontera(1795391999.5, 1795392000.5, 86400))
        self.assertFalse(L.cruza_frontera(1795300000, 1795300500, 86400))

    def test_alineacion(self):
        self.assertTrue(L.evaluar_alineacion(1795342200.4, 1795342200)[0])
        self.assertTrue(L.evaluar_alineacion(1795342199.97, 1795342200)[0])
        self.assertFalse(L.evaluar_alineacion(1795342199.5, 1795342200)[0])
        self.assertFalse(L.evaluar_alineacion(1795342204.0, 1795342200)[0])
        self.assertFalse(L.evaluar_alineacion(None, 1795342200)[0])


class Recuperacion(unittest.TestCase):
    def test_cada_peticion_cuenta_en_todas_las_ventanas_que_contienen_su_inicio(self):
        # Una peticion en t = 15,5 cae en las ventanas de inicio 6 a 15 (10 ventanas), no en las demas.
        v = L.ventanas_p95([(15.5, 7.0)], 0, 30)
        con = [s for s, p95, n in v if n]
        self.assertEqual(con, list(range(6, 16)))
        self.assertEqual({p95 for _, p95, n in v if n}, {7.0})
        # Las ventanas llegan hasta s + 10 <= hasta.
        self.assertEqual(v[-1][0], 20)

    def serie(self, desde, hasta, malos=()):
        return [(s, s not in malos) for s in range(desde, hasta)]

    def test_30_ventanas_consecutivas_y_tiempo_desde_el_fin_del_pico(self):
        # fin del pico 180: ventanas 180-199 malas, desde la 200 todas bien: s0 = 200 -> 20 s.
        s = self.serie(180, 350, malos=set(range(180, 200)))
        self.assertEqual(L.segundos_hasta_recuperar({"a": s, "b": s}, 180), 20)
        # Exactamente 30 ventanas buenas al final (inicios 320..349): se recupera en 140 s.
        s = self.serie(180, 350, malos=set(range(180, 320)))
        self.assertEqual(L.segundos_hasta_recuperar({"a": s}, 180), 140)
        # 29 ventanas buenas: no se recupera (control del borde).
        s = self.serie(180, 350, malos=set(range(180, 321)))
        self.assertIsNone(L.segundos_hasta_recuperar({"a": s}, 180))

    def test_todas_las_rutas_deben_cumplir(self):
        a = self.serie(180, 350)
        b = self.serie(180, 350, malos={200})
        # b tiene una mala en 200: s0 = 201 -> 21 s.
        self.assertEqual(L.segundos_hasta_recuperar({"a": a, "b": b}, 180), 21)
        # Control: sin la mala, 0 s.
        self.assertEqual(L.segundos_hasta_recuperar({"a": a, "b": a}, 180), 0)

    def test_control_de_la_base(self):
        base = self.serie(30, 141)
        ok, fraccion, _ = L.control_base_f2({"a": base})
        self.assertTrue(ok)
        self.assertEqual(fraccion, 1.0)
        # El 94 % no basta aunque encadene 30 seguidas: 111 ventanas, 7 malas = 93,7 %.
        malas = set(range(100, 107))
        ok, fraccion, motivo = L.control_base_f2({"a": self.serie(30, 141, malos=malas)})
        self.assertFalse(ok)
        self.assertLess(fraccion, 0.95)
        self.assertIn("solo el", motivo)
        # Con 5 malas (95,5 %) y un tramo de 54 seguidas: pasa. Control del umbral.
        ok, _, _ = L.control_base_f2({"a": self.serie(30, 141, malos={45, 100, 101, 102, 103})})
        self.assertTrue(ok)
        # Si no encadena 30 seguidas, falla aunque supere el 95 %.
        ok, _, motivo = L.control_base_f2({"a": self.serie(30, 141, malos=set(range(35, 140, 20)))})
        self.assertFalse(ok)

    def test_descartes_hacen_no_cumplir_la_ventana(self):
        v = [(0, 10.0, 50), (1, 10.0, 50)]
        self.assertEqual(L.serie_cumple(v, 10.0, 500, []), [(0, True), (1, True)])
        # un descarte en t = 0,5 cae en la ventana [0,10) pero tambien en [1, 11)? No: 0,5 < 1.
        self.assertEqual(L.serie_cumple(v, 10.0, 500, [0.5]), [(0, False), (1, True)])
        # degradada: 111 > max(20, 110)
        self.assertEqual(L.serie_cumple([(0, 111.0, 50)], 10.0, 500, []), [(0, False)])
        # sin p95: no cumple.
        self.assertEqual(L.serie_cumple([(0, None, 0)], 10.0, 500, []), [(0, False)])

    def test_mediana_con_infinito_y_f3(self):
        inf = float("inf")
        self.assertEqual(L.mediana_recuperacion([10, 20, None]), 20)
        self.assertEqual(L.mediana_recuperacion([10, None, None]), inf)
        self.assertEqual(L.veredicto_recuperacion(59, 0, True)[0], "PASA")
        self.assertEqual(L.veredicto_recuperacion(60, 0, True)[0], "FALLA")
        self.assertEqual(L.veredicto_recuperacion(inf, 0, True)[0], "FALLA")
        self.assertEqual(L.veredicto_recuperacion(10, 1, True)[0], "FALLA")
        self.assertEqual(L.veredicto_recuperacion(10, 0, False)[0], "FALLA")

    def test_humo(self):
        bien = [("humo_previo: a", 1.0), ("humo_previo: b", 1.0), ("humo_previo: c", 1.0), ("humo_previo: d", 1.0)]
        self.assertTrue(L.humo_ok(bien, "humo_previo"))
        self.assertFalse(L.humo_ok(bien[:3], "humo_previo"))
        self.assertFalse(L.humo_ok(bien[:3] + [("humo_previo: d", 0.0)], "humo_previo"))
        # Las de la otra etapa no cuentan.
        self.assertFalse(L.humo_ok(bien, "humo_posterior"))


class Escenarios(unittest.TestCase):
    def test_fases_literales(self):
        self.assertEqual(L.fases_de("pico"), [{"nombre": "cal", "desde_s": 0, "hasta_s": 30},
                                              {"nombre": "base", "desde_s": 30, "hasta_s": 150},
                                              {"nombre": "carga", "desde_s": 150, "hasta_s": 180},
                                              {"nombre": "recup", "desde_s": 180, "hasta_s": 360}])
        self.assertEqual([f["hasta_s"] for f in L.fases_de("l2")], [30, 150, 270, 390])
        self.assertEqual([f["hasta_s"] for f in L.fases_de("l3b")], [30, 150, 450, 570])
        # el humo posterior es 120 s despues del fin programado del pico (E10).
        self.assertEqual(L.HUMO_POSTERIOR_S, 180 + 120)

    def test_l2(self):
        esc = {e["nombre"]: e for e in L.escenarios_l2(L.tasas_de(0.0196))}
        self.assertEqual(esc["login_email"]["rate"], 15306)
        self.assertEqual((esc["login_email"]["inicio_s"], esc["login_email"]["duracion_s"], esc["login_email"]["vus"]),
                         (150, 120, 600))
        for ruta in ("denuncia", "seguimiento", "web_seguimiento"):
            self.assertEqual((esc[ruta]["rate"], esc[ruta]["inicio_s"], esc[ruta]["duracion_s"], esc[ruta]["vus"]),
                             (5, 0, 390, 50))
        self.assertEqual(esc["sonda_salud"]["rate"], 1)
        self.assertEqual(L.presupuesto_k6_mib(list(esc.values())), 765 * 5)
        self.assertEqual(L.comprobar_presupuesto(list(esc.values())), 3825)

    def test_pico(self):
        esc = {e["nombre"]: e for e in L.escenarios_pico(L.tasas_de(0.0196))}
        self.assertEqual(esc["login_email__base"]["rate"], 1020)
        self.assertEqual(esc["login_email__base"]["time_unit_s"], 100)
        self.assertEqual(esc["login_email__carga"]["rate"], 10204)
        self.assertEqual(esc["denuncia__base"]["rate"], 5)
        self.assertEqual(esc["denuncia__carga"]["rate"], 50)
        self.assertEqual((esc["denuncia__carga"]["inicio_s"], esc["denuncia__carga"]["duracion_s"]), (150, 30))
        self.assertEqual((esc["web_seguimiento__recup"]["inicio_s"], esc["web_seguimiento__recup"]["duracion_s"]),
                         (180, 180))
        # Todo x 10 en el pico, el login a 2/t.
        for ruta in ("denuncia", "seguimiento", "web_seguimiento"):
            self.assertEqual(esc[f"{ruta}__carga"]["rate"], 10 * esc[f"{ruta}__base"]["rate"])
        lista = list(esc.values())
        self.assertEqual(L.holgura_insuficiente(lista), [])
        self.assertLessEqual(L.comprobar_presupuesto(lista, 2), 4096)
        self.assertEqual(L.presupuesto_k6_mib(lista, 2), 747 * 5)

    def test_k_el_plazo_de_docker_wait_sale_de_los_valores_que_viajan_en_humos(self):
        # Plan v4.2, prueba k. Escenarios del pico, que acaban a los 360 s (fases_de("pico")).
        esc = L.escenarios_pico(L.tasas_de(0.0196))
        # Humo posterior a los 300 s con maxDuration 90 s y gracefulStop 20 s, literales
        # de la prueba: el plazo cubre 300 + 90 + 20 = 410 s.
        humos = [{"nombre": "humo_posterior", "inicio_s": 300, "max_duracion_s": 90, "graceful_stop_s": 20}]
        self.assertEqual(L.duracion_total(esc, humos), 410)
        # Control: cambiar maxDuration o gracefulStop cambia el plazo (no queda un 60 escrito a mano).
        self.assertEqual(L.duracion_total(esc, [{**humos[0], "max_duracion_s": 100}]), 420)
        self.assertEqual(L.duracion_total(esc, [{**humos[0], "graceful_stop_s": 30}]), 420)
        # Sin humos, el fin del último escenario.
        self.assertEqual(L.duracion_total(esc), 360)
        # Los humos que manda el lanzador llevan los dos valores, los mismos en los dos.
        self.assertEqual([(h["nombre"], h["inicio_s"]) for h in L.humos_pico()],
                         [("humo_previo", 140), ("humo_posterior", 300)])
        self.assertEqual({(h["max_duracion_s"], h["graceful_stop_s"]) for h in L.humos_pico()},
                         {(L.HUMO_MAX_DURACION_S, L.HUMO_GRACEFUL_STOP_S)})
        # maxDuration por encima de 4 plazos de 15 s (fases.js, PLAZO = '15s').
        self.assertGreater(L.HUMO_MAX_DURACION_S, 4 * 15)

    def test_k_fases_js_lee_maxduration_y_gracefulstop_de_humos(self):
        import re
        js = (pathlib.Path(__file__).resolve().parent / "fases.js").read_text(encoding="utf-8")
        # Ningún maxDuration escrito a mano: viene de h.max_duracion_s, validado con exigir.
        self.assertEqual(re.findall(r"maxDuration: '(\d+)s'", js), [])
        self.assertIn("maxDuration: `${h.max_duracion_s}s`", js)
        self.assertIn("gracefulStop: `${h.graceful_stop_s}s`", js)
        self.assertIn("`${h.nombre}: max_duracion_s`", js)
        self.assertIn("`${h.nombre}: graceful_stop_s`", js)
        # Control: el gracefulStop de los demás escenarios sigue escrito (20 s, fases.js:83).
        self.assertEqual(re.findall(r"gracefulStop: '(\d+)s'", js), ["20"])
        # Cambio 1: 'check' en systemTags.
        self.assertIn("'expected_response', 'check'],", js)

    def test_presupuesto_pasa_de_4_gib_es_parada_con_su_control(self):
        # Control positivo: 819 VUs caben (4095 MiB).
        self.assertEqual(L.comprobar_presupuesto([{"vus": 819}]), 4095)
        with self.assertRaises(L.Parada):
            L.comprobar_presupuesto([{"vus": 820}])
        with self.assertRaises(L.Parada):
            L.comprobar_presupuesto([{"vus": 819}], humos=1)

    def test_holgura(self):
        # 16 VUs a 5/s son 3,2 s (> 1 s de la denuncia): bien. 4 VUs son 0,8 s: no basta.
        bien = {"nombre": "a", "ruta": "denuncia", "vus": 16, "rate": 5, "time_unit_s": 1}
        mal = {"nombre": "b", "ruta": "denuncia", "vus": 4, "rate": 5, "time_unit_s": 1}
        self.assertEqual(L.holgura_insuficiente([bien, mal]), ["b"])
        # tasa con time_unit 100: 1020 por 100 s son 10,2/s: 32 VUs son 3,1 s (> 1,5 s).
        self.assertEqual(L.holgura_insuficiente([{"nombre": "l", "ruta": "login_email", "vus": 32, "rate": 1020,
                                                  "time_unit_s": 100}]), [])

    def test_l3(self):
        plan = L.plan_ips("l3", 1)
        esc = {e["nombre"]: e for e in L.escenarios_l3(plan[1])}
        self.assertEqual((esc["seguimiento_ips"]["rate"], esc["seguimiento_ips"]["duracion_s"],
                          esc["seguimiento_ips"]["vus"]), (300, 300, 600))
        self.assertEqual(len(esc["seguimiento_ips"]["ips"]), 200)
        self.assertTrue(esc["seguimiento_ips"]["etiquetar_ip"])
        self.assertEqual(L.comprobar_presupuesto(list(esc.values())), 615 * 5)

    def test_l3b(self):
        plan = L.plan_ips("l3b", 1, 3402)
        esc = {e["nombre"]: e for e in L.escenarios_l3b(L.tasas_de(0.0196), plan[1])}
        ataque = esc["login_ataque"]
        self.assertEqual((ataque["rate"], ataque["time_unit_s"], ataque["inicio_s"], ataque["duracion_s"]),
                         (10204, 100, 150, 300))
        self.assertEqual(len(ataque["ips"]), 3402)
        self.assertEqual([len(esc[r]["ips"]) for r in ("denuncia", "seguimiento", "web_seguimiento")], [428, 8, 8])
        self.assertEqual(esc["denuncia"]["duracion_s"], 570)
        self.assertEqual(L.comprobar_presupuesto(list(esc.values())), 765 * 5)
        # 300 s x 102,04/s = 30612 peticiones entre 3402 IPs: 8,9988 por IP, por debajo de 10 (D2).
        self.assertLess(30612 / 3402, 9.0)




class CsvFases(unittest.TestCase):
    def test_lee_filas_descartes_retry_y_checks(self):
        # Cabecera medida M2 (plan v4.2): k6 v2.3.0 con 'check' en systemTags, m2.js en
        # medidas_v4_25nov/m2.csv, 25/11/2026. Sin columna error.
        columnas = CABECERA_M2.split(",")
        # Filas con la forma de las reales: error_code 1404 y expected_response false en un
        # 404 (k6.csv de rep1 de L4, canario_estres_salida_px5x7po1, 24/11/2026) y extra_tags
        # con el formato k=v&k=v de la fila de L3b (fila_status0_l3b_rep1.csv, 25/11/2026),
        # en su mismo orden ip, ruta, fase.
        filas = [
            ["http_req_duration", "1795342200500", "500.0", "", "1404", "false", "POST", "seguimiento", "HTTP/1.1",
             "seguimiento_ips", "404", "ip=198.18.0.1&ruta=seguimiento&fase=carga", ""],
            ["http_reqs", "1795342200500", "1", "", "1404", "false", "POST", "seguimiento", "HTTP/1.1",
             "seguimiento_ips", "404", "ip=198.18.0.9", ""],
            ["dropped_iterations", "1795342201000", "1", "", "", "", "", "", "", "seguimiento_ips", "", "", ""],
            ["retry_after_s", "1795342202000", "33", "", "", "", "", "seguimiento", "", "seguimiento_ips", "",
             "ip=198.18.0.1", ""],
            ["checks", "1795342203000", "1", "humo_previo: denuncia 201 con codigo", "", "", "", "", "", "humo_previo",
             "", "ruta=humo", ""],
        ]
        with tempfile.TemporaryDirectory() as d:
            ruta = pathlib.Path(d) / "k6.csv"
            with open(ruta, "w", encoding="utf-8", newline="") as f:
                w = _csv.writer(f, lineterminator="\n")
                w.writerow(columnas)
                w.writerows(filas)
            datos = L.leer_csv_fases(ruta)
        self.assertEqual(len(datos["filas"]), 1)
        fila = datos["filas"][0]
        # La marca es el FIN: inicio = marca - duracion (500 ms).
        self.assertEqual(fila["fin"], 1795342200.5)
        self.assertAlmostEqual(fila["inicio"], 1795342200.0)
        self.assertEqual((fila["estado"], fila["nombre"], fila["ip"], fila["fase"]), (404, "seguimiento",
                                                                                   "198.18.0.1", "carga"))
        self.assertEqual(datos["descartes"], {"seguimiento_ips": [1795342201.0]})
        self.assertEqual(datos["retry"], [33.0])
        self.assertEqual(datos["checks"], [("humo_previo: denuncia 201 con codigo", 1.0)])

    def leer_texto(self, cabecera, *filas):
        """leer_csv_fases sobre un CSV escrito con la cabecera y las filas tal cual (LF)."""
        with tempfile.TemporaryDirectory() as d:
            ruta = pathlib.Path(d) / "k6.csv"
            ruta.write_text("\n".join((cabecera, *filas)) + "\n", encoding="utf-8", newline="")
            return L.leer_csv_fases(ruta)

    # Los cuatro check del humo previo: la fila checks real de L4 (FILA_CHECKS_L4) con la
    # columna check de M2 rellena con los nombres de fases.js de esta copia (humo,
    # check en las líneas 251, 263, 266 y 273).
    CHECKS_HUMO_PREVIO: ClassVar[list] = [
        "checks,1795546507075,1.000000,humo_previo: denuncia 201 con codigo,,,,,,humo_previo,,ruta=humo,",
        "checks,1795546507082,1.000000,humo_previo: seguimiento 200 con el texto sembrado,,,,,,humo_previo,,ruta=humo,",
        "checks,1795546507086,1.000000,humo_previo: formulario web 200,,,,,,humo_previo,,ruta=humo,",
        "checks,1795546507095,1.000000,humo_previo: consulta web 200 con el texto sembrado,,,,,,humo_previo,,ruta=humo,",
    ]

    def test_a_cabecera_m2_con_los_cuatro_checks_del_humo_previo(self):
        datos = self.leer_texto(CABECERA_M2, *self.CHECKS_HUMO_PREVIO)
        self.assertEqual(datos["ilegibles"], 0)
        self.assertTrue(L.humo_ok(datos["checks"], "humo_previo"))
        # Control: el mismo CSV con un check a 0 da False.
        uno_a_cero = [*self.CHECKS_HUMO_PREVIO[:3], self.CHECKS_HUMO_PREVIO[3].replace(",1.000000,", ",0.000000,")]
        datos = self.leer_texto(CABECERA_M2, *uno_a_cero)
        self.assertEqual(datos["ilegibles"], 0)
        self.assertFalse(L.humo_ok(datos["checks"], "humo_previo"))

    def test_b_la_cabecera_real_de_l4_deja_la_fila_checks_ilegible(self):
        datos = self.leer_texto(CABECERA_L4, FILA_CHECKS_L4)
        self.assertEqual((datos["ilegibles"], datos["checks"]), (1, []))
        self.assertEqual(datos["motivos_ilegibles"], {"checks sin la columna check": 1})
        k6 = {"codigo": 0, "oom": False, "sin_conclusion": [], "registro": "T0_MS=1795546367000\n", "desfase": 0.0,
              "motivo_desfase": None}
        fallos = L.validez_generador(k6, 1795546367.0, {**datos, "filas": [{"proto": "HTTP/1.1", "estado": 201}]},
                                     set(), {"k6": {"maxima": 100.0}})
        self.assertEqual([f["motivo"] for f in fallos],
                         ["1 filas ilegibles en el CSV de k6 ({'checks sin la columna check': 1})"])
        self.assertEqual(L.veredicto_con_validez("PASA", fallos, None)[0], "SIN CONCLUSION")
        # Control positivo: con la cabecera M2 y la fila checks de M4, 0 ilegibles.
        datos = self.leer_texto(CABECERA_M2, FILA_CHECKS_M4)
        self.assertEqual((datos["ilegibles"], datos["checks"]), (0, [("humo_previo: x", 1.0)]))

    def test_f_http_req_duration_sin_columna_status_es_ilegible(self):
        # Un 404 real de L4 (rep1/pico_rep1/k6.csv, 24/11/2026) con la cabecera M2.
        con_status = "http_req_duration,1795546367107,39.437354,,1404,false,POST,seguimiento,HTTP/1.1,seguimiento__cal,404,ruta=seguimiento&fase=cal,"
        sin_columna = CABECERA_M2.replace(",status,", ",")
        sin_status = "http_req_duration,1795546367107,39.437354,,1404,false,POST,seguimiento,HTTP/1.1,seguimiento__cal,ruta=seguimiento&fase=cal,"
        datos = self.leer_texto(sin_columna, sin_status)
        # Ilegible, no estado 0.
        self.assertEqual((datos["filas"], datos["ilegibles"]), ([], 1))
        self.assertEqual(datos["motivos_ilegibles"], {"http_req_duration sin la columna status": 1})
        # Control: la misma fila con status se lee.
        datos = self.leer_texto(CABECERA_M2, con_status)
        self.assertEqual(datos["ilegibles"], 0)
        self.assertEqual([(f["estado"], f["nombre"], f["escenario"]) for f in datos["filas"]],
                         [(404, "seguimiento", "seguimiento__cal")])

    def test_f_bis_la_fila_m4_real_de_estado_0_se_lee_y_es_error(self):
        datos = self.leer_texto(CABECERA_L3B, FILA_M4_REAL)
        self.assertEqual(datos["ilegibles"], 0)
        self.assertEqual([(f["estado"], f["proto"], f["error_code"]) for f in datos["filas"]], [(0, "", "1050")])
        # Cuenta como error (el login espera 401), no como ilegible.
        self.assertEqual(L.resumen_filas(datos["filas"], 401)["errores"], 1)
        # Control: la misma fila con status 200 y proto vacío es ilegible.
        con_200 = FILA_M4_REAL.replace(",login_ataque,0,", ",login_ataque,200,")
        self.assertNotEqual(con_200, FILA_M4_REAL)
        datos = self.leer_texto(CABECERA_L3B, con_200)
        self.assertEqual((datos["filas"], datos["ilegibles"]), ([], 1))
        self.assertEqual(datos["motivos_ilegibles"], {"http_req_duration con proto vacio y estado 200": 1})

    def test_h_un_csv_de_l3_sin_columna_check_no_tiene_ilegibles(self):
        # Cabecera de l3.js (sin 'check') y su fila real, sin filas checks.
        datos = self.leer_texto(CABECERA_L3B, FILA_M4_REAL)
        self.assertNotIn("check", CABECERA_L3B.split(","))
        self.assertEqual((len(datos["filas"]), datos["ilegibles"], datos["checks"]), (1, 0, []))
        # Enmienda v4.3, punto 1: las peticiones de setup() de l3.js salen con scenario
        # vacío y se leen (FILAS_SETUP_L3, literales medidos).
        datos = self.leer_texto(CABECERA_L3B, *FILAS_SETUP_L3)
        self.assertEqual(datos["ilegibles"], 0)
        self.assertEqual([(f["estado"], f["escenario"]) for f in datos["filas"]], [(405, ""), (405, ""), (200, "")])
        # Control: las mismas filas con status o con name vacíos son ilegibles.
        sin_status = [f.replace(",,405,", ",,,").replace(",,200,", ",,,") for f in FILAS_SETUP_L3]
        self.assertTrue(all(a != b for a, b in zip(sin_status, FILAS_SETUP_L3, strict=True)))
        datos = self.leer_texto(CABECERA_L3B, *sin_status)
        self.assertEqual((datos["filas"], datos["motivos_ilegibles"]), ([], {"http_req_duration con status vacio": 3}))
        sin_name = [f.replace("http://caddy:8080/salud", "").replace("http://caddy:8080/seguimiento", "")
                    for f in FILAS_SETUP_L3]
        datos = self.leer_texto(CABECERA_L3B, *sin_name)
        self.assertEqual((datos["filas"], datos["motivos_ilegibles"]), ([], {"http_req_duration con name vacio": 3}))

    def test_error_code_vacio_con_un_404_es_ilegible(self):
        # Enmienda v4.3, punto 3: el 404 literal de L4 (FILA_404_L4, error_code 1404).
        # Con error_code vacío no es una fila que k6 escriba: en L4 todo 4xx y 5xx trae
        # 1000 + estado, y el 429 de L3 trae 1429 (barrido de QA, enmienda v4.3).
        vacio = FILA_404_L4.replace(",1404,", ",,")
        self.assertNotEqual(vacio, FILA_404_L4)
        datos = self.leer_texto(CABECERA_L4, vacio)
        self.assertEqual((datos["filas"], datos["motivos_ilegibles"]),
                         ([], {"http_req_duration con error_code vacio y estado 404": 1}))
        # Control: el mismo 404 con 1404 se lee.
        datos = self.leer_texto(CABECERA_L4, FILA_404_L4)
        self.assertEqual(datos["ilegibles"], 0)
        self.assertEqual([(f["estado"], f["error_code"]) for f in datos["filas"]], [(404, "1404")])

    def test_status_no_numerico_es_ilegible(self):
        no_numerico = FILA_404_L4.replace(",seguimiento__cal,404,", ",seguimiento__cal,cuatro,")
        self.assertNotEqual(no_numerico, FILA_404_L4)
        datos = self.leer_texto(CABECERA_L4, no_numerico)
        self.assertEqual((datos["filas"], datos["motivos_ilegibles"]),
                         ([], {"http_req_duration con status no numerico": 1}))
        # Control: la fila literal se lee.
        self.assertEqual(self.leer_texto(CABECERA_L4, FILA_404_L4)["ilegibles"], 0)

    def test_name_vacio_es_ilegible(self):
        sin_name = FILA_404_L4.replace(",POST,seguimiento,", ",POST,,")
        self.assertNotEqual(sin_name, FILA_404_L4)
        datos = self.leer_texto(CABECERA_L4, sin_name)
        self.assertEqual((datos["filas"], datos["motivos_ilegibles"]), ([], {"http_req_duration con name vacio": 1}))
        # Control: la fila literal se lee con su name.
        self.assertEqual([f["nombre"] for f in self.leer_texto(CABECERA_L4, FILA_404_L4)["filas"]], ["seguimiento"])

    def test_check_vacio_es_ilegible(self):
        # La fila checks de M4 con la columna check vacía.
        vacio = FILA_CHECKS_M4.replace(",humo_previo: x,", ",,")
        self.assertNotEqual(vacio, FILA_CHECKS_M4)
        datos = self.leer_texto(CABECERA_M2, vacio)
        self.assertEqual((datos["checks"], datos["motivos_ilegibles"]), ([], {"checks con check vacio": 1}))
        # Control: la fila literal se lee.
        self.assertEqual(self.leer_texto(CABECERA_M2, FILA_CHECKS_M4)["checks"], [("humo_previo: x", 1.0)])

    def test_t0(self):
        self.assertEqual(L.leer_t0('time="x" level=info msg="T0_MS=1795342200123" source=console'), 1795342200.123)
        self.assertIsNone(L.leer_t0("sin marca"))
        # dos marcas: no concluye.
        self.assertIsNone(L.leer_t0("T0_MS=1\nT0_MS=2"))

    def test_resumen_filas(self):
        filas = [{"dur": d, "estado": e} for d, e in ((10, 404), (20, 404), (30, 404), (40, 503), (1000, 0))]
        r = L.resumen_filas(filas, 404)
        self.assertEqual((r["peticiones"], r["errores"], r["n503"]), (5, 2, 1))
        self.assertEqual(r["p95_ms"], 1000)
        # Con la definicion del login, el 503 no es error.
        r = L.resumen_filas(filas, 401, L.es_error_login)
        self.assertEqual(r["errores"], 1)


class EscanerAntiFuga(unittest.TestCase):
    def test_formas_codificadas(self):
        formas = L.formas_codificadas("Humo de recuperación 1")
        self.assertIn("Humo%20de%20recuperaci%C3%B3n%201", formas)
        self.assertIn("Humo+de+recuperaci%C3%B3n+1", formas)
        self.assertIn("Humo de recuperaci\\u00f3n 1", formas)
        self.assertIn("Humo de recuperación 1", formas)

    def test_busca_tal_cual_y_codificado_con_su_control(self):
        literales = {"texto": "Humo de recuperación 1"}
        for contenido in (b"xx Humo de recuperaci\xc3\xb3n 1 yy", b"Humo%20de%20recuperaci%C3%B3n%201",
                          b'{"t": "Humo de recuperaci\\u00f3n 1"}'):
            self.assertEqual(L.buscar_en_bytes(contenido, literales), ["texto"])
        # Control negativo: otro contenido no lo encuentra.
        self.assertEqual(L.buscar_en_bytes(b"nada que ver", literales), [])

    def test_patron_de_codigo(self):
        patrones = [("codigo", L.PATRON_CODIGO)]
        self.assertEqual(L.buscar_en_bytes(b"x ABCD-EFGH-IJKL-MNOP-QRST-UVWX-2345-6723 y", {}, patrones), ["codigo"])
        self.assertEqual(L.buscar_en_bytes(b"ABCD-EFGH-IJKL", {}, patrones), [])

    def test_directorio_ids_solo_en_los_ficheros_que_no_los_necesitan(self):
        ident = "0123456789abcdef0123456789abcdef"
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "k6.csv").write_text("x " + ident, encoding="utf-8")
            (d / "log_api.txt").write_text("empresa " + ident, encoding="utf-8")
            (d / "k6_salida.txt").write_text("limpio", encoding="utf-8")
            (d / "otro.txt").write_text("clave Estres-abc", encoding="utf-8")
            hallazgos = L.escanear_directorio(d, {"contrasena": "Estres-abc"}, {"empresa0": ident}, [])
        self.assertEqual(hallazgos, {"k6.csv": ["empresa0"], "otro.txt": ["contrasena"]})

    def test_escaneo_por_trozos_con_solape(self):
        with tempfile.TemporaryDirectory() as d:
            ruta = pathlib.Path(d) / "grande.txt"
            ruta.write_bytes(b"a" * 1000 + b"SECRETO-XYZ" + b"b" * 1000)
            # Trozo de 1005 bytes: el literal cae partido entre dos trozos.
            self.assertEqual(L.escanear_fichero(ruta, {"s": "SECRETO-XYZ"}, trozo=1005, solape=64), ["s"])

    def test_centinela_es_el_control_del_escaner(self):
        self.assertEqual(L.veredicto_fuga({}, True)[0], "PASA")
        self.assertEqual(L.veredicto_fuga({"a": ["x"]}, True)[0], "SIN CONCLUSION")
        # Si no ve su centinela, no es de fiar aunque no encuentre nada.
        self.assertEqual(L.veredicto_fuga({}, False)[0], "SIN CONCLUSION")

    def ejecucion(self, literales=None, ids=()):
        return types.SimpleNamespace(salida=pathlib.Path(tempfile.mkdtemp()), ids_empresas=list(ids),
                                     literales=literales or {"contrasena": "Estres-abc"})

    def test_escanear_salida_pasa_con_su_control_y_sin_ficheros_con_fugas(self):
        ej = self.ejecucion()
        try:
            (ej.salida / "k6_salida.txt").write_text("todo limpio", encoding="utf-8")
            self.assertEqual(L.escanear_salida(ej)[0], "PASA")
            # El centinela se borra al terminar.
            self.assertFalse((ej.salida / L.CARPETA_CENTINELA).exists())
        finally:
            shutil.rmtree(ej.salida, ignore_errors=True)

    def test_un_escaner_ciego_da_sin_conclusion(self):
        ej = self.ejecucion()
        try:
            # El escaner no encuentra nada, ni su propio centinela: no es de fiar.
            with mock.patch.object(L, "escanear_fichero", lambda *a, **k: []):
                v, t = L.escanear_salida(ej)
            self.assertEqual(v, "SIN CONCLUSION")
            self.assertIn("centinela", t)
        finally:
            shutil.rmtree(ej.salida, ignore_errors=True)

    def test_una_fuga_real_da_sin_conclusion_y_el_centinela_no_la_tapa(self):
        ej = self.ejecucion()
        try:
            (ej.salida / "k6_salida.txt").write_text("la clave es Estres-abc", encoding="utf-8")
            v, t = L.escanear_salida(ej)
            self.assertEqual(v, "SIN CONCLUSION")
            self.assertIn("k6_salida.txt", t)
            self.assertNotIn(L.CARPETA_CENTINELA, t)
        finally:
            shutil.rmtree(ej.salida, ignore_errors=True)

    def test_un_codigo_de_seguimiento_en_cualquier_fichero_es_fuga(self):
        ej = self.ejecucion()
        try:
            (ej.salida / "log_api.txt").write_text("codigo ABCD-EFGH-IJKL-MNOP-QRST-UVWX-2345-6723", encoding="utf-8")
            self.assertEqual(L.escanear_salida(ej)[0], "SIN CONCLUSION")
        finally:
            shutil.rmtree(ej.salida, ignore_errors=True)

    def test_patron_de_codigo_minusculas_y_32_seguidos(self):
        patrones = [("codigo", L.PATRON_CODIGO)]
        self.assertEqual(L.buscar_en_bytes(b"abcd-efgh-ijkl-mnop-qrst-uvwx-2345-6723", {}, patrones), ["codigo"])
        self.assertEqual(L.buscar_en_bytes(b"x ABCDEFGHIJKLMNOPQRSTUVWX23456723 y", {}, patrones), ["codigo"])
        # Control negativo: 31 caracteres seguidos o 7 grupos no son un codigo.
        self.assertEqual(L.buscar_en_bytes(b"ABCDEFGHIJKLMNOPQRSTUVWX2345672", {}, patrones), [])
        self.assertEqual(L.buscar_en_bytes(b"ABCD-EFGH-IJKL-MNOP-QRST-UVWX-2345", {}, patrones), [])

    def test_el_centinela_va_dentro_del_texto_real_que_se_escanea(self):
        ej = self.ejecucion()
        vistos = []
        real = L.buscar_en_bytes

        def espia(contenido, literales, patrones=()):
            vistos.append((contenido, literales))
            return real(contenido, literales, patrones)
        try:
            with mock.patch.object(L, "lineas_salida", ["linea uno", "linea dos"]), \
                    mock.patch.object(L, "buscar_en_bytes", espia), mock.patch.object(L, "sinc", lambda t: None):
                L.escanear_texto_final(ej)
        finally:
            shutil.rmtree(ej.salida, ignore_errors=True)
        self.assertEqual(len(vistos), 1)
        contenido, literales = vistos[0]
        texto = contenido.decode("utf-8")
        # Es UNA sola busqueda sobre el texto de la salida mas el centinela, que va al final.
        self.assertTrue(texto.startswith("linea uno" + chr(10) + "linea dos" + chr(10)))
        self.assertTrue(texto.endswith(literales["centinela"]))

    def test_escanear_texto_final_con_su_control(self):
        ej = self.ejecucion(ids=["0123456789abcdef0123456789abcdef"])
        avisos = []
        with mock.patch.object(L, "sinc", lambda t: avisos.append(t)):
            # Texto limpio: sin avisos.
            with mock.patch.object(L, "lineas_salida", ["todo bien"]):
                L.escanear_texto_final(ej)
            self.assertEqual(avisos, [])
            # La contrasena sembrada en una linea: aviso, y no repite el valor.
            with mock.patch.object(L, "lineas_salida", ["fallo con Estres-abc en el texto"]):
                L.escanear_texto_final(ej)
            self.assertEqual(len(avisos), 1)
            self.assertNotIn("Estres-abc", avisos[0])
            # Un escaner de texto ciego no es de fiar: aviso por su centinela.
            avisos.clear()
            with mock.patch.object(L, "lineas_salida", ["todo bien"]), \
                    mock.patch.object(L, "buscar_en_bytes", lambda *a, **k: []):
                L.escanear_texto_final(ej)
            self.assertEqual(len(avisos), 1)
            self.assertIn("centinela", avisos[0])


class ControlesPuros(unittest.TestCase):
    """Funciones puras de la ronda de correcciones, con oraculos literales y su control positivo."""

    def test_ips_vistas_son_exactamente_las_del_plan(self):
        esperadas = ["198.18.0.1", "198.18.0.2"]
        filas = [{"escenario": "seguimiento_ips", "ip": "198.18.0.1"}, {"escenario": "seguimiento_ips", "ip": "198.18.0.2"}]
        # Control positivo: coinciden y ninguna fila sin ip.
        self.assertEqual(L.validar_ips_vistas(filas, "seguimiento_ips", esperadas), [])
        # Falta una IP del plan.
        self.assertEqual(len(L.validar_ips_vistas(filas[:1], "seguimiento_ips", esperadas)), 1)
        # Sobra una IP que no es del plan.
        extra = filas + [{"escenario": "seguimiento_ips", "ip": "198.18.0.9"}]
        self.assertEqual(len(L.validar_ips_vistas(extra, "seguimiento_ips", esperadas)), 1)
        # Una fila sin etiqueta ip es un motivo propio (y deja el conjunto igual).
        sin_ip = filas + [{"escenario": "seguimiento_ips", "ip": None}]
        self.assertEqual(len(L.validar_ips_vistas(sin_ip, "seguimiento_ips", esperadas)), 1)
        # Las filas de otro escenario no cuentan.
        otras = filas + [{"escenario": "sonda_salud", "ip": None}]
        self.assertEqual(L.validar_ips_vistas(otras, "seguimiento_ips", esperadas), [])

    def test_conciliar_503_uno_a_uno_por_hora(self):
        c = L.conciliar_503([(100.0, 100.5), (200.0, 200.4)], [100.2, 200.2])
        self.assertEqual(c, {"emparejados": 2, "sin_evento": 0, "eventos_sin_503": 0})
        c = L.conciliar_503([(100.0, 100.5), (200.0, 200.4)], [100.2, 150.0])
        self.assertEqual(c, {"emparejados": 1, "sin_evento": 1, "eventos_sin_503": 1})
        # Un evento se empareja con un solo 503: dos 503 y una linea dejan uno sin linea.
        c = L.conciliar_503([(100.0, 100.5), (100.1, 100.6)], [100.3])
        self.assertEqual((c["emparejados"], c["sin_evento"]), (1, 1))
        # Tolerancia de 2 s: 1,9 s despues del fin empareja y 2,6 s no.
        self.assertEqual(L.conciliar_503([(100.0, 100.5)], [102.4])["emparejados"], 1)
        self.assertEqual(L.conciliar_503([(100.0, 100.5)], [103.1])["emparejados"], 0)

    def test_cifras_congeladas_como_literales(self):
        tasas = L.tasas_de(0.0196)
        # Control positivo: las cifras derivadas de t = 0,0196 son las de la segunda congelacion.
        L.comprobar_cifras_congeladas(tasas, 3402, 428, 8)
        self.assertEqual((tasas["inundacion"], tasas["login_pico"], tasas["login_base"]), (153.06, 102.04, 10.20))
        # Cada cifra que no coincide para la ejecucion.
        with self.assertRaises(L.Parada):
            L.comprobar_cifras_congeladas(tasas, 3401, 428, 8)
        with self.assertRaises(L.Parada):
            L.comprobar_cifras_congeladas(tasas, 3402, 427, 8)
        with self.assertRaises(L.Parada):
            L.comprobar_cifras_congeladas(tasas, 3402, 428, 9)
        with self.assertRaises(L.Parada):
            L.comprobar_cifras_congeladas({**tasas, "inundacion": 153.07}, 3402, 428, 8)

    def test_espera_por_medianoche(self):
        medianoche = 1795392000
        # No cruza: 0.
        self.assertEqual(L.espera_por_medianoche(medianoche - 1000, 500), 0.0)
        # Cruza: espera hasta las 00:00 mas 5 s de margen.
        self.assertEqual(L.espera_por_medianoche(medianoche - 1000, 1500), 1005.0)
        # Esperar mas de 1800 s es PARADA, no una espera.
        with self.assertRaises(L.Parada):
            L.espera_por_medianoche(medianoche - 2000, 2500)

    def test_j5_el_sandwich_necesita_el_positivo_y_la_misma_ventana(self):
        def pet(estado, inicio):
            return {"estado": estado, "inicio": inicio, "fin": inicio + 0.1}
        base = 1795342203.0
        # Control positivo: 429 antes y 404 despues, en la misma ventana de 60 s.
        self.assertEqual(L.evaluar_j5(pet(429, base), pet(404, base + 10), 60, 404)[0], "PASA")
        # El positivo no da 429: el control no discrimina.
        self.assertEqual(L.evaluar_j5(pet(404, base), pet(404, base + 10), 60, 404)[0], "SIN CONCLUSION")
        # El negativo sigue dando 429: el contador sobrevivio a la recreacion.
        self.assertEqual(L.evaluar_j5(pet(429, base), pet(429, base + 10), 60, 404)[0], "SIN CONCLUSION")
        # Otra ventana: el negativo no discrimina.
        self.assertEqual(L.evaluar_j5(pet(429, base), pet(404, base + 60), 60, 404)[0], "SIN CONCLUSION")
        # Un estado distinto del aceptado tras recrear.
        self.assertEqual(L.evaluar_j5(pet(429, base), pet(500, base + 10), 60, 404)[0], "SIN CONCLUSION")
        # Peticion ambigua (cruza la frontera de ventana): no discrimina.
        cruza = {"estado": 429, "inicio": 1795342259.95, "fin": 1795342260.05}
        self.assertEqual(L.evaluar_j5(cruza, pet(404, 1795342265.0), 60, 404)[0], "SIN CONCLUSION")

    def test_rutas_sucias(self):
        self.assertEqual(L.rutas_sucias(""), [])
        self.assertEqual(L.rutas_sucias(None), [])
        self.assertEqual(L.rutas_sucias(" M proxy/comun.caddy\n?? proxy/nuevo.caddy\n"),
                         [" M proxy/comun.caddy", "?? proxy/nuevo.caddy"])

    def test_diferencias_del_caddy_de_produccion(self):
        produccion = {"services": {"caddy": {"command": ["caddy", "run", "--config", "/etc/caddy/Caddyfile.produccion"]}},
                      "networks": {"edge": {"internal": True}}}
        # Control positivo: iguales, sin diferencias.
        self.assertEqual(L.diferencias_caddy_produccion(produccion, json.loads(json.dumps(produccion))), [])
        distinto = json.loads(json.dumps(produccion))
        distinto["services"]["caddy"]["command"] = ["caddy", "run"]
        self.assertEqual(len(L.diferencias_caddy_produccion(produccion, distinto)), 1)
        abierta = json.loads(json.dumps(produccion))
        abierta["networks"]["edge"]["internal"] = False
        self.assertEqual(len(L.diferencias_caddy_produccion(produccion, abierta)), 1)
        # Un JSON sin la clave es una diferencia visible, no un error.
        self.assertEqual(len(L.diferencias_caddy_produccion(produccion, {"services": {}, "networks": {}})), 3)
        # Seguridad 8: los ports de caddy tambien se comparan (vacios en los dos = sin diferencia).
        con_puertos = json.loads(json.dumps(produccion))
        con_puertos["services"]["caddy"]["ports"] = [{"published": "8443"}]
        self.assertEqual(len(L.diferencias_caddy_produccion(produccion, con_puertos)), 1)

    def test_presupuesto_con_el_tamano_del_json(self):
        escenarios = [{"vus": 100}]
        self.assertEqual(L.presupuesto_k6_mib(escenarios, 0, 0), 500)
        # 1 MiB de ejecucion.json x 4 copias por VU: 100 x (5 + 4) MiB.
        self.assertEqual(L.presupuesto_k6_mib(escenarios, 0, 1048576), 900)
        self.assertEqual(L.comprobar_presupuesto(escenarios, 0, 1048576), 900)
        with self.assertRaises(L.Parada):
            L.comprobar_presupuesto([{"vus": 1000}], 0, 1048576)

    def test_csv_con_filas_ilegibles_las_cuenta(self):
        # Cabecera M2 (k6 v2.3.0, medidas_v4_25nov/m2.csv, 25/11/2026) y un 404 con la forma
        # real (error_code 1404, expected_response false: k6.csv de rep1 de L4, 24/11/2026).
        columnas = CABECERA_M2.split(",")
        buena = ["http_req_duration", "1795342200500", "500.0", "", "1404", "false", "POST", "seguimiento", "HTTP/1.1",
                 "seguimiento_ips", "404", "ip=198.18.0.1", ""]
        mala = list(buena)
        mala[1] = "no-es-un-numero"
        with tempfile.TemporaryDirectory() as d:
            ruta = pathlib.Path(d) / "k6.csv"
            with open(ruta, "w", encoding="utf-8", newline="") as f:
                w = _csv.writer(f, lineterminator="\n")
                w.writerow(columnas)
                w.writerows([buena, mala])
            datos = L.leer_csv_fases(ruta)
        self.assertEqual((len(datos["filas"]), datos["ilegibles"]), (1, 1))

    def test_victimas_medianas_con_una_ruta_caida(self):
        def rep(base, carga):
            return {ruta: {"base": {"p95_ms": base}, "carga": {"peticiones": 10, "p95_ms": carga, "tasa_errores": 0.0},
                           "descartes_aviso": 0} for ruta in L.SLO_VICTIMAS_MS}
        # Dos repeticiones sin respuestas en la carga (p95 None = infinito): la mediana es infinita y la victima FALLA.
        medianas = L.victimas_medianas([rep(50, 60), rep(50, None), rep(50, None)])
        ruta = next(iter(L.SLO_VICTIMAS_MS))
        self.assertEqual(medianas[ruta]["carga"]["p95_ms"], float("inf"))
        self.assertEqual(L.veredictos_victimas(medianas)[ruta][0], "FALLA")
        # Control positivo: tres repeticiones sanas, PASA.
        sanas = L.victimas_medianas([rep(50, 60), rep(50, 70), rep(50, 80)])
        self.assertEqual(sanas[ruta]["carga"]["p95_ms"], 70)
        self.assertEqual(L.veredictos_victimas(sanas)[ruta][0], "PASA")
        # Una BASE sin respuestas deja la mediana de la BASE sin valor y el veredicto en SIN CONCLUSION.
        sin_base = L.victimas_medianas([rep(None, 60), rep(50, 60), rep(50, 60)])
        self.assertIsNone(sin_base[ruta]["base"]["p95_ms"])
        self.assertEqual(L.veredictos_victimas(sin_base)[ruta][0], "SIN CONCLUSION")


class ValidezDelGenerador(unittest.TestCase):
    def k6(self, **cambios):
        base = {"codigo": 0, "oom": False, "sin_conclusion": [], "registro": "T0_MS=1795342200123\n",
                "desfase": 0.0, "motivo_desfase": None}
        return {**base, **cambios}

    def csv(self, **cambios):
        base = {"filas": [{"proto": "HTTP/1.1", "estado": 200}], "descartes": {}, "ilegibles": 0}
        return {**base, **cambios}

    def fallos(self, k6=None, t0=1795342200.1, csv=None, insuficientes=(), cpu=None, es_http=False):
        return L.validez_generador(k6 or self.k6(), t0, csv or self.csv(), set(insuficientes),
                                   cpu if cpu is not None else {"k6": {"maxima": 100.0}}, es_http)

    def test_sin_fallos_es_la_lista_vacia(self):
        self.assertEqual(self.fallos(), [])

    def test_cada_causa_da_un_fallo(self):
        casos = {
            "codigo de k6": {"k6": self.k6(codigo=1)},
            "oom de k6": {"k6": self.k6(oom=True)},
            "sin T0": {"t0": None},
            "alineacion perdida": {"k6": self.k6(registro="ALINEACION_PERDIDA tarde_ms=9000")},
            "cpu sin medir": {"k6": self.k6(desfase=None, motivo_desfase="reloj")},
            "cpu de k6 alta": {"cpu": {"k6": {"maxima": 321.0}}},
            "sin muestras de cpu": {"cpu": {"k6": None}},
            "descartes sin aviso": {"csv": self.csv(descartes={"seguimiento__base": [1.0]})},
            "filas ilegibles": {"csv": self.csv(ilegibles=2)},
            "protocolo": {"csv": self.csv(filas=[{"proto": "HTTP/2.0", "estado": 200}])},
            "sin peticiones": {"csv": self.csv(filas=[])},
            "sin conclusion de ejecutar_k6": {"k6": self.k6(sin_conclusion=["start sin ver"])},
        }
        for nombre, argumentos in casos.items():
            with self.subTest(nombre):
                self.assertEqual(len(self.fallos(**argumentos)), 1, nombre)

    def test_descartes_con_el_aviso_no_son_fallo_de_validez(self):
        csv = self.csv(descartes={"seguimiento__base": [1.0]})
        self.assertEqual(self.fallos(csv=csv, insuficientes={"seguimiento__base"}), [])

    def test_los_421_solo_cuentan_en_http(self):
        csv = self.csv(filas=[{"proto": "HTTP/1.1", "estado": 421}])
        self.assertEqual(self.fallos(csv=csv, es_http=False), [])
        self.assertEqual(len(self.fallos(csv=csv, es_http=True)), 1)


class ControlesConMocks(unittest.TestCase):
    """E/S con Docker sustituida por mocks: el orden de las llamadas y las PARADAS."""

    def resultado(self, rc=0, out="", err=""):
        return types.SimpleNamespace(rc=rc, out=out, err=err, todo=out + err)

    def ejecucion(self, directorio):
        return types.SimpleNamespace(datos=pathlib.Path(directorio), imagen="imagen", cpus_k6="2,3",
                                     id_a="a" * 32, contrasena="Estres-x", linea_limites="x")

    def test_cliente_de_control_con_plazo_y_limpieza(self):
        with tempfile.TemporaryDirectory() as d:
            ej = self.ejecucion(d)
            llamadas = []

            def vencido(args, timeout=900):
                llamadas.append((args, timeout))
                if args[:2] == ["docker", "run"]:
                    raise subprocess.TimeoutExpired(args, timeout)
                return self.resultado()
            with mock.patch.object(L, "ejecutar", vencido), self.assertRaises(L.Parada):
                L.cliente_control(ej, "x", "10.88.1.2", [L.peticion_control("POST", "/salud", "h")])
            # PY-5: 1 peticion x 15 s + 60 s de margen, y el contenedor se borra a la fuerza.
            self.assertEqual(llamadas[0][1], 75)
            # Anti-fuga de L5 (25/11/2026): el cliente anula las etiquetas de
            # compose heredadas de la imagen, para que `compose logs api` no
            # recoja su salida (cuerpos con códigos de seguimiento).
            orden = llamadas[0][0]
            etiquetas = [orden[i + 1] for i, x in enumerate(orden) if x == "--label"]
            self.assertIn("com.docker.compose.project=", etiquetas)
            self.assertIn("com.docker.compose.service=", etiquetas)
            self.assertIn("canario.estres=control", etiquetas)
            self.assertEqual(llamadas[1][0][:3], ["docker", "rm", "-f"])
            # Control positivo: con respuesta, devuelve los resultados.
            salida = '[{"estado": 405, "cuerpo": "", "inicio": 1.0, "fin": 2.0}]'
            with mock.patch.object(L, "ejecutar", lambda args, timeout=900: self.resultado(out=salida)):
                r = L.cliente_control(ej, "x", "10.88.1.2", [L.peticion_control("POST", "/salud", "h")])
            self.assertEqual(r[0]["estado"], 405)
            # Y un numero de resultados distinto del de peticiones es PARADA.
            with mock.patch.object(L, "ejecutar", lambda args, timeout=900: self.resultado(out="[]")), \
                    self.assertRaises(L.Parada):
                L.cliente_control(ej, "x", "10.88.1.2", [L.peticion_control("POST", "/salud", "h")])

    def sandwich(self, positivo, negativo, modo="l3"):
        orden = []
        respuestas = {"j5pos_r2": [positivo], "j5neg_r2": [negativo]}

        def cliente(ej, nombre, ip, peticiones):
            orden.append(nombre)
            return respuestas[nombre]

        # create_autospec: el doble lleva la firma REAL (ej, rep, *, etiqueta).
        # El `def recrear(ej)` de antes aceptaba la llamada vieja `recrear_api(ej)`
        # que fallaba de verdad en la repetición 2.
        recrear = mock.create_autospec(L.recrear_api, side_effect=lambda *args, **kwargs: orden.append("recrear_api"))
        ips_previas = {"control": ["198.18.9.9"]}
        pet = lambda estado, inicio: {"estado": estado, "inicio": inicio, "fin": inicio + 0.1}
        respuestas["j5pos_r2"] = [pet(*positivo)]
        respuestas["j5neg_r2"] = [pet(*negativo)]
        ej = types.SimpleNamespace(id_a="a" * 32, contrasena="x")
        with mock.patch.object(L, "cliente_control", cliente), mock.patch.object(L, "recrear_api", recrear), \
                mock.patch.object(L, "esperar_ventana", lambda *a: None), mock.patch.object(L, "p", lambda *a: None), \
                mock.patch.object(L, "linea_control", lambda *a: None):
            fallos = L.sandwich_j5(ej, modo, 2, ips_previas)
        self.assertEqual(recrear.call_args_list, [mock.call(ej, 2, etiqueta="J5")])
        return orden, fallos

    def test_j5_recrea_la_api_entre_el_positivo_y_el_negativo(self):
        base = 1795342203.0
        # PY-12: en L3 y en L3b el sandwich usa la regla acceso: el aceptado es 401, no 404.
        for modo in ("l3", "l3b"):
            orden, fallos = self.sandwich((429, base), (401, base + 10), modo=modo)
            self.assertEqual(orden, ["j5pos_r2", "recrear_api", "j5neg_r2"], modo)
            self.assertEqual(fallos, [], modo)
            # H6: J5 da SIN CONCLUSION, no FALLA: si el contador sobrevive a la recreacion, hay un fallo de validez.
            self.assertEqual(len(self.sandwich((429, base), (429, base + 10), modo=modo)[1]), 1, modo)
            # Sin positivo (la IP no estaba saturada) tampoco se da por bueno.
            self.assertEqual(len(self.sandwich((401, base), (401, base + 10), modo=modo)[1]), 1, modo)
            # Un 404 (la regla de seguimiento) ya no es el aceptado.
            self.assertEqual(len(self.sandwich((429, base), (404, base + 10), modo=modo)[1]), 1, modo)

    def test_el_login_de_l3_usa_una_empresa_inexistente_de_32_hex(self):
        cuerpo = json.loads(L.cuerpo_login(types.SimpleNamespace(id_a=None, contrasena="Estres-x")))
        self.assertRegex(cuerpo["empresa"], "^[0-9a-f]{32}$")
        # Control: con empresa de la ejecucion, es esa.
        self.assertEqual(json.loads(L.cuerpo_login(types.SimpleNamespace(id_a="a" * 32, contrasena="x")))["empresa"],
                         "a" * 32)

    def test_s8_falla_si_un_compose_config_falla_y_muestra_su_error(self):
        config = json.dumps({"services": {"caddy": {"command": ["caddy"]}}, "networks": {"edge": {"internal": True}}})

        def ejecutar(args, timeout=900):
            if "rev-parse" in args:
                return self.resultado(out="abc123\n")
            if "status" in args:
                return self.resultado(out="")
            return self.resultado(rc=1, err="error de compose visible")
        with mock.patch.object(L, "p", lambda *a: None), mock.patch.object(L, "ejecutar", ejecutar), \
                mock.patch.object(L, "dc", lambda *a, **k: self.resultado(out=config)), \
                self.assertRaises(L.Parada) as contexto:
            L.comprobar_origen_produccion()
        self.assertIn("error de compose visible", str(contexto.exception))

    def test_origen_de_produccion(self):
        config = json.dumps({"services": {"caddy": {"command": ["caddy"]}}, "networks": {"edge": {"internal": True}}})

        def ejecutar(sucio, config_prod):
            def f(args, timeout=900):
                if "rev-parse" in args:
                    return self.resultado(out="abc123\n")
                if "status" in args:
                    return self.resultado(out=sucio)
                return self.resultado(out=config_prod)
            return f
        with mock.patch.object(L, "p", lambda *a: None), mock.patch.object(L, "dc", lambda *a, **k: self.resultado(out=config)):
            # Control positivo: limpio y con el mismo config.
            with mock.patch.object(L, "ejecutar", ejecutar("", config)):
                L.comprobar_origen_produccion()
            # Cambios sin commitear en proxy/: PARADA.
            with mock.patch.object(L, "ejecutar", ejecutar(" M proxy/comun.caddy\n", config)), \
                    self.assertRaises(L.Parada):
                L.comprobar_origen_produccion()
            # El override difiere de compose.produccion.yaml: PARADA.
            otro = json.dumps({"services": {"caddy": {"command": ["otro"]}}, "networks": {"edge": {"internal": True}}})
            with mock.patch.object(L, "ejecutar", ejecutar("", otro)), self.assertRaises(L.Parada):
                L.comprobar_origen_produccion()


class SondaDeDescartes(unittest.TestCase):
    """E16: las seis condiciones de la sonda de E14, con el patron REAL de k6."""
    T0 = 1795342200.0
    # Patron real: descarta 0,5 a 2,0, lanza la de 2,5, descarta 3,0 a 4,5, lanza la de 5,0, y asi hasta 12,0.
    REAL: ClassVar[list] = [0.5, 1.0, 1.5, 2.0, 3.0, 3.5, 4.0, 4.5, 5.5, 6.0, 6.5, 7.0, 8.0, 8.5, 9.0, 9.5, 10.5, 11.0, 11.5, 12.0]

    def evaluar(self, relativas, iteraciones=5):
        return sonda_descartes.evaluar_marcas([self.T0 + r for r in relativas], self.T0, iteraciones)

    def test_patron_real_pasa(self):
        v, t = self.evaluar(self.REAL)
        self.assertEqual(v, "PASA", t)
        # 24 o 25 llegadas programadas (la de 12,0 s compite con el fin del plazo): el +-1 lo cubre.
        self.assertEqual(self.evaluar(self.REAL, 4)[0], "PASA")
        self.assertEqual(self.evaluar(self.REAL, 3)[0], "PASA")

    def test_la_primera_marca_puede_tener_k_0_por_la_carrera_de_arranque(self):
        # La llegada de 0 s se descarta si el VU aun no esta esperando: marcas en 0,0, 0,5, 1,0, 1,5, 2,0, 3,0...
        marcas = [0.0] + self.REAL
        self.assertEqual(marcas[:6], [0.0, 0.5, 1.0, 1.5, 2.0, 3.0])
        v, t = self.evaluar(marcas, 4)
        self.assertEqual(v, "PASA", t)
        # Con k = 2 como primera marca sigue siendo PARADA (se cubre mas abajo): aqui, k = 0 y k = 1 son los unicos.
        self.assertEqual(self.evaluar(self.REAL[1:], 5)[0], "PARADA")

    def test_cada_condicion_incumplida_da_parada(self):
        casos = {
            "(1) menos de 5 marcas": (self.REAL[:4], 5),
            "(1) sin marcas": ([], 5),
            "(2) una marca fuera de +-0,2 s": ([0.5, 1.0, 1.5, 2.0, 3.0, 3.74], 5),
            "(2) una marca antes de T0 (k negativo)": ([-0.5, 0.0, 0.5, 1.0, 1.5, 2.0], 5),
            "(3) k repetido (marcas al quedar libre el VU)": ([0.5, 1.0, 1.5, 2.0, 2.1, 3.0, 3.5], 5),
            "(4) todas al final": ([9.0, 9.5, 10.0, 10.5, 11.0, 11.5], 5),
            "(4) primera con k = 2": ([1.0, 1.5, 2.0, 3.0, 3.5, 4.0], 5),
            "(5) salto de k de 3": ([0.5, 1.0, 1.5, 3.0, 3.5, 4.0], 5),
            "(6) la conciliacion no cuadra": (self.REAL, 0),
            "(6) y sobran iteraciones": (self.REAL, 9),
        }
        for nombre, (relativas, iteraciones) in casos.items():
            with self.subTest(nombre):
                v, t = self.evaluar(relativas, iteraciones)
                self.assertEqual(v, "PARADA", nombre)
                self.assertIn(nombre[:3], t)

    def test_sin_t0_es_parada(self):
        self.assertEqual(sonda_descartes.evaluar_marcas([self.T0 + 0.5], None, 5)[0], "PARADA")

    def test_cada_condicion_es_una_funcion_con_nombre(self):
        ks = [1, 2, 3, 4, 6]
        self.assertTrue(sonda_descartes.condicion_1_minimo([0] * 5))
        self.assertFalse(sonda_descartes.condicion_1_minimo([0] * 4))
        self.assertTrue(sonda_descartes.condicion_3_sin_repetidos(ks))
        self.assertFalse(sonda_descartes.condicion_3_sin_repetidos([1, 1]))
        self.assertTrue(sonda_descartes.condicion_4_primera([0, 1]))
        self.assertTrue(sonda_descartes.condicion_4_primera([1, 2]))
        self.assertFalse(sonda_descartes.condicion_4_primera([2, 3]))
        self.assertTrue(sonda_descartes.condicion_5_saltos(ks))
        self.assertFalse(sonda_descartes.condicion_5_saltos([1, 4]))
        self.assertTrue(sonda_descartes.condicion_6_conciliacion(20, 5))
        self.assertFalse(sonda_descartes.condicion_6_conciliacion(20, 2))

    def test_los_parametros_congelados_coinciden_en_el_js_y_en_el_py(self):
        # E16: 12 s, 2/s, 1 VU, gracefulStop de 5 s, endpoint de 2 s y 24 llegadas programadas.
        import re
        carpeta = pathlib.Path(__file__).resolve().parent
        js = (carpeta / "sonda_descartes.js").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"rate: (\d+),", js), ["2"])
        self.assertEqual(re.findall(r"duration: '(\d+)s'", js), ["12"])
        self.assertEqual(re.findall(r"preAllocatedVUs: (\d+),", js), ["1"])
        self.assertEqual(re.findall(r"maxVUs: (\d+),", js), ["1"])
        self.assertEqual(re.findall(r"gracefulStop: '(\d+)s'", js), ["5"])
        self.assertEqual((sonda_descartes.TASA_LLEGADAS, sonda_descartes.DURACION_ESCENARIO_S), (2, 12))
        self.assertEqual(sonda_descartes.LLEGADAS_PROGRAMADAS, 24)
        self.assertIn("time.sleep(2)", sonda_descartes.CODIGO_SERVIDOR)

    def test_servidor_lento_compila_y_no_lleva_comillas_dobles_ni_barras(self):
        import ast
        ast.parse(sonda_descartes.CODIGO_SERVIDOR)
        self.assertNotIn('"', sonda_descartes.CODIGO_SERVIDOR)
        self.assertNotIn(chr(92), sonda_descartes.CODIGO_SERVIDOR)

    def test_leer_marcas_del_csv_cuenta_marcas_e_iteraciones(self):
        with tempfile.TemporaryDirectory() as d:
            ruta = pathlib.Path(d) / "sonda.csv"
            # Cabecera real de sonda_descartes.csv (CABECERA_SONDA, k6 v2.3.0, 24/11/2026) y
            # filas con su forma (dropped_iterations,<ms>,1.000000,,sonda,,,).
            ruta.write_text(CABECERA_SONDA + "\n"
                            "dropped_iterations,1795342200500,1.000000,,sonda,,,\n"
                            "http_reqs,1795342200600,1.000000,lento,sonda,200,,\n"
                            "iterations,1795342200700,1.000000,,sonda,,,\n"
                            "dropped_iterations,1795342201000,1.000000,,sonda,,,\n", encoding="utf-8", newline="")
            self.assertEqual(sonda_descartes.leer_marcas(ruta), ([1795342200.5, 1795342201.0], 1))
            # Una ultima linea sin salto final es un error visible, no una fila menos.
            ruta.write_text(CABECERA_SONDA + "\n"
                            "dropped_iterations,1795342200500,1.000000,,sonda,,,", encoding="utf-8", newline="")
            with self.assertRaises(ValueError):
                sonda_descartes.leer_marcas(ruta)

    def test_la_sonda_se_ejecuta_con_el_cpuset_de_k6_y_captura_el_plazo(self):
        llamadas = []

        def vencido(args, timeout=900):
            llamadas.append(args)
            if args[:2] == ["docker", "run"] and "--rm" in args:
                raise subprocess.TimeoutExpired(args, timeout)
            return types.SimpleNamespace(rc=0, out="", err="", todo="")
        constantes = {"prefijo": "p_", "usuario_api": "1:1", "usuario_k6": "2:2", "memoria_k6": "1g"}
        avisos = []
        marcas, iteraciones, inicio, motivo = sonda_descartes.ejecutar_sonda(
            vencido, "img", "k6", "2,3", pathlib.Path("."), constantes, avisar=avisos.append)
        self.assertEqual((marcas, iteraciones, inicio), ([], 0, None))
        self.assertIn("plazo", motivo)
        # Las limpiezas responden rc=0 y los listados salen vacíos: ningún aviso.
        self.assertEqual(avisos, [])
        # Los dos contenedores van en el cpuset de k6 y la red se borra explicitamente.
        corridas = [a for a in llamadas if a[:2] == ["docker", "run"]]
        self.assertEqual(len(corridas), 2)
        for a in corridas:
            self.assertEqual(a[a.index("--cpuset-cpus") + 1], "2,3")
        self.assertIn(["docker", "network", "rm", "p_sonda_red"], llamadas)

    def test_lanzar_no_importa_la_sonda_al_cargarse(self):
        fuente = pathlib.Path(L.__file__).read_text(encoding="utf-8")
        for linea in fuente.splitlines():
            if linea.startswith(("import sonda_descartes", "from sonda_descartes")):
                self.fail("lanzar.py importa sonda_descartes en el nivel del modulo: debe cargarse solo en --pico")
        self.assertIn("    import sonda_descartes\n", fuente)


class CondicionDeLaSonda(unittest.TestCase):
    """La sonda de descartes (E14) corre solo en la repetición 1 de --pico.
    Se ejecuta ejecutar_repeticion_fases de verdad, con todo lo de Docker
    simulado, y se corta con una excepción centinela justo después del punto
    donde se decide la sonda (la primera llamada a fases_de). Los oráculos son
    literales: las ocho combinaciones modo x repetición y cuáles llaman."""

    class Corte(Exception):
        pass

    def correr(self, modo, rep):
        """Devuelve la lista de llamadas a la sonda de esa combinación."""
        llamadas = []

        def corte(*_):
            raise self.Corte()

        with tempfile.TemporaryDirectory() as d:
            ej = L.Ejecucion(0.05, None, pathlib.Path(d), [0], [1], {})
            ej.plan_ips = {1: ["10.0.0.1"], 2: ["10.0.0.2"]}
            ej.ids_empresas = []
            # Enmienda v4.4: un ej.eventos falso explícito (como en EvaluarRepeticion), sin
            # eventos; ejecutar_repeticion_fases exige que exista.
            ej.eventos = types.SimpleNamespace(copia=list)
            parches = [mock.patch.object(L, "hora_motor_ahora", lambda: 100.0),
                       mock.patch.object(L, "espera_por_medianoche", lambda *a: 0),
                       mock.patch.object(L, "preparar_repeticion", lambda *a: None),
                       mock.patch.object(L, "sandwich_j5", lambda *a: []),
                       mock.patch.object(L, "alta_empresa", lambda nombre: "e" * 32),
                       mock.patch.object(L, "comprobar_sonda_descartes", lambda e: llamadas.append((modo, rep))),
                       mock.patch.object(L, "fases_de", corte),
                       mock.patch.object(L, "p", lambda *a, **k: None)]
            for parche in parches:
                parche.start()
                self.addCleanup(parche.stop)
            # La excepción que sale es la original (Corte), no la del finally.
            with self.assertRaises(self.Corte):
                L.ejecutar_repeticion_fases(ej, modo, rep, 2)
            # Control positivo: el finally escribió el fichero de eventos, vacío.
            destino = pathlib.Path(d) / f"rep{rep}" / "eventos_docker.json"
            self.assertEqual(json.loads(destino.read_text(encoding="utf-8")), [])
        return llamadas

    def test_solo_pico_en_la_repeticion_1(self):
        esperado = {("l2", 1): [], ("l2", 2): [], ("pico", 1): [("pico", 1)], ("pico", 2): [],
                    ("l3", 1): [], ("l3", 2): [], ("l3b", 1): [], ("l3b", 2): []}
        obtenido = {(m, r): self.correr(m, r) for m in ("l2", "pico", "l3", "l3b") for r in (1, 2)}
        self.assertEqual(obtenido, esperado)

    def test_control_positivo_la_sonda_si_se_llama(self):
        # Si el montaje no llegara al punto de decisión, todo sería [] y la
        # prueba anterior pasaría en vacío: aquí se exige al menos una llamada.
        self.assertEqual(self.correr("pico", 1), [("pico", 1)])


class PrecondicionDeEventos(unittest.TestCase):
    """Enmienda v4.4: ejecutar_repeticion_fases y ejecutar_repeticion exigen
    ej.eventos antes de cualquier efecto. Los mensajes son literales."""
    MENSAJE_FASES = ("ejecutar_repeticion_fases: ej.eventos sin iniciar: lo crean ejecutar_l1 y ejecutar_modo antes "
                     "de la primera repetición")
    MENSAJE_L1 = ("ejecutar_repeticion: ej.eventos sin iniciar: lo crean ejecutar_l1 y ejecutar_modo antes de la "
                  "primera repetición")

    class Corte(Exception):
        pass

    def correr(self, funcion, eventos):
        """Ejecuta la repetición 1 (L2 en fases) con ej.eventos = eventos y
        preparar_repeticion cortando con Corte. Devuelve (excepción, carpeta rep1
        existe, llamadas a hora_motor_ahora)."""
        def corte(*_):
            raise self.Corte()
        hora = mock.MagicMock(return_value=1000.0)
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as pila:
            ej = L.Ejecucion(0.05, None, pathlib.Path(d), [0], [1], {})
            ej.eventos = eventos
            for parche in (mock.patch.object(L, "hora_motor_ahora", hora),
                           mock.patch.object(L, "preparar_repeticion", corte),
                           mock.patch.object(L, "p", lambda *a, **k: None)):
                pila.enter_context(parche)
            try:
                if funcion == "fases":
                    L.ejecutar_repeticion_fases(ej, "l2", 1, 1)
                else:
                    L.ejecutar_repeticion(ej, 1, 1)
            except Exception as error:  # noqa: BLE001 - la prueba mira el tipo exacto
                excepcion = error
            else:
                excepcion = None
            return excepcion, (pathlib.Path(d) / "rep1").exists(), hora.call_count

    def comprobar(self, funcion, mensaje):
        excepcion, carpeta, horas = self.correr(funcion, None)
        # Sin ej.eventos: RuntimeError con su mensaje literal (nunca AttributeError), sin
        # carpeta rep1 y sin llamar a hora_motor_ahora.
        self.assertIs(type(excepcion), RuntimeError, repr(excepcion))
        self.assertEqual(str(excepcion), mensaje)
        self.assertFalse(carpeta)
        self.assertEqual(horas, 0)
        # Control: con el falso, sale la excepción original (Corte) tras crear rep1.
        excepcion, carpeta, horas = self.correr(funcion, types.SimpleNamespace(copia=list))
        self.assertIs(type(excepcion), self.Corte, repr(excepcion))
        self.assertTrue(carpeta)
        self.assertEqual(horas, 1)

    def test_fases_sin_eventos_es_runtimeerror_antes_de_cualquier_efecto(self):
        self.comprobar("fases", self.MENSAJE_FASES)

    def test_l1_sin_eventos_es_runtimeerror_antes_de_cualquier_efecto(self):
        self.comprobar("l1", self.MENSAJE_L1)


class ConexionDelSandwichEnLasRepeticiones(unittest.TestCase):
    """ejecutar_repeticion_fases de verdad (como CondicionDeLaSonda: Docker
    simulado y corte en la primera llamada a fases_de), con sandwich_j5 y
    preparar_repeticion en autospec y el plan de IPs en literales. La medianoche
    se prueba SIN parchear espera_por_medianoche (D4): solo la hora del motor y
    time.sleep. Sin esto, nada ejercitaba la rama del sandwich de la repetición 2
    de L3 y L3b."""

    class Corte(Exception):
        pass

    PLAN: ClassVar[dict] = {1: ["10.0.0.1"], 2: ["10.0.0.2"], 3: ["10.0.0.3"]}
    # 2026-11-22 23:43:20 UTC: a 1000 s de las 00:00 UTC (1795392000).
    HORA_CERCA = 1795391000.0
    # A 50 000 s de las 00:00 UTC: ninguna repetición (1306 s o 1816 s) la cruza.
    HORA_LEJOS = 1795342000.0

    def correr(self, modo, rep, hora=HORA_LEJOS):
        """Ejecuta la repetición `rep` de `modo` con la hora del motor `hora`.
        Devuelve el montaje con los espías (sandwich, preparar, dormir) y `ej`."""
        r = types.SimpleNamespace(sandwich=mock.create_autospec(L.sandwich_j5, return_value=[]),
                                  preparar=mock.create_autospec(L.preparar_repeticion, return_value=None),
                                  dormir=mock.MagicMock())

        def corte(*_):
            raise self.Corte()

        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as pila:
            r.ej = L.Ejecucion(0.05, None, pathlib.Path(d), [0], [1], {})
            r.ej.plan_ips = {numero: list(ips) for numero, ips in self.PLAN.items()}
            r.ej.ids_empresas = []
            # Enmienda v4.4: un ej.eventos falso explícito, sin eventos.
            r.ej.eventos = types.SimpleNamespace(copia=list)
            for parche in (mock.patch.object(L, "hora_motor_ahora", lambda: hora),
                           mock.patch.object(L, "preparar_repeticion", r.preparar),
                           mock.patch.object(L, "sandwich_j5", r.sandwich),
                           mock.patch.object(L, "alta_empresa", lambda nombre: "e" * 32),
                           mock.patch.object(L, "comprobar_sonda_descartes", lambda e: None),
                           mock.patch.object(L, "fases_de", corte),
                           mock.patch.object(L, "p", lambda *a, **k: None),
                           mock.patch.object(L.time, "sleep", r.dormir)):
                pila.enter_context(parche)
            # La excepción que sale es la original (Corte), no la del finally.
            with self.assertRaises(self.Corte):
                L.ejecutar_repeticion_fases(r.ej, modo, rep, 3)
            # Control positivo: el finally escribió el fichero de eventos, vacío.
            destino = pathlib.Path(d) / f"rep{rep}" / "eventos_docker.json"
            self.assertEqual(json.loads(destino.read_text(encoding="utf-8")), [])
        return r

    def test_l3_y_l3b_en_las_repeticiones_2_y_3_llaman_al_sandwich_sin_preparar(self):
        # La IP previa de la repetición n es la del plan de la n - 1 (literales).
        previas = {2: ["10.0.0.1"], 3: ["10.0.0.2"]}
        for modo in ("l3", "l3b"):
            for rep in (2, 3):
                with self.subTest(modo=modo, rep=rep):
                    r = self.correr(modo, rep)
                    r.sandwich.assert_called_once_with(r.ej, modo, rep, previas[rep])
                    r.preparar.assert_not_called()
        # Control: L2 en la repetición 2 prepara la pila y no llama al sandwich.
        r = self.correr("l2", 2)
        r.preparar.assert_called_once_with(r.ej, 2)
        r.sandwich.assert_not_called()
        # Control: la repetición 1 de L3 también prepara la pila (el sandwich es de la 2 en adelante).
        r = self.correr("l3", 1)
        r.preparar.assert_called_once_with(r.ej, 1)
        r.sandwich.assert_not_called()

    def test_lejos_de_la_medianoche_no_se_espera(self):
        for modo in ("l3", "l3b"):
            with self.subTest(modo=modo):
                r = self.correr(modo, 2, hora=self.HORA_LEJOS)
                r.dormir.assert_not_called()
                # El montaje llegó al sandwich: el "no se espera" no es vacío.
                r.sandwich.assert_called_once()

    def test_cerca_de_la_medianoche_se_espera_la_cantidad_exacta(self):
        # 1000 s hasta las 00:00 UTC + 5 s de margen = 1005 s, y 1005 <= 1800
        # (el máximo de espera_por_medianoche): se espera, no hay PARADA.
        for modo in ("l3", "l3b"):
            with self.subTest(modo=modo):
                r = self.correr(modo, 2, hora=self.HORA_CERCA)
                r.dormir.assert_called_once_with(1005.0)
                r.sandwich.assert_called_once()


class LimpiezaDeLaSonda(unittest.TestCase):
    """v3.4: la limpieza de la sonda decide por POSTCONDICION (los listados por
    etiqueta), nunca por el texto del stderr de los borrados, y avisa por el
    callback `avisar` (con nombre y obligatorio). Contrato de 4 valores:
    (marcas, iteraciones, inicio, motivo). k6 vence su plazo en casi todas las
    pruebas, así que el motivo es el mismo literal y solo cambia lo que
    responden los borrados y los listados.

    Procedencia de las medidas (Docker 29.5.3, PowerShell 5, 24/11/2026):
    `docker rm -f` de un contenedor inexistente da rc 0 con "No such container"
    en stderr; `docker network rm` de una red inexistente da rc 1 con "network
    ... not found"; los listados por etiqueta salen por stdout con rc 0 y quedan
    vacíos cuando el recurso no existe. NO se midió un contenedor en marcha que
    pase por "removing". Los textos de Docker que solo hacen de relleno llevan
    el comentario "ilustrativo: el código no lo interpreta"."""
    CONSTANTES: ClassVar[dict] = {"prefijo": "p_", "usuario_api": "1:1", "usuario_k6": "2:2", "memoria_k6": "1g"}
    MOTIVO_K6 = "la sonda supera el plazo de 300 s: ['docker', 'run', '--rm']"
    # Llamadas de limpieza, literales completos (argumentos y plazo).
    RM_LENTO = (["docker", "rm", "-f", "p_sonda_lento"], 120)
    RM_K6 = (["docker", "rm", "-f", "p_sonda_k6"], 120)
    RM_RED = (["docker", "network", "rm", "p_sonda_red"], 120)
    LS_PS = (["docker", "ps", "-a", "--filter", "label=canario.estres=sonda", "--format", "{{.Names}}"], 60)
    LS_RED = (["docker", "network", "ls", "--filter", "label=canario.estres=sonda", "--format", "{{.Name}}"], 60)
    CINCO: ClassVar[list] = [RM_LENTO, RM_K6, RM_RED, LS_PS, LS_RED]
    CREAR_RED = (["docker", "network", "create", "--internal", "--label", "canario.estres=sonda", "p_sonda_red"], 120)
    # Los tres avisos de "sigue existiendo" con todo en rc 0 y sin stderr.
    SIGUE_LENTO = "contenedor p_sonda_lento sigue existiendo tras el borrado (docker rm -f: codigo 0)"
    SIGUE_K6 = "contenedor p_sonda_k6 sigue existiendo tras el borrado (docker rm -f: codigo 0)"
    SIGUE_RED = "red p_sonda_red sigue existiendo tras el borrado (docker network rm: codigo 0)"

    @staticmethod
    def respuesta(rc=0, out="", err=""):
        return types.SimpleNamespace(rc=rc, out=out, err=err, todo=out + err)

    def sonda(self, reglas=None, ps="", red="", crear=None, en_k6=None, avisar_lanza=None, tmp_falso=None,
              rmtree_lanza=None):
        """Ejecuta ejecutar_sonda con un `ejecutar` falso y devuelve un
        SimpleNamespace con: resultado (los 4 valores o None), excepcion (la que
        salió de ejecutar_sonda o None), avisos (los que recibió `avisar`),
        llamadas (las de limpieza: borrados y listados), todas (también las
        creaciones) y rmtree (las rutas con que se llamó a shutil.rmtree).
        `reglas` mapea tuple(args) a una respuesta o a una excepción que se
        lanza; `ps` y `red` son el stdout de los dos listados; `crear` es la
        respuesta de network create; `en_k6` es la excepción del docker run --rm
        de k6 (por defecto TimeoutExpired); `avisar_lanza` se lanza en la primera
        llamada a avisar; `tmp_falso` sustituye a mkdtemp; `rmtree_lanza` es lo
        que lanza shutil.rmtree (después de borrar el temporal real, si lo es)."""
        reglas = dict(reglas or {})
        reglas.setdefault(tuple(self.LS_PS[0]), self.respuesta(out=ps))
        reglas.setdefault(tuple(self.LS_RED[0]), self.respuesta(out=red))
        avisos, llamadas, todas, rutas = [], [], [], []

        def ejecutar(args, timeout=900):
            todas.append((list(args), timeout))
            if args[:2] != ["docker", "run"] and args[:3] != ["docker", "network", "create"]:
                llamadas.append((list(args), timeout))
            if args[:3] == ["docker", "network", "create"] and crear is not None:
                return crear
            if args[:2] == ["docker", "run"] and "--rm" in args:
                raise en_k6 if en_k6 is not None else subprocess.TimeoutExpired(args, timeout)
            regla = reglas.get(tuple(args))
            if isinstance(regla, BaseException):
                raise regla
            return regla if regla is not None else self.respuesta()

        def avisar(texto):
            avisos.append(texto)
            if avisar_lanza is not None and len(avisos) == 1:
                raise avisar_lanza

        real_rmtree = shutil.rmtree

        def espia_rmtree(ruta, *args, **kwargs):
            rutas.append(ruta)
            if tmp_falso is None:
                real_rmtree(ruta)
            if rmtree_lanza is not None:
                raise rmtree_lanza

        r = types.SimpleNamespace(resultado=None, excepcion=None, avisos=avisos, llamadas=llamadas, todas=todas,
                                  rmtree=rutas)
        with contextlib.ExitStack() as pila:
            pila.enter_context(mock.patch.object(sonda_descartes.shutil, "rmtree", espia_rmtree))
            if tmp_falso is not None:
                pila.enter_context(mock.patch.object(sonda_descartes.tempfile, "mkdtemp", return_value=tmp_falso))
            try:
                r.resultado = sonda_descartes.ejecutar_sonda(
                    ejecutar, "img", "k6", "2,3", pathlib.Path("."), self.CONSTANTES, avisar=avisar)
            except BaseException as error:  # noqa: BLE001 - la prueba mira qué excepción salió
                r.excepcion = error
        return r

    def test_p1_las_tres_creaciones_llevan_la_etiqueta_y_los_listados_la_filtran(self):
        # QA H1: si una creación pierde la etiqueta, el listado no la ve y todo parece limpio.
        r = self.sonda(crear=self.respuesta())
        creaciones = [a for a, _ in r.todas if a[:2] == ["docker", "run"] or a[:3] == ["docker", "network", "create"]]
        # Control: de verdad se hicieron las tres creaciones (network create, run -d, run --rm).
        self.assertEqual(len(creaciones), 3)
        self.assertEqual(creaciones[0][:3], ["docker", "network", "create"])
        self.assertEqual(creaciones[1][:3], ["docker", "run", "-d"])
        self.assertEqual(creaciones[2][:3], ["docker", "run", "--rm"])
        # B3: el servidor lento (run -d, imagen de la API) lleva además las etiquetas de
        # compose vacías; la de la sonda sigue siendo la primera y única con canario.estres.
        esperadas = (["canario.estres=sonda"],
                     ["canario.estres=sonda", "com.docker.compose.project=", "com.docker.compose.service="],
                     ["canario.estres=sonda"])
        for argumentos, etiquetas in zip(creaciones, esperadas):
            with self.subTest(creacion=argumentos[:3]):
                vistas = [argumentos[i + 1] for i, x in enumerate(argumentos) if x == "--label"]
                self.assertEqual(vistas, etiquetas)
        # Control: el filtro de los dos listados lleva la misma etiqueta, escrita a mano.
        filtros = [a[a.index("--filter") + 1] for a, _ in r.llamadas if "--filter" in a]
        self.assertEqual(filtros, ["label=canario.estres=sonda", "label=canario.estres=sonda"])

    def test_a_control_positivo_todo_limpio(self):
        r = self.sonda()
        self.assertIsNone(r.excepcion)
        self.assertEqual(r.resultado, ([], 0, None, self.MOTIVO_K6))
        self.assertEqual(r.avisos, [])
        self.assertEqual(r.llamadas, self.CINCO)

    def test_b_lo_medido_ausente_con_los_textos_de_docker_no_da_aviso(self):
        # Medido en Docker 29.5.3: rm -f de un inexistente da rc 0 con stderr; network rm da rc 1.
        reglas = {
            tuple(self.RM_LENTO[0]): self.respuesta(0, "", "Error response from daemon: No such container: p_sonda_lento\n"),
            tuple(self.RM_K6[0]): self.respuesta(0, "", "Error response from daemon: No such container: p_sonda_k6\n"),
            tuple(self.RM_RED[0]): self.respuesta(1, "", "Error response from daemon: network p_sonda_red not found\n"),
        }
        r = self.sonda(reglas)
        self.assertEqual(r.resultado, ([], 0, None, self.MOTIVO_K6))
        self.assertEqual(r.avisos, [])
        self.assertEqual(r.llamadas, self.CINCO)

    def test_b2_network_create_fallido_con_listados_vacios_no_da_aviso(self):
        # ilustrativo: el código no lo interpreta (el texto de Pool overlaps).
        crear = self.respuesta(1, "", "Error response from daemon: Pool overlaps with other one on this address space\n")
        reglas = {
            tuple(self.RM_LENTO[0]): self.respuesta(0, "", "Error response from daemon: No such container: p_sonda_lento\n"),
            tuple(self.RM_K6[0]): self.respuesta(0, "", "Error response from daemon: No such container: p_sonda_k6\n"),
            tuple(self.RM_RED[0]): self.respuesta(1, "", "Error response from daemon: network p_sonda_red not found\n"),
        }
        r = self.sonda(reglas, crear=crear)
        self.assertEqual(r.resultado, ([], 0, None, ("no se crea la red de la sonda: "
                                       "'Error response from daemon: Pool overlaps with other one on this address space'")))
        self.assertEqual(r.avisos, [])
        self.assertEqual(r.todas, [self.CREAR_RED] + self.CINCO)

    def test_c_sigue_el_contenedor_tras_un_rm_con_rc_0(self):
        r = self.sonda(ps="p_sonda_k6\n")
        self.assertEqual(r.avisos, ["contenedor p_sonda_k6 sigue existiendo tras el borrado (docker rm -f: codigo 0)"])
        self.assertEqual(r.llamadas, self.CINCO)
        # Control: test_a, con el listado vacío, no da aviso.

    def test_c2_sigue_el_contenedor_tras_un_rm_con_rc_1(self):
        # ilustrativo: el código no lo interpreta (el "x" del stderr).
        r = self.sonda({tuple(self.RM_K6[0]): self.respuesta(1, "", "x\n")}, ps="p_sonda_k6\n")
        self.assertEqual(r.avisos, ["contenedor p_sonda_k6 sigue existiendo tras el borrado (docker rm -f: codigo 1: 'x')"])
        self.assertEqual(r.llamadas, self.CINCO)

    def test_d_sigue_la_red(self):
        # ilustrativo: el código no lo interpreta (el "y" del stderr).
        r = self.sonda({tuple(self.RM_RED[0]): self.respuesta(1, "", "y\n")}, red="p_sonda_red\n")
        self.assertEqual(r.avisos, ["red p_sonda_red sigue existiendo tras el borrado (docker network rm: codigo 1: 'y')"])
        self.assertEqual(r.llamadas, self.CINCO)

    def test_d2_siguen_los_tres_en_orden_servidor_k6_y_red(self):
        r = self.sonda(ps="p_sonda_k6\np_sonda_lento\n", red="p_sonda_red\n")
        self.assertEqual(r.avisos, [
            "contenedor p_sonda_lento sigue existiendo tras el borrado (docker rm -f: codigo 0)",
            "contenedor p_sonda_k6 sigue existiendo tras el borrado (docker rm -f: codigo 0)",
            "red p_sonda_red sigue existiendo tras el borrado (docker network rm: codigo 0)"])
        self.assertEqual(r.llamadas, self.CINCO)

    def test_e_nombres_parecidos_no_cuentan(self):
        r = self.sonda(ps="p_sonda_k6x\nxp_sonda_lento\n", red="otro_p_sonda_red\n")
        self.assertEqual(r.avisos, [])
        self.assertEqual(r.llamadas, self.CINCO)
        # Control: test_c, con el nombre exacto, sí avisa.

    def test_e2_varias_lineas_solo_cuenta_la_exacta(self):
        r = self.sonda(ps="p_sonda_k6x\np_sonda_k6\notro\n")
        self.assertEqual(r.avisos, ["contenedor p_sonda_k6 sigue existiendo tras el borrado (docker rm -f: codigo 0)"])

    def test_e3_el_listado_se_lee_con_strip_y_sin_lineas_vacias(self):
        r = self.sonda(ps="  p_sonda_k6 \r\n\r\n")
        self.assertEqual(r.avisos, ["contenedor p_sonda_k6 sigue existiendo tras el borrado (docker rm -f: codigo 0)"])

    def test_e4_lo_que_sale_por_stderr_del_listado_no_cuenta(self):
        r = self.sonda({tuple(self.LS_PS[0]): self.respuesta(0, "", "p_sonda_k6\n")})
        self.assertEqual(r.avisos, [])
        self.assertEqual(r.llamadas, self.CINCO)
        # Control: test_c, con el mismo nombre en stdout, sí avisa.

    def test_f_el_listado_de_contenedores_que_falla_avisa_y_el_de_la_red_se_ejecuta(self):
        casos = [
            ("rc 1", self.respuesta(1, "", "z\n"),
             "no se puede comprobar si quedan contenedores de la sonda: docker ps codigo 1: 'z'"),
            ("plazo", subprocess.TimeoutExpired(self.LS_PS[0], 60),
             "no se puede comprobar si quedan contenedores de la sonda: docker ps no responde en 60 s"),
            ("OSError", OSError("w"),
             "no se puede comprobar si quedan contenedores de la sonda: no se puede lanzar docker (OSError: w)"),
        ]
        for nombre, regla, esperado in casos:
            with self.subTest(fallo=nombre):
                r = self.sonda({tuple(self.LS_PS[0]): regla})
                self.assertEqual(r.avisos, [esperado])
                self.assertEqual(r.llamadas, self.CINCO)

    def test_f2_el_listado_de_la_red_que_falla_avisa(self):
        casos = [
            ("rc 1", self.respuesta(1, "", "z\n"),
             "no se puede comprobar si queda la red de la sonda: docker network ls codigo 1: 'z'"),
            ("plazo", subprocess.TimeoutExpired(self.LS_RED[0], 60),
             "no se puede comprobar si queda la red de la sonda: docker network ls no responde en 60 s"),
            ("OSError", OSError("w"),
             "no se puede comprobar si queda la red de la sonda: no se puede lanzar docker (OSError: w)"),
        ]
        for nombre, regla, esperado in casos:
            with self.subTest(fallo=nombre):
                r = self.sonda({tuple(self.LS_RED[0]): regla})
                self.assertEqual(r.avisos, [esperado])
                self.assertEqual(r.llamadas, self.CINCO)

    def test_f3_los_dos_listados_fallan_a_la_vez(self):
        r = self.sonda({tuple(self.LS_PS[0]): self.respuesta(1, "", "z\n"), tuple(self.LS_RED[0]): OSError("w")})
        self.assertEqual(r.avisos, [
            "no se puede comprobar si quedan contenedores de la sonda: docker ps codigo 1: 'z'",
            "no se puede comprobar si queda la red de la sonda: no se puede lanzar docker (OSError: w)"])
        self.assertEqual(r.llamadas, self.CINCO)

    def test_g_el_rm_del_servidor_vence_el_plazo_y_el_recurso_ausente_no_avisa(self):
        r = self.sonda({tuple(self.RM_LENTO[0]): subprocess.TimeoutExpired(self.RM_LENTO[0], 120)})
        self.assertEqual(r.resultado, ([], 0, None, self.MOTIVO_K6))
        self.assertEqual(r.avisos, [])
        self.assertEqual(r.llamadas, self.CINCO)

    def test_g2_el_rm_del_servidor_vence_el_plazo_y_el_recurso_presente_avisa(self):
        r = self.sonda({tuple(self.RM_LENTO[0]): subprocess.TimeoutExpired(self.RM_LENTO[0], 120)},
                       ps="p_sonda_lento\n")
        self.assertEqual(r.avisos, [
            "contenedor p_sonda_lento sigue existiendo tras el borrado (docker rm -f: no responde en 120 s)"])
        self.assertEqual(r.llamadas, self.CINCO)

    def test_g3_el_rm_del_servidor_con_oserror_ausente_y_presente(self):
        regla = {tuple(self.RM_LENTO[0]): OSError("v")}
        ausente = self.sonda(regla)
        self.assertEqual(ausente.avisos, [])
        self.assertEqual(ausente.llamadas, self.CINCO)
        presente = self.sonda(regla, ps="p_sonda_lento\n")
        self.assertEqual(presente.avisos, [
            ("contenedor p_sonda_lento sigue existiendo tras el borrado "
             "(docker rm -f: no se puede lanzar docker (OSError: v))")])
        self.assertEqual(presente.llamadas, self.CINCO)

    def test_h_una_excepcion_durante_la_medida_se_relanza_tras_limpiar_y_avisar(self):
        for nombre, excepcion in (("KeyboardInterrupt", KeyboardInterrupt()), ("RuntimeError", RuntimeError("r"))):
            with self.subTest(excepcion=nombre):
                r = self.sonda(en_k6=excepcion, ps="p_sonda_k6\n")
                self.assertIs(r.excepcion, excepcion)
                self.assertIsNone(r.resultado)
                self.assertEqual(r.avisos, [self.SIGUE_K6])
                self.assertEqual(r.llamadas, self.CINCO)

    def test_h2_control_el_plazo_de_k6_devuelve_el_motivo_y_el_mismo_aviso(self):
        r = self.sonda(ps="p_sonda_k6\n")
        self.assertIsNone(r.excepcion)
        self.assertEqual(r.resultado, ([], 0, None, self.MOTIVO_K6))
        self.assertEqual(r.avisos, [self.SIGUE_K6])
        self.assertEqual(r.llamadas, self.CINCO)

    def test_i_segundo_ctrl_c_en_cada_paso_de_docker(self):
        todos = ("limpieza interrumpida con Ctrl+C: pueden quedar contenedor p_sonda_lento, contenedor p_sonda_k6, "
                 "red p_sonda_red; la red se borra a mano con: docker network rm p_sonda_red")
        solo_red = ("limpieza interrumpida con Ctrl+C: pueden quedar red p_sonda_red; "
                    "la red se borra a mano con: docker network rm p_sonda_red")
        casos = [
            ("paso 1", self.RM_LENTO, self.CINCO[:1], todos),
            ("paso 2", self.RM_K6, self.CINCO[:2], todos),
            ("paso 3", self.RM_RED, self.CINCO[:3], todos),
            ("paso 4", self.LS_PS, self.CINCO[:4], todos),
            ("paso 5", self.LS_RED, self.CINCO, solo_red),
        ]
        for nombre, paso, llamadas_esperadas, aviso in casos:
            with self.subTest(paso=nombre):
                interrupcion = KeyboardInterrupt()
                r = self.sonda({tuple(paso[0]): interrupcion})
                self.assertIs(r.excepcion, interrupcion)
                # Ni una llamada de Docker después del paso interrumpido.
                self.assertEqual(r.llamadas, llamadas_esperadas)
                # El rmtree se intentó igualmente (es local).
                self.assertEqual(len(r.rmtree), 1)
                self.assertEqual(r.avisos, [aviso])

    def test_i2_ctrl_c_en_el_rmtree_solo_avisa_de_lo_que_no_confirmo_ningun_listado(self):
        # Con los listados vacíos no queda nada de Docker pendiente: se relanza y no hay aviso.
        interrupcion = KeyboardInterrupt()
        r = self.sonda(rmtree_lanza=interrupcion)
        self.assertIs(r.excepcion, interrupcion)
        self.assertEqual(r.llamadas, self.CINCO)
        self.assertEqual(r.avisos, [])
        # Control: con k6 presente en el listado sí queda algo pendiente, y sin orden manual
        # para la red porque el listado de la red la confirmó ausente.
        interrupcion = KeyboardInterrupt()
        r = self.sonda(rmtree_lanza=interrupcion, ps="p_sonda_k6\n")
        self.assertIs(r.excepcion, interrupcion)
        self.assertEqual(r.avisos, [
            "contenedor p_sonda_k6 sigue existiendo tras el borrado (docker rm -f: codigo 0)",
            "limpieza interrumpida con Ctrl+C: pueden quedar contenedor p_sonda_k6"])

    def test_j_el_temporal_que_no_se_borra_avisa_y_los_pasos_de_docker_ya_se_hicieron(self):
        # Elección: la ruta literal con barra, que Path de Windows muestra con barra invertida.
        # En otro sistema el texto sería distinto, así que la prueba solo vale en Windows.
        if sys.platform != "win32":
            self.skipTest("el literal del oráculo es el de Windows (C:\\tmp_prueba_sonda)")
        r = self.sonda(tmp_falso="C:/tmp_prueba_sonda", rmtree_lanza=OSError("t"))
        self.assertEqual(r.avisos, ["no se borra el temporal C:\\tmp_prueba_sonda: OSError: t"])
        self.assertEqual(r.llamadas, self.CINCO)
        self.assertEqual(r.rmtree, [pathlib.Path("C:/tmp_prueba_sonda")])
        # Control: test_a, con el temporal borrado, no da aviso.

    def test_k_si_avisar_falla_se_siguen_emitiendo_los_demas_y_se_relanza_la_primera(self):
        fallo = RuntimeError("consola")
        r = self.sonda(ps="p_sonda_k6\np_sonda_lento\n", avisar_lanza=fallo)
        # Sin otra excepción en curso, ejecutar_sonda lanza la de avisar.
        self.assertIs(r.excepcion, fallo)
        self.assertEqual(r.avisos, [self.SIGUE_LENTO, self.SIGUE_K6])
        self.assertEqual(r.llamadas, self.CINCO)

    def test_k2_con_ctrl_c_en_k6_un_avisar_que_falla_no_tapa_la_interrupcion(self):
        interrupcion = KeyboardInterrupt()
        r = self.sonda(en_k6=interrupcion, ps="p_sonda_k6\n", avisar_lanza=RuntimeError("consola"))
        self.assertIs(r.excepcion, interrupcion)
        self.assertEqual(r.avisos, [self.SIGUE_K6])
        self.assertEqual(r.llamadas, self.CINCO)

    def test_l_avisar_es_obligatorio(self):
        with self.assertRaises(TypeError):
            sonda_descartes.ejecutar_sonda(lambda *a, **k: self.respuesta(), "img", "k6", "2,3",
                                           pathlib.Path("."), self.CONSTANTES)
        # Control: con avisar= funciona (test_a).
        self.assertEqual(self.sonda().resultado, ([], 0, None, self.MOTIVO_K6))

    def comprobar(self, avisos_del_doble=("texto de prueba",), resultado_sonda=None):
        """comprobar_sonda_descartes con ejecutar_sonda sustituida por un doble
        que llama por sí mismo a kwargs["avisar"] y devuelve 4 valores. Devuelve
        (texto de la PARADA o None, líneas impresas, estado de sin_conclusion,
        llamadas del doble)."""
        lineas, recibidas = [], []

        def doble(*args, **kwargs):
            recibidas.append((args, kwargs))
            for texto in avisos_del_doble:
                kwargs["avisar"](texto)
            return resultado_sonda

        ej = types.SimpleNamespace(imagen="img", cpus_k6="2,3", salida=pathlib.Path("."))
        with mock.patch.object(sonda_descartes, "ejecutar_sonda", doble), \
                mock.patch.object(L, "p", lineas.append), \
                mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False}):
            try:
                L.comprobar_sonda_descartes(ej)
                parada = None
            except L.Parada as error:
                parada = str(error)
            sin_conclusion = L.estado["sin_conclusion"]
        return parada, lineas, sin_conclusion, recibidas

    def test_m_lanzar_pasa_avisar_por_nombre_y_el_aviso_con_motivo_da_parada_y_sin_conclusion(self):
        parada, lineas, sin_conclusion, recibidas = self.comprobar(
            resultado_sonda=([], 0, None, "k6 termina con codigo 1: 'x'"))
        # Un solo intento, con avisar por nombre y los siete argumentos posicionales de antes.
        self.assertEqual(len(recibidas), 1)
        args, kwargs = recibidas[0]
        self.assertEqual(list(kwargs), ["avisar"])
        self.assertTrue(callable(kwargs["avisar"]))
        self.assertEqual(len(args), 7)
        self.assertEqual(parada, "sonda de descartes de k6 (E14): k6 termina con codigo 1: 'x'")
        self.assertEqual(lineas, ["SIN CONCLUSION limpieza de la sonda de descartes: texto de prueba"])
        self.assertTrue(sin_conclusion)

    def test_m2_el_aviso_sin_marcas_da_la_segunda_parada(self):
        # Sin marcas la sonda es PARADA (condición 1): la segunda PARADA de la función.
        parada, lineas, sin_conclusion, _ = self.comprobar(resultado_sonda=([], 0, 1795342200.0, None))
        self.assertTrue(parada.startswith("las marcas de dropped_iterations de k6 no son las que supone E14: "))
        self.assertEqual(lineas[0], "SIN CONCLUSION limpieza de la sonda de descartes: texto de prueba")
        self.assertIn("sonda de descartes de k6 (E14): ", lineas[1])
        self.assertEqual(len(lineas), 2)
        self.assertTrue(sin_conclusion)

    def test_m3_control_sin_avisos_ni_motivo_no_para(self):
        t0 = 1795342200.0
        marcas = [t0 + r for r in SondaDeDescartes.REAL]
        parada, lineas, sin_conclusion, _ = self.comprobar(avisos_del_doble=(), resultado_sonda=(marcas, 5, t0, None))
        self.assertIsNone(parada)
        # Una sola línea, la del veredicto PASA de la sonda, y ninguna de limpieza.
        self.assertEqual(len(lineas), 1)
        self.assertIn("PASA", lineas[0])
        self.assertFalse(sin_conclusion)

    def test_n_integracion_la_red_que_sigue_sale_como_sin_conclusion_y_despues_la_parada(self):
        # comprobar_sonda_descartes con la ejecutar_sonda REAL y L.ejecutar simulado. El prefijo
        # real es PREFIJO_EFIMEROS ("canario_estres_"), así que la red se llama
        # canario_estres_sonda_red (escrito a mano).
        lineas = []

        def ejecutar_falso(args, timeout=900):
            if args[:2] == ["docker", "run"] and "--rm" in args:
                raise subprocess.TimeoutExpired(args, 300)
            if args[:3] == ["docker", "network", "ls"]:
                return self.respuesta(out="canario_estres_sonda_red\n")
            return self.respuesta()

        ej = types.SimpleNamespace(imagen="img", cpus_k6="2,3", salida=pathlib.Path("."))
        with mock.patch.object(L, "ejecutar", ejecutar_falso), \
                mock.patch.object(L, "p", lineas.append), \
                mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False}):
            with self.assertRaises(L.Parada) as contexto:
                L.comprobar_sonda_descartes(ej)
            sin_conclusion = L.estado["sin_conclusion"]
        self.assertEqual(lineas, [
            ("SIN CONCLUSION limpieza de la sonda de descartes: red canario_estres_sonda_red sigue existiendo "
             "tras el borrado (docker network rm: codigo 0)")])
        self.assertEqual(str(contexto.exception),
                         "sonda de descartes de k6 (E14): la sonda supera el plazo de 300 s: ['docker', 'run', '--rm']")
        self.assertTrue(sin_conclusion)


class LectorCsvRoto(unittest.TestCase):
    # Cabecera M2 (k6 v2.3.0, medidas_v4_25nov/m2.csv, 25/11/2026) y un 404 con la forma
    # real (error_code 1404, expected_response false: k6.csv de rep1 de L4, 24/11/2026).
    COLUMNAS = CABECERA_M2
    BUENA = "http_req_duration,1795342200500,500.0,,1404,false,POST,seguimiento,HTTP/1.1,seguimiento_ips,404,ip=198.18.0.1,"

    def leer(self, contenido):
        with tempfile.TemporaryDirectory() as d:
            ruta = pathlib.Path(d) / "k6.csv"
            ruta.write_text(contenido, encoding="utf-8", newline="")
            return L.leer_csv_fases(ruta)

    def test_control_positivo_un_csv_sano_no_tiene_ilegibles(self):
        datos = self.leer(self.COLUMNAS + chr(10) + self.BUENA + chr(10))
        self.assertEqual((len(datos["filas"]), datos["ilegibles"]), (1, 0))

    def test_una_ultima_linea_sin_salto_final_cuenta_como_ilegible(self):
        datos = self.leer(self.COLUMNAS + chr(10) + self.BUENA + chr(10) + self.BUENA)
        self.assertEqual(datos["ilegibles"], 1)

    def test_csv_error_se_cuenta_y_deja_de_leer(self):
        # Un campo de mas de 131072 caracteres hace que el modulo csv lance csv.Error.
        rota = "http_req_duration,1795342200500,500.0,," + "x" * 200000 + chr(10)
        datos = self.leer(self.COLUMNAS + chr(10) + self.BUENA + chr(10) + rota + self.BUENA + chr(10))
        self.assertEqual(len(datos["filas"]), 1)
        self.assertEqual(datos["ilegibles"], 1)


class MemoriaSinVentana(unittest.TestCase):
    def test_sin_inicio_o_fin_de_k6_se_dice_y_se_vuelve(self):
        lineas = []
        vig = {"etiquetados": {"api": ([{"t": 1.0, "enc": 0}], None)}}
        with mock.patch.object(L, "p", lineas.append):
            L.memoria_informativa(vig, {"inicio_vm": None, "fin_vm": 5.0}, True, 9.0)
            L.memoria_informativa(vig, {"inicio_vm": 1.0, "fin_vm": None}, True, 9.0)
        self.assertEqual(lineas, ["   memoria sin ventana de k6"] * 2)
        # Control positivo: con ventana, la linea es otra (sin muestras utiles en la ventana).
        lineas.clear()
        with mock.patch.object(L, "p", lineas.append):
            L.memoria_informativa({"etiquetados": {"api": ([], None)}}, {"inicio_vm": 1.0, "fin_vm": 5.0}, True, 9.0)
        self.assertNotIn("   memoria sin ventana de k6", lineas)
        self.assertEqual(len(lineas), 1)


class AnalisisSintetico(unittest.TestCase):
    """analizar_pico, analizar_l2, analizar_l3b, analizar_victimas y evaluar_vigilancia con filas
    sinteticas y oraculos literales (QA R3): fallan si se revierte H8, E14, H15 o se mezclan validez_a y validez_b."""
    T0 = 1795342200.0

    def setUp(self):
        self.parche = mock.patch.object(L, "p", lambda *a, **k: None)
        self.parche.start()
        self.addCleanup(self.parche.stop)

    def fila(self, inicio, dur, nombre, estado, escenario=None, fase=None, ip=None):
        return {"inicio": inicio, "fin": inicio + dur / 1000, "dur": dur, "estado": estado, "nombre": nombre,
                "escenario": escenario or nombre, "proto": "HTTP/1.1", "error_code": "", "ip": ip, "fase": fase,
                "etapa": None}

    def humo(self):
        return [(f"{etapa}: {x}", 1.0) for etapa in ("humo_previo", "humo_posterior") for x in "abcd"]

    def filas_pico(self, login_503_en_base=0, login_carga_desfase=0.0):
        fases = L.fases_de("pico")
        filas = []
        for f in fases:
            if f["nombre"] == "cal":
                continue
            carga = f["nombre"] == "carga"
            for ruta in L.RUTAS_FASES:
                tasa = (102 if carga else 10) if ruta == "login_email" else (50 if carga else 5)
                n = int(tasa * (f["hasta_s"] - f["desde_s"]))
                for i in range(n):
                    inicio = self.T0 + f["desde_s"] + i / tasa
                    estado = L.ESTADO_RUTAS[ruta]
                    if ruta == "login_email" and f["nombre"] == "base" and i < login_503_en_base:
                        estado = 503
                    if ruta == "login_email" and carga:
                        inicio += login_carga_desfase
                    filas.append(self.fila(inicio, 30, ruta, estado, f"{ruta}__{f['nombre']}", f["nombre"]))
        return filas, fases

    def pico(self, descartes=None, reinicios=0, checks=None, filas_humo=(), **cambios):
        filas, fases = self.filas_pico(**cambios)
        # datos["filas"] son TODAS las filas del CSV (con las del humo), como en
        # analizar_repeticion_fases; analizar_pico recibe aparte las que no son del humo.
        datos = {"descartes": descartes or {}, "checks": self.humo() if checks is None else checks,
                 "filas": filas + list(filas_humo)}
        return L.analizar_pico(filas, datos, self.T0, fases, set(), reinicios)

    def motivos(self, parte):
        return [f["motivo"] for f in parte["validez"]]

    def test_pico_sano_pasa_sin_fallos(self):
        partes, comun = self.pico()
        self.assertEqual(partes["pico"]["resultado"], "PASA")
        self.assertEqual((partes["pico"]["validez"], comun), ([], []))

    def test_h8_el_503_del_login_de_l4_cuenta_como_error_de_la_base(self):
        # 3 % de 503 en la BASE del login: con la definicion por defecto es error (y no solo "esperado").
        partes, _ = self.pico(login_503_en_base=36)
        self.assertTrue(any("de errores" in m for m in self.motivos(partes["pico"])), self.motivos(partes["pico"]))

    def test_e14_un_descarte_en_la_base_es_validez_y_en_el_pico_solo_se_informa(self):
        partes, _ = self.pico(descartes={"login_email__base": [self.T0 + 40.0]})
        self.assertTrue(any(m.startswith("E14") for m in self.motivos(partes["pico"])))
        # Control: el mismo descarte en el PICO no invalida la BASE.
        partes, _ = self.pico(descartes={"login_email__carga": [self.T0 + 160.0]})
        self.assertFalse(any(m.startswith("E14") for m in self.motivos(partes["pico"])))
        # La sonda de salud no cuenta.
        partes, _ = self.pico(descartes={"sonda_salud": [self.T0 + 40.0]})
        self.assertFalse(any(m.startswith("E14") for m in self.motivos(partes["pico"])))

    def test_h15_el_reloj_de_fases_del_pico(self):
        _, comun = self.pico(login_carga_desfase=5.0)
        self.assertEqual(len(comun), 1)
        self.assertIn("reloj de fases", comun[0]["motivo"])
        self.assertEqual(self.pico(login_carga_desfase=1.0)[1], [])

    def test_qa_r4_los_reinicios_llegan_al_veredicto_de_l4(self):
        self.assertEqual(self.pico(reinicios=1)[0]["pico"]["resultado"], "FALLA")
        self.assertEqual(self.pico(reinicios=0)[0]["pico"]["resultado"], "PASA")

    def test_g_una_etapa_programada_con_0_checks_es_sin_conclusion(self):
        # Plan v4.2, prueba g. Sin ningún check del humo posterior: no se ejecutó.
        solo_previo = [(f"humo_previo: {x}", 1.0) for x in "abcd"]
        self.assertEqual(L.veredicto_humo(solo_previo, "humo_posterior"), "SIN CONCLUSION")
        partes, comun = self.pico(checks=solo_previo)
        self.assertIn("humo_posterior: 0 check en el CSV: el humo no se ejecuto", self.motivos(partes["pico"]))
        self.assertEqual(L.veredicto_con_validez(partes["pico"]["resultado"], comun + partes["pico"]["validez"],
                                                 None)[0], "SIN CONCLUSION")
        # Control: 4 checks a 1 en cada etapa dan PASA.
        self.assertEqual(L.veredicto_humo(self.humo(), "humo_posterior"), "PASA")
        partes, comun = self.pico()
        self.assertEqual(L.veredicto_con_validez(partes["pico"]["resultado"], comun + partes["pico"]["validez"],
                                                 None), ("PASA", []))
        # Un check a 0 sigue siendo FALLA, no SIN CONCLUSION.
        uno_a_cero = solo_previo + [("humo_posterior: a", 0.0)]
        self.assertEqual(L.veredicto_humo(uno_a_cero, "humo_posterior"), "FALLA")

    def fila_humo(self, fin_relativo_s):
        """Una petición del humo previo que TERMINA en t0 + fin_relativo_s (la marca del
        CSV es el fin), con etapa=humo_previo como en extra_tags."""
        fila = self.fila(self.T0 + fin_relativo_s - 0.012, 12, "humo_denuncia", 201, "humo_previo")
        fila["etapa"] = "humo_previo"
        return fila

    def test_k_el_humo_previo_tiene_que_acabar_antes_del_pico(self):
        # Plan v4.2, prueba k: la carga empieza en t0 + 150 s (fases_de("pico"), literal en
        # test_fases_literales). Fin a los 151 s: SIN CONCLUSION.
        partes, comun = self.pico(filas_humo=[self.fila_humo(100.0), self.fila_humo(151.0)])
        self.assertEqual(len(comun), 1)
        self.assertTrue(comun[0]["motivo"].startswith("humo previo: la ultima peticion del humo previo termina 1.00 s "
                                                      "despues del inicio de la carga"), comun[0]["motivo"])
        self.assertEqual(L.veredicto_con_validez(partes["pico"]["resultado"], comun + partes["pico"]["validez"],
                                                 None)[0], "SIN CONCLUSION")
        # Control: fin a los 149 s, nada.
        partes, comun = self.pico(filas_humo=[self.fila_humo(100.0), self.fila_humo(149.0)])
        self.assertEqual(comun, [])
        # Las filas de otra etapa no cuentan aunque acaben tarde.
        tarde = self.fila_humo(151.0)
        tarde["etapa"] = "humo_posterior"
        self.assertEqual(self.pico(filas_humo=[self.fila_humo(149.0), tarde])[1], [])

    def analizar_rep(self, modo, rep, eventos):
        """analizar_repeticion_fases sin CSV ni T0 (todas las partes SIN CONCLUSION) y
        con los eventos dados: solo interesa qué entra en comun."""
        # d2 como en Ejecucion (False por defecto): M1 lo lee en L2 y L3b.
        ej = types.SimpleNamespace(eventos=types.SimpleNamespace(copia=lambda: list(eventos)), mantenimientos=[],
                                   reinicios={}, d2=False)
        k6 = {"registro": "", "codigo": 0, "oom": False, "sin_conclusion": [], "desfase": None,
              "motivo_desfase": "sin medir", "inicio_vm": None, "fin_vm": None, "k6_id": ID_K6}
        with tempfile.TemporaryDirectory() as d:
            salida_rep = pathlib.Path(d)
            res = L.analizar_repeticion_fases(ej, modo, rep, salida_rep, salida_rep / "no_existe", k6,
                                              L.fases_de("l2" if modo == "l2" else "pico"), None, [],
                                              salida_rep / "stats.txt", self.ticks(), 1000.0, [], True, 1010.0, None)
        return [f["motivo"] for f in res["comun"]]

    def test_c5_solo_en_pico_rep1_y_entra_en_comun(self):
        # Enmienda v4.3, punto 3. El die del servidor de la sonda como llega de docker
        # events (etiquetas heredadas M1-bis y nombre NOMBRE_SERVIDOR_SONDA).
        servidor = L.parsear_evento(json.dumps({"Type": "container", "Action": "die", "timeNano": 1001000000000,
                                                "Actor": {"ID": "f" * 64, "Attributes": {
                                                    **ETIQUETAS_IMAGEN_API, "canario.estres": "sonda",
                                                    "exitCode": "137", "name": NOMBRE_SERVIDOR_SONDA}}}))
        # pico, rep1, sin el die: C5 entra en comun.
        self.assertTrue(any(m.startswith("C5: ") for m in self.analizar_rep("pico", 1, [])))
        # Control: pico, rep1, con el die del servidor: no hay C5 en comun.
        self.assertFalse(any(m.startswith("C5: ") for m in self.analizar_rep("pico", 1, [servidor])))
        # Fuera de pico rep1 no corre aunque falte el die: pico rep2 y l2 rep1.
        self.assertFalse(any(m.startswith("C5: ") for m in self.analizar_rep("pico", 2, [])))
        self.assertFalse(any(m.startswith("C5: ") for m in self.analizar_rep("l2", 1, [])))

    def test_la_linea_de_muerte_lleva_nombre_y_clase(self):
        # Plan v4.2, cambio 4: un die no esperado de la API (ev: nombre "api", clase canario).
        lineas = []
        with mock.patch.object(L, "p", lineas.append):
            self.vigilar(eventos=[ev("die", ID_API, 1005.0, codigo="137")])
        muertes = [x for x in lineas if "murio" in x]
        self.assertEqual(len(muertes), 1)
        self.assertTrue(muertes[0].startswith("   repeticion 1: murio api (api, clase canario, aaaaaaaaaaaa, codigo 137)"),
                        muertes[0])
        # Control: sin el die no hay línea de muerte.
        lineas.clear()
        with mock.patch.object(L, "p", lineas.append):
            self.vigilar()
        self.assertFalse(any("murio" in x for x in lineas))

    def filas_victimas(self, fases, dur_carga=30, dur_base=30, login=True, desfase_login=0.0):
        filas = []
        for f in fases:
            if f["nombre"] == "cal":
                continue
            for ruta in ("denuncia", "seguimiento", "web_seguimiento"):
                dur = dur_carga if f["nombre"] == "carga" else (dur_base if f["nombre"] == "base" else 30)
                for i in range(int(5 * (f["hasta_s"] - f["desde_s"]))):
                    filas.append(self.fila(self.T0 + f["desde_s"] + i / 5, dur, ruta, L.ESTADO_RUTAS[ruta], ruta,
                                           f["nombre"]))
        return filas

    def test_analizar_victimas_la_base_es_el_control(self):
        fases = L.fases_de("l2")
        sanas, f_sanas = L.analizar_victimas(self.filas_victimas(fases), self.T0, fases, set(), {})
        self.assertEqual(f_sanas, [])
        self.assertEqual(L.veredictos_victimas(sanas)["denuncia"][0], "PASA")
        # BASE de la denuncia a 1200 ms (SLO 1000): fallo de validez.
        _, fallos = L.analizar_victimas(self.filas_victimas(fases, dur_base=1200), self.T0, fases, set(), {})
        self.assertTrue(any("la BASE no cumple el SLO" in f["motivo"] for f in fallos))
        # Un descarte en la BASE tambien.
        _, fallos = L.analizar_victimas(self.filas_victimas(fases), self.T0, fases, set(),
                                        {"denuncia": [self.T0 + 40.0]})
        self.assertTrue(any("descartes en la BASE" in f["motivo"] for f in fallos))

    def analizar_l2(self, desfase_login=0.0, dur_carga=30, sonda_aplica=True, lineas=None):
        # Tanda 3: log_api_completo y sonda_aplica son obligatorios. Sin log ni
        # sonda en la carpeta, L2 publica H14 y la sonda como "sin dato"; los
        # veredictos y comun no cambian. `lineas` recoge lo que imprime.
        fases = L.fases_de("l2")
        filas = self.filas_victimas(fases, dur_carga=dur_carga)
        for i in range(300):
            filas.append(self.fila(self.T0 + 150 + desfase_login + i * 0.4, 2000, "login_email", 401, "login_email", "carga"))
        datos = {"descartes": {}, "checks": [], "retry": []}
        k6 = {"inicio_vm": self.T0 - 30, "fin_vm": self.T0 + 400}
        vig = {"etiquetados": {"api": ([], None)}}
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as pila:
            if lineas is not None:
                pila.enter_context(mock.patch.object(L, "p", lineas.append))
            return L.analizar_l2(filas, datos, self.T0, fases, set(), pathlib.Path(d), vig, k6, True, self.T0 + 500, [],
                                 log_api_completo=True, sonda_aplica=sonda_aplica)

    def test_analizar_l2_sano_y_con_victimas_degradadas(self):
        partes, comun = self.analizar_l2()
        self.assertEqual(partes["l2"]["resultado"], "PASA")
        self.assertEqual((partes["l2"]["validez"], comun), ([], []))
        self.assertTrue(partes["l2"]["control_ataque"])
        # Victimas a 4000 ms en la inundacion: FALLA del oraculo, no de validez.
        partes, _ = self.analizar_l2(dur_carga=4000)
        self.assertEqual(partes["l2"]["resultado"], "FALLA")
        self.assertEqual(partes["l2"]["validez"], [])

    def test_h15_el_reloj_de_fases_de_l2(self):
        self.assertEqual(self.analizar_l2()[1], [])
        _, comun = self.analizar_l2(desfase_login=5.0)
        self.assertEqual(len(comun), 1)
        self.assertIn("reloj de fases", comun[0]["motivo"])

    def analizar_l3b(self, previos=(), dur_base=30, log=None, lineas=None):
        # Tanda 3 (QA-M6): arranques_redis y log_api_completo, sin valor por
        # defecto. `log` es el contenido de log_api.txt (None: sin fichero) y
        # `lineas` recoge lo que imprime.
        fases = L.fases_de("l3b")
        filas = self.filas_victimas(fases, dur_base=dur_base)
        ips = ["198.18.0.1", "198.18.0.2"]
        for i in range(18):
            filas.append(self.fila(self.T0 + 150 + i * 0.5, 100, "login_email", 401, "login_ataque", "carga", ips[i % 2]))
        datos = {"descartes": {}, "checks": [], "retry": []}
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as pila:
            if log is not None:
                (pathlib.Path(d) / "log_api.txt").write_text(log, encoding="utf-8", newline="\n")
            if lineas is not None:
                pila.enter_context(mock.patch.object(L, "p", lineas.append))
            return L.analizar_l3b(filas, datos, self.T0, self.T0 + 150, fases, set(), list(previos), pathlib.Path(d),
                                  {"ataque": ips}, arranques_redis=[], log_api_completo=True)

    def test_l3b_publica_senales_y_cotas_por_fase(self):
        # QA-M6: una admisión en la RECUPERACIÓN de L3b. T0 = 1795342200 =
        # 2026-11-22T10:10:00Z; la admisión, en T0 + 500 = 10:18:20, cae en la
        # ventana [T0 + 480, T0 + 540), entera dentro de la RECUPERACIÓN
        # [T0 + 449, T0 + 571]. Sin resumen: n = 1 y cota inferior.
        log = "2026-11-22T10:18:20.000000000Z WARNING canario.personal: EVENTO hashes_saturados etapa=admision\n"
        lineas = []
        self.analizar_l3b(log=log, lineas=lineas)
        self.assertIn("   saturacion del hash en recup: n en [1; 1 o mas]", lineas)
        self.assertTrue(any(x.startswith("   senales del log en recup:") and "hashes_saturados=1" in x for x in lineas),
                        lineas)
        # Control: sin el log, la línea de cotas dice ausente (no un n = 0).
        sin = []
        self.analizar_l3b(lineas=sin)
        self.assertIn("   saturacion del hash por fase: log_api.txt ausente: sin dato", sin)
        self.assertFalse(any("saturacion del hash en recup" in x for x in sin))

    def test_d2_la_sonda_del_login_de_b_no_aplica(self):
        # PY-20: con sonda_aplica False (D2), "no aplica", nunca un "ausente".
        lineas = []
        self.analizar_l2(sonda_aplica=False, lineas=lineas)
        self.assertIn("   sonda del login de B: no aplica (D2)", lineas)
        self.assertFalse(any("sonda del login de B" in x and "ausente" in x for x in lineas))
        # Control: con sonda_aplica True y la carpeta vacía, la sonda sí dice ausente.
        con = []
        self.analizar_l2(sonda_aplica=True, lineas=con)
        self.assertIn("   sonda del login de B: SIN CONCLUSION (sin dato: sonda_login_b.jsonl ausente)", con)

    def test_l3b_no_mezcla_la_validez_de_a_y_de_b(self):
        previo = {"motivo": "J5 de prueba"}
        partes = self.analizar_l3b(previos=[previo])
        self.assertIn("J5 de prueba", self.motivos(partes["l3b-a"]))
        self.assertNotIn("J5 de prueba", self.motivos(partes["l3b-b"]))
        # Control positivo: sin previos, ninguno lo lleva.
        sin = self.analizar_l3b()
        self.assertNotIn("J5 de prueba", self.motivos(sin["l3b-a"]) + self.motivos(sin["l3b-b"]))
        # Una BASE fuera del SLO es de l3b-b y no de l3b-a.
        base_mala = self.analizar_l3b(dur_base=1200)
        self.assertTrue(any("la BASE no cumple el SLO" in m for m in self.motivos(base_mala["l3b-b"])))
        self.assertFalse(any("la BASE" in m for m in self.motivos(base_mala["l3b-a"])))

    def ticks(self, hasta=1010.0):
        return [{"t": 1000.0 + k * 0.25, "c": {s: cg(anon=1) for s in L.SERVICIOS_PILA}, "padre": None, "hijos": {}}
                for k in range(int((hasta - 1000.0) * 4) + 1)]

    def vigilar(self, eventos=(), muertos=(), reinicios=None):
        ej = types.SimpleNamespace(eventos=types.SimpleNamespace(copia=lambda: list(eventos)), mantenimientos=[],
                                   reinicios=reinicios or {})
        return L.evaluar_vigilancia(ej, 1, self.ticks(), 0.0, {ID_K6}, list(muertos), 1000.0, 1010.0)

    def test_evaluar_vigilancia(self):
        vig = self.vigilar()
        self.assertEqual((vig["fallos"], vig["muertes"], vig["reinicios"]), ([], [], 0))
        # Streamers muertos en el reposo: fallo de validez.
        self.assertEqual(len(self.vigilar(muertos=["log_api"])["fallos"]), 1)
        # Un die no esperado de la API: la muerte es FALLA (sin padre que atribuya un OOM global).
        vig = self.vigilar(eventos=[ev("die", ID_API, 1005.0, codigo="137")])
        self.assertEqual(vig["muertes"], ["FALLA"])
        # Los reinicios por politica salen en vig (QA R4).
        vig = self.vigilar(eventos=[ev("start", ID_API, 1001.0), ev("start", ID_API, 1002.0)], reinicios={ID_API: 1})
        self.assertEqual(vig["reinicios"], 1)

    def test_j_instrumento_desconocido_en_fases_es_sin_conclusion(self):
        # Plan v4.2, prueba j (fases): el mismo die que en la prueba de L1, con las
        # etiquetas medidas del lector (ETIQUETAS_LECTOR) y otro valor de canario.estres.
        def evento(valor):
            atributos = {**L.etiquetas_de(ETIQUETAS_LECTOR), "canario.estres": valor, "exitCode": "1",
                         "name": "canario_estres_raro"}
            return L.parsear_evento(json.dumps({"Type": "container", "Action": "die", "timeNano": 1005000000000,
                                                "Actor": {"ID": "f" * 64, "Attributes": atributos}}))
        vig = self.vigilar(eventos=[evento("otro")])
        self.assertEqual([f["motivo"] for f in vig["fallos"]],
                         [("repeticion 1: eventos de contenedores con un valor desconocido de canario.estres: "
                           "['canario_estres_raro']")])
        self.assertEqual(vig["muertes"], [])
        # Control: el mismo evento con canario.estres=lector no da nada.
        vig = self.vigilar(eventos=[evento("lector")])
        self.assertEqual((vig["fallos"], vig["muertes"]), ([], []))


def filas_de_modo(modo):
    """Las peticiones de una repetición sana de pico, L2 o L3b (las mismas de
    AnalisisSintetico), con el T0 de esa clase."""
    a = AnalisisSintetico()
    if modo == "pico":
        return a.filas_pico()[0]
    filas = a.filas_victimas(L.fases_de(modo))
    if modo == "l2":
        return filas + [a.fila(a.T0 + 150 + i * 0.4, 2000, "login_email", 401, "login_email", "carga")
                        for i in range(300)]
    return filas + [a.fila(a.T0 + 150 + i * 0.5, 100, "login_email", 401, "login_ataque", "carga",
                           f"198.18.0.{1 + i % 2}") for i in range(18)]


def analizar_completa(modo, filas=None, log=None, descartes=(), muertos=(), con_t0=True, d2=False, sonda=None, rep=2):
    """analizar_repeticion_fases con datos COMPLETOS: el CSV de k6, las muestras
    de docker stats y log_api.txt escritos en disco y leídos por el código de
    verdad. Solo se sustituye la vigilancia (eventos y cgroups de Docker). Así
    se prueba que el flujo llama a cada pieza, no solo la pieza suelta.

    log: texto de log_api.txt (None: sin fichero). descartes: (escenario,
    segundos desde T0). sonda: {fichero: texto} de la sonda del login de B. rep
    2 por defecto: en la 1 el pico exige además el control C5, que va aparte.
    Devuelve (resultado, líneas impresas)."""
    t0 = AnalisisSintetico.T0
    lineas = []
    k6 = {"registro": f"T0_MS={int(t0 * 1000)}\n" if con_t0 else "", "codigo": 0, "oom": False, "sin_conclusion": [],
          "desfase": 0.0, "motivo_desfase": None, "inicio_vm": t0 - 30, "fin_vm": t0 + 600, "k6_id": ID_K6}
    ej = types.SimpleNamespace(eventos=types.SimpleNamespace(copia=list), mantenimientos=[], reinicios={}, d2=d2)
    with tempfile.TemporaryDirectory() as d:
        salida_rep = pathlib.Path(d)
        salida_k6 = salida_rep / "k6"
        salida_k6.mkdir()
        with open(salida_k6 / "k6.csv", "w", encoding="utf-8", newline="") as fichero:
            w = csv.writer(fichero, lineterminator="\n")
            w.writerow(CABECERA_M2.split(","))
            for f in filas_de_modo(modo) if filas is None else filas:
                etiquetas = f"ruta={f['nombre']}&fase={f['fase']}" + (f"&ip={f['ip']}" if f["ip"] else "")
                # Un 4xx o 5xx lleva error_code 1000 + estado (FILA_404_L4); vacío sería ilegible.
                codigo = 1000 + f["estado"] if f["estado"] >= 400 else ""
                w.writerow(["http_req_duration", round(f["fin"] * 1000), f["dur"], "", codigo, "", "POST", f["nombre"],
                            f["proto"], f["escenario"], f["estado"], etiquetas, ""])
            for etapa in ("humo_previo", "humo_posterior") if modo == "pico" else ():
                w.writerows([["checks", round(t0 * 1000), 1, f"{etapa}: {x}", "", "", "", "", "", etapa, "", "", ""]
                             for x in "abcd"])
            for escenario, segundo in descartes:
                w.writerow(["dropped_iterations", round((t0 + segundo) * 1000), 1, "", "", "", "", "", "", escenario,
                            "", "", ""])
        for ruta, nombre in ((salida_k6 / "stats.txt", "canario_estres_k6_x"),
                             (salida_rep / "stats_pila.txt", "canario_estres-api-1")):
            muestra = json.dumps({"Name": nombre, "CPUPerc": "50.00%"})
            ruta.write_text("".join(f"{t0 + 2 * i:.3f}\t{muestra}\n" for i in range(300)), encoding="utf-8", newline="\n")
        if log is not None:
            (salida_rep / "log_api.txt").write_text(log, encoding="utf-8", newline="\n")
        for nombre, texto in (sonda or {}).items():
            (salida_rep / nombre).write_text(texto, encoding="utf-8", newline="\n")
        vig = {"fallos": [], "muertes": [], "reinicios": 0, "etiquetados": {"api": ([], None)}, "eventos": []}
        with mock.patch.object(L, "p", lineas.append), mock.patch.object(L, "evaluar_vigilancia", lambda *a: vig):
            res = L.analizar_repeticion_fases(ej, modo, rep, salida_rep, salida_k6, k6, L.fases_de(modo), t0 + 150, [],
                                              salida_rep / "stats_pila.txt", [], t0 - 60, list(muertos), True, t0 + 610,
                                              {"ataque": ["198.18.0.1", "198.18.0.2"]})
    return res, lineas


# Las palabras sin las que la regla genérica de gitleaks no marca nada: una
# línea que no lleva ninguna no puede ser un falso positivo de esa regla.
PALABRAS_DE_CLAVE = ("access", "auth", "api", "credential", "creds", "key", "passw", "secret", "token")


def con_palabra_de_clave(lineas):
    return [x for x in lineas if any(palabra in x.lower() for palabra in PALABRAS_DE_CLAVE)]


def con_fallo(funcion, excepcion):
    """La función del lanzador sustituida por una que lanza `excepcion`."""
    return mock.patch.object(L, funcion, mock.Mock(side_effect=excepcion))


def tres_repeticiones(modo, **opciones):
    """(veredictos finales, líneas) de tres repeticiones y su agregar_fases."""
    todas, repeticiones = [], []
    for rep in (1, 2, 3):
        # El control C5 (la sonda de descartes de la repetición 1 del pico) tiene su prueba aparte.
        with mock.patch.object(L, "control_c5", lambda eventos: (True, "sustituido")):
            res, lineas = analizar_completa(modo, rep=rep, **opciones)
        repeticiones.append(res)
        todas += lineas
    with mock.patch.object(L, "p", todas.append):
        return L.agregar_fases(modo, repeticiones, 3), todas


class FallosDeLaInformacion(unittest.TestCase):
    """Un fallo de una función que solo informa (I13) no se lleva la repetición:
    se inyecta en cada una a través de analizar_repeticion_fases."""

    CASOS = (("publicar_causas_limitador", "causas del limitador"),
             ("publicar_tasas_pico", "tasa de errores en el PICO"))
    LOG = "2026-11-22T10:09:00.000000000Z INFO canario.arranque: lista\n"

    def test_un_fallo_deja_su_linea_y_las_tres_repeticiones(self):
        sanos, lineas_sanas = tres_repeticiones("pico", log=self.LOG)
        self.assertEqual(sanos, {"pico": ("PASA", [])})
        for funcion, dato in self.CASOS:
            with self.subTest(funcion), con_fallo(funcion, ValueError("TextoCrudo del log")):
                finales, lineas = tres_repeticiones("pico", log=self.LOG)
                self.assertEqual(finales, {"pico": ("PASA", [])})
                self.assertEqual([x for x in lineas if dato in x],
                                 [f"   repeticion {n}, {dato} (informacion): sin dato (error: ValueError)" for n in (1, 2, 3)])
                self.assertEqual([x for x in lineas if "TextoCrudo" in x], [])
                # El otro dato sale como siempre: cada llamada se aísla por separado.
                otro = next(d for f, d in self.CASOS if f != funcion)
                self.assertEqual([x for x in lineas if otro in x], [x for x in lineas_sanas if otro in x])
                # Control: sin inyección sale la línea normal, no la del error.
                normales = [x for x in lineas_sanas if dato in x]
                self.assertGreaterEqual(len(normales), 9)
                self.assertEqual([x for x in normales if "error:" in x], [])

    def test_parada_y_ctrl_c_se_propagan(self):
        for funcion, _ in self.CASOS:
            for excepcion in (L.Parada("orden de parar"), KeyboardInterrupt()):
                with self.subTest(funcion, excepcion=type(excepcion).__name__), con_fallo(funcion, excepcion), \
                        self.assertRaises(type(excepcion)):
                    analizar_completa("pico", log=self.LOG)

    def test_una_marca_con_fecha_imposible_en_el_log(self):
        # Caso real, sin inyectar: el mes 13 casa con el patrón de la marca y strptime lanza ValueError.
        # Antes de I13, el análisis del pico no leía el log de la API.
        log = self.LOG + "2026-13-45T10:12:40.0Z ERROR canario.limitador: otra linea\n"
        res, lineas = analizar_completa("pico", log=log)
        self.assertEqual([x for x in lineas if "causas del limitador" in x],
                         ["   repeticion 2, causas del limitador (informacion): sin dato (error: ValueError)"])
        self.assertEqual([x for x in lineas if "2026-13" in x], [])
        self.assertEqual(res["veredictos"], {"pico": ("PASA", [])})
        # Control: la misma línea con una fecha posible se lee.
        _, lineas = analizar_completa("pico", log=log.replace("2026-13-45", "2026-11-22"))
        self.assertEqual(len([x for x in lineas if "causas del limitador" in x]), 5)


class TasaDeErroresDelPico(unittest.TestCase):
    """Tasa de errores por víctima en el PICO (I13, U11), a través de
    analizar_repeticion_fases. Los porcentajes están calculados a mano."""

    @staticmethod
    def filas(**casos):
        """Las del pico sano, con {víctima: (errores, n)}: en el PICO quedan n
        peticiones de esa víctima y las primeras `errores` son un 500."""
        vistas, salida = dict.fromkeys(casos, 0), []
        for f in filas_de_modo("pico"):
            if f["fase"] == "carga" and f["nombre"] in casos:
                errores, n = casos[f["nombre"]]
                vistas[f["nombre"]] += 1
                if vistas[f["nombre"]] > n:
                    continue
                if vistas[f["nombre"]] <= errores:
                    f = {**f, "estado": 500}
            salida.append(f)
        return salida

    @staticmethod
    def tasas(lineas):
        return [x for x in lineas if "tasa de errores en el PICO" in x]

    def test_099_no_llega_y_1_si(self):
        # 3/303 = 0,9900...; 3/300 = 1 justo; 3/301 = 0,9966..., que redondeado se leería 1,00.
        res, lineas = analizar_completa("pico", self.filas(denuncia=(3, 303), seguimiento=(3, 300),
                                                           web_seguimiento=(3, 301)))
        self.assertEqual(self.tasas(lineas), [
            ("   repeticion 2, tasa de errores en el PICO, denuncia (informacion): 3/303 = 0,99 % (truncado), "
             "no llega al 1 %; descartes de k6 aparte: 0"),
            ("   repeticion 2, tasa de errores en el PICO, seguimiento (informacion): 3/300 = 1,00 % (truncado), "
             "llega al 1 %; descartes de k6 aparte: 0"),
            ("   repeticion 2, tasa de errores en el PICO, web_seguimiento (informacion): 3/301 = 0,99 % (truncado), "
             "no llega al 1 %; descartes de k6 aparte: 0")])
        # Control: los errores son los de la línea PICO de siempre, que no cambia.
        self.assertTrue(any(x.startswith("      seguimiento PICO: n=300 ") and " errores=3 " in x for x in lineas), lineas)
        self.assertEqual(res["veredictos"], {"pico": ("PASA", [])})

    def test_sin_peticiones_todo_errores_y_el_veredicto_no_cambia(self):
        res, lineas = analizar_completa("pico", self.filas(seguimiento=(0, 0), web_seguimiento=(1500, 1500)))
        self.assertEqual(self.tasas(lineas), [
            ("   repeticion 2, tasa de errores en el PICO, denuncia (informacion): 0/1500 = 0,00 % (truncado), "
             "no llega al 1 %; descartes de k6 aparte: 0"),
            ("   repeticion 2, tasa de errores en el PICO, seguimiento (informacion): sin dato (n=0); "
             "descartes de k6 aparte: 0"),
            ("   repeticion 2, tasa de errores en el PICO, web_seguimiento (informacion): 1500/1500 = 100,00 % "
             "(truncado), llega al 1 %; descartes de k6 aparte: 0")])
        # Es información: el mismo veredicto que el pico sano.
        self.assertEqual(res["veredictos"], {"pico": ("PASA", [])})
        self.assertEqual(analizar_completa("pico")[0]["veredictos"], {"pico": ("PASA", [])})

    def test_descartes_aparte_y_solo_los_del_pico(self):
        # El PICO es [150, 180): cuentan 150 y 179,9; no el de la BASE (149,9), ni el de
        # la RECUPERACION (180), ni el del login, que no es una víctima.
        descartes = [("seguimiento__carga", 150.0), ("seguimiento__carga", 179.9), ("seguimiento__base", 149.9),
                     ("seguimiento__recup", 180.0), ("login_email__carga", 160.0)]
        _, lineas = analizar_completa("pico", self.filas(seguimiento=(3, 300)), descartes=descartes)
        self.assertEqual([x.rsplit(": ", 1)[1] for x in self.tasas(lineas)], ["0", "2", "0"])
        # No se suman a los errores ni a n.
        self.assertIn("seguimiento (informacion): 3/300 = 1,00 %", self.tasas(lineas)[1])

    def test_sin_reloj_o_sin_peticiones_es_sin_dato(self):
        sin_dato = [("   repeticion 2, tasa de errores en el PICO (informacion): sin dato (sin reloj de fases o sin "
                     "peticiones de k6)")]
        self.assertEqual(self.tasas(analizar_completa("pico", con_t0=False)[1]), sin_dato)
        self.assertEqual(self.tasas(analizar_completa("pico", filas=[])[1]), sin_dato)
        # Control: con las dos cosas, una línea por víctima.
        self.assertEqual(len(self.tasas(analizar_completa("pico")[1])), 3)

    def test_solo_en_el_pico_y_sin_palabras_de_clave(self):
        self.assertEqual(self.tasas(analizar_completa("l2")[1]) + self.tasas(analizar_completa("l3b")[1]), [])
        lineas = self.tasas(analizar_completa("pico")[1])
        self.assertEqual((len(lineas), con_palabra_de_clave(lineas)), (3, []))
        # Control: el texto que gitleaks marcó en su día sí lleva una.
        self.assertEqual(con_palabra_de_clave(["api sha256:0000"]), ["api sha256:0000"])


class EventosPorRepeticion(unittest.TestCase):
    """Plan v4.2, cambio 4, y enmienda v4.3, punto 2: eventos_docker.json por
    repetición, escrito en el finally y sin lanzar nunca."""

    def evento(self, t, nombre="canario_estres-api-1"):
        return ev("die", ID_API, t, codigo="137", servicio="api") | {"nombre": nombre}

    def test_guardar_eventos_escribe_el_fichero(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(L, "p", lambda *a: None), \
                mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False}):
            destino = pathlib.Path(d) / "eventos_docker.json"
            L.guardar_eventos(destino, [self.evento(1005.0)])
            self.assertEqual(json.loads(destino.read_text(encoding="utf-8")), [self.evento(1005.0)])
            self.assertFalse(L.estado["sin_conclusion"])

    def test_si_la_escritura_falla_da_sin_conclusion_y_no_lanza(self):
        for nombre, destino_de, eventos in (
                ("carpeta inexistente (OSError)", lambda d: pathlib.Path(d) / "no_existe" / "e.json", []),
                ("no serializable (TypeError)", lambda d: pathlib.Path(d) / "e.json", [object()]),
                ("referencia circular (ValueError)", lambda d: pathlib.Path(d) / "e.json", None)):
            with self.subTest(nombre), tempfile.TemporaryDirectory() as d, \
                    mock.patch.object(L, "p", lambda *a: None), \
                    mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False}):
                if eventos is None:
                    circular = []
                    circular.append(circular)
                    eventos = circular
                L.guardar_eventos(destino_de(d), eventos)
                self.assertTrue(L.estado["sin_conclusion"], nombre)
        # Control: con un destino válido y eventos serializables, sin SIN CONCLUSION.
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(L, "p", lambda *a: None), \
                mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False}):
            L.guardar_eventos(pathlib.Path(d) / "e.json", [self.evento(1005.0)])
            self.assertFalse(L.estado["sin_conclusion"])

    def ej_fases(self, d, eventos, d2=False):
        # Tanda 3 (PY-6): d2 explícito e imagen (la usa la sonda del login de B).
        return types.SimpleNamespace(salida=pathlib.Path(d), eventos=types.SimpleNamespace(copia=lambda: list(eventos)),
                                     tasas=L.tasas_de(0.0196), contrasena="Estres-xxxxxxxxxxxxxxxx", texto_humo="Humo",
                                     ids_empresas=[], ids={"caddy": "c" * 64}, datos=pathlib.Path(d), cpus_k6="2,3",
                                     plan_ips={}, id_a=None, id_b=None, d2=d2, imagen="sha256:" + "0" * 64)

    def parches_fases(self, pila, llamadas, preparar, sonda=None, k6=None, dormir=None):
        """Todo lo de Docker de ejecutar_repeticion_fases (L2, repetición 1) sustituido.
        guardar_eventos se envuelve para contar sus llamadas. La sonda del login
        de B TIENE que estar sustituida: si no, L2 la lanzaría con Docker de
        verdad. sonda, k6 y dormir permiten sustituir la clase de la sonda,
        ejecutar_k6 y time.sleep por falsos que anotan."""
        original = L.guardar_eventos
        falso = types.SimpleNamespace(parar=lambda: None, copia_ticks=list)

        def contar(destino, eventos):
            llamadas.append(destino)
            original(destino, eventos)
        for parche in (mock.patch.object(L, "p", lambda *a: None),
                       mock.patch.object(L, "hora_motor_ahora", lambda: 1000.0),
                       mock.patch.object(L, "preparar_repeticion", preparar),
                       mock.patch.object(L, "alta_empresa", lambda nombre: "a" * 32),
                       mock.patch.object(L, "Registro", lambda *a: falso),
                       mock.patch.object(L, "iniciar_lector", lambda *a: falso),
                       mock.patch.object(L, "Estadisticas", lambda *a: falso),
                       mock.patch.object(L, "SondaLoginB", sonda or (lambda *a: falso)),
                       mock.patch.object(L, "escribir_datos_k6", lambda *a: None),
                       mock.patch.object(L, "ejecutar_k6", k6 or (lambda *a: {"registro": ""})),
                       mock.patch.object(L.time, "sleep", dormir or (lambda s: None)),
                       mock.patch.object(L, "comprobar_vida", lambda *a: []),
                       mock.patch.object(L, "streamer_vivo", lambda s: True),
                       mock.patch.object(L, "registrar_reinicios", lambda ej: None),
                       mock.patch.object(L, "analizar_repeticion_fases", lambda *a: {"analizada": True}),
                       mock.patch.object(L, "guardar_eventos", contar),
                       mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False})):
            pila.enter_context(parche)

    def test_con_una_parada_antes_del_analisis_el_fichero_existe_y_la_parada_sigue(self):
        def parada(ej, rep):
            raise L.Parada("parada simulada antes del analisis")
        eventos = [self.evento(999.0, "anterior"), self.evento(1005.0)]
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as pila:
            llamadas = []
            self.parches_fases(pila, llamadas, parada)
            with self.assertRaises(L.Parada) as contexto:
                L.ejecutar_repeticion_fases(self.ej_fases(d, eventos), "l2", 1, 1)
            self.assertEqual(str(contexto.exception), "parada simulada antes del analisis")
            destino = pathlib.Path(d) / "rep1" / "eventos_docker.json"
            self.assertEqual(llamadas, [destino])
            # Solo los eventos desde t_ini (1000.0): el de 999.0 es de antes.
            self.assertEqual(json.loads(destino.read_text(encoding="utf-8")), [self.evento(1005.0)])

    def test_sin_parada_el_fichero_se_escribe_una_sola_vez(self):
        eventos = [self.evento(1005.0)]
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as pila:
            llamadas = []
            self.parches_fases(pila, llamadas, lambda ej, rep: None)
            self.assertEqual(L.ejecutar_repeticion_fases(self.ej_fases(d, eventos), "l2", 1, 1), {"analizada": True})
            destino = pathlib.Path(d) / "rep1" / "eventos_docker.json"
            self.assertEqual(llamadas, [destino])
            self.assertEqual(json.loads(destino.read_text(encoding="utf-8")), eventos)

    def orden_sonda_l2(self, d2):
        """El orden de la sonda del login de B en ejecutar_repeticion_fases (L2):
        un falso de la clase, de ejecutar_k6 y de time.sleep anotan en `orden`.
        El registro de k6 es una cadena que anota cada vez que se mira si
        contiene CONTROL_421 o CONTROL_SETUP."""
        orden = []

        class RegistroQueAnota(str):
            def __contains__(self, x):
                orden.append("control_421")
                return False

        class SondaFalsa:
            def __init__(self, ej, rep, salida_rep, tope_s):
                orden.append("crear")

            def parar(self):
                orden.append("parar")

        def k6(*a):
            orden.append("k6")
            return {"registro": RegistroQueAnota("")}
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as pila:
            self.parches_fases(pila, [], lambda ej, rep: None, sonda=SondaFalsa, k6=k6,
                               dormir=lambda s: orden.append(("sleep", s)))
            L.ejecutar_repeticion_fases(self.ej_fases(d, [], d2=d2), "l2", 1, 1)
        return orden

    def test_orden_de_la_sonda_del_login_de_b_en_l2(self):
        orden = self.orden_sonda_l2(False)
        # Creación antes de k6; parar después de k6 y antes del control de setup()
        # (CONTROL_421) y del primer time.sleep (el reposo de REPOSO_S va después).
        primer_sueno = next(i for i, x in enumerate(orden) if isinstance(x, tuple))
        self.assertLess(orden.index("crear"), orden.index("k6"))
        self.assertLess(orden.index("k6"), orden.index("parar"))
        self.assertLess(orden.index("parar"), orden.index("control_421"))
        self.assertLess(orden.index("parar"), primer_sueno)
        self.assertIn(("sleep", 30), orden)
        # Control: con ej.d2 = True la sonda no se crea (D2 no cambia su λ).
        self.assertNotIn("crear", self.orden_sonda_l2(True))

    # --- La misma pareja para L1 (ejecutar_repeticion) -------------------------
    DATOS_REP_L1: ClassVar[dict] = {"max_memoria": None, "muertes": 0, "muerte_en_login": False}

    def ej_l1(self, d, eventos):
        return types.SimpleNamespace(salida=pathlib.Path(d), eventos=types.SimpleNamespace(copia=lambda: list(eventos)),
                                     t=0.0196, escalera={}, datos=pathlib.Path(d), ids={"caddy": "c" * 64},
                                     cpus_k6="2,3", identificador=None)

    def parches_l1(self, pila, llamadas, preparar):
        """Todo lo de Docker de ejecutar_repeticion (L1) sustituido. guardar_eventos se
        envuelve para contar sus llamadas. La salida de alta-empresa tiene la forma
        que exige PATRON_ALTA."""
        original = L.guardar_eventos
        falso = types.SimpleNamespace(parar=lambda: None)
        alta = ("empresa creada: empresa_id=00000000-0000-0000-0000-000000000000 "
                "identificador_publico=" + "a" * 32 + "\n")

        def contar(destino, eventos):
            llamadas.append(destino)
            original(destino, eventos)
        for parche in (mock.patch.object(L, "p", lambda *a: None),
                       mock.patch.object(L, "hora_motor_ahora", lambda: 1000.0),
                       mock.patch.object(L, "preparar_repeticion", preparar),
                       mock.patch.object(L, "dc", lambda *a, **k: L.R(0, alta, "")),
                       mock.patch.object(L, "Registro", lambda *a: falso),
                       mock.patch.object(L, "ejecutar_ruta", lambda ej, rep, ruta, *a: {"ruta": ruta, "resultados": []}),
                       mock.patch.object(L.time, "sleep", lambda s: None),
                       mock.patch.object(L, "leer_log", lambda ruta: []),
                       mock.patch.object(L, "evaluar_repeticion", lambda *a: dict(self.DATOS_REP_L1)),
                       mock.patch.object(L, "ejecutar", lambda *a, **k: L.R(0, "", "")),
                       mock.patch.object(L, "tabla", lambda resultados: None),
                       mock.patch.object(L, "codo_de", lambda resultados: None),
                       mock.patch.object(L, "hipotesis", lambda *a: None),
                       mock.patch.object(L, "guardar_eventos", contar),
                       mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False})):
            pila.enter_context(parche)

    def test_l1_con_una_parada_antes_del_analisis_el_fichero_existe_y_la_parada_sigue(self):
        def parada(ej, rep):
            raise L.Parada("parada simulada antes del analisis de L1")
        eventos = [self.evento(999.0, "anterior"), self.evento(1005.0)]
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as pila:
            llamadas = []
            self.parches_l1(pila, llamadas, parada)
            with self.assertRaises(L.Parada) as contexto:
                L.ejecutar_repeticion(self.ej_l1(d, eventos), 1, 1)
            self.assertEqual(str(contexto.exception), "parada simulada antes del analisis de L1")
            destino = pathlib.Path(d) / "rep1" / "eventos_docker.json"
            self.assertEqual(llamadas, [destino])
            # Solo los eventos desde t_ini (1000.0): el de 999.0 es de antes.
            self.assertEqual(json.loads(destino.read_text(encoding="utf-8")), [self.evento(1005.0)])

    def test_l1_sin_parada_el_fichero_se_escribe_una_sola_vez(self):
        eventos = [self.evento(1005.0)]
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as pila:
            llamadas = []
            self.parches_l1(pila, llamadas, lambda ej, rep: None)
            self.assertEqual(L.ejecutar_repeticion(self.ej_l1(d, eventos), 1, 1),
                             {"resultados": [], **self.DATOS_REP_L1})
            destino = pathlib.Path(d) / "rep1" / "eventos_docker.json"
            self.assertEqual(llamadas, [destino])
            self.assertEqual(json.loads(destino.read_text(encoding="utf-8")), eventos)


class LineasDeL3bB(unittest.TestCase):
    # El literal HISTÓRICO de E17 (el de antes de A2, escrito aquí).
    HISTORICO_E17 = ("L3b-b: PASA con B2 cumplido: en este montaje (IPv4, 102,04/s, 300 s) las víctimas no se "
                     "degradaron; no se da cifra de coste (E15); no cierra threat-model §8 l.760-764, que sigue "
                     "ABIERTA; la diferencia con L2 se explica en el informe")

    def test_pasa_con_b2_sin_cifra_de_ips_y_e17_intacto(self):
        esperado = ("L3b-b: PASA con B2 cumplido: en este montaje (IPv4, 102,04/s, 300 s) las víctimas no se degradaron; "
                    "no se da cifra de coste (E15); por sí sola no cierra threat-model §8, \"Agotar los hilos de la "
                    "API con logins\": la mitigación exige además L2 y L3b-b 3 de 3 PASA; el personal entre empresas "
                    "sigue ABIERTO")
        self.assertEqual(L.linea_l3b_b("PASA", [], True), esperado)
        self.assertEqual(L.LINEA_L3B_B_PASA, esperado)
        self.assertNotIn("3402", L.LINEA_L3B_B_PASA)
        # El literal histórico de E17 ya no es el de la salida (que siga en el
        # informe lo vigila test_literal_historico_de_e17_sigue_en_el_informe).
        self.assertNotEqual(L.LINEA_L3B_B_PASA, self.HISTORICO_E17)
        # Con SIN CONCLUSION, o con PASA sin B2, no hay linea propia.
        self.assertIsNone(L.linea_l3b_b("SIN CONCLUSION", ["x"], True))
        self.assertIsNone(L.linea_l3b_b("PASA", [], False))
        self.assertIsNone(L.linea_l3b_b("PASA", [], None))

    def test_literal_historico_de_e17_sigue_en_el_informe(self):
        # (e) sin silencio: si falta el informe o E17, el literal histórico no se
        # vigila, y eso no puede pasar en silencio.
        docs = pathlib.Path(__file__).resolve().parents[2] / "docs" / "informe-pruebas.md"
        texto = docs.read_text(encoding="utf-8") if docs.is_file() else ""
        if "**E17." not in texto:
            self.fail("SIN CONCLUSION: docs/informe-pruebas.md no esta o no tiene E17: "
                      "el literal historico no se vigila")
        self.assertIn(self.HISTORICO_E17, texto)
        # Control: una variante con otra conclusión no está, así que el assertIn
        # de arriba no casaría con cualquier texto.
        self.assertNotIn(self.HISTORICO_E17.replace("que sigue ABIERTA", "que queda CERRADA"), texto)

    def test_falla_del_oraculo_y_falla_por_muerte(self):
        self.assertEqual(L.linea_l3b_b("FALLA", ["p95 degradado"], True), L.LINEA_L3B_B_FALLA)
        # Con A2 la FALLA ya no es "esperada", y sigue diciendo NO OK.
        self.assertNotIn("esperada", L.LINEA_L3B_B_FALLA)
        self.assertIn("NO OK", L.LINEA_L3B_B_FALLA)
        # Control: la línea de la muerte no cambia.
        muerte = L.linea_l3b_b("FALLA", [L.MOTIVO_MUERTE, "CPU de k6 alta"], True)
        self.assertTrue(muerte.startswith("L3b-b: FALLA (murió un servicio de Canario; NO OK)"))
        self.assertIn("CPU de k6 alta", muerte)
        self.assertNotIn("esperada por el diseño", muerte)

    def test_la_muerte_da_esa_linea_y_ninguna_cota_de_coste(self):
        def repeticion(n, muertes):
            detalle = {"victimas": {r: {"base": {"p95_ms": 50}, "carga": {"peticiones": 600, "p95_ms": 60, "tasa_errores": 0.0},
                                        "descartes_aviso": 0} for r in L.SLO_VICTIMAS_MS},
                       "login": {"p95_ms": 2000, "tasa_errores": 0.0, "descartes_aviso": 0}}
            return {"modo": "l3b", "repeticion": n, "muertes": list(muertes), "reinicios": 0, "comun": [],
                    "partes": {"l3b-a": {"resultado": "PASA", "validez": [], "control_ataque": None, "detalle": {}},
                               "l3b-b": {"resultado": "PASA", "validez": [], "control_ataque": None, "detalle": detalle}},
                    "veredictos": {"l3b-a": ("PASA", []), "l3b-b": ("PASA", [])}}
        for muertes, hay_cota, linea in (([], False, L.LINEA_L3B_B_PASA), (["FALLA"], False, None)):
            lineas, controles = [], {}
            with mock.patch.object(L, "p", lineas.append):
                finales = L.agregar_fases("l3b", [repeticion(i, muertes if i == 1 else []) for i in (1, 2, 3)], 3, (),
                                          controles)
            v, motivos = finales["l3b-b"]
            self.assertEqual(any("coste del ataque" in x for x in lineas), hay_cota)
            if muertes:
                self.assertEqual(v, "FALLA")
                self.assertIn(L.MOTIVO_MUERTE, motivos)
                self.assertIn("murió un servicio", L.linea_l3b_b(v, motivos, controles["l3b-b"]))
            else:
                self.assertEqual(L.linea_l3b_b(v, motivos, controles["l3b-b"]), linea)


class EstimacionDeTiempo(unittest.TestCase):
    def test_el_sandwich_de_j5_son_541_s_de_peor_caso(self):
        # 121 s de espera maxima + 120 s para recrear la API + 225 s (11 peticiones x 15 s + 60 s) + 75 s (1 x 15 + 60).
        self.assertEqual(L.MARGEN_SANDWICH_J5_S, 120)
        self.assertEqual(L.sandwich_j5_maximo_s(), 541)

    def test_repeticion_1_frente_a_repeticion_2_en_l3_y_l3b(self):
        # L3: 300 + 30 + 15 + 240 + (120 + 60) = 765 s; L3b: 570 + 30 + 15 + 240 + (120 + 300) = 1275 s.
        self.assertEqual(L.estimar_repeticion_s("l3", 1), 765)
        self.assertEqual(L.estimar_repeticion_s("l3", 2), 765 + 541)
        self.assertEqual(L.estimar_repeticion_s("l3b", 1), 1275)
        self.assertEqual(L.estimar_repeticion_s("l3b", 2), 1275 + 541)
        self.assertEqual(L.estimar_repeticion_s("l3", 3), L.estimar_repeticion_s("l3", 2))
        # Control: L2 y L4 no tienen sandwich, ninguna repetición cambia. L4 (plan v4.2,
        # cambio 2): el humo posterior acaba en 300 + 90 (maxDuration) + 20 (gracefulStop)
        # = 410 s, después de las fases (360 s): 410 + 30 + 15 + 240 = 695 s (antes 645).
        for modo, esperado in (("l2", 675), ("pico", 695)):
            self.assertEqual((L.estimar_repeticion_s(modo, 1), L.estimar_repeticion_s(modo, 2)), (esperado, esperado))

    def test_totales_con_tres_repeticiones(self):
        self.assertEqual(L.estimar_total_s("l3", 3), 765 + 2 * 1306 + 240)
        self.assertEqual(L.estimar_total_s("l3b", 3), 1275 + 2 * 1816 + 240)
        self.assertEqual(L.estimar_total_s("l2", 3), 3 * 675 + 240)

    def test_la_medianoche_usa_la_estimacion_de_la_repeticion_concreta(self):
        # Con 1000 s hasta las 00:00 UTC, la repeticion 1 de L3 (765 s) cabe y la 2 (1306 s) no.
        medianoche = 1795392000
        ahora = medianoche - 1000
        self.assertEqual(L.espera_por_medianoche(ahora, L.estimar_repeticion_s("l3", 1)), 0.0)
        self.assertEqual(L.espera_por_medianoche(ahora, L.estimar_repeticion_s("l3", 2)), 1005.0)

    def test_el_sandwich_espera_a_la_ventana_con_120_s_de_margen(self):
        pedidos = []
        base = 1795342203.0
        pet = lambda e, t: {"estado": e, "inicio": t, "fin": t + 0.1}
        respuestas = {"j5pos_r2": [pet(429, base)], "j5neg_r2": [pet(401, base + 10)]}
        # create_autospec con la firma real (ej, rep, *, etiqueta): el doble
        # anterior, `lambda ej: None`, aceptaba la llamada vieja y rota.
        recrear = mock.create_autospec(L.recrear_api, return_value=None)
        ej = types.SimpleNamespace(id_a="a" * 32, contrasena="x")
        with mock.patch.object(L, "esperar_ventana", lambda periodo, minimo: pedidos.append((periodo, minimo))), \
                mock.patch.object(L, "cliente_control", lambda ej, n, ip, p_: respuestas[n]), \
                mock.patch.object(L, "recrear_api", recrear), mock.patch.object(L, "p", lambda *a: None), \
                mock.patch.object(L, "linea_control", lambda *a: None):
            L.sandwich_j5(ej, "l3", 2, {})
        self.assertEqual(pedidos, [(300, 120)])
        self.assertEqual(recrear.call_args_list, [mock.call(ej, 2, etiqueta="J5")])


class ScriptsDeK6(unittest.TestCase):
    def test_cliente_de_control_compila_y_no_lleva_comillas_dobles(self):
        import ast
        ast.parse(L.CODIGO_CLIENTE)
        self.assertNotIn('"', L.CODIGO_CLIENTE)

    def test_los_scripts_estan_en_utf8_sin_bom_ni_crlf(self):
        for nombre in ("fases.js", "l3.js", "sonda_descartes.js", "sonda_descartes.py"):
            crudo = (pathlib.Path(__file__).resolve().parent / nombre).read_bytes()
            self.assertFalse(crudo.startswith(b"\xef\xbb\xbf"), nombre)
            self.assertNotIn(b"\r\n", crudo, nombre)
            crudo.decode("utf-8")

    def test_l3_js_guarda_las_ips_en_un_sharedarray_y_aborta_con_421(self):
        js = (pathlib.Path(__file__).resolve().parent / "l3.js").read_text(encoding="utf-8")
        self.assertIn("import { SharedArray } from 'k6/data';", js)
        self.assertIn("open('/datos/ips.json')", js)
        # S10: el control del 421 en setup() y la salida literal que el lanzador convierte en PARADA.
        self.assertIn("console.error('CONTROL_421');", js)
        self.assertIn("exec.test.abort(", js)
        # Seguridad 4: POST /salud tiene que dar 405 (no solo no dar 421) y, en L3b, GET /seguimiento 200.
        self.assertIn("control.status !== 405", js)
        self.assertIn("datos.modo === 'l3b'", js)
        self.assertIn("web.status !== 200", js)
        self.assertIn("CONTROL_SETUP", js)
        # Las IPs ya no viajan dentro de ejecucion.json (e.ips): solo su numero.
        self.assertNotIn("e.ips", js)
        self.assertIn("e.n_ips", js)

    def test_preparar_datos_k6_separa_las_ips(self):
        ej = types.SimpleNamespace(id_a="a" * 32, id_b="b" * 32, contrasena="Estres-x", texto_humo="Humo")
        escenarios = [{"nombre": "login_ataque", "ips": ["198.18.0.1", "198.18.0.2"], "rate": 1}, {"nombre": "s", "rate": 1}]
        texto, ips = L.preparar_datos_k6(ej, "l3b", escenarios, [], [], 0)
        datos = json.loads(texto)
        self.assertEqual(ips, {"login_ataque": ["198.18.0.1", "198.18.0.2"]})
        self.assertEqual(datos["escenarios"][0], {"nombre": "login_ataque", "rate": 1, "n_ips": 2})
        self.assertNotIn("198.18.0.1", texto)
        # Control: un escenario sin ips queda igual.
        self.assertEqual(datos["escenarios"][1], {"nombre": "s", "rate": 1})

    def test_fases_js_usa_los_campos_de_rutas_web(self):
        # H-web: campo codigo y Origin del sitio, como exige app/rutas_web.py.
        raiz = pathlib.Path(__file__).resolve().parents[2]
        web = (raiz / "app" / "rutas_web.py").read_text(encoding="utf-8")
        self.assertIn('FormularioCodigo = Annotated[dict, Depends(formulario("codigo"))]', web)
        self.assertIn('ORIGEN_POR_DEFECTO = "https://localhost:8444"', web)
        js = (pathlib.Path(__file__).resolve().parent / "fases.js").read_text(encoding="utf-8")
        self.assertIn("const ORIGEN_WEB = 'https://localhost:8444';", js)
        self.assertIn("`codigo=${codigo}`", js)
        self.assertIn("/seguimiento/consulta", js)


class ParadaEnCurso(unittest.TestCase):
    """D2 y M1: en --l2, --pico, --l3 y --l3b la línea "PARADA: <texto>" sale en
    cuanto se produce, antes de los callbacks de la pila (limpiar_efimeros,
    eventos.parar) y del escaneo del finally, para que un segundo Ctrl+C
    durante ellos no deje la causa sin decir. Se ejecutan ejecutar_modo y main de
    verdad con todo lo de Docker simulado; el orden de todo va en `e.orden`."""
    CAUSA = "causa literal de la parada"
    LINEA = "PARADA: causa literal de la parada"

    class Fin(Exception):
        pass

    @staticmethod
    def ctrl_c():
        raise KeyboardInterrupt

    def montar(self, pila, e, escanear, limpiar):
        """Sustituye lo de Docker bajo ejecutar_modo (L2, repetición 1 que da
        PARADA). `escanear()` y `limpiar()` son lo que hacen esas dos llamadas."""
        e.orden = []

        def repeticion_falsa(ej, modo, rep, n_reps):
            raise L.Parada(self.CAUSA)

        def escanear_falso(ej):
            e.orden.append("<escanear_salida>")
            return escanear()

        def limpiar_falso():
            e.orden.append("<limpiar_efimeros>")
            limpiar()

        eventos = types.SimpleNamespace(parar=lambda: e.orden.append("<eventos.parar>"), ilegibles=0)
        for parche in (mock.patch.object(L, "p", e.orden.append),
                       mock.patch.object(L, "comprobar_cifras_congeladas", lambda *a: None),
                       mock.patch.object(L, "comprobar_literales_argon2", lambda: None),
                       mock.patch.object(L, "EventosDocker", lambda inicio, ruta: eventos),
                       mock.patch.object(L, "hora_motor_ahora", lambda: 100.0),
                       mock.patch.object(L, "ejecutar_repeticion_fases", repeticion_falsa),
                       mock.patch.object(L, "escanear_salida", escanear_falso),
                       mock.patch.object(L, "limpiar_efimeros", limpiar_falso),
                       mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False}),
                       mock.patch.dict(L.ACTUAL, {"ej": None})):
            pila.enter_context(parche)

    def montar_main(self, pila, e, argv, ejecutar_l1=None):
        """Lo que main necesita además: argumentos, precondiciones, topología de
        CPU, directorios temporales dentro de `e.raiz`, overrides, limpieza y el
        final (terminar lanza Fin en vez de salir del proceso)."""
        def terminar_falso(evidencia=None):
            raise self.Fin()

        parches = [mock.patch.object(sys, "argv", argv),
                   mock.patch.object(L, "estado_git", list),
                   mock.patch.object(L, "head_repo", lambda: "a" * 40),
                   mock.patch.object(L, "ignorados_git", list),
                   mock.patch.object(L, "etiquetas_git", lambda: ["H app/a.py"]),
                   mock.patch.object(L, "comprobaciones_previas", lambda: None),
                   mock.patch.object(L, "leer_topologia", lambda: [(0, 1)]),
                   mock.patch.object(L, "elegir_cpus", lambda hermanas: ([0], [1], "texto", False)),
                   mock.patch.object(L, "ejecutar", lambda args, timeout=900: L.R(0, "1\n", "")),
                   mock.patch.object(L, "tempfile", types.SimpleNamespace(
                       mkdtemp=lambda prefix="": tempfile.mkdtemp(prefix=prefix, dir=str(e.raiz)))),
                   mock.patch.object(L, "preparar_overrides", lambda *a, **k: []),
                   mock.patch.object(L, "preparar_override_postgres", lambda temporal: None),
                   mock.patch.object(L, "dc", lambda *a, **k: L.R(0, "", "")),
                   mock.patch.object(L, "recursos_previos", list),
                   mock.patch.object(L, "escanear_texto_final", lambda ej: None),
                   mock.patch.object(L, "terminar", terminar_falso)]
        if ejecutar_l1 is not None:
            parches.append(mock.patch.object(L, "ejecutar_l1", ejecutar_l1))
        for parche in parches:
            pila.enter_context(parche)

    def ejecutar_modo(self, e):
        L.ejecutar_modo("l2", 0.0196, e.raiz, e.raiz, [0], [1], 1)

    def lineas_parada(self, e):
        return [linea for linea in e.orden if linea.startswith("PARADA")]

    def test_parada_mas_ctrl_c_en_el_escaner_deja_la_linea_ya_impresa(self):
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as pila:
            e = types.SimpleNamespace(raiz=pathlib.Path(d))
            self.montar(pila, e, escanear=self.ctrl_c, limpiar=lambda: None)
            with self.assertRaises(KeyboardInterrupt):
                self.ejecutar_modo(e)
        # La línea está, una sola vez, y salió ANTES de la limpieza y del escaneo
        # que recibió el Ctrl+C.
        self.assertEqual(self.lineas_parada(e), [self.LINEA])
        self.assertLess(e.orden.index(self.LINEA), e.orden.index("<eventos.parar>"))
        self.assertLess(e.orden.index(self.LINEA), e.orden.index("<limpiar_efimeros>"))
        self.assertLess(e.orden.index(self.LINEA), e.orden.index("<escanear_salida>"))

    def test_parada_mas_ctrl_c_en_limpiar_efimeros_deja_la_linea_ya_impresa(self):
        # M1: limpiar_efimeros es un callback del ExitStack y corre antes que el
        # finally de ejecutar_modo. Un Ctrl+C ahí ya encuentra la línea impresa.
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as pila:
            e = types.SimpleNamespace(raiz=pathlib.Path(d))
            self.montar(pila, e, escanear=lambda: ("PASA", "anti-fuga sin hallazgos"), limpiar=self.ctrl_c)
            with self.assertRaises(KeyboardInterrupt):
                self.ejecutar_modo(e)
        self.assertEqual(self.lineas_parada(e), [self.LINEA])
        self.assertLess(e.orden.index(self.LINEA), e.orden.index("<limpiar_efimeros>"))

    def test_control_sin_ctrl_c_una_sola_linea_parada_tambien_con_main(self):
        # 1. ejecutar_modo solo: la PARADA sale con `impresa` y una sola línea.
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as pila:
            e = types.SimpleNamespace(raiz=pathlib.Path(d))
            self.montar(pila, e, escanear=lambda: ("PASA", "anti-fuga sin hallazgos"), limpiar=lambda: None)
            with self.assertRaises(L.Parada) as ctx:
                self.ejecutar_modo(e)
        self.assertIs(ctx.exception.impresa, True)
        self.assertEqual(self.lineas_parada(e), [self.LINEA])
        # 2. main con ejecutar_modo real (--l2): main no la imprime otra vez.
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as pila:
            e = types.SimpleNamespace(raiz=pathlib.Path(d))
            self.montar(pila, e, escanear=lambda: ("PASA", "anti-fuga sin hallazgos"), limpiar=lambda: None)
            self.montar_main(pila, e, ["lanzar.py", "--l2", "--t", "0.0196", "--repeticiones", "1"])
            with self.assertRaises(self.Fin):
                L.main()
        self.assertEqual(self.lineas_parada(e), [self.LINEA])
        # 3. Control del control: una PARADA que NO viene de ejecutar_modo (L1) la
        # sigue imprimiendo main, una vez. Si main no imprimiera nada, el punto 2
        # pasaría en vacío.
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as pila:
            e = types.SimpleNamespace(raiz=pathlib.Path(d))
            self.montar(pila, e, escanear=lambda: ("PASA", "anti-fuga sin hallazgos"), limpiar=lambda: None)

            def l1_falso(t, datos, salida, cpus_canario, cpus_k6, repeticiones):
                raise L.Parada("causa literal de L1")
            self.montar_main(pila, e, ["lanzar.py", "--l1", "--t", "0.0196", "--repeticiones", "1"], l1_falso)
            with self.assertRaises(self.Fin):
                L.main()
        self.assertEqual(self.lineas_parada(e), ["PARADA: causa literal de L1"])


def evento_lim(causa, espera, clase="ConnectionError"):
    """Línea del evento tal como la escribe app/limitador.py (texto_evento)."""
    return f"EVENTO limitador_no_disponible: {clase} causa={causa} espera={espera}"


class ParserLimitador(unittest.TestCase):
    def test_linea_nueva(self):
        self.assertEqual(L.parsear_limitador("EVENTO limitador_no_disponible: ConnectionError causa=pool_agotado "
                                             "espera=0.25-0.5"),
                         ("ConnectionError", "pool_agotado", "0.25-0.5", "pool_agotado", "0.25-0.5"))
        # Los otros dos tramos y otra clase: el signo < y > no rompe el \S+.
        self.assertEqual(L.parsear_limitador("EVENTO limitador_no_disponible: TimeoutError causa=plazo espera=<0.25")[:3],
                         ("TimeoutError", "plazo", "<0.25"))
        self.assertEqual(L.parsear_limitador("EVENTO limitador_no_disponible: OSError causa=conexion espera=>0.5")[:3],
                         ("OSError", "conexion", ">0.5"))
        # Con el prefijo real del logger (formato de app/principal.py:40, "%(levelname)s %(name)s: %(message)s"
        # y logger canario.limitador), sin prefijo de servicio por --no-log-prefix.
        self.assertEqual(L.parsear_limitador("ERROR canario.limitador: EVENTO limitador_no_disponible: "
                                             "ConnectionError causa=otra espera=<0.25")[:3],
                         ("ConnectionError", "otra", "<0.25"))

    def test_texto_de_mas_tras_los_campos_no_pasa_como_valido(self):
        # La línea sigue casando (cuenta en el total de SENALES) pero la espera es anómala.
        self.assertEqual(L.parsear_limitador("EVENTO limitador_no_disponible: ConnectionError causa=plazo "
                                             "espera=<0.25 basura"),
                         ("ConnectionError", "plazo", "fuera_de_conjunto", "plazo", "<0.25 basura"))
        self.assertEqual(L.parsear_limitador("EVENTO limitador_no_disponible: ConnectionError causa=plazo basura"),
                         ("ConnectionError", "plazo", "fuera_de_conjunto", "plazo", "basura"))
        # Control positivo: la misma línea sin sobrante, y con espacios finales, es válida.
        self.assertEqual(L.parsear_limitador("EVENTO limitador_no_disponible: ConnectionError causa=plazo "
                                             "espera=<0.25")[2], "<0.25")
        self.assertEqual(L.parsear_limitador("EVENTO limitador_no_disponible: ConnectionError causa=plazo "
                                             "espera=<0.25  ")[2], "<0.25")

    def test_linea_antigua_da_sin_dato(self):
        self.assertEqual(L.parsear_limitador("EVENTO limitador_no_disponible: ConnectionError"),
                         ("ConnectionError", "sin_dato", "sin_dato", None, None))
        # Control positivo: la clase sale igual en la línea antigua y en la nueva (el grupo 1 no cambia).
        self.assertEqual(L.parsear_limitador("EVENTO limitador_no_disponible: ConnectionError causa=plazo "
                                             "espera=<0.25")[0], "ConnectionError")

    def test_valor_fuera_de_conjunto_no_se_acepta_en_silencio(self):
        casos = (
            ("EVENTO limitador_no_disponible: ConnectionError causa=redis_caido espera=<0.25",
             ("ConnectionError", "fuera_de_conjunto", "<0.25", "redis_caido", "<0.25")),
            ("EVENTO limitador_no_disponible: ConnectionError causa=plazo espera=1.0",
             ("ConnectionError", "plazo", "fuera_de_conjunto", "plazo", "1.0")),
            # El centinela de la propia agregación tampoco vale como valor del log.
            ("EVENTO limitador_no_disponible: ConnectionError causa=sin_dato espera=<0.25",
             ("ConnectionError", "fuera_de_conjunto", "<0.25", "sin_dato", "<0.25")),
            # Mayúsculas: el conjunto es exacto.
            ("EVENTO limitador_no_disponible: ConnectionError causa=PLAZO espera=<0.25",
             ("ConnectionError", "fuera_de_conjunto", "<0.25", "PLAZO", "<0.25")),
        )
        for linea, esperado in casos:
            with self.subTest(linea=linea):
                self.assertEqual(L.parsear_limitador(linea), esperado)
        # Control positivo: cada valor válido literal sí se acepta tal cual.
        for causa in ("pool_agotado", "permiso", "plazo", "conexion", "otra"):
            for espera in ("<0.25", "0.25-0.5", ">0.5"):
                self.assertEqual(L.parsear_limitador(evento_lim(causa, espera))[1:3], (causa, espera))

    def test_otras_lineas_no_son_el_evento(self):
        self.assertIsNone(L.parsear_limitador("EVENTO hashes_saturados"))
        self.assertIsNone(L.parsear_limitador("SIN CONEXION: PoolTimeout"))

    def test_senales_sigue_contando_la_clase(self):
        # El patrón de SENALES es el mismo: el grupo 1 sigue siendo la clase.
        patron = dict(L.SENALES)["limitador_no_disponible"]
        self.assertEqual(patron.search(evento_lim("plazo", "<0.25", clase="TimeoutError")).group(1), "TimeoutError")
        self.assertEqual(patron.search("EVENTO limitador_no_disponible: ConnectionError").group(1), "ConnectionError")


class ResumenLimitador(unittest.TestCase):
    def test_recuento_por_causa_y_espera_de_pool(self):
        lineas = [(10.0, evento_lim("pool_agotado", "<0.25")), (11.0, evento_lim("pool_agotado", "0.25-0.5")),
                  (12.0, evento_lim("pool_agotado", "0.25-0.5")), (13.0, evento_lim("pool_agotado", ">0.5")),
                  (14.0, evento_lim("plazo", ">0.5")), (15.0, evento_lim("otra", "<0.25")),
                  (16.0, "EVENTO hashes_saturados"), (17.0, "EVENTO limitador_no_disponible: ConnectionError"),
                  (18.0, evento_lim("rara", "<0.25"))]
        r = L.resumir_limitador(lineas, [])
        self.assertEqual(r["total"], 8)
        self.assertEqual(r["causas"], {"pool_agotado": 4, "permiso": 0, "plazo": 1, "conexion": 0, "otra": 1,
                                       "sin_dato": 1, "fuera_de_conjunto": 1})
        # La espera de plazo (">0.5") NO entra en el recuento de pool_agotado.
        self.assertEqual(r["esperas_pool"], {"<0.25": 1, "0.25-0.5": 2, ">0.5": 1, "sin_dato": 0,
                                             "fuera_de_conjunto": 0})
        self.assertEqual(r["valores_ajenos"], ["causa='rara'"])
        self.assertEqual((r["espera_anomala"], r["campos_ajenos"]), (1, 1))  # la línea antigua; "rara"
        # Control positivo: sin eventos todo es 0 (el recuento no inventa).
        vacio = L.resumir_limitador([(1.0, "EVENTO hashes_saturados")], [])
        self.assertEqual((vacio["total"], sum(vacio["causas"].values()), sum(vacio["esperas_pool"].values())), (0, 0, 0))

    def test_ventana_de_arranque_de_redis_con_sus_bordes(self):
        # Arranque de Redis en t = 100.0: la ventana es [100.0, 110.0).
        lineas = [(99.999, evento_lim("conexion", "<0.25")),    # antes del start: fuera
                  (100.0, evento_lim("conexion", "<0.25")),     # borde inicial: dentro
                  (109.999, evento_lim("conexion", "<0.25")),   # dentro
                  (110.0, evento_lim("conexion", "<0.25")),     # borde final: fuera (semiabierta)
                  (200.0, evento_lim("conexion", "<0.25")),     # lejos: fuera
                  (105.0, evento_lim("permiso", "<0.25")),      # dentro
                  (110.001, evento_lim("permiso", "<0.25"))]    # fuera
        r = L.resumir_limitador(lineas, [100.0])
        self.assertEqual(r["arranque"], {"conexion": {"dentro": 2, "fuera": 3}, "permiso": {"dentro": 1, "fuera": 1}})
        self.assertEqual(r["arranques_redis"], 1)
        # Control positivo: sin ningún start conocido, todo cae fuera (y se ve en arranques_redis = 0).
        sin = L.resumir_limitador(lineas, [])
        self.assertEqual(sin["arranque"], {"conexion": {"dentro": 0, "fuera": 5}, "permiso": {"dentro": 0, "fuera": 2}})
        self.assertEqual(sin["arranques_redis"], 0)

    def test_la_ventana_solo_afecta_a_conexion_y_permiso(self):
        lineas = [(100.0, evento_lim("plazo", "<0.25")), (100.0, evento_lim("pool_agotado", "<0.25")),
                  (100.0, evento_lim("otra", "<0.25"))]
        r = L.resumir_limitador(lineas, [100.0])
        self.assertEqual(r["arranque"], {"conexion": {"dentro": 0, "fuera": 0}, "permiso": {"dentro": 0, "fuera": 0}})
        self.assertEqual(r["total"], 3)

    def test_varios_arranques_de_redis(self):
        # Dos arranques (por ejemplo una repetición y un reinicio): cada uno abre su ventana.
        lineas = [(105.0, evento_lim("conexion", "<0.25")), (505.0, evento_lim("conexion", "<0.25")),
                  (300.0, evento_lim("conexion", "<0.25"))]
        r = L.resumir_limitador(lineas, [100.0, 500.0])
        self.assertEqual(r["arranque"]["conexion"], {"dentro": 2, "fuera": 1})


class SenalesEscalonLimitador(unittest.TestCase):
    def res(self):
        # Escalón de 100 s a 200 s (ms); la ventana de senales_escalon es [99, 201] s.
        return {"principal": {"ventana_ms": [100000, 200000]}}

    def test_solo_cuenta_la_ventana_del_escalon(self):
        lineas = [(98.9, evento_lim("pool_agotado", "<0.25")),   # fuera de la ventana
                  (99.0, evento_lim("pool_agotado", "0.25-0.5")),
                  (150.0, evento_lim("conexion", "<0.25")),
                  (201.0, evento_lim("permiso", "<0.25")),
                  (201.1, evento_lim("permiso", "<0.25"))]       # fuera de la ventana
        res = self.res()
        L.senales_escalon(lineas, {"redis": [], "postgres": []}, res, [145.0])
        self.assertEqual(res["limitador"]["total"], 3)
        self.assertEqual(res["limitador"]["causas"]["pool_agotado"], 1)
        self.assertEqual(res["limitador"]["arranque"]["conexion"], {"dentro": 1, "fuera": 0})
        self.assertEqual(res["limitador"]["arranque"]["permiso"], {"dentro": 0, "fuera": 1})
        # Coherente con el total de siempre de la señal.
        self.assertEqual(res["senales"]["limitador_no_disponible"]["total"], 3)
        self.assertEqual(res["senales"]["limitador_no_disponible"]["clases"], {"ConnectionError": 3})
        # Control positivo: sin la ventana (escalón sin datos) no se inventa el resumen.
        sin = {"principal": {}}
        L.senales_escalon(lineas, {}, sin, [])
        self.assertNotIn("limitador", sin)


class SalidaLimitador(unittest.TestCase):
    def resumen(self, lineas, arranques):
        return L.resumir_limitador(lineas, arranques)

    def test_columnas_y_valores_literales(self):
        self.assertEqual(
            list(L.COLUMNAS_LIMITADOR),
            ["limitador_pool_agotado", "limitador_permiso", "limitador_plazo", "limitador_conexion",
             "limitador_otra", "limitador_sin_dato", "limitador_fuera_de_conjunto",
             "limitador_espera_anomala", "pool_espera_menos_025", "pool_espera_025_a_05", "pool_espera_mas_05", "pool_espera_sin_dato", "pool_espera_fuera_de_conjunto",
             "conexion_fuera_arranque", "conexion_dentro_arranque", "permiso_fuera_arranque",
             "permiso_dentro_arranque", "arranques_redis_vistos"])
        lineas = [(100.0, evento_lim("pool_agotado", ">0.5")), (101.0, evento_lim("pool_agotado", "<0.25")),
                  (102.0, evento_lim("conexion", "<0.25")), (150.0, evento_lim("conexion", "<0.25")),
                  (103.0, evento_lim("permiso", "<0.25")), (104.0, evento_lim("otra", "<0.25")),
                  (105.0, "EVENTO limitador_no_disponible: ConnectionError")]
        self.assertEqual(L.valores_limitador(self.resumen(lineas, [100.0])),
                         [2, 1, 0, 2, 1, 1, 0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 1, 1])
        # Control positivo: un escalón sin resumen da None en cada columna, del mismo ancho.
        self.assertEqual(L.valores_limitador(None), [None] * 18)

    def test_csv_con_las_columnas_nuevas(self):
        lineas = [(100.0, evento_lim("pool_agotado", "0.25-0.5")), (150.0, evento_lim("conexion", "<0.25"))]
        res = {"ruta": "denuncia", "escalon": "e1", "etiqueta": "x", "tasa": 10, "sin_conclusion": [],
               "limitador": self.resumen(lineas, [145.0])}
        con_resumen_ausente = {"ruta": "denuncia", "escalon": "e2", "etiqueta": "y", "tasa": 20, "sin_conclusion": []}
        with tempfile.TemporaryDirectory() as d:
            L.escribir_resultados([res, con_resumen_ausente], pathlib.Path(d))
            with open(pathlib.Path(d) / "resultados.csv", encoding="utf-8", newline="") as fichero:
                filas = list(csv.DictReader(fichero))
        self.assertEqual(filas[0]["limitador_pool_agotado"], "1")
        self.assertEqual(filas[0]["pool_espera_025_a_05"], "1")
        self.assertEqual(filas[0]["conexion_dentro_arranque"], "1")
        self.assertEqual(filas[0]["conexion_fuera_arranque"], "0")
        self.assertEqual(filas[0]["arranques_redis_vistos"], "1")
        # Control positivo: la columna de siempre sigue donde estaba y sin_conclusion sigue al final.
        self.assertEqual(filas[0]["sin_conclusion"], "")
        self.assertEqual(list(filas[0])[-1], "sin_conclusion")
        # Escalón sin resumen: celdas vacías, no ceros inventados.
        self.assertEqual(filas[1]["limitador_pool_agotado"], "")

    def test_linea_legible(self):
        lineas = [(100.0, evento_lim("pool_agotado", "0.25-0.5")), (101.0, evento_lim("pool_agotado", "<0.25")),
                  (102.0, evento_lim("conexion", "<0.25"))]
        self.assertEqual(
            L.lineas_limitador(self.resumen(lineas, [100.0])),
            [("      limitador (causa, informacion): n=3 pool_agotado=2 plazo=0 conexion=1 permiso=0 otra=0 "
              "sin_dato=0 fuera_de_conjunto=0 espera_anomala=0; espera de pool_agotado: <0.25=1 0.25-0.5=1 >0.5=0 "
              "sin_dato=0 "
              "fuera_de_conjunto=0; conexion fuera/dentro de los 10 s tras el arranque de Redis 0/1; permiso "
              "fuera/dentro 0/0; arranques de Redis vistos 1")])
        # Sin eventos: una línea que lo dice.
        self.assertEqual(L.lineas_limitador(self.resumen([], [])), ["      limitador (causa): sin eventos"])

    def test_aviso_si_hay_lineas_sin_causa_o_ajenas(self):
        lineas = [(1.0, "EVENTO limitador_no_disponible: ConnectionError"), (2.0, evento_lim("rara", "<0.25"))]
        salida = L.lineas_limitador(self.resumen(lineas, []))
        self.assertEqual(len(salida), 2)
        self.assertEqual(salida[1], "      AVISO limitador: lineas sin causa (1), causas fuera del conjunto (1), "
                                    "esperas sin dato o fuera del conjunto (1); 1 campos con valor ajeno, muestra "
                                    "[\"causa='rara'\"]: imagen distinta de la esperada o log alterado")
        # Control positivo: con todo válido no hay aviso.
        limpio = L.lineas_limitador(self.resumen([(1.0, evento_lim("plazo", "<0.25"))], []))
        self.assertEqual(len(limpio), 1)

    def test_espera_ajena_con_causa_plazo_avisa_y_no_contamina_el_pool(self):
        r = self.resumen([(1.0, evento_lim("plazo", "1.0"))], [])
        self.assertEqual((r["espera_anomala"], r["campos_ajenos"], r["valores_ajenos"]), (1, 1, ["espera='1.0'"]))
        self.assertEqual(r["esperas_pool"], {"<0.25": 0, "0.25-0.5": 0, ">0.5": 0, "sin_dato": 0,
                                             "fuera_de_conjunto": 0})
        self.assertEqual(L.valores_limitador(r)[:8], [0, 0, 1, 0, 0, 0, 0, 1])
        salida = L.lineas_limitador(r)
        self.assertEqual(len(salida), 2)
        self.assertEqual(salida[1], "      AVISO limitador: lineas sin causa (0), causas fuera del conjunto (0), "
                                    "esperas sin dato o fuera del conjunto (1); 1 campos con valor ajeno, muestra "
                                    "[\"espera='1.0'\"]: imagen distinta de la esperada o log alterado")
        # Control positivo: con espera válida, la misma causa no da columna ni aviso.
        bien = self.resumen([(1.0, evento_lim("plazo", "0.25-0.5"))], [])
        self.assertEqual(bien["espera_anomala"], 0)
        self.assertEqual(len(L.lineas_limitador(bien)), 1)

    def test_pool_agotado_sin_espera_avisa(self):
        r = self.resumen([(1.0, "EVENTO limitador_no_disponible: ConnectionError causa=pool_agotado")], [])
        self.assertEqual(r["esperas_pool"]["sin_dato"], 1)
        self.assertEqual((r["espera_anomala"], r["campos_ajenos"]), (1, 0))
        salida = L.lineas_limitador(r)
        self.assertEqual(len(salida), 2)
        self.assertEqual(salida[1], "      AVISO limitador: lineas sin causa (0), causas fuera del conjunto (0), "
                                    "esperas sin dato o fuera del conjunto (1); 0 campos con valor ajeno, muestra "
                                    "[]: imagen distinta de la esperada o log alterado")
        # Control positivo: la misma causa con su espera no avisa.
        bien = self.resumen([(1.0, evento_lim("pool_agotado", "<0.25"))], [])
        self.assertEqual((bien["esperas_pool"]["sin_dato"], bien["espera_anomala"]), (0, 0))
        self.assertEqual(len(L.lineas_limitador(bien)), 1)

    def test_total_de_valores_ajenos_mas_alla_de_la_muestra(self):
        lineas = [(float(i), evento_lim(f"c{i}", "<0.25")) for i in range(7)]
        r = self.resumen(lineas, [])
        self.assertEqual((r["campos_ajenos"], len(r["valores_ajenos"])), (7, 5))
        self.assertIn("7 campos con valor ajeno", L.lineas_limitador(r)[1])


class CausasDelLimitadorPorRepeticion(unittest.TestCase):
    """Causas por fase y total de la repetición (I13, U11), a través de
    analizar_repeticion_fases. T0 = 2026-11-22T10:10:00Z; en los tres modos la
    BASE acaba y la carga empieza en T0 + 150 = 10:12:30."""

    CEROS = "n=0 pool_agotado=0 permiso=0 plazo=0 conexion=0 otra=0 sin_dato=0 fuera_de_conjunto=0"

    @staticmethod
    def linea(hora, resto):
        return f"2026-11-22T{hora}.000000000Z ERROR canario.limitador: EVENTO limitador_no_disponible: {resto}\n"

    def log(self):
        """Dos antes de las fases, una solo en la BASE, una en la FRONTERA de la
        BASE y la carga, y una a los 160 s (carga en los tres modos)."""
        return (self.linea("10:08:00", "ConnectionError causa=plazo espera=>0.5")
                + self.linea("10:08:01", "ConnectionError causa=plazo espera=>0.5")
                + self.linea("10:11:00", "ConnectionError causa=conexion espera=<0.25")
                + self.linea("10:12:30", "ConnectionError causa=pool_agotado espera=<0.25")
                + self.linea("10:12:40", "ConnectionError")
                + "2026-11-22T10:12:41.000000000Z INFO canario.arranque: otra linea\n")

    @staticmethod
    def causas(lineas):
        return [x for x in lineas if "causas del limitador" in x]

    def test_la_frontera_sale_en_dos_fases_y_una_vez_en_el_total(self):
        # Suma de las fases: 0 + 2 + 2 + 0 = 4, con pool_agotado 2. El log tiene 5, con pool_agotado 1.
        esperadas = [
            f"   repeticion 2, causas del limitador en cal (informacion): {self.CEROS}",
            ("   repeticion 2, causas del limitador en base (informacion): n=2 pool_agotado=1 permiso=0 plazo=0 "
             "conexion=1 otra=0 sin_dato=0 fuera_de_conjunto=0"),
            ("   repeticion 2, causas del limitador en carga (informacion): n=2 pool_agotado=1 permiso=0 plazo=0 "
             "conexion=0 otra=0 sin_dato=1 fuera_de_conjunto=0"),
            f"   repeticion 2, causas del limitador en recup (informacion): {self.CEROS}",
            ("   repeticion 2, causas del limitador en total (informacion; cada linea una vez, no es la suma de las "
             "fases): n=5 pool_agotado=1 permiso=0 plazo=2 conexion=1 otra=0 sin_dato=1 fuera_de_conjunto=0; fuera de "
             "las fases 2")]
        for modo in ("l2", "l3b", "pico"):
            with self.subTest(modo):
                con, lineas = analizar_completa(modo, log=self.log())
                self.assertEqual(self.causas(lineas), esperadas)
                # Es información: los mismos veredictos que con el log sin eventos.
                sin, _ = analizar_completa(modo, log="2026-11-22T10:09:00.000000000Z INFO canario.arranque: lista\n")
                self.assertEqual((con["veredictos"], con["comun"]), (sin["veredictos"], sin["comun"]))
                if modo != "l3b":
                    # En L3b, 18 logins no cumplen el control J2: su veredicto no es PASA.
                    self.assertEqual(con["veredictos"], {modo: ("PASA", [])})

    def test_los_bordes_de_la_fase_ensanchada(self):
        # La carga del pico es [150, 180] s y se mira [149, 181]: 10:12:29 y 10:13:01 entran, un segundo más allá no.
        for hora, n in (("10:12:28", 0), ("10:12:29", 1), ("10:13:01", 1), ("10:13:02", 0)):
            with self.subTest(hora):
                _, lineas = analizar_completa("pico", log=self.linea(hora, "ConnectionError causa=otra espera=<0.25"))
                self.assertIn(f"en carga (informacion): n={n} ", self.causas(lineas)[2])
                self.assertIn(" fases): n=1 ", self.causas(lineas)[4])

    def test_sin_el_log_entero_es_sin_dato_y_nunca_0(self):
        casos = (("log incompleto", {"log": self.log(), "muertos": ["log_api"]}), ("log ausente", {"log": None}),
                 ("log sin lineas", {"log": ""}),
                 ("sin lineas con marca de tiempo; 2 sin ella", {"log": "una linea\n\notra linea\n"}))
        for motivo, opciones in casos:
            for modo in ("l2", "l3b", "pico"):
                with self.subTest(motivo, modo=modo):
                    self.assertEqual(self.causas(analizar_completa(modo, **opciones)[1]),
                                     [f"   repeticion 2, causas del limitador (informacion): sin dato ({motivo})"])
        # Control: con el log entero y ningún evento, el 0 sí es una medida.
        _, lineas = analizar_completa("pico", log="2026-11-22T10:09:00.000000000Z INFO canario.arranque: lista\n")
        self.assertEqual(len(self.causas(lineas)), 5)
        self.assertTrue(self.causas(lineas)[4].endswith(f"fases): {self.CEROS}; fuera de las fases 0"), lineas)

    def test_sin_reloj_de_fases_queda_el_total(self):
        _, lineas = analizar_completa("pico", log=self.log(), con_t0=False)
        self.assertEqual(self.causas(lineas), [
            "   repeticion 2, causas del limitador por fase (informacion): sin dato (no hay reloj de fases)",
            ("   repeticion 2, causas del limitador en total (informacion; cada linea una vez, no es la suma de las "
             "fases): n=5 pool_agotado=1 permiso=0 plazo=2 conexion=1 otra=0 sin_dato=1 fuera_de_conjunto=0; fuera de "
             "las fases sin dato")])

    def test_las_lineas_sin_marca_se_dicen(self):
        _, lineas = analizar_completa("pico", log=self.log() + "EVENTO limitador_no_disponible: ConnectionError\n")
        self.assertTrue(self.causas(lineas)[4].endswith("; fuera de las fases 2; 1 lineas del log sin marca de tiempo, "
                                                        "sin contar"), lineas)

    def test_no_se_imprime_nada_del_log(self):
        # Una causa ajena con la forma de un código de seguimiento, que el anti-fuga busca en la consola.
        codigo = "ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23-4567"
        log = self.linea("10:12:40", f"ConnectionError causa={codigo} espera=<0.25")
        _, lineas = analizar_completa("pico", log=log)
        causas = self.causas(lineas)
        self.assertIn("en total (informacion; cada linea una vez, no es la suma de las fases): n=1 pool_agotado=0 "
                      "permiso=0 plazo=0 conexion=0 otra=0 sin_dato=0 fuera_de_conjunto=1", causas[4])
        patrones = [("codigo", L.PATRON_CODIGO)]
        self.assertEqual(L.buscar_en_bytes("\n".join(causas).encode("utf-8"), {}, patrones), [])
        causas += self.causas(analizar_completa("pico")[1]) + self.causas(analizar_completa("pico", log="")[1])
        self.assertEqual(con_palabra_de_clave(causas), [])
        # Controles: el escáner sí ve el código en el log, y la regla de las palabras no es vacía.
        self.assertEqual(L.buscar_en_bytes(log.encode("utf-8"), {}, patrones), ["codigo"])
        self.assertEqual(con_palabra_de_clave(["api sha256:0000"]), ["api sha256:0000"])

    def test_tambien_en_d2(self):
        # D2 es un L2 sin la sonda del login de B: las causas salen igual.
        _, lineas = analizar_completa("l2", log=self.log(), d2=True)
        self.assertIn("   sonda del login de B: no aplica (D2)", lineas)
        self.assertEqual(len(self.causas(lineas)), 5)
        self.assertIn(" fases): n=5 pool_agotado=1 ", self.causas(lineas)[4])

    def test_solo_en_los_tres_modos_del_brazo(self):
        self.assertEqual(self.causas(analizar_completa("l7", filas=[], log=self.log())[1]), [])
        # Control: el pico, con los mismos datos, sí las publica.
        self.assertEqual(len(self.causas(analizar_completa("pico", filas=[], log=self.log())[1])), 5)


class DeFicheroAResumen(unittest.TestCase):
    """Punta a punta: una línea con la forma que deja Registro
    (docker compose logs -f -t --no-color --no-log-prefix) pasa por leer_log
    y senales_escalon."""

    def test_linea_real_del_log(self):
        # 2026-11-23T20:00:00Z = 1795464000 (comprobado con date -u -d); formato del mensaje:
        # "%(levelname)s %(name)s: %(message)s" (app/principal.py:40), logger canario.limitador.
        contenido = (
            "2026-11-23T20:00:00.123456789Z ERROR canario.limitador: EVENTO limitador_no_disponible: "
            "ConnectionError causa=pool_agotado espera=0.25-0.5\n"
            "2026-11-23T20:00:03.000000000Z ERROR canario.limitador: EVENTO limitador_no_disponible: "
            "ConnectionError causa=conexion espera=<0.25\n"
            "2026-11-23T20:00:05.000000000Z ERROR canario.limitador: EVENTO limitador_no_disponible: "
            "ConnectionError causa=conexion espera=<0.25\n"
            "2026-11-23T20:00:06.000000000Z INFO canario.arranque: otra linea\n"
            "linea sin marca de tiempo\n")
        with tempfile.TemporaryDirectory() as d:
            ruta = pathlib.Path(d) / "log_denuncia_api.txt"
            ruta.write_text(contenido, encoding="utf-8", newline="\n")
            lineas = L.leer_log(ruta)
        # La línea sin marca se descarta; las otras cuatro dan (epoch, mensaje).
        self.assertEqual(len(lineas), 4)
        self.assertAlmostEqual(lineas[0][0], 1795464000.123457, places=5)
        self.assertEqual(lineas[1][0], 1795464003.0)
        self.assertEqual(lineas[2][0], 1795464005.0)
        self.assertEqual(lineas[0][1], "ERROR canario.limitador: EVENTO limitador_no_disponible: ConnectionError "
                                       "causa=pool_agotado espera=0.25-0.5")
        res = {"principal": {"ventana_ms": [1795463990000, 1795464010000]}}
        # Redis arrancó en 1795463995.0: la ventana es [1795463995, 1795464005).
        L.senales_escalon(lineas, {"redis": [], "postgres": []}, res, [1795463995.0])
        lim = res["limitador"]
        self.assertEqual(lim["total"], 3)
        self.assertEqual((lim["causas"]["pool_agotado"], lim["causas"]["conexion"]), (1, 2))
        self.assertEqual(lim["esperas_pool"]["0.25-0.5"], 1)
        self.assertEqual(lim["arranque"]["conexion"], {"dentro": 1, "fuera": 1})
        self.assertEqual((lim["espera_anomala"], lim["campos_ajenos"]), (0, 0))
        self.assertEqual(res["senales"]["limitador_no_disponible"]["total"], 3)
        # Control positivo: una línea antigua (sin causa) sigue contando en SENALES y sale como anomalía.
        antigua = [(1795464000.0, "ERROR canario.limitador: EVENTO limitador_no_disponible: ConnectionError"),
                   (1795464001.0, ("ERROR canario.limitador: EVENTO limitador_no_disponible: ConnectionError "
                                   "causa=plazo espera=<0.25 basura"))]
        res2 = {"principal": {"ventana_ms": [1795463990000, 1795464010000]}}
        L.senales_escalon(antigua, {}, res2, [])
        self.assertEqual(res2["senales"]["limitador_no_disponible"]["total"], 2)
        self.assertEqual(res2["senales"]["limitador_no_disponible"]["clases"], {"ConnectionError": 2})
        self.assertEqual((res2["limitador"]["causas"]["sin_dato"], res2["limitador"]["espera_anomala"]), (1, 2))


class ArranquesDeRedisYSenalesPorFase(unittest.TestCase):
    """Condición 4 de QA: senales_por_fase (L2 y L3) llama a senales_escalon
    con la firma de cuatro argumentos y le pasa los arranques de Redis de la
    repetición, sacados de ej.eventos desde t_ini."""

    def falso_ej(self, eventos):
        return types.SimpleNamespace(eventos=types.SimpleNamespace(copia=lambda: list(eventos)))

    def test_arranques_redis_desde_filtra_por_tiempo_clase_servicio_y_accion(self):
        eventos = [
            {"t": 100.0, "clase": "canario", "servicio": "redis", "accion": "start"},     # entra
            {"t": 50.0, "clase": "canario", "servicio": "redis", "accion": "start"},      # antes de t_ini
            {"t": 120.0, "clase": "canario", "servicio": "redis", "accion": "die"},       # otra acción
            {"t": 130.0, "clase": "canario", "servicio": "postgres", "accion": "start"},  # otro servicio
            {"t": 140.0, "clase": "k6", "servicio": "redis", "accion": "start"},          # otra clase
            {"t": 90.0, "clase": "canario", "servicio": "redis", "accion": "start"}]      # borde: t == t_ini entra
        self.assertEqual(L.arranques_redis_desde(self.falso_ej(eventos), 90.0), [100.0, 90.0])
        # Control positivo: sin eventos del tipo pedido la lista es vacía (no inventa).
        self.assertEqual(L.arranques_redis_desde(self.falso_ej(eventos[1:5]), 90.0), [])

    def test_senales_por_fase_pasa_los_arranques_y_no_da_typeerror(self):
        # 2026-11-23T20:00:00Z = 1795464000. Fase de 0 a 10 s: ventana [t0-1, t0+11].
        contenido = ("2026-11-23T20:00:02.000000000Z ERROR canario.limitador: EVENTO limitador_no_disponible: "
                     "ConnectionError causa=conexion espera=<0.25\n")
        with tempfile.TemporaryDirectory() as d:
            (pathlib.Path(d) / "log_api.txt").write_text(contenido, encoding="utf-8", newline="\n")
            fases = [{"nombre": "carga", "desde_s": 0, "hasta_s": 10}]
            con = L.senales_por_fase(pathlib.Path(d), fases, 1795464000.0, [1795464001.0])
            sin = L.senales_por_fase(pathlib.Path(d), fases, 1795464000.0, [])
        self.assertEqual(con["carga"]["limitador"]["arranque"]["conexion"], {"dentro": 1, "fuera": 0})
        self.assertEqual(con["carga"]["limitador"]["arranques_redis"], 1)
        self.assertEqual(con["carga"]["senales"]["limitador_no_disponible"]["total"], 1)
        # Control positivo: sin arranques conocidos la misma línea cae fuera.
        self.assertEqual(sin["carga"]["limitador"]["arranque"]["conexion"], {"dentro": 0, "fuera": 1})
        self.assertEqual(sin["carga"]["limitador"]["arranques_redis"], 0)


# ---------------------------------------------------------------------------
# L5, L6 y L7 (plan v3.2, 25/11/2026, con D-8). Cada prueba lleva el ID del plan.
# Todos los valores esperados son literales escritos aquí, no salen del código
# que se prueba; cada negativa lleva su control positivo en la misma prueba.
# ---------------------------------------------------------------------------
import builtins
import inspect
import ipaddress
import math
import os

DIR_ESTRES = pathlib.Path(__file__).resolve().parent
# 00:00 UTC de un día cualquiera, múltiplo de 3600 y de 86400 (1795392000 / 86400 = 20780).
HORA_EXACTA = 1795392000.0


def peticion_l5(estado, ra=None, inicio=HORA_EXACTA + 100.0, cuerpo=""):
    return {"estado": estado, "retry_after": ra, "inicio": inicio, "fin": inicio + 0.1, "cuerpo": cuerpo}


def serie_l5(ultima_estado=429, ultima_ra="1800", primeras=None, base=HORA_EXACTA + 100.0):
    estados = primeras if primeras is not None else [201] * 10
    resultados = [peticion_l5(e, inicio=base + i) for i, e in enumerate(estados)]
    resultados.append(peticion_l5(ultima_estado, ultima_ra, inicio=base + len(estados)))
    return resultados


class L5IpCompartida(unittest.TestCase):
    def test_u_l5_1_429_con_retry_after_valido_pasa(self):
        for ra in ("1800", "1", "3600"):
            v, texto = L.evaluar_l5(serie_l5(ultima_ra=ra))
            self.assertEqual(v, "PASA", ra)
        self.assertIn("coste asumido, threat-model §8 l.706", texto)

    def test_u_l5_2_retry_after_no_valido_falla(self):
        # Control positivo en la misma prueba: "1800" pasa.
        self.assertEqual(L.evaluar_l5(serie_l5(ultima_ra="1800"))[0], "PASA")
        for ra in ("0", "3601", "abc", None, "+5", " 5", "²"):
            self.assertEqual(L.evaluar_l5(serie_l5(ultima_ra=ra))[0], "FALLA", repr(ra))
        # Y una 11.a que no es 429 tambien es FALLA.
        self.assertEqual(L.evaluar_l5(serie_l5(ultima_estado=201, ultima_ra=None))[0], "FALLA")

    def test_u_l5_3_controles_y_ventana_dan_sin_conclusion(self):
        self.assertEqual(L.evaluar_l5(serie_l5(primeras=[201] * 9 + [422]))[0], "SIN CONCLUSION")
        self.assertEqual(L.evaluar_l5(serie_l5(ultima_estado=503, ultima_ra="5"))[0], "SIN CONCLUSION")
        self.assertEqual(L.evaluar_l5(serie_l5(ultima_estado=0, ultima_ra=None))[0], "SIN CONCLUSION")
        # Cruce de hora: la 1.a empieza en 3599,5 s de la hora y la 11.a acaba en 3600,5.
        cruza = serie_l5(base=HORA_EXACTA + 3599.5 - 10)
        cruza[0]["inicio"] = HORA_EXACTA + 3599.5
        cruza[-1]["inicio"], cruza[-1]["fin"] = HORA_EXACTA + 3600.4, HORA_EXACTA + 3600.5
        self.assertEqual(L.evaluar_l5(cruza)[0], "SIN CONCLUSION")
        # Control: la misma serie dentro de la hora pasa.
        self.assertEqual(L.evaluar_l5(serie_l5())[0], "PASA")

    def test_u_l5_4_el_cliente_trae_el_retry_after_sin_comillas_dobles(self):
        self.assertNotIn('"', L.CODIGO_CLIENTE)
        self.assertIn("getheader('Retry-After')", L.CODIGO_CLIENTE)
        import ast
        ast.parse(L.CODIGO_CLIENTE)

    def test_u_l5_5_evaluar_l5_no_imprime_ni_escribe_el_cuerpo(self):
        self.assertEqual(list(inspect.signature(L.evaluar_l5).parameters), ["resultados"])
        centinela = "CENTINELA-L5-ABCD-EFGH"
        resultados = serie_l5()
        for r in resultados[:10]:
            r["cuerpo"] = centinela
        salida, errores = io.StringIO(), io.StringIO()
        anterior = os.getcwd()
        with tempfile.TemporaryDirectory() as d:
            os.chdir(d)
            try:
                with contextlib.redirect_stdout(salida), contextlib.redirect_stderr(errores), \
                        mock.patch("builtins.open", side_effect=AssertionError("open")) as abrir, \
                        mock.patch.object(pathlib.Path, "write_text", side_effect=AssertionError("write_text")) as wt, \
                        mock.patch.object(pathlib.Path, "write_bytes", side_effect=AssertionError("write_bytes")) as wb:
                    v, texto = L.evaluar_l5(resultados)
                    abrir.assert_not_called()
                    wt.assert_not_called()
                    wb.assert_not_called()
                    # Controles positivos de la prueba, con los mismos parches activos.
                    print(centinela + "-CONTROL")
                    # open lanza el AssertionError del parche antes de devolver el
                    # fichero, así que el with no llega a entrar.
                    with self.assertRaises(AssertionError), builtins.open("x", "w"):
                        pass
                listado = os.listdir(d)
            finally:
                os.chdir(anterior)
        self.assertEqual(v, "PASA")
        self.assertNotIn(centinela, texto)
        self.assertEqual(listado, [])
        capturado = salida.getvalue() + errores.getvalue()
        self.assertIn(centinela + "-CONTROL", capturado)
        self.assertEqual(capturado.replace(centinela + "-CONTROL", ""), "\n")

    def test_l5_sin_cuerpos_quita_solo_el_cuerpo(self):
        limpios = L.sin_cuerpos([{"estado": 201, "cuerpo": "AAAA", "inicio": 1.0, "fin": 2.0, "retry_after": None}])
        self.assertEqual(limpios, [{"estado": 201, "inicio": 1.0, "fin": 2.0, "retry_after": None}])


class IpsDeL6(unittest.TestCase):
    def test_u_ip_1_vectores_literales_de_ip_relleno(self):
        self.assertEqual(L.ip_relleno(0, 1), "100.64.0.1")
        self.assertEqual(L.ip_relleno(253, 1), "100.64.0.254")
        self.assertEqual(L.ip_relleno(254, 1), "100.64.1.1")
        self.assertEqual(L.ip_relleno(0, 2), "100.79.97.3")
        for i, rep in ((-1, 1), (1000000, 1), (0, 0), (999999, 5)):
            with self.assertRaises(ValueError, msg=(i, rep)):
                L.ip_relleno(i, rep)

    def test_u_ip_2_los_mismos_vectores_estan_en_l3_js(self):
        js = (DIR_ESTRES / "l3.js").read_text(encoding="utf-8")
        for par in ("[0, 1, '100.64.0.1']", "[253, 1, '100.64.0.254']", "[254, 1, '100.64.1.1']",
                    "[0, 2, '100.79.97.3']"):
            self.assertIn(par, js)
        self.assertIn("console.error('CONTROL_IP');", js)

    def test_u_ip_3_una_ip_muestra_que_no_coincide_es_fallo(self):
        bueno = 'msg="IP_MUESTRA i=0 ip=100.64.0.1" source=console\nmsg="IP_MUESTRA i=10000 ip=100.64.39.95" x\n'
        self.assertEqual(L.comprobar_ip_muestras(bueno, 1), [])
        malo = bueno.replace("100.64.39.95", "100.64.39.96")
        self.assertEqual(len(L.comprobar_ip_muestras(malo, 1)), 1)
        # Sin ninguna muestra no se comprueba nada, y CONTROL_IP tambien es fallo.
        self.assertEqual(len(L.comprobar_ip_muestras("", 1)), 1)
        self.assertEqual(len(L.comprobar_ip_muestras("CONTROL_IP\n" + bueno, 1)), 1)

    def cuerpo_de(self, js, nombre):
        inicio = js.index(f"export function {nombre}(")
        fin = js.index("\n}\n", inicio)
        return js[inicio:fin]

    def test_u_ip_4_el_relleno_indexa_con_iteration_in_test(self):
        js = (DIR_ESTRES / "l3.js").read_text(encoding="utf-8")
        cuerpo = self.cuerpo_de(js, "denuncia_relleno")
        self.assertIn("exec.scenario.iterationInTest", cuerpo)
        self.assertNotIn("__ITER", cuerpo)
        self.assertNotIn("iterationInScenario", cuerpo)

    def test_u_ip_5_la_ip_del_legitimo_esta_fuera_de_todo_lo_reservado(self):
        plan = L.plan_ips("l6", 1)
        ip = plan[1]["legitimo_l6"]
        self.assertEqual(ip, ["198.18.0.1"])
        self.assertNotIn(ipaddress.ip_address(ip[0]), ipaddress.ip_network("100.64.0.0/10"))
        self.assertNotIn(ip[0], ("198.19.255.254", "198.19.255.253", "198.19.255.252"))
        self.assertNotIn(ip[0], plan[1]["strict_falsas"])
        self.assertEqual(L.solapes_de_bloques({("global", "strict_falsas"): (130045 - 70, 70), (1, "legitimo_l6"): (0, 1)}),
                         [])
        # Control: el índice 130044, que pareceria libre, si se solapa con strict_falsas.
        self.assertNotEqual(L.solapes_de_bloques({("global", "strict_falsas"): (130045 - 70, 70),
                                                  (1, "x"): (130044, 1)}), [])


class ConciliarOom(unittest.TestCase):
    def grupo(self, intervalos_503, intervalos_0, marcas, tolerancia=2.0):
        return L.conciliar_oom(intervalos_503, intervalos_0, [marcas], tolerancia)["grupos"][0]

    def test_u_l6_1_linea_con_503(self):
        g = self.grupo([(100.0, 100.5)], [], [100.2])
        self.assertEqual((g["con_503"], g["con_0"], g["sin_pareja"]), ([(100.2, (100.0, 100.5))], [], []))

    def test_u_l6_2_linea_con_estado_0_1050(self):
        g = self.grupo([], [(99.0, 100.1, "1050")], [100.2])
        self.assertEqual((g["con_503"], g["con_0"], g["sin_pareja"]), ([], [(100.2, (99.0, 100.1, "1050"))], []))

    def test_u_l6_3_estado_0_fuera_de_e0_no_empareja(self):
        g = self.grupo([], [(99.0, 100.1, "1211")], [100.2])
        self.assertEqual(g["sin_pareja"], [100.2])
        # En C1 eso es FALLA; control: con 1050 no lo es.
        c = L.conciliacion_l6([100.2], 1000.0, 1010.0, None, None, ([], [(99.0, 100.1, "1211")]), None)
        self.assertEqual(len(c["falla"]), 1)
        c = L.conciliacion_l6([100.2], 1000.0, 1010.0, None, None, ([], [(99.0, 100.1, "1050")]), None)
        self.assertEqual(c["falla"], [])

    def test_u_l6_4_uno_a_uno(self):
        g = self.grupo([], [(99.0, 100.5, "1050")], [100.2, 100.3])
        self.assertEqual((len(g["con_0"]), len(g["sin_pareja"])), (1, 1))

    def test_u_l6_5_regresion_de_los_recuentos_de_conciliar_503(self):
        def recuentos(intervalos, marcas):
            r = L.conciliar_oom(intervalos, [], [marcas])
            g = r["grupos"][0]
            return len(g["con_503"]), r["intervalos_sin_usar"], len(g["sin_pareja"])
        self.assertEqual(recuentos([(100.0, 100.5), (200.0, 200.4)], [100.2, 200.2]), (2, 0, 0))
        self.assertEqual(recuentos([(100.0, 100.5), (200.0, 200.4)], [100.2, 150.0]), (1, 1, 1))
        self.assertEqual(recuentos([(100.0, 100.5), (100.1, 100.6)], [100.3]), (1, 1, 0))
        self.assertEqual(recuentos([(100.0, 100.5)], [102.4])[0], 1)
        self.assertEqual(recuentos([(100.0, 100.5)], [103.1])[0], 0)

    def test_u_oom_a_maximo_frente_a_voraz_por_inicio(self):
        g = self.grupo([(0, 10), (1, 3)], [], [2, 8])
        self.assertEqual(sorted(g["con_503"]), [(2, (1, 3)), (8, (0, 10))])
        self.assertEqual(g["sin_pareja"], [])
        self.assertEqual(L.conciliar_503([(0, 10), (1, 3)], [2, 8])["emparejados"], 1)

    def test_u_oom_b_maximo_con_tolerancia(self):
        g = self.grupo([(0, 10), (1, 2)], [], [1.5, 5])
        self.assertEqual(sorted(g["con_503"]), [(1.5, (1, 2)), (5, (0, 10))])
        self.assertEqual(g["sin_pareja"], [])
        self.assertEqual(L.conciliar_503([(0, 10), (1, 2)], [1.5, 5])["emparejados"], 1)

    def test_u_oom_c_un_solo_paso_sobre_503_y_estados_0(self):
        g = self.grupo([(0, 10)], [(0, 3, "1050")], [2, 8])
        self.assertEqual([t for t, _ in g["con_0"]], [2])
        self.assertEqual([t for t, _ in g["con_503"]], [8])
        self.assertEqual(g["sin_pareja"], [])

    def test_u_oom_d_prioridad_de_c1_y_grupos_fuera_de_orden(self):
        r = L.conciliar_oom([(0, 10)], [], [[9.0], [9.5]])["grupos"]
        self.assertEqual(([t for t, _ in r[0]["con_503"]], r[0]["sin_pareja"]), ([9.0], []))
        self.assertEqual(r[1]["sin_pareja"], [9.5])
        with self.assertRaises(ValueError):
            L.conciliar_oom([(0, 10)], [], [[9.5], [9.0]])


class ConciliacionL6(unittest.TestCase):
    def test_u_l6_6_ventana_excluida_y_c3(self):
        lineas = [997.9, 998.0, 1001.9, 1002.1]
        c = L.conciliacion_l6(lineas, 1000.0, 1003.0, None, None, ([], []), None)
        self.assertEqual(len(c["falla"]), 1)
        self.assertIn("997.900", c["falla"][0])
        c = L.conciliacion_l6(lineas[1:], 1000.0, 1003.0, None, None, ([], []), None)
        self.assertEqual((c["falla"], c["sin_conclusion"]), ([], []))
        self.assertEqual((c["n"]["C2"], c["c3"]), (3, 2))
        self.assertIn("C2 3 (", c["texto"])
        self.assertIn("C3 2;", c["texto"])

    def test_u_l6_7_c4b_y_c4c(self):
        c = L.conciliacion_l6([1004.9], 1000.0, 1003.0, None, None, ([], []), None)
        self.assertEqual((c["falla"], c["sin_conclusion"], c["n"]["C4b"]), ([], [], 1))
        c = L.conciliacion_l6([1005.1], 1000.0, 1003.0, None, None, ([], []), None)
        self.assertEqual((c["falla"], len(c["sin_conclusion"])), ([], 1))

    def test_u_l6_8_c5_sin_pareja_es_falla(self):
        c = L.conciliacion_l6([2050.0], 1000.0, 1003.0, 2000.0, 2100.0, ([], []), ([], []))
        self.assertEqual(len(c["falla"]), 1)
        # Control: con su 503 en la fase 2, no.
        c = L.conciliacion_l6([2050.0], 1000.0, 1003.0, 2000.0, 2100.0, ([], []), ([(2049.9, 2050.1)], []))
        self.assertEqual(c["falla"], [])

    def test_u_l6_9_cota_de_30_s_y_cota_por_f1(self):
        t_rp = 1000.0
        c = L.conciliacion_l6([1029.9], t_rp, 1045.0, None, None, ([], []), None)
        self.assertEqual((c["falla"], c["sin_conclusion"], c["n"]["C2"]), ([], [], 1))
        self.assertIn("F1 - T_RP = 45.0", c["texto"])
        c = L.conciliacion_l6([1030.1], t_rp, 1045.0, None, None, ([], []), None)
        self.assertEqual((c["falla"], len(c["sin_conclusion"])), ([], 1))
        c = L.conciliacion_l6([1030.1], t_rp, 1045.0, None, None, ([(1030.0, 1030.2)], []), None)
        self.assertEqual((c["falla"], c["sin_conclusion"]), ([], []))
        # Cota por F1 = 1010.
        c = L.conciliacion_l6([1009.9], t_rp, 1010.0, None, None, ([], []), None)
        self.assertEqual((c["sin_conclusion"], c["n"]["C2"]), ([], 1))
        c = L.conciliacion_l6([1011.9], t_rp, 1010.0, None, None, ([], []), None)
        self.assertEqual((c["sin_conclusion"], c["n"]["C4b"]), ([], 1))
        c = L.conciliacion_l6([1012.1], t_rp, 1010.0, None, None, ([], []), None)
        self.assertEqual(len(c["sin_conclusion"]), 1)


class HumoDeL6(unittest.TestCase):
    def test_u_humo_1_regla_de_los_15_s(self):
        self.assertIsNone(L.regla_cota_humo(1000.0, 1015.0, 1020.0)[0])
        motivo, _ = L.regla_cota_humo(1000.0, 1015.1, 1020.0)
        self.assertIn("revisar la cota de 30 s antes de congelar", motivo)
        motivo, info = L.regla_cota_humo(1000.0, 1010.0, 1040.0)
        self.assertIsNone(motivo)
        self.assertIn("F1 - T_RP = 40.0", info)
        # Modo B': la cifra llega del Trend de resumen.json (D-8), ya calculada.
        for maximo_ms, para in ((1015000, False), (1015100, True)):
            resumen = {"metrics": {"fin_relleno_ms": {"values": {"max": maximo_ms}}}}
            motivo, _ = L.regla_cota_humo(1000.0, L.maximo_trend(resumen, "fin_relleno_ms") / 1000, 1040.0)
            self.assertEqual(motivo is not None, para, maximo_ms)

    def test_d8_trend_fin_relleno_en_l3_js_justo_tras_el_post(self):
        js = (DIR_ESTRES / "l3.js").read_text(encoding="utf-8")
        self.assertIn("const finRelleno = new Trend('fin_relleno_ms');", js)
        self.assertNotIn("Gauge", js)
        inicio = js.index("export function denuncia_relleno(")
        cuerpo = js[inicio:js.index("\n}\n", inicio)]
        post = cuerpo.index("http.post(")
        fin_post = cuerpo.index("});", post)
        anade = cuerpo.index("finRelleno.add(Date.now()")
        self.assertLess(fin_post, anade)
        # Nada entre la vuelta del post y el add.
        self.assertEqual(cuerpo[fin_post + 3:anade].strip(), "")

    def test_d8_comparacion_del_trend_con_el_csv(self):
        self.assertEqual(L.comparar_trend_fin(None, 1795546367123)[0], "PARADA")
        csv_ms = 1795546367123
        # R2: vale con |Trend - CSV| <= 1000 ms en los dos sentidos; se publica con signo.
        for diferencia, vale, texto_signo in ((0, True, "+0 ms"), (-1000, True, "-1000 ms"), (1000, True, "+1000 ms"),
                                              (1001, False, "+1001 ms"), (-1001, False, "-1001 ms")):
            accion, valido, texto = L.comparar_trend_fin(float(csv_ms + diferencia), csv_ms)
            self.assertEqual((accion, valido), (None, vale), diferencia)
            self.assertIn(texto_signo, texto)
            self.assertEqual("NO VALE" in texto, not vale, diferencia)
        self.assertIsNone(L.maximo_trend({"metrics": {}}, "fin_relleno_ms"))
        self.assertEqual(L.maximo_trend({"metrics": {"fin_relleno_ms": {"values": {"max": 5.0}}}}, "fin_relleno_ms"), 5.0)

    def test_u_d4_1_sin_csv_ni_resumen(self):
        accion, texto = L.instrumento_fase1(False, False, humo=False)
        self.assertEqual(accion, "SIN CONCLUSION")
        self.assertIn("fallo del instrumento", texto)
        self.assertEqual(L.instrumento_fase1(False, False, humo=True)[0], "PARADA")
        # Control positivo: plan B con resumen.json y sin k6.csv es evaluable.
        self.assertIsNone(L.instrumento_fase1(False, True, humo=False, plan_b=True)[0])
        self.assertIsNone(L.instrumento_fase1(True, True, humo=False)[0])

    def test_h_gs_es_informacion(self):
        self.assertIn("CORTA", L.hipotesis_hgs(2, 0))
        self.assertIn("RESPETA", L.hipotesis_hgs(0, 3))
        self.assertIn("sin cerrar", L.hipotesis_hgs(0, 0))

    def test_extrapolacion_de_la_memoria_de_k6(self):
        mib = 1048576
        valor, motivo = L.extrapolar_memoria_k6(100 * mib, 1000, 200 * mib, 11000, 200 * mib)
        self.assertIsNone(motivo)
        # Pendiente de 100 MiB por 10 000 peticiones: 200 MiB + 664 000 x 10 240 bytes.
        self.assertAlmostEqual(valor, 200 * mib + 664000 * 10485.76, places=3)
        self.assertIsNotNone(L.extrapolar_memoria_k6(100 * mib, 1000, 200 * mib, 5999, 200 * mib)[1])
        self.assertEqual(L.extrapolar_memoria_k6(300 * mib, 1000, 200 * mib, 11000, 300 * mib), (300 * mib, None))

    def test_override_de_redis_cambia_solo_maxmemory(self):
        original = ["redis-server", "--save", "", "--maxmemory", "64mb", "--maxmemory-policy", "noeviction"]
        self.assertEqual(L.comando_con_maxmemory(original, "4mb"),
                         ["redis-server", "--save", "", "--maxmemory", "4mb", "--maxmemory-policy", "noeviction"])
        with self.assertRaises(L.Parada):
            L.comando_con_maxmemory(["redis-server"], "4mb")
        with self.assertRaises(L.Parada):
            L.comando_con_maxmemory(original + ["--maxmemory", "1mb"], "4mb")
        self.assertEqual(L.yaml_comando_servicio("redis", ["a", ""]), 'services:\n  redis:\n    command:\n      - "a"\n'
                                                                       '      - ""\n')


def datos_l6(**cambios):
    """Una L6 que PASA con H5 CONFIRMADA: inicio del relleno en 0 (T0 en -60),
    primera OOM a 2700, 503 del legítimo a 2750 (fase 1) y 3600 (fase 2), y 30
    respuestas 404 desde 3602 (R = 3602). B2: la racha empieza 2 s después
    del 503 de 3600 (2 <= 4,0, anclada); con el 3610 de antes, 10 s de hueco,
    R quedaba sin anclar."""
    legitimo = [{"t": -60.0 + 2 * i, "estado": 404, "ra": None, "fase": 1} for i in range(30)]
    legitimo.append({"t": 2750.0, "estado": 503, "ra": "5", "fase": 1})
    legitimo.append({"t": 3600.0, "estado": 503, "ra": "5", "fase": 2})
    legitimo += [{"t": 3602.0 + 2 * i, "estado": 404, "ra": None, "fase": 2} for i in range(30)]
    salud = [{"t": -60.0 + i, "estado": 200, "fase": 1} for i in range(60)] + [{"t": 3100.0, "estado": 200, "fase": 2}]
    d = {"inicio_relleno": 0.0, "t0": -60.0, "t_rp": 2800.0, "i2": 3000.0, "fin_vigilancia": 4290.0,
         "lineas_oom": [2700.0], "conciliacion": {"falla": [], "sin_conclusion": []}, "legitimo": legitimo,
         "salud": salud, "hueco_s": 25.0, "n500": 0, "relleno": {"n422": 1000, "n": 1000}, "plan_b": None,
         "validez": [], "muertes": []}
    d.update(cambios)
    return d


def legitimo_con(*extra, base=30, desde=None):
    """BASE de `base` respuestas 404 y las respuestas extra (t, estado, ra, fase)."""
    respuestas = [{"t": -60.0 + 2 * i, "estado": 404, "ra": None, "fase": 1} for i in range(base)]
    respuestas += [{"t": t, "estado": e, "ra": ra, "fase": f} for t, e, ra, f in extra]
    if desde is not None:
        respuestas += [{"t": desde + 2 * i, "estado": 404, "ra": None, "fase": 2} for i in range(30)]
    return respuestas


def veredicto(d, globales=()):
    ev = L.evaluar_l6(d)
    return L.veredicto_l6(ev, globales), ev


class EvaluarL6(unittest.TestCase):
    def test_u_l6_10_pasa_y_confirmada(self):
        (v, motivos), ev = veredicto(datos_l6())
        self.assertEqual((v, motivos), ("PASA", []))
        self.assertEqual(ev["h5"][0], "CONFIRMADA")

    def test_u_l6_11_el_503_cuenta_en_cualquiera_de_las_dos_fases(self):
        solo_f2 = legitimo_con((3600.0, 503, "5", 2), desde=3610.0)
        self.assertEqual(veredicto(datos_l6(legitimo=solo_f2))[0][0], "PASA")
        en_c2 = legitimo_con((2801.0, 503, "5", 1), desde=3610.0)
        self.assertEqual(veredicto(datos_l6(legitimo=en_c2))[0][0], "PASA")

    def test_u_l6_12_un_retry_after_4_es_falla_en_cualquier_fase(self):
        self.assertEqual(veredicto(datos_l6(legitimo=legitimo_con((3600.0, 503, "4", 2), desde=3610.0)))[0][0], "FALLA")
        self.assertEqual(veredicto(datos_l6(legitimo=legitimo_con((2750.0, 503, "4", 1), desde=3610.0)))[0][0], "FALLA")
        # Control: con "5", PASA.
        self.assertEqual(veredicto(datos_l6(legitimo=legitimo_con((2750.0, 503, "5", 1), desde=3610.0)))[0][0], "PASA")

    def test_u_l6_13_503_sin_linea_oom_es_sin_conclusion(self):
        (v, motivos), _ = veredicto(datos_l6(lineas_oom=[]))
        self.assertEqual(v, "SIN CONCLUSION")
        self.assertIn("Q3", motivos[0])

    def test_u_l6_14_un_500_o_un_retry_after_mal_es_falla(self):
        self.assertEqual(veredicto(datos_l6(n500=1))[0][0], "FALLA")
        # Con su fila presente: "5 " y "ausente" (sin cabecera) son FALLA.
        for ra in ("5 ", "ausente"):
            self.assertEqual(veredicto(datos_l6(legitimo=legitimo_con((2750.0, 503, ra, 1), desde=3610.0)))[0][0],
                             "FALLA", repr(ra))
        # R1: sin la fila de retry_after_503_s (ra None) es el instrumento: SIN CONCLUSION, nunca FALLA.
        (v, motivos), _ = veredicto(datos_l6(legitimo=legitimo_con((2750.0, 503, None, 1), desde=3610.0)))
        self.assertEqual(v, "SIN CONCLUSION")
        self.assertIn("instrumento del Retry-After", motivos[0])
        # Control positivo: con "5" y su fila, PASA.
        self.assertEqual(veredicto(datos_l6(legitimo=legitimo_con((2750.0, 503, "5", 1), desde=3610.0)))[0][0], "PASA")

    def test_u_l6_15_mas_de_120_s_entre_la_oom_y_el_503_es_informacion(self):
        (v, _), ev = veredicto(datos_l6(legitimo=legitimo_con((2850.0, 503, "5", 1), desde=3610.0)))
        self.assertEqual(v, "PASA")
        self.assertEqual(len(ev["info"]), 1)
        self.assertIn("150 s", ev["info"][0])
        # Control: a 50 s no hay linea.
        self.assertEqual(veredicto(datos_l6())[1]["info"], [])

    def test_u_l6_16_control_del_99_por_ciento_de_422(self):
        self.assertEqual(veredicto(datos_l6(relleno={"n422": 989, "n": 1000}))[0][0], "SIN CONCLUSION")
        self.assertEqual(veredicto(datos_l6(relleno={"n422": 990, "n": 1000}))[0][0], "PASA")

    def test_u_l6_17_no_se_lleno_impide_el_ok(self):
        d = datos_l6(lineas_oom=[], t_rp=None, i2=None, legitimo=legitimo_con(desde=100.0))
        (v, _), ev = veredicto(d)
        self.assertEqual(v, "NO SE LLENO (H5 refutada)")
        self.assertEqual(ev["h5"][0], "REFUTADA")
        lineas = []
        with mock.patch.object(L, "p", lineas.append), mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False}):
            # P-L6: emitir_l6 recibe la lista de repeticiones.
            L.emitir_l6([{"ev": ev}], [], False)
            self.assertTrue(L.estado["falla"] or L.estado["sin_conclusion"])
        self.assertTrue(any("NO SE LLENO" in x for x in lineas))

    def test_u_l6_18_la_base_es_el_control_positivo(self):
        con_503 = legitimo_con((2750.0, 503, "5", 1), desde=3610.0)
        con_503[5] = {"t": -50.0, "estado": 503, "ra": "5", "fase": 1}
        self.assertEqual(veredicto(datos_l6(legitimo=con_503))[0][0], "SIN CONCLUSION")
        corta = legitimo_con((2750.0, 503, "5", 1), base=24, desde=3610.0)
        self.assertEqual(veredicto(datos_l6(legitimo=corta))[0][0], "SIN CONCLUSION")
        # Control: 25 respuestas bastan.
        justa = legitimo_con((2750.0, 503, "5", 1), base=25, desde=3610.0)
        self.assertEqual(veredicto(datos_l6(legitimo=justa))[0][0], "PASA")

    def test_u_l6_19_h5_por_r_y_por_el_llenado(self):
        # R = 3597 < 3598, anclada al 503 de 3595 (2 s antes, B2): SIN CONCLUSION por "R < 3598".
        menor = legitimo_con((2750.0, 503, "5", 1), (3595.0, 503, "5", 2), desde=3597.0)
        h5 = veredicto(datos_l6(legitimo=menor))[1]["h5"]
        self.assertEqual(h5[0], "SIN CONCLUSION")
        self.assertIn("menos de 3598 s", h5[1])
        # Sin el 503 de 3595, el anterior a la racha es el de 2750: sin ancla, no "R < 3598".
        sin_ancla = veredicto(datos_l6(legitimo=legitimo_con((2750.0, 503, "5", 1), desde=3597.0)))[1]["h5"]
        self.assertEqual(sin_ancla[0], "SIN CONCLUSION")
        self.assertIn("R sin anclar", sin_ancla[1])
        # 503 en 4199 y racha en 4201: anclada (2 s), R = 4201 > 4200.
        tarde = legitimo_con((2750.0, 503, "5", 1), (4199.0, 503, "5", 2), desde=4201.0)
        self.assertEqual(veredicto(datos_l6(legitimo=tarde))[1]["h5"][0], "REFUTADA")
        lleno_tarde = datos_l6(lineas_oom=[3700.0], legitimo=legitimo_con((3750.0, 503, "5", 1), desde=3800.0))
        self.assertEqual(veredicto(lleno_tarde)[1]["h5"][0], "REFUTADA")
        # Control: R = 3598 y R = 4200 son los bordes admitidos, cada una anclada a un 503 en r - 2.
        for r in (3598.0, 4200.0):
            d = datos_l6(legitimo=legitimo_con((2750.0, 503, "5", 1), (r - 2.0, 503, "5", 2), desde=r))
            self.assertEqual(veredicto(d)[1]["h5"][0], "CONFIRMADA", r)

    def test_u_l6_20_fase_2_tarde(self):
        # B2 quitó el plazo de arranque de la fase 2 (3478 s): una fase 2 tardía
        # ya no da SIN CONCLUSION por sí sola; lo que decide es el ancla de R.
        self.assertEqual(veredicto(datos_l6(i2=3477.9))[1]["h5"][0], "CONFIRMADA")
        (v, _), ev = veredicto(datos_l6(i2=3478.0))
        self.assertEqual((v, ev["h5"][0]), ("PASA", "CONFIRMADA"))
        # Control: la misma fase 2 tardía con la racha sin anclar (503 en 3600 y
        # racha desde 3610: 10 s > 4,0) da SIN CONCLUSION "R sin anclar".
        sin_ancla = datos_l6(i2=3478.0, legitimo=legitimo_con((2750.0, 503, "5", 1), (3600.0, 503, "5", 2),
                                                             desde=3610.0))
        h5 = veredicto(sin_ancla)[1]["h5"]
        self.assertEqual(h5[0], "SIN CONCLUSION")
        self.assertIn("R sin anclar", h5[1])
        tarde_y_lleno = datos_l6(i2=3478.0, lineas_oom=[3700.0],
                                 legitimo=legitimo_con((3750.0, 503, "5", 1), desde=3800.0))
        self.assertEqual(veredicto(tarde_y_lleno)[1]["h5"][0], "REFUTADA")

    def test_u_l6_21_salud_l6_no_cambia_l6(self):
        salud = datos_l6()["salud"] + [{"t": 3200.0, "estado": 503, "fase": 2}]
        (v, _), ev = veredicto(datos_l6(salud=salud))
        self.assertEqual(v, "PASA")
        self.assertIn("503 en 3200.000 (fase 2)", ev["salud_l6"])
        self.assertIn("hueco sin sondas entre fases de 25.0 s", ev["salud_l6"])
        # Control: sin fallos, todas 200.
        self.assertIn("/salud 200 en 61 de 61 sondas", veredicto(datos_l6())[1]["salud_l6"])

    def test_u_l6_22_una_repeticion_nunca_da_ok(self):
        # Reescrita en la tanda 3: documentaba D-L6-2 (una sola repetición), que
        # P-L6 sustituye por decisión de Eduardo. Con 1 de 3, nunca OK global.
        # El oráculo es la regla 5 de P-L6 (plan v4 l.216: "3 PASA válidos:
        # PASA; con menos de 3, SIN CONCLUSION"), no el código: una repetición
        # con PASA da SIN CONCLUSION.
        self.assertIn("1 de 3 repeticiones", L.linea_l6("PASA", [], 1))
        (_, _), ev = veredicto(datos_l6())
        lineas = []
        with mock.patch.object(L, "p", lineas.append), mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False}):
            v, _ = L.emitir_l6([{"ev": ev}], [], False)
            no_ok = L.estado["falla"] or L.estado["sin_conclusion"]
        self.assertEqual(v, "SIN CONCLUSION")
        self.assertTrue(no_ok)
        self.assertTrue(any(x.startswith("SIN CONCLUSION l6: SIN CONCLUSION")
                            and "solo 1 repeticiones con PASA de 3 (J1)" in x
                            and x.endswith("(1 de 3 repeticiones; J1 exige 3)") for x in lineas), lineas)
        self.assertIn("NO OK GLOBAL: l6 se mide con 1 de 3 repeticiones; J1 exige 3", lineas)
        # Control (QA-B2): con 3 x PASA, PASA con "3 de 3", sin NO OK GLOBAL y con
        # el estado todavía limpio: el OK es alcanzable.
        lineas = []
        with mock.patch.object(L, "p", lineas.append), mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False}):
            v, _ = L.emitir_l6([{"ev": ev}] * 3, [], False)
            estado_final = dict(L.estado)
        self.assertEqual(v, "PASA")
        self.assertTrue(any(x.startswith("PASA") and "(3 de 3 repeticiones, J1)" in x for x in lineas))
        self.assertFalse(any(x.startswith("NO OK GLOBAL") for x in lineas))
        self.assertEqual(estado_final, {"falla": False, "sin_conclusion": False})

    def test_u_l6_23_patron_oom(self):
        self.assertIsNotNone(L.PATRON_OOM.search(
            "WARNING canario: EVENTO limitador_no_disponible: OutOfMemoryError causa=otra espera=<0.25"))
        self.assertIsNotNone(L.PATRON_OOM.search(
            "EVENTO limitador_no_disponible: OutOfMemoryError causa=otra espera=>0.5"))
        self.assertIsNone(L.PATRON_OOM.search(
            "EVENTO limitador_no_disponible: OutOfMemoryError causa=conexion espera=<0.25"))
        self.assertIsNone(L.PATRON_OOM.search(
            "EVENTO limitador_no_disponible: ResponseError causa=otra espera=<0.25"))

    def test_u_l6_24_lanzar_no_importa_la_app(self):
        texto = (DIR_ESTRES / "lanzar.py").read_text(encoding="utf-8")
        self.assertNotIn("REINTENTAR_TRAS", texto)
        self.assertNotIn("from app", texto)

    def test_validez_global_gana_a_pasa_y_la_muerte_a_todo(self):
        self.assertEqual(veredicto(datos_l6(), [L.fallo("anti-fuga")])[0][0], "SIN CONCLUSION")
        self.assertEqual(veredicto(datos_l6(muertes=["FALLA"]), [L.fallo("x")])[0][0], "FALLA")
        self.assertEqual(veredicto(datos_l6(conciliacion={"falla": [], "sin_conclusion": ["C4c"]}))[0][0],
                         "SIN CONCLUSION")
        (v, motivos), _ = veredicto(datos_l6(conciliacion={"falla": ["C1 sin pareja"], "sin_conclusion": []}))
        self.assertEqual((v, motivos), ("FALLA", ["C1 sin pareja"]))


class FaseDosYPlazos(unittest.TestCase):
    def test_u_f2_1_fin_de_la_fase_2_y_estimacion(self):
        self.assertEqual(L.fin_fase2(0, 3000), 4290)
        self.assertEqual(L.fin_fase2(0, 3990), 4290)
        self.assertEqual(L.fin_fase2(0, 4100), 4400)
        self.assertEqual(L.estimar_repeticion_s("l6"), 6000)

    def flujo_l6(self, padre, espera, rep=1):
        # Tanda 3 (PY-7): recibe rep y plan_ips tiene las repeticiones 1 y 2.
        ej = types.SimpleNamespace(eventos=types.SimpleNamespace(copia=list), salida=None,
                                   plan_ips={1: {"legitimo_l6": ["198.18.0.1"], "strict_falsas": []},
                                             2: {"legitimo_l6": ["198.18.0.2"], "strict_falsas": []}},
                                   ids={}, ids_empresas=[], mantenimientos=[])

        class Corte(Exception):
            pass
        padre.hora.side_effect = [1795546367.0, 1795546380.0, 1795546390.0]
        if isinstance(espera, Exception):
            padre.espera.side_effect = espera
        else:
            padre.espera.return_value = espera
        padre.controles.side_effect = Corte()
        padre.alta.return_value = "b" * 32
        padre.vigilancia.return_value = {"contexto": {}, "lector": None, "stats_ruta": None}
        with tempfile.TemporaryDirectory() as d:
            ej.salida = pathlib.Path(d)
            with mock.patch.object(L, "hora_motor_ahora", padre.hora), \
                    mock.patch.object(L, "espera_por_medianoche", padre.espera), \
                    mock.patch.object(L.time, "sleep", padre.sleep), \
                    mock.patch.object(L, "preparar_repeticion", padre.preparar), \
                    mock.patch.object(L, "alta_empresa", padre.alta), \
                    mock.patch.object(L, "abrir_vigilancia", padre.vigilancia), \
                    mock.patch.object(L, "controles_configuracion", padre.controles), \
                    mock.patch.object(L, "guardar_eventos", padre.guardar), \
                    mock.patch.object(L, "p", lambda *a: None):
                try:
                    L.ejecutar_repeticion_l6(ej, rep)
                except Corte:
                    return "corte"
                except L.Parada:
                    return "parada"
        return "sin excepcion"

    def test_u_l6_25_la_medianoche_se_comprueba_en_el_flujo_de_l6(self):
        padre = mock.Mock()
        self.assertEqual(self.flujo_l6(padre, 0.0), "corte")
        padre.espera.assert_called_once_with(1795546367.0, 6000)
        nombres = [c[0] for c in padre.mock_calls]
        self.assertLess(nombres.index("espera"), nombres.index("controles"))
        padre.sleep.assert_not_called()
        # Con espera, duerme y vuelve a tomar t_ini despues.
        padre = mock.Mock()
        self.assertEqual(self.flujo_l6(padre, 12.0), "corte")
        padre.sleep.assert_called_once_with(12.0)
        nombres = [c[0] for c in padre.mock_calls]
        self.assertEqual(nombres[:4], ["hora", "espera", "sleep", "hora"])
        # Control positivo: la PARADA de espera_por_medianoche corta antes de los controles.
        padre = mock.Mock()
        self.assertEqual(self.flujo_l6(padre, L.Parada("cruza")), "parada")
        padre.controles.assert_not_called()

    def test_regresion_l6_repeticion_2_con_pila_nueva_y_medianoche(self):
        # P-L6 (QA-A4a, regresión): ya pasa con el código de antes (preparar_repeticion
        # vale para cualquier rep); vigila que no se rompa. Con rep = 2, la
        # medianoche y preparar_repeticion(ej, 2) van antes de los controles.
        padre = mock.Mock()
        self.assertEqual(self.flujo_l6(padre, 0.0, rep=2), "corte")
        padre.espera.assert_called_once_with(1795546367.0, 6000)
        self.assertEqual(padre.preparar.call_args[0][1], 2)
        nombres = [c[0] for c in padre.mock_calls]
        self.assertLess(nombres.index("espera"), nombres.index("preparar"))
        self.assertLess(nombres.index("preparar"), nombres.index("controles"))

    def test_u_n4_1_la_fase_2_no_llama_a_los_controles(self):
        ids = {"api": "a" * 64}
        k6 = {"registro": "T0_MS=1795546367000\n", "codigo": 0, "k6_id": "d" * 64}
        llamadas = []
        with tempfile.TemporaryDirectory() as d:
            ej = types.SimpleNamespace(datos=pathlib.Path(d), id_a=None, id_b="b" * 32, contrasena="Estres-xxxxxxxxxxxx",
                                       texto_humo="h")
            salida = pathlib.Path(d)
            with mock.patch.object(L, "controles_configuracion", side_effect=AssertionError("controles")) as ctl, \
                    mock.patch.object(L, "ids_servicios", lambda: dict(ids)), \
                    mock.patch.object(L, "hora_motor_ahora", lambda: 1000.0), \
                    mock.patch.object(L, "ejecutar_k6", lambda *a: llamadas.append(a) or k6), \
                    mock.patch.object(L, "p", lambda *a: None):
                f2 = L.ejecutar_fase2_l6(ej, {}, 1, {"legitimo_l6": ["198.18.0.1"]}, salida, 0.0, False, ids)
                ctl.assert_not_called()
                # Control positivo: ids distintos entre fases es PARADA.
                with self.assertRaises(L.Parada):
                    L.ejecutar_fase2_l6(ej, {}, 1, {"legitimo_l6": ["198.18.0.1"]}, salida, 0.0, False, {"api": "x"})
        self.assertEqual(len(llamadas), 1)
        # Fin en inicio_relleno + 4290 = 4290; empieza en 1000: 3290 s.
        self.assertEqual((f2["duracion_s"], llamadas[0][4]), (3290, 3290))
        self.assertTrue(f2["codigo_ok"])


class PlanB(unittest.TestCase):
    def test_u_pb_1_recuento(self):
        lineas = [900.0 + i for i in range(10)]
        self.assertFalse(L.oraculo_recuento_plan_b(lineas, 1000.0, 8, {"1050": 2})[0])
        self.assertTrue(L.oraculo_recuento_plan_b(lineas + [950.0], 1000.0, 8, {"1050": 2})[0])

    def test_u_pb_2_solo_1050_cuenta_en_n0(self):
        lineas = [900.0 + i for i in range(10)]
        falla, texto = L.oraculo_recuento_plan_b(lineas, 1000.0, 8, {"1211": 2})
        self.assertTrue(falla)
        self.assertIn("N_0 0", texto)

    def test_u_pb_3_la_ventana_c2_no_entra_en_n_oom(self):
        lineas = [900.0 + i for i in range(10)] + [998.0, 1001.0, 1015.0, 1030.0]
        falla, texto = L.oraculo_recuento_plan_b(lineas, 1000.0, 8, {"1050": 2})
        self.assertFalse(falla)
        self.assertIn("N_OOM 10", texto)

    def test_u_pb_4_lineas_legitimo_y_r(self):
        self.assertEqual(L.parsear_legitimo("LEGITIMO t=1795546367000 estado=503 ra=5"), (1795546367.0, 503, "5"))
        self.assertEqual(L.parsear_legitimo('msg="LEGITIMO t=1795546367000 estado=404 ra=" x'),
                         (1795546367.0, 404, None))
        self.assertIsNone(L.parsear_legitimo("otra cosa"))
        # B2: racha de 30 x 404 tras el primer 503, anclada a un 503 de 4,0 s o menos antes.
        # 503 en 100 y 404 en 102, 104, ..., 160: el anterior al primer 404 es el 503, 2 s antes.
        anclada = [(100.0, 503)] + [(102.0 + 2 * i, 404) for i in range(30)]
        self.assertEqual(L.calcular_r(anclada), (102.0, None))
        # Borde del ancla: primer 404 en 104,0 (4,0 s, vale) y en 104,5 (4,5 s, no vale).
        self.assertEqual(L.calcular_r([(100.0, 503)] + [(104.0 + 2 * i, 404) for i in range(30)]), (104.0, None))
        self.assertEqual(L.calcular_r([(100.0, 503)] + [(104.5 + 2 * i, 404) for i in range(30)]), (None, "sin_ancla"))
        # Un 0 rompe la racha: 15 x 404 (102 a 130), un 0 en 132 y 30 x 404 desde 134. La racha
        # completa empieza en 134 y su anterior es el 0: sin ancla.
        quince = [(100.0, 503)] + [(102.0 + 2 * i, 404) for i in range(15)]
        treinta = [(134.0 + 2 * i, 404) for i in range(30)]
        self.assertEqual(L.calcular_r(quince + [(132.0, 0)] + treinta), (None, "sin_ancla"))
        # Control: con un 503 en lugar del 0, la misma racha queda anclada (134 - 132 = 2 s).
        self.assertEqual(L.calcular_r(quince + [(132.0, 503)] + treinta), (134.0, None))
        # Sin ningún 503 no hay R; con una racha de 29, tampoco.
        self.assertEqual(L.calcular_r([(102.0 + 2 * i, 404) for i in range(30)]), (None, "sin_503"))
        self.assertEqual(L.calcular_r(anclada[:30]), (None, "sin_racha"))

    def test_u_pb_5_completitud_de_las_lineas_legitimo(self):
        incompleto = {"falla_recuento": None, "legitimo_completo": L.legitimo_completo(2249, 2250)}
        (v, _), ev = veredicto(datos_l6(plan_b=incompleto))
        self.assertEqual((v, ev["h5"][0]), ("PASA", "SIN CONCLUSION"))
        # B2: la racha empieza en 3602, 2 s después del 503 de 3600 (anclada).
        en_f2 = legitimo_con((3600.0, 503, "5", 2), desde=3602.0)
        self.assertEqual(veredicto(datos_l6(plan_b=incompleto, legitimo=en_f2))[1]["h5"][0], "CONFIRMADA")
        completo = {"falla_recuento": None, "legitimo_completo": L.legitimo_completo(2250, 2250)}
        self.assertEqual(veredicto(datos_l6(plan_b=completo))[1]["h5"][0], "CONFIRMADA")
        # Y el recuento del plan B da FALLA.
        falla = {"falla_recuento": "N_OOM 11, N_503 8, N_0 2", "legitimo_completo": True}
        self.assertEqual(veredicto(datos_l6(plan_b=falla))[0][0], "FALLA")


class CodigosDeK6EnL6(unittest.TestCase):
    def test_u_k6_1_codigos_validos_de_la_fase_1(self):
        self.assertEqual(L.validez_codigo_fase1(0, [])[:2], (True, None))
        self.assertEqual(L.validez_codigo_fase1(108, [1000.5])[:2], (True, 1000.5))
        valido, t_rp, texto = L.validez_codigo_fase1(108, L.marcas_relleno_parado(
            'msg="RELLENO_PARADO t=1000700"\nmsg="RELLENO_PARADO t=1000500"\nmsg="RELLENO_PARADO t=1000900"\n'))
        self.assertEqual((valido, t_rp), (True, 1000.5))
        self.assertIn("3 lineas RELLENO_PARADO", texto)

    def test_u_k6_2_codigos_no_validos_de_la_fase_1(self):
        for codigo, marcas in ((108, []), (0, [1000.0]), (105, []), (137, []), (1, []), (None, []), (None, [1000.0])):
            self.assertFalse(L.validez_codigo_fase1(codigo, marcas)[0], (codigo, marcas))

    def test_u_k6_3_la_fase_2_solo_vale_con_0(self):
        self.assertTrue(L.validez_codigo_fase2(0)[0])
        self.assertFalse(L.validez_codigo_fase2(108)[0])
        self.assertFalse(L.validez_codigo_fase2(None)[0])

    def test_u_k6_4_validez_generador_con_codigos_validos(self):
        k6 = {"codigo": 108, "oom": False, "sin_conclusion": [], "registro": "T0_MS=1795342200123\n", "desfase": 0.0,
              "motivo_desfase": None}
        csv_ = {"filas": [{"proto": "HTTP/1.1", "estado": 404}], "descartes": {}, "ilegibles": 0}
        cpu = {"k6": {"maxima": 100.0}}
        self.assertEqual(L.validez_generador(k6, 1795342200.1, csv_, set(), cpu, codigos_validos=(0, 108)), [])
        self.assertEqual(len(L.validez_generador(k6, 1795342200.1, csv_, set(), cpu)), 1)
        self.assertEqual(len(L.validez_generador({**k6, "codigo": None}, 1795342200.1, csv_, set(), cpu,
                                                 codigos_validos=(0, 108))), 1)


class MantenimientoDelAborto(unittest.TestCase):
    class Eventos:
        def __init__(self, eventos, aparece=True):
            self.eventos, self.aparece = eventos, aparece

        def esperar(self, predicado, plazo):
            return self.aparece and any(predicado(e) for e in self.eventos)

        def copia(self):
            return list(self.eventos)

    def test_u_py3_1_hasta_es_el_destroy_y_finito(self):
        eventos = self.Eventos([ev("die", ID_K6, 1010.0, clase="k6", codigo="108"),
                                ev("destroy", ID_K6, 1050.0, clase="k6")])
        m, fallos = L.mantenimiento_aborto(eventos, ID_K6, 1000.0, lambda: 9999.0)
        self.assertEqual((m["hasta"], m["desde"], m["ids"], fallos), (1050.0, 1000.0, frozenset([ID_K6]), []))
        self.assertTrue(math.isfinite(m["hasta"]))
        ventanas = L.construir_ventanas([], [m])
        self.assertEqual(ventanas[0]["hasta"], 1050.0)

    def test_u_py3_2_el_die_108_registrado_no_es_otro_que_muere(self):
        die = ev("die", ID_K6, 1010.0, clase="k6", codigo="108")
        m = {"ids": frozenset([ID_K6]), "desde": 1000.0, "hasta": 1050.0, "motivo": "aborto"}
        self.assertFalse(L.otro_murio([die], ID_API, 1005.0, 1015.0, [m]))
        self.assertTrue(L.otro_murio([die], ID_API, 1005.0, 1015.0, []))

    def test_u_py3_3_sin_destroy_sin_conclusion_y_hasta_finito(self):
        eventos = self.Eventos([ev("die", ID_K6, 1010.0, clase="k6", codigo="108")], aparece=False)
        m, fallos = L.mantenimiento_aborto(eventos, ID_K6, 1000.0, lambda: 1060.0)
        self.assertEqual(m["hasta"], 1060.0)
        self.assertEqual(len(fallos), 1)
        self.assertIn("destroy", fallos[0]["motivo"])


class CpuSumadaDeK6(unittest.TestCase):
    def test_la_cpu_de_k6_se_suma_por_instante(self):
        dos = [(100.2, "canario_estres_k6_a", 200.0), (100.7, "canario_estres_k6_b", 150.0)]
        self.assertEqual(L.sumar_cpu_por_instante(dos), 350.0)
        self.assertGreater(L.sumar_cpu_por_instante(dos), L.UMBRAL_CPU_K6)
        uno = [(100.2, "canario_estres_k6_a", 300.0)]
        self.assertEqual(L.sumar_cpu_por_instante(uno), 300.0)
        self.assertLessEqual(L.sumar_cpu_por_instante(uno), 320.0)
        # Dos muestras del mismo contenedor en el mismo segundo no se suman.
        self.assertEqual(L.sumar_cpu_por_instante([(100.1, "a", 200.0), (100.9, "a", 210.0)]), 210.0)
        self.assertIsNone(L.sumar_cpu_por_instante([]))


CABECERA_L6 = CABECERA_L3B


class AgregadorDelRelleno(unittest.TestCase):
    def escribir(self, d, filas):
        ruta = pathlib.Path(d) / "k6.csv"
        ruta.write_text(CABECERA_L6 + "\n" + "\n".join(filas) + "\n", encoding="utf-8", newline="\n")
        return ruta

    def test_el_relleno_no_se_guarda_como_filas_y_se_agrega(self):
        filas = [
            "http_req_duration,1000100,50.0,1422,false,POST,denuncia_relleno,HTTP/1.1,denuncia_relleno,422,ruta=denuncia,",
            "fin_relleno_ms,1000101,1000101.000000,,,,denuncia_relleno,,denuncia_relleno,,ruta=denuncia,",
            "http_req_duration,1000300,100.0,1503,false,POST,denuncia_relleno,HTTP/1.1,denuncia_relleno,503,ruta=denuncia,",
            "http_req_duration,1000400,15000.0,1050,false,POST,denuncia_relleno,,denuncia_relleno,0,ruta=denuncia,",
            "http_req_duration,1000200,20.0,1404,false,POST,legitimo,HTTP/1.1,legitimo,404,ruta=seguimiento,",
            "http_req_duration,1000350,20.0,1503,false,POST,legitimo,HTTP/1.1,legitimo,503,ruta=seguimiento,",
            "retry_after_503_s,1000351,5.000000,,,,legitimo,,legitimo,,ra=5&ruta=seguimiento,",
        ]
        with tempfile.TemporaryDirectory() as d:
            agg = L.AgregadorRelleno(t_rp=1000.39, t_oom=1000.25, f1=1001.0, instantes=[1000.2])
            datos = L.leer_csv_fases(self.escribir(d, filas), desviar=agg.desviar)
        self.assertEqual([f["escenario"] for f in datos["filas"]], ["legitimo", "legitimo"])
        self.assertEqual(datos["ilegibles"], 0)
        self.assertEqual((agg.n, dict(agg.estados)), (3, {422: 1, 503: 1, 0: 1}))
        self.assertEqual((agg.n_antes_oom, agg.n422_antes_oom), (1, 1))
        self.assertEqual((agg.max_fin_ms, agg.max_trend_csv), (1000400, 1000101.0))
        self.assertEqual([(round(a, 3), round(b, 3)) for a, b in agg.int503], [(1000.2, 1000.3)])
        self.assertEqual(dict(agg.cortados0), {"1050": 1})
        self.assertEqual(agg.n_hasta, [1])
        respuestas, sobran = L.legitimo_con_ra(datos["filas"], datos["retry_503"], 1)
        self.assertEqual([(x["estado"], x["ra"]) for x in respuestas], [(404, None), (503, "5")])
        self.assertEqual(sobran, 0)
        # Un 503 sin su fila de retry_after_503_s queda sin cabecera (ra None).
        sin_ra, _ = L.legitimo_con_ra(datos["filas"], [], 1)
        self.assertEqual(sin_ra[1]["ra"], None)


class L7InundacionDeSalud(unittest.TestCase):
    def test_fases_y_escenario_de_la_inundacion(self):
        self.assertEqual([f["hasta_s"] for f in L.fases_de("l7")], [30, 150, 270, 390])
        plan = L.plan_ips("l7", 3)
        escenarios = L.escenarios_l7(L.tasas_de(0.0196), plan[1])
        inundacion = next(e for e in escenarios if e["nombre"] == "inundacion_salud")
        self.assertEqual({k: inundacion[k] for k in ("rate", "time_unit_s", "duracion_s", "inicio_s", "vus")},
                         {"rate": 15306, "time_unit_s": 100, "duracion_s": 120, "inicio_s": 150, "vus": 600})
        self.assertEqual((inundacion["funcion"], len(inundacion["ips"])), ("salud_get", 1))

    def test_ips_de_l7_sin_solapes(self):
        plan = L.plan_ips("l7", 3)
        for rep in (1, 2, 3):
            self.assertEqual([len(plan[rep][r]) for r in ("denuncia", "seguimiento", "web_seguimiento")], [293, 8, 8])
        todas = [ip for rep in (1, 2, 3) for r in ("denuncia", "seguimiento", "web_seguimiento", "inundacion")
                 for ip in plan[rep][r]]
        self.assertEqual(len(todas), len(set(todas)))

    def test_control_de_que_la_inundacion_existe(self):
        self.assertFalse(L.control_inundacion(17448))
        self.assertTrue(L.control_inundacion(17449))

    def test_tasa_de_salud_congelada(self):
        self.assertEqual(L.TASA_SALUD_CONGELADA, 153.06)
        self.assertEqual(L.tasas_de(0.0196)["inundacion"], 153.06)

    def test_h4(self):
        # B4: H4 recibe el veredicto completo de L7 (degradación = FALLA de B1). Umbral 90 % literal.
        self.assertEqual(L.evaluar_h4("FALLA", 90.0), "CONFIRMA")
        self.assertEqual(L.evaluar_h4("FALLA", 89.9), "REFUTA")
        self.assertEqual(L.evaluar_h4("PASA", 90.0), "REFUTA")
        self.assertEqual(L.evaluar_h4("PASA", 89.9), "NO EVALUADA")
        # L7 en SIN CONCLUSION: H4 no concluye. Control: la misma CPU con FALLA, CONFIRMA.
        self.assertEqual(L.evaluar_h4("SIN CONCLUSION", 95.0), "SIN CONCLUSION")
        self.assertEqual(L.evaluar_h4("FALLA", 95.0), "CONFIRMA")
        # Sin la CPU medida, SIN CONCLUSION con cualquier resultado.
        self.assertEqual(L.evaluar_h4("FALLA", None), "SIN CONCLUSION")
        self.assertEqual(L.evaluar_h4("PASA", None), "SIN CONCLUSION")

    def test_h4_con_falla_por_muerte(self):
        # P1 (QA y python-async): una FALLA por muerte da SIN CONCLUSION con CUALQUIER CPU.
        self.assertEqual(L.evaluar_h4("FALLA", 95.0, por_muerte=True), "SIN CONCLUSION")
        self.assertEqual(L.evaluar_h4("FALLA", 50.0, por_muerte=True), "SIN CONCLUSION")
        # Control: sin por_muerte, las mismas dan CONFIRMA y REFUTA. Si no, la prueba no discrimina.
        self.assertEqual(L.evaluar_h4("FALLA", 95.0), "CONFIRMA")
        self.assertEqual(L.evaluar_h4("FALLA", 50.0), "REFUTA")

    def test_linea_h4_de_la_repeticion_con_la_validez_completa(self):
        # PY-4: la línea por repetición usa el veredicto de L7 con comun. Un fallo de
        # validez en comun y el oráculo FALLA con CPU 95: L7 da SIN CONCLUSION y H4 también.
        con_fallo = L.veredicto_con_validez("FALLA", [L.fallo("cruza las 00:00")], True, [])
        self.assertEqual(con_fallo[0], "SIN CONCLUSION")
        linea = L.linea_h4_repeticion(2, con_fallo, {"cpu_api": 95.0})
        self.assertIn("repeticion 2, h4 (informacion): SIN CONCLUSION", linea)
        # Control: sin el fallo, FALLA y CPU 95 dan CONFIRMA.
        sano = L.veredicto_con_validez("FALLA", [], True, [])
        self.assertIn("repeticion 2, h4 (informacion): CONFIRMA", L.linea_h4_repeticion(2, sano, {"cpu_api": 95.0}))
        # Con una muerte: SIN CONCLUSION y el texto de P1.
        muerte = L.veredicto_con_validez("PASA", [], True, ["FALLA"])
        linea = L.linea_h4_repeticion(2, muerte, {"cpu_api": 95.0})
        self.assertIn("h4 (informacion): SIN CONCLUSION", linea)
        self.assertIn("H4 no evalua muertes", linea)
        # analizar_repeticion_fases imprime esta línea y analizar_l7 ya no calcula H4.
        self.assertIn("linea_h4_repeticion(", inspect.getsource(L.analizar_repeticion_fases))
        self.assertNotIn("evaluar_h4(", inspect.getsource(L.analizar_l7))

    def test_l7_va_por_las_fases_y_su_estimacion(self):
        self.assertIn('"l7": fases_de("l7")', inspect.getsource(L.ejecutar_repeticion_fases))
        # 390 + 30 de reposo + 15 + 240 de sobrecoste, sin espera ni sandwich.
        self.assertEqual((L.estimar_repeticion_s("l7", 1), L.estimar_repeticion_s("l7", 2)), (675, 675))

    def test_partes_nuevas_y_las_actuales_intactas(self):
        self.assertEqual(L.PARTES["l2"], ("l2",))
        self.assertEqual(L.PARTES["pico"], ("pico",))
        self.assertEqual(L.PARTES["l3"], ("l3",))
        self.assertEqual(L.PARTES["l3b"], ("l3b-a", "l3b-b"))
        self.assertEqual((L.PARTES["l5"], L.PARTES["l6"], L.PARTES["l7"]),
                         (("l5",), ("l6", "salud_l6", "h5"), ("l7", "h4")))
        self.assertEqual(list(inspect.signature(L.ejecutar_k6).parameters),
                         ["contexto", "nombre", "script", "args_red", "duracion_s", "salida"])

    def test_agregado_de_l7_con_el_control_de_la_inundacion(self):
        def repeticion(n, ok, muertes=()):
            detalle = {"victimas": {r: {"base": {"p95_ms": 50}, "carga": {"peticiones": 600, "p95_ms": 60,
                                                                          "tasa_errores": 0.0},
                                        "descartes_aviso": 0} for r in L.SLO_VICTIMAS_MS},
                       "inundacion_200": 18000 if ok else 100, "inundacion_ok": ok, "cpu_api": 95.0}
            return {"modo": "l7", "repeticion": n, "muertes": list(muertes), "reinicios": 0, "comun": [],
                    "partes": {"l7": {"resultado": "PASA", "validez": [], "control_ataque": ok, "detalle": detalle}},
                    "veredictos": {"l7": ("PASA", [])}}
        lineas = []
        with mock.patch.object(L, "p", lineas.append):
            finales = L.agregar_fases("l7", [repeticion(i, True) for i in (1, 2, 3)], 3)
        self.assertEqual(finales, {"l7": ("PASA", [])})
        # Control: PASA con CPU 95 es REFUTA.
        self.assertTrue(any("h4 (informacion): REFUTA" in x for x in lineas))
        # Una repeticion sin inundacion rebaja el PASA; B4: H4 sigue al veredicto
        # final de L7 (SIN CONCLUSION), no al oráculo solo (PASA).
        lineas = []
        with mock.patch.object(L, "p", lineas.append):
            rebajado = L.agregar_fases("l7", [repeticion(1, False), repeticion(2, True), repeticion(3, True)], 3)
        self.assertEqual(rebajado["l7"][0], "SIN CONCLUSION")
        self.assertTrue(any("h4 (informacion): SIN CONCLUSION" in x for x in lineas))

    def test_agregado_de_l7_con_una_muerte(self):
        # P1: oráculo PASA, CPU 95 y una muerte FALLA: L7 FALLA por MOTIVO_MUERTE y H4 SIN CONCLUSION.
        def repeticion(n, muertes):
            detalle = {"victimas": {r: {"base": {"p95_ms": 50}, "carga": {"peticiones": 600, "p95_ms": 60,
                                                                          "tasa_errores": 0.0},
                                        "descartes_aviso": 0} for r in L.SLO_VICTIMAS_MS},
                       "inundacion_200": 18000, "inundacion_ok": True, "cpu_api": 95.0}
            return {"modo": "l7", "repeticion": n, "muertes": list(muertes), "reinicios": 0, "comun": [],
                    "partes": {"l7": {"resultado": "PASA", "validez": [], "control_ataque": True, "detalle": detalle}},
                    "veredictos": {"l7": ("PASA", [])}}
        lineas = []
        with mock.patch.object(L, "p", lineas.append):
            finales = L.agregar_fases("l7", [repeticion(1, ["FALLA"]), repeticion(2, []), repeticion(3, [])], 3)
        self.assertEqual(finales["l7"][0], "FALLA")
        self.assertEqual(finales["l7"][1][0], L.MOTIVO_MUERTE)
        self.assertTrue(any("h4 (informacion): SIN CONCLUSION" in x for x in lineas))
        # Control: lo mismo sin muertes imprime REFUTA.
        lineas = []
        with mock.patch.object(L, "p", lineas.append):
            L.agregar_fases("l7", [repeticion(i, []) for i in (1, 2, 3)], 3)
        self.assertTrue(any("h4 (informacion): REFUTA" in x for x in lineas))


class EscenariosYArranqueDeL6(unittest.TestCase):
    def test_escenarios_de_la_fase_1(self):
        esc = {e["nombre"]: e for e in L.escenarios_l6_fase1({"legitimo_l6": ["198.18.0.1"]})}
        campos = ("rate", "time_unit_s", "duracion_s", "inicio_s", "vus")
        self.assertEqual({k: esc["denuncia_relleno"][k] for k in campos},
                         {"rate": 150, "time_unit_s": 1, "duracion_s": 4500, "inicio_s": 60, "vus": 600})
        self.assertEqual({k: esc["legitimo"][k] for k in campos},
                         {"rate": 50, "time_unit_s": 100, "duracion_s": 4560, "inicio_s": 0, "vus": 15})
        self.assertNotIn("ips", esc["denuncia_relleno"])
        self.assertEqual(esc["legitimo"]["ips"], ["198.18.0.1"])
        self.assertEqual(sorted(esc), ["denuncia_relleno", "legitimo", "salud_get", "sonda_salud"])
        self.assertEqual(L.holgura_insuficiente(list(esc.values())), [])
        self.assertLessEqual(L.presupuesto_k6_mib(list(esc.values())), 4096)
        humo = {e["nombre"]: e for e in L.escenarios_l6_fase1({"legitimo_l6": ["198.18.0.1"]}, humo=True)}
        self.assertEqual(humo["denuncia_relleno"]["duracion_s"], 600)

    def test_escenarios_de_la_fase_2(self):
        real = [e["nombre"] for e in L.escenarios_l6_fase2({"legitimo_l6": ["198.18.0.1"]}, 812)]
        self.assertEqual(real, ["legitimo", "salud_get", "sonda_salud"])
        humo = [e["nombre"] for e in L.escenarios_l6_fase2({"legitimo_l6": ["198.18.0.1"]}, 30, humo=True)]
        self.assertEqual(humo, ["legitimo", "salud_get"])

    def test_l3_js_acepta_l6_y_l7_y_el_relleno_se_para_con_cinco_503(self):
        js = (DIR_ESTRES / "l3.js").read_text(encoding="utf-8")
        self.assertIn("['l3', 'l3b', 'l6', 'l7'].includes(datos.modo)", js)
        for funcion in ("salud_get", "denuncia_relleno", "legitimo"):
            self.assertIn(f"export function {funcion}(", js)
        inicio = js.index("export function denuncia_relleno(")
        cuerpo = js[inicio:js.index("\n}\n", inicio)]
        self.assertIn("respuesta.headers['Retry-After'] === '5'", cuerpo)
        self.assertIn("rachaRelleno >= 5", cuerpo)
        self.assertIn("console.log(`RELLENO_PARADO t=${Date.now()}`);", cuerpo)
        self.assertIn("exec.test.abort(", cuerpo)
        self.assertIn("if (i % 10000 === 0)", cuerpo)
        self.assertIn("const retryAfter503 = new Trend('retry_after_503_s');", js)

    def test_ips_de_l5(self):
        plan = L.plan_ips("l5", 3)
        self.assertEqual([len(plan[1]["l5"]), len(plan[1]["l5_otra"])], [1, 1])
        self.assertNotEqual(plan[1]["l5"], plan[1]["l5_otra"])
        self.assertNotEqual(plan[1]["l5"], plan[2]["l5"])

    def test_humo_sin_l6_es_parada(self):
        lineas = []

        class Fin(Exception):
            pass

        def fin():
            raise Fin()
        with mock.patch.object(sys, "argv", ["lanzar.py", "--l5", "--humo"]), mock.patch.object(L, "p", lineas.append), \
                mock.patch.object(L, "terminar_con_parada", fin), self.assertRaises(Fin):
            L.main()
        self.assertIn("PARADA: --humo solo vale con --l6", lineas)

    def test_l6_con_mas_de_una_repeticion_es_parada(self):
        # Tanda 3 (P-L6): con 3 repeticiones L6 ya no es PARADA (sería una medida
        # real); 4 sigue siendo "más de una" y sigue siendo PARADA, ahora por P-L6.
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(L, "p", lambda *a: None), self.assertRaises(L.Parada) as ctx:
            L.ejecutar_modo("l6", None, pathlib.Path(d), pathlib.Path(d), [0], [1], 4)
        self.assertEqual(str(ctx.exception), "L6 se mide con 3 repeticiones (P-L6): --repeticiones 3")

    def test_override_de_redis_compara_con_lo_que_resuelve_compose(self):
        original = ["redis-server", "--save", "", "--maxmemory", "64mb", "--maxmemory-policy", "noeviction"]
        humo = ["redis-server", "--save", "", "--maxmemory", "4mb", "--maxmemory-policy", "noeviction"]

        def config(*comandos):
            respuestas = iter(L.R(0, json.dumps({"services": {"redis": {"command": c}}}), "") for c in comandos)
            return lambda *a, **k: next(respuestas)
        with tempfile.TemporaryDirectory() as d, mock.patch.object(L, "BASE", list(L.BASE)), \
                mock.patch.object(L, "p", lambda *a: None):
            with mock.patch.object(L, "dc", config(original, humo)):
                L.preparar_override_redis(pathlib.Path(d), "4mb")
            texto = (pathlib.Path(d) / "redis_humo.yml").read_text(encoding="utf-8")
            self.assertIn('      - "4mb"\n', texto)
            # Si compose resuelve otra cosa (algo mas que --maxmemory), PARADA.
            with mock.patch.object(L, "dc", config(original, humo + ["--loglevel", "debug"])), \
                    self.assertRaises(L.Parada):
                L.preparar_override_redis(pathlib.Path(d), "4mb")

    def test_lineas_despues_de_la_fase_2(self):
        # Hasta 2 s despues del fin de la fase 2, informacion; despues, SIN CONCLUSION.
        c = L.conciliacion_l6([2101.9], 1000.0, 1003.0, 2000.0, 2100.0, ([], []), ([], []))
        self.assertEqual((c["falla"], c["sin_conclusion"], c["n"]["C5b"]), ([], [], 1))
        c = L.conciliacion_l6([2102.1], 1000.0, 1003.0, 2000.0, 2100.0, ([], []), ([], []))
        self.assertEqual((c["falla"], len(c["sin_conclusion"])), ([], 1))


class D2(unittest.TestCase):
    """--d2 (plan del bloque 1, v4, §2, A0): solo lo puro del lanzador. La
    tabla de decisión se prueba en test_diag_hilos.py."""

    FUENTE = pathlib.Path("C:/repo con espacios/tests/estres/diag_hilos.py")
    API: ClassVar[dict] = {"image": "canario_estres-api",
                           "command": ["--host", "10.88.0.4", "--proxy-headers", "--forwarded-allow-ips", "10.88.0.2"],
                           "read_only": True, "cap_drop": ["ALL"], "pids_limit": 64, "mem_limit": "268435456"}

    def con_override(self, **cambios):
        despues = {**self.API, "entrypoint": ["python"], "command": ["-I", "-B", "-u", "/diag/diag_hilos.py"],
                   "volumes": [{"type": "bind", "source": str(self.FUENTE), "target": "/diag/diag_hilos.py",
                                "read_only": True, "bind": {"create_host_path": True}}]}
        despues.update(cambios)
        return despues

    def test_motivo_modo(self):
        self.assertIsNone(L.motivo_modo_d2("l2", 1))
        self.assertIn("una sola repeticion", L.motivo_modo_d2("l2", 3))
        self.assertIn("solo mide la carga de L2", L.motivo_modo_d2("l3", 1))

    def test_ejecutar_modo_d2_con_tres_repeticiones_es_parada_antes_de_docker(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(L, "p", lambda *a: None), \
                mock.patch.object(L, "ejecutar", side_effect=AssertionError("no debe tocar Docker")), \
                self.assertRaises(L.Parada):
            L.ejecutar_modo("l2", 0.0196, pathlib.Path(d), pathlib.Path(d), [0], [1], 3, d2=True)

    def test_main_d2_con_repeticiones_2_es_parada(self):
        lineas = []

        class Fin(Exception):
            pass

        def fin():
            raise Fin()
        with mock.patch.object(sys, "argv", ["lanzar.py", "--d2", "--t", "0.0196", "--repeticiones", "2"]), \
                mock.patch.object(L, "p", lineas.append), mock.patch.object(L, "terminar_con_parada", fin), \
                self.assertRaises(Fin):
            L.main()
        self.assertIn("PARADA: --d2 se mide con una sola repeticion (--repeticiones 2)", lineas)

    def test_yaml_del_override(self):
        texto = L.yaml_override_d2(pathlib.Path("C:/a $b/diag_hilos.py"))
        self.assertEqual(texto.splitlines()[:4], ["services:", "  api:", '    entrypoint: ["python"]',
                                                  '    command: ["-I", "-B", "-u", "/diag/diag_hilos.py"]'])
        self.assertIn('        target: "/diag/diag_hilos.py"\n', texto)
        self.assertIn("        read_only: true\n", texto)
        self.assertIn("$$b", texto)  # compose no interpola el $ de la ruta
        self.assertNotIn("compose.produccion", texto)

    def test_diferencias_override_control_positivo(self):
        self.assertEqual(L.diferencias_override_d2(self.API, self.con_override(), self.FUENTE), [])

    def test_diferencias_override_detecta_lo_que_no_toca(self):
        for cambios, texto in (({"pids_limit": 128}, "pids_limit cambia"),
                               ({"read_only": False}, "read_only cambia"),
                               ({"entrypoint": ["uvicorn"]}, "entrypoint"),
                               ({"command": ["-u", "/diag/diag_hilos.py"]}, "command"),
                               ({"volumes": []}, "montaje"),
                               ({"volumes": [{"type": "bind", "source": str(self.FUENTE),
                                              "target": "/diag/diag_hilos.py", "read_only": False}]}, "montaje"),
                               ({"volumes": [{"type": "bind", "source": "C:/otro/diag_hilos.py",
                                              "target": "/diag/diag_hilos.py", "read_only": True}]}, "montaje")):
            with self.subTest(cambios=cambios):
                dif = L.diferencias_override_d2(self.API, self.con_override(**cambios), self.FUENTE)
                self.assertTrue(any(texto in d for d in dif), dif)

    def test_preparar_override_compara_con_lo_que_resuelve_compose(self):
        def config(*servicios):
            respuestas = iter(L.R(0, json.dumps({"services": {"api": s}}), "") for s in servicios)
            return lambda *a, **k: next(respuestas)
        with tempfile.TemporaryDirectory() as d, mock.patch.object(L, "BASE", list(L.BASE)), \
                mock.patch.object(L, "p", lambda *a: None), mock.patch.object(L, "DIAG_HILOS", self.FUENTE), \
                mock.patch.object(pathlib.Path, "is_file", lambda self: True):
            with mock.patch.object(L, "dc", config(self.API, self.con_override())):
                L.preparar_override_d2(pathlib.Path(d))
            self.assertEqual(L.BASE[-2:], ["-f", str(pathlib.Path(d) / "d2_api.yml")])
            with mock.patch.object(L, "dc", config(self.API, self.con_override(mem_limit="1g"))), \
                    self.assertRaises(L.Parada):
                L.preparar_override_d2(pathlib.Path(d))

    def test_registros_d2(self):
        lineas = [(1.0, "INFO canario.arranque: LIMITES (configurados): ..."),
                  (2.0, 'DIAG2 {"tipo":"configuracion","port":8000}'),
                  (3.0, 'DIAG2 {"tipo":"muestra"'),
                  (4.0, "DIAG2 [1, 2]"),
                  (5.0, 'DIAG2 {"tipo":"control","nombre":"semaforo","resultado":"PASA"}')]
        registros, ilegibles = L.registros_d2(lineas)
        self.assertEqual([r["tipo"] for r in registros], ["configuracion", "control"])
        self.assertEqual(ilegibles, 2)

    def test_inicios_k6_sin_la_sonda(self):
        filas = [{"nombre": "login_email", "inicio": 3.0}, {"nombre": "sonda_salud", "inicio": 1.0},
                 {"nombre": "denuncia", "inicio": 2.0}]
        self.assertEqual(L.inicios_k6_d2(filas), [2.0, 3.0])

    def test_reunir_d2_sin_salida_de_k6_no_concluye(self):
        # Sin T0 ni CSV no hay ventana: SIN CONCLUSION, nunca una decisión.
        hecha = {"repeticion": 1, "comun": [], "muertes": [],
                 "partes": {"l2": {"resultado": "FALLA", "validez": [], "control_ataque": True,
                                   "detalle": {"victimas": {}}}}}
        with tempfile.TemporaryDirectory() as d:
            r = L.reunir_d2(pathlib.Path(d), pathlib.Path(d) / "l2_rep1", hecha, [])
        self.assertEqual((r["decision"], r["fila"]), ("SIN CONCLUSION", 1))
        self.assertIn("sin ventana valida (falta el t0 de k6)", r["motivos"])

    def test_reunir_d2_lleva_la_validez_de_l2(self):
        hecha = {"repeticion": 1, "comun": [L.fallo("k6 no dejo el CSV")], "muertes": [],
                 "partes": {"l2": {"resultado": "FALLA", "validez": [], "control_ataque": True,
                                   "detalle": {"victimas": {}}}}}
        with tempfile.TemporaryDirectory() as d:
            r = L.reunir_d2(pathlib.Path(d), pathlib.Path(d) / "l2_rep1", hecha, [L.fallo("anti-fuga: hallazgo")])
        self.assertIn("carga: k6 no dejo el CSV", r["motivos"])
        self.assertIn("carga: anti-fuga: hallazgo", r["motivos"])


# ---------------------------------------------------------------------------
# Tanda 2 del bloque 1: B1(ii) (C1 en tres niveles) y B3 (etiquetas de compose)
# ---------------------------------------------------------------------------
import ast
import itertools
import random


def factible_por_fuerza_bruta(no_ambiguas, ambiguas, limite):
    """Oráculo escrito aquí, sin mirar asignacion_factible: prueba todos los
    repartos de cada ambigua (a, b) entre las ventanas a..b."""
    for eleccion in itertools.product(*[range(a, b + 1) for a, b in ambiguas]):
        cuenta = dict(no_ambiguas)
        for w in eleccion:
            cuenta[w] = cuenta.get(w, 0) + 1
        if all(c <= limite for c in cuenta.values()):
            return True
    return False


def factible_voraz_por_lista(no_ambiguas, ambiguas, limite):
    """El voraz ingenuo (cada ambigua, en el orden de la lista, a la primera
    ventana con hueco): NO es óptimo. Sirve de control de que las pruebas
    distinguen EDF de un voraz."""
    cuenta = dict(no_ambiguas)
    if any(c > limite for c in cuenta.values()):
        return False
    for a, b in ambiguas:
        hueco = next((w for w in range(a, b + 1) if cuenta.get(w, 0) < limite), None)
        if hueco is None:
            return False
        cuenta[hueco] = cuenta.get(hueco, 0) + 1
    return True


class C1EnTresNiveles(unittest.TestCase):
    """B1(ii), con una IP, ventana 60 y límite 60. V1 es [60, 120) y V2 [120, 180)."""

    def filas(self, inicios, dur=0.05, estado=404):
        return [{"ip": "a", "inicio": t, "fin": t + dur, "estado": estado} for t in inicios]

    def ambiguas(self, n, inicio=119.99, fin=120.05):
        # Empiezan en V1 y terminan en V2: a = 1, b = 2.
        return [{"ip": "a", "inicio": inicio, "fin": fin, "estado": 404} for _ in range(n)]

    def v(self, filas):
        return L.veredicto_l3(L.contar_por_ip_ventana(filas, 60, 404), 60)

    def test_61_no_ambiguas_en_v1_es_falla(self):
        self.assertEqual(self.v(self.filas([60 + i * 0.4 for i in range(61)]))[0], "FALLA")
        # Control: 60 PASA.
        self.assertEqual(self.v(self.filas([60 + i * 0.4 for i in range(60)]))[0], "PASA")

    def test_59_59_y_3_ambiguas_no_tienen_asignacion(self):
        # 59 en V1 y 59 en V2 dejan 1 + 1 huecos para 3 ambiguas: ningún reparto cabe.
        v1, v2 = self.filas([60 + i * 0.5 for i in range(59)]), self.filas([121 + i * 0.5 for i in range(59)])
        veredicto, texto = self.v(v1 + v2 + self.ambiguas(3))
        self.assertEqual(veredicto, "FALLA")
        self.assertIn("ninguna asignacion factible", texto)
        self.assertIn("ventana 2", texto)
        # Control: con 2 ambiguas sí hay reparto (una a V1 y otra a V2), y la regla de
        # siempre da SIN CONCLUSION (V1: 59 + 2 = 61 > 60).
        veredicto, texto = self.v(v1 + v2 + self.ambiguas(2))
        self.assertEqual(veredicto, "SIN CONCLUSION")
        self.assertIn("solo pasan de 60", texto)

    def test_50_50_y_2_ambiguas_pasa(self):
        # V1: 50 + 2 = 52; V2: 50 + 2 de inicio = 52. Ninguna pasa de 60.
        filas = self.filas([60 + i * 0.5 for i in range(50)]) + self.filas([121 + i * 0.5 for i in range(50)])
        self.assertEqual(self.v(filas + self.ambiguas(2))[0], "PASA")

    def test_hasta_ambiguas_guarda_la_ventana_de_fin(self):
        cruza_429 = {"ip": "a", "inicio": 119.99, "fin": 120.05, "estado": 429}
        pares = L.contar_por_ip_ventana(self.ambiguas(1) + [cruza_429], 60, 404)
        self.assertEqual(pares[("a", 1)]["hasta_ambiguas"], [2])
        # Control: la 429 ambigua no entra (solo las aceptadas).
        pares = L.contar_por_ip_ventana([cruza_429], 60, 404)
        self.assertEqual(pares[("a", 1)]["hasta_ambiguas"], [])

    def test_asignacion_con_solo_no_ambiguas(self):
        self.assertEqual(L.asignacion_factible({1: 61}, [], 60), 1)
        # Control: 60 cabe.
        self.assertIsNone(L.asignacion_factible({1: 60}, [], 60))

    def test_una_aceptada_que_cruza_dos_fronteras(self):
        diez = self.filas([60 + i for i in range(10)])
        dos = [{"ip": "a", "inicio": 59.0, "fin": 121.0, "estado": 404}]   # a = 0, b = 2
        veredicto, texto = self.v(diez + dos)
        self.assertEqual(veredicto, "SIN CONCLUSION")
        self.assertIn("cruza dos fronteras", texto)
        # Control: la misma con fin en 61,0 (a = 0, b = 1) PASA.
        una = [{"ip": "a", "inicio": 59.0, "fin": 61.0, "estado": 404}]
        self.assertEqual(self.v(diez + una)[0], "PASA")

    def test_contraejemplo_edf_frente_a_voraz(self):
        ambiguas = [(1, 2), (2, 3), (1, 2)]
        # EDF: (1,2) a 1, (1,2) a 2, (2,3) a 3. Existe reparto.
        self.assertIsNone(L.asignacion_factible({}, ambiguas, 1))
        self.assertTrue(factible_por_fuerza_bruta({}, ambiguas, 1))
        # Control: el voraz por orden de lista pone (1,2) en 1 y (2,3) en 2, y la
        # tercera ya no cabe. Si no fallara, el caso no distinguiría EDF de un voraz.
        if factible_voraz_por_lista({}, ambiguas, 1):
            self.fail("SIN CONCLUSION: el contraejemplo no distingue EDF de un voraz")

    def test_fuerza_bruta_500_casos(self):
        # Semilla literal; hasta 4 ventanas con no ambiguas (de 0 a limite + 1, así que
        # también hay conflictos solo de no ambiguas), hasta 6 ambiguas con b = a + 1
        # o a + 2, y límite de 1 a 3. El enumerador de arriba es el oráculo.
        rnd = random.Random(20261126)
        factibles = infactibles = discrepa_voraz = 0
        for caso in range(500):
            limite = rnd.randint(1, 3)
            base = rnd.randint(0, 3)
            ventanas = rnd.sample(range(base, base + 4), rnd.randint(0, 4))
            no_ambiguas = {w: rnd.randint(0, limite + 1) for w in ventanas}
            ambiguas = []
            for _ in range(rnd.randint(0, 6)):
                a = rnd.randint(base, base + 3)
                ambiguas.append((a, a + rnd.choice((1, 2))))
            esperado = factible_por_fuerza_bruta(no_ambiguas, ambiguas, limite)
            obtenido = L.asignacion_factible(no_ambiguas, ambiguas, limite) is None
            self.assertEqual(obtenido, esperado, (caso, no_ambiguas, ambiguas, limite))
            factibles += esperado
            infactibles += not esperado
            discrepa_voraz += factible_voraz_por_lista(no_ambiguas, ambiguas, limite) != esperado
        # Controles: el generador fabrica los dos tipos de caso y al menos uno en el
        # que el voraz se equivoca. Si no, la prueba no discrimina.
        if not (factibles and infactibles and discrepa_voraz):
            self.fail(f"SIN CONCLUSION: el generador no discrimina (factibles {factibles}, infactibles "
                      f"{infactibles}, el voraz discrepa en {discrepa_voraz})")


ETIQUETAS_COMPOSE_VACIAS = ("--label", "com.docker.compose.project=", "--label", "com.docker.compose.service=")


def es_imagen_api(nodo):
    """La imagen de la API en una lista de argumentos: Name imagen o
    imagen_api, o un atributo .imagen (ej.imagen)."""
    return ((isinstance(nodo, ast.Name) and nodo.id in ("imagen", "imagen_api"))
            or (isinstance(nodo, ast.Attribute) and nodo.attr == "imagen"))


def sitios_docker_api(arbol):
    """(sitios vistos, líneas de los que no llevan *SIN_ETIQUETAS_COMPOSE):
    cada ast.List que empieza por "docker" y "run" o "create" y contiene la
    imagen de la API."""
    vistos, sin = 0, []
    for nodo in ast.walk(arbol):
        if not isinstance(nodo, ast.List) or len(nodo.elts) < 2:
            continue
        a, b = nodo.elts[:2]
        if not (isinstance(a, ast.Constant) and a.value == "docker" and isinstance(b, ast.Constant)
                and b.value in ("run", "create")):
            continue
        if not any(es_imagen_api(e) for e in nodo.elts):
            continue
        vistos += 1
        if not any(isinstance(e, ast.Starred) and isinstance(e.value, ast.Name) and e.value.id == "SIN_ETIQUETAS_COMPOSE"
                   for e in nodo.elts):
            sin.append(nodo.lineno)
    return vistos, sin


class EtiquetasDeComposeVacias(unittest.TestCase):
    """B3: todo docker run o create con la imagen de la API anula las etiquetas de compose."""

    def test_las_dos_constantes_valen_el_literal(self):
        self.assertEqual(L.SIN_ETIQUETAS_COMPOSE, ETIQUETAS_COMPOSE_VACIAS)
        self.assertEqual(sonda_descartes.SIN_ETIQUETAS_COMPOSE, ETIQUETAS_COMPOSE_VACIAS)

    def test_guarda_ast_de_los_sitios(self):
        directorio = pathlib.Path(L.__file__).resolve().parent
        resultados = {}
        for nombre in ("lanzar.py", "sonda_descartes.py"):
            arbol = ast.parse((directorio / nombre).read_text(encoding="utf-8"))
            resultados[nombre] = sitios_docker_api(arbol)
        # Control positivo: la guarda ve los sitios (Lector, control, cliente_control y,
        # desde la tanda 3, la sonda del login de B en lanzar.py; el servidor lento en
        # sonda_descartes.py). Si no, no prueba nada.
        if (resultados["lanzar.py"][0], resultados["sonda_descartes.py"][0]) != (4, 1):
            self.fail(f"SIN CONCLUSION: la guarda no ve los sitios ({resultados})")
        self.assertEqual(resultados["lanzar.py"][1], [])
        self.assertEqual(resultados["sonda_descartes.py"][1], [])

    def test_guarda_ast_rechaza_y_acepta(self):
        # Control negativo: sin el starred se rechaza; con él, se acepta.
        sin = ast.parse('ejecutar(["docker", "run", "--name", n, imagen])')
        self.assertEqual(sitios_docker_api(sin), (1, [1]))
        con = ast.parse('ejecutar(["docker", "run", *SIN_ETIQUETAS_COMPOSE, "--name", n, imagen])')
        self.assertEqual(sitios_docker_api(con), (1, []))


# =============================================================================
# Tanda 3 del bloque 1: conciliación con n, L6 x 3, sonda del login de B y
# franja de L7. Oráculos literales, escritos aquí; cada negativa con su control.
# =============================================================================
import datetime
import http.client
import re
import signal

# 2026-11-30 00:00:00 UTC (su control con datetime está en test_constante_w).
W = 1795996800
D = W
ADM = "WARNING canario.personal: EVENTO hashes_saturados etapa=admision"
INTERNO = "ERROR canario.personal: EVENTO hashes_saturados_interno etapa=interna"
EJECUTOR = "ERROR canario.personal: EVENTO ejecutor_no_disponible: motivo=cerrado"
SIN_CLAVE_PERSONAL = ("ERROR canario.rutas_personal: EVENTO empresa_sin_clave: una empresa activa no tiene clave de "
                      "cifrado")
SIN_CLAVE_DENUNCIAS = ("ERROR canario.rutas_denuncias: EVENTO empresa_sin_clave: una empresa activa no tiene clave de "
                       "cifrado")
# El PATRON_EVENTO_503 de antes de la tanda 3, copiado como literal (control).
PATRON_EVENTO_503_ANTERIOR = re.compile(
    r"EVENTO (?:limitador_no_disponible|hashes_saturados|limitador_cliente_invalido)")
SIN_E0 = {"k6": [], "sonda": None, "abandonadas": None}


def resumen(n, inicio, fin=None, extra=""):
    """Línea de resumen de saturación (entrada de la prueba, no oráculo)."""
    return (f"WARNING canario.personal: EVENTO hashes_saturados_resumen etapa=admision n={n} inicio={inicio} "
            f"fin={inicio + 60 if fin is None else fin}{extra}")


def ventanas_n(n_por_ventana, cotas=()):
    """{w: {"n", "cota_inferior"}} para conciliar_n."""
    return {w: {"n": n, "cota_inferior": w in cotas} for w, n in n_por_ventana.items()}


def seguros_en(w, cuantos):
    """`cuantos` 503 de hash seguros en la ventana w: (w + 10, w + 12,5),
    anotación [w + 12; w + 12,5]."""
    return [(w + 10.0, w + 12.5, "k6")] * cuantos


class GuardaSinProcesos:
    """Guarda contra Docker y git (PY-7, QA-N4): sustituye L.ejecutar y
    L.subprocess.Popen (las únicas puertas a procesos de lanzar.py) por una
    función que ANOTA la llamada y después lanza AssertionError. La excepción
    sola la podría tragar un except Exception del código probado (el anti-fuga
    de ejecutar_modo o el de main) y la prueba pasaría habiendo intentado tocar
    Docker; la lista no depende de que nadie capture nada, y el cleanup falla si
    no está vacía. Las pruebas que sustituyen ejecutar a propósito lo hacen
    después del setUp, por encima de la guarda."""

    def setUp(self):
        super().setUp()
        self.llamadas_reales = []

        def bloquear(*args, **kwargs):
            orden = args[0] if args else kwargs.get("args")
            self.llamadas_reales.append(list(orden)[:2] if isinstance(orden, (list, tuple)) else [orden])
            raise AssertionError("llamada real a Docker o git desde una prueba unitaria")
        for parche in (mock.patch.object(L, "ejecutar", bloquear), mock.patch.object(L.subprocess, "Popen", bloquear)):
            parche.start()
            self.addCleanup(parche.stop)
        self.addCleanup(self.comprobar_sin_llamadas_reales)

    def comprobar_sin_llamadas_reales(self):
        if self.llamadas_reales:
            self.fail(f"SIN CONCLUSION: llamada real a Docker o git: {self.llamadas_reales}")


class ConciliacionConN(GuardaSinProcesos, unittest.TestCase):
    """Conciliación con n (apartados 1 y 2 del brief de la tanda 3)."""

    def test_control_de_la_guarda(self):
        # La llamada se traga con un except Exception y aun así la lista la ve:
        # tragarla es justo lo que la guarda debe ver a través.
        with contextlib.suppress(Exception):
            L.ejecutar(["docker", "ps"])
        vistas = list(self.llamadas_reales)
        self.llamadas_reales.clear()
        if len(vistas) != 1:
            self.fail(f"SIN CONCLUSION: la guarda no ve las llamadas tragadas ({vistas})")
        self.assertEqual(vistas, [["docker", "ps"]])

    def test_constante_w(self):
        if datetime.datetime(2026, 11, 30, tzinfo=datetime.UTC).timestamp() != W:
            self.fail("SIN CONCLUSION: W no es 2026-11-30 00:00:00 UTC")
        self.assertEqual(W % 60, 0)

    def test_patron_de_admision_y_su_cola(self):
        encaje = L.PATRON_ADMISION.search(ADM)
        self.assertIsNotNone(encaje)
        self.assertEqual(encaje.group(1), "")
        self.assertEqual(L.parsear_saturacion(ADM), ("admision", None))
        # Con texto de más casa, pero es anómala (no desaparece en silencio).
        con_cola = ADM + " basura"
        self.assertEqual(L.PATRON_ADMISION.search(con_cola).group(1), " basura")
        self.assertEqual(L.parsear_saturacion(con_cola), ("anomala", None))

    def test_patron_de_resumen(self):
        texto = ("WARNING canario.personal: EVENTO hashes_saturados_resumen etapa=admision n=17 inicio=1795996860 "
                 "fin=1795996920")
        self.assertEqual(L.parsear_saturacion(texto), ("resumen", (17, 1795996860, 1795996920, False)))
        self.assertEqual(L.parsear_saturacion(texto + " parcial=1"), ("resumen", (17, 1795996860, 1795996920, True)))
        # inicio no alineado al minuto, y fin a 61 s: anómalas.
        self.assertEqual(L.parsear_saturacion(texto.replace("inicio=1795996860", "inicio=1795996861")
                                              .replace("fin=1795996920", "fin=1795996921")), ("anomala", None))
        self.assertEqual(L.parsear_saturacion(texto.replace("fin=1795996920", "fin=1795996921")), ("anomala", None))

    def test_prefijo_laxo_las_tres_son_anomalas(self):
        raras = [("WARNING canario.personal: EVENTO hashes_saturados_resumen etapa=admision n=-1 inicio=1795996860 "
                  "fin=1795996920"),
                 "WARNING canario.personal: EVENTO hashes_saturados etapa=otra",
                 "WARNING canario.personal: EVENTO hashes_saturados_otra x"]
        # Control: las tres casan el prefijo laxo y ningún estricto (si no, la prueba no ve nada).
        for texto in raras:
            if L.PATRON_SATURACION_LAXO.search(texto) is None or any(
                    patron.search(texto) for patron in (L.PATRON_ADMISION, L.PATRON_RESUMEN, L.PATRON_INTERNO)):
                self.fail(f"SIN CONCLUSION: la línea no ejercita el prefijo laxo: {texto!r}")
        v = L.ventanas_saturacion([(W + 1.0, texto) for texto in raras])
        self.assertEqual(len(v["anomalas"]), 3)
        self.assertEqual(v["ventanas"], {})

    def test_separacion_de_los_patrones(self):
        self.assertIsNone(L.PATRON_ADMISION.search(resumen(5, W)))
        self.assertIsNone(L.PATRON_ADMISION.search(INTERNO))
        self.assertIsNone(L.PATRON_RESUMEN.search(ADM))
        # Control: cada uno casa la suya.
        self.assertIsNotNone(L.PATRON_ADMISION.search(ADM))
        self.assertIsNotNone(L.PATRON_RESUMEN.search(resumen(5, W)))
        self.assertIsNotNone(L.PATRON_INTERNO.search(INTERNO))

    def test_patron_uno_a_uno_y_sus_clases(self):
        # Control: el patrón de antes SÍ casaba la admisión (si no, no se distingue el cambio).
        if PATRON_EVENTO_503_ANTERIOR.search(ADM) is None:
            self.fail("SIN CONCLUSION: el patrón anterior no casa la admisión")
        for texto in (INTERNO, EJECUTOR, SIN_CLAVE_PERSONAL):
            self.assertIsNotNone(L.PATRON_503_UNO_A_UNO.search(texto), texto)
        self.assertIsNone(L.PATRON_503_UNO_A_UNO.search(ADM))
        self.assertIsNone(L.PATRON_503_UNO_A_UNO.search(resumen(5, W)))
        self.assertIn(L.clase_503(INTERNO), L.CLASES_SOLO_HASH)
        self.assertIn(L.clase_503(EJECUTOR), L.CLASES_SOLO_HASH)
        self.assertEqual(L.clase_503(SIN_CLAVE_PERSONAL), "empresa_sin_clave")
        self.assertNotIn("empresa_sin_clave", L.CLASES_SOLO_HASH)
        self.assertEqual(L.RUTAS_HASH, ("login_email",))

    def test_senales_fija_el_limite_de_palabra(self):
        # Pin de H1 (P2: H1 no cambia): SENALES solo casa la admisión.
        patron = dict(L.SENALES)["hashes_saturados"]
        self.assertIsNotNone(patron.search(ADM))
        self.assertIsNone(patron.search(resumen(5, W)))
        self.assertIsNone(patron.search(INTERNO))
        # Control: sin \b, el patrón sí casa el resumen.
        if re.compile(r"EVENTO hashes_saturados").search(resumen(5, W)) is None:
            self.fail("SIN CONCLUSION: el patrón sin \\b no casa el resumen")

    def test_h2_primera_s_es_la_de_la_admision(self):
        # QA-A4b y QA-N1: a = W - 1 y primera_s = primera - a - 1, así que una
        # admisión en W + 50 da 50,0 aunque el resumen esté antes, en W + 30.
        def primera(senales=None):
            res = {"principal": {"ventana_ms": [W * 1000, (W + 120) * 1000]}}
            with contextlib.ExitStack() as pila:
                if senales is not None:
                    pila.enter_context(mock.patch.object(L, "SENALES", senales))
                L.senales_escalon([(W + 30.0, resumen(5, W)), (W + 50.0, ADM)], {}, res, [])
            return res["senales"]["hashes_saturados"]["primera_s"]
        self.assertEqual(primera(), 50.0)
        sin_b = tuple((n, re.compile(r"EVENTO hashes_saturados") if n == "hashes_saturados" else pt)
                      for n, pt in L.SENALES)
        if primera(sin_b) != 30.0:
            self.fail("SIN CONCLUSION: sin \\b la prueba no ve el resumen")

    def test_ventanas_una_admision_y_su_resumen(self):
        v = L.ventanas_saturacion([(W + 61.0, ADM), (W + 120.5, resumen(100, W + 60))])
        self.assertEqual(list(v["ventanas"]), [W + 60])
        self.assertEqual(v["ventanas"][W + 60]["n"], 100)
        self.assertFalse(v["ventanas"][W + 60]["cota_inferior"])

    def test_ventanas_resumenes_del_mismo_inicio_se_suman(self):
        v = L.ventanas_saturacion([(W + 5.0, ADM), (W + 6.0, ADM), (W + 60.1, resumen(3, W)),
                                   (W + 60.2, resumen(4, W))])
        self.assertEqual(v["ventanas"][W]["n"], 7)
        # Control: un resumen n=4 y una admisión dan 4.
        self.assertEqual(L.ventanas_saturacion([(W + 5.0, ADM), (W + 60.2, resumen(4, W))])["ventanas"][W]["n"], 4)

    def test_ventanas_perdidos_y_cota_inferior(self):
        v = L.ventanas_saturacion([(W + 5.0, ADM)])
        self.assertEqual((v["ventanas"][W]["n"], v["perdidos"], v["ventanas"][W]["cota_inferior"]), (1, 1, True))
        v = L.ventanas_saturacion([(W + 5.0, ADM), (W + 6.0, ADM), (W + 60.1, resumen(5, W))])
        self.assertEqual((v["ventanas"][W]["n"], v["perdidos"], v["ventanas"][W]["cota_inferior"]), (6, 1, True))
        # Control: una admisión y un resumen n=5 no son cota inferior.
        v = L.ventanas_saturacion([(W + 5.0, ADM), (W + 60.1, resumen(5, W))])
        self.assertEqual((v["ventanas"][W]["n"], v["perdidos"], v["ventanas"][W]["cota_inferior"]), (5, 0, False))

    def test_ventanas_una_anomala_no_suma(self):
        v = L.ventanas_saturacion([(W + 5.0, ADM), (W + 60.1, resumen(5, W)), (W + 121.0, resumen(9, W + 61))])
        self.assertEqual((v["ventanas"][W]["n"], len(v["anomalas"])), (5, 1))
        # Control: con el segundo resumen bien formado (inicio=W), n = 14.
        v = L.ventanas_saturacion([(W + 5.0, ADM), (W + 60.1, resumen(5, W)), (W + 60.2, resumen(9, W))])
        self.assertEqual((v["ventanas"][W]["n"], len(v["anomalas"])), (14, 0))

    def test_ventanas_heuristica_de_la_latencia_del_log(self):
        # Admisión a 0,4 s del minuto W + 120, sin resumen propio, y W + 60 con un
        # resumen y ninguna admisión: se atribuye a W + 60.
        v = L.ventanas_saturacion([(W + 120.4, ADM), (W + 120.5, resumen(5, W + 60))])
        self.assertEqual(v["ventanas"][W + 60]["admisiones"], 1)
        self.assertNotIn(W + 120, v["ventanas"])
        # Control: a 1,5 s se queda en W + 120.
        v = L.ventanas_saturacion([(W + 121.5, ADM), (W + 120.5, resumen(5, W + 60))])
        self.assertEqual((v["ventanas"][W + 120]["admisiones"], v["ventanas"][W + 60]["admisiones"]), (1, 0))
        # QA-A4c: con resumen propio en W + 120, se queda.
        v = L.ventanas_saturacion([(W + 120.4, ADM), (W + 120.5, resumen(5, W + 60)), (W + 180.5, resumen(3, W + 120))])
        self.assertEqual((v["ventanas"][W + 120]["admisiones"], v["ventanas"][W + 60]["admisiones"]), (1, 0))
        # QA-N7, tercera condición: W + 60 ya tiene su admisión (los resúmenes no
        # superan a las admisiones): se queda en W + 120.
        v = L.ventanas_saturacion([(W + 61.0, ADM), (W + 120.4, ADM), (W + 120.5, resumen(5, W + 60))])
        self.assertEqual((v["ventanas"][W + 120]["admisiones"], v["ventanas"][W + 60]["admisiones"]), (1, 1))

    def test_emparejar_503_devuelve_los_indices_de_la_entrada(self):
        desordenada = L.emparejar_503([(200.0, 200.4), (100.0, 100.5)], [100.2])
        ordenada = L.emparejar_503([(100.0, 100.5), (200.0, 200.4)], [100.2])
        # Control: si las dos dieran lo mismo, la prueba no distinguiría el índice de la lista ordenada.
        if desordenada == ordenada:
            self.fail("SIN CONCLUSION: la entrada desordenada y la ordenada dan los mismos índices")
        self.assertEqual(desordenada, ({1}, {0}))
        self.assertEqual(ordenada, ({0}, {0}))
        # Dos 503 iguales: gana el primero de la entrada (sorted es estable).
        self.assertEqual(L.emparejar_503([(100.0, 100.5), (100.0, 100.5)], [100.2]), ({0}, {0}))

    def test_dos_pasos_evitan_el_robo(self):
        # QA-A3: víctima seguimiento (W+18,0; W+28,1), login sin línea (W+17,0;
        # W+26,5) y una línea SIN CONEXION: PoolTimeout en W+28,05.
        victima, login = (W + 18.0, W + 28.1, "k6"), (W + 17.0, W + 26.5, "k6")
        linea = W + 28.05
        # Control: el voraz único de antes (emparejar_503 reproduce el de
        # conciliar_503, :4390-4396, y tiene su prueba propia) empareja la línea
        # con el login. Si no, el caso no ejercita el robo.
        if L.emparejar_503([victima, login], [linea])[0] != {1}:
            self.fail("SIN CONCLUSION: el voraz único no roba en este caso")
        c = L.conciliar_uno_a_uno([victima], [login], [(linea, L.clase_503("SIN CONEXION: PoolTimeout"))])
        self.assertEqual((c["e1"], c["k"], c["u"], c["hash_libres"]), (1, 0, 0, [0]))

    def test_empresa_sin_clave_de_una_victima_va_al_paso_1(self):
        # QA-N2: denuncia (W+30,0; W+30,4), login (W+29,0; W+31,5), línea en W+30,35.
        denuncia, login = (W + 30.0, W + 30.4, "k6"), (W + 29.0, W + 31.5, "k6")
        lineas = [(W + 30.35, L.clase_503(SIN_CLAVE_DENUNCIAS))]
        c = L.conciliar_uno_a_uno([denuncia], [login], lineas)
        self.assertEqual((c["e1"], c["k"], c["hash_libres"]), (1, 0, [0]))
        # Control: con la clase marcada solo_hash, la línea va al login (k = 1).
        with mock.patch.object(L, "CLASES_SOLO_HASH", L.CLASES_SOLO_HASH | {"empresa_sin_clave"}):
            marcada = L.conciliar_uno_a_uno([denuncia], [login], lineas)
        if marcada["k"] != 1:
            self.fail("SIN CONCLUSION: la prueba no ve la clasificación solo_hash")
        self.assertEqual((marcada["e1"], marcada["hash_libres"]), (0, []))

    def test_conciliar_n_seguro_y_ambiguo(self):
        # Control coherente del anexo: (W+10; W+12,5) seguro en W; (W+58,5; W+61)
        # con anotación [W+60,5; W+61] seguro en W+60; (W+57,5; W+60,5) ambiguo.
        c = L.conciliar_n([(W + 10.0, W + 12.5, "k6")], SIN_E0, {}, 0, 0)
        self.assertEqual((c["seguros"], c["ambiguos"], c["ventanas_no_cuadran"]), (1, 0, [(W, 1, 0, 0, False)]))
        c = L.conciliar_n([(W + 58.5, W + 61.0, "k6")], SIN_E0, {}, 0, 0)
        self.assertEqual((c["seguros"], c["ambiguos"], c["ventanas_no_cuadran"]), (1, 0, [(W + 60, 1, 0, 0, False)]))
        c = L.conciliar_n([(W + 57.5, W + 60.5, "k6")], SIN_E0, {}, 0, 0)
        self.assertEqual((c["seguros"], c["ambiguos"]), (0, 1))

    def test_conciliar_n_cuadra_y_no_cuadra(self):
        self.assertEqual(L.conciliar_n(seguros_en(W, 3), SIN_E0, ventanas_n({W: 3}), 0, 0)["resultado"], "cuadra")
        self.assertEqual(L.conciliar_n(seguros_en(W, 3), SIN_E0, ventanas_n({W: 2}), 0, 0)["resultado"], "NO CUADRA")
        # Control: {W: 4} con 3 seguros y un ambiguo que toca W cuadra; sin el ambiguo, no.
        ambiguo = [(W + 57.5, W + 60.5, "k6")]
        self.assertEqual(L.conciliar_n(seguros_en(W, 3) + ambiguo, SIN_E0, ventanas_n({W: 4}), 0, 0)["resultado"],
                         "cuadra")
        self.assertEqual(L.conciliar_n(seguros_en(W, 3), SIN_E0, ventanas_n({W: 4}), 0, 0)["resultado"], "NO CUADRA")

    def test_conciliar_n_cota_inferior(self):
        # QA-M3: W con 1 admisión y sin resumen (n = 1, cota inferior) y 3 seguros.
        cota = L.ventanas_saturacion([(W + 5.0, ADM)])["ventanas"]
        c = L.conciliar_n(seguros_en(W, 3), SIN_E0, cota, 0, 0)
        self.assertEqual(c["ventanas_no_cuadran"], [])
        self.assertEqual(c["resultado"], "cuadra")
        # Control: con un resumen n=1 de W ya no es cota inferior: NO CUADRA.
        sin_cota = L.ventanas_saturacion([(W + 5.0, ADM), (W + 60.2, resumen(1, W))])["ventanas"]
        self.assertEqual(L.conciliar_n(seguros_en(W, 3), SIN_E0, sin_cota, 0, 0)["resultado"], "NO CUADRA")

    def test_conciliar_n_incertidumbre_del_uno_a_uno(self):
        c = L.conciliar_n(seguros_en(W, 3), SIN_E0, ventanas_n({W: 2}), 0, 1)
        self.assertEqual(c["resultado"], "cuadra solo con la incertidumbre del uno a uno (k 0, u 1, z 0 = k6 0)")
        # Control: con u = 0, NO CUADRA.
        self.assertEqual(L.conciliar_n(seguros_en(W, 3), SIN_E0, ventanas_n({W: 2}), 0, 0)["resultado"], "NO CUADRA")

    def test_conciliar_n_estados_0_de_k6(self):
        fila_0 = {"inicio": W + 30.0, "fin": W + 45.0, "estado": 0, "nombre": "login_email"}
        c = L.conciliar_n(seguros_en(W, 2), {"k6": [fila_0], "sonda": None, "abandonadas": None},
                          ventanas_n({W: 3}), 0, 0)
        self.assertEqual(c["resultado"], "cuadra solo con la incertidumbre del uno a uno (k 0, u 0, z 1 = k6 1)")
        self.assertEqual((c["z"]["total"], c["z"]["k6"]), (1, 1))
        # Control: sin esa fila, NO CUADRA.
        self.assertEqual(L.conciliar_n(seguros_en(W, 2), SIN_E0, ventanas_n({W: 3}), 0, 0)["resultado"], "NO CUADRA")

    def test_conciliar_n_estados_0_y_abandonadas_de_la_sonda(self):
        # PY-16 y QA-N8.
        respuesta_0 = {"estado": 0, "inicio": W + 30.0, "fin": W + 45.0, "retry_after": None,
                       "error": "TimeoutError"}
        c = L.conciliar_n(seguros_en(W, 2), {"k6": [], "sonda": [respuesta_0], "abandonadas": 0}, ventanas_n({W: 3}),
                          0, 0)
        self.assertEqual(c["resultado"], "cuadra solo con la incertidumbre del uno a uno (k 0, u 0, z 1 = k6 0 + "
                                         "sonda 1 + abandonadas 0)")
        c = L.conciliar_n(seguros_en(W, 2), {"k6": [], "sonda": [], "abandonadas": 1}, ventanas_n({W: 3}), 0, 0)
        self.assertEqual(c["resultado"], "cuadra solo con la incertidumbre del uno a uno (k 0, u 0, z 1 = k6 0 + "
                                         "sonda 0 + abandonadas 1)")
        # Control: sin ninguna de las dos, NO CUADRA.
        c = L.conciliar_n(seguros_en(W, 2), {"k6": [], "sonda": [], "abandonadas": 0}, ventanas_n({W: 3}), 0, 0)
        self.assertEqual(c["resultado"], "NO CUADRA")

    def test_conciliar_n_precedencia(self):
        # QA-N3: {W: 2, W+60: 2} con 3 seguros en W y 1 en W+60 (total 4 <= 4 <= 4).
        seguro_60 = [(W + 58.5, W + 61.0, "k6")]
        c = L.conciliar_n(seguros_en(W, 3) + seguro_60, SIN_E0, ventanas_n({W: 2, W + 60: 2}), 0, 0)
        self.assertEqual(c["resultado"], "cuadra en el total, no en 2 ventanas")
        self.assertEqual([x[0] for x in c["ventanas_no_cuadran"]], [W, W + 60])
        # Control: 2 seguros en W y 2 en W+60 cuadran del todo.
        c = L.conciliar_n(seguros_en(W, 2) + seguro_60 * 2, SIN_E0, ventanas_n({W: 2, W + 60: 2}), 0, 0)
        self.assertEqual(c["resultado"], "cuadra")
        # Y {W: 2}, 3 seguros y u = 1 sigue en el resultado 3 (el 2 nunca sale peor que el 3).
        c = L.conciliar_n(seguros_en(W, 3), SIN_E0, ventanas_n({W: 2}), 0, 1)
        self.assertTrue(c["resultado"].startswith("cuadra solo con la incertidumbre del uno a uno"))

    def test_conciliar_n_fuera_de_la_carga(self):
        # W + 180 ([W+180; W+240)) con n = 3 no toca la carga [W+10; W+40]: n fuera 3.
        ventanas = ventanas_n({W: 2, W + 180: 3})
        self.assertEqual(L.conciliar_n(seguros_en(W, 2), SIN_E0, ventanas, 0, 0, (W + 10.0, W + 40.0))["fuera"], 3)
        # Control: con la carga hasta W + 200 la ventana la toca y no hay nada fuera.
        self.assertEqual(L.conciliar_n(seguros_en(W, 2), SIN_E0, ventanas, 0, 0, (W + 10.0, W + 200.0))["fuera"], 0)

    def test_conciliar_n_rapidos(self):
        c = L.conciliar_n([(W + 10.0, W + 11.5, "k6")], SIN_E0, {}, 0, 0)
        self.assertEqual((c["rapidos"], c["seguros"], c["ambiguos"]), (1, 0, 0))
        # Control: con fin = inicio + 2,0 ya no es rápido (frontera literal).
        c = L.conciliar_n([(W + 10.0, W + 12.0, "k6")], SIN_E0, {}, 0, 0)
        self.assertEqual((c["rapidos"], c["seguros"]), (0, 1))

    # --- informar_503 de extremo a extremo (QA-A4f) ------------------------------
    LOG_E2E = ("2026-11-30T00:00:12.010000000Z WARNING canario.personal: EVENTO hashes_saturados etapa=admision\n"
               "2026-11-30T00:00:28.050000000Z WARNING canario.frontera_http: SIN CONEXION: PoolTimeout\n"
               "2026-11-30T00:00:32.450000000Z WARNING canario.frontera_http: SIN CONEXION: PoolTimeout\n"
               "2026-11-30T00:01:00.020000000Z WARNING canario.personal: EVENTO hashes_saturados_resumen "
               "etapa=admision n=2 inicio=1795996800 fin=1795996860\n")

    @staticmethod
    def filas_e2e():
        return [{"inicio": W + 10.000, "fin": W + 12.050, "estado": 503, "nombre": "login_email"},     # r0
                {"inicio": W + 15.000, "fin": W + 17.030, "estado": 503, "nombre": "login_email"},     # r1
                {"inicio": W + 18.000, "fin": W + 28.100, "estado": 503, "nombre": "seguimiento"},     # r2
                {"inicio": W + 20.000, "fin": W + 32.500, "estado": 503, "nombre": "login_email"},     # r3
                {"inicio": W + 40.0, "fin": W + 40.3, "estado": 401, "nombre": "login_email"}]         # r4

    def informar(self, log, filas, log_api_completo=True, sonda=None):
        lineas = []
        with tempfile.TemporaryDirectory() as d, mock.patch.object(L, "p", lineas.append):
            if log is not None:
                (pathlib.Path(d) / "log_api.txt").write_text(log, encoding="utf-8", newline="\n")
            L.informar_503(filas, pathlib.Path(d), log_api_completo, sonda=sonda)
        return lineas

    def test_informar_503_de_extremo_a_extremo(self):
        # Oráculo a mano: paso 1, la línea de 28,05 va a r2; paso 2, la de 32,45
        # va a r3 (k = 1). r0 y r1 quedan sin línea y son seguros en W; n = 2.
        lineas = self.informar(self.LOG_E2E, self.filas_e2e())
        self.assertEqual(len(lineas), 2, lineas)
        for trozo in ("4 respuestas 503", "2 lineas uno a uno", "1 emparejadas con rutas sin hash, 1 con rutas de hash",
                      "2 503 sin linea", "0 lineas sin 503"):
            self.assertIn(trozo, lineas[0])
        self.assertIn("seguros 2, ambiguos 0, n 2", lineas[1])
        self.assertIn("2 <= 2 <= 2 cuadra;", lineas[1])
        # Control: sin la línea de 32,45, r3 (anotación [W+22; W+32,5]) es seguro
        # en W: seguros 3 y NO CUADRA (u = 0, k = 0).
        log = "".join(x + "\n" for x in self.LOG_E2E.splitlines() if "00:00:32" not in x)
        lineas = self.informar(log, self.filas_e2e())
        self.assertIn("seguros 3, ambiguos 0, n 2", lineas[1])
        self.assertIn("NO CUADRA", lineas[1])

    def test_ausencias_y_log_incompleto(self):
        filas = self.filas_e2e()
        ausente = self.informar(None, filas)
        self.assertEqual(ausente, ["   informacion (H14): log_api.txt ausente: sin dato"])
        self.assertFalse(any("n 0" in x for x in ausente))
        # Control: con un log_api.txt vacío sí hay medida, n 0.
        vacio = self.informar("", filas)
        self.assertIn("n 0 (", vacio[1])
        # Con log_api_completo=False y un log con datos: incompleto, sin dato.
        self.assertEqual(self.informar(self.LOG_E2E, filas, log_api_completo=False),
                         ["   informacion (H14): log_api.txt incompleto: sin dato"])

    def test_informar_503_sin_rutas_de_hash(self):
        # L3: sin rutas de hash, la línea de hash solo da n.
        filas = [{"inicio": W + 18.0, "fin": W + 28.1, "estado": 503, "nombre": "seguimiento"}]
        lineas = self.informar(self.LOG_E2E, filas)
        self.assertEqual(lineas[1], "   informacion (H14, hash): sin rutas de hash en esta prueba; n 2")
        # Control: con una fila del login, la línea de hash concilia.
        self.assertIn("seguros", self.informar(self.LOG_E2E, self.filas_e2e())[1])

    def test_leer_log_api(self):
        with tempfile.TemporaryDirectory() as d:
            carpeta = pathlib.Path(d)
            self.assertIsNone(L.leer_log_api(carpeta))
            ruta = carpeta / "log_api.txt"
            ruta.write_text("2026-11-30T00:00:12.010000000Z WARNING x: y\nsin marca\n", encoding="utf-8", newline="\n")
            with mock.patch.object(pathlib.Path, "read_text", side_effect=OSError("simulado")):
                self.assertIsNone(L.leer_log_api(ruta))
            # Control: el fichero se lee, con la línea sin marca contada.
            leido = L.leer_log_api(ruta)
        self.assertEqual(len(leido["lineas"]), 1)
        self.assertEqual(leido["lineas"][0][1], "WARNING x: y")
        self.assertEqual(leido["sin_marca"], 1)

    def test_cotas_por_fase_del_anexo(self):
        # t0 = W + 30; INUNDACION [0, 120) y RECUPERACION [120, 240): ventanas de
        # fase [W+29; W+151] y [W+149; W+271]. Ventanas: W+60 con n=50 y admisión
        # en W+61; W+120 con n=8 y admisión en W+125. A mano:
        #   INUNDACION: W+60 entera dentro, cierta 50; W+120 solapa con su
        #   admisión dentro, cierta 1 y posible 7: [51; 58].
        #   RECUPERACION: W+120 solapa con su admisión fuera: [0; 8].
        fases = [{"nombre": "carga", "desde_s": 0, "hasta_s": 120}, {"nombre": "recup", "desde_s": 120, "hasta_s": 240}]

        def cotas(admision_120):
            v = L.ventanas_saturacion([(W + 61.0, ADM), (W + 120.5, resumen(50, W + 60)), (admision_120, ADM),
                                       (W + 180.5, resumen(8, W + 120))])
            return L.cotas_saturacion_por_fase(v["ventanas"], fases, W + 30)
        c = cotas(W + 125.0)
        self.assertEqual(c["carga"], {"cierta": 51, "posible": 7, "o_mas": False})
        self.assertEqual(c["recup"], {"cierta": 0, "posible": 8, "o_mas": False})
        # Control: con la admisión en W+150 (dentro de las dos), la RECUPERACION
        # pasa a [1; 8]; si no cambia, la regla de la admisión no se ejercita.
        control = cotas(W + 150.0)
        if control["recup"] == c["recup"]:
            self.fail("SIN CONCLUSION: la regla de la admisión no se ejercita")
        self.assertEqual(control["recup"], {"cierta": 1, "posible": 7, "o_mas": False})

    def test_sonda_incompleta_en_h14(self):
        # QA-N8: con la sonda completa, su 503 (W+20; W+22,5) es un tercer seguro
        # en W frente a n = 2: NO CUADRA. Incompleta, la línea de hash es "sin dato".
        log = "".join(x + "\n" for x in self.LOG_E2E.splitlines() if "SIN CONEXION" not in x)
        filas = self.filas_e2e()[:2]
        respuesta = {"estado": 503, "inicio": W + 20.0, "fin": W + 22.5, "retry_after": "5"}
        completa = {"respuestas": [respuesta], "z_sonda": [], "abandonadas": 0, "completa": True, "motivo": None,
                    "rm_confirmado": True}
        incompleta = {**completa, "completa": False, "motivo": "codigo 137"}
        self.assertEqual(self.informar(log, filas, sonda=incompleta)[1],
                         "   informacion (H14, hash): sin dato (sonda del login de B incompleta: codigo 137)")
        # Control: la misma sonda completa da su resultado.
        self.assertIn("NO CUADRA", self.informar(log, filas, sonda=completa)[1])
        # Sin confirmar el borrado tras un run fallido: posible tráfico fuera de registro.
        self.assertEqual(self.informar(log, filas, sonda={**incompleta, "rm_confirmado": False})[1],
                         "   informacion (H14, hash): sin dato (posible trafico de la sonda fuera de registro)")
        # D2 (sonda=None, QA-B9): {W: 2} y 2 seguros, cuadra, sin la palabra sonda.
        sin_sonda = self.informar(log, filas, sonda=None)[1]
        self.assertIn("2 <= 2 <= 2 cuadra;", sin_sonda)
        self.assertNotIn("sonda", sin_sonda)


def combinar(*evs, globales=()):
    return L.combinar_l6(list(evs), list(globales))


class L6TresRepeticiones(GuardaSinProcesos, unittest.TestCase):
    """L6 x 3 (P-L6, P3 y P-B; apartado 3 del brief de la tanda 3)."""

    def setUp(self):
        super().setUp()
        self.pasa = veredicto(datos_l6())[1]
        self.falla = veredicto(datos_l6(conciliacion={"falla": ["C1 sin pareja"], "sin_conclusion": []}))[1]
        self.no_lleno = veredicto(datos_l6(lineas_oom=[], t_rp=None, i2=None, legitimo=legitimo_con(desde=100.0)))[1]
        self.q3 = veredicto(datos_l6(lineas_oom=[]))[1]
        # Control positivo del bloque: 3 x PASA tiene que dar PASA.
        if combinar(self.pasa, self.pasa, self.pasa) != ("PASA", []):
            self.fail("SIN CONCLUSION: el combinador no da PASA con 3 PASA")

    def test_tres_pasa_es_pasa(self):
        self.assertEqual(combinar(self.pasa, self.pasa, self.pasa), ("PASA", []))

    def test_una_falla_del_oraculo_es_falla_con_su_repeticion(self):
        v, motivos = combinar(self.pasa, self.pasa, self.falla)
        self.assertEqual(v, "FALLA")
        self.assertEqual(motivos, ["repeticion 3: C1 sin pareja"])

    def test_no_se_lleno_impide_el_ok(self):
        self.assertEqual(combinar(self.pasa, self.pasa, self.no_lleno)[0], "NO SE LLENO (H5 refutada)")

    def test_la_falla_va_antes_que_no_se_lleno(self):
        self.assertEqual(combinar(self.falla, self.no_lleno, self.pasa)[0], "FALLA")

    def test_no_se_lleno_con_sin_conclusion_nombra_las_dos(self):
        # P-B: NO_SE_LLENO gana, y la línea nombra las dos causas con su repetición.
        v, motivos = combinar(self.pasa, self.no_lleno, self.q3)
        self.assertEqual(v, "NO SE LLENO (H5 refutada)")
        texto = "; ".join(motivos)
        self.assertIn("repeticion 2: NO SE LLENO (H5 refutada)", texto)
        self.assertIn("ademas repeticion 3: SIN CONCLUSION del oraculo", texto)
        lineas = []
        with mock.patch.object(L, "p", lineas.append), \
                mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False}):
            L.emitir_l6([{"ev": self.pasa}, {"ev": self.no_lleno}, {"ev": self.q3}], [], False)
            self.assertTrue(L.estado["sin_conclusion"])
        final = [x for x in lineas if x.startswith("l6: ")]
        self.assertEqual(len(final), 1)
        self.assertIn("repeticion 2: NO SE LLENO (H5 refutada)", final[0])
        self.assertIn("ademas repeticion 3: SIN CONCLUSION del oraculo", final[0])
        self.assertTrue(final[0].endswith("(3 de 3 repeticiones, J1)"))
        # Control: PASA, NO_SE_LLENO, PASA no lleva "ademas".
        self.assertNotIn("ademas", "; ".join(combinar(self.pasa, self.no_lleno, self.pasa)[1]))

    def test_una_sin_conclusion_del_oraculo_es_sin_conclusion(self):
        v, motivos = combinar(self.pasa, self.pasa, self.q3)
        self.assertEqual(v, "SIN CONCLUSION")
        self.assertEqual(motivos[0], "solo 2 repeticiones con PASA de 3 (J1)")
        self.assertTrue(any(m.startswith("repeticion 3: ") and "Q3" in m for m in motivos), motivos)

    def test_la_validez_gana_a_pasa_y_a_falla(self):
        con_fallo = veredicto(datos_l6(validez=[L.fallo("fallo de validez de prueba")]))[1]
        self.assertEqual(combinar(self.pasa, con_fallo, self.pasa)[0], "SIN CONCLUSION")
        self.assertEqual(combinar(self.pasa, con_fallo, self.falla)[0], "SIN CONCLUSION")
        self.assertEqual(combinar(self.pasa, self.pasa, self.pasa, globales=[L.fallo("anti-fuga")])[0],
                         "SIN CONCLUSION")

    def test_la_muerte_gana_a_todo(self):
        muerte = veredicto(datos_l6(muertes=["FALLA"]))[1]
        oom_vm = veredicto(datos_l6(muertes=["SIN CONCLUSION"]))[1]
        self.assertEqual(combinar(self.pasa, muerte, self.pasa)[0], "FALLA")
        self.assertEqual(combinar(self.pasa, oom_vm, self.pasa)[0], "SIN CONCLUSION")

    def test_con_menos_de_tres(self):
        self.assertEqual(combinar(self.pasa, self.pasa)[0], "SIN CONCLUSION")
        self.assertEqual(combinar(self.pasa, self.pasa)[1][0], "solo 2 repeticiones con PASA de 3 (J1)")
        # "Con menos de 3" está por debajo de la FALLA del oráculo: con 2 y una FALLA, FALLA.
        self.assertEqual(combinar(self.pasa, self.falla)[0], "FALLA")

    def emitir(self, hechas):
        lineas = []
        with mock.patch.object(L, "p", lineas.append), \
                mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False}):
            L.emitir_l6(hechas, [], False)
        return lineas

    def test_ventana_utc_por_repeticion(self):
        # QA-B6: inicio_vm = W + 9 h y fin_vm = W + 10 h 30 min.
        lineas = self.emitir([{"ev": self.pasa, "inicio_vm": W + 9 * 3600, "fin_vm": W + 10 * 3600 + 1800}])
        self.assertIn("   repeticion 1, ventana UTC: 09:00:00 a 10:30:00", lineas)
        # Control: sin inicio_vm, sin medir.
        lineas = self.emitir([{"ev": self.pasa, "inicio_vm": None, "fin_vm": W + 10 * 3600 + 1800}])
        self.assertIn("   repeticion 1, ventana UTC: sin medir", lineas)

    def test_repeticiones_l6(self):
        self.assertEqual(L.repeticiones_l6(False, None), (3, None))
        self.assertEqual(L.repeticiones_l6(False, 3), (3, None))
        # El 4 está para que un mutante "pedidas < 3" no pase.
        for pedidas in (1, 2, 4):
            self.assertEqual(L.repeticiones_l6(False, pedidas)[1],
                             "L6 se mide con 3 repeticiones (P-L6): --repeticiones 3")
        self.assertEqual(L.repeticiones_l6(True, None), (1, None))
        self.assertEqual(L.repeticiones_l6(True, 3), (3, None))
        self.assertEqual(L.repeticiones_l6(True, 1), (1, None))
        for pedidas in (2, 4):
            self.assertEqual(L.repeticiones_l6(True, pedidas)[1], "el humo de L6 admite 1 o 3 repeticiones")

    class Fin(Exception):
        pass

    class Propia(Exception):
        pass

    def main_con(self, argv, estado_git=None, repeticiones_l6=None, lineas=None):
        """main hasta la PARADA o hasta estado_git (el primer paso con git): más
        allá, main toca git, docker info, tres mkdtemp, BASE (global) y
        terminar(), que escribe en %TEMP%. `lineas` recoge lo impreso también
        si main sale con una excepción."""
        lineas = [] if lineas is None else lineas

        def fin():
            raise self.Fin()

        def git_no():
            self.fail("main ha llegado a estado_git: la PARADA no va antes de git")
        with contextlib.ExitStack() as pila:
            for parche in (mock.patch.object(sys, "argv", argv), mock.patch.object(L, "p", lineas.append),
                           mock.patch.object(L, "terminar_con_parada", fin),
                           mock.patch.object(L, "estado_git", estado_git or git_no)):
                pila.enter_context(parche)
            if repeticiones_l6 is not None:
                pila.enter_context(mock.patch.object(L, "repeticiones_l6", repeticiones_l6))
            try:
                L.main()
            except self.Fin:
                pass
        return lineas

    def test_main_paradas_de_l6(self):
        self.assertIn("PARADA: L6 se mide con 3 repeticiones (P-L6): --repeticiones 3",
                      self.main_con(["lanzar.py", "--l6", "--repeticiones", "1"]))
        self.assertIn("PARADA: el humo de L6 admite 1 o 3 repeticiones",
                      self.main_con(["lanzar.py", "--l6", "--humo", "--repeticiones", "2"]))
        # Control de que main usa la función.
        self.assertIn("PARADA: motivo de prueba",
                      self.main_con(["lanzar.py", "--l6", "--repeticiones", "3"],
                                    repeticiones_l6=lambda humo, pedidas: (3, "motivo de prueba")))

    def test_main_l6_sin_parada_llega_a_git_con_el_valor_crudo(self):
        # QA-N9: si alguno diera PARADA, la llamada estaría después del valor por defecto.
        original = L.repeticiones_l6

        def git_propio():
            raise self.Propia()
        for argv, esperado in ((["lanzar.py", "--l6"], (False, None)),
                               (["lanzar.py", "--l6", "--humo", "--repeticiones", "3"], (True, 3))):
            with self.subTest(argv=argv):
                vistas = []

                # vistas se enlaza al definir la función (B023): cada vuelta del
                # bucle anota en su propia lista.
                def anotar(humo, pedidas, vistas=vistas):
                    vistas.append((humo, pedidas))
                    return original(humo, pedidas)
                lineas = []
                with self.assertRaises(self.Propia):
                    self.main_con(argv, estado_git=git_propio, repeticiones_l6=anotar, lineas=lineas)
                self.assertFalse(any(x.startswith("PARADA") for x in lineas), lineas)
                self.assertEqual(vistas, [esperado])

    def test_ejecutar_modo_l6_con_tres_repeticiones(self):
        # QA-A4a: ejecutar_repeticion_l6 con rep 1, 2 y 3 y emitir_l6 con la lista de 3.
        reps, emitidas = [], []
        eventos = types.SimpleNamespace(parar=lambda: None, ilegibles=0, proceso=None)

        def repeticion(ej, rep, humo):
            reps.append(rep)
            return {"rep": rep}

        def emitir(hechas, globales, humo):
            emitidas.append(list(hechas))
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as pila:
            for parche in (mock.patch.object(L, "p", lambda *a: None),
                           mock.patch.object(L, "ejecutar_repeticion_l6", repeticion),
                           mock.patch.object(L, "EventosDocker", lambda desde, ruta: eventos),
                           mock.patch.object(L, "streamer_vivo", lambda s: True),
                           mock.patch.object(L, "hora_motor_ahora", lambda: 1000.0),
                           mock.patch.object(L, "comprobar_origen_produccion", lambda: None),
                           mock.patch.object(L, "ejecutar_control", lambda ej, etapa: True),
                           mock.patch.object(L, "escanear_salida", lambda ej: ("PASA", "sin hallazgos")),
                           mock.patch.object(L, "guardar_resultados", lambda salida, hechas: None),
                           mock.patch.object(L, "limpiar_efimeros", lambda: None),
                           mock.patch.object(L, "emitir_l6", emitir),
                           mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False}),
                           mock.patch.dict(L.ACTUAL, {"ej": None})):
                pila.enter_context(parche)
            L.ejecutar_modo("l6", None, pathlib.Path(d), pathlib.Path(d), [0], [1], 3)
        self.assertEqual(reps, [1, 2, 3])
        self.assertEqual(emitidas, [[{"rep": 1}, {"rep": 2}, {"rep": 3}]])

    def test_ejecutar_modo_l6_con_una_repeticion_sin_humo_es_parada(self):
        def no_crear(*a, **k):
            raise AssertionError("se ha creado Ejecucion: la PARADA no va antes")
        with tempfile.TemporaryDirectory() as d, mock.patch.object(L, "p", lambda *a: None), \
                mock.patch.object(L, "Ejecucion", no_crear), self.assertRaises(L.Parada) as ctx:
            L.ejecutar_modo("l6", None, pathlib.Path(d), pathlib.Path(d), [0], [1], 1)
        self.assertEqual(str(ctx.exception), "L6 se mide con 3 repeticiones (P-L6): --repeticiones 3")


# Los cuatro conjuntos de claves de una línea de la sonda, escritos aquí (PY-10).
CONJUNTOS_SONDA = (frozenset({"estado", "inicio", "fin", "retry_after"}),
                   frozenset({"estado", "inicio", "fin", "retry_after", "error"}),
                   frozenset({"omitida"}),
                   frozenset({"cierre", "llegadas", "omitidas", "abandonadas"}))
NOMBRES_PROHIBIDOS_SONDA = {"cuerpo", "contrasena", "peticion", "datos"}
NOMBRE_SONDA_R1 = "canario_estres_sonda_login_b_r1"
CONTRASENA_SONDA = "Estres-" + "f" * 24
CONFIG_SONDA = {"empresa": "b" * 32, "contrasena": CONTRASENA_SONDA, "periodo_s": 5, "tope_s": 600,
                "en_vuelo_max": 10, "espera_al_parar_s": 15}
INSPECT_OK = '{"ExitCode": 0, "OOMKilled": false, "FinishedAt": "2026-11-30T09:00:00Z"}'
# El bloque que devuelve el hueco en el cuerpo del hilo (para la copia sin finally).
BLOQUE_FINALLY_HILO = "    finally:\n        with cerrojo:\n            estado['en_vuelo'] -= 1\n"


def problemas_prints(arbol):
    """Lo que incumple, en un ast, la regla de las líneas de la sonda: todo print
    con datos imprime json.dumps de un dict con claves literales que son
    exactamente uno de los cuatro conjuntos, y ningún nombre prohibido aparece
    dentro del print."""
    problemas = []
    for nodo in ast.walk(arbol):
        if not (isinstance(nodo, ast.Call) and isinstance(nodo.func, ast.Name) and nodo.func.id == "print"):
            continue
        if not nodo.args:
            continue
        arg = nodo.args[0]
        es_dumps = (isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "dumps"
                    and len(arg.args) == 1 and isinstance(arg.args[0], ast.Dict))
        if not es_dumps:
            problemas.append(f"linea {nodo.lineno}: no imprime json.dumps de un dict literal")
            continue
        claves = arg.args[0].keys
        if not all(isinstance(c, ast.Constant) and isinstance(c.value, str) for c in claves) \
                or frozenset(c.value for c in claves) not in CONJUNTOS_SONDA:
            problemas.append(f"linea {nodo.lineno}: claves fuera de los cuatro conjuntos")
        nombres = {n.id for n in ast.walk(nodo) if isinstance(n, ast.Name)}
        if nombres & NOMBRES_PROHIBIDOS_SONDA:
            problemas.append(f"linea {nodo.lineno}: nombre prohibido {sorted(nombres & NOMBRES_PROHIBIDOS_SONDA)}")
    return problemas


class ConexionFalsa:
    """Conexión HTTPS falsa para las funciones de la sonda."""

    def __init__(self, estado=None, cabeceras=None, error=None):
        self.estado, self.cabeceras, self.error = estado, cabeceras or {}, error
        self.peticiones = []

    def request(self, metodo, ruta, body=None, headers=None):
        self.peticiones.append((metodo, ruta, body, headers))
        if self.error is not None:
            raise self.error

    def getresponse(self):
        return types.SimpleNamespace(status=self.estado, read=lambda: b"", getheader=self.cabeceras.get)

    def close(self):
        pass


def ns_sonda(codigo=None):
    """Las funciones de la sonda por exec, con un __name__ distinto de
    '__main__' (no arranca nada)."""
    ns = {"__name__": "sonda_prueba"}
    exec(codigo or L.CODIGO_SONDA_LOGIN_B, ns)  # noqa: S102 - el código es una constante del propio lanzador
    return ns


class SondaDelLoginDeB(GuardaSinProcesos, unittest.TestCase):
    """Sonda del login de B (apartado 4 del brief de la tanda 3)."""

    def test_codigo_por_ast(self):
        codigo = L.CODIGO_SONDA_LOGIN_B
        compile(codigo, "<sonda_login_b>", "exec")
        self.assertNotIn('"', codigo)
        self.assertTrue(codigo.isascii())
        arbol = ast.parse(codigo)
        prints = [n for n in ast.walk(arbol) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                  and n.func.id == "print"]
        self.assertEqual(len(prints), 4)
        self.assertEqual(problemas_prints(arbol), [])
        # Control: una copia que imprime el cuerpo se rechaza.
        copia = codigo + "print(json.dumps({'estado': 1, 'inicio': 0, 'fin': 0, 'retry_after': cuerpo}))\n"
        if not problemas_prints(ast.parse(copia)):
            self.fail("SIN CONCLUSION: la regla no rechaza un print con el cuerpo")

    def test_el_exec_no_arranca_la_sonda(self):
        antes = signal.getsignal(signal.SIGTERM)
        creadas = []
        with mock.patch.object(http.client, "HTTPSConnection", lambda *a, **k: creadas.append(a)):
            ns = ns_sonda()
        if signal.getsignal(signal.SIGTERM) is not antes or creadas:
            self.fail("SIN CONCLUSION: el exec arranca la sonda")
        self.assertIn("una_peticion", ns)

    def test_una_peticion(self):
        ns = ns_sonda()
        conexion = ConexionFalsa(estado=503, cabeceras={"Retry-After": "5"})
        r = ns["una_peticion"](CONFIG_SONDA, lambda: conexion)
        self.assertEqual(set(r), {"estado", "inicio", "fin", "retry_after"})
        self.assertEqual((r["estado"], r["retry_after"]), (503, "5"))
        r = ns["una_peticion"](CONFIG_SONDA, lambda: ConexionFalsa(error=TimeoutError()))
        self.assertEqual((r["estado"], r["error"]), (0, "TimeoutError"))
        # Control: con un 401, estado 401.
        self.assertEqual(ns["una_peticion"](CONFIG_SONDA, lambda: ConexionFalsa(estado=401))["estado"], 401)
        # Content-Type y emails distintos por petición, con el dominio .invalid.
        otra = ConexionFalsa(estado=401)
        ns["una_peticion"](CONFIG_SONDA, lambda: otra)
        (metodo, ruta, cuerpo_1, cabeceras), (_, _, cuerpo_2, _) = conexion.peticiones[0], otra.peticiones[0]
        self.assertEqual((metodo, ruta, cabeceras), ("POST", "/v1/personal/sesiones",
                                                      {"Content-Type": "application/json"}))
        email_1, email_2 = json.loads(cuerpo_1)["email"], json.loads(cuerpo_2)["email"]
        self.assertNotEqual(email_1, email_2)
        self.assertTrue(email_1.startswith("sonda-b-") and email_1.endswith("@estres.invalid"))

    def hilo_y_segunda_llegada(self, ns):
        """El cuerpo del hilo con una conexión que lanza ValueError y después una
        llegada con el tope en 1 (sin arrancar hilos). Devuelve (líneas del hilo,
        salida de la segunda llegada)."""
        ns["estado"]["en_vuelo"] = 1
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida):
            ns["cuerpo_hilo"](CONFIG_SONDA, lambda: ConexionFalsa(error=ValueError("simulado")))
        ns["threading"] = types.SimpleNamespace(Thread=lambda target, args, daemon: types.SimpleNamespace(
            start=lambda: None))
        segunda = io.StringIO()
        with contextlib.redirect_stdout(segunda):
            ns["llegar"]({**CONFIG_SONDA, "en_vuelo_max": 1}, lambda: ConexionFalsa(estado=401), W)
        return [json.loads(x) for x in salida.getvalue().splitlines()], segunda.getvalue()

    def test_el_hilo_registra_el_error_y_devuelve_el_hueco(self):
        # PY-13.
        lineas, segunda = self.hilo_y_segunda_llegada(ns_sonda())
        self.assertEqual([x.get("error") for x in lineas], ["ValueError"])
        self.assertNotIn("omitida", segunda)
        # Control: con el finally quitado en una copia, la segunda sí sale omitida.
        codigo = L.CODIGO_SONDA_LOGIN_B
        if BLOQUE_FINALLY_HILO not in codigo:
            self.fail("SIN CONCLUSION: no se encuentra el finally del hilo para la copia")
        inicio = codigo.index(BLOQUE_FINALLY_HILO)
        copia = codigo[:inicio] + codigo[codigo.index("\ndef llegar("):]
        _, segunda_copia = self.hilo_y_segunda_llegada(ns_sonda(copia))
        if "omitida" not in segunda_copia:
            self.fail("SIN CONCLUSION: sin el finally la prueba no ve el hueco")

    def test_inicio_y_fin_con_el_reloj_de_pared(self):
        # PY-18: time.time del espacio del exec, no time.monotonic.
        ns = ns_sonda()
        ns["time"] = types.SimpleNamespace(time=lambda: 1795996800.0, monotonic=lambda: 5.0)
        r = ns["una_peticion"](CONFIG_SONDA, lambda: ConexionFalsa(estado=401))
        self.assertEqual((r["inicio"], r["fin"]), (1795996800.0, 1795996800.0))

    def test_cierre_atomico(self):
        # PY-21: con cerrado a True el hilo no imprime y devuelve igual su hueco.
        ns = ns_sonda()
        ns["estado"].update({"cerrado": True, "en_vuelo": 1})
        salida = io.StringIO()
        with contextlib.redirect_stdout(salida):
            ns["cuerpo_hilo"](CONFIG_SONDA, lambda: ConexionFalsa(estado=401))
        self.assertEqual((salida.getvalue(), ns["estado"]["en_vuelo"]), ("", 0))
        # Control: con cerrado a False imprime su línea.
        ns["estado"].update({"cerrado": False, "en_vuelo": 1})
        with contextlib.redirect_stdout(salida):
            ns["cuerpo_hilo"](CONFIG_SONDA, lambda: ConexionFalsa(estado=401))
        self.assertEqual(json.loads(salida.getvalue())["estado"], 401)

    def esperas(self, codigo=None):
        ns = ns_sonda(codigo)
        reloj, recibidos = [0.0], []

        class HiloFalso:
            def join(self, plazo):
                recibidos.append(plazo)
                reloj[0] += plazo
        ns["time"] = types.SimpleNamespace(monotonic=lambda: reloj[0], time=lambda: 0.0)
        ns["esperar_hilos"]([HiloFalso() for _ in range(10)], 15)
        return recibidos

    def test_plazo_global_al_parar(self):
        # PY-22: la suma de los plazos no pasa de 15 y el último recibe 0.
        recibidos = self.esperas()
        self.assertLessEqual(sum(recibidos), 15)
        self.assertEqual(recibidos[-1], 0)
        # Control: con join(15) por hilo la suma es 150.
        original = "h.join(max(0, limite - time.monotonic()))"
        if original not in L.CODIGO_SONDA_LOGIN_B:
            self.fail("SIN CONCLUSION: no se encuentra el join de la espera para la copia")
        if sum(self.esperas(L.CODIGO_SONDA_LOGIN_B.replace(original, "h.join(15)"))) != 150:
            self.fail("SIN CONCLUSION: la prueba no distingue el plazo global del plazo por hilo")

    # --- SondaLoginB con ejecutar sustituido --------------------------------------
    def ej_sonda(self, d):
        return types.SimpleNamespace(id_b="b" * 32, contrasena=CONTRASENA_SONDA, datos=pathlib.Path(d),
                                     ids={"caddy": "c" * 64}, cpus_k6="2,3", imagen="sha256:" + "0" * 64)

    def ejecutar_falso(self, llamadas, vence=None, salidas=None, lanza=None):
        """ejecutar falso: anota cada orden; el paso `vence` lanza TimeoutExpired,
        `lanza` es {paso: excepción} y `salidas` es {paso: R}."""
        def falso(args, timeout=900):
            llamadas.append(list(args))
            paso = args[1]
            if paso == vence:
                raise subprocess.TimeoutExpired(args, timeout)
            if lanza and paso in lanza:
                raise lanza[paso]
            if salidas and paso in salidas:
                return salidas[paso]
            return {"run": L.R(0, "e" * 64 + "\n", ""), "inspect": L.R(0, INSPECT_OK, ""),
                    "logs": L.R(0, '{"cierre": "senal", "llegadas": 0, "omitidas": 0, "abandonadas": 0}\n', "")
                    }.get(paso, L.R(0, "", ""))
        return falso

    def sonda(self, d, llamadas, parar=True, **opciones):
        salida = pathlib.Path(d) / "rep1"
        salida.mkdir(exist_ok=True)
        with mock.patch.object(L, "ejecutar", self.ejecutar_falso(llamadas, **opciones)), \
                mock.patch.object(L, "p", lambda *a: None):
            s = L.SondaLoginB(self.ej_sonda(d), 1, salida, 600.0)
            if parar:
                s.parar()
        estado = salida / "sonda_login_b_estado.json"
        return s, (json.loads(estado.read_text(encoding="utf-8")) if estado.is_file() else None)

    @staticmethod
    def seguidos(lista, trozo):
        return any(lista[i:i + len(trozo)] == list(trozo) for i in range(len(lista) - len(trozo) + 1))

    def test_la_orden_del_run(self):
        llamadas = []
        with tempfile.TemporaryDirectory() as d:
            self.sonda(d, llamadas, parar=False)
            entrada = (pathlib.Path(d) / "sonda_login_b.json").read_text(encoding="utf-8")
        run = llamadas[0]
        self.assertEqual(run[:3], ["docker", "run", "-d"])
        for trozo in (["--label", "canario.estres=control"], list(ETIQUETAS_COMPOSE_VACIAS),
                      ["--network", "container:" + "c" * 64], ["--read-only"], ["--cap-drop", "ALL"],
                      ["--name", NOMBRE_SONDA_R1]):
            self.assertTrue(self.seguidos(run, trozo), trozo)
        self.assertFalse(any(CONTRASENA_SONDA in x for x in run))
        # Control: la entrada en /datos sí lleva la contraseña.
        if CONTRASENA_SONDA not in entrada:
            self.fail("SIN CONCLUSION: la contraseña no está en la entrada de la sonda")

    def test_plazos_de_cada_paso(self):
        # PY-1, QA-N7, PY-20: ninguna excepción, "supera N s" en el paso y el rm -f se intenta.
        plazos = {"run": 60, "stop": 60, "wait": 30, "logs": 60, "inspect": 60, "rm": 120}
        for paso, plazo in plazos.items():
            with self.subTest(paso=paso), tempfile.TemporaryDirectory() as d:
                llamadas = []
                _, estado = self.sonda(d, llamadas, vence=paso)
                self.assertEqual(estado["pasos"][paso], f"supera {plazo} s")
                self.assertIn(["docker", "rm", "-f", NOMBRE_SONDA_R1], llamadas)
        # Control: con todo en rc 0, todos los pasos ok.
        with tempfile.TemporaryDirectory() as d:
            _, estado = self.sonda(d, [])
        self.assertEqual(estado["pasos"], {p: "ok" for p in plazos})
        self.assertEqual((estado["codigo"], estado["oom"], estado["rm_confirmado"]), (0, False, True))

    def test_run_vencido_borra_por_nombre(self):
        # PY-11.
        llamadas = []
        with tempfile.TemporaryDirectory() as d:
            s, estado = self.sonda(d, llamadas, vence="run")
        self.assertEqual(llamadas[1], ["docker", "rm", "-f", NOMBRE_SONDA_R1])
        self.assertFalse(s.lanzada)
        self.assertFalse(estado["lanzada"])
        self.assertIn(["docker", "stop", "-t", "20", NOMBRE_SONDA_R1], llamadas[2:])
        self.assertIn(["docker", "rm", "-f", NOMBRE_SONDA_R1], llamadas[2:])

    def test_rm_confirmado(self):
        # PY-23: se decide con docker ps -a -q --filter name=^/?...$, no con el rc del rm
        # (PY-24: barra inicial opcional, vale con cualquier versión del motor).
        filtro = ["docker", "ps", "-a", "-q", "--filter", "name=^/?canario_estres_sonda_login_b_r1$"]
        casos = (("listado", {"ps": L.R(0, "f" * 12 + "\n", "")}, None, False),
                 ("vacio y rm con rc 1", {"ps": L.R(0, "", ""), "rm": L.R(1, "", "no such container")}, None, True),
                 ("vacio y rm con rc 0", {"ps": L.R(0, "", "")}, None, True),
                 ("ps vencido", None, "ps", False))
        for nombre, salidas, vence, esperado in casos:
            with self.subTest(nombre), tempfile.TemporaryDirectory() as d:
                llamadas = []
                _, estado = self.sonda(d, llamadas, salidas=salidas, vence=vence)
                self.assertIn(filtro, llamadas)
                self.assertIs(estado["rm_confirmado"], esperado)

    def test_inspect_ilegible(self):
        # PY-12.
        for salida in ("", "[]"):
            with self.subTest(salida=salida), tempfile.TemporaryDirectory() as d:
                _, estado = self.sonda(d, [], salidas={"inspect": L.R(0, salida, "")})
                self.assertEqual(estado["pasos"]["inspect"], "inspect ilegible")
                self.assertIsNone(estado["codigo"])
        # Control: el .State legible da ok y codigo 0.
        with tempfile.TemporaryDirectory() as d:
            _, estado = self.sonda(d, [], salidas={"inspect": L.R(0, INSPECT_OK, "")})
        self.assertEqual((estado["pasos"]["inspect"], estado["codigo"]), ("ok", 0))
        self.assertEqual(estado["fin"], 1795996800.0 + 9 * 3600)

    def test_la_parada_original_sale_intacta(self):
        # PY-12: con pila.callback(sonda.parar), la Parada de k6 sale tal cual y
        # parar se ejecuta una vez.
        llamadas = []
        with tempfile.TemporaryDirectory() as d:
            s, _ = self.sonda(d, llamadas, parar=False)
            with mock.patch.object(L, "ejecutar", self.ejecutar_falso(llamadas)), \
                    self.assertRaises(L.Parada) as ctx, contextlib.ExitStack() as pila:
                pila.callback(s.parar)
                raise L.Parada("x")
        self.assertEqual(str(ctx.exception), "x")
        self.assertEqual(sum(1 for c in llamadas if c[1] == "stop"), 1)
        # Control: si parar lanza en su primera llamada (inspect con RuntimeError,
        # que no es de los capturados), la segunda no hace nada.
        llamadas = []
        with tempfile.TemporaryDirectory() as d:
            s, _ = self.sonda(d, llamadas, parar=False)
            with mock.patch.object(L, "ejecutar", self.ejecutar_falso(llamadas, lanza={"inspect": RuntimeError("x")})):
                with self.assertRaises(RuntimeError):
                    s.parar()
                antes = len(llamadas)
                s.parar()
        self.assertEqual(len(llamadas), antes)

    def test_orden_de_parar_e_idempotencia(self):
        llamadas = []
        with tempfile.TemporaryDirectory() as d:
            s, _ = self.sonda(d, llamadas)
            self.assertEqual([c[1] for c in llamadas[1:6]], ["stop", "wait", "logs", "inspect", "rm"])
            antes = len(llamadas)
            with mock.patch.object(L, "ejecutar", self.ejecutar_falso(llamadas)):
                s.parar()
        self.assertEqual(len(llamadas), antes)

    # --- resumir_sonda_login_b ------------------------------------------------------
    PASOS_OK: ClassVar[dict] = {p: "ok" for p in ("run", "stop", "wait", "logs", "inspect", "rm")}

    def estado_ok(self, **cambios):
        return {"lanzada": True, "id": "e" * 64, "pasos": dict(self.PASOS_OK), "codigo": 0, "oom": False,
                "fin": W + 400.0, "rm_confirmado": True, **cambios}

    @staticmethod
    def respuesta(t, estado, error=None):
        dato = {"estado": estado, "inicio": t, "fin": t + 0.5, "retry_after": "5" if estado == 503 else None}
        if error is not None:
            dato["error"] = error
        return json.dumps(dato)

    def lineas(self, base=None, carga=None, extra=(), llegadas=None, cierre="senal", omitidas=0, abandonadas=0):
        """BASE en W + 30 + 5 i (24 x 401) e INUNDACION en W + 150 + 5 i (10 x 401 y
        14 x 503) por defecto; el cierre con las llegadas que cuadran si no se dan."""
        base = [401] * 24 if base is None else base
        carga = [401] * 10 + [503] * 14 if carga is None else carga
        filas = [self.respuesta(W + 30 + 5 * i, e) for i, e in enumerate(base)]
        filas += [self.respuesta(W + 150 + 5 * i, e) for i, e in enumerate(carga)]
        filas += list(extra)
        n_respuestas = sum(1 for x in filas if '"estado"' in x)
        if cierre is not None:
            filas.append(json.dumps({"cierre": cierre, "llegadas": n_respuestas + omitidas + abandonadas
                                     if llegadas is None else llegadas, "omitidas": omitidas,
                                     "abandonadas": abandonadas}))
        return filas

    def resumir(self, lineas, estado=None, fin_vm_k6=None):
        return L.resumir_sonda_login_b(lineas, estado or self.estado_ok(), W, L.fases_de("l2"), fin_vm_k6)

    def test_resumir_sano(self):
        res = self.resumir(self.lineas())
        self.assertEqual((res["estado"], res["completa"], res["motivo"]), ("PASA", True, None))
        self.assertEqual((res["inundacion"]["n401"], res["inundacion"]["n"]), (10, 24))
        self.assertEqual(res["por_fase"], {"cal": 0, "base": 24, "carga": 24, "recup": 0})
        texto = " ".join(L.lineas_sonda_login_b(res, []))
        self.assertIn("admitidas (401) 10/24 = 0,42 frente a c/lambda = 66/153,06 = 0,43", texto)

    def test_resumir_sin_conclusion_con_su_motivo(self):
        casos = (
            ("lanzada false", self.lineas(), self.estado_ok(lanzada=False), "no lanzada", False),
            ("paso vencido", self.lineas(), self.estado_ok(pasos={**self.PASOS_OK, "stop": "supera 60 s"}),
             "stop supera 60 s", False),
            ("BASE con 22", self.lineas(base=[401] * 22), None, "control de la BASE: 22 respuestas", True),
            ("BASE con un 503", self.lineas(base=[401] * 23 + [503]), None, "control de la BASE", True),
            ("codigo 137", self.lineas(), self.estado_ok(codigo=137), "codigo 137", False),
            ("oom", self.lineas(), self.estado_ok(oom=True), "oom", False),
            ("no json", self.lineas(extra=["no json"]), None, "1 lineas ilegibles", False),
            ("clave de mas", self.lineas(extra=[json.dumps({"omitida": W + 160, "x": 1})]), None,
             "1 lineas ilegibles", False),
            ("sin cierre", self.lineas(cierre=None), None, "sin cierre", False),
            ("cierre por tope", self.lineas(cierre="tope"), None, "cierre por tope", False),
            ("llegadas 49", self.lineas(llegadas=49), None, "lineas perdidas", False),
            ("ValueError", self.lineas(extra=[self.respuesta(W + 200.5, 0, "ValueError")]), None,
             "error no previsto: ValueError", False),
            ("INUNDACION corta", self.lineas(carga=[401] * 22), None, "INUNDACION con 22 respuestas", True))
        for nombre, lineas, estado, motivo, completa in casos:
            with self.subTest(nombre):
                res = self.resumir(lineas, estado)
                self.assertEqual(res["estado"], "SIN CONCLUSION")
                self.assertIn(motivo, res["motivo"])
                self.assertIs(res["completa"], completa)
        # Control: 23 x 401 en la BASE, cierre por señal, identidad cumplida y código
        # 0 pasan; una línea con TimeoutError no lo impide y cuenta en z_sonda.
        res = self.resumir(self.lineas(base=[401] * 23, extra=[self.respuesta(W + 200.5, 0, "TimeoutError")]))
        self.assertEqual((res["estado"], res["completa"], len(res["z_sonda"])), ("PASA", True, 1))

    def test_omitidas_por_fase(self):
        # PY-10: la omitida va a su fase por su hora programada.
        res = self.resumir(self.lineas(extra=[json.dumps({"omitida": W + 160})], omitidas=1))
        self.assertIn("(por fase: carga 1)", " ".join(L.lineas_sonda_login_b(res, [])))
        # Control: en W + 60, base.
        res = self.resumir(self.lineas(extra=[json.dumps({"omitida": W + 60})], omitidas=1))
        self.assertIn("(por fase: base 1)", " ".join(L.lineas_sonda_login_b(res, [])))

    def test_respuestas_tras_el_fin_de_k6(self):
        # PY-17: la INUNDACION por defecto tiene respuestas en W + 260 y W + 265.
        self.assertEqual(self.resumir(self.lineas(), fin_vm_k6=W + 260.0)["tras_fin_k6"], 2)
        # Control: con el fin de k6 después de todas, 0.
        self.assertEqual(self.resumir(self.lineas(), fin_vm_k6=W + 1000.0)["tras_fin_k6"], 0)

    @staticmethod
    def repeticion_l2(n, sonda=True):
        """Una repetición de L2 sana para agregar_fases, con (o sin) la sonda
        completa de la INUNDACION: 24 respuestas, 10 x 401 y 14 x 503."""
        detalle = {"victimas": {r: {"base": {"p95_ms": 50}, "carga": {"peticiones": 600, "p95_ms": 60,
                                                                      "tasa_errores": 0.0},
                                    "descartes_aviso": 0} for r in L.SLO_VICTIMAS_MS},
                   "login": {"p95_ms": 2000, "tasa_errores": 0.0, "descartes_aviso": 0}}
        if sonda:
            detalle["sonda_login_b"] = {"n": 24, "n401": 10, "n503": 14}
        return {"modo": "l2", "repeticion": n, "muertes": [], "reinicios": 0, "comun": [],
                "partes": {"l2": {"resultado": "PASA", "validez": [], "control_ataque": True, "detalle": detalle}},
                "veredictos": {"l2": ("PASA", [])}}

    def test_suma_de_la_sonda_en_agregar_fases(self):
        # QA: corre antes del veredicto final; un KeyError aquí dejaría L2 en
        # "error inesperado". Dos repeticiones de {24, 10, 14}.
        lineas = []
        with mock.patch.object(L, "p", lineas.append):
            con = L.agregar_fases("l2", [self.repeticion_l2(1), self.repeticion_l2(2)], 3)
        self.assertTrue(any("n=48 503=28 admitidas (401) 20/48 = 0,42" in x for x in lineas), lineas)
        # Control: sin sonda no sale la línea y los veredictos no cambian.
        lineas = []
        with mock.patch.object(L, "p", lineas.append):
            sin = L.agregar_fases("l2", [self.repeticion_l2(1, False), self.repeticion_l2(2, False)], 3)
        self.assertFalse(any("sonda del login de B" in x for x in lineas))
        self.assertEqual(con, sin)

    def test_usa_sonda_login_b(self):
        self.assertTrue(L.usa_sonda_login_b("l2", False))
        for modo, d2 in (("l2", True), ("pico", False), ("l3", False), ("l3b", False), ("l7", False)):
            self.assertFalse(L.usa_sonda_login_b(modo, d2), (modo, d2))

    def test_atribucion_de_muertes_con_el_id_de_la_sonda(self):
        # PY-19: el id del _estado.json entra en el conjunto que se descuenta.
        def vistos(estado):
            conjuntos = []

            def vigilar(ej, rep, ticks, t_ini, k6_ids, muertos, desde, hasta):
                conjuntos.append(set(k6_ids))
                return {"fallos": [], "muertes": [], "reinicios": 0, "etiquetados": {}, "eventos": []}
            ej = types.SimpleNamespace(eventos=types.SimpleNamespace(copia=list), mantenimientos=[],
                                       reinicios={}, d2=False)
            k6 = {"registro": "", "codigo": 0, "oom": False, "sin_conclusion": [], "desfase": None,
                  "motivo_desfase": "sin medir", "inicio_vm": None, "fin_vm": None, "k6_id": ID_K6}
            with tempfile.TemporaryDirectory() as d, mock.patch.object(L, "p", lambda *a: None), \
                    mock.patch.object(L, "evaluar_vigilancia", vigilar):
                salida_rep = pathlib.Path(d)
                if estado is not None:
                    (salida_rep / "sonda_login_b_estado.json").write_text(json.dumps(estado), encoding="utf-8")
                L.analizar_repeticion_fases(ej, "l2", 1, salida_rep, salida_rep / "no_existe", k6, L.fases_de("l2"),
                                            None, [], salida_rep / "stats.txt", [], 1000.0, [], True, 1010.0, None)
            return conjuntos
        self.assertEqual(vistos({"id": "s" * 64}), [{ID_K6, "s" * 64}])
        # Control: sin _estado.json, solo el de k6.
        self.assertEqual(vistos(None), [{ID_K6}])


class GoodputDeLaSondaDeB(GuardaSinProcesos, unittest.TestCase):
    """Goodput de la sonda del login de B (I13, U12), a través de
    analizar_repeticion_fases y con la sonda leída de sus ficheros. La BASE es
    [T0 + 30, T0 + 150) y la INUNDACION, [T0 + 150, T0 + 270)."""

    T0 = AnalisisSintetico.T0

    def respuesta(self, segundo, estado, duracion_s, **cambios):
        inicio = self.T0 + segundo
        return json.dumps({"estado": estado, "inicio": inicio, "fin": inicio + duracion_s,
                           "retry_after": "5" if estado == 503 else None, **cambios})

    def sonda(self, carga, extra=(), omitidas=0, abandonadas=0):
        """{fichero: texto}: 24 x 401 de 100 ms en la BASE y las de `carga`
        [(estado, duracion en s)] cada 5 s desde el principio de la INUNDACION."""
        lineas = [self.respuesta(30 + 5 * i, 401, 0.1) for i in range(24)]
        lineas += [self.respuesta(150 + 5 * i, estado, dur) for i, (estado, dur) in enumerate(carga)]
        n = len(lineas) + omitidas + abandonadas
        lineas += [*extra, json.dumps({"cierre": "senal", "llegadas": n, "omitidas": omitidas,
                                       "abandonadas": abandonadas})]
        estado = {"lanzada": True, "id": "e" * 64, "codigo": 0, "oom": False, "fin": self.T0 + 400.0,
                  "pasos": dict.fromkeys(("run", "stop", "wait", "logs", "inspect", "rm"), "ok"), "rm_confirmado": True}
        return {"sonda_login_b.jsonl": "\n".join(lineas) + "\n", "sonda_login_b_estado.json": json.dumps(estado)}

    @staticmethod
    def goodputs(lineas):
        return [x for x in lineas if "goodput" in x]

    def repeticion(self, carga, rep=2, **opciones):
        res, lineas = analizar_completa("l2", sonda=self.sonda(carga, **opciones), rep=rep)
        return res, self.goodputs(lineas)

    # 3 x 401 rápidos, 1 de 1500 ms justos, 1 de 1501 ms, 1 de 9 s y 18 x 503 rápidos: 24 respuestas,
    # 6 x 401 y 4 a tiempo.
    CARGA = ((401, 0.2),) * 3 + ((401, 1.5), (401, 1.501), (401, 9.0)) + ((503, 0.01),) * 18
    SIN_DATO = ("   repeticion 2, goodput de la sonda del login de B en la INUNDACION (informacion): sin dato (la sonda "
                "no concluye o no hay medida)")

    def test_1500_cuenta_y_1501_no(self):
        res, lineas = self.repeticion(self.CARGA)
        self.assertEqual(lineas, [
            ("   repeticion 2, goodput de la sonda del login de B en la INUNDACION (informacion): 4 de 24 respuestas son "
             "401 en 1500 ms o menos (401 en total 6, 0 de ellos sin contar por tener el fin anterior al inicio; con "
             "estado 0, sin respuesta HTTP, 0); aparte: omitidas en la INUNDACION 0, abandonadas al cerrar la sonda "
             "(toda la repeticion) 0")])
        self.assertEqual(res["veredictos"], {"l2": ("PASA", [])})
        # Cada duración por separado: las otras 23 son 503.
        for duracion, a_tiempo in ((1.499, 1), (1.5, 1), (1.50001, 0), (1.501, 0)):
            with self.subTest(duracion):
                _, lineas = self.repeticion(((401, duracion),) + ((503, 0.01),) * 23)
                self.assertIn(f": {a_tiempo} de 24 respuestas son 401 en 1500 ms o menos (401 en total 1, 0 de ellos ", lineas[0])

    def test_estado_0_y_fin_anterior_al_inicio_se_dicen(self):
        # 2 x 401 a tiempo, 1 x 401 de 2 s, 3 x 401 con el fin medio segundo antes del inicio, 4 sin respuesta y 14 x 503.
        carga = ((401, 0.2),) * 2 + ((401, 2.0),) + ((401, -0.5),) * 3 + ((0, 0.1),) * 4 + ((503, 0.01),) * 14
        self.assertEqual(self.repeticion(carga)[1], [
            ("   repeticion 2, goodput de la sonda del login de B en la INUNDACION (informacion): 2 de 24 respuestas son "
             "401 en 1500 ms o menos (401 en total 6, 3 de ellos sin contar por tener el fin anterior al inicio; con "
             "estado 0, sin respuesta HTTP, 4); aparte: omitidas en la INUNDACION 0, abandonadas al cerrar la sonda "
             "(toda la repeticion) 0")])

    def test_un_503_rapido_y_la_base_no_cuentan(self):
        # Las 24 respuestas de la BASE son 401 de 100 ms: ninguna entra.
        _, lineas = self.repeticion(((503, 0.01),) * 24)
        self.assertIn(": 0 de 24 respuestas son 401 en 1500 ms o menos (401 en total 0, ", lineas[0])
        # Control: los mismos 24 como 401 rápidos sí.
        _, lineas = self.repeticion(((401, 0.01),) * 24)
        self.assertIn(": 24 de 24 respuestas son 401 en 1500 ms o menos (401 en total 24, ", lineas[0])

    def test_omitida_y_abandonada_no_cuentan(self):
        # Una omitida en la INUNDACION, otra en la BASE y dos abandonadas: ni en el goodput ni en las respuestas.
        extra = [json.dumps({"omitida": self.T0 + 200}), json.dumps({"omitida": self.T0 + 60})]
        _, lineas = self.repeticion(self.CARGA, extra=extra, omitidas=2, abandonadas=2)
        self.assertEqual(lineas, [
            ("   repeticion 2, goodput de la sonda del login de B en la INUNDACION (informacion): 4 de 24 respuestas son "
             "401 en 1500 ms o menos (401 en total 6, 0 de ellos sin contar por tener el fin anterior al inicio; con "
             "estado 0, sin respuesta HTTP, 0); aparte: omitidas en la INUNDACION 1, abandonadas al cerrar la sonda "
             "(toda la repeticion) 2")])

    def test_sin_una_sonda_completa_es_sin_dato(self):
        sin_fin = json.dumps({"estado": 401, "inicio": self.T0 + 200.5, "retry_after": None})
        self.assertEqual(self.repeticion(self.CARGA, extra=[sin_fin])[1], [self.SIN_DATO])
        # INUNDACION con 22 respuestas: el control de recuento tampoco deja publicar.
        self.assertEqual(self.repeticion(((401, 0.2),) * 22)[1], [self.SIN_DATO])
        casos = {"sin ficheros": {"sonda": None}, "sin reloj de fases": {"sonda": self.sonda(self.CARGA), "con_t0": False},
                 "sin peticiones de k6": {"sonda": self.sonda(self.CARGA), "filas": []}}
        for nombre, opciones in casos.items():
            with self.subTest(nombre):
                res, lineas = analizar_completa("l2", **opciones)
                self.assertEqual(self.goodputs(lineas), [self.SIN_DATO])
                self.assertIsNone(res["partes"]["l2"]["detalle"]["goodput_sonda_b"])
        # Control: la misma sonda, entera, se publica.
        self.assertIn(": 4 de 24 ", self.repeticion(self.CARGA)[1][0])

    def test_el_motivo_de_la_sonda_no_se_repite(self):
        # El nombre de un error no previsto viene del registro de la sonda: no sale en la línea del goodput.
        _, lineas = self.repeticion(((401, 0.2),) * 23 + ((0, 0.2),))
        self.assertIn(": 23 de 24 ", lineas[0])
        raro = self.respuesta(265, 0, 0.2, error="TextoCrudo")
        sonda = self.sonda(((401, 0.2),) * 23, extra=[raro])
        sonda["sonda_login_b.jsonl"] = sonda["sonda_login_b.jsonl"].replace('"llegadas": 47', '"llegadas": 48')
        _, todas = analizar_completa("l2", sonda=sonda)
        self.assertEqual(self.goodputs(todas), [self.SIN_DATO])
        # Control: la línea de siempre de la sonda sí lo dice, así que el error se leyó.
        self.assertTrue(any("error no previsto: TextoCrudo" in x for x in todas), todas)
        self.assertEqual(con_palabra_de_clave([*lineas, self.SIN_DATO]), [])
        self.assertEqual(con_palabra_de_clave(["api sha256:0000"]), ["api sha256:0000"])

    def test_solo_en_l2_y_nunca_en_d2(self):
        sonda = self.sonda(self.CARGA)
        for modo, d2 in (("l2", True), ("l3b", False), ("pico", False)):
            with self.subTest(modo, d2=d2):
                self.assertEqual(self.goodputs(analizar_completa(modo, sonda=sonda, d2=d2)[1]), [])
        # Control: en L2 sin D2, una línea.
        self.assertEqual(len(self.goodputs(analizar_completa("l2", sonda=sonda)[1])), 1)

    def agregar(self, repeticiones):
        lineas = []
        with mock.patch.object(L, "p", lineas.append):
            finales = L.agregar_fases("l2", repeticiones, 3)
        return finales, self.goodputs(lineas)

    def test_suma_de_las_repeticiones(self):
        # A tiempo 4 + 23 + 1 = 28; respuestas 24 + 23 + 24 = 71; 401: 6 + 23 + 3 = 32; con el fin antes, 1; estado 0, 2.
        reps = [self.repeticion(self.CARGA, rep=1)[0], self.repeticion(((401, 0.2),) * 23, rep=2, abandonadas=1)[0],
                self.repeticion(((401, 1.5), (401, 1.501), (401, -0.5), (0, 0.1), (0, 0.1)) + ((503, 0.01),) * 19, rep=3)[0]]
        finales, lineas = self.agregar(reps)
        self.assertEqual(lineas, [
            ("   suma de 3 de 3 repeticiones, goodput de la sonda del login de B en la INUNDACION (informacion): 28 de 71 "
             "respuestas son 401 en 1500 ms o menos (401 en total 32, 1 de ellos sin contar por tener el fin anterior al "
             "inicio; con estado 0, sin respuesta HTTP, 2); aparte: omitidas en la INUNDACION 0, abandonadas al cerrar la "
             "sonda (toda la repeticion) 1")])
        # Es información: el mismo veredicto final con la clave que sin ella.
        self.assertEqual(finales, {"l2": ("PASA", [])})
        for r in reps:
            del r["partes"]["l2"]["detalle"]["goodput_sonda_b"]
        self.assertEqual(self.agregar(reps), (finales, []))

    def test_suma_con_repeticiones_sin_dato(self):
        sin_dato = analizar_completa("l2", rep=2)[0]
        buena = self.repeticion(self.CARGA, rep=1)[0]
        _, lineas = self.agregar([buena, sin_dato, sin_dato])
        self.assertEqual(lineas, [
            ("   suma de 1 de 3 repeticiones, goodput de la sonda del login de B en la INUNDACION (informacion): 4 de 24 "
             "respuestas son 401 en 1500 ms o menos (401 en total 6, 0 de ellos sin contar por tener el fin anterior al "
             "inicio; con estado 0, sin respuesta HTTP, 0); aparte: omitidas en la INUNDACION 0, abandonadas al cerrar la "
             "sonda (toda la repeticion) 0")])
        # Con las tres sin dato, "sin dato" y no un 0.
        _, lineas = self.agregar([sin_dato] * 3)
        self.assertEqual(lineas, [
            ("   suma de 0 de 3 repeticiones, goodput de la sonda del login de B en la INUNDACION (informacion): sin dato "
             "(la sonda no concluye o no hay medida)")])

    # --- un fallo del goodput no se lleva la repetición -----------------------------
    LINEA_ERROR = "   repeticion {}, goodput de la sonda del login de B (informacion): sin dato (error: ValueError)"
    LINEA_ERROR_SUMA = ("   suma de las repeticiones, goodput de la sonda del login de B (informacion): sin dato (error: "
                        "ValueError)")

    def test_un_fallo_deja_su_linea_y_las_tres_repeticiones(self):
        sonda = self.sonda(self.CARGA)
        sanos, lineas = tres_repeticiones("l2", sonda=sonda)
        # Control: sin inyección, una línea normal por repetición y la suma.
        self.assertEqual((sanos, len(self.goodputs(lineas))), ({"l2": ("PASA", [])}, 4))
        self.assertEqual([x for x in lineas if "error:" in x], [])
        por_repeticion = [self.LINEA_ERROR.format(n) for n in (1, 2, 3)]
        suma_sin_dato = ("   suma de 0 de 3 repeticiones, goodput de la sonda del login de B en la INUNDACION "
                         "(informacion): sin dato (la sonda no concluye o no hay medida)")
        casos = {"goodput_sonda_b": [*por_repeticion, suma_sin_dato],
                 "publicar_goodput_sonda_b": [*por_repeticion, self.LINEA_ERROR_SUMA],
                 "sumar_goodput_sonda_b": [*self.goodputs(lineas)[:3], self.LINEA_ERROR_SUMA]}
        for funcion, esperadas in casos.items():
            with self.subTest(funcion), con_fallo(funcion, ValueError("TextoCrudo de la sonda")):
                finales, con = tres_repeticiones("l2", sonda=sonda)
                self.assertEqual(finales, sanos)
                self.assertEqual(self.goodputs(con), esperadas)
                self.assertEqual([x for x in con if "TextoCrudo" in x], [])

    def test_un_fallo_deja_none_en_el_detalle(self):
        for funcion in ("goodput_sonda_b", "publicar_goodput_sonda_b"):
            with self.subTest(funcion), con_fallo(funcion, ValueError("x")):
                res, _ = self.repeticion(self.CARGA)
                self.assertIsNone(res["partes"]["l2"]["detalle"]["goodput_sonda_b"])
        # Control: sin inyección hay dato.
        self.assertEqual(self.repeticion(self.CARGA)[0]["partes"]["l2"]["detalle"]["goodput_sonda_b"]["a_tiempo"], 4)

    def test_parada_y_ctrl_c_se_propagan(self):
        buena = self.repeticion(self.CARGA)[0]
        for excepcion in (L.Parada("orden de parar"), KeyboardInterrupt()):
            for funcion in ("goodput_sonda_b", "publicar_goodput_sonda_b"):
                with self.subTest(funcion, excepcion=type(excepcion).__name__), con_fallo(funcion, excepcion), \
                        self.assertRaises(type(excepcion)):
                    self.repeticion(self.CARGA)
            with self.subTest("suma", excepcion=type(excepcion).__name__), \
                    con_fallo("sumar_goodput_sonda_b", excepcion), self.assertRaises(type(excepcion)):
                self.agregar([buena] * 3)


class FranjaDeL7(GuardaSinProcesos, unittest.TestCase):
    """Franja de L7 (P-L7; apartado 5 del brief de la tanda 3). D = 2026-11-30 00:00 UTC."""

    def test_constante_d(self):
        if datetime.datetime(2026, 11, 30, tzinfo=datetime.UTC).timestamp() != D:
            self.fail("SIN CONCLUSION: D no es 2026-11-30 00:00:00 UTC")

    def test_dentro_de_la_franja(self):
        for inicio, fin in ((D + 13 * 3600, D + 17 * 3600 + 59 * 60 + 59), (D + 17 * 3600, D + 17 * 3600 + 40 * 60)):
            if not L.evaluar_franja_l7(inicio, fin)[0]:
                self.fail(f"SIN CONCLUSION: la franja no acepta un caso dentro ({inicio}, {fin})")
        self.assertIn("empieza a las 13:00:00 UTC y termina a las 17:59:59 UTC",
                      L.evaluar_franja_l7(D + 13 * 3600, D + 17 * 3600 + 59 * 60 + 59)[1])

    def test_fuera_de_la_franja(self):
        casos = ((D + 12 * 3600 + 59 * 60 + 59, D + 14 * 3600), (D + 17 * 3600 + 1, D + 17 * 3600 + 30 * 60),
                 (D + 14 * 3600, D + 18 * 3600), (D + 16 * 3600, D + 86400 + 14 * 3600),
                 (None, D + 14 * 3600), (D + 14 * 3600, None))
        for inicio, fin in casos:
            self.assertFalse(L.evaluar_franja_l7(inicio, fin)[0], (inicio, fin))
        self.assertEqual(L.evaluar_franja_l7(None, D)[1], "franja de L7 sin medir")
        # Control: el mismo inicio con un fin dentro sí entra.
        self.assertTrue(L.evaluar_franja_l7(D + 14 * 3600, D + 17 * 3600 + 59 * 60)[0])

    def ejecutar_l7(self, ahora):
        class Origen(Exception):
            pass

        def origen():
            raise Origen()

        def no_crear(*a, **k):
            raise AssertionError("se ha creado Ejecucion: la PARADA no va antes")
        with tempfile.TemporaryDirectory() as d, mock.patch.object(L, "p", lambda *a: None), \
                mock.patch.object(L, "hora_motor_ahora", lambda: ahora), \
                mock.patch.object(L, "comprobar_origen_produccion", origen), \
                mock.patch.object(L, "Ejecucion", no_crear):
            try:
                L.ejecutar_modo("l7", 0.0196, pathlib.Path(d), pathlib.Path(d), [0], [1], 3)
            except L.Parada as e:
                return f"PARADA: {e}"
            except Origen:
                return "comprobar_origen_produccion"
        return "sin excepcion"

    def test_parada_previa_de_la_franja(self):
        # A las 16:56, con el margen de 300 s, el inicio previsto pasa de las 17:00.
        self.assertTrue(self.ejecutar_l7(D + 16 * 3600 + 56 * 60).startswith("PARADA: L7 fuera de su franja (P-L7): "))
        # Controles: a las 14:00 llega a comprobar_origen_produccion (punto de corte
        # nombrado) y a las 16:54 tampoco da la PARADA (si la diera, el margen no es el literal).
        self.assertEqual(self.ejecutar_l7(D + 14 * 3600), "comprobar_origen_produccion")
        self.assertEqual(self.ejecutar_l7(D + 16 * 3600 + 54 * 60), "comprobar_origen_produccion")

    @staticmethod
    def repeticion(n, ok=True):
        """Copia del ayudante repeticion() de test_agregado_de_l7_con_el_control_de_la_inundacion."""
        detalle = {"victimas": {r: {"base": {"p95_ms": 50}, "carga": {"peticiones": 600, "p95_ms": 60,
                                                                      "tasa_errores": 0.0},
                                    "descartes_aviso": 0} for r in L.SLO_VICTIMAS_MS},
                   "inundacion_200": 18000 if ok else 100, "inundacion_ok": ok, "cpu_api": 95.0}
        return {"modo": "l7", "repeticion": n, "muertes": [], "reinicios": 0, "comun": [],
                "partes": {"l7": {"resultado": "PASA", "validez": [], "control_ataque": ok, "detalle": detalle}},
                "veredictos": {"l7": ("PASA", [])}}

    def test_la_franja_fuera_deja_l7_y_h4_sin_conclusion(self):
        lineas = []
        with mock.patch.object(L, "p", lineas.append):
            finales = L.agregar_fases("l7", [self.repeticion(i) for i in (1, 2, 3)], 3,
                                      [L.fallo("franja de L7 (P-L7): empieza a las 17:30:00 UTC")])
        self.assertEqual(finales["l7"][0], "SIN CONCLUSION")
        self.assertTrue(any(x.startswith("   h4 (informacion): SIN CONCLUSION") for x in lineas), lineas)
        # Control: sin el fallo, las mismas repeticiones dan PASA y H4 REFUTA (CPU 95).
        lineas = []
        with mock.patch.object(L, "p", lineas.append):
            finales = L.agregar_fases("l7", [self.repeticion(i) for i in (1, 2, 3)], 3)
        self.assertEqual(finales["l7"], ("PASA", []))
        self.assertTrue(any(x.startswith("   h4 (informacion): REFUTA") for x in lineas), lineas)


class M1Informativo(GuardaSinProcesos, unittest.TestCase):
    """M1 (plan tanda 4, §3, con C10 y la regla del hueco que sustituye a C2).
    Fase "carga" de L2 con t0 = 1000: [1150; 1270] en hora de la VM. Desfase
    0,5 s: docker stats escribe la hora del host, 0,5 s por delante."""

    T0, DESFASE, DESDE, HASTA = 1000.0, 0.5, 1150.0, 1270.0

    def test_literales(self):
        self.assertEqual(L.UMBRAL_M1_CPU, 180.0)
        self.assertEqual(L.HUECO_MAXIMO_M1_S, 10.0)
        self.assertEqual(L.TEXTO_M1_HALLAZGO, "hallazgo nuevo de CPU (M1)")

    def test_tabla_de_evaluar_m1(self):
        # Control y frontera: FALLA con 180,0 da el hallazgo.
        if L.evaluar_m1("FALLA", 180.0) != "hallazgo nuevo de CPU (M1)":
            self.fail("SIN CONCLUSION: el control (FALLA y 180,0) no da el hallazgo")
        self.assertEqual(L.evaluar_m1("FALLA", 179.9), "sin hallazgo de CPU")
        self.assertEqual(L.evaluar_m1("PASA", 250.0), "no aplica (sin FALLA)")
        self.assertEqual(L.evaluar_m1("SIN CONCLUSION", 250.0), "SIN CONCLUSION")
        self.assertEqual(L.evaluar_m1("FALLA", None), "SIN CONCLUSION")
        self.assertEqual(L.evaluar_m1("FALLA", 250.0, por_muerte=True), "SIN CONCLUSION")

    def muestra(self, t, cpu, nombre="canario_estres-api-1"):
        # t en hora de la VM; la marca del fichero va en hora del host.
        return (t + self.DESFASE, {"Name": nombre, "CPUPerc": f"{cpu:.2f}%"})

    def cada_2_s(self, desde, hasta, cpu=180.0):
        return [self.muestra(desde + 2 * i, cpu) for i in range(round((hasta - desde) / 2) + 1)]

    def cpu(self, muestras, desfase=DESFASE, t0=T0):
        with mock.patch.object(L, "leer_estadisticas", lambda ruta: list(muestras)):
            return L.cpu_api_en_carga(pathlib.Path("stats_pila.txt"), desfase, t0, L.fases_de("l2"))

    def control(self):
        # Control positivo: cada 2 s, 190 y 170 alternados de 1150 a 1268, con
        # 999 fuera de la ventana y de otro contenedor dentro: media 180,0.
        muestras = [self.muestra(self.DESDE + 2 * i, 190.0 if i % 2 == 0 else 170.0) for i in range(60)]
        muestras += [self.muestra(1140.0, 999.0), self.muestra(1280.0, 999.0),
                     self.muestra(1200.0, 999.0, "canario_estres-postgres-1")]
        cpu, huecos = self.cpu(muestras)
        if cpu is None or abs(cpu - 180.0) > 1e-9 or huecos:
            self.fail(f"SIN CONCLUSION: el control con muestras cada 2 s no da 180,0 ({cpu}, {huecos})")

    def test_control_positivo(self):
        self.control()

    def test_frontera_de_10_s_vale(self):
        self.control()
        muestras = self.cada_2_s(self.DESDE, 1200.0) + self.cada_2_s(1210.0, self.HASTA)
        self.assertEqual(self.cpu(muestras), (180.0, []))

    def test_huecos_dan_none(self):
        self.control()
        casos = {
            "hueco interior de 10,1 s": self.cada_2_s(self.DESDE, 1200.0) + [self.muestra(1210.1, 180.0)]
            + self.cada_2_s(1212.0, self.HASTA),
            "primera a desde + 10,1 s": [self.muestra(1160.1, 180.0)] + self.cada_2_s(1162.0, self.HASTA),
            "ultima a hasta - 10,1 s": self.cada_2_s(self.DESDE, 1258.0) + [self.muestra(1259.9, 180.0)],
            "ninguna muestra de la API": [self.muestra(t, 180.0, "canario_estres-postgres-1")
                                          for t in range(1150, 1271, 2)],
            "api fuera de la ventana no tapa el hueco del principio": [self.muestra(1149.0, 180.0)]
            + self.cada_2_s(1162.0, self.HASTA),
            "otro contenedor no tapa un hueco": self.cada_2_s(self.DESDE, 1200.0)
            + [self.muestra(1206.0, 180.0, "canario_estres-postgres-1")] + self.cada_2_s(1212.0, self.HASTA),
        }
        for nombre, muestras in casos.items():
            cpu, huecos = self.cpu(muestras)
            self.assertIsNone(cpu, nombre)
            self.assertTrue(huecos, nombre)
            self.assertEqual(L.evaluar_m1("FALLA", cpu), "SIN CONCLUSION", nombre)
        # Sin desfase o sin t0 tampoco hay CPU.
        self.assertEqual(self.cpu(self.cada_2_s(self.DESDE, self.HASTA), desfase=None), (None, []))
        self.assertEqual(self.cpu(self.cada_2_s(self.DESDE, self.HASTA), t0=None), (None, []))

    def test_linea_de_la_repeticion_publica_el_hueco(self):
        falla = L.veredicto_con_validez("FALLA", [], True, [])
        linea = L.linea_m1_repeticion(2, "l2", falla, {"cpu_api_m1": None, "huecos_m1": [(1200.0, 1212.0)]})
        self.assertIn("repeticion 2, M1 (informacion): SIN CONCLUSION", linea)
        self.assertIn("hueco de docker stats: 12.0 s", linea)
        # Control: con CPU y sin hueco, el hallazgo.
        self.assertIn("M1 (informacion): hallazgo nuevo de CPU (M1) (CPU media de la API en la INUNDACION 200 %",
                      L.linea_m1_repeticion(2, "l2", falla, {"cpu_api_m1": 200.0, "huecos_m1": []}))

    @staticmethod
    def detalle(cpu, con_m1=True):
        # Víctimas a 400 ms con base 50: FALLA de B1; login a 2000 ms: el ataque existe (B2).
        d = {"victimas": {r: {"base": {"p95_ms": 50}, "carga": {"peticiones": 600, "p95_ms": 400, "tasa_errores": 0.0},
                              "descartes_aviso": 0} for r in L.SLO_VICTIMAS_MS},
             "login": {"p95_ms": 2000, "tasa_errores": 0.0, "descartes_aviso": 0}}
        if con_m1:
            d.update(cpu_api_m1=cpu, huecos_m1=[] if cpu is not None else [(1200.0, 1212.0)])
        return d

    def repeticiones(self, modo, cpus, con_m1=True):
        reps = []
        for n, cpu in enumerate(cpus, 1):
            if modo == "l2":
                partes = {"l2": {"resultado": "PASA", "validez": [], "control_ataque": True,
                                 "detalle": self.detalle(cpu, con_m1)}}
            else:
                partes = {"l3b-a": {"resultado": "PASA", "validez": [], "control_ataque": None, "detalle": {}},
                          "l3b-b": {"resultado": "PASA", "validez": [], "control_ataque": None,
                                    "detalle": self.detalle(cpu, con_m1)}}
            reps.append({"modo": modo, "repeticion": n, "muertes": [], "reinicios": 0, "comun": [], "partes": partes,
                         "veredictos": {k: ("PASA", []) for k in partes}})
        return reps

    def agregar(self, modo, cpus, con_m1=True):
        lineas = []
        with mock.patch.object(L, "p", lineas.append):
            finales = L.agregar_fases(modo, self.repeticiones(modo, cpus, con_m1), 3)
        return finales, [x for x in lineas if x.startswith("   M1: ")]

    def test_agregado_en_l2_y_l3b_no_cambia_finales(self):
        for modo, nombre in (("l2", "l2"), ("l3b", "l3b-b")):
            sin_m1, _lineas_sin = self.agregar(modo, [None] * 3, con_m1=False)
            if sin_m1[nombre][0] != "FALLA":
                self.fail(f"SIN CONCLUSION: las víctimas de control no dan FALLA en {nombre}")
            con, lineas = self.agregar(modo, [200.0, 190.0, 100.0])
            self.assertEqual(len(lineas), 1, lineas)
            self.assertTrue(lineas[0].startswith("   M1: hallazgo nuevo de CPU (M1) (informacion; mediana de la CPU "
                                                 f"media de la API en {L.FASE_M1[nombre]} 190 %"), lineas)
            self.assertIn(f"; {nombre} FALLA;", lineas[0])
            self.assertEqual(con, sin_m1, modo)
            self.assertEqual(set(con), set(L.PARTES[modo]))
            # Control: 100 en las tres, sin hallazgo.
            _, lineas = self.agregar(modo, [100.0] * 3)
            self.assertTrue(lineas[0].startswith("   M1: sin hallazgo de CPU"), lineas)
            # Una repetición con hueco: SIN CONCLUSION, con el motivo, y finales igual.
            con_none, lineas = self.agregar(modo, [200.0, None, 200.0])
            self.assertTrue(lineas[0].startswith("   M1: SIN CONCLUSION"), lineas)
            self.assertIn("hueco de docker stats en [2]", lineas[0])
            self.assertEqual(con_none, sin_m1, modo)

    def test_ni_en_l7_ni_en_l4(self):
        lineas = []
        l7 = [FranjaDeL7.repeticion(i) for i in (1, 2, 3)]
        pico = [{"modo": "pico", "repeticion": i, "muertes": [], "reinicios": 0, "comun": [],
                 "partes": {"pico": {"resultado": "PASA", "validez": [], "control_ataque": None,
                                     "detalle": {"tiempo": 5, "humo_posterior": True}}},
                 "veredictos": {"pico": ("PASA", [])}} for i in (1, 2, 3)]
        with mock.patch.object(L, "p", lineas.append):
            L.agregar_fases("l7", l7, 3)
            L.agregar_fases("pico", pico, 3)
        # Control: H4 sí sale (la captura funciona).
        if not any("h4 (informacion)" in x for x in lineas):
            self.fail("SIN CONCLUSION: no se capturan las líneas de agregar_fases")
        self.assertFalse([x for x in lineas if "M1" in x], lineas)

    def lineas_repeticion(self, modo, d2):
        """analizar_repeticion_fases sin CSV ni t0 (todo SIN CONCLUSION)."""
        lineas = []

        def vigilar(*a):
            return {"fallos": [], "muertes": [], "reinicios": 0, "etiquetados": {}, "eventos": []}
        ej = types.SimpleNamespace(eventos=types.SimpleNamespace(copia=list), mantenimientos=[], reinicios={},
                                   d2=d2)
        k6 = {"registro": "", "codigo": 0, "oom": False, "sin_conclusion": [], "desfase": None,
              "motivo_desfase": "sin medir", "inicio_vm": None, "fin_vm": None, "k6_id": ID_K6}
        with tempfile.TemporaryDirectory() as d, mock.patch.object(L, "p", lineas.append), \
                mock.patch.object(L, "evaluar_vigilancia", vigilar):
            salida_rep = pathlib.Path(d)
            L.analizar_repeticion_fases(ej, modo, 1, salida_rep, salida_rep / "no_existe", k6, L.fases_de(modo), None, [],
                                        salida_rep / "stats_pila.txt", [], 1000.0, [], True, 1010.0, None)
        return [x for x in lineas if "M1" in x]

    def test_por_repeticion_solo_l2_y_l3b_b_y_nunca_en_d2(self):
        lineas = self.lineas_repeticion("l2", False)
        if len(lineas) != 1:
            self.fail(f"SIN CONCLUSION: L2 sin D2 no imprime una línea de M1: {lineas}")
        self.assertIn("repeticion 1, M1 (informacion): SIN CONCLUSION", lineas[0])
        self.assertEqual(self.lineas_repeticion("l2", True), [])
        l3b = self.lineas_repeticion("l3b", False)
        self.assertEqual(len(l3b), 1, l3b)
        self.assertIn("; l3b-b ", l3b[0])
        self.assertNotIn("l3b-a", l3b[0])
        for modo in ("l7", "pico"):
            self.assertEqual(self.lineas_repeticion(modo, False), [], modo)
        self.assertIn("linea_m1_repeticion(", inspect.getsource(L.analizar_repeticion_fases))


class H4ConHuecos(unittest.TestCase):
    """O1 de la tanda 4b: H4 usa cpu_api_en_carga, con la regla de cobertura
    de M1. Fase "carga" de L7 con t0 = 1000: [1150; 1270] en hora de la VM;
    desfase 0,5 s. Las muestras van a un stats_pila.txt temporal real."""

    T0, DESFASE = 1000.0, 0.5

    def escribir(self, d, muestras):
        # Formato de docker stats del lanzador: marca del host, tabulador y JSON.
        ruta = pathlib.Path(d) / "stats_pila.txt"
        ruta.write_text("".join(f"{t + self.DESFASE}\t" + json.dumps({"Name": "canario_estres-api-1",
                                                                         "CPUPerc": f"{c:.2f}%"}) + "\n"
                                for t, c in muestras), encoding="utf-8", newline="\n")
        return ruta

    @staticmethod
    def cada_2_s(desde, hasta, cpu=95.0):
        return [(desde + 2 * i, cpu) for i in range(round((hasta - desde) / 2) + 1)]

    def cpu(self, d, muestras):
        return L.cpu_api_en_carga(self.escribir(d, muestras), self.DESFASE, self.T0, L.fases_de("l7"))

    def test_hueco_de_10_s_vale_y_de_10_1_s_no(self):
        with tempfile.TemporaryDirectory() as d:
            # Control y frontera: un hueco de 10,0 s da la media.
            cpu, huecos = self.cpu(d, self.cada_2_s(1150.0, 1200.0) + self.cada_2_s(1210.0, 1270.0))
            if cpu is None or abs(cpu - 95.0) > 1e-9 or huecos:
                self.fail(f"SIN CONCLUSION: el control con un hueco de 10,0 s no da 95,0 ({cpu}, {huecos})")
            cpu, huecos = self.cpu(d, self.cada_2_s(1150.0, 1200.0) + [(1210.1, 95.0)]
                                   + self.cada_2_s(1212.0, 1270.0))
        self.assertIsNone(cpu)
        linea = L.linea_h4_repeticion(2, ("FALLA", []), {"cpu_api": cpu, "huecos_h4": huecos})
        self.assertIn("repeticion 2, h4 (informacion): SIN CONCLUSION", linea)
        self.assertIn("hueco de docker stats: 10.1 s", linea)
        # Control: sin hueco, la línea no habla de huecos.
        self.assertNotIn("hueco", L.linea_h4_repeticion(2, ("FALLA", []), {"cpu_api": 95.0, "huecos_h4": []}))

    def test_sin_huecos_la_misma_media_que_cpu_en_ventana(self):
        muestras = [(1150.0 + 2 * i, 90.0 if i % 2 == 0 else 100.0) for i in range(61)]
        with tempfile.TemporaryDirectory() as d:
            cpu, huecos = self.cpu(d, muestras)
            ventana = L.cpu_en_ventana([pathlib.Path(d) / "stats_pila.txt"], self.DESFASE, 1150.0, 1270.0)
        if cpu is None or huecos:
            self.fail(f"SIN CONCLUSION: sin huecos no hay CPU ({cpu}, {huecos})")
        self.assertAlmostEqual(cpu, ventana["api"]["media"], places=9)

    def test_analizar_l7_usa_la_regla_de_m1(self):
        fuente = inspect.getsource(L.analizar_l7)
        self.assertIn("cpu_api_en_carga(", fuente)
        self.assertNotIn("cpu_en_ventana(", fuente)
        self.assertIn('"huecos_h4": huecos_h4', fuente)


class OrigenGitAlArrancar(unittest.TestCase):
    """(a) y (b) de la tanda 4b: todos los modos imprimen el commit y exigen un
    árbol que sea exactamente el commit antes de tocar Docker (PARADA); al
    terminar, el mismo HEAD. Oráculos literales."""

    HEAD = "a" * 40
    LIMPIO = "   git status --porcelain vacio al arrancar; sin ignorados en app/ ni ficheros ocultos a git status"
    MODOS = (["--hash"], ["--l1", "--t", "0.0196"], ["--l2", "--t", "0.0196"], ["--pico", "--t", "0.0196"],
             ["--l3", "--t", "0.0196"], ["--l3b", "--t", "0.0196"], ["--l7", "--t", "0.0196"],
             ["--d2", "--t", "0.0196"], ["--l5"], ["--l6"])
    # Para la prueba de cableado, que reutiliza el montaje de ParadaEnCurso.
    Fin = ParadaEnCurso.Fin
    CAUSA = ParadaEnCurso.CAUSA

    class Propia(Exception):
        pass

    def test_motivo_control_y_negativos(self):
        if L.motivo_origen_git(self.HEAD, [], [], ["H app/a.py"]) is not None:
            self.fail("SIN CONCLUSION: el control (todo limpio) da motivo")
        casos = (
            ((self.HEAD, ["?? nuevo.txt"], [], []),
             "git status --porcelain no esta vacio: el arbol tiene que estar limpio para medir el commit " + self.HEAD
             + " (1 rutas: ?? nuevo.txt)"),
            ((self.HEAD, [" M app/personal.py"], [], []),
             "git status --porcelain no esta vacio: el arbol tiene que estar limpio para medir el commit "),
            ((None, [], [], []), "git rev-parse HEAD no da un commit: no se sabe que se mide"),
            (("1", [], [], []), "git rev-parse HEAD no da un commit: no se sabe que se mide"),
            (("a" * 39, [], [], []), "git rev-parse HEAD no da un commit: no se sabe que se mide"),
            (("a" * 64, [], [], []), "git rev-parse HEAD no da un commit: no se sabe que se mide"),
            ((self.HEAD, None, [], []), "git status --porcelain falla: no se sabe si el arbol esta limpio"),
            ((self.HEAD, [], None, []), "git ls-files falla: no se sabe si la imagen sale del commit"),
            ((self.HEAD, [], [], None), "git ls-files falla: no se sabe si la imagen sale del commit"),
        )
        for argumentos, prefijo in casos:
            with self.subTest(argumentos=argumentos):
                motivo = L.motivo_origen_git(*argumentos)
                self.assertIsNotNone(motivo)
                self.assertTrue(motivo.startswith(prefijo), motivo)

    def test_h_a_ignorados_que_entran(self):
        if L.ignorados_que_entran(["app/__pycache__/m.cpython-312.pyc"]) != []:
            self.fail("SIN CONCLUSION: el control (__pycache__ y .pyc) da ruta")
        for ruta in ("app/x.env", "app/data/y", "app/no__pycache__/z.py", "app/x.pyc.bak"):
            with self.subTest(ruta=ruta):
                self.assertEqual(L.ignorados_que_entran([ruta]), [ruta])
        for ruta in ("app/x.env", "app/data/y"):
            motivo = L.motivo_origen_git(self.HEAD, [], [ruta], ["H app/a.py"])
            self.assertEqual(motivo, "hay ficheros ignorados por git en lo que copia la imagen (app/, "
                                     f"requirements.txt): {ruta}: entrarian en la imagen sin estar en el commit")

    def test_h_b_etiquetas_ocultas(self):
        if L.etiquetas_ocultas(["H app/c.py"]) != []:
            self.fail("SIN CONCLUSION: el control (etiqueta H) da linea")
        for linea in ("h app/a.py", "S app/b.py"):
            with self.subTest(linea=linea):
                self.assertEqual(L.etiquetas_ocultas([linea]), [linea])
                self.assertEqual(L.motivo_origen_git(self.HEAD, [], [], [linea]),
                                 f"git ls-files -v marca ficheros con assume-unchanged o skip-worktree: {linea}: "
                                 "git status no veria sus cambios")

    def test_lecturas_de_git_con_sus_argumentos(self):
        casos = ((L.estado_git, ["status", "--porcelain", "-uall"]),
                 (L.ignorados_git, ["ls-files", "--others", "--ignored", "--exclude-standard", "--", "app",
                                    "requirements.txt"]),
                 (L.etiquetas_git, ["ls-files", "-v"]),
                 (L.head_repo, ["rev-parse", "HEAD"]))
        for funcion, resto in casos:
            with self.subTest(funcion=funcion.__name__):
                vistas = []

                # vistas se enlaza al definir la función (B023): cada vuelta del
                # bucle anota en su propia lista.
                def bien(args, timeout=900, vistas=vistas):
                    vistas.append(list(args))
                    return L.R(0, "H app/a.py\n", "")
                with mock.patch.object(L, "ejecutar", bien):
                    if funcion() is None:
                        self.fail(f"SIN CONCLUSION: {funcion.__name__} con rc 0 da None")
                self.assertEqual(vistas, [["git", "-C", str(L.RAIZ), *resto]])
                with mock.patch.object(L, "ejecutar", lambda args, timeout=900: L.R(128, "", "fatal")):
                    self.assertIsNone(funcion())

    def main_hasta_docker(self, argv, porcelana, ignorados, etiquetas, previas):
        lineas = []

        def fin():
            raise self.Fin()
        with contextlib.ExitStack() as pila:
            for parche in (mock.patch.object(sys, "argv", ["lanzar.py", *argv]),
                           mock.patch.object(L, "p", lineas.append),
                           mock.patch.object(L, "terminar_con_parada", fin),
                           mock.patch.object(L, "estado_git", lambda: porcelana),
                           mock.patch.object(L, "head_repo", lambda: self.HEAD),
                           mock.patch.object(L, "ignorados_git", lambda: ignorados),
                           mock.patch.object(L, "etiquetas_git", lambda: etiquetas),
                           mock.patch.object(L, "comprobaciones_previas", previas)):
                pila.enter_context(parche)
            try:
                L.main()
            except (self.Fin, self.Propia):
                pass
        return lineas

    def test_main_en_los_10_modos(self):
        def no_docker():
            self.fail("toca Docker antes de la PARADA")

        def propia():
            raise self.Propia()
        negativos = ((["?? nuevo.txt"], [], ["H app/a.py"], "PARADA: git status --porcelain no esta vacio"),
                     ([], ["app/x.env"], ["H app/a.py"], "PARADA: hay ficheros ignorados por git"),
                     ([], [], ["h app/a.py"], "PARADA: git ls-files -v marca ficheros"))
        for argv in self.MODOS:
            with self.subTest(argv=argv):
                # Control: todo limpio, main llega a comprobaciones_previas.
                lineas = self.main_hasta_docker(argv, [], [], ["H app/a.py"], propia)
                if self.LIMPIO not in lineas:
                    self.fail(f"SIN CONCLUSION: el control de {argv} no llega a la linea de arbol limpio: {lineas}")
                self.assertIn("=== commit: " + self.HEAD, lineas)
                for porcelana, ignorados, etiquetas, prefijo in negativos:
                    lineas = self.main_hasta_docker(argv, porcelana, ignorados, etiquetas, no_docker)
                    self.assertIn("=== commit: " + self.HEAD, lineas)
                    self.assertTrue([x for x in lineas if x.startswith(prefijo)], (prefijo, lineas))
                    self.assertNotIn(self.LIMPIO, lineas)

    def test_comparar_head(self):
        if L.comparar_head("a" * 40, "a" * 40) != ("PASA", "el commit no cambia durante la prueba (" + "a" * 40 + ")"):
            self.fail("SIN CONCLUSION: el control (mismo HEAD) no da PASA")
        self.assertEqual(L.comparar_head("a" * 40, "b" * 40),
                         ("FALLA", "el commit cambia durante la prueba: " + "a" * 40 + " -> " + "b" * 40))
        self.assertEqual(L.comparar_head("a" * 40, None), ("SIN CONCLUSION", "no se pudo leer el commit al terminar"))

    def lineas_main_l1(self, heads):
        """main de --l1 con todo lo de Docker simulado (montaje de ParadaEnCurso)
        y head_repo dando `heads` en orden."""
        with tempfile.TemporaryDirectory() as d, contextlib.ExitStack() as pila:
            e = types.SimpleNamespace(raiz=pathlib.Path(d))
            ParadaEnCurso.montar(self, pila, e, escanear=lambda: ("PASA", "anti-fuga sin hallazgos"),
                                 limpiar=lambda: None)
            ParadaEnCurso.montar_main(self, pila, e, ["lanzar.py", "--l1", "--t", "0.0196", "--repeticiones", "1"],
                                      lambda *a: None)
            pila.enter_context(mock.patch.object(L, "head_repo", side_effect=list(heads)))
            with self.assertRaises(self.Fin):
                L.main()
        return e.orden

    def test_cableado_de_comparar_head_en_el_finally(self):
        control = self.lineas_main_l1(["a" * 40, "a" * 40])
        if "PASA  el commit no cambia durante la prueba (" + "a" * 40 + ")" not in control:
            self.fail(f"SIN CONCLUSION: el control (mismo HEAD) no imprime la linea PASA: {control}")
        lineas = self.lineas_main_l1(["a" * 40, "b" * 40])
        self.assertIn("FALLA el commit cambia durante la prueba: " + "a" * 40 + " -> " + "b" * 40, lineas)

    def test_repo_real_da_un_commit(self):
        head = L.head_repo()
        if head is None:
            self.fail("SIN CONCLUSION: git no disponible")
        self.assertTrue(L.PATRON_HEAD.fullmatch(head), head)


# --- Bloque RD: la topología de CPU no depende del compose -------------------
# Referencia completa de la imagen, escrita aquí y no leída de ningún fichero:
# si cambia el FROM de redis_imagen/Dockerfile, se cambian este literal y la
# constante IMG_TOPOLOGIA de los dos lanzadores.
REFERENCIA_TOPOLOGIA = "redis:8.10.2-alpine@sha256:9f8d2d789b9a1d1e3f283f979aa9cbf393373806472e1ccd460e2f9c869b833b"
DIGEST_TOPOLOGIA = "9f8d2d789b9a1d1e3f283f979aa9cbf393373806472e1ccd460e2f9c869b833b"
# La orden entera, con el endurecimiento del contenedor: quitar una opción o
# añadir otra (--privileged) tiene que verse.
ORDEN_DOCKER_TOPOLOGIA = [
    "docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt",
    "no-new-privileges", "--user", "65534:65534", "--entrypoint", "sh",
    "redis:8.10.2-alpine@sha256:9f8d2d789b9a1d1e3f283f979aa9cbf393373806472e1ccd460e2f9c869b833b", "-c",
    "for f in /sys/devices/system/cpu/cpu[0-9]*/topology/thread_siblings_list; do echo $f $(cat $f); done"]
SALIDA_TOPOLOGIA = ("/sys/devices/system/cpu/cpu0/topology/thread_siblings_list 0-1\n"
                    "/sys/devices/system/cpu/cpu1/topology/thread_siblings_list 0-1\n"
                    "/sys/devices/system/cpu/cpu10/topology/thread_siblings_list 2,10\n"
                    "/sys/devices/system/cpu/cpu2/topology/thread_siblings_list 2,10\n"
                    "/sys/devices/system/cpu/cpu3/topology/thread_siblings_list 3\n")
HERMANAS_TOPOLOGIA = {0: frozenset({0, 1}), 1: frozenset({0, 1}), 2: frozenset({2, 10}), 3: frozenset({3}),
                      10: frozenset({2, 10})}
RAIZ_REPO = pathlib.Path(__file__).resolve().parent.parent.parent
COMPOSE_REAL = RAIZ_REPO / "docker-compose.yml"
DOCKERFILE_REDIS = RAIZ_REPO / "redis_imagen" / "Dockerfile"


def lineas_from(texto):
    """Las líneas FROM de un Dockerfile tal cual, sin distinguir mayúsculas y
    sin contar los comentarios. Solo CRLF se trata como LF: cualquier otra
    diferencia se queda en la línea y la ve la comparación exacta."""
    return [linea for linea in texto.replace("\r\n", "\n").split("\n") if linea.split()[:1]
            and linea.split()[0].upper() == "FROM"]


def motivo_dockerfile(ruta):
    """None si el único FROM del Dockerfile es la referencia esperada; si no,
    el motivo. Lector estricto que vive en la prueba, con las reglas de froms_de
    (tests/security/verificar_escaneos.py) y sin admitir tampoco AS: lo que no
    se lee como la línea exacta se rechaza, no se salta."""
    if not ruta.is_file():
        return "no existe el Dockerfile"
    crudo = ruta.read_bytes()
    if crudo.startswith(b"\xef\xbb\xbf"):
        return "el Dockerfile empieza por BOM"
    texto = crudo.decode("utf-8")
    if any(linea.split()[:1] and linea.split()[0].upper() == "ARG" for linea in texto.split("\n")):
        return "ARG no admitido"
    lineas = lineas_from(texto)
    if len(lineas) != 1:
        return f"{len(lineas)} lineas FROM, se espera 1"
    resto = lineas[0].split()[1:]
    if "$" in lineas[0]:
        return "variable en FROM"
    if any(x.startswith("--") for x in resto):
        return "opcion de FROM no admitida"
    if len(resto) >= 3 and resto[1].upper() == "AS":
        return "AS no admitido"
    if len(resto) != 1:
        return "FROM con una forma no admitida"
    imagen, arroba, digest = resto[0].partition("@")
    if not arroba:
        return "FROM sin digest"
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        return "digest mal formado"
    if ":" not in imagen:
        return "digest sin etiqueta"
    if imagen != "redis:8.10.2-alpine":
        return "otra imagen"
    if digest != "sha256:" + DIGEST_TOPOLOGIA:
        return "otro digest"
    if lineas[0] != "FROM " + REFERENCIA_TOPOLOGIA:
        return "no es la linea FROM exacta"
    return None


def clave_yaml(linea):
    """La clave de una línea "clave: valor" sin sangría ni comillas."""
    return linea.strip().partition(":")[0].strip().strip("'\"")


def bloque_yaml(lineas, sangria):
    """Las líneas del principio con más sangría que `sangria`: el contenido de
    la clave que las precede."""
    return list(itertools.takewhile(lambda linea: len(linea) - len(linea.lstrip(" ")) > sangria, lineas))


def motivo_compose(texto):
    """None si el servicio redis del compose se construye solo con
    "context: ./redis_imagen" y no declara image; si no, el motivo. Lee por
    líneas y sangría (la biblioteca estándar no trae YAML) la única forma que
    usa el repo; las líneas de comentario no cuentan."""
    lineas = [linea.rstrip() for linea in texto.splitlines()
              if linea.strip() and not linea.lstrip().startswith("#")]
    if lineas.count("services:") != 1:
        return "no hay una unica seccion services"
    servicios = bloque_yaml(lineas[lineas.index("services:") + 1:], 0)
    # Solo cuentan las claves del nivel de los servicios: un redis: dentro de
    # depends_on tiene más sangría.
    posiciones = [i for i, linea in enumerate(servicios)
                  if re.match(r"  \S", linea) and clave_yaml(linea) == "redis"]
    if len(posiciones) != 1:
        return f"{len(posiciones)} servicios redis, se espera 1"
    if servicios[posiciones[0]] != "  redis:":
        return "servicio redis con una forma no admitida"
    servicio = bloque_yaml(servicios[posiciones[0] + 1:], 2)
    claves = [(i, clave_yaml(linea)) for i, linea in enumerate(servicio) if re.match(r"    \S", linea)]
    imagenes = [i for i, clave in claves if clave == "image"]
    builds = [i for i, clave in claves if clave == "build"]
    if imagenes:
        return "image y build a la vez" if builds else "image sin build"
    if len(builds) != 1:
        return f"{len(builds)} claves build, se espera 1"
    if servicio[builds[0]] != "    build:":
        return "build en forma corta"
    construccion = bloque_yaml(servicio[builds[0] + 1:], 4)
    ajenas = [clave_yaml(linea) for linea in construccion
              if re.match(r"      \S", linea) and clave_yaml(linea) != "context"]
    if ajenas:
        return f"clave de build no admitida: {ajenas[0]}"
    if construccion != ["      context: ./redis_imagen"]:
        return "otro contexto de build"
    return None


class ImagenDeTopologia(unittest.TestCase):
    """La constante de los dos lanzadores es la imagen base que usa el repo. El
    lanzador no lee el compose ni el Dockerfile: esta comparación es la que ve
    que se separan, y solo cuando se ejecutan las unitarias."""

    DOCKERFILE_BUENO = ("# comentario\n"
                        "FROM redis:8.10.2-alpine@sha256:"
                        "9f8d2d789b9a1d1e3f283f979aa9cbf393373806472e1ccd460e2f9c869b833b\n"
                        "\n"
                        "RUN apk add --no-cache busybox\n"
                        "USER 999:1000\n")
    COMPOSE_BUENO = ("name: canario\n"
                     "\n"
                     "services:\n"
                     "  redis:\n"
                     "    # comentario\n"
                     "    build:\n"
                     "      context: ./redis_imagen\n"
                     '    user: "999:1000"\n'
                     "  api:\n"
                     "    build:\n"
                     "      context: .\n"
                     "    depends_on:\n"
                     "      redis:\n"
                     "        condition: service_healthy\n"
                     "\n"
                     "volumes:\n"
                     "  datos:\n")
    BUILD_BUENO = "    build:\n      context: ./redis_imagen\n"
    IMAGE_VIEJA = ("    image: redis:8.10.2-alpine@sha256:"
                   "9f8d2d789b9a1d1e3f283f979aa9cbf393373806472e1ccd460e2f9c869b833b\n")

    def cambiar(self, bueno, viejo, nuevo):
        """El sintético bueno con un solo cambio. Si el trozo no está una sola
        vez, la negativa no probaría lo que dice."""
        if bueno.count(viejo) != 1:
            self.fail(f"SIN CONCLUSION: el trozo {viejo!r} no esta una sola vez en el sintetico")
        return bueno.replace(viejo, nuevo)

    def motivo_de_bytes(self, contenido):
        with tempfile.TemporaryDirectory() as d:
            ruta = pathlib.Path(d) / "Dockerfile"
            ruta.write_bytes(contenido)
            return motivo_dockerfile(ruta)

    def control_dockerfile(self):
        motivo = self.motivo_de_bytes(self.DOCKERFILE_BUENO.encode("utf-8"))
        if motivo is not None:
            self.fail(f"SIN CONCLUSION: el lector rechaza el Dockerfile bueno: {motivo}")

    def control_compose(self):
        motivo = motivo_compose(self.COMPOSE_BUENO)
        if motivo is not None:
            self.fail(f"SIN CONCLUSION: el lector rechaza el compose bueno: {motivo}")

    def test_t1_constantes_iguales_al_literal(self):
        for modulo in (L, DIAG):
            with self.subTest(modulo=modulo.__name__):
                self.assertEqual(
                    modulo.IMG_TOPOLOGIA,
                    "redis:8.10.2-alpine@sha256:9f8d2d789b9a1d1e3f283f979aa9cbf393373806472e1ccd460e2f9c869b833b")

    def test_t2_ficheros_reales(self):
        self.assertEqual(
            lineas_from(DOCKERFILE_REDIS.read_text(encoding="utf-8")),
            ["FROM redis:8.10.2-alpine@sha256:9f8d2d789b9a1d1e3f283f979aa9cbf393373806472e1ccd460e2f9c869b833b"])
        self.assertIsNone(motivo_dockerfile(DOCKERFILE_REDIS))
        self.assertIsNone(motivo_compose(COMPOSE_REAL.read_text(encoding="utf-8")))

    def test_t3_negativas_del_lector_del_compose(self):
        contexto = "      context: ./redis_imagen\n"
        servicio = "  redis:\n    # comentario\n" + self.BUILD_BUENO + '    user: "999:1000"\n'
        casos = (
            ("forma vieja sola", self.BUILD_BUENO, self.IMAGE_VIEJA, "image sin build"),
            ("image y build", self.BUILD_BUENO, self.IMAGE_VIEJA + self.BUILD_BUENO, "image y build a la vez"),
            ("otro contexto", contexto, "      context: ./otro\n", "otro contexto de build"),
            ("forma corta", self.BUILD_BUENO, "    build: ./redis_imagen\n", "build en forma corta"),
            ("dockerfile", contexto, contexto + "      dockerfile: Otro\n", "clave de build no admitida: dockerfile"),
            ("dockerfile_inline", contexto, contexto + "      dockerfile_inline: |\n        FROM redis:8\n",
             "clave de build no admitida: dockerfile_inline"),
            ("target", contexto, contexto + "      target: base\n", "clave de build no admitida: target"),
            ("args", contexto, contexto + "      args:\n        X: 1\n", "clave de build no admitida: args"),
            ("additional_contexts", contexto, contexto + "      additional_contexts:\n        otro: ./otro\n",
             "clave de build no admitida: additional_contexts"),
            # En el sintético, api sigue teniendo redis: en su depends_on: al
            # quitar el servicio, esa es la única mención que queda.
            ("ausente, redis solo en depends_on", servicio, "", "0 servicios redis, se espera 1"),
            ("ausente del todo", None, None, "0 servicios redis, se espera 1"),
            ("duplicado", servicio, servicio + servicio, "2 servicios redis, se espera 1"),
            ("referencia solo en un comentario", self.BUILD_BUENO, "    # " + self.IMAGE_VIEJA.lstrip(),
             "0 claves build, se espera 1"))
        for nombre, viejo, nuevo, motivo in casos:
            with self.subTest(caso=nombre):
                self.control_compose()
                if viejo is None:
                    # Sin servicio y sin la mención de depends_on.
                    texto = self.cambiar(self.COMPOSE_BUENO, servicio, "")
                    texto = self.cambiar(
                        texto, "    depends_on:\n      redis:\n        condition: service_healthy\n", "")
                else:
                    texto = self.cambiar(self.COMPOSE_BUENO, viejo, nuevo)
                self.assertEqual(motivo_compose(texto), motivo)

    def test_t4_negativas_del_lector_del_dockerfile(self):
        linea = "FROM redis:8.10.2-alpine@sha256:9f8d2d789b9a1d1e3f283f979aa9cbf393373806472e1ccd460e2f9c869b833b\n"
        digest = "9f8d2d789b9a1d1e3f283f979aa9cbf393373806472e1ccd460e2f9c869b833b"
        casos = (
            ("sin FROM", linea, "", "0 lineas FROM, se espera 1"),
            ("dos FROM", linea, linea + linea, "2 lineas FROM, se espera 1"),
            ("sin digest", "@sha256:" + digest, "", "FROM sin digest"),
            ("digest sin etiqueta", "redis:8.10.2-alpine@", "redis@", "digest sin etiqueta"),
            ("digest de 63", digest, digest[:63], "digest mal formado"),
            ("digest en mayusculas", digest, digest.upper(), "digest mal formado"),
            ("otro digest", digest, "a" * 64, "otro digest"),
            ("otra imagen", "redis:8.10.2-alpine", "postgres:8.10.2-alpine", "otra imagen"),
            ("--platform", "FROM redis", "FROM --platform=linux/amd64 redis", "opcion de FROM no admitida"),
            ("ARG", linea, "ARG X=1\n" + linea, "ARG no admitido"),
            ("variable", "redis:8.10.2-alpine", "redis:${VERSION}", "variable en FROM"),
            ("AS nombre", digest, digest + " AS base", "AS no admitido"),
            ("from en minusculas", "FROM redis", "from redis", "no es la linea FROM exacta"))
        for nombre, viejo, nuevo, motivo in casos:
            with self.subTest(caso=nombre):
                self.control_dockerfile()
                texto = self.cambiar(self.DOCKERFILE_BUENO, viejo, nuevo)
                self.assertEqual(self.motivo_de_bytes(texto.encode("utf-8")), motivo)
        with self.subTest(caso="BOM"):
            self.control_dockerfile()
            self.assertEqual(self.motivo_de_bytes(b"\xef\xbb\xbf" + self.DOCKERFILE_BUENO.encode("utf-8")),
                             "el Dockerfile empieza por BOM")
        with self.subTest(caso="ausente"), tempfile.TemporaryDirectory() as d:
            self.control_dockerfile()
            self.assertEqual(motivo_dockerfile(pathlib.Path(d) / "Dockerfile"), "no existe el Dockerfile")

    def test_t4_formas_admitidas_del_dockerfile(self):
        self.control_dockerfile()
        comentado = self.cambiar(self.DOCKERFILE_BUENO, "# comentario\n", "# FROM otra:1\n  # FROM otra:2\n")
        self.assertIsNone(self.motivo_de_bytes(comentado.encode("utf-8")))
        crlf = self.DOCKERFILE_BUENO.encode("utf-8").replace(b"\n", b"\r\n")
        self.assertEqual(crlf.count(b"\r\n"), 5)
        self.assertIsNone(self.motivo_de_bytes(crlf))

    def test_t5_historico_la_regex_vieja_no_encaja_con_el_compose_real(self):
        # No prueba código nuevo: deja escrito por qué los dos lanzadores daban
        # PARADA desde 47ea7e4 (redis pasó de image: a build:). La regex es una
        # copia literal de la que se quitó.
        vieja = re.compile(r"^\s*image:\s*(redis:\S+@sha256:[0-9a-f]{64})\s*$", re.MULTILINE)
        encaje = vieja.search(self.cambiar(self.COMPOSE_BUENO, self.BUILD_BUENO, self.IMAGE_VIEJA))
        if encaje is None or encaje.group(1) != REFERENCIA_TOPOLOGIA:
            self.fail("SIN CONCLUSION: la regex vieja no encuentra la forma vieja")
        self.assertIsNone(vieja.search(COMPOSE_REAL.read_text(encoding="utf-8")))


class LeerTopologia(unittest.TestCase):
    """leer_topologia() REAL de los dos lanzadores, simulando solo ejecutar."""

    @staticmethod
    def leer(modulo, r=None, error=None):
        """(lo que devuelve leer_topologia, las órdenes que recibió ejecutar).
        Con `error`, ejecutar lo lanza; TimeoutExpired lleva el plazo real de la
        llamada."""
        ordenes = []

        def ejecutar_falso(args, timeout=900):
            ordenes.append(list(args))
            if error is subprocess.TimeoutExpired:
                raise subprocess.TimeoutExpired(args, timeout)
            if error is not None:
                raise error
            return modulo.R(*(r or (0, SALIDA_TOPOLOGIA, "")))

        with mock.patch.object(modulo, "ejecutar", ejecutar_falso):
            return modulo.leer_topologia(), ordenes

    def test_t6_orden_entera_y_hermanas(self):
        for modulo in (L, DIAG):
            with self.subTest(modulo=modulo.__name__):
                hermanas, ordenes = self.leer(modulo)
                self.assertEqual(ordenes, [ORDEN_DOCKER_TOPOLOGIA])
                self.assertEqual(hermanas, HERMANAS_TOPOLOGIA)
        # lanzar.py conserva COMPOSE para levantar la pila: la topología no lo
        # lee, así que una ruta que no existe no cambia nada.
        with self.subTest(modulo="lanzar, COMPOSE inexistente"), tempfile.TemporaryDirectory() as d:
            ruta = pathlib.Path(d) / "no_existe.yml"
            if ruta.exists():
                self.fail("SIN CONCLUSION: la ruta que no debe existir existe")
            with mock.patch.object(L, "COMPOSE", ruta):
                hermanas, ordenes = self.leer(L)
            self.assertEqual(ordenes, [ORDEN_DOCKER_TOPOLOGIA])
            self.assertEqual(hermanas, HERMANAS_TOPOLOGIA)

    def test_t7_fallos_con_su_mensaje(self):
        casos = (
            ("codigo distinto de 0", (125, SALIDA_TOPOLOGIA, "fallo simulado\n"), None,
             "no se pudo leer la topologia de CPU de la VM de Docker (codigo 125): 'fallo simulado'"),
            ("salida vacia", (0, "", ""), None,
             "no se pudo leer la topologia de CPU de la VM de Docker (codigo 0): ''"),
            ("plazo", None, subprocess.TimeoutExpired,
             "la lectura de la topologia de CPU de la VM de Docker no termina en 300 s"),
            ("docker no se ejecuta", None, OSError("fallo simulado"),
             "no se pudo ejecutar docker para leer la topologia de CPU: fallo simulado"))
        for modulo in (L, DIAG):
            for nombre, r, error, mensaje in casos:
                with self.subTest(modulo=modulo.__name__, caso=nombre):
                    if self.leer(modulo)[0] != HERMANAS_TOPOLOGIA:
                        self.fail("SIN CONCLUSION: el control (codigo 0 y salida buena) no da las hermanas")
                    with self.assertRaises(modulo.Parada) as capturada:
                        self.leer(modulo, r, error)
                    self.assertEqual(str(capturada.exception), mensaje)

    @staticmethod
    def huella(nodo):
        """Argumentos y cuerpo sin la docstring, por ast.dump (sin posiciones),
        como huella_funcion de tests/produccion/test_lanzar.py."""
        cuerpo = nodo.body[1:] if ast.get_docstring(nodo) is not None else nodo.body
        return ast.dump(nodo.args) + "|" + "|".join(ast.dump(n) for n in cuerpo)

    def test_t8_copias_iguales_por_ast(self):
        funciones = []
        for modulo in (L, DIAG):
            arbol = ast.parse(pathlib.Path(modulo.__file__).read_text(encoding="utf-8"))
            funciones.append({n.name: n for n in arbol.body if isinstance(n, ast.FunctionDef)})
        de_lanzar, de_diagnosticar = funciones
        # Por función, el operador que cambia su mutante de control.
        for nombre, viejo, nuevo in (("leer_topologia", ast.Or, ast.And), ("lista_cpus", ast.Add, ast.Sub)):
            with self.subTest(funcion=nombre):
                self.assertIn(nombre, de_lanzar)
                self.assertIn(nombre, de_diagnosticar)
                mutante = copy.deepcopy(de_lanzar[nombre])
                nodo = next((n for n in ast.walk(mutante) if isinstance(getattr(n, "op", None), viejo)), None)
                if nodo is None:
                    self.fail(f"SIN CONCLUSION: el mutante de {nombre} no encuentra {viejo.__name__}")
                nodo.op = nuevo()
                if self.huella(mutante) == self.huella(de_diagnosticar[nombre]):
                    self.fail(f"SIN CONCLUSION: el mutante de {nombre} da la misma huella")
                self.assertEqual(self.huella(de_lanzar[nombre]), self.huella(de_diagnosticar[nombre]))


# =============================================================================
# I13, commit 3: --imagenes y --brazo. main de verdad de principio a fin, con git
# de verdad sobre un repo temporal y Docker simulado orden a orden. Cada guarda
# se prueba a través de main: antes, el caso bueno; después, el motivo exacto y
# que la pila no se arrancó.
# =============================================================================
import test_imagenes as TI

SEIS_FIJADAS = ("redis", "postgres", "api", "broker", "gestion", "caddy")
ID_FIJADO = {"redis": "sha256:" + "1" * 64, "postgres": "sha256:" + "2" * 64, "api": "sha256:" + "3" * 64,
             "broker": "sha256:" + "3" * 64, "gestion": "sha256:" + "3" * 64, "caddy": "sha256:" + "4" * 64}
ID_OTRA = "sha256:" + "9" * 64
LINEA_ESTRES_LITERAL = ("INFO canario.arranque: LIMITES (configurados): acceso=1000000/300 cuenta=1000000/60 "
                        "denuncia=1000000/3600 destinatario=1000000/900 destinatario_dia=1000000/86400 "
                        "mensajes=1000000/3600 otras=1000000/60 registro=1000000/3600 seguimiento=1000000/60")
# El override entero, escrito a mano. CORTO es el commit abreviado del repo temporal.
OVERRIDE_FIJADO = """services:
  redis:
    build: !reset null
    image: canario_q13-redis:CORTO
    pull_policy: never
  postgres:
    build: !reset null
    image: canario_q13-postgres:CORTO
    pull_policy: never
  api:
    build: !reset null
    image: canario_q13-api:CORTO
    pull_policy: never
  broker:
    build: !reset null
    image: canario_q13-broker:CORTO
    pull_policy: never
  gestion:
    build: !reset null
    image: canario_q13-gestion:CORTO
    pull_policy: never
  caddy:
    build: !reset null
    image: canario_q13-caddy:CORTO
    pull_policy: never
"""
COMPOSE_L2 = ("docker compose -p canario_estres -f docker-compose.yml --profile gestion -f limites_estres.yml "
              "-f cpuset_estres.yml -f postgres_estres.yml ")
COMPOSE_L2_FIJADAS = ("docker compose -p canario_estres -f docker-compose.yml --profile gestion -f limites_estres.yml "
                      "-f cpuset_estres.yml -f imagenes_fijadas.yml -f postgres_estres.yml ")


def config_de(servicio):
    """La configuración de imagen de cada servicio: una para los tres de la api."""
    return TI.config_imagen((TI.A,), ["api" if servicio in ("broker", "gestion") else servicio])


def digest_de(config):
    return "sha256:" + hashlib.sha256(json.dumps(config).encode()).hexdigest()


class DockerDelLanzador:
    """Las órdenes de docker de main hasta el final de una repetición. git se
    ejecuta de verdad. `nombres` es {nombre de imagen: [configuración, .Id]} y
    `corren`, {servicio: .Image de su contenedor}."""

    CONTENEDORES: ClassVar[dict] = {"api": "a" * 64, "caddy": "e" * 64, "postgres": "c" * 64, "redis": "f" * 64}

    def __init__(self):
        self.real = L.ejecutar
        self.ordenes, self.nombres, self.overrides = [], {}, []
        self.contenedores = dict(self.CONTENEDORES)
        self.corren = {s: ID_FIJADO[s] for s in self.CONTENEDORES}
        self.linea = LINEA_ESTRES_LITERAL
        self.al_bajar = lambda: None

    def ejecutar(self, args, timeout=900):
        if args[0] == "git":
            return self.real(args, timeout=timeout)
        self.ordenes.append(list(args))
        codigo, salida = self.compose(args) if args[1] == "compose" else self.suelta(args)
        return L.R(codigo, salida, "" if codigo == 0 else "fallo simulado")

    def compose(self, args):
        i = 8
        while args[i] == "-f":
            i += 2
        orden = args[i]
        if orden == "config" and "json" in args:
            comando = ["postgres"]
            if any(a.endswith("postgres_estres.yml") for a in args):
                comando += ["-c", "log_checkpoints=on", "-c", "log_autovacuum_min_duration=0"]
            return 0, json.dumps({"services": {"postgres": {"command": comando}}})
        if orden == "ps":
            return 0, self.contenedores[args[-1]] + "\n"
        if orden == "run":
            return 0, f"empresa creada: empresa_id={'0' * 36} identificador_publico={'b' * 32}\n"
        if orden == "up":
            self.overrides += [pathlib.Path(a).read_bytes().decode() for a in args if a.endswith("imagenes_fijadas.yml")]
            if "--force-recreate" in args:
                self.contenedores["api"] = ID_API_NUEVO
        if orden == "down" and "--rmi" in args:
            self.al_bajar()
        return 0, ""

    def suelta(self, args):
        if args[1] == "save":
            if args[4] not in self.nombres:
                return 1, ""
            TI.escribir_tar(args[3], self.nombres[args[4]][0])
            return 0, ""
        if args[1:3] == ["image", "inspect"]:
            return (0, self.nombres[args[-1]][1] + "\n") if args[-1] in self.nombres else (1, "")
        if args[1] == "logs":
            return 0, self.linea + "\n"
        if args[1] == "info":
            return 0, {"{{.NCPU}}": "5", "{{.SystemTime}}": "2026-12-26T10:00:00Z"}.get(args[-1], "29") + "\n"
        if args[1] == "run":
            return 0, SALIDA_TOPOLOGIA
        if args[1] == "inspect":
            servicio = {ident: s for s, ident in self.contenedores.items()}[args[-1]]
            return 0, {"{{.Image}}": self.corren[servicio], "{{.HostConfig.CpusetCpus}}": "0", "{{.RestartCount}}": "0",
                       "{{json .Args}}": '["-c", "log_checkpoints=on", "-c", "log_autovacuum_min_duration=0"]'}[args[3]] + "\n"
        return 0, ""  # ps, network ls, volume ls, image ls: no hay nada previo


class MainConDocker(unittest.TestCase):
    """El montaje: un repo temporal por prueba, copiado de un molde con P (el
    candidato), C (la congelación, solo docs/), B (el brazo) y H (el merge de C
    en la rama del brazo)."""

    @classmethod
    def setUpClass(cls):
        cls.dir_clase = pathlib.Path(tempfile.mkdtemp(prefix="canario_test_lanzar_")).resolve()
        cls.addClassCleanup(TI.borrar_con_git, cls.dir_clase)
        molde = cls.dir_clase / "molde"
        cls.P = TI.crear_repo(molde)
        cls.C = TI.commit(molde, {"docs/congelacion.md": "c\n"}, "docs: congelacion")
        TI.git(molde, "switch", "-q", "-c", "brazo", cls.P)
        cls.B = TI.commit(molde, TI.APP_BRAZO, "feat: brazo")
        TI.git(molde, "merge", "-q", "--no-ff", "-m", "merge", cls.C)
        cls.H = TI.git(molde, "rev-parse", "HEAD")
        TI.git(molde, "switch", "-q", "principal")

    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp(dir=self.dir_clase))
        self.repo = self.dir / "repo"
        shutil.copytree(self.dir_clase / "molde", self.repo)
        (self.dir / "tmp").mkdir()
        self.docker = DockerDelLanzador()
        self.muertes = []
        self.antes_de_repeticion = lambda rep: None
        eventos = types.SimpleNamespace(parar=lambda: None, ilegibles=0)
        for parche in (mock.patch.object(L, "RAIZ", self.repo),
                       mock.patch.object(L, "ejecutar", self.docker.ejecutar),
                       # Todo lo temporal, también verificacion_estres.txt, dentro de la prueba.
                       mock.patch.object(tempfile, "tempdir", str(self.dir / "tmp")),
                       mock.patch.object(L, "SALIDA_TEXTO", self.dir / "verificacion_estres.txt"),
                       mock.patch.object(L, "puertos_ocupados", list),
                       mock.patch.object(L, "elegir_cpus", lambda hermanas: ([0], [1], "texto", False)),
                       mock.patch.object(L, "comprobar_origen_produccion", lambda: None),
                       mock.patch.object(L, "EventosDocker", lambda inicio, ruta: eventos),
                       mock.patch.object(L, "streamer_vivo", lambda s: True),
                       mock.patch.object(L, "ejecutar_control", lambda ej, etapa: True),
                       mock.patch.object(L, "ejecutar_repeticion_fases", self.repeticion),
                       mock.patch.object(L, "escanear_salida", lambda ej: ("PASA", "sin hallazgos")),
                       mock.patch.object(L, "escanear_texto_final", lambda ej: None)):
            parche.start()
            self.addCleanup(parche.stop)

    def repeticion(self, ej, modo, rep, n_reps):
        """Lo de verdad de una repetición hasta el alta de la empresa; el resto,
        un resultado que da PASA salvo que haya muertes. No reproduce las
        repeticiones 2 y 3 de l3b, que no bajan la pila y solo recrean la API:
        ese tramo está en test_l3b_la_api_recreada_es_la_fijada."""
        self.antes_de_repeticion(rep)
        L.preparar_repeticion(ej, rep)
        L.alta_empresa("Empresa estres A")
        victimas = {r: {"base": {"p95_ms": 50}, "carga": {"peticiones": 600, "p95_ms": 60, "tasa_errores": 0.0},
                        "descartes_aviso": 0} for r in L.SLO_VICTIMAS_MS}
        detalle = {"victimas": victimas, "login": {"p95_ms": 2000, "tasa_errores": 0.0, "descartes_aviso": 0},
                   "tiempo": 0, "humo_posterior": True}
        parte = {"resultado": "PASA", "validez": [], "control_ataque": None, "detalle": detalle}
        nombres = {"l2": ["l2"], "pico": ["pico"], "l3b": ["l3b-a", "l3b-b"]}[modo]
        return {"modo": modo, "repeticion": rep, "muertes": self.muertes if rep == 1 else [], "reinicios": 0,
                "comun": [], "partes": dict.fromkeys(nombres, parte), "veredictos": {n: ("PASA", []) for n in nombres}}

    def correr(self, *argv):
        """(código de salida, líneas de la consola) de main."""
        self.docker.ordenes.clear()
        self.docker.overrides.clear()
        consola = io.StringIO()
        with mock.patch.object(sys, "argv", ["lanzar.py", *argv]), mock.patch.object(L, "BASE", list(L.BASE)), \
                mock.patch.object(L, "lineas_salida", []), mock.patch.dict(L.ACTUAL, {"ej": None}), \
                mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False}), \
                contextlib.redirect_stdout(consola), self.assertRaises(SystemExit) as ctx:
            L.main()
        return ctx.exception.code, consola.getvalue().splitlines()

    def bueno(self, *argv):
        codigo, lineas = self.correr(*argv)
        if codigo != 0 or lineas[-1] != "RESULTADO GLOBAL: OK":
            self.fail(f"SIN CONCLUSION: el caso bueno no termina en OK: {codigo} {lineas}")
        return lineas

    def ordenes(self):
        """Las órdenes de docker en una línea, con cada fichero por su nombre."""
        return [" ".join(pathlib.Path(a).name if a.endswith((".yml", ".tar")) else a for a in orden)
                for orden in self.docker.ordenes]

    def parada_sin_pila(self, motivo, *argv):
        """main da una única PARADA con ese motivo exacto y no arranca la pila."""
        codigo, lineas = self.correr(*argv)
        self.assertEqual(codigo, 1)
        self.assertEqual([x for x in lineas if "PARADA" in x], ["PARADA: " + motivo, "RESULTADO GLOBAL: NO OK (PARADA)"])
        self.assertFalse([x for x in lineas if "ERROR INESPERADO" in x or x.startswith("=== arranque de la pila")])
        self.assertEqual([o for o in self.ordenes() if " up " in o or " down " in o], [])


class SinLasOpcionesNuevas(MainConDocker):
    """U8: sin --imagenes, las órdenes de Docker son las de siempre."""

    PREVIAS = ("docker info --format {{.ServerVersion}}",
               "docker ps -a --format {{.Names}}", "docker network ls --format {{.Name}}",
               "docker volume ls --format {{.Name}}", "docker image ls --format {{.Repository}}",
               "docker network ls -q",
               "docker compose -p canario_estres -f docker-compose.yml --profile gestion config --quiet",
               " ".join(ORDEN_DOCKER_TOPOLOGIA), "docker info --format {{.NCPU}}")
    MODO: ClassVar[list] = ["--l2", "--t", "0.0196", "--repeticiones", "1"]

    def test_u8_las_ordenes_de_una_repeticion(self):
        with mock.patch.object(L, "cargar_imagenes", side_effect=AssertionError("no se pidio --imagenes")):
            codigo, lineas = self.correr(*self.MODO)
        api, caddy, postgres, redis = ("a" * 64, "e" * 64, "c" * 64, "f" * 64)
        config = ("docker compose -p canario_estres -f docker-compose.yml --profile gestion -f limites_estres.yml "
                  "-f cpuset_estres.yml config --format json")
        cpuset = "docker inspect --format {{.HostConfig.CpusetCpus}} "
        self.assertEqual(self.ordenes(), [
            *self.PREVIAS, config, COMPOSE_L2 + "config --format json", "docker info --format {{.SystemTime}}",
            COMPOSE_L2 + "up -d --build --wait api caddy", COMPOSE_L2 + "ps -q api", "docker logs " + api,
            "docker inspect --format {{.RestartCount}} " + api,
            COMPOSE_L2 + "ps -q api", cpuset + api, COMPOSE_L2 + "ps -q caddy", cpuset + caddy,
            COMPOSE_L2 + "ps -q postgres", cpuset + postgres, COMPOSE_L2 + "ps -q redis", cpuset + redis,
            COMPOSE_L2 + "ps -q api", COMPOSE_L2 + "ps -q caddy", COMPOSE_L2 + "ps -q postgres",
            COMPOSE_L2 + "ps -q redis",
            "docker inspect --format {{.Image}} " + api, "docker inspect --format {{.Image}} " + caddy,
            "docker inspect --format {{json .Args}} " + postgres,
            COMPOSE_L2 + "run --rm -T gestion alta-empresa --nombre Empresa estres A --zona Europe/Madrid",
            "docker ps -a --format {{.Names}}", "docker ps -a --format {{.Names}}",
            COMPOSE_L2 + "down -v --rmi local",
            "docker ps -a --format {{.Names}}", "docker network ls --format {{.Name}}",
            "docker volume ls --format {{.Name}}", "docker image ls --format {{.Repository}}"])
        # Con una sola repetición, A1 da SIN CONCLUSION: es el único motivo.
        self.assertEqual(codigo, 1)
        self.assertEqual([x for x in lineas if x.startswith(("FALLA", "SIN CONCLUSION", "PARADA", "ERROR"))],
                         ["SIN CONCLUSION l2: SIN CONCLUSION (solo 1 repeticiones (A1 exige 3))"])

    def test_u8_la_salida_no_dice_nada_de_las_imagenes_fijadas(self):
        lineas = self.bueno("--l2", "--t", "0.0196")
        self.assertIn(f"   repeticion 1: imagenes de referencia, api ({ID_FIJADO['api']}) y caddy ({ID_FIJADO['caddy']})",
                      lineas)
        for texto in ("JSON", "canario_q13", "identidad", "brazo", "anotad"):
            self.assertEqual([x for x in lineas if texto in x], [], texto)

    def test_sin_evidencia_no_hay_nada_nuevo(self):
        with mock.patch.object(L, "Evidencia", side_effect=AssertionError("no se pidio --evidencia")):
            lineas = self.bueno("--l2", "--t", "0.0196")
        self.assertEqual([x for x in lineas if "videncia" in x or "INCOMPLETA" in x or "SHA-256" in x], [])
        self.assertEqual((self.dir / "verificacion_estres.txt").read_text(encoding="utf-8").splitlines(), lineas)


class ConImagenesFijadas(MainConDocker):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # Una sola carga para toda la clase (compila cuatro ficheros grandes);
        # la carga en cada main se prueba en CargaDeImagenes. El literal del
        # árbol es el del app/ del repo temporal; lo demás, de verdad.
        cls.img = L.cargar_imagenes()
        cls.img.ARBOL_APP_BRAZO = "8ea513896e0c220fe5678058557bbeb2850ae14c"

    def setUp(self):
        super().setUp()
        parche = mock.patch.object(L, "cargar_imagenes", lambda: self.img)
        parche.start()
        self.addCleanup(parche.stop)
        self.evidencia = self.dir / "evidencia"
        self.evidencia.mkdir()
        self.candidato = self.escribir_json("candidato.json", self.P)
        self.brazo = self.escribir_json("brazo.json", self.B, self.P)

    def escribir_json(self, nombre, commit, commit_base=None):
        """Un imagenes.json con la forma del de verdad, y sus seis nombres en Docker."""
        servicios = {}
        for s in SEIS_FIJADAS:
            propio = commit if commit_base is None or s in ("api", "broker", "gestion") else commit_base
            imagen = f"canario_q13-{s}:{propio[:12]}"
            self.docker.nombres[imagen] = [config_de(s), ID_FIJADO[s]]
            servicios[s] = {"nombre": imagen, "digest": digest_de(config_de(s)), "id": ID_FIJADO[s],
                            "sha256_tar": "0" * 64}
        hash_app = "35 " + "5" * 64 if commit_base is None else \
            "35 aceff36b0911fdc356321d58876e47cf8af4f6b4bd9580c375b2050c21a3f3dd"
        ruta = self.dir / nombre
        ruta.write_bytes(json.dumps({"brazo": commit_base is not None, "commit": commit, "commit_base": commit_base,
                                     "hash_app": hash_app, "servicios": servicios}).encode())
        return ruta

    def args(self, ruta, *resto, modo="--l2"):
        return [modo, "--t", "0.0196", "--imagenes", str(ruta), "--evidencia", str(self.evidencia), *resto]

    def ir_a(self, commit):
        TI.git(self.repo, "switch", "-q", "--detach", commit)

    # --- U8 y el recorrido bueno ---
    def test_u8_el_override_es_el_literal_y_nada_se_construye(self):
        for modo in ("--l2", "--pico", "--l3b"):
            with self.subTest(modo=modo):
                self.docker.linea = LINEA_PRODUCCION_LITERAL if modo == "--l3b" else LINEA_ESTRES_LITERAL
                self.bueno(*self.args(self.candidato, modo=modo))
                self.assertEqual(self.docker.overrides, [OVERRIDE_FIJADO.replace("CORTO", self.P[:12])] * 3)
                self.assertEqual([o.split(" up ")[1] for o in self.ordenes() if " up " in o],
                                 ["-d --no-build --wait api caddy"] * 3)
                self.assertEqual([o for o in self.ordenes() if "--build" in o or " build" in o], [])

    def test_u8_el_alta_y_la_limpieza_llevan_tambien_el_override(self):
        self.bueno(*self.args(self.candidato))
        alta = "run --rm -T gestion alta-empresa --nombre Empresa estres A --zona Europe/Madrid"
        self.assertEqual([o for o in self.ordenes() if " gestion alta-empresa " in o or " down " in o],
                         [COMPOSE_L2_FIJADAS + x for x in (alta, "down -v", alta, "down -v", alta,
                                                           "down -v --rmi local")])

    def test_l3b_la_api_recreada_es_la_fijada(self):
        """Las repeticiones 2 y 3 de l3b: recrear_api tras la 1."""
        def correr(imagen):
            self.docker.ordenes.clear()
            self.docker.contenedores = dict(DockerDelLanzador.CONTENEDORES)
            self.docker.corren["api"] = ID_FIJADO["api"]
            ej = L.Ejecucion(0.0196, None, self.dir, [0], [1], None)
            ej.ids_fijados = dict(ID_FIJADO)
            consola = io.StringIO()
            with contextlib.redirect_stdout(consola), mock.patch.object(L, "lineas_salida", []), \
                    mock.patch.dict(L.estado, {"falla": False, "sin_conclusion": False}):
                L.preparar_repeticion(ej, 1)
                self.docker.corren["api"] = imagen
                L.recrear_api(ej, 2, etiqueta="J5")
            return consola.getvalue().splitlines()

        def recreacion():
            return [o.split(" up ")[1] for o in self.ordenes() if " up " in o]

        esperadas = ["-d --no-build --wait api caddy",
                     "-d --force-recreate --no-deps --no-build --wait --wait-timeout 90 api"]
        try:
            lineas = correr(ID_FIJADO["api"])
        except L.Parada as e:
            self.fail(f"SIN CONCLUSION: el caso bueno da PARADA: {e}")
        self.assertIn(f"PASA  repeticion 2, J5: la API recreada tiene la imagen de la repeticion 1 ({ID_FIJADO['api']})",
                      lineas)
        self.assertEqual(recreacion(), esperadas)
        with self.assertRaises(L.Parada) as ctx:
            correr(ID_OTRA)
        self.assertEqual(str(ctx.exception), "la imagen de api de la API recreada para J5 (repeticion 2) no es la de la "
                                             f"repeticion 1 ({ID_FIJADO['api']} frente a {ID_OTRA})")
        self.assertEqual(recreacion(), esperadas)

    def test_u8_argumentos_de_la_repeticion_1(self):
        self.assertEqual(L.argumentos_arranque(1, fijadas=True), ["up", "-d", "--no-build", "--wait", "api", "caddy"])
        self.assertEqual(L.argumentos_arranque(2, fijadas=True), ["up", "-d", "--no-build", "--wait", "api", "caddy"])

    def test_la_identidad_sale_en_la_consola_y_en_el_fichero(self):
        lineas = self.bueno(*self.args(self.candidato))
        self.assertEqual([o for o in self.ordenes() if o.startswith("docker save")],
                         [f"docker save -o {s}.tar canario_q13-{s}:{self.P[:12]}" for s in SEIS_FIJADAS])
        identidad = [f"=== identidad de las seis imagenes (candidato, commit {self.P})",
                     *(f"   {s} ({digest_de(config_de(s))})" for s in SEIS_FIJADAS),
                     "   SHA-256 de imagenes.json: " + hashlib.sha256(self.candidato.read_bytes()).hexdigest()]
        i = lineas.index(identidad[0])
        self.assertEqual(lineas[i:i + 8], identidad)
        # Antes de la pila, y también en verificacion_estres.txt.
        self.assertLess(i, lineas.index("=== arranque de la pila (api, caddy)"))
        self.assertEqual((self.dir / "verificacion_estres.txt").read_text(encoding="utf-8").splitlines(), lineas)
        self.assertEqual(list((self.dir / "tmp").glob("canario_estres_imagenes_*")), [])

    # --- opciones ---
    def test_opciones_que_no_van_juntas(self):
        self.bueno(*self.args(self.candidato))
        solo = "--imagenes solo vale con --l2, --l3b y --pico"
        ruta = str(self.candidato)
        for argv, motivo in ((["--l2", "--t", "0.0196", "--brazo"], "--brazo solo vale con --imagenes"),
                             (["--hash", "--imagenes", ruta], solo),
                             (["--l1", "--t", "0.0196", "--imagenes", ruta], solo),
                             (["--l3", "--t", "0.0196", "--imagenes", ruta], solo),
                             (["--l5", "--imagenes", ruta], solo), (["--l6", "--imagenes", ruta], solo),
                             (["--l7", "--t", "0.0196", "--imagenes", ruta], solo),
                             (["--d2", "--t", "0.0196", "--imagenes", ruta], solo)):
            with self.subTest(argv=argv):
                self.parada_sin_pila(motivo, *argv)
                self.assertEqual(self.docker.ordenes, [])

    # --- U4: el JSON ---
    def test_u4_el_json_y_brazo_van_a_la_par(self):
        self.bueno(*self.args(self.candidato))
        self.parada_sin_pila("--brazo con el JSON del candidato: tiene que ser el del brazo",
                             *self.args(self.candidato, "--brazo"))
        self.ir_a(self.H)
        self.bueno(*self.args(self.brazo, "--brazo"))
        self.parada_sin_pila("el JSON de imagenes es el de un brazo y falta --brazo", *self.args(self.brazo))
        self.assertEqual(self.docker.ordenes, [])

    def test_u4_un_json_que_no_vale(self):
        self.bueno(*self.args(self.candidato))
        original = self.candidato.read_bytes()
        datos = json.loads(original)
        del datos["servicios"]["caddy"]
        for contenido, motivo in (
                (original[:-20], "el JSON de imagenes no se puede leer: esa construccion no vale"),
                (json.dumps(datos).encode(),
                 "el JSON de imagenes no vale: digests anotados: faltan ['caddy'] y sobran []")):
            with self.subTest(motivo=motivo):
                self.candidato.write_bytes(contenido)
                self.parada_sin_pila(motivo, *self.args(self.candidato))
                self.assertEqual(self.docker.ordenes, [])

    def test_u4_un_json_de_otro_commit(self):
        # Vale en P, el suyo, y en C, que solo añade docs/.
        self.ir_a(self.P)
        self.bueno(*self.args(self.candidato))
        self.ir_a(self.C)
        self.bueno(*self.args(self.candidato))
        casos = []
        for ruta in ("app/m01.py", "proxy/Dockerfile", "docs_no/x.md"):
            self.ir_a(self.C)
            casos.append((TI.commit(self.repo, {ruta: "otro\n"}, "feat: otro"),
                          f"entre el commit del JSON de imagenes y HEAD cambia algo fuera de docs/: ['{ruta}']"))
        for head, motivo in casos:
            with self.subTest(motivo=motivo):
                self.ir_a(head)
                self.parada_sin_pila(motivo, *self.args(self.candidato))
                self.assertEqual(self.docker.ordenes, [])
        # Un commit posterior, con solo docs/ de diferencia, no es un antepasado.
        self.ir_a(self.P)
        posterior = self.escribir_json("posterior.json", self.C)
        self.parada_sin_pila(f"el commit {self.C} no es {self.P} ni un antepasado suyo", *self.args(posterior))

    def test_u4_un_commit_que_no_existe(self):
        self.bueno(*self.args(self.candidato))
        otro = self.escribir_json("otro.json", "0" * 40)
        codigo, lineas = self.correr(*self.args(otro))
        self.assertEqual(codigo, 1)
        self.assertEqual(len([x for x in lineas if x.startswith("PARADA: git merge-base falla (codigo 128): ")]), 1)
        self.assertEqual(self.docker.ordenes, [])

    # --- U3: el brazo ---
    def test_u3_el_brazo_bueno_con_uno_y_dos_merges(self):
        self.ir_a(self.H)
        lineas = self.bueno(*self.args(self.brazo, "--brazo"))
        self.assertIn("PASA  brazo: app/ de e2bd349 y nada mas distinto del commit del candidato, salvo docs/", lineas)
        self.assertIn(f"=== identidad de las seis imagenes (brazo, commit {self.B})", lineas)
        # La errata, sobre C y traída con otro merge.
        self.ir_a(self.C)
        errata = TI.commit(self.repo, {"docs/errata.md": "e\n"}, "docs: errata")
        self.ir_a(self.H)
        TI.git(self.repo, "merge", "-q", "--no-ff", "-m", "merge", errata)
        self.bueno(*self.args(self.brazo, "--brazo"))

    def test_u3_un_merge_con_tests_o_proxy(self):
        self.ir_a(self.H)
        self.bueno(*self.args(self.brazo, "--brazo"))
        for ruta in ("tests/t.py", "proxy/Dockerfile"):
            with self.subTest(ruta=ruta):
                self.ir_a(self.C)
                traido = TI.commit(self.repo, {ruta: "cambiado\n"}, "feat: otro")
                self.ir_a(self.H)
                TI.git(self.repo, "merge", "-q", "--no-ff", "-m", "merge", traido)
                self.parada_sin_pila("entre el commit del JSON de imagenes y HEAD cambia algo fuera de docs/: "
                                     f"['{ruta}']", *self.args(self.brazo, "--brazo"))
                self.assertEqual(self.docker.ordenes, [])

    def test_u3_un_commit_del_brazo_con_algo_mas(self):
        """Los cambios van en el propio commit del JSON: la regla de docs/ no los
        ve y los tienen que ver las guardas del brazo, una por una."""
        self.ir_a(self.H)
        self.bueno(*self.args(self.brazo, "--brazo"))
        cuatro = "'app/limitador.py', 'app/personal.py', 'app/principal.py', 'app/rutas_personal.py'"
        for extra, motivo in (
                ({"app/personal.py": "version = 3\n"}, None),
                ({"tests/t.py": "t = 2\n"},
                 "brazo: HEAD:tests no es el del commit del candidato: se mediria con otro lanzador"),
                ({"docs_no/x.md": "x\n"},
                 ("brazo: entre el commit del candidato y HEAD, sin docs/, no cambian exactamente los cuatro ficheros "
                  f"de app/: [{cuatro}, 'docs_no/x.md']")),
                ({"proxy/Dockerfile": "FROM y\n"},
                 ("brazo: entre el commit del candidato y HEAD, sin docs/, no cambian exactamente los cuatro ficheros "
                  f"de app/: [{cuatro}, 'proxy/Dockerfile']"))):
            with self.subTest(extra=extra):
                self.ir_a(self.P)
                otro = TI.commit(self.repo, {**TI.APP_BRAZO, **extra}, "feat: brazo")
                if motivo is None:
                    motivo = (f"brazo: HEAD:app es {TI.git(self.repo, 'rev-parse', 'HEAD:app')} y no el de e2bd349 "
                              "(8ea513896e0c220fe5678058557bbeb2850ae14c)")
                self.parada_sin_pila(motivo, *self.args(self.escribir_json("otro.json", otro, self.P), "--brazo"))
                self.assertEqual(self.docker.ordenes, [])

    def test_u3_un_commit_del_candidato_que_no_es_antepasado(self):
        self.ir_a(self.H)
        self.bueno(*self.args(self.brazo, "--brazo"))
        # El mismo árbol que P en otro commit: solo lo distingue el parentesco.
        self.ir_a(self.P)
        TI.git(self.repo, "commit", "-q", "--allow-empty", "-m", "feat: hermano")
        hermano = TI.git(self.repo, "rev-parse", "HEAD")
        self.ir_a(self.H)
        self.parada_sin_pila(f"el commit {hermano} no es {self.H} ni un antepasado suyo",
                             *self.args(self.escribir_json("otro.json", self.B, hermano), "--brazo"))
        self.assertEqual(self.docker.ordenes, [])

    # --- U1 y U9: los digests antes de la pila ---
    def test_u1_y_u9_cada_imagen_cambiada_o_ausente(self):
        self.bueno(*self.args(self.candidato))
        corto = self.P[:12]
        for servicios in (("redis",), ("postgres",), ("caddy",), ("api", "broker", "gestion")):
            with self.subTest(servicios=servicios):
                otra = [TI.config_imagen((TI.E,), ["otra"]), ID_OTRA]
                cambios = {f"canario_q13-{s}:{corto}": otra for s in servicios}
                with mock.patch.dict(self.docker.nombres, cambios):
                    self.parada_sin_pila(f"digests distintos de los anotados en {list(servicios)}",
                                         *self.args(self.candidato))
                self.bueno(*self.args(self.candidato))
        for servicio in SEIS_FIJADAS:
            with self.subTest(ausente=servicio), mock.patch.dict(self.docker.nombres):
                del self.docker.nombres[f"canario_q13-{servicio}:{corto}"]
                self.parada_sin_pila(f"docker save de canario_q13-{servicio}:{corto} falla (codigo 1): 'fallo simulado'",
                                     *self.args(self.candidato))
        with mock.patch.dict(self.docker.nombres, {f"canario_q13-broker:{corto}": [config_de("caddy"), ID_OTRA]}):
            self.parada_sin_pila("digests leidos: api, broker y gestion no son la misma imagen",
                                 *self.args(self.candidato))
        # Un carácter cambiado en el JSON, con las imágenes intactas.
        datos = json.loads(self.candidato.read_bytes())
        digest = datos["servicios"]["redis"]["digest"]
        datos["servicios"]["redis"]["digest"] = digest[:-1] + ("0" if digest[-1] != "0" else "1")
        self.candidato.write_bytes(json.dumps(datos).encode())
        self.parada_sin_pila("digests distintos de los anotados en ['redis']", *self.args(self.candidato))

    def test_sin_disco_para_el_tar_es_parada(self):
        self.bueno(*self.args(self.candidato))
        with mock.patch.object(tempfile, "TemporaryDirectory", side_effect=OSError("disco lleno")):
            self.parada_sin_pila("carpeta temporal de docker save: OSError: disco lleno", *self.args(self.candidato))

    def test_el_id_de_cada_nombre_antes_de_la_pila(self):
        """El digest intacto y otro .Id: sin esta guarda, la PARADA llegaría con
        la pila arrancada o, en broker y gestion, al terminar."""
        self.bueno(*self.args(self.candidato))
        nombres = {s: f"canario_q13-{s}:{self.P[:12]}" for s in SEIS_FIJADAS}
        for servicios in (*((s,) for s in SEIS_FIJADAS), ("redis", "gestion")):
            with self.subTest(servicios=servicios):
                cambios = {nombres[s]: [config_de(s), ID_OTRA] for s in servicios}
                with mock.patch.dict(self.docker.nombres, cambios):
                    self.parada_sin_pila("antes de la pila, hay nombres de imagen sin su .Id anotado: "
                                         f"{[f'{nombres[s]} ya no tiene su .Id' for s in servicios]}",
                                         *self.args(self.candidato))
        self.bueno(*self.args(self.candidato))
        # Mal anotado en el JSON, con las imágenes intactas.
        datos = json.loads(self.candidato.read_bytes())
        datos["servicios"]["broker"]["id"] = ID_OTRA
        self.candidato.write_bytes(json.dumps(datos).encode())
        self.parada_sin_pila("antes de la pila, hay nombres de imagen sin su .Id anotado: "
                             f"['{nombres['broker']} ya no tiene su .Id']", *self.args(self.candidato))

    def test_ctrl_c_durante_docker_save_es_parada(self):
        self.bueno(*self.args(self.candidato))
        real, vistas = self.docker.suelta, []

        def interrumpir(args):
            if args[1] == "save" and "-api:" in args[4]:
                # Control: la carpeta temporal existe en ese momento.
                vistas.extend((self.dir / "tmp").glob("canario_estres_imagenes_*"))
                raise KeyboardInterrupt
            return real(args)
        with mock.patch.object(self.docker, "suelta", interrumpir):
            try:
                self.parada_sin_pila("interrumpido con Ctrl+C", *self.args(self.candidato))
            except KeyboardInterrupt:
                # Si sale de main, unittest se pararía aquí sin decir qué falla.
                self.fail("el Ctrl+C sale de main sin PARADA")
        self.assertEqual(len(vistas), 1)
        self.assertEqual(list((self.dir / "tmp").glob("canario_estres_imagenes_*")), [])

    # --- U9: los contenedores, en cada arranque de pila ---
    def test_u9_un_contenedor_de_otra_imagen(self):
        self.bueno(*self.args(self.candidato))
        for servicio in ("redis", "postgres", "api", "caddy"):
            for rep_mala in (1, 2):
                with self.subTest(servicio=servicio, rep=rep_mala):
                    def cambiar(rep, servicio=servicio, rep_mala=rep_mala):
                        self.docker.corren[servicio] = ID_OTRA if rep == rep_mala else ID_FIJADO[servicio]
                    self.antes_de_repeticion = cambiar
                    codigo, lineas = self.correr(*self.args(self.candidato))
                    self.assertEqual(codigo, 1)
                    self.assertEqual([x for x in lineas if x.startswith(("PARADA", "ERROR"))],
                                     [(f"PARADA: repeticion {rep_mala}: la imagen del contenedor no es la anotada en el "
                                       f"JSON de imagenes: {servicio} ({ID_FIJADO[servicio]} frente a '{ID_OTRA}')")])
                    # Antes de dar de alta la empresa de esa repetición.
                    self.assertEqual(len([o for o in self.ordenes() if " gestion alta-empresa " in o]), rep_mala - 1)
                    self.docker.corren[servicio] = ID_FIJADO[servicio]
        self.antes_de_repeticion = lambda rep: None
        self.bueno(*self.args(self.candidato))

    # --- tras la limpieza ---
    def test_los_seis_nombres_siguen_tras_la_limpieza(self):
        linea = "PASA  tras la limpieza, los seis nombres de imagen siguen con su .Id"
        self.assertIn(linea, self.bueno(*self.args(self.candidato)))
        for servicio in SEIS_FIJADAS:
            nombre = f"canario_q13-{servicio}:{self.P[:12]}"
            for al_bajar, motivo in (
                    (lambda nombre=nombre: self.docker.nombres.pop(nombre),
                     f"docker image inspect de {nombre} falla (codigo 1): 'fallo simulado'"),
                    (lambda nombre=nombre: self.docker.nombres[nombre].__setitem__(1, ID_OTRA),
                     f"{nombre} ya no tiene su .Id")):
                with self.subTest(motivo=motivo):
                    original = list(self.docker.nombres[nombre])
                    self.docker.al_bajar = al_bajar
                    codigo, lineas = self.correr(*self.args(self.candidato))
                    self.docker.nombres[nombre] = original
                    self.assertEqual(codigo, 1)
                    self.assertEqual([x for x in lineas if x.startswith(("FALLA", "PARADA", "ERROR"))],
                                     [f"FALLA tras la limpieza, los seis nombres de imagen siguen con su .Id {[motivo]}"])
                    # El resto del finally sigue corriendo.
                    self.assertIn(f"PASA  el commit no cambia durante la prueba ({self.C})", lineas)
        self.docker.al_bajar = lambda: None
        self.assertIn(linea, self.bueno(*self.args(self.candidato)))

    def test_los_seis_nombres_se_miran_tambien_con_conservar(self):
        linea = "al terminar, sin limpieza (--conservar), los seis nombres de imagen siguen con su .Id"
        argv = self.args(self.candidato, "--conservar")
        lineas = self.bueno(*argv)
        self.assertIn("PASA  " + linea, lineas)
        self.assertEqual([x for x in lineas if "tras la limpieza" in x], [])
        nombre = f"canario_q13-gestion:{self.P[:12]}"

        def mover(rep):
            if rep == 3:
                self.docker.nombres[nombre] = [config_de("gestion"), ID_OTRA]
        self.antes_de_repeticion = mover
        codigo, lineas = self.correr(*argv)
        self.assertEqual((codigo, lineas[-1]), (1, "RESULTADO GLOBAL: NO OK (hay FALLA o SIN CONCLUSION)"))
        self.assertEqual([x for x in lineas if x.startswith(("FALLA", "PARADA", "ERROR"))],
                         [f"FALLA {linea} ['{nombre} ya no tiene su .Id']"])

    # --- U13 ---
    def test_u13_la_muerte_de_la_api_en_el_brazo_es_falla(self):
        self.ir_a(self.H)
        self.assertIn("PASA  l2: PASA", self.bueno(*self.args(self.brazo, "--brazo")))
        self.muertes = ["FALLA"]
        codigo, lineas = self.correr(*self.args(self.brazo, "--brazo"))
        self.assertEqual(codigo, 1)
        self.assertIn("FALLA l2: FALLA (murio un servicio de Canario)", lineas)


class EvidenciaGuardada(MainConDocker):
    """U10 (§5): main de verdad con --evidencia. Las repeticiones dejan los
    ficheros de una prueba, con contenidos fijos, y el anti-fuga es el de
    verdad: el doble de MainConDocker solo sirve a las demás pruebas."""

    ESCANEAR_SALIDA = staticmethod(L.escanear_salida)
    ESCANEAR_TEXTO = staticmethod(L.escanear_texto_final)
    REPETICION = staticmethod(L.ejecutar_repeticion_fases)
    # Contenido y SHA-256 escritos a mano (sha256sum).
    FICHEROS: ClassVar[dict] = {
        "log_api.txt": (b"api 1\n", "9282e6ce78a5ea42471d6ca1b279a420cb4daa2f6394816cbdf63a3f772eb657"),
        "log_redis.txt": (b"redis 1\n", "130d10010a7af12cf41d32d4513a07640cbc363ab97afb536af110bb0e166300"),
        "l2_rep1/k6.csv": (b"k6 1\n", "0840c24924e30c1d862f8e9fe01ed0107ef91d22d24319fc9f2689cff6cd1f6c")}
    OK = "RESULTADO GLOBAL: OK"
    NO_OK = "RESULTADO GLOBAL: NO OK (hay FALLA o SIN CONCLUSION)"

    # El mismo montaje de --imagenes, sin heredar sus pruebas.
    escribir_json = ConImagenesFijadas.escribir_json
    args = ConImagenesFijadas.args

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.img = L.cargar_imagenes()

    def setUp(self):
        # Otros .Id: 32 cifras seguidas del 2 al 7 tienen la forma de un código de
        # seguimiento, y aquí el anti-fuga es el de verdad.
        ident = {"redis": "0", "postgres": "1", "api": "8", "broker": "8", "gestion": "8", "caddy": "a"}
        parche = mock.patch.dict(ID_FIJADO, {s: "sha256:" + c * 64 for s, c in ident.items()})
        parche.start()
        self.addCleanup(parche.stop)
        super().setUp()
        self.evidencia = self.dir / "evidencia"
        self.evidencia.mkdir()
        self.candidato = self.escribir_json("candidato.json", self.P)
        self.al_medir = lambda ej, rep: None
        for parche in (mock.patch.object(L, "cargar_imagenes", lambda: self.img),
                       mock.patch.object(L, "escanear_salida", self.ESCANEAR_SALIDA),
                       mock.patch.object(L, "escanear_texto_final", self.ESCANEAR_TEXTO),
                       mock.patch.object(L, "ejecutar_repeticion_fases", self.repeticion_con_ficheros)):
            parche.start()
            self.addCleanup(parche.stop)

    def repeticion_con_ficheros(self, ej, modo, rep, n_reps):
        hecha = self.repeticion(ej, modo, rep, n_reps)
        if rep == 1:
            for nombre, (contenido, _) in self.FICHEROS.items():
                ruta = ej.salida / "rep1" / nombre
                ruta.parent.mkdir(parents=True, exist_ok=True)
                ruta.write_bytes(contenido)
        self.al_medir(ej, rep)
        return hecha

    # --- lecturas ---
    def origenes(self):
        return set((self.dir / "tmp").glob("canario_estres_salida_*"))

    def probar(self, *resto, modo="--l2"):
        """(código, líneas, carpeta de evidencia o None, carpeta de origen) de una
        prueba. El origen tiene que seguir ahí siempre."""
        antes, guardadas = self.origenes(), set(self.evidencia.iterdir())
        try:
            codigo, lineas = self.correr(*self.args(self.candidato, *resto, modo=modo))
        except KeyboardInterrupt:
            # Si sale de main, unittest se pararía aquí sin decir qué falla.
            self.fail("el Ctrl+C sale de main")
        nuevos, nuevas = self.origenes() - antes, set(self.evidencia.iterdir()) - guardadas
        self.assertLessEqual(len(nuevas), 1)
        self.assertEqual(len(nuevos), 1)
        origen = nuevos.pop()
        carpeta = nuevas.pop() if nuevas else None
        if carpeta is not None:
            self.assertEqual(carpeta.name, origen.name)
        return codigo, lineas, carpeta, origen

    def buena(self, *resto, **opciones):
        codigo, lineas, carpeta, origen = self.probar(*resto, **opciones)
        if (codigo, lineas[-1]) != (0, self.OK) or carpeta is None or self.nombres(carpeta) != self.CERRADA:
            self.fail(f"SIN CONCLUSION: el caso bueno no cierra la evidencia: {codigo} {lineas}")
        return lineas, carpeta, origen

    CERRADA: ClassVar[list] = ["SHA256SUMS.txt", "salida", "verificacion_estres.txt"]

    @staticmethod
    def nombres(carpeta):
        return sorted(x.name for x in carpeta.iterdir())

    @staticmethod
    def contenido(carpeta):
        return {x.relative_to(carpeta).as_posix(): x.read_bytes() for x in carpeta.rglob("*") if x.is_file()}

    def fallos(self, lineas):
        return [x for x in lineas if x.startswith(("FALLA", "SIN CONCLUSION", "PARADA", "ERROR"))]

    def bloqueada_por(self, carpeta):
        """La orden siguiente da PARADA antes de tocar Docker y no deja nada."""
        antes = set(self.evidencia.iterdir())
        self.parada_sin_pila("--evidencia: hay evidencia sin completar (INCOMPLETA.txt), se resuelve a mano antes de "
                             f"seguir: {[str(carpeta)]}", *self.args(self.candidato))
        self.assertEqual(self.docker.ordenes, [])
        self.assertEqual(set(self.evidencia.iterdir()), antes)

    # --- el caso bueno ---
    def test_u10_la_copia_buena_cierra(self):
        lineas, carpeta, origen = self.buena()
        resultados = (origen / "resultados.json").read_bytes()
        suma = hashlib.sha256(resultados).hexdigest()
        self.assertEqual(self.contenido(carpeta / "salida"),
                         {**{"rep1/" + n: c for n, (c, _) in self.FICHEROS.items()}, "resultados.json": resultados})
        self.assertEqual(self.contenido(origen), self.contenido(carpeta / "salida"))
        sumas = {n: s for n, (_, s) in self.FICHEROS.items()}
        self.assertEqual((carpeta / "SHA256SUMS.txt").read_bytes().decode(),
                         f"{sumas['l2_rep1/k6.csv']}  salida/rep1/l2_rep1/k6.csv\n"
                         f"{sumas['log_api.txt']}  salida/rep1/log_api.txt\n"
                         f"{sumas['log_redis.txt']}  salida/rep1/log_redis.txt\n"
                         f"{suma}  salida/resultados.json\n")
        lista = hashlib.sha256((carpeta / "SHA256SUMS.txt").read_bytes()).hexdigest()
        # Lo último antes del resultado, y nada después.
        self.assertEqual(lineas[-6:], ["=== evidencia: SHA-256 de origen",
                                       f"   rep1/log_api.txt ({sumas['log_api.txt']})",
                                       f"   rep1/l2_rep1/k6.csv ({sumas['l2_rep1/k6.csv']})",
                                       f"   resultados.json ({suma})",
                                       (f"PASA  evidencia: 4 ficheros copiados y comprobados en {carpeta}; "
                                        f"SHA256SUMS.txt ({lista})"), self.OK])
        self.assertEqual((carpeta / "verificacion_estres.txt").read_text(encoding="utf-8").splitlines(), lineas)
        # Cerrada, no bloquea la siguiente, y la siguiente no la toca.
        antes = self.contenido(carpeta)
        for modo in ("--pico", "--l3b"):
            with self.subTest(modo=modo):
                self.docker.linea = LINEA_PRODUCCION_LITERAL if modo == "--l3b" else LINEA_ESTRES_LITERAL
                self.buena(modo=modo)
        self.assertEqual(self.contenido(carpeta), antes)

    def test_u10_con_conservar_tambien_se_copia(self):
        self.buena("--conservar")

    def test_u10_un_fichero_que_falta_en_la_salida_se_dice(self):
        def avisos(lineas):
            return [x for x in lineas if "no hay ninguno" in x]

        def en_cada_una(*sin):
            """Los dos ficheros en las tres repeticiones, salvo los de `sin`."""
            def medir(ej, rep):
                for nombre in ("log_api.txt", "l2/k6.csv"):
                    ruta = ej.salida / f"rep{rep}" / nombre
                    ruta.parent.mkdir(parents=True, exist_ok=True)
                    ruta.write_bytes(b"x\n")
                if rep == 1:
                    (ej.salida / "rep1" / "l2_rep1" / "k6.csv").unlink()
                for falta in sin:
                    if falta.startswith(f"rep{rep}/"):
                        (ej.salida / falta).unlink()
            return medir
        self.al_medir = en_cada_una()
        self.assertEqual(avisos(self.buena()[0]), [])
        # Falta solo en una, en dos y en todas.
        self.al_medir = en_cada_una("rep2/l2/k6.csv")
        self.assertEqual(avisos(self.buena()[0]), ["   k6.csv: no hay ninguno en rep2"])
        self.al_medir = en_cada_una("rep3/log_api.txt", *(f"rep{n}/l2/k6.csv" for n in (1, 2, 3)))
        self.assertEqual(avisos(self.buena()[0]), ["   log_api.txt: no hay ninguno en rep3",
                                                   "   k6.csv: no hay ninguno en rep1",
                                                   "   k6.csv: no hay ninguno en rep2",
                                                   "   k6.csv: no hay ninguno en rep3"])
        # resultados.json es uno por prueba, y sin repeticiones se dice de la salida.
        self.al_medir = lambda ej, rep: rep == 1 and shutil.rmtree(ej.salida / "rep1")
        with mock.patch.object(L, "guardar_resultados",
                               lambda salida, hechas: (salida / "docker_events.err").write_bytes(b"")):
            self.assertEqual(avisos(self.buena()[0]), ["   log_api.txt: no hay ninguno en la salida",
                                                       "   k6.csv: no hay ninguno en la salida",
                                                       "   resultados.json: no hay ninguno en la salida"])

    # --- el orden ---
    def test_u10_el_orden_de_los_pasos(self):
        """Lo que hay en la carpeta en cada momento: en cada orden de Docker, al
        imprimir el resultado y al borrar INCOMPLETA.txt."""
        self.buena()
        previas, vistas = set(self.evidencia.iterdir()), []

        def anotar(momento):
            nuevas = set(self.evidencia.iterdir()) - previas
            foto = self.nombres(nuevas.pop()) if nuevas else None
            if not vistas or vistas[-1] != (momento, foto):
                vistas.append((momento, foto))

        ejecutar, imprimir, borrar = self.docker.ejecutar, L.p, pathlib.Path.unlink

        def orden(args, timeout=900):
            if args[0] == "docker":
                anotar("up" if "up" in args else "limpieza" if "--rmi" in args else
                       "antes" if not any(m in ("up", "despues") for m, _ in vistas) else "despues")
            return ejecutar(args, timeout=timeout)

        def linea(texto=""):
            if texto.startswith(("=== evidencia", "PASA  evidencia", "RESULTADO GLOBAL")):
                anotar(texto.split(":")[0])
            imprimir(texto)

        def unlink(ruta, *args, **kwargs):
            if ruta.name == "INCOMPLETA.txt":
                anotar("borrar")
            return borrar(ruta, *args, **kwargs)
        with mock.patch.object(L, "ejecutar", orden), mock.patch.object(L, "p", linea), \
                mock.patch.object(pathlib.Path, "unlink", unlink):
            codigo, lineas = self.correr(*self.args(self.candidato, "--repeticiones", "1"))
        self.assertEqual(self.fallos(lineas), ["SIN CONCLUSION l2: SIN CONCLUSION (solo 1 repeticiones (A1 exige 3))"])
        self.assertEqual(codigo, 1)
        abierta, copiada = ["INCOMPLETA.txt"], ["INCOMPLETA.txt", "SHA256SUMS.txt", "salida"]
        self.assertEqual(vistas, [
            ("antes", None), ("up", abierta), ("despues", abierta), ("limpieza", abierta), ("despues", abierta),
            ("=== evidencia", abierta), ("PASA  evidencia", copiada), ("RESULTADO GLOBAL", copiada),
            ("borrar", [*copiada, "verificacion_estres.txt"])])

    # --- antes de Docker ---
    def test_u10_opciones(self):
        self.buena()
        ruta, carpeta = str(self.candidato), str(self.evidencia)
        solo = "--imagenes solo vale con --l2, --l3b y --pico"
        for argv, motivo in (
                (["--l2", "--t", "0.0196", "--imagenes", ruta], "--imagenes exige --evidencia"),
                (["--pico", "--t", "0.0196", "--imagenes", ruta], "--imagenes exige --evidencia"),
                (["--l3b", "--t", "0.0196", "--imagenes", ruta], "--imagenes exige --evidencia"),
                (["--l2", "--t", "0.0196", "--evidencia", carpeta], "--evidencia solo vale con --imagenes"),
                (["--hash", "--evidencia", carpeta], "--evidencia solo vale con --imagenes"),
                (["--l5", "--evidencia", carpeta], "--evidencia solo vale con --imagenes"),
                (["--l5", "--imagenes", ruta, "--evidencia", carpeta], solo)):
            with self.subTest(argv=argv):
                self.parada_sin_pila(motivo, *argv)
                self.assertEqual(self.docker.ordenes, [])

    def test_u10_donde_no_puede_ir(self):
        self.buena()
        nube, fichero = self.dir / "nube", self.dir / "fichero"
        fichero.write_bytes(b"")
        casos = [(self.repo / "docs", "esta en el repo", None), (self.dir / "tmp", "esta en %TEMP%", None)]
        for variable in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
            casos.append((nube / variable, f"esta en %{variable}%", variable))
            (nube / variable).mkdir(parents=True)
        for ruta, motivo, variable in casos:
            with self.subTest(motivo=motivo), mock.patch.dict(os.environ):
                for otra in ("OneDrive", "OneDriveConsumer", "OneDriveCommercial"):
                    os.environ.pop(otra, None)
                self.evidencia = ruta
                if variable is not None:
                    # Control: sin la variable, la misma carpeta vale.
                    self.buena()
                    os.environ[variable] = str(ruta)
                self.parada_sin_pila(f"--evidencia: el destino {ruta} {motivo}", *self.args(self.candidato))
                self.assertEqual(self.docker.ordenes, [])
        for ruta in (self.dir / "no_existe", fichero):
            with self.subTest(ruta=ruta.name):
                self.evidencia = ruta
                self.parada_sin_pila(f"--evidencia: {ruta} no existe o no es una carpeta", *self.args(self.candidato))
                self.assertEqual(self.docker.ordenes, [])
        self.assertFalse((self.dir / "no_existe").exists())

    def test_u10_dentro_de_otro_repositorio(self):
        for nombre in ("clon", "worktree"):
            for relativa in ("", "a/b"):
                with self.subTest(nombre=nombre, relativa=relativa):
                    clon = self.dir / f"{nombre}{len(relativa)}"
                    self.evidencia = clon / relativa
                    self.evidencia.mkdir(parents=True)
                    # Control: sin .git, la misma carpeta vale.
                    self.buena()
                    if nombre == "clon":
                        (clon / ".git").mkdir()
                    else:
                        (clon / ".git").write_bytes(b"gitdir: x\n")
                    self.parada_sin_pila(f"--evidencia: {self.evidencia} esta dentro de un repositorio de git ({clon})",
                                         *self.args(self.candidato))
                    self.assertEqual(self.docker.ordenes, [])

    def test_u10_una_incompleta_bloquea(self):
        _, carpeta, _ = self.buena()
        marca = carpeta / "INCOMPLETA.txt"
        marca.write_bytes(b"")
        self.bloqueada_por(carpeta)
        # Declarada perdida (D2), ya no bloquea.
        marca.rename(carpeta / "PERDIDA.txt")
        self.buena()
        # La propia carpeta de una prueba, dada por error como --evidencia.
        (self.evidencia / "INCOMPLETA.txt").write_bytes(b"")
        self.bloqueada_por(self.evidencia)
        (self.evidencia / "INCOMPLETA.txt").unlink()
        self.buena()
        # Una que no se puede leer no es "ninguna pendiente".
        real = os.listdir

        def listar(ruta="."):
            if pathlib.Path(ruta) == carpeta:
                raise PermissionError("sin permiso")
            return real(ruta)
        with mock.patch.object(os, "listdir", listar):
            self.parada_sin_pila("--evidencia: PermissionError: sin permiso", *self.args(self.candidato))
        self.assertEqual(self.docker.ordenes, [])

    # --- una PARADA de precondición no deja nada ---
    def test_u10_una_precondicion_no_crea_nada(self):
        self.buena()
        antes = set(self.evidencia.iterdir())
        nombre = f"canario_q13-redis:{self.P[:12]}"
        with mock.patch.dict(self.docker.nombres, {nombre: [config_de("caddy"), ID_OTRA]}):
            self.parada_sin_pila("digests distintos de los anotados en ['redis']", *self.args(self.candidato))
        self.assertEqual(set(self.evidencia.iterdir()), antes)
        # Las que llegan dentro del try de main, ya con las carpetas temporales.
        def falla(*args):
            raise L.Parada("origen simulado")
        # La primera llamada a comprobar_literales_argon2 es la de main, fuera del try.
        literales = mock.Mock(side_effect=[None, L.Parada("argon2")])
        for parche, motivo, modo in (
                (mock.patch.object(L, "comprobar_literales_argon2", literales), "argon2", "--l2"),
                (mock.patch.object(L, "comprobar_origen_produccion", falla), "origen simulado", "--l3b"),
                (mock.patch.object(L, "EventosDocker", falla), "origen simulado", "--l2")):
            with self.subTest(motivo=motivo, modo=modo), parche:
                codigo, lineas, carpeta, _ = self.probar(modo=modo)
                self.assertEqual((codigo, carpeta), (1, None))
                self.assertEqual(self.fallos(lineas), ["PARADA: " + motivo])
                self.assertIn("   evidencia: la pila no llego a arrancar, no hay nada que guardar", lineas)
                self.assertEqual([o for o in self.ordenes() if " up " in o], [])
        self.buena()

    def test_u10_se_abre_al_preparar_la_repeticion(self):
        """Ni antes del bucle de repeticiones ni antes de la espera de medianoche
        de l3b, que puede durar horas: un corte ahí no deja nada."""
        self.buena()

        def cortar(rep):
            raise L.Parada("antes de preparar")
        self.antes_de_repeticion = cortar
        codigo, lineas, carpeta, _ = self.probar()
        self.assertEqual((codigo, carpeta), (1, None))
        self.assertEqual(self.fallos(lineas), ["PARADA: antes de preparar"])
        self.antes_de_repeticion = lambda rep: None
        # La espera, con la repetición de verdad y el reloj de la VM a las 23:50.
        suelta, esperas = self.docker.suelta, []

        def de_noche(args):
            return (0, "2026-12-26T23:50:00Z\n") if args[-1] == "{{.SystemTime}}" else suelta(args)

        def dormir(segundos):
            esperas.append(segundos)
            raise KeyboardInterrupt
        eventos = types.SimpleNamespace(parar=lambda: None, ilegibles=0, copia=list)
        with mock.patch.object(L, "ejecutar_repeticion_fases", self.REPETICION), \
                mock.patch.object(L, "EventosDocker", lambda inicio, ruta: eventos), \
                mock.patch.object(self.docker, "suelta", de_noche), mock.patch.object(L.time, "sleep", dormir):
            codigo, lineas, carpeta, _ = self.probar(modo="--l3b")
        if len(esperas) != 1 or esperas[0] < 600:
            self.fail(f"SIN CONCLUSION: no se llega a la espera de medianoche: {esperas} {lineas}")
        self.assertEqual((codigo, carpeta), (1, None))
        self.assertEqual(self.fallos(lineas),
                         ["PARADA: interrumpido con Ctrl+C (se limpia y se escribe lo medido hasta ahora)"])
        self.assertIn("   evidencia: la pila no llego a arrancar, no hay nada que guardar", lineas)
        self.buena()

    def test_u10_abrir_nunca_pisa_ni_deja_restos(self):
        self.buena()
        real, escribir = tempfile.mkdtemp, self.img.escribir_nuevo
        ajena = self.evidencia / "canario_estres_salida_repetida"
        ajena.mkdir()
        (ajena / "log_api.txt").write_bytes(b"de otra prueba\n")

        def mkdtemp(*args, **kwargs):
            if kwargs.get("prefix") != "canario_estres_salida_":
                return real(*args, **kwargs)
            carpeta = self.dir / "tmp" / "canario_estres_salida_repetida"
            carpeta.mkdir()
            return str(carpeta)
        antes = set(self.evidencia.iterdir())
        with mock.patch.object(tempfile, "mkdtemp", mkdtemp):
            codigo, lineas = self.correr(*self.args(self.candidato))
        self.assertEqual(codigo, 1)
        self.assertEqual([x.split(": [")[0] for x in self.fallos(lineas)],
                         ["PARADA: crear la carpeta de evidencia: FileExistsError"])
        self.assertEqual([o for o in self.ordenes() if " up " in o], [])
        self.assertEqual(self.contenido(ajena), {"log_api.txt": b"de otra prueba\n"})

        for error, linea in (
                (L.Parada("escribir INCOMPLETA.txt: disco lleno"), "PARADA: escribir INCOMPLETA.txt: disco lleno"),
                (KeyboardInterrupt(),
                 "PARADA: interrumpido con Ctrl+C (se limpia y se escribe lo medido hasta ahora)")):
            def a_medias(ruta, texto, error=error):
                if ruta.name == "INCOMPLETA.txt":
                    ruta.write_bytes(b"")
                    raise error
                escribir(ruta, texto)
            with self.subTest(linea=linea):
                with mock.patch.object(self.img, "escribir_nuevo", a_medias):
                    codigo, lineas, carpeta, _ = self.probar()
                self.assertEqual((codigo, carpeta), (1, None))
                self.assertEqual(self.fallos(lineas), [linea])
                self.assertIn("   evidencia: la pila no llego a arrancar, no hay nada que guardar", lineas)
                self.assertEqual([x for x in lineas if "INCOMPLETA.txt se queda" in x], [])
                self.assertEqual([o for o in self.ordenes() if " up " in o], [])
                self.assertEqual(set(self.evidencia.iterdir()), antes)
        self.buena()

    # --- la copia falla: antes del resultado, cuenta, y deja INCOMPLETA.txt ---
    def comprobar_fallo_de_copia(self, parche, motivo, nombres):
        with parche:
            codigo, lineas, carpeta, origen = self.probar()
        motivo = motivo.replace("CARPETA", str(carpeta)).replace("ORIGEN", str(origen))
        self.assertEqual(codigo, 1)
        self.assertEqual(self.fallos(lineas), ["FALLA evidencia: " + motivo])
        self.assertEqual(lineas[-3:], ["FALLA evidencia: " + motivo,
                                       f"   INCOMPLETA.txt se queda en {carpeta}; el origen sigue en {origen}", self.NO_OK])
        # Lo demás del finally ha corrido entero.
        self.assertIn("PASA  tras la limpieza, los seis nombres de imagen siguen con su .Id", lineas)
        self.assertIn("PASA  la prueba no ha modificado el repo (git status igual al del arranque)", lineas)
        self.assertIn(f"PASA  el commit no cambia durante la prueba ({self.C})", lineas)
        self.assertEqual(self.nombres(carpeta), nombres)
        if "verificacion_estres.txt" in nombres:
            self.assertEqual((carpeta / "verificacion_estres.txt").read_text(encoding="utf-8").splitlines(), lineas)
        if "INCOMPLETA.txt" in nombres:
            self.assertEqual((carpeta / "INCOMPLETA.txt").read_text(encoding="utf-8"),
                             f"Evidencia sin completar. El origen es {origen}\n"
                             "La prueba siguiente da PARADA mientras exista este fichero. Se copia a mano lo que falte y "
                             "se comprueba con los SHA-256 de la consola. Si la consola no los tiene, se comparan origen "
                             "y copia, y se anota que no hay SHA-256 publicado. Si la consola no llega a RESULTADO "
                             "GLOBAL, ni esta carpeta ni la consola se publican hasta revisarlas.\n")
            self.bloqueada_por(carpeta)
            (carpeta / "INCOMPLETA.txt").unlink()
        self.al_medir = lambda ej, rep: None
        self.buena()
        return origen

    def test_u10_una_copia_mala(self):
        self.buena()
        copiar, escribir, resumir = shutil.copytree, self.img.escribir_nuevo, self.img.sha256_fichero
        a_medias = ["INCOMPLETA.txt", "salida", "verificacion_estres.txt"]

        def con(cambio):
            def copytree(origen, destino, *resto):
                # copytree se llama a sí misma para las subcarpetas, con más argumentos.
                copiar(origen, destino, *resto)
                if not resto:
                    cambio(pathlib.Path(destino) / "rep1")
            return mock.patch.object(shutil, "copytree", copytree)

        def lanza(error):
            def copytree(origen, destino):
                # Un trozo copiado y el corte.
                pathlib.Path(destino).mkdir()
                raise error
            return mock.patch.object(shutil, "copytree", copytree)

        def sin_espacio(carpeta):
            (carpeta / "log_redis.txt").write_bytes(b"")
            raise shutil.Error([("origen", "destino", "[Errno 28] No space left on device")])
        disco_lleno = con(sin_espacio)

        def sin_sumas(ruta, texto):
            if ruta.name == "SHA256SUMS.txt":
                raise L.Parada("escribir SHA256SUMS.txt: disco lleno")
            escribir(ruta, texto)

        def ilegible(ruta):
            if ruta.name == "k6.csv":
                raise L.Parada("leer k6.csv: PermissionError: x")
            return resumir(ruta)
        for parche, motivo, nombres in (
                (con(lambda d: (d / "log_api.txt").write_bytes(b"api 2\n")),
                 "la copia no es igual que el origen en ['rep1/log_api.txt']", a_medias),
                (con(lambda d: (d / "log_redis.txt").unlink()),
                 "la copia no es igual que el origen en ['rep1/log_redis.txt']", a_medias),
                (con(lambda d: (d / "de_mas.txt").write_bytes(b"")),
                 "la copia no es igual que el origen en ['rep1/de_mas.txt']", a_medias),
                (lanza(OSError("sin permiso")), "copiar la carpeta de salida: OSError: sin permiso", a_medias),
                # Con el disco lleno, copytree sigue con los demás y lanza al final.
                (disco_lleno, ("copiar la carpeta de salida: Error: [('origen', 'destino', "
                               "'[Errno 28] No space left on device')]"), a_medias),
                (lanza(KeyboardInterrupt()), "interrumpido con Ctrl+C", a_medias),
                (lanza(RuntimeError("raro")), "error inesperado: RuntimeError: raro", a_medias),
                (mock.patch.object(self.img, "escribir_nuevo", sin_sumas), "escribir SHA256SUMS.txt: disco lleno",
                 a_medias),
                (mock.patch.object(self.img, "sha256_fichero", ilegible), "leer k6.csv: PermissionError: x",
                 ["INCOMPLETA.txt", "verificacion_estres.txt"])):
            with self.subTest(motivo=motivo):
                origen = self.comprobar_fallo_de_copia(parche, motivo, nombres)
                for nombre, (contenido, _) in self.FICHEROS.items():
                    self.assertEqual((origen / "rep1" / nombre).read_bytes(), contenido)

    def test_u10_un_origen_que_no_se_puede_copiar(self):
        self.buena()
        lstat, recorrer = os.lstat, os.walk

        def con_enlace(ruta, **kwargs):
            # Crear un enlace en Windows pide permisos: se simula su lstat.
            real = lstat(ruta, **kwargs)
            if pathlib.Path(ruta).name == "log_redis.txt":
                return os.stat_result((0o120777, *real[1:]))
            return real

        def sin_permiso(raiz, onerror=None):
            # Lo que hace os.walk con una carpeta que no puede listar.
            for paso in recorrer(raiz):
                if pathlib.Path(paso[0]).name == "l2_rep1":
                    if onerror is not None:
                        onerror(PermissionError("sin permiso"))
                    continue
                yield paso
        solo_texto = ["INCOMPLETA.txt", "verificacion_estres.txt"]
        for parche, motivo in (
                (mock.patch.object(os, "lstat", con_enlace),
                 f"{pathlib.Path('ORIGEN', 'rep1', 'log_redis.txt')} no es un fichero normal ni una carpeta"),
                (mock.patch.object(os, "walk", sin_permiso),
                 "leer la carpeta ORIGEN: PermissionError: sin permiso"),
                (mock.patch.object(os, "walk", lambda raiz, onerror=None: iter(())),
                 "la carpeta de salida ORIGEN esta vacia")):
            with self.subTest(motivo=motivo):
                self.comprobar_fallo_de_copia(parche, motivo, solo_texto)

    def test_u10_una_junction_en_la_salida(self):
        """Con una de verdad: para lstat es una carpeta, y copytree copiaría lo
        que hay al otro lado."""
        self.buena()
        ajena, creadas = self.dir / "ajena", []
        ajena.mkdir()
        (ajena / "ajeno.txt").write_bytes(b"de otro sitio\n")

        def enlazar(ej, rep):
            if rep == 1:
                junction = ej.salida / "rep1" / "junction"
                r = subprocess.run(["cmd", "/c", "mklink", "/J", str(junction), str(ajena)], capture_output=True,
                                   timeout=60, check=False)
                if r.returncode == 0 and os.path.isjunction(junction):
                    creadas.append(junction)
                    self.addCleanup(lambda: os.path.isjunction(junction) and os.rmdir(junction))
        self.al_medir = enlazar
        try:
            codigo, lineas, carpeta, origen = self.probar()
        except FileNotFoundError as e:
            self.fail(f"SIN CONCLUSION: no hay cmd para crear la junction: {e}")
        if len(creadas) != 1:
            self.fail("SIN CONCLUSION: el sistema no crea la junction")
        self.assertEqual((codigo, lineas[-1]), (1, self.NO_OK))
        self.assertEqual(self.fallos(lineas), [("FALLA evidencia: "
                                                f"{origen / 'rep1' / 'junction'} no es un fichero normal ni una carpeta")])
        self.assertEqual(self.nombres(carpeta), ["INCOMPLETA.txt", "verificacion_estres.txt"])
        self.assertEqual(self.contenido(ajena), {"ajeno.txt": b"de otro sitio\n"})

    @staticmethod
    def sin_marca(carpeta, origen):
        return (f"   INCOMPLETA.txt no esta en {carpeta}: la prueba siguiente no quedara bloqueada por ella; el origen "
                f"sigue en {origen}")

    def aviso_de_texto(self):
        return (f"   copie {self.dir / 'verificacion_estres.txt'} antes de lanzar otra orden: la siguiente lo "
                "sobrescribe, aunque de PARADA")

    def test_u10_la_carpeta_tocada_a_mitad_de_prueba(self):
        self.buena()

        def quitar(ej, rep):
            if rep == 2:
                (self.evidencia / ej.salida.name / "INCOMPLETA.txt").unlink()
        self.al_medir = quitar
        codigo, lineas, carpeta, origen = self.probar()
        motivo = f"falta INCOMPLETA.txt en {carpeta}: alguien ha tocado la carpeta durante la prueba"
        self.assertEqual(codigo, 1)
        self.assertEqual(self.fallos(lineas), ["FALLA evidencia: " + motivo] * 2)
        self.assertEqual(lineas[-5:], ["FALLA evidencia: " + motivo, self.sin_marca(carpeta, origen), self.NO_OK,
                                       "FALLA evidencia: " + motivo, self.aviso_de_texto()])
        self.assertEqual([x for x in lineas if "se queda en" in x], [])
        # Es verdad que no bloquea.
        self.al_medir = lambda ej, rep: None
        self.buena()
        # No se rehace: una copia sin INCOMPLETA.txt parecería buena si se corta.
        self.assertEqual(self.nombres(carpeta), [])

    # --- después del resultado ---
    def test_u10_un_fallo_despues_del_resultado(self):
        self.buena()
        resumir, borrar = self.img.sha256_fichero, pathlib.Path.unlink
        texto = "verificacion_estres.txt"

        def al_leer(accion):
            def sha256_fichero(ruta):
                if ruta.name == texto and ruta.parent != self.dir:
                    accion(ruta)
                return resumir(ruta)
            return mock.patch.object(self.img, "sha256_fichero", sha256_fichero)

        def lanza(error):
            def accion(ruta):
                raise error
            return accion

        def unlink(error):
            def unlink_falso(ruta, *args, **kwargs):
                if ruta.name == "INCOMPLETA.txt":
                    raise error
                return borrar(ruta, *args, **kwargs)
            return mock.patch.object(pathlib.Path, "unlink", unlink_falso)

        def sin_disco(ruta, *args, **kwargs):
            if pathlib.Path(ruta).name == texto and "xb" in args:
                raise OSError("disco lleno")
            return open(ruta, *args, **kwargs)
        for parche, motivo in (
                (al_leer(lambda ruta: ruta.write_bytes(b"otra cosa")),
                 "la copia de verificacion_estres.txt no es igual que el origen"),
                (mock.patch.object(L, "open", sin_disco, create=True),
                 "copiar verificacion_estres.txt: OSError: disco lleno"),
                (al_leer(lanza(KeyboardInterrupt())), "interrumpido con Ctrl+C"),
                (unlink(PermissionError("en uso")), "borrar INCOMPLETA.txt: PermissionError: en uso"),
                (unlink(KeyboardInterrupt()), "interrumpido con Ctrl+C")):
            with self.subTest(motivo=motivo):
                with parche:
                    codigo, lineas, carpeta, _ = self.probar()
                # El resultado ya estaba dicho: se ve detrás y el código es 1.
                self.assertEqual(lineas[-3:], [self.OK, "FALLA evidencia: " + motivo, self.aviso_de_texto()])
                self.assertEqual(self.fallos(lineas), ["FALLA evidencia: " + motivo])
                self.assertEqual(codigo, 1)
                self.assertIn("INCOMPLETA.txt", self.nombres(carpeta))
                self.assertEqual((self.dir / texto).read_text(encoding="utf-8").splitlines(), lineas[:-2])
                self.bloqueada_por(carpeta)
                (carpeta / "INCOMPLETA.txt").unlink()
                self.buena()

    # --- una prueba cortada también guarda lo suyo ---
    def test_u10_una_prueba_cortada_se_guarda_entera(self):
        self.buena()
        for error, linea in (
                (L.Parada("a mitad"), "PARADA: a mitad"),
                (KeyboardInterrupt(), "PARADA: interrumpido con Ctrl+C (se limpia y se escribe lo medido hasta ahora)"),
                (RuntimeError("raro"), "ERROR INESPERADO:")):
            def cortar(ej, rep, error=error):
                if rep == 2:
                    raise error
            self.al_medir = cortar
            with self.subTest(linea=linea):
                codigo, lineas, carpeta, origen = self.probar()
                self.assertEqual((codigo, lineas[-1]), (1, self.NO_OK))
                self.assertEqual([x.split("\n")[0] for x in self.fallos(lineas)], [linea])
                self.assertEqual(self.nombres(carpeta), self.CERRADA)
                self.assertEqual(self.contenido(carpeta / "salida"), self.contenido(origen))
                self.assertIn("rep1/log_api.txt", self.contenido(origen))
        self.al_medir = lambda ej, rep: None
        self.buena()

    def test_u10_un_segundo_ctrl_c_en_la_limpieza_la_deja_puesta(self):
        """Ahí el Ctrl+C sale de main, como siempre: no se llega a copiar."""
        self.buena()
        antes = set(self.evidencia.iterdir())
        self.docker.al_bajar = mock.Mock(side_effect=KeyboardInterrupt)
        with self.assertRaises(KeyboardInterrupt):
            self.correr(*self.args(self.candidato))
        self.docker.al_bajar = lambda: None
        carpeta, = set(self.evidencia.iterdir()) - antes
        self.assertEqual(self.nombres(carpeta), ["INCOMPLETA.txt"])
        self.bloqueada_por(carpeta)

    # --- anti-fuga ---
    def test_u10_sin_pasa_del_antifuga_no_se_publica(self):
        lineas, carpeta, _ = self.buena()
        aviso = ("   evidencia: NO_PUBLICAR.txt: el anti-fuga no da PASA; la consola tampoco se publica hasta "
                 "revisarla")
        self.assertNotIn(aviso, lineas)

        def en_la_carpeta(ej, rep):
            if rep == 1:
                (ej.salida / "rep1" / "log_api.txt").write_text(ej.contrasena, encoding="utf-8")

        def en_el_texto(ej, rep):
            if rep == 1:
                L.p("se escapa " + ej.contrasena)

        def en_la_carpeta_y_corte(ej, rep):
            en_la_carpeta(ej, rep)
            raise L.Parada("a mitad")

        def nada(ej, rep):
            pass

        def roto(ej):
            raise OSError("roto")
        marcada = ["NO_PUBLICAR.txt", *self.CERRADA]
        for caso, al_medir, escaner in (
                ("carpeta", en_la_carpeta, None), ("texto", en_el_texto, None),
                ("carpeta con PARADA", en_la_carpeta_y_corte, None),
                ("carpeta sin completar", nada, "escanear_salida"),
                ("texto sin completar", nada, "escanear_texto_final"),
                ("centinela del texto", nada, "buscar_en_bytes")):
            self.al_medir = al_medir
            parche = contextlib.nullcontext()
            if escaner == "buscar_en_bytes":
                real = L.buscar_en_bytes

                def ciego(contenido, literales, patrones=(), real=real):
                    # Solo el del texto lleva las líneas de la consola.
                    return [] if b"=== commit" in contenido else real(contenido, literales, patrones)
                parche = mock.patch.object(L, escaner, ciego)
            elif escaner is not None:
                parche = mock.patch.object(L, escaner, roto)
            with self.subTest(caso=caso):
                with parche:
                    codigo, lineas, carpeta, _ = self.probar()
                self.assertEqual(codigo, 1)
                self.assertEqual(self.nombres(carpeta), marcada)
                self.assertEqual((carpeta / "NO_PUBLICAR.txt").read_text(encoding="utf-8"),
                                 "El anti-fuga de la carpeta o el del texto no dio PASA. Ni esta carpeta ni la consola "
                                 "se publican hasta revisarlas.\n")
                self.assertEqual(lineas[-2:], [aviso, self.NO_OK])
                self.assertEqual([x for x in lineas if x.startswith("FALLA evidencia")], [])
        self.al_medir = nada
        self.buena()

    def test_u10_no_publicar_aunque_falte_la_marca(self):
        self.assertEqual([x for x in self.buena()[0] if "NO_PUBLICAR" in x], [])
        for caso, nombres in (("marca", ["NO_PUBLICAR.txt"]), ("carpeta", None)):
            def tocar(ej, rep, caso=caso):
                if rep == 1:
                    L.p("se escapa " + ej.contrasena)
                    carpeta = self.evidencia / ej.salida.name
                    (carpeta / "INCOMPLETA.txt").unlink()
                    if caso == "carpeta":
                        carpeta.rmdir()
            self.al_medir = tocar
            with self.subTest(caso=caso):
                codigo, lineas, carpeta, origen = self.probar()
                self.assertEqual(codigo, 1)
                self.assertIn("   evidencia: NO_PUBLICAR.txt: el anti-fuga no da PASA; la consola tampoco se publica "
                              "hasta revisarla", lineas)
                self.assertEqual(None if carpeta is None else self.nombres(carpeta), nombres)
                # La FALLA por la marca, una antes del resultado y otra después.
                motivo = (f"FALLA evidencia: falta INCOMPLETA.txt en {self.evidencia / origen.name}: alguien ha tocado la "
                          "carpeta durante la prueba")
                self.assertEqual([x for x in lineas if x.startswith("FALLA")], [motivo] * 2)
                self.assertEqual([x for x in lineas if x.startswith("   INCOMPLETA.txt")],
                                 [self.sin_marca(self.evidencia / origen.name, origen)])

    def test_u10_no_publicar_con_la_copia_rota_y_sin_poder_escribirlo(self):
        self.buena()
        escribir = self.img.escribir_nuevo

        def en_el_texto(ej, rep):
            if rep == 1:
                L.p("se escapa " + ej.contrasena)

        def sin_marca(ruta, texto):
            if ruta.name == "NO_PUBLICAR.txt":
                raise L.Parada("escribir NO_PUBLICAR.txt: disco lleno")
            escribir(ruta, texto)
        for parche, motivo, nombres in (
                (mock.patch.object(shutil, "copytree", side_effect=KeyboardInterrupt), "interrumpido con Ctrl+C",
                 ["INCOMPLETA.txt", "NO_PUBLICAR.txt", "verificacion_estres.txt"]),
                (mock.patch.object(self.img, "escribir_nuevo", sin_marca), "escribir NO_PUBLICAR.txt: disco lleno",
                 ["INCOMPLETA.txt", *self.CERRADA])):
            with self.subTest(motivo=motivo):
                self.al_medir = en_el_texto
                with parche:
                    codigo, lineas, carpeta, _ = self.probar()
                self.assertEqual((codigo, lineas[-1]), (1, self.NO_OK))
                self.assertEqual([x for x in lineas if x.startswith("FALLA")], ["FALLA evidencia: " + motivo])
                self.assertEqual(self.nombres(carpeta), nombres)
                self.bloqueada_por(carpeta)
                (carpeta / "INCOMPLETA.txt").unlink()


class MuerteDeLaApiEnL2(GuardaSinProcesos, unittest.TestCase):
    """U13, el tramo entre el evento y el veredicto: del die de la API en el
    stream de docker events a la FALLA de la repetición, sin sustituir
    evaluar_vigilancia. El otro tramo, de ahí a la consola, es
    test_u13_la_muerte_de_la_api_en_el_brazo_es_falla."""

    @staticmethod
    def analizar(eventos):
        ej = types.SimpleNamespace(eventos=types.SimpleNamespace(copia=lambda: list(eventos)), mantenimientos=[],
                                   reinicios={}, d2=False)
        k6 = {"registro": "", "codigo": 0, "oom": False, "sin_conclusion": [], "desfase": None,
              "motivo_desfase": "sin medir", "inicio_vm": None, "fin_vm": None, "k6_id": ID_K6}
        with tempfile.TemporaryDirectory() as d, mock.patch.object(L, "p", lambda *a: None):
            salida = pathlib.Path(d)
            return L.analizar_repeticion_fases(ej, "l2", 1, salida, salida / "no_existe", k6, L.fases_de("l2"), None, [],
                                               salida / "stats.txt", [], 1000.0, [], True, 1010.0, None)

    def test_un_die_de_la_api_es_falla(self):
        # Control: sin eventos no hay muertes ni ese motivo.
        sana = self.analizar([])
        if sana["muertes"] != [] or "murio un servicio de Canario" in sana["veredictos"]["l2"][1]:
            self.fail(f"SIN CONCLUSION: sin eventos ya hay una muerte: {sana}")
        muerta = self.analizar([ev("die", t=1005.0, codigo="137")])
        self.assertEqual(muerta["muertes"], ["FALLA"])
        self.assertEqual(muerta["veredictos"]["l2"][0], "FALLA")
        self.assertEqual(muerta["veredictos"]["l2"][1][0], "murio un servicio de Canario")


class CargaDeImagenes(MainConDocker):
    """F7: hay dos lanzar.py cargados y una sola clase Parada."""

    def test_f7_no_queda_nada_de_la_copia(self):
        img = L.cargar_imagenes()
        self.assertIs(img.Parada, L.Parada)
        self.assertIs(img.ESTRES, L)
        self.assertIs(img.p, L.p)
        # Si imagenes.py guarda al cargarse otra cosa de su copia, se ve aquí.
        self.assertEqual([n for n, v in vars(img).items()
                          if "canario_estres_lanzar" in (getattr(v, "__module__", None), getattr(v, "__name__", None))], [])
        # Control: la copia existe de verdad y se llama así.
        self.assertEqual(TI.IMG.Parada.__module__, "canario_estres_lanzar")

    def test_f7_un_imagenes_que_no_se_puede_cargar(self):
        argv = ["--l2", "--t", "0.0196", "--imagenes", str(self.dir / "no_existe.json"), "--evidencia", str(self.dir)]
        codigo, lineas = self.correr(*argv)
        if codigo != 1 or not any(x.startswith("PARADA: leer el JSON de imagenes: FileNotFoundError") for x in lineas):
            self.fail(f"SIN CONCLUSION: imagenes.py de verdad no llega a leer el JSON: {lineas}")
        for contenido, motivo in (("raise SystemExit('PARADA: x no existe')\n", "x no existe"),
                                  ("raise ValueError('x')\n",
                                   "no se puede cargar tests/estres/imagenes.py: ValueError: x"),
                                  (None, "tests/estres/imagenes.py no es un fichero normal")):
            with self.subTest(motivo=motivo):
                carpeta = pathlib.Path(tempfile.mkdtemp(dir=self.dir))
                if contenido is None:
                    (carpeta / "imagenes.py").mkdir()
                else:
                    TI.escribir(carpeta, "imagenes.py", contenido)
                with mock.patch.object(L, "DIR_ESTRES", carpeta):
                    self.parada_sin_pila(motivo, *argv)
                self.assertEqual(self.docker.ordenes, [])

    def test_f7_en_un_proceso_de_verdad(self):
        """El lanzador como __main__, en un repo temporal con sus ficheros: la
        PARADA de imagenes.py sale como PARADA. Llega antes de tocar Docker.
        También con una ruta que no cabe en cp1252 (la consola redirigida)."""
        for relativa in ("tests/estres/lanzar.py", "tests/estres/imagenes.py", "tests/produccion/lanzar.py",
                         "tests/security/verificar_escaneos.py", "tests/security/modos_montaje.py",
                         "tests/security/literales_dependencias.py"):
            destino = self.repo / relativa
            destino.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(RAIZ_REPO / relativa, destino)
        TI.commit(self.repo, {}, "test: lanzadores")
        entorno = {**os.environ, "PYTHONIOENCODING": "cp1252", "TEMP": str(self.dir / "tmp"),
                   "TMP": str(self.dir / "tmp"), "TMPDIR": str(self.dir / "tmp")}
        for nombre, impreso in (("no_existe.json", "no_existe.json"), ("no_existe_\u0142.json", "no_existe_\\u0142.json")):
            with self.subTest(nombre=nombre):
                r = subprocess.run([sys.executable, "-B", str(self.repo / "tests" / "estres" / "lanzar.py"), "--l2", "--t",
                                    "0.0196", "--imagenes", str(self.dir / nombre), "--evidencia", str(self.dir)],
                                   capture_output=True, timeout=120, check=False, env=entorno)
                lineas = r.stdout.decode("cp1252").splitlines()
                self.assertEqual((r.returncode, r.stderr), (1, b""))
                self.assertEqual(lineas[-1], "RESULTADO GLOBAL: NO OK (PARADA)")
                self.assertTrue(lineas[-2].startswith("PARADA: leer el JSON de imagenes: FileNotFoundError: "), lineas)
                self.assertIn(impreso, lineas[-2])


if __name__ == "__main__":
    unittest.main()
