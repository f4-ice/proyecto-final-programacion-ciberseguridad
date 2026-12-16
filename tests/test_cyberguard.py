"""Pruebas automaticas de CyberGuard Analyzer (casos CP-01 a CP-35 y CP-38 a CP-52).

CP-01 a CP-22: funciones del Avance 2. CP-23 a CP-35: errores encontrados en la revision.
CP-36 y CP-37: pruebas manuales (ver README).
CP-38 a CP-52: proyecto final (Avance 3): validacion de tipos y rangos de la configuracion,
evasion, privilegios y cifrado del reporte.

Ejecutar desde la raiz del proyecto:
    python3 -m unittest discover -s tests -v
Todas las pruebas usan carpetas temporales: no modifican output/ ni la linea base real.
"""
import copy
import csv
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))

import configuracion  # noqa: E402
import crypto_service  # noqa: E402
import evasion_detector  # noqa: E402
import hardening_audit  # noqa: E402
import ingestion  # noqa: E402
import integrity  # noqa: E402
import network_analyzer  # noqa: E402
import password_audit  # noqa: E402
import payload_analyzer  # noqa: E402
import privilege_audit  # noqa: E402
import reporting  # noqa: E402
import risk_engine  # noqa: E402
import validation  # noqa: E402

CFG = configuracion.cargar()
TRAFICO = RAIZ / "input" / "trafico_laboratorio.csv"
EVENTOS = RAIZ / "input" / "eventos_prueba.txt"
ENCABEZADO = "fecha,origen,destino,puerto,protocolo,flags,metodo,ruta,bytes"


def validos_de(ruta):
    registros, _ = ingestion.leer_eventos(ruta)
    validos, _ = validation.validar_registros(registros)
    return validos


def lineas_de(hallazgos, regla):
    return sorted({n for h in hallazgos if h["regla"] == regla for n in h["lineas"]})


class PruebasCyberGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def escribir(self, nombre, contenido):
        ruta = self.dir / nombre
        if isinstance(contenido, bytes):
            ruta.write_bytes(contenido)
        else:
            ruta.write_text(contenido, encoding="utf-8")
        return ruta

    # ---------- Ingesta y validacion ----------

    def test_cp01_ingesta_de_eventos_prueba(self):
        registros, malformadas = ingestion.leer_eventos(EVENTOS)
        validos, con_error = validation.validar_registros(registros)
        self.assertEqual(len(registros), 22)
        self.assertEqual(len(malformadas), 1)
        self.assertEqual(len(validos), 16)
        self.assertEqual(len(con_error), 6)

    def test_cp02_csv_reader_respeta_campos_entrecomillados(self):
        ruta = self.escribir("comillas.csv", ENCABEZADO + "\n"
                             '2026-11-20 10:00:00,10.0.0.15,10.0.0.8,443,TCP,PA,GET,"/buscar?q=redes,tcp,http",200\n'
                             "2026-11-20 10:00:01,10.0.0.15,10.0.0.8,443,TCP,PA,GET,/buscar?q=redes,tcp,http,200\n")
        registros, malformadas = ingestion.leer_eventos(ruta)
        self.assertEqual(len(registros), 1)
        self.assertEqual(registros[0]["originales"][7], "/buscar?q=redes,tcp,http")
        self.assertEqual(len(malformadas), 1)

    def test_cp03_valor_original_y_copia_limpia(self):
        linea = "2026-11-20 10:00:00,10.0.0.15,10.0.0.8,443,TCP,PA,GET,/x?q=<script>alert(1)</script>,200"
        ruta = self.escribir("sanitizar.csv", ENCABEZADO + "\n" + linea + "\n")
        registros, _ = ingestion.leer_eventos(ruta)
        original = registros[0]["originales"][7]
        self.assertIn("<script>", original)
        self.assertIn("<script>", registros[0]["texto_original"])
        self.assertNotIn("<", validation.copia_limpia(original))

    def test_cp04_ip_validada_con_ipaddress(self):
        for ip in ["999.1.1.1", "10.0.0.015", "10.0.0"]:
            self.assertFalse(validation.es_ip_valida(ip), ip)
        for ip in ["10.0.0.15", "fd00::15"]:
            self.assertTrue(validation.es_ip_valida(ip), ip)

    def test_cp05_excepciones_controladas(self):
        casos = {
            "inexistente": RAIZ / "no_existe.csv",
            "extension .exe": self.escribir("malware.exe", "x"),
            "vacio": self.escribir("vacio.txt", ""),
            "encabezado incorrecto": self.escribir("malo.csv", "a,b,c\n1,2,3\n"),
            "binario": self.escribir("binario.csv", b"\xff\xfe\x00\x81\x82"),
        }
        for nombre, ruta in casos.items():
            with self.subTest(caso=nombre):
                with self.assertRaises(ingestion.ErrorIngesta):
                    ingestion.leer_eventos(ruta)

    # ---------- Reglas de red ----------

    def test_cp06_escaneo_por_origen_destino_y_ventana(self):
        hallazgos = network_analyzer.analizar(validos_de(TRAFICO), CFG)
        escaneos = [h for h in hallazgos if h["regla"] == "RED-04"]
        self.assertEqual(len(escaneos), 1)  # 10.0.0.67 (cada 10 min) y 10.0.0.68 (repartido) no cuentan
        self.assertEqual(escaneos[0]["ip"], "10.0.0.66")
        self.assertEqual(escaneos[0]["lineas"], [29, 30, 31, 32, 33, 34])

    def test_cp07_intentos_repetidos_de_login(self):
        hallazgos = network_analyzer.analizar(validos_de(TRAFICO), CFG)
        intentos = [h for h in hallazgos if h["regla"] == "RED-06"]
        self.assertEqual(len(intentos), 1)  # 10.0.0.51 (2 POST separados) no cuenta
        self.assertEqual(intentos[0]["ip"], "10.0.0.50")
        self.assertEqual(intentos[0]["lineas"], [17, 18, 19, 20, 21, 22])

    def test_cp08_destino_fuera_de_la_red_esperada(self):
        hallazgos = network_analyzer.analizar(validos_de(TRAFICO), CFG)
        self.assertEqual(lineas_de(hallazgos, "RED-07"), [58, 59])

    def test_cp09_cargas_simuladas_en_ruta_original_y_codificada(self):
        hallazgos = payload_analyzer.analizar(validos_de(TRAFICO), CFG)
        # la linea 75 (Avance 3) tiene 3 capas de codificacion: PAT-01 la decodifica y la ve
        self.assertEqual(lineas_de(hallazgos, "PAT-01"), [52, 53, 54, 55, 75])

    # ---------- Persistencia ----------

    def test_cp10_indicador_de_persistencia_y_corroboracion(self):
        validos = validos_de(TRAFICO)
        indicadores = [h for h in network_analyzer.analizar(validos, CFG) if h["regla"] == "PER-01"]
        artefactos, _ = hardening_audit.auditar_artefactos(CFG)
        corroborados = hardening_audit.corroborar(indicadores, artefactos, CFG)
        self.assertEqual(len(indicadores), 3)
        self.assertEqual(lineas_de(corroborados, "PER-04"), [62, 63])  # systemd (linea 64) sin corroborar

    def test_cp11_artefactos_simulados(self):
        artefactos, revisados = hardening_audit.auditar_artefactos(CFG)
        self.assertEqual(revisados, 4)
        self.assertEqual(len([h for h in artefactos if h["regla"] == "PER-03"]), 1)
        self.assertEqual(len([h for h in artefactos if h["regla"] == "PER-02"]), 3)
        self.assertFalse(any(h["tipo"] == "bashrc" for h in artefactos))

    # ---------- Contrasenas ----------

    def test_cp12_auditoria_de_contrasenas_sin_mostrarlas(self):
        hallazgos = password_audit.auditar(CFG)
        self.assertEqual(len([h for h in hallazgos if h["regla"] == "PWD-04"]), 2)
        self.assertEqual(len([h for h in hallazgos if h["regla"] == "PWD-03"]), 5)
        usuarios = {h["evidencia"].split(":")[0] for h in hallazgos if h["regla"] == "PWD-06"}
        self.assertEqual(usuarios, {"frank.lab", "hugo.lab"})
        texto = json.dumps(hallazgos, ensure_ascii=False)
        with open(RAIZ / "data" / "contrasenas" / "contrasenas_sinteticas.csv", encoding="utf-8") as archivo:
            for cuenta in csv.DictReader(archivo):
                self.assertNotIn(cuenta["contrasena"], texto)

    # ---------- Integridad ----------

    def test_cp13_referencia_ok_y_modificado(self):
        base, clave = self.dir / "base.txt", self.dir / "clave.key"
        evidencia = self.escribir("evidencia.txt", "evento original\n")
        self.assertEqual(integrity.verificar(evidencia, CFG, base, clave)["estado"], "REFERENCIA_NUEVA")
        self.assertEqual(integrity.verificar(evidencia, CFG, base, clave)["estado"], "OK")
        evidencia.write_text("evento alterado\n", encoding="utf-8")
        self.assertEqual(integrity.verificar(evidencia, CFG, base, clave)["estado"], "MODIFICADO")

    def test_cp14_linea_base_alterada_a_mano(self):
        base, clave = self.dir / "base.txt", self.dir / "clave.key"
        evidencia = self.escribir("evidencia.txt", "evento original\n")
        integrity.verificar(evidencia, CFG, base, clave)
        digest_real = integrity.sha256_archivo(evidencia)
        falso = hashlib.sha256(b"otro").hexdigest()
        base.write_text(base.read_text(encoding="utf-8").replace(digest_real, falso), encoding="utf-8")
        contenido_alterado = base.read_text(encoding="utf-8")
        resultado = integrity.verificar(evidencia, CFG, base, clave)
        self.assertEqual(resultado["estado"], "ERROR_LINEA_BASE")
        self.assertEqual(base.read_text(encoding="utf-8"), contenido_alterado)  # no se reescribe

    def test_cp15_linea_base_ilegible_o_sin_clave(self):
        base, clave = self.dir / "base.txt", self.dir / "clave.key"
        evidencia = self.escribir("evidencia.txt", "evento\n")
        integrity.verificar(evidencia, CFG, base, clave)
        base.write_text("basura sin firma", encoding="utf-8")
        self.assertEqual(integrity.verificar(evidencia, CFG, base, clave)["estado"], "ERROR_LINEA_BASE")
        # Ahora base valida pero sin clave: no debe crear otra clave
        base2, clave2 = self.dir / "base2.txt", self.dir / "clave2.key"
        integrity.verificar(evidencia, CFG, base2, clave2)
        clave2.unlink()
        self.assertEqual(integrity.verificar(evidencia, CFG, base2, clave2)["estado"], "ERROR_LINEA_BASE")
        self.assertFalse(clave2.exists())

    def test_cp16_archivo_modificado_genera_int01(self):
        base, clave = self.dir / "base.txt", self.dir / "clave.key"
        evidencia = self.escribir("evidencia.txt", "evento original\n")
        integrity.verificar(evidencia, CFG, base, clave)
        evidencia.write_text("cambiado\n", encoding="utf-8")
        resultado = integrity.verificar(evidencia, CFG, base, clave)
        self.assertIn("INT-01", [h["regla"] for h in resultado["hallazgos"]])

    # ---------- Riesgo, configuracion y reporte ----------

    def test_cp17_formula_de_riesgo(self):
        cfg = copy.deepcopy(CFG)

        def construir(cfg_):
            hallazgos = []
            risk_engine.agregar(hallazgos, cfg_, "RED-04", "a", lineas=[1])  # critico x peso 2 = 20
            risk_engine.agregar(hallazgos, cfg_, "RED-01", "b")               # sospechoso x 2 = 8
            risk_engine.agregar(hallazgos, cfg_, "RED-02", "c")               # informativo x 1 = 1
            return hallazgos

        puntuacion = risk_engine.puntuar(construir(cfg), cfg)
        self.assertEqual(puntuacion["total"], 29)
        self.assertEqual(puntuacion["indice"], 3)   # round(29 / 1000 x 100)
        cfg["riesgo"]["pesos_nivel"]["critico"] = 50  # 50 x 2 + 8 + 1 = 109
        puntuacion = risk_engine.puntuar(construir(cfg), cfg)
        self.assertEqual(puntuacion["total"], 109)
        self.assertEqual(puntuacion["indice"], 11)  # round(109 / 1000 x 100), tope 100

    def test_cp18_regla_desactivada_no_genera_hallazgos(self):
        antes = [h for h in network_analyzer.analizar(validos_de(TRAFICO), CFG) if h["regla"] == "RED-02"]
        cfg = copy.deepcopy(CFG)
        cfg["reglas"]["RED-02"]["activa"] = False
        despues = [h for h in network_analyzer.analizar(validos_de(TRAFICO), cfg) if h["regla"] == "RED-02"]
        self.assertEqual(len(antes), 2)
        self.assertEqual(len(despues), 0)

    def test_cp19_clasificacion_de_eventos(self):
        validos = validos_de(TRAFICO)
        hallazgos = network_analyzer.analizar(validos, CFG) + payload_analyzer.analizar(validos, CFG)
        niveles = risk_engine.clasificar_eventos(validos, hallazgos)
        self.assertEqual(len(niveles), len(validos))
        self.assertEqual(niveles[29], "critico")       # escaneo
        self.assertEqual(niveles[59], "sospechoso")    # Telnet hacia destino externo
        self.assertEqual(niveles[2], "informativo")    # trafico normal

    def test_cp20_configuracion_invalida(self):
        with open(RAIZ / "config" / "reglas.json", encoding="utf-8") as archivo:
            original = json.load(archivo)

        def probar(cfg_dict=None, texto=None):
            ruta = self.dir / "config.json"
            if texto is not None:
                ruta.write_text(texto, encoding="utf-8")
            else:
                ruta.write_text(json.dumps(cfg_dict), encoding="utf-8")
            with self.assertRaises(configuracion.ErrorConfiguracion):
                configuracion.cargar(ruta)

        sin_seccion = copy.deepcopy(original)
        del sin_seccion["riesgo"]
        probar(cfg_dict=sin_seccion)

        nivel_malo = copy.deepcopy(original)
        nivel_malo["reglas"]["RED-01"]["nivel"] = "urgente"
        probar(cfg_dict=nivel_malo)

        probar(texto="{ json roto")

    def test_cp21_reporte_json_con_campos_obligatorios(self):
        validos = validos_de(TRAFICO)
        hallazgos = risk_engine.numerar(network_analyzer.analizar(validos, CFG))
        puntuacion = risk_engine.puntuar(hallazgos, CFG)
        niveles = risk_engine.clasificar_eventos(validos, hallazgos)
        cfg = copy.deepcopy(CFG)
        cfg["rutas"]["salida"] = self.dir / "salida"
        _, ruta_json = reporting.guardar(cfg, "prueba", "trafico", hallazgos, puntuacion, niveles, con_json=True)
        datos = json.loads(ruta_json.read_text(encoding="utf-8"))
        for h in datos["hallazgos"]:
            for campo in ("id", "regla", "nivel", "evidencia", "recomendacion"):
                self.assertIn(campo, h)
        self.assertEqual(datos["hallazgos"][0]["nivel"], "critico")

    def test_cp22_caracteres_de_control_visibles(self):
        mostrado = validation.escapar_control("ad\x1b[31mmin <script>")
        self.assertNotIn("\x1b", mostrado)
        self.assertIn("\\x1b", mostrado)
        self.assertIn("<script>", mostrado)

    # ---------- Correcciones de la revision del Avance 2 ----------

    def test_cp23_archivo_del_avance1_se_sigue_leyendo(self):
        """El archivo que reviso el profesor (10 columnas, comentarios antes del encabezado)."""
        registros, malformadas = ingestion.leer_eventos(RAIZ / "input" / "eventos_avance1.txt")
        validos, con_error = validation.validar_registros(registros)
        self.assertEqual((len(registros), len(validos), len(con_error)), (22, 16, 6))
        self.assertEqual([m["linea"] for m in malformadas], [34])
        hallazgos = network_analyzer.analizar(validos, CFG)
        self.assertEqual(len(hallazgos), 13)  # los 13 hallazgos de red del Avance 1

    def test_cp24_digitos_no_ascii_no_detienen_el_analisis(self):
        ruta = self.escribir("digitos.csv", ENCABEZADO + "\n"
                             "2026-11-20 10:00:00,10.0.0.1,10.0.0.8,4\u00b2,TCP,PA,GET,/,10\n"
                             "2026-11-20 10:00:01,10.0.0.1,10.0.0.8,443,TCP,PA,GET,/,1\u00b2\n"
                             "2026-11-20 10:00:02,10.0.0.1,10.0.0.8,443,TCP,PA,GET,/,10\n")
        validos, con_error = validation.validar_registros(ingestion.leer_eventos(ruta)[0])
        self.assertEqual(len(validos), 1)
        self.assertEqual(len(con_error), 2)

    def test_cp25_bom_y_comentarios(self):
        contenido = ("# comentario antes del encabezado\n" + ENCABEZADO + "\n"
                     "   # comentario con sangria\n"
                     "2026-11-20 10:00:00,10.0.0.1,10.0.0.8,443,TCP,PA,GET,/,10\n")
        ruta = self.escribir("bom.csv", b"\xef\xbb\xbf" + contenido.encode("utf-8"))
        registros, malformadas = ingestion.leer_eventos(ruta)
        self.assertEqual((len(registros), len(malformadas)), (1, 0))

    def test_cp26_carpeta_y_archivo_demasiado_grande(self):
        (self.dir / "carpeta.csv").mkdir()
        with self.assertRaises(ingestion.ErrorIngesta):
            ingestion.leer_eventos(self.dir / "carpeta.csv")
        grande = self.escribir("grande.csv", ENCABEZADO + "\n" + "x" * 2000)
        with self.assertRaises(ingestion.ErrorIngesta):
            ingestion.leer_eventos(grande, tamano_maximo=1000)

    def validos_de_texto(self, filas):
        ruta = self.escribir("filas.csv", ENCABEZADO + "\n" + "".join(f + "\n" for f in filas))
        return validation.validar_registros(ingestion.leer_eventos(ruta)[0])[0]

    def test_cp27_persistencia_sin_importar_mayusculas(self):
        validos = self.validos_de_texto(["2026-11-20 10:00:00,10.0.0.1,10.0.0.8,443,TCP,PA,PUT,/etc/CRON.d/x,10"])
        reglas = [h["regla"] for h in network_analyzer.analizar(validos, CFG)]
        self.assertIn("PER-01", reglas)

    def test_cp28_cargas_codificadas_y_firmas_en_mayusculas(self):
        validos = self.validos_de_texto([
            "2026-11-20 10:00:00,10.0.0.1,10.0.0.8,443,TCP,PA,GET,/x?q=%253Cscript%253E,10",
            "2026-11-20 10:00:01,10.0.0.1,10.0.0.8,443,TCP,PA,GET,/x?q=1+union+select+1,10",
        ])
        self.assertEqual(lineas_de(payload_analyzer.analizar(validos, CFG), "PAT-01"), [2, 3])
        cfg = copy.deepcopy(CFG)
        cfg["listas"]["firmas_carga"] = ["UNION SELECT"]
        self.assertEqual(lineas_de(payload_analyzer.analizar(validos, cfg), "PAT-01"), [3])

    def test_cp29_login_por_origen_y_destino_y_con_parametros(self):
        repartidos = [f"2026-11-20 10:00:{i:02d},10.0.0.5,10.0.0.{8 + i % 2},443,TCP,PA,POST,/login,10"
                      for i in range(5)]
        hallazgos = network_analyzer.analizar(self.validos_de_texto(repartidos), CFG)
        self.assertEqual(lineas_de(hallazgos, "RED-06"), [])
        con_parametros = [f"2026-11-20 10:00:{i:02d},10.0.0.5,10.0.0.8,443,TCP,PA,POST,/login?next=/,10"
                          for i in range(5)]
        hallazgos = network_analyzer.analizar(self.validos_de_texto(con_parametros), CFG)
        self.assertEqual(len([h for h in hallazgos if h["regla"] == "RED-06"]), 1)

    def test_cp30_artefacto_faltante_o_ruta_peligrosa(self):
        carpeta = self.dir / "artefactos"
        carpeta.mkdir()
        (carpeta / "cron.txt").write_text("*/5 * * * * /tmp/x.sh\n", encoding="utf-8")
        (carpeta / "inventario.csv").write_text(
            "archivo,tipo,equipo\nno_esta.txt,crontab,10.0.0.8\n../../etc/hosts,crontab,10.0.0.8\n"
            "cron.txt,crontab,10.0.0.8\n", encoding="utf-8")
        errores = []
        hallazgos, revisados = hardening_audit.auditar_artefactos(CFG, carpeta, errores)
        self.assertEqual(revisados, 1)               # solo cron.txt
        self.assertEqual(len(errores), 2)            # el faltante y el de ../
        self.assertEqual([h["regla"] for h in hallazgos], ["PER-02"])

    def test_cp31_contrasenas_con_archivos_raros_o_faltantes(self):
        carpeta = self.dir / "pwd"
        carpeta.mkdir()
        original = RAIZ / "data" / "contrasenas"
        for nombre in ("contrasenas_sinteticas.csv", "diccionario_comun.txt"):
            (carpeta / nombre).write_text((original / nombre).read_text(encoding="utf-8"), encoding="utf-8")
        hashes = (original / "hashes_laboratorio.txt").read_text(encoding="utf-8")
        (carpeta / "hashes_laboratorio.txt").write_text(
            "# hashes sinteticos\n" + hashes.upper() + "linea_sin_formato\n", encoding="utf-8")
        errores = []
        hallazgos = password_audit.auditar(CFG, carpeta, errores)
        self.assertEqual(len([h for h in hallazgos if h["regla"] == "PWD-06"]), 2)
        self.assertEqual(len(errores), 1)            # solo la linea sin formato
        self.assertTrue(all(h["lineas"] for h in hallazgos))   # todos indican su linea
        (carpeta / "diccionario_comun.txt").unlink()
        errores = []
        password_audit.auditar(CFG, carpeta, errores)
        self.assertTrue(any("diccionario_comun.txt" in e for e in errores))

    def test_cp32_configuracion_incompleta_se_rechaza_al_inicio(self):
        with open(RAIZ / "config" / "reglas.json", encoding="utf-8") as archivo:
            original = json.load(archivo)
        for campo in ("activa", "peso", "recomendacion"):
            cfg = copy.deepcopy(original)
            del cfg["reglas"]["RED-02"][campo]
            ruta = self.dir / f"sin_{campo}.json"
            ruta.write_text(json.dumps(cfg), encoding="utf-8")
            with self.subTest(campo=campo), self.assertRaises(configuracion.ErrorConfiguracion):
                configuracion.cargar(ruta)
        (self.dir / "carpeta.json").mkdir()
        with self.assertRaises(configuracion.ErrorConfiguracion):
            configuracion.cargar(self.dir / "carpeta.json")

    @unittest.skipUnless(os.name == "posix", "los permisos 600/700 solo aplican en macOS y Linux")
    def test_cp33_permisos_de_clave_y_linea_base(self):
        base, clave = self.dir / "base.txt", self.dir / "claves" / "clave.key"
        evidencia = self.escribir("evidencia.txt", "evento\n")
        integrity.verificar(evidencia, CFG, base, clave)
        self.assertEqual(stat.S_IMODE(clave.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(clave.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(base.stat().st_mode), 0o600)

    def test_cp34_reporte_usa_la_configuracion_y_no_mezcla_lineas(self):
        validos = validos_de(TRAFICO)
        artefactos, _ = hardening_audit.auditar_artefactos(CFG)
        niveles = risk_engine.clasificar_eventos(validos, artefactos)
        self.assertTrue(all(n == "informativo" for n in niveles.values()))  # lineas de otro archivo
        cfg = copy.deepcopy(CFG)
        cfg["riesgo"]["factor_reglas_distintas"] = 0.5
        cfg["rutas"]["salida"] = self.dir / "salida"
        hallazgos = risk_engine.numerar(artefactos)
        ruta_txt = reporting.guardar(cfg, "prueba", "x", hallazgos, risk_engine.puntuar(hallazgos, cfg),
                                     {}, errores=["Linea 9: error de prueba"])[0]
        texto = ruta_txt.read_text(encoding="utf-8")
        self.assertIn("(1 + 0.5 x", texto)
        self.assertIn("Linea 9: error de prueba", texto)
        self.assertIn("crontab_root.txt, lineas", texto)

    def test_cp35_fin_de_entrada_en_el_menu_sin_traceback(self):
        resultado = subprocess.run([sys.executable, str(RAIZ / "main.py")], input="", capture_output=True,
                                   text=True, cwd=RAIZ, timeout=30)
        self.assertNotIn("Traceback", resultado.stdout + resultado.stderr)
        self.assertIn("programa cerrado", resultado.stdout)

    # ================= Proyecto final (Avance 3) =================

    def config_con(self, cambio):
        """Escribe una copia de config/reglas.json con un cambio y devuelve su ruta.
        'cambio' es una funcion que recibe el diccionario y lo modifica."""
        with open(RAIZ / "config" / "reglas.json", encoding="utf-8") as archivo:
            cfg = json.load(archivo)
        cambio(cfg)
        ruta = self.dir / "config_prueba.json"
        ruta.write_text(json.dumps(cfg), encoding="utf-8")
        return ruta

    def rechaza(self, seccion, clave, valor, subclave=None):
        """Comprueba que un valor numerico malo detiene el programa al cargar la configuracion."""
        def cambiar(cfg):
            destino = cfg[seccion][clave] if subclave else cfg[seccion]
            destino[subclave or clave] = valor
        ruta = self.config_con(cambiar)
        with self.assertRaises(configuracion.ErrorConfiguracion) as contexto:
            configuracion.cargar(ruta)
        return str(contexto.exception)

    # ---------- Validacion de tipos y rangos (retroalimentacion del Avance 2) ----------

    def test_cp38_pesos_de_regla_negativos_cero_o_de_otro_tipo(self):
        for valor in (-2, 0, 11, "2", 2.5, True, None, [2]):
            with self.subTest(valor=valor):
                mensaje = self.rechaza("reglas", "RED-01", valor, subclave="peso")
                self.assertIn("RED-01.peso", mensaje)

    def test_cp39_pesos_de_nivel_tipo_rango_y_orden(self):
        for valor in (-1, 0, "10", 10.5, False):
            with self.subTest(valor=valor):
                self.rechaza("riesgo", "pesos_nivel", valor, subclave="critico")
        # un sospechoso que pesa mas que un critico daria un indice incoherente
        mensaje = self.rechaza("riesgo", "pesos_nivel", 20, subclave="sospechoso")
        self.assertIn("informativo < sospechoso < critico", mensaje)

    def test_cp40_puntaje_de_referencia_y_factor(self):
        for valor in (0, -600, "600", 600.5, None):
            with self.subTest(puntaje=valor):
                self.rechaza("riesgo", "puntaje_referencia", valor)
        for valor in (-0.25, 1.5, "0.25", True):
            with self.subTest(factor=valor):
                self.rechaza("riesgo", "factor_reglas_distintas", valor)
        # NaN e Infinity son JSON valido para Python, pero no son un factor util
        ruta = self.dir / "nan.json"
        texto = (RAIZ / "config" / "reglas.json").read_text(encoding="utf-8")
        ruta.write_text(texto.replace('"factor_reglas_distintas": 0.25', '"factor_reglas_distintas": NaN'),
                        encoding="utf-8")
        with self.assertRaises(configuracion.ErrorConfiguracion):
            configuracion.cargar(ruta)

    def test_cp41_niveles_globales_fuera_de_0_a_100(self):
        for valor in (-5, 101, "50", 50.5):
            with self.subTest(valor=valor):
                self.rechaza("riesgo", "niveles_globales", valor, subclave="ALTO")
        mensaje = self.rechaza("riesgo", "niveles_globales", 10, subclave="BAJO")  # ninguno empieza en 0
        self.assertIn("empezar en 0", mensaje)

    def test_cp42_umbrales_negativos_o_de_tipo_inesperado(self):
        casos = {
            "ventana_escaneo_s": (-60, 0, "60", 60.5),
            "puertos_escaneo": (1, -5, "5", 5.0),
            "bytes_exfiltracion": (-1, 0, "1000000"),
            "intentos_login": (0, 1, None),
            "longitud_clave": (0, -12, 12.5),
            "tipos_clave": (0, 5, "3"),
            "capas_codificacion": (1, 0, 11),
            "longitud_minima_base64": (4, -16, "16"),
        }
        for clave, valores in casos.items():
            for valor in valores:
                with self.subTest(clave=clave, valor=valor):
                    mensaje = self.rechaza("umbrales", clave, valor)
                    self.assertIn(clave, mensaje)
        for red in ("10.0.0.0/33", "no es una red", 10):
            with self.subTest(red=red):
                self.rechaza("umbrales", "red_esperada", red)

    def test_cp43_puertos_de_las_listas(self):
        self.rechaza("listas", "puertos_http", [80, 70000])
        self.rechaza("listas", "puertos_http", [80, "8080"])
        self.rechaza("listas", "puertos_inseguros", {"veintiuno": "FTP"})
        self.rechaza("listas", "puertos_inseguros", {"0": "nada"})

    def test_cp44_configuracion_valida_recalcula_el_indice_sin_cambiar_codigo(self):
        def cambiar(cfg):
            cfg["riesgo"]["pesos_nivel"]["critico"] = 20
            cfg["riesgo"]["puntaje_referencia"] = 300
            cfg["riesgo"]["factor_reglas_distintas"] = 0
        cfg = configuracion.cargar(self.config_con(cambiar))
        hallazgos = []
        risk_engine.agregar(hallazgos, cfg, "RED-04", "a", ip="10.0.0.1")   # 20 x 2 = 40
        risk_engine.agregar(hallazgos, cfg, "RED-01", "b", ip="10.0.0.1")   # 4 x 2 = 8
        puntuacion = risk_engine.puntuar(hallazgos, cfg)
        self.assertEqual(puntuacion["total"], 48)
        self.assertEqual(puntuacion["indice"], 16)                          # round(48 / 300 x 100)
        self.assertEqual(puntuacion["por_ip"]["10.0.0.1"]["prioridad"], 48)  # factor 0: sin bono

    # ---------- Evasion ----------

    def test_cp45_evasion_en_el_dataset(self):
        hallazgos = evasion_detector.analizar(validos_de(TRAFICO), CFG)
        self.assertEqual(lineas_de(hallazgos, "EVA-01"), [71])
        self.assertEqual(lineas_de(hallazgos, "EVA-02"), [72, 73, 74])
        self.assertEqual(lineas_de(hallazgos, "EVA-03"), [75])
        # lineas 76 y 77: Base64 legitimo y busqueda normal, sin hallazgos
        self.assertFalse({76, 77} & {n for h in hallazgos for n in h["lineas"]})

    def test_cp46_variantes_de_ofuscacion(self):
        ruta = self.escribir("evasion.csv", ENCABEZADO + "\n"
                             "2026-11-20 10:00:00,10.0.0.9,10.0.0.8,443,TCP,PA,GET,/a?x=&#60;script&#62;,10\n"
                             "2026-11-20 10:00:01,10.0.0.9,10.0.0.8,443,TCP,PA,GET,/a?x=\\x3cscript,10\n"
                             "2026-11-20 10:00:02,10.0.0.9,10.0.0.8,443,TCP,PA,GET,/a?id=1 UNION%09%09SELECT 1,10\n"
                             "2026-11-20 10:00:03,10.0.0.9,10.0.0.8,443,TCP,PA,GET,/a?d=PHNjcmlwdD5hbGVydCgxKQ,10\n"
                             "2026-11-20 10:00:04,10.0.0.9,10.0.0.8,443,TCP,PA,GET,/a?x=%3Cscript%3E,10\n")
        hallazgos = evasion_detector.analizar(validos_de(ruta), CFG)
        self.assertEqual(lineas_de(hallazgos, "EVA-02"), [2, 3, 4])
        self.assertEqual(lineas_de(hallazgos, "EVA-01"), [5])     # Base64 sin el relleno '='
        self.assertNotIn(6, lineas_de(hallazgos, "EVA-02"))       # una sola capa: es trabajo de PAT-01

    # ---------- Privilegios ----------

    def test_cp47_auditoria_de_privilegios(self):
        errores = []
        hallazgos = privilege_audit.auditar(CFG, errores=errores)
        rutas = lambda regla: sorted(h["evidencia"].split(" ")[0] for h in hallazgos if h["regla"] == regla)
        self.assertEqual(rutas("PRI-01"), ["/opt/respaldo/respaldo.sh", "/usr/bin/find", "/usr/local/bin/monitor"])
        self.assertEqual(rutas("PRI-02"), ["/etc/cron.d/limpieza", "/opt/app/config.ini"])
        self.assertEqual(rutas("PRI-03"), ["/etc/shadow", "/home/dev/.ssh/id_ed25519"])
        self.assertEqual(lineas_de(hallazgos, "PRI-04"), [7, 8])
        self.assertEqual(len(errores), 2)                         # modo 9755 y fila con 3 columnas
        self.assertFalse(any("/usr/bin/passwd" in h["evidencia"] or "/tmp/" in h["evidencia"]
                             for h in hallazgos))                 # permitido y carpeta temporal

    def test_cp48_privilegios_con_archivos_faltantes(self):
        errores = []
        hallazgos = privilege_audit.auditar(CFG, carpeta=self.dir, errores=errores)
        self.assertEqual(hallazgos, [])
        self.assertEqual(len(errores), 2)                         # permisos.csv y sudoers faltan
        self.assertIsNone(privilege_audit.leer_modo("47555"))     # mayor que 7777
        self.assertIsNone(privilege_audit.leer_modo("-755"))
        self.assertEqual(privilege_audit.leer_modo("4755"), 0o4755)

    # ---------- Cifrado del reporte ----------

    def test_cp49_cifrar_y_descifrar_el_reporte(self):
        reporte = self.escribir("reporte_final.txt", "Hallazgo H-001 critico\n")
        clave = self.dir / "claves" / "reporte.key"
        cifrado = crypto_service.cifrar_archivo(reporte, clave)
        self.assertNotIn(b"H-001", cifrado.read_bytes())           # el texto ya no se lee
        descifrado = crypto_service.descifrar_archivo(cifrado, clave)
        self.assertEqual(descifrado.name, "reporte_final_descifrado.txt")
        self.assertEqual(descifrado.read_bytes(), reporte.read_bytes())
        # el mismo reporte cifrado dos veces da resultados distintos (nonce nuevo cada vez)
        primero = cifrado.read_bytes()
        segundo = crypto_service.cifrar_archivo(reporte, clave).read_bytes()
        self.assertNotEqual(primero, segundo)

    def test_cp50_reporte_cifrado_alterado_o_clave_incorrecta(self):
        reporte = self.escribir("reporte_final.txt", "Hallazgo H-001 critico\n")
        clave = self.dir / "reporte.key"
        cifrado = crypto_service.cifrar_archivo(reporte, clave)
        datos = bytearray(cifrado.read_bytes())
        datos[-1] ^= 1                                             # se cambia un solo bit
        cifrado.write_bytes(bytes(datos))
        with self.assertRaises(crypto_service.ErrorCifrado):
            crypto_service.descifrar_archivo(cifrado, clave)
        otra = self.dir / "otra.key"
        crypto_service.cargar_clave(otra, crear=True)
        cifrado = crypto_service.cifrar_archivo(reporte, clave)
        with self.assertRaises(crypto_service.ErrorCifrado):
            crypto_service.descifrar_archivo(cifrado, otra)
        no_es = self.escribir("no_es.cifrado", b"texto cualquiera")
        with self.assertRaises(crypto_service.ErrorCifrado):
            crypto_service.descifrar_archivo(no_es, clave)

    def test_cp51_sin_clave_no_se_descifra_ni_se_crea_otra(self):
        reporte = self.escribir("reporte_final.txt", "contenido\n")
        clave = self.dir / "reporte.key"
        cifrado = crypto_service.cifrar_archivo(reporte, clave)
        clave.unlink()
        with self.assertRaises(crypto_service.ErrorCifrado):
            crypto_service.descifrar_archivo(cifrado, clave)
        self.assertFalse(clave.exists())
        clave.write_text("abcd", encoding="utf-8")                # clave de 2 bytes
        with self.assertRaises(crypto_service.ErrorCifrado):
            crypto_service.descifrar_archivo(cifrado, clave)
        if os.name == "posix":
            nueva = self.dir / "k" / "nueva.key"
            cifrado = crypto_service.cifrar_archivo(reporte, nueva)
            self.assertEqual(stat.S_IMODE(nueva.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(cifrado.stat().st_mode), 0o600)

    # ---------- Flujo completo ----------

    def test_cp52_flujo_completo_con_reporte_cifrado(self):
        cfg = copy.deepcopy(CFG)
        cfg["rutas"]["salida"] = self.dir / "salida"
        cfg["rutas"]["linea_base"] = self.dir / "base.txt"
        cfg["rutas"]["clave_hmac"] = self.dir / "hmac.key"
        cfg["rutas"]["clave_cifrado"] = self.dir / "reporte.key"
        import contextlib
        import io
        import main
        with contextlib.redirect_stdout(io.StringIO()):   # no ensuciar la salida de las pruebas
            main.analisis_completo(cfg, TRAFICO)
        datos = json.loads((cfg["rutas"]["salida"] / "reporte_consolidado_trafico_laboratorio.json")
                           .read_text(encoding="utf-8"))
        fuentes = {h["fuente"] for h in datos["hallazgos"]}
        self.assertTrue({"red", "patrones", "evasion", "artefactos", "persistencia",
                         "contrasenas", "privilegios"} <= fuentes)
        for h in datos["hallazgos"]:
            for campo in ("regla", "nivel", "evidencia", "recomendacion"):
                self.assertTrue(h[campo])
        self.assertTrue(datos["fecha"])
        cifrado = cfg["rutas"]["salida"] / "reporte_consolidado_trafico_laboratorio.txt.cifrado"
        self.assertTrue(cifrado.exists())
        texto = crypto_service.descifrar_archivo(cifrado, cfg["rutas"]["clave_cifrado"]).read_text(encoding="utf-8")
        self.assertIn("RESUMEN EJECUTIVO", texto)


if __name__ == "__main__":
    unittest.main(verbosity=2)
