"""Lee config/reglas.json y revisa que tenga todo lo necesario.

Que revisa este modulo:
  1. Que existan todas las secciones, claves y reglas.
  2. Que cada valor numerico tenga el TIPO correcto (numero entero, numero decimal, etc.).
  3. Que cada valor numerico este dentro de un RANGO razonable (por ejemplo, un peso no
     puede ser negativo y un factor no puede ser mayor que 1).
  4. Que las listas tengan el tipo correcto (por ejemplo, puertos entre 1 y 65535).

Si algo esta mal, lanza ErrorConfiguracion con un mensaje claro que dice que parametro
fallo, que valor tenia y que valores se permiten. Asi el programa se detiene al inicio en
vez de calcular un indice de riesgo incoherente o fallar a la mitad de un analisis.

Nota para principiantes: en Python, True y False tambien cuentan como numeros (True vale 1).
Por eso se rechazan a proposito: un peso escrito como true en el JSON es un error, no un 1.
"""
import ipaddress
import json
import math
from pathlib import Path

RAIZ = Path(__file__).resolve().parent
RUTA_CONFIG = RAIZ / "config" / "reglas.json"
SECCIONES = ["rutas", "riesgo", "umbrales", "listas", "reglas"]
NIVELES = ["informativo", "sospechoso", "critico"]
REGLAS = [
    "RED-01", "RED-02", "RED-03", "RED-04", "RED-05", "RED-06", "RED-07",
    "PER-01", "PER-02", "PER-03", "PER-04", "PAT-01",
    "PWD-01", "PWD-02", "PWD-03", "PWD-04", "PWD-05", "PWD-06",
    "INT-01", "INT-02",
    "EVA-01", "EVA-02", "EVA-03",
    "PRI-01", "PRI-02", "PRI-03", "PRI-04",
]
# campos que cada regla tiene que tener
CAMPOS_REGLA = ["nombre", "fuente", "nivel", "peso", "recomendacion", "activa"]
# claves obligatorias de cada seccion (las usan los modulos de analisis)
CLAVES = {
    "rutas": ["salida", "artefactos", "contrasenas", "privilegios", "linea_base", "clave_hmac",
              "clave_cifrado"],
    "riesgo": ["pesos_nivel", "puntaje_referencia", "factor_reglas_distintas", "niveles_globales"],
    "umbrales": ["ventana_escaneo_s", "puertos_escaneo", "bytes_exfiltracion", "ventana_login_s",
                 "intentos_login", "red_esperada", "longitud_clave", "tipos_clave",
                 "capas_codificacion", "longitud_minima_base64"],
    "listas": ["puertos_inseguros", "puertos_http", "metodos_inseguros", "rutas_login",
               "rutas_persistencia", "firmas_carga", "patrones_artefacto", "llaves_conocidas",
               "binarios_suid_permitidos", "archivos_sensibles", "carpetas_temporales"],
}

# Tipo y rango permitido de cada umbral numerico: (tipo, minimo, maximo).
# "entero" solo acepta numeros sin decimales; "numero" acepta enteros y decimales.
RANGOS_UMBRALES = {
    "ventana_escaneo_s": ("entero", 1, 86400),        # de 1 segundo a 1 dia
    "puertos_escaneo": ("entero", 2, 65535),          # con 1 puerto no hay escaneo
    "bytes_exfiltracion": ("entero", 1, 10**12),      # hasta 1 TB
    "ventana_login_s": ("entero", 1, 86400),
    "intentos_login": ("entero", 2, 1000),            # 1 intento no es "repetido"
    "longitud_clave": ("entero", 1, 128),
    "tipos_clave": ("entero", 1, 4),                  # solo hay 4 tipos de caracteres
    "capas_codificacion": ("entero", 2, 10),          # 1 capa es normal en una URL
    "longitud_minima_base64": ("entero", 8, 4096),
}
RANGO_PESO_NIVEL = ("entero", 1, 100)
RANGO_PESO_REGLA = ("entero", 1, 10)
RANGO_PUNTAJE_REFERENCIA = ("entero", 1, 100000)
RANGO_FACTOR = ("numero", 0, 1)                      # 0 apaga el bono; 1 lo duplica por regla
RANGO_NIVEL_GLOBAL = ("entero", 0, 100)              # el indice va de 0 a 100
RANGO_PUERTO = ("entero", 1, 65535)


class ErrorConfiguracion(Exception):
    pass


def revisar_numero(valor, nombre, rango):
    """Revisa el tipo y el rango de un valor numerico. Lanza ErrorConfiguracion si falla.

    rango es una tupla (tipo, minimo, maximo). Ejemplo: ("entero", 1, 10).
    """
    tipo, minimo, maximo = rango
    # bool se revisa primero porque True y False tambien son int en Python
    if isinstance(valor, bool) or not isinstance(valor, (int, float)):
        raise ErrorConfiguracion(
            f"'{nombre}' tiene que ser un numero y se recibio {type(valor).__name__}: {valor!r}")
    # json.load acepta NaN e Infinity; no tienen sentido como umbral o peso
    if not math.isfinite(valor):
        raise ErrorConfiguracion(f"'{nombre}' no puede ser NaN ni infinito")
    if tipo == "entero" and not isinstance(valor, int):
        raise ErrorConfiguracion(f"'{nombre}' tiene que ser un numero entero y se recibio {valor}")
    if valor < minimo or valor > maximo:
        raise ErrorConfiguracion(
            f"'{nombre}' esta fuera de rango: {valor} (se permite de {minimo} a {maximo})")


def revisar_lista_de_texto(valor, nombre):
    """Una lista no vacia en la que cada elemento es un texto no vacio."""
    if not isinstance(valor, list) or not valor:
        raise ErrorConfiguracion(f"'{nombre}' tiene que ser una lista con al menos un elemento")
    for elemento in valor:
        if not isinstance(elemento, str) or not elemento.strip():
            raise ErrorConfiguracion(f"'{nombre}' solo puede tener textos no vacios: {elemento!r}")


def revisar_riesgo(riesgo):
    """Pesos, puntaje de referencia, factor y niveles globales: tipo, rango y orden."""
    pesos = riesgo["pesos_nivel"]
    if not isinstance(pesos, dict):
        raise ErrorConfiguracion("'pesos_nivel' tiene que ser un objeto {nivel: peso}")
    for nivel in NIVELES:
        if nivel not in pesos:
            raise ErrorConfiguracion(f"Falta el peso del nivel '{nivel}'")
        revisar_numero(pesos[nivel], f"pesos_nivel.{nivel}", RANGO_PESO_NIVEL)
    # el orden importa: si un sospechoso pesara mas que un critico, el indice seria incoherente
    if not pesos["informativo"] < pesos["sospechoso"] < pesos["critico"]:
        raise ErrorConfiguracion(
            "Los pesos de nivel tienen que cumplir informativo < sospechoso < critico")

    revisar_numero(riesgo["puntaje_referencia"], "puntaje_referencia", RANGO_PUNTAJE_REFERENCIA)
    revisar_numero(riesgo["factor_reglas_distintas"], "factor_reglas_distintas", RANGO_FACTOR)

    niveles = riesgo["niveles_globales"]
    if not isinstance(niveles, dict) or not niveles:
        raise ErrorConfiguracion("'niveles_globales' tiene que ser un objeto {NOMBRE: minimo}")
    for nombre, minimo in niveles.items():
        revisar_numero(minimo, f"niveles_globales.{nombre}", RANGO_NIVEL_GLOBAL)
    # sin un nivel que empiece en 0, un indice bajo no tendria nombre
    if 0 not in niveles.values():
        raise ErrorConfiguracion("Un nivel de 'niveles_globales' tiene que empezar en 0")
    if len(set(niveles.values())) != len(niveles):
        raise ErrorConfiguracion("Dos niveles de 'niveles_globales' no pueden tener el mismo minimo")


def revisar_umbrales(umbrales):
    for clave, rango in RANGOS_UMBRALES.items():
        revisar_numero(umbrales[clave], clave, rango)
    # se exige texto: ipaddress tambien acepta un numero (10 seria la red 0.0.0.10/32)
    try:
        if not isinstance(umbrales["red_esperada"], str):
            raise TypeError
        ipaddress.ip_network(umbrales["red_esperada"])
    except (TypeError, ValueError):
        raise ErrorConfiguracion(f"'red_esperada' no es una red valida: {umbrales['red_esperada']!r}")


def revisar_listas(listas):
    puertos = listas["puertos_inseguros"]
    if not isinstance(puertos, dict) or not puertos:
        raise ErrorConfiguracion("'puertos_inseguros' tiene que ser un objeto {\"puerto\": \"servicio\"}")
    for texto in puertos:
        # en JSON las claves siempre son texto; aqui se revisa que ese texto sea un puerto real
        if not (texto.isascii() and texto.isdigit()):
            raise ErrorConfiguracion(f"'puertos_inseguros' tiene una clave que no es un puerto: {texto!r}")
        revisar_numero(int(texto), f"puertos_inseguros.{texto}", RANGO_PUERTO)

    if not isinstance(listas["puertos_http"], list) or not listas["puertos_http"]:
        raise ErrorConfiguracion("'puertos_http' tiene que ser una lista de puertos")
    for puerto in listas["puertos_http"]:
        revisar_numero(puerto, "puertos_http", RANGO_PUERTO)

    for clave in ["metodos_inseguros", "rutas_login", "firmas_carga", "patrones_artefacto",
                  "llaves_conocidas", "binarios_suid_permitidos", "archivos_sensibles",
                  "carpetas_temporales"]:
        revisar_lista_de_texto(listas[clave], clave)
    if not isinstance(listas["rutas_persistencia"], dict) or not listas["rutas_persistencia"]:
        raise ErrorConfiguracion("'rutas_persistencia' tiene que ser un objeto {palabra: tipo}")


def revisar(cfg):
    """Revisa secciones, claves, reglas, tipos y rangos. Lanza ErrorConfiguracion si algo falla."""
    for seccion in SECCIONES:
        if seccion not in cfg:
            raise ErrorConfiguracion(f"Falta la seccion '{seccion}' en la configuracion")
        if not isinstance(cfg[seccion], dict):
            raise ErrorConfiguracion(f"La seccion '{seccion}' tiene que ser un objeto JSON")
    for seccion, claves in CLAVES.items():
        for clave in claves:
            if clave not in cfg[seccion]:
                raise ErrorConfiguracion(f"Falta '{clave}' en la seccion '{seccion}'")
    for nombre, valor in cfg["rutas"].items():
        if not isinstance(valor, str) or not valor.strip():
            raise ErrorConfiguracion(f"La ruta '{nombre}' tiene que ser un texto no vacio")

    revisar_riesgo(cfg["riesgo"])
    revisar_umbrales(cfg["umbrales"])
    revisar_listas(cfg["listas"])

    for id_regla in REGLAS:
        if id_regla not in cfg["reglas"]:
            raise ErrorConfiguracion(f"Falta la regla {id_regla}")
        regla = cfg["reglas"][id_regla]
        for campo in CAMPOS_REGLA:
            if campo not in regla:
                raise ErrorConfiguracion(f"A la regla {id_regla} le falta el campo '{campo}'")
        if regla["nivel"] not in NIVELES:
            raise ErrorConfiguracion(f"Nivel desconocido en {id_regla}: {regla['nivel']}")
        revisar_numero(regla["peso"], f"{id_regla}.peso", RANGO_PESO_REGLA)
        if not isinstance(regla["activa"], bool):
            raise ErrorConfiguracion(f"El campo 'activa' de {id_regla} tiene que ser true o false")


def cargar(ruta=RUTA_CONFIG):
    try:
        with open(ruta, encoding="utf-8") as archivo:
            cfg = json.load(archivo)
    except FileNotFoundError:
        raise ErrorConfiguracion(f"No existe el archivo de configuracion: {ruta}")
    except json.JSONDecodeError as error:
        raise ErrorConfiguracion(f"El JSON de configuracion esta roto: {error}")
    except (OSError, UnicodeDecodeError) as error:
        raise ErrorConfiguracion(f"No se pudo leer la configuracion: {error}")

    if not isinstance(cfg, dict):
        raise ErrorConfiguracion("La configuracion tiene que ser un objeto JSON")
    revisar(cfg)

    # Las rutas relativas se toman desde la carpeta del proyecto; '~' es la carpeta personal
    cfg["rutas"] = {nombre: RAIZ / Path(valor).expanduser() for nombre, valor in cfg["rutas"].items()}
    return cfg
