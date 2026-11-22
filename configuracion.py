"""Lee config/reglas.json y revisa que tenga todo lo necesario.

Si falta algo, lanza ErrorConfiguracion con un mensaje claro. Asi el programa se detiene
al inicio en vez de fallar a la mitad de un analisis con un KeyError dificil de entender.
"""
import json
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
]
# campos que cada regla tiene que tener
CAMPOS_REGLA = ["nombre", "fuente", "nivel", "peso", "recomendacion", "activa"]
# claves obligatorias de cada seccion (las usan los modulos de analisis)
CLAVES = {
    "rutas": ["salida", "artefactos", "contrasenas", "linea_base", "clave_hmac"],
    "riesgo": ["pesos_nivel", "puntaje_referencia", "factor_reglas_distintas", "niveles_globales"],
    "umbrales": ["ventana_escaneo_s", "puertos_escaneo", "bytes_exfiltracion", "ventana_login_s",
                 "intentos_login", "red_esperada", "longitud_clave", "tipos_clave"],
    "listas": ["puertos_inseguros", "puertos_http", "metodos_inseguros", "rutas_login",
               "rutas_persistencia", "firmas_carga", "patrones_artefacto", "llaves_conocidas"],
}


class ErrorConfiguracion(Exception):
    pass


def revisar(cfg):
    """Revisa secciones, claves y reglas. Lanza ErrorConfiguracion si algo falta o esta mal."""
    for seccion in SECCIONES:
        if seccion not in cfg:
            raise ErrorConfiguracion(f"Falta la seccion '{seccion}' en la configuracion")
    for seccion, claves in CLAVES.items():
        for clave in claves:
            if clave not in cfg[seccion]:
                raise ErrorConfiguracion(f"Falta '{clave}' en la seccion '{seccion}'")
    for nivel in NIVELES:
        if nivel not in cfg["riesgo"]["pesos_nivel"]:
            raise ErrorConfiguracion(f"Falta el peso del nivel '{nivel}'")
    if cfg["riesgo"]["puntaje_referencia"] <= 0:
        raise ErrorConfiguracion("puntaje_referencia tiene que ser mayor que 0")

    for id_regla in REGLAS:
        if id_regla not in cfg["reglas"]:
            raise ErrorConfiguracion(f"Falta la regla {id_regla}")
        regla = cfg["reglas"][id_regla]
        for campo in CAMPOS_REGLA:
            if campo not in regla:
                raise ErrorConfiguracion(f"A la regla {id_regla} le falta el campo '{campo}'")
        if regla["nivel"] not in NIVELES:
            raise ErrorConfiguracion(f"Nivel desconocido en {id_regla}: {regla['nivel']}")
        if not isinstance(regla["peso"], (int, float)) or isinstance(regla["peso"], bool):
            raise ErrorConfiguracion(f"El peso de {id_regla} tiene que ser un numero")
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
