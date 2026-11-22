"""PWD-01 a PWD-06: auditoria de contrasenas sinteticas. Nunca muestra la contrasena.

Archivos (en data/contrasenas/):
  contrasenas_sinteticas.csv  usuario,sistema,contrasena (se lee con csv.DictReader)
  diccionario_comun.txt       una contrasena comun por linea (# = comentario)
  hashes_laboratorio.txt      usuario|hash SHA-256 en hexadecimal (# = comentario)

Cada hallazgo indica el archivo y la linea donde esta la cuenta, para poder rastrearlo.
Si un archivo falta o una linea tiene formato incorrecto, se anota en 'errores'
y se sigue con lo demas: el analisis completo no se detiene.
"""
import csv
import hashlib
from pathlib import Path

import risk_engine

ARCHIVO_CUENTAS = "contrasenas_sinteticas.csv"
ARCHIVO_DICCIONARIO = "diccionario_comun.txt"
ARCHIVO_HASHES = "hashes_laboratorio.txt"
HEXADECIMAL = "0123456789abcdef"


def _sha256(texto):
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()


def _tipos(clave):
    """Cuantos tipos de caracteres usa: minusculas, mayusculas, numeros y simbolos (0 a 4)."""
    return sum([
        any(c.islower() for c in clave),
        any(c.isupper() for c in clave),
        any(c.isdigit() for c in clave),
        any(not c.isalnum() for c in clave),
    ])


def _anotar(errores, mensaje):
    if errores is not None:
        errores.append(mensaje)


def _leer_lineas(ruta, errores):
    """Devuelve [(numero, texto)] sin lineas vacias ni comentarios. [] si no se puede leer."""
    try:
        texto = ruta.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as error:
        _anotar(errores, f"No se pudo leer {ruta.name}: {error}")
        return []
    return [(numero, linea.strip()) for numero, linea in enumerate(texto.splitlines(), start=1)
            if linea.strip() and not linea.lstrip().startswith("#")]


def _leer_cuentas(ruta, errores):
    """Lee el CSV de cuentas. Devuelve una lista de filas con su numero de linea."""
    cuentas = []
    try:
        with open(ruta, newline="", encoding="utf-8-sig") as archivo:
            lector = csv.DictReader(archivo)
            for fila in lector:
                # DictReader pone None si faltan columnas
                if fila.get("usuario") is None or fila.get("contrasena") is None or fila.get("sistema") is None:
                    _anotar(errores, f"{ruta.name} linea {lector.line_num}: cantidad de campos incorrecta")
                    continue
                fila["linea"] = lector.line_num
                cuentas.append(fila)
    except (OSError, UnicodeDecodeError, csv.Error) as error:
        _anotar(errores, f"No se pudo leer {ruta.name}: {error}")
    return cuentas


def auditar(cfg, carpeta=None, errores=None):
    carpeta = Path(carpeta or cfg["rutas"]["contrasenas"])
    umbrales = cfg["umbrales"]
    hallazgos = []

    cuentas = _leer_cuentas(carpeta / ARCHIVO_CUENTAS, errores)
    diccionario = {texto.lower() for _, texto in _leer_lineas(carpeta / ARCHIVO_DICCIONARIO, errores)}

    grupos = {}
    for cuenta in cuentas:
        nombre = f"{cuenta['usuario']} ({cuenta['sistema']})"
        clave = cuenta["contrasena"]
        # datos de rastreo: archivo y linea, nunca la contrasena
        rastreo = {"lineas": [cuenta["linea"]],
                   "originales": [f"{ARCHIVO_CUENTAS} linea {cuenta['linea']}: "
                                  f"{cuenta['usuario']},{cuenta['sistema']},[contrasena oculta]"],
                   "extra": {"archivo": ARCHIVO_CUENTAS}}

        if len(clave) < umbrales["longitud_clave"]:
            texto = f"{nombre}: tiene {len(clave)} caracteres (minimo {umbrales['longitud_clave']})"
            risk_engine.agregar(hallazgos, cfg, "PWD-01", texto, **rastreo)
        if _tipos(clave) < umbrales["tipos_clave"]:
            texto = f"{nombre}: usa {_tipos(clave)} tipos de caracteres (minimo {umbrales['tipos_clave']})"
            risk_engine.agregar(hallazgos, cfg, "PWD-02", texto, **rastreo)

        letras = "".join(ch for ch in clave.lower() if ch.isalpha())
        if clave.lower() in diccionario or letras in diccionario:
            risk_engine.agregar(hallazgos, cfg, "PWD-03",
                                f"{nombre}: es una palabra comun o variante de una del diccionario", **rastreo)

        # parte del usuario antes del punto ("diego.lab" -> "diego"); minimo 3 letras
        # para no marcar coincidencias por casualidad con nombres muy cortos
        usuario = cuenta["usuario"].split(".")[0].lower()
        if len(usuario) >= 3 and usuario in clave.lower():
            risk_engine.agregar(hallazgos, cfg, "PWD-05",
                                f"{nombre}: la contrasena contiene el nombre de usuario", **rastreo)

        grupos.setdefault(_sha256(clave), []).append((nombre, rastreo))

    # PWD-04: la reutilizacion se compara por hash, no por el texto de la contrasena
    for iguales in grupos.values():
        if len(iguales) > 1:
            for nombre, rastreo in iguales:
                texto = f"{nombre}: la misma contrasena aparece en {len(iguales)} cuentas"
                risk_engine.agregar(hallazgos, cfg, "PWD-04", texto, **rastreo)

    # PWD-06: comparacion controlada de los hashes del laboratorio contra el diccionario
    digests = {_sha256(p) for p in diccionario}
    for numero, linea in _leer_lineas(carpeta / ARCHIVO_HASHES, errores):
        partes = linea.split("|")
        digest = partes[1].strip().lower() if len(partes) == 2 else ""
        if len(digest) != 64 or any(c not in HEXADECIMAL for c in digest):
            _anotar(errores, f"{ARCHIVO_HASHES} linea {numero}: formato incorrecto (se esperaba usuario|hash)")
            continue
        usuario = partes[0].strip()
        if digest in digests:
            texto = f"{usuario}: el hash coincide con una palabra del diccionario"
            risk_engine.agregar(hallazgos, cfg, "PWD-06", texto, lineas=[numero],
                                originales=[f"{ARCHIVO_HASHES} linea {numero}: {usuario}|{digest[:12]}..."],
                                extra={"archivo": ARCHIVO_HASHES})

    return hallazgos
