"""INT-01 e INT-02: integridad de la evidencia con linea base firmada (HMAC-SHA256).

La clave HMAC se guarda fuera del repositorio (~/.cyberguard) con permisos 600 y la
carpeta con permisos 700. La linea base tambien queda con permisos 600.
Las dos rutas salen de config/reglas.json (rutas.linea_base y rutas.clave_hmac).
"""
import hashlib
import hmac
import os
import secrets
from datetime import datetime
from pathlib import Path

import risk_engine

SOLO_DUENO = 0o600          # lectura y escritura solo para el usuario
CARPETA_SOLO_DUENO = 0o700


class ErrorLineaBase(Exception):
    pass


def sha256_archivo(ruta):
    sha = hashlib.sha256()
    with open(ruta, "rb") as archivo:
        for bloque in iter(lambda: archivo.read(65536), b""):
            sha.update(bloque)
    return sha.hexdigest()


def cargar_clave(ruta_clave, crear):
    """Lee la clave. Si no existe y crear=True, la genera. Si crear=False, devuelve None."""
    if ruta_clave.exists():
        try:
            return bytes.fromhex(ruta_clave.read_text(encoding="utf-8").strip())
        except (ValueError, UnicodeDecodeError):
            raise ErrorLineaBase("la clave HMAC esta danada")
        except OSError as error:
            raise ErrorLineaBase(f"no se pudo leer la clave HMAC: {error}")
    if not crear:
        return None
    try:
        ruta_clave.parent.mkdir(parents=True, exist_ok=True, mode=CARPETA_SOLO_DUENO)
        os.chmod(ruta_clave.parent, CARPETA_SOLO_DUENO)
        clave = secrets.token_bytes(32)
        # os.open con modo 600 crea el archivo YA protegido (no queda legible ni un instante)
        descriptor = os.open(ruta_clave, os.O_WRONLY | os.O_CREAT | os.O_EXCL, SOLO_DUENO)
        with os.fdopen(descriptor, "w", encoding="utf-8") as archivo:
            archivo.write(clave.hex())
    except OSError as error:
        raise ErrorLineaBase(f"no se pudo crear la clave HMAC: {error}")
    return clave


def leer_base(ruta_base, clave):
    """Devuelve {ruta: (hash, fecha)}. Lanza ErrorLineaBase si la base no es confiable."""
    if not ruta_base.exists():
        return {}
    try:
        texto = ruta_base.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        raise ErrorLineaBase("la linea base no se puede leer")

    pos = texto.rfind("FIRMA|")
    if pos < 0 or (pos > 0 and texto[pos - 1] != "\n"):
        raise ErrorLineaBase("la linea base no tiene firma")
    cuerpo = texto[:pos]
    firma = texto[pos + len("FIRMA|"):].strip()
    esperada = hmac.new(clave, cuerpo.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(firma, esperada):
        raise ErrorLineaBase("la firma no coincide: la linea base fue alterada")

    filas = {}
    for linea in cuerpo.splitlines():
        partes = linea.split("|")
        if len(partes) != 3:
            raise ErrorLineaBase("hay una fila con formato incorrecto")
        filas[partes[0]] = (partes[1], partes[2])
    return filas


def escribir_base(ruta_base, clave, filas):
    cuerpo = "".join(f"{ruta}|{digest}|{fecha}\n" for ruta, (digest, fecha) in filas.items())
    firma = hmac.new(clave, cuerpo.encode("utf-8"), hashlib.sha256).hexdigest()
    try:
        ruta_base.parent.mkdir(parents=True, exist_ok=True)
        temporal = ruta_base.with_name(ruta_base.name + ".tmp")
        temporal.write_text(cuerpo + f"FIRMA|{firma}\n", encoding="utf-8")
        os.chmod(temporal, SOLO_DUENO)
        os.replace(temporal, ruta_base)  # el reemplazo es atomico: no deja la base a medias
    except OSError as error:
        raise ErrorLineaBase(f"no se pudo guardar la linea base: {error}")


def verificar(ruta_archivo, cfg, ruta_base=None, ruta_clave=None):
    """Devuelve {'estado', 'detalle', 'hallazgos'}.

    Estados: REFERENCIA_NUEVA, OK, MODIFICADO, ERROR_LINEA_BASE, ERROR_ARCHIVO.
    ruta_base y ruta_clave solo se pasan en las pruebas; normalmente salen de la configuracion.
    """
    ruta_base = Path(ruta_base or cfg["rutas"]["linea_base"])
    ruta_clave = Path(ruta_clave or cfg["rutas"]["clave_hmac"])
    ruta = str(Path(ruta_archivo).resolve())
    # el formato de cada fila es ruta|hash|fecha: una ruta con | romperia la linea base
    if "|" in ruta or "\n" in ruta:
        return {"estado": "ERROR_ARCHIVO", "detalle": "la ruta del archivo no puede tener | ni saltos de linea",
                "hallazgos": []}
    hallazgos = []
    try:
        actual = sha256_archivo(ruta)
    except OSError as error:
        return {"estado": "ERROR_ARCHIVO", "detalle": str(error), "hallazgos": hallazgos}

    try:
        clave = cargar_clave(ruta_clave, crear=not ruta_base.exists())
        if clave is None:
            raise ErrorLineaBase("no existe la clave HMAC")
        filas = leer_base(ruta_base, clave)
        if ruta not in filas:
            filas[ruta] = (actual, datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
            escribir_base(ruta_base, clave, filas)
            return {"estado": "REFERENCIA_NUEVA", "detalle": actual, "hallazgos": hallazgos}
    except ErrorLineaBase as error:
        risk_engine.agregar(hallazgos, cfg, "INT-02", f"Linea base no valida: {error}")
        return {"estado": "ERROR_LINEA_BASE", "detalle": str(error), "hallazgos": hallazgos}

    esperado = filas[ruta][0]
    if esperado == actual:
        return {"estado": "OK", "detalle": actual, "hallazgos": hallazgos}

    texto = f"{Path(ruta).name} fue modificado. Esperado {esperado}, actual {actual}"
    risk_engine.agregar(hallazgos, cfg, "INT-01", texto)
    return {"estado": "MODIFICADO", "detalle": texto, "hallazgos": hallazgos}
