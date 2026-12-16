"""Cifrado y descifrado del reporte final con AES-256-GCM.

Por que AES-256-GCM:
  - AES con clave de 256 bits es el estandar actual de cifrado simetrico (NIST FIPS 197).
  - El modo GCM cifra Y autentica: si alguien cambia un solo byte del archivo cifrado,
    el descifrado falla en vez de devolver texto alterado (NIST SP 800-38D).
  - Se usa la biblioteca reconocida "cryptography" (pip install cryptography). El
    programa no implementa el algoritmo a mano.

Gestion de la clave:
  - La clave son 32 bytes aleatorios (256 bits) creados con el modulo secrets.
  - Se guarda en ~/.cyberguard/clave_reporte.key (ruta configurable en rutas.clave_cifrado),
    FUERA del repositorio, con permisos 600 y la carpeta con permisos 700.
  - Es una clave distinta de la clave HMAC de integridad: cada clave tiene un solo uso.
  - Al cifrar, si la clave no existe se crea. Al descifrar NUNCA se crea: sin la clave
    original no se puede descifrar, y crear otra solo esconderia el problema.

Formato del archivo cifrado (reporte_x.txt.cifrado):
    "CGA1" (4 bytes, identifica el formato) + nonce (12 bytes) + texto cifrado + etiqueta (16 bytes)
El nonce es un numero aleatorio nuevo en cada cifrado; nunca se repite con la misma clave.
"""
import os
import secrets
from pathlib import Path

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # el resto del programa funciona aunque falte la biblioteca
    AESGCM = None
    InvalidTag = Exception

MAGIA = b"CGA1"
TAMANO_CLAVE = 32      # bytes = 256 bits
TAMANO_NONCE = 12      # tamano recomendado para GCM
TAMANO_ETIQUETA = 16
# datos asociados: no se cifran, pero se autentican. Atan el archivo a este programa.
DATOS_ASOCIADOS = b"CyberGuard Analyzer reporte v1"
SOLO_DUENO = 0o600
CARPETA_SOLO_DUENO = 0o700
EXTENSION = ".cifrado"


class ErrorCifrado(Exception):
    pass


def _revisar_biblioteca():
    if AESGCM is None:
        raise ErrorCifrado("falta la biblioteca cryptography: ejecute pip install -r requirements.txt")


def cargar_clave(ruta_clave, crear):
    """Lee la clave del reporte. Si no existe: la crea (crear=True) o lanza ErrorCifrado."""
    ruta_clave = Path(ruta_clave)
    if ruta_clave.exists():
        try:
            clave = bytes.fromhex(ruta_clave.read_text(encoding="utf-8").strip())
        except (ValueError, UnicodeDecodeError, OSError):
            raise ErrorCifrado("la clave de cifrado esta danada o no se puede leer")
        if len(clave) != TAMANO_CLAVE:
            raise ErrorCifrado(f"la clave de cifrado tiene {len(clave)} bytes y deberia tener {TAMANO_CLAVE}")
        return clave
    if not crear:
        raise ErrorCifrado(f"no existe la clave de cifrado en {ruta_clave}; no se crea una nueva al descifrar")
    try:
        ruta_clave.parent.mkdir(parents=True, exist_ok=True, mode=CARPETA_SOLO_DUENO)
        os.chmod(ruta_clave.parent, CARPETA_SOLO_DUENO)
        clave = secrets.token_bytes(TAMANO_CLAVE)
        # os.open con modo 600 crea el archivo ya protegido
        descriptor = os.open(ruta_clave, os.O_WRONLY | os.O_CREAT | os.O_EXCL, SOLO_DUENO)
        with os.fdopen(descriptor, "w", encoding="utf-8") as archivo:
            archivo.write(clave.hex())
    except OSError as error:
        raise ErrorCifrado(f"no se pudo crear la clave de cifrado: {error}")
    return clave


def cifrar_bytes(datos, clave):
    _revisar_biblioteca()
    nonce = secrets.token_bytes(TAMANO_NONCE)
    return MAGIA + nonce + AESGCM(clave).encrypt(nonce, datos, DATOS_ASOCIADOS)


def descifrar_bytes(paquete, clave):
    _revisar_biblioteca()
    if len(paquete) < len(MAGIA) + TAMANO_NONCE + TAMANO_ETIQUETA or not paquete.startswith(MAGIA):
        raise ErrorCifrado("el archivo no tiene el formato de un reporte cifrado de CyberGuard")
    nonce = paquete[len(MAGIA):len(MAGIA) + TAMANO_NONCE]
    cifrado = paquete[len(MAGIA) + TAMANO_NONCE:]
    try:
        return AESGCM(clave).decrypt(nonce, cifrado, DATOS_ASOCIADOS)
    except InvalidTag:
        # GCM no distingue entre clave incorrecta y archivo alterado: las dos son peligrosas
        raise ErrorCifrado("no se pudo descifrar: la clave es incorrecta o el archivo fue alterado")


def cifrar_archivo(ruta, ruta_clave):
    """Cifra 'ruta' y escribe 'ruta.cifrado' con permisos 600. Devuelve la ruta cifrada."""
    ruta = Path(ruta)
    try:
        datos = ruta.read_bytes()
    except OSError as error:
        raise ErrorCifrado(f"no se pudo leer el reporte {ruta.name}: {error}")
    clave = cargar_clave(ruta_clave, crear=True)
    destino = ruta.with_name(ruta.name + EXTENSION)
    _escribir_protegido(destino, cifrar_bytes(datos, clave))
    return destino


def descifrar_archivo(ruta_cifrada, ruta_clave, destino=None):
    """Descifra 'reporte_x.txt.cifrado' en 'reporte_x_descifrado.txt'. Devuelve la ruta."""
    ruta_cifrada = Path(ruta_cifrada)
    try:
        paquete = ruta_cifrada.read_bytes()
    except OSError as error:
        raise ErrorCifrado(f"no se pudo leer {ruta_cifrada.name}: {error}")
    datos = descifrar_bytes(paquete, cargar_clave(ruta_clave, crear=False))
    if destino is None:
        original = Path(ruta_cifrada.name.removesuffix(EXTENSION))
        destino = ruta_cifrada.with_name(f"{original.stem}_descifrado{original.suffix}")
    _escribir_protegido(Path(destino), datos)
    return Path(destino)


def _escribir_protegido(ruta, datos):
    """Escribe el archivo con permisos 600 (solo el dueno lo puede leer)."""
    try:
        descriptor = os.open(ruta, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, SOLO_DUENO)
        with os.fdopen(descriptor, "wb") as archivo:
            archivo.write(datos)
        os.chmod(ruta, SOLO_DUENO)
    except OSError as error:
        raise ErrorCifrado(f"no se pudo escribir {ruta.name}: {error}")
