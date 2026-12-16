"""EVA-01, EVA-02 y EVA-03: deteccion de tecnicas de evasion en muestras sinteticas.

Idea general: un atacante puede "disfrazar" una carga para que una firma simple no la vea.
Este modulo NO evade nada: deshace el disfraz y vuelve a buscar las mismas firmas de
config/reglas.json (listas.firmas_carga). Solo compara texto; nunca ejecuta las cargas.

Reglas:
  EVA-01  Carga escondida en Base64. Ejemplo: ?d=PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==
          (al decodificar sale <script>alert(1)</script>).
  EVA-02  Firma ofuscada o con variaciones que PAT-01 no detecta. Ejemplos:
            - entidades HTML: &lt;script&gt;            -> <script>
            - escapes \\x y %u: \\x3cscript, %u003cscript -> <script
            - comentarios SQL: union/**/select            -> union select
            - espacios repetidos o tabuladores: union    select
  EVA-03  Codificacion URL en varias capas (por defecto 2 o mas). Una capa es normal en
          una URL; varias capas seguidas suelen ser un intento de evadir un filtro.

Que un registro se reporte en EVA-02 depende de que PAT-01 NO lo haya visto. Asi no se
cuenta dos veces la misma carga y se ve claramente que tecnica de evasion se uso.
"""
import base64
import binascii
import html
import re
from urllib.parse import unquote, unquote_plus

import payload_analyzer
import risk_engine
from validation import escapar_control

MAXIMO_CAPAS = 10  # limite de seguridad para no decodificar sin fin


def contar_capas(ruta):
    """Cuantas veces cambia la ruta al decodificarla de URL. %25253C tiene 3 capas."""
    capas = 0
    texto = ruta
    for _ in range(MAXIMO_CAPAS):
        nuevo = unquote(texto)
        if nuevo == texto:
            break
        texto = nuevo
        capas += 1
    return capas


def normalizar(ruta):
    """Deshace las ofuscaciones conocidas. Devuelve (texto_normalizado, tecnicas_usadas)."""
    tecnicas = []
    texto = payload_analyzer.decodificar(ruta, unquote_plus)

    # 1) entidades HTML (&lt; &#60; &#x3c;). Se repite 2 veces por si vienen anidadas.
    nuevo = html.unescape(html.unescape(texto))
    if nuevo != texto:
        tecnicas.append("entidades HTML")
        texto = nuevo

    # 2) escapes de caracteres: %u003c, < y \x3c
    nuevo = re.sub(r"[%\\]u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), texto)
    nuevo = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), nuevo)
    if nuevo != texto:
        tecnicas.append("escapes \\x o %u")
        texto = nuevo

    # 3) comentarios en linea de SQL: union/**/select -> union select
    nuevo = re.sub(r"/\*.*?\*/", " ", texto)
    if nuevo != texto:
        tecnicas.append("comentarios SQL")
        texto = nuevo

    # 4) espacios, tabuladores y saltos repetidos -> un solo espacio
    nuevo = re.sub(r"\s+", " ", texto)
    if nuevo != texto:
        tecnicas.append("espacios variables")
        texto = nuevo

    return texto.lower(), tecnicas


def buscar_base64(ruta, longitud_minima):
    """Busca palabras que parecen Base64 y devuelve una lista de (token, texto_decodificado)."""
    encontrados = []
    texto = payload_analyzer.decodificar(ruta, unquote)
    patron = r"[A-Za-z0-9+/_-]{%d,}={0,2}" % longitud_minima
    for token in re.findall(patron, texto):
        # Base64 "seguro para URL" usa - y _ en vez de + y /
        normal = token.replace("-", "+").replace("_", "/")
        normal += "=" * (-len(normal) % 4)  # completa el relleno si falta
        try:
            decodificado = base64.b64decode(normal, validate=True).decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue  # no era Base64 o no es texto: se ignora
        encontrados.append((token, decodificado))
    return encontrados


def analizar(registros, cfg):
    hallazgos = []
    firmas = [firma.lower() for firma in cfg["listas"]["firmas_carga"]]
    umbrales = cfg["umbrales"]

    for r in registros:
        ruta = r["datos"]["ruta"]
        comunes = {"ip": r["datos"]["origen"], "lineas": [r["linea"]], "originales": [r["texto_original"]]}
        ruta_visible = escapar_control(ruta)

        # EVA-01: Base64 que esconde una firma
        for token, decodificado in buscar_base64(ruta, umbrales["longitud_minima_base64"]):
            firma = next((f for f in firmas if f in decodificado.lower()), None)
            if firma:
                texto = (f"Linea {r['linea']}: el valor Base64 '{token[:40]}' contiene la firma "
                         f"[{firma}] al decodificarlo ({escapar_control(decodificado[:60])})")
                risk_engine.agregar(hallazgos, cfg, "EVA-01", texto, **comunes)
                break

        # EVA-02: firma que solo aparece al deshacer la ofuscacion (PAT-01 no la vio)
        vistas_por_pat01 = payload_analyzer.variantes(ruta)
        normalizada, tecnicas = normalizar(ruta)
        for firma in firmas:
            if firma in normalizada and not any(firma in v for v in vistas_por_pat01):
                texto = (f"Linea {r['linea']}: firma [{firma}] oculta con {', '.join(tecnicas)} "
                         f"en la ruta {ruta_visible}")
                risk_engine.agregar(hallazgos, cfg, "EVA-02", texto, **comunes)
                break

        # EVA-03: codificacion URL en varias capas
        capas = contar_capas(ruta)
        if capas >= umbrales["capas_codificacion"]:
            texto = f"Linea {r['linea']}: la ruta tiene {capas} capas de codificacion URL: {ruta_visible}"
            risk_engine.agregar(hallazgos, cfg, "EVA-03", texto, **comunes)
    return hallazgos
