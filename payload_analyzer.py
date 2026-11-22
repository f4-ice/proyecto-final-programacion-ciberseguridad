"""PAT-01: busca firmas de cargas simuladas en la ruta original y en la decodificada.

El programa solo COMPARA TEXTO: nunca ejecuta ni envia las cargas.
Variantes que se revisan de cada ruta (todas en minusculas):
  - la ruta original, tal como llego
  - la ruta decodificada de URL hasta 3 veces (%253C -> %3C -> <)
  - la misma decodificacion pero tomando '+' como espacio (union+select -> union select)
"""
from urllib.parse import unquote, unquote_plus

import risk_engine
from validation import escapar_control

MAXIMO_DECODIFICACIONES = 3


def decodificar(texto, funcion):
    """Aplica la funcion de decodificacion hasta que el texto ya no cambie (maximo 3 veces)."""
    for _ in range(MAXIMO_DECODIFICACIONES):
        nuevo = funcion(texto)
        if nuevo == texto:
            break
        texto = nuevo
    return texto


def variantes(ruta):
    return [ruta.lower(), decodificar(ruta, unquote).lower(), decodificar(ruta, unquote_plus).lower()]


def analizar(registros, cfg):
    hallazgos = []
    # las firmas tambien se pasan a minusculas, por si en la configuracion se escriben en mayusculas
    firmas = [firma.lower() for firma in cfg["listas"]["firmas_carga"]]
    for r in registros:
        ruta = r["datos"]["ruta"]
        opciones = variantes(ruta)
        for firma in firmas:
            if any(firma in variante for variante in opciones):
                forma = "en texto plano" if firma in opciones[0] else "codificada en URL"
                texto = f"Linea {r['linea']}: firma [{firma}] {forma} en la ruta {escapar_control(ruta)}"
                risk_engine.agregar(
                    hallazgos, cfg, "PAT-01", texto,
                    ip=r["datos"]["origen"],
                    lineas=[r["linea"]],
                    originales=[r["texto_original"]],
                )
                break  # un registro se reporta una sola vez
    return hallazgos
