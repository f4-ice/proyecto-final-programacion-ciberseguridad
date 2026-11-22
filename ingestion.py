"""Lectura del archivo de eventos: .txt separado por | o .csv separado por coma.

Como funciona:
  1. Revisa el archivo antes de leerlo (que exista, que sea un archivo y no una carpeta,
     que la extension sea .txt o .csv, que no este vacio y que no pase de 5 MB).
  2. Salta los comentarios (#) y las lineas vacias del inicio y toma la primera linea
     con datos como encabezado.
  3. Acepta dos formatos de encabezado:
       - el formato actual de 9 columnas (fecha, origen, destino, puerto, ...)
       - el formato del Avance 1 de 10 columnas (fecha, ip_origen, ip_destino,
         puerto_origen, puerto_destino, ...). Asi el archivo que reviso el profesor
         en el Avance 1 se puede seguir analizando.
  4. Separa cada linea con csv.reader (respeta los campos entre comillas) y guarda el
     valor ORIGINAL de cada campo y la linea completa, sin modificarlos.
"""
import csv
from pathlib import Path

from validation import CAMPOS

SEPARADORES = {".txt": "|", ".csv": ","}
TAMANO_MAXIMO = 5 * 1024 * 1024  # 5 MB

# Encabezado del Avance 1 y, para cada campo actual, la columna de donde se toma
CAMPOS_AVANCE1 = ["fecha", "ip_origen", "ip_destino", "puerto_origen", "puerto_destino",
                  "protocolo", "flags", "metodo", "ruta", "bytes"]
COLUMNAS_AVANCE1 = [0, 1, 2, 4, 5, 6, 7, 8, 9]  # se omite puerto_origen (columna 3)


class ErrorIngesta(Exception):
    pass


def es_comentario_o_vacia(linea):
    """True si la linea esta vacia o es un comentario (aunque tenga espacios antes del #)."""
    return not linea.strip() or linea.lstrip().startswith("#")


def separar(linea, separador):
    """Separa UNA linea con csv.reader. csv.reader entiende las comillas: "a,b" es un campo."""
    try:
        return next(csv.reader([linea], delimiter=separador))
    except csv.Error as error:
        raise ErrorIngesta(f"no se pudo separar la linea en campos: {error}")


def leer_eventos(ruta, tamano_maximo=TAMANO_MAXIMO):
    """Devuelve (registros, malformadas). Cada registro guarda los valores originales."""
    ruta = Path(ruta)
    if not ruta.exists():
        raise ErrorIngesta(f"El archivo no existe: {ruta}")
    if not ruta.is_file():
        raise ErrorIngesta(f"La ruta no es un archivo: {ruta}")
    if ruta.suffix.lower() not in SEPARADORES:
        raise ErrorIngesta(f"Extension no permitida: {ruta.suffix}")
    if ruta.stat().st_size > tamano_maximo:
        raise ErrorIngesta(f"El archivo pasa del limite de {tamano_maximo} bytes")
    try:
        # utf-8-sig quita la marca BOM que agrega Excel al inicio de los .csv
        lineas = ruta.read_text(encoding="utf-8-sig").splitlines()
    except UnicodeDecodeError:
        raise ErrorIngesta("El archivo no es texto (posible binario)")
    except OSError as error:
        raise ErrorIngesta(f"No se pudo leer el archivo: {error}")

    # el encabezado es la primera linea que no es comentario ni esta vacia
    datos = [(numero, linea) for numero, linea in enumerate(lineas, start=1)
             if not es_comentario_o_vacia(linea)]
    if not datos:
        raise ErrorIngesta("El archivo esta vacio")

    separador = SEPARADORES[ruta.suffix.lower()]
    numero_encabezado, texto_encabezado = datos[0]
    encabezado = [c.strip().lower() for c in separar(texto_encabezado, separador)]
    if encabezado == CAMPOS:
        columnas = list(range(len(CAMPOS)))
    elif encabezado == CAMPOS_AVANCE1:
        columnas = COLUMNAS_AVANCE1
    else:
        raise ErrorIngesta("Encabezado incorrecto. Se esperaba: " + separador.join(CAMPOS))

    registros, malformadas = [], []
    for numero, linea in datos[1:]:
        try:
            campos = separar(linea, separador)
        except ErrorIngesta as error:
            malformadas.append({"linea": numero, "texto_original": linea, "errores": [str(error)]})
            continue
        if len(campos) != len(encabezado):
            malformadas.append({
                "linea": numero,
                "texto_original": linea,
                "errores": [f"se esperaban {len(encabezado)} campos y hay {len(campos)}"],
            })
            continue
        # "originales" siempre queda en el orden de CAMPOS, sin modificar ningun valor
        originales = [campos[i] for i in columnas]
        registros.append({"linea": numero, "texto_original": linea, "originales": originales})
    return registros, malformadas
