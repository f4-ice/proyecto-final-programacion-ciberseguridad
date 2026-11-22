"""Validacion de campos y escape de caracteres para mostrar la evidencia."""
import ipaddress
from datetime import datetime

CAMPOS = ["fecha", "origen", "destino", "puerto", "protocolo", "flags", "metodo", "ruta", "bytes"]
# HTTP y HTTPS se aceptan para poder leer el archivo del Avance 1
PROTOCOLOS = ["TCP", "UDP", "HTTP", "HTTPS"]
# "-" significa que el evento no es HTTP
METODOS = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "TRACE", "CONNECT", "-"]


def es_entero(texto):
    """True si el texto es un numero entero escrito SOLO con digitos 0-9.
    isascii() evita que pasen digitos como '²', que isdigit() acepta pero int() no."""
    return texto.isascii() and texto.isdigit()


def es_ip_valida(valor):
    try:
        ipaddress.ip_address(valor)
        return True
    except ValueError:
        return False


def escapar_control(texto):
    """Muestra los caracteres de control como \\x1b para que no alteren la terminal."""
    resultado = ""
    for caracter in texto:
        if ord(caracter) < 32 or ord(caracter) == 127:
            resultado += f"\\x{ord(caracter):02x}"
        else:
            resultado += caracter
    return resultado


def copia_limpia(texto):
    """Copia solo para mostrar: quita los caracteres de control y los signos < >."""
    return "".join(c for c in texto if ord(c) >= 32 and ord(c) != 127 and c not in "<>")


def validar_registro(registro):
    """Valida los valores ORIGINALES del registro. Devuelve (datos, errores)."""
    valores = dict(zip(CAMPOS, registro["originales"]))
    datos = dict(valores)
    errores = []

    try:
        datos["fecha"] = datetime.strptime(valores["fecha"], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        errores.append("fecha invalida (formato AAAA-MM-DD HH:MM:SS)")

    for campo in ("origen", "destino"):
        if not es_ip_valida(valores[campo]):
            errores.append(f"{campo} no es una IP valida: {valores[campo]}")

    if es_entero(valores["puerto"]) and int(valores["puerto"]) <= 65535:
        datos["puerto"] = int(valores["puerto"])
    else:
        errores.append(f"puerto fuera de rango o no numerico: {valores['puerto']}")

    if es_entero(valores["bytes"]):
        datos["bytes"] = int(valores["bytes"])
    else:
        errores.append(f"bytes no numerico: {valores['bytes']}")

    if valores["protocolo"].upper() not in PROTOCOLOS:
        errores.append(f"protocolo no soportado: {valores['protocolo']}")

    for campo in ("flags", "metodo", "ruta"):
        if not valores[campo]:
            errores.append(f"{campo} vacio")
    if valores["metodo"] and valores["metodo"].upper() not in METODOS:
        errores.append(f"metodo HTTP desconocido: {valores['metodo']}")

    return datos, errores


def campos_con_caracteres_no_permitidos(registro):
    """Lista de (campo, copia limpia) de los campos cuyo original tiene caracteres de control
    o < >. La copia limpia solo se usa para avisar en el reporte de ingesta; el analisis
    siempre trabaja con el valor original."""
    avisos = []
    for campo, valor in zip(CAMPOS, registro["originales"]):
        limpia = copia_limpia(valor)
        if limpia != valor:
            avisos.append((campo, limpia))
    return avisos


def validar_registros(registros):
    """Separa los registros validos de los que tienen errores."""
    validos, con_error = [], []
    for registro in registros:
        datos, errores = validar_registro(registro)
        if errores:
            con_error.append({**registro, "errores": errores})
        else:
            registro["datos"] = datos
            validos.append(registro)
    return validos, con_error
