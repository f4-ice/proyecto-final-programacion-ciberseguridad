"""Escribe los reportes TXT y JSON dentro de la carpeta output/."""
import json
from datetime import datetime

from validation import escapar_control


def _texto(archivo, hallazgos, puntuacion, cfg, niveles, errores):
    conteo = puntuacion["conteo"]
    riesgo = cfg["riesgo"]
    lineas = [
        "REPORTE DE ANALISIS - CYBERGUARD ANALYZER",
        "=" * 50,
        f"Archivo analizado : {archivo}",
        f"Fecha de analisis : {datetime.now():%Y-%m-%d %H:%M:%S}",
        "",
        "1. RESUMEN EJECUTIVO",
        f"Indice de riesgo  : {puntuacion['indice']}/100 ({puntuacion['nivel_global']})",
        f"Puntaje total     : {puntuacion['total']} (referencia {riesgo['puntaje_referencia']})",
        (f"Hallazgos         : {len(hallazgos)} (criticos {conteo['critico']}, "
         f"sospechosos {conteo['sospechoso']}, informativos {conteo['informativo']})"),
        f"IP prioritaria    : {puntuacion['ip_prioritaria'] or 'ninguna'}",
        "",
        "2. PUNTUACION",
        f"Pesos por nivel   : {riesgo['pesos_nivel']}",
        "Puntos = peso del nivel x peso de la regla.",
        f"Indice = min(100, redondear(puntaje / {riesgo['puntaje_referencia']} x 100)).",
        # el factor se lee de la configuracion para que el texto coincida con el calculo
        f"Prioridad de IP = puntos x (1 + {riesgo['factor_reglas_distintas']} x (reglas distintas - 1)).",
        "",
        "3. HALLAZGOS (del mas grave al menos grave)",
    ]
    if not hallazgos:
        lineas.append("No se encontraron hallazgos.")
    for h in hallazgos:
        originales = " || ".join(escapar_control(o) for o in h["originales"]) or "-"
        lineas += [
            f"{h['id']} [{h['nivel'].upper()}] {h['regla']} - {h['nombre']}",
            f"  Fuente        : {h['fuente']} (puntos: {h['puntos']})",
            f"  Evidencia     : {h['evidencia']}",
            f"  Lineas        : {_ubicacion(h)}",
            f"  Dato original : {originales}",
            f"  Recomendacion : {h['recomendacion']}",
        ]

    lineas += ["", "4. ANEXO POR MODULO"]
    if errores:
        lineas.append(f"Errores de entrada controlados: {len(errores)}")
        lineas += [f"  [!] {escapar_control(e)}" for e in errores]
    fuentes = {}
    for h in hallazgos:
        fuentes[h["fuente"]] = fuentes.get(h["fuente"], 0) + 1
    for fuente, cantidad in sorted(fuentes.items()):
        lineas.append(f"{fuente}: {cantidad} hallazgos")

    if niveles:
        lineas += ["", "5. CLASIFICACION DE EVENTOS (nivel mas alto por linea)"]
        lineas += [f"Linea {linea}: {nivel}" for linea, nivel in sorted(niveles.items())]
    return "\n".join(lineas) + "\n"


def _ubicacion(h):
    """Lineas del hallazgo y, si no son del archivo de trafico, el nombre del archivo."""
    numeros = ", ".join(str(n) for n in h["lineas"])
    if not numeros:
        return "-"
    if h.get("archivo"):
        return f"{h['archivo']}, lineas {numeros}"
    return numeros


def guardar(cfg, nombre, archivo, hallazgos, puntuacion, niveles, con_json=False, errores=None):
    """Escribe reporte_<nombre>.txt y, si se pide, reporte_<nombre>.json. Devuelve las rutas."""
    errores = errores or []
    carpeta = cfg["rutas"]["salida"]
    carpeta.mkdir(parents=True, exist_ok=True)
    ruta_txt = carpeta / f"reporte_{nombre}.txt"
    ruta_txt.write_text(_texto(archivo, hallazgos, puntuacion, cfg, niveles, errores), encoding="utf-8")
    rutas = [ruta_txt]
    if con_json:
        datos = {
            "archivo": str(archivo),
            "fecha": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "puntuacion": puntuacion,
            "clasificacion_eventos": {str(k): v for k, v in niveles.items()},
            "errores_de_entrada": errores,
            "hallazgos": hallazgos,
        }
        ruta_json = carpeta / f"reporte_{nombre}.json"
        ruta_json.write_text(json.dumps(datos, ensure_ascii=False, indent=2), encoding="utf-8")
        rutas.append(ruta_json)
    return rutas


def guardar_lineas(cfg, nombre, lineas):
    """Guarda un reporte simple de texto (para ingesta e integridad)."""
    carpeta = cfg["rutas"]["salida"]
    carpeta.mkdir(parents=True, exist_ok=True)
    ruta = carpeta / f"reporte_{nombre}.txt"
    ruta.write_text("\n".join(lineas) + "\n", encoding="utf-8")
    return ruta
