"""PER-02, PER-03 y PER-04: revision de artefactos simulados y corroboracion.

data/artefactos/inventario.csv dice que archivo simulado es de que tipo y de que equipo:
    archivo,tipo,equipo
    crontab_root.txt,crontab,10.0.0.8

Si un archivo del inventario falta o no se puede leer, se anota en la lista 'errores'
y se sigue con los demas: un artefacto faltante no detiene el analisis completo.
"""
import csv
from pathlib import Path

import risk_engine
from validation import escapar_control

COLUMNAS = ["archivo", "tipo", "equipo"]


def _anotar(errores, mensaje):
    if errores is not None:
        errores.append(mensaje)


def auditar_artefactos(cfg, carpeta=None, errores=None):
    """Revisa cada archivo de inventario.csv. Devuelve (hallazgos, cantidad_revisados).
    Los problemas de lectura se agregan a 'errores' (si se pasa una lista)."""
    carpeta = Path(carpeta or cfg["rutas"]["artefactos"])
    try:
        with open(carpeta / "inventario.csv", newline="", encoding="utf-8-sig") as archivo:
            lector = csv.DictReader(archivo)
            if [c.strip() for c in (lector.fieldnames or [])] != COLUMNAS:
                _anotar(errores, "inventario.csv tiene un encabezado incorrecto (se esperaba archivo,tipo,equipo)")
                return [], 0
            inventario = list(lector)
    except (OSError, UnicodeDecodeError, csv.Error) as error:
        _anotar(errores, f"No se pudo leer el inventario de artefactos: {error}")
        return [], 0

    hallazgos = []
    revisados = 0
    for item in inventario:
        nombre = (item.get("archivo") or "").strip()
        tipo = (item.get("tipo") or "").strip()
        equipo = (item.get("equipo") or "").strip()
        # solo se aceptan nombres simples: "../../etc/passwd" no puede salir de la carpeta
        if not nombre or Path(nombre).name != nombre:
            _anotar(errores, f"Nombre de artefacto no permitido en el inventario: '{nombre}'")
            continue
        try:
            texto = (carpeta / nombre).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            _anotar(errores, f"No se pudo leer el artefacto {nombre}: {error}")
            continue
        revisados += 1

        for numero, linea in enumerate(texto.splitlines(), start=1):
            if not linea.strip() or linea.lstrip().startswith("#"):
                continue
            origen = f"{nombre} (equipo {equipo}, linea {numero})"
            extra = {"tipo": tipo, "equipo": equipo, "archivo": nombre}
            original = [f"{nombre} linea {numero}: {linea}"]

            if tipo == "authorized_keys":
                partes = linea.split()
                comentario = partes[-1] if len(partes) >= 3 else "(sin comentario)"
                if comentario not in cfg["listas"]["llaves_conocidas"]:
                    texto_hallazgo = f"{origen}: llave no reconocida '{comentario}'"
                    risk_engine.agregar(hallazgos, cfg, "PER-03", texto_hallazgo,
                                        lineas=[numero], originales=original, extra=extra)

            for patron in cfg["listas"]["patrones_artefacto"]:
                if patron.lower() in linea.lower():
                    texto_hallazgo = f"{origen}: patron '{patron.strip()}' en la linea {escapar_control(linea)}"
                    risk_engine.agregar(hallazgos, cfg, "PER-02", texto_hallazgo,
                                        lineas=[numero], originales=original, extra=extra)
                    break
    return hallazgos, revisados


def corroborar(per01, artefactos, cfg):
    """PER-04: un indicador de red se corrobora si un artefacto del mismo tipo y equipo es sospechoso."""
    sospechosos = [a for a in artefactos if a["regla"] in ("PER-02", "PER-03")]
    hallazgos = []
    for indicador in per01:
        coinciden = [a for a in sospechosos
                     if a["tipo"] == indicador["tipo"] and a["equipo"] == indicador["destino"]]
        if not coinciden:
            continue
        texto = (f"Indicador de red '{indicador['tipo']}' hacia {indicador['destino']} "
                 f"coincide con {len(coinciden)} entrada(s) sospechosa(s) del mismo tipo y equipo. "
                 f"Requiere validacion manual.")
        risk_engine.agregar(
            hallazgos, cfg, "PER-04", texto,
            ip=indicador["ip"],
            lineas=indicador["lineas"],
            # se guardan las lineas del trafico Y las del artefacto que lo corroboran
            originales=indicador["originales"] + [o for a in coinciden for o in a["originales"]],
            extra={"tipo": indicador["tipo"], "destino": indicador["destino"]},
        )
    return hallazgos
