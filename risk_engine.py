"""Puntuacion de riesgo: asigna nivel, peso y recomendacion a cada hallazgo."""

ORDEN_NIVEL = {"informativo": 1, "sospechoso": 2, "critico": 3}
# fuentes cuyos numeros de linea son lineas del archivo de trafico.
# Los artefactos y las contrasenas tienen sus propias lineas en otros archivos.
FUENTES_DE_TRAFICO = ["red", "patrones", "persistencia", "evasion"]


def agregar(hallazgos, cfg, id_regla, evidencia, ip=None, lineas=None, originales=None, extra=None):
    """Agrega un hallazgo con los datos de la regla. Si la regla esta desactivada no hace nada."""
    regla = cfg["reglas"][id_regla]
    if not regla["activa"]:
        return
    peso_nivel = cfg["riesgo"]["pesos_nivel"][regla["nivel"]]
    hallazgo = {
        "id": None,
        "regla": id_regla,
        "nombre": regla["nombre"],
        "fuente": regla["fuente"],
        "nivel": regla["nivel"],
        "puntos": peso_nivel * regla["peso"],
        "evidencia": evidencia,
        "ip": ip,
        "lineas": lineas or [],
        "originales": originales or [],
        "recomendacion": regla["recomendacion"],
    }
    hallazgo.update(extra or {})
    hallazgos.append(hallazgo)


def numerar(hallazgos):
    """Ordena del mas grave al menos grave y asigna H-001, H-002, ..."""
    ordenados = sorted(hallazgos, key=lambda h: (-ORDEN_NIVEL[h["nivel"]], -h["puntos"], h["regla"]))
    for numero, hallazgo in enumerate(ordenados, start=1):
        hallazgo["id"] = f"H-{numero:03d}"
    return ordenados


def puntuar(hallazgos, cfg):
    riesgo = cfg["riesgo"]
    total = sum(h["puntos"] for h in hallazgos)
    indice = min(100, round(total / riesgo["puntaje_referencia"] * 100))

    nivel_global = "BAJO"
    for nombre, minimo in sorted(riesgo["niveles_globales"].items(), key=lambda x: x[1]):
        if indice >= minimo:
            nivel_global = nombre

    conteo = {nivel: 0 for nivel in ORDEN_NIVEL}
    for h in hallazgos:
        conteo[h["nivel"]] += 1

    por_ip = {}
    for h in hallazgos:
        if h["ip"]:
            datos = por_ip.setdefault(h["ip"], {"puntos": 0, "reglas": set()})
            datos["puntos"] += h["puntos"]
            datos["reglas"].add(h["regla"])
    for datos in por_ip.values():
        factor = 1 + riesgo["factor_reglas_distintas"] * (len(datos["reglas"]) - 1)
        datos["prioridad"] = round(datos["puntos"] * factor, 2)
        datos["reglas"] = sorted(datos["reglas"])

    ip_prioritaria = max(por_ip, key=lambda ip: por_ip[ip]["prioridad"], default=None)
    return {
        "total": total,
        "indice": indice,
        "nivel_global": nivel_global,
        "conteo": conteo,
        "por_ip": por_ip,
        "ip_prioritaria": ip_prioritaria,
    }


def clasificar_eventos(registros, hallazgos):
    """Cada linea recibe el nivel mas alto de los hallazgos que la mencionan."""
    niveles = {r["linea"]: "informativo" for r in registros}
    for h in hallazgos:
        if h["fuente"] not in FUENTES_DE_TRAFICO:
            continue
        for linea in h["lineas"]:
            if linea in niveles and ORDEN_NIVEL[h["nivel"]] > ORDEN_NIVEL[niveles[linea]]:
                niveles[linea] = h["nivel"]
    return niveles
