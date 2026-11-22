"""Reglas de trafico de red: RED-01 a RED-07 y el indicador PER-01."""
import ipaddress

import risk_engine
from validation import escapar_control


def _evidencia(registro, detalle=""):
    extra = f" {detalle}" if detalle else ""
    return f"Linea {registro['linea']}{extra}: {escapar_control(registro['texto_original'])}"


def _rango(registros):
    """Texto con las lineas del grupo. Si son seguidas: 'lineas 17 a 22'; si no, se listan todas
    (los eventos se ordenan por hora, asi que las lineas pueden no estar seguidas)."""
    numeros = sorted(r["linea"] for r in registros)
    if numeros == list(range(numeros[0], numeros[-1] + 1)):
        return f"lineas {numeros[0]} a {numeros[-1]}"
    return "lineas " + ", ".join(str(n) for n in numeros)


def _marcar(hallazgos, cfg, id_regla, texto, registros, ip, extra=None):
    risk_engine.agregar(
        hallazgos, cfg, id_regla, texto, ip=ip,
        lineas=[r["linea"] for r in registros],
        originales=[r["texto_original"] for r in registros],
        extra=extra,
    )


def buscar_rafagas(eventos, ventana_s, minimo, clave):
    """Busca grupos de eventos dentro de una ventana de tiempo.

    eventos: lista de dicts con 'tiempo' y 'registro'.
    clave: funcion que dice que valor cuenta como distinto (puerto, linea...).
    """
    eventos = sorted(eventos, key=lambda e: e["tiempo"])
    grupos = []
    i = 0
    while i < len(eventos):
        j = i
        while j + 1 < len(eventos) and (eventos[j + 1]["tiempo"] - eventos[i]["tiempo"]).total_seconds() <= ventana_s:
            j += 1
        grupo = eventos[i:j + 1]
        if len({clave(e) for e in grupo}) >= minimo:
            grupos.append(grupo)
            i = j + 1  # cada rafaga se reporta una sola vez
        else:
            i += 1
    return grupos


def analizar(registros, cfg):
    umbrales, listas = cfg["umbrales"], cfg["listas"]
    red_esperada = ipaddress.ip_network(umbrales["red_esperada"])
    hallazgos = []

    # Reglas que miran un solo registro
    for r in registros:
        d = r["datos"]
        if str(d["puerto"]) in listas["puertos_inseguros"]:
            nombre = listas["puertos_inseguros"][str(d["puerto"])]
            _marcar(hallazgos, cfg, "RED-01", _evidencia(r, f"({nombre})"), [r], d["origen"])
        # HTTP sin cifrar: puerto 80/8080 o protocolo HTTP (formato del Avance 1)
        if d["puerto"] in listas["puertos_http"] or d["protocolo"].upper() == "HTTP":
            _marcar(hallazgos, cfg, "RED-02", _evidencia(r), [r], d["origen"])
        if d["metodo"].upper() in listas["metodos_inseguros"]:
            _marcar(hallazgos, cfg, "RED-03", _evidencia(r, f"({d['metodo']})"), [r], d["origen"])
        if d["bytes"] >= umbrales["bytes_exfiltracion"]:
            _marcar(hallazgos, cfg, "RED-05", _evidencia(r, f"({d['bytes']} bytes)"), [r], d["origen"])
        if ipaddress.ip_address(d["destino"]) not in red_esperada:
            _marcar(hallazgos, cfg, "RED-07", _evidencia(r, f"(destino {d['destino']})"), [r], d["origen"])
        # se compara en minusculas: /etc/CRON.d tambien es un indicador de cron
        for palabra, tipo in listas["rutas_persistencia"].items():
            if palabra.lower() in d["ruta"].lower():
                _marcar(hallazgos, cfg, "PER-01", _evidencia(r, f"(ruta con '{palabra}')"), [r],
                        d["origen"], extra={"tipo": tipo, "destino": d["destino"]})
                break

    # RED-04: SYN sin ACK a varios puertos, mismo origen y destino, en 60 s
    syn = {}
    for r in registros:
        d = r["datos"]
        if "S" in d["flags"] and "A" not in d["flags"]:
            syn.setdefault((d["origen"], d["destino"]), []).append(
                {"tiempo": d["fecha"], "puerto": d["puerto"], "registro": r})
    for (origen, destino), eventos in syn.items():
        grupos = buscar_rafagas(eventos, umbrales["ventana_escaneo_s"], umbrales["puertos_escaneo"],
                                lambda e: e["puerto"])
        for grupo in grupos:
            regs = [e["registro"] for e in grupo]
            puertos = sorted({e["puerto"] for e in grupo})
            segundos = (grupo[-1]["tiempo"] - grupo[0]["tiempo"]).total_seconds()
            texto = (f"{origen} envio SYN a {len(puertos)} puertos de {destino} {puertos} "
                     f"en {segundos:.0f} s ({_rango(regs)})")
            _marcar(hallazgos, cfg, "RED-04", texto, regs, origen)

    # RED-06: POST repetidos a una ruta de login, mismo origen y destino, en 120 s.
    # La ruta se compara sin los parametros (?next=/...) y en minusculas.
    rutas_login = [ruta.lower() for ruta in listas["rutas_login"]]
    intentos = {}
    for r in registros:
        d = r["datos"]
        ruta_sin_parametros = d["ruta"].split("?")[0].lower()
        if d["metodo"].upper() == "POST" and ruta_sin_parametros in rutas_login:
            intentos.setdefault((d["origen"], d["destino"]), []).append(
                {"tiempo": d["fecha"], "linea": r["linea"], "registro": r})
    for (origen, destino), eventos in intentos.items():
        grupos = buscar_rafagas(eventos, umbrales["ventana_login_s"], umbrales["intentos_login"],
                                lambda e: e["linea"])
        for grupo in grupos:
            regs = [e["registro"] for e in grupo]
            segundos = (grupo[-1]["tiempo"] - grupo[0]["tiempo"]).total_seconds()
            texto = f"{origen} hizo {len(regs)} POST a login de {destino} en {segundos:.0f} s ({_rango(regs)})"
            _marcar(hallazgos, cfg, "RED-06", texto, regs, origen)

    return hallazgos
