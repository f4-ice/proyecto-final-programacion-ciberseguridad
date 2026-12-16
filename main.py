"""CyberGuard Analyzer: menu de linea de comandos (version final, Avance 3).

Uso:
    python main.py                                          menu interactivo
    python main.py input/trafico_laboratorio.csv --completo analisis completo sin menu

Como esta organizado este archivo:
  - Cada opcion del menu es una funcion opcion_... que recibe (cfg, ruta).
  - ACCIONES une el numero del menu con su funcion.
  - main() carga y revisa la configuracion, pide la ruta y repite el menu hasta que se
    elige 0. Cualquier error de un modulo se muestra con [!] y el menu sigue funcionando.
"""
import hashlib
import sys
from pathlib import Path

import configuracion
import crypto_service
import evasion_detector
import hardening_audit
import ingestion
import integrity
import network_analyzer
import password_audit
import payload_analyzer
import privilege_audit
import reporting
import risk_engine
import validation

RAIZ = Path(__file__).resolve().parent
RUTA_PREDETERMINADA = "input/trafico_laboratorio.csv"
MENU = {
    "1": "Ingesta y validacion de eventos",
    "2": "Integridad de la evidencia (HMAC)",
    "3": "Analisis de trafico de red",
    "4": "Patrones de carga simulada",
    "5": "Persistencia y artefactos",
    "6": "Auditoria de contrasenas",
    "7": "Analisis completo, reporte final y cifrado",
    "8": "Deteccion de evasion (codificacion y ofuscacion)",
    "9": "Auditoria de privilegios",
    "10": "Cifrar el reporte final",
    "11": "Descifrar el reporte final",
    "0": "Salir",
}


def resolver_ruta(texto):
    ruta = Path(texto)
    return ruta if ruta.exists() else RAIZ / texto


def cargar_validos(ruta):
    """Devuelve (validos, errores). Los errores son lineas malformadas o con datos invalidos."""
    registros, malformadas = ingestion.leer_eventos(ruta)
    validos, con_error = validation.validar_registros(registros)
    return validos, malformadas + con_error


def describir_errores(errores_eventos):
    """Convierte las lineas con error de ingesta o validacion en textos para el reporte."""
    return [f"Linea {e['linea']}: {'; '.join(e['errores'])}" for e in errores_eventos]


def mostrar_errores(errores):
    """Muestra los errores controlados de los modulos (archivos faltantes, lineas raras...)."""
    for error in errores:
        print(f"[!] {error}")


def guardar_analisis(cfg, nombre, origen, hallazgos, validos, con_json=False, errores=None):
    """Numera, puntua, clasifica y guarda. Devuelve la lista de reportes escritos."""
    hallazgos = risk_engine.numerar(hallazgos)
    puntuacion = risk_engine.puntuar(hallazgos, cfg)
    niveles = risk_engine.clasificar_eventos(validos, hallazgos)
    rutas = reporting.guardar(cfg, nombre, origen, hallazgos, puntuacion, niveles, con_json, errores)
    print(f"[+] indice de riesgo: {puntuacion['indice']}/100 ({puntuacion['nivel_global']})")
    print(f"[+] hallazgos: {len(hallazgos)}  IP prioritaria: {puntuacion['ip_prioritaria'] or 'ninguna'}")
    for ruta in rutas:
        print(f"[+] reporte guardado en {ruta}")
    return rutas


def rutas_reporte_final(cfg, ruta):
    """Rutas del reporte consolidado de un archivo de eventos (TXT y JSON)."""
    nombre = f"reporte_consolidado_{Path(ruta).stem}"
    carpeta = cfg["rutas"]["salida"]
    return [carpeta / f"{nombre}.txt", carpeta / f"{nombre}.json"]


def opcion_ingesta(cfg, ruta):
    registros, malformadas = ingestion.leer_eventos(ruta)
    validos, con_error = validation.validar_registros(registros)
    errores = malformadas + con_error
    lineas = [
        f"Archivo : {ruta}",
        f"Leidos  : {len(registros) + len(malformadas)}",
        f"Validos : {len(validos)}",
        f"Con error: {len(errores)}",
        "",
    ]
    lineas += describir_errores(errores)
    # avisos: campos con caracteres de control o < >. Se muestra la copia limpia, pero el
    # analisis sigue usando el valor original para no perder indicadores.
    avisos = [(r["linea"], campo, limpia) for r in registros
              for campo, limpia in validation.campos_con_caracteres_no_permitidos(r)]
    lineas += ["", f"Campos con caracteres no permitidos: {len(avisos)}"]
    lineas += [f"Linea {n}: campo '{campo}', copia limpia: {limpia} (el original se conserva)"
               for n, campo, limpia in avisos]
    ruta_reporte = reporting.guardar_lineas(cfg, "ingesta", lineas)
    print("\n".join(lineas))
    print(f"[+] reporte guardado en {ruta_reporte}")


def opcion_integridad(cfg, ruta):
    resultado = integrity.verificar(ruta, cfg)
    lineas = [f"Archivo : {ruta}", f"Estado  : {resultado['estado']}", f"Detalle : {resultado['detalle']}"]
    ruta_reporte = reporting.guardar_lineas(cfg, "integridad", lineas)
    print("\n".join(lineas))
    print(f"[+] reporte guardado en {ruta_reporte}")


def opcion_red(cfg, ruta):
    validos, _ = cargar_validos(ruta)
    hallazgos = network_analyzer.analizar(validos, cfg)
    guardar_analisis(cfg, "trafico_red", ruta, hallazgos, validos)


def opcion_patrones(cfg, ruta):
    validos, _ = cargar_validos(ruta)
    hallazgos = payload_analyzer.analizar(validos, cfg)
    guardar_analisis(cfg, "patrones", ruta, hallazgos, validos)


def opcion_persistencia(cfg, ruta):
    validos, _ = cargar_validos(ruta)
    indicadores = [h for h in network_analyzer.analizar(validos, cfg) if h["regla"] == "PER-01"]
    errores = []
    artefactos, revisados = hardening_audit.auditar_artefactos(cfg, errores=errores)
    corroborados = hardening_audit.corroborar(indicadores, artefactos, cfg)
    print(f"[+] artefactos revisados: {revisados}")
    mostrar_errores(errores)
    hallazgos = indicadores + artefactos + corroborados
    guardar_analisis(cfg, "persistencia", ruta, hallazgos, validos, errores=errores)


def opcion_contrasenas(cfg, ruta):
    errores = []
    hallazgos = password_audit.auditar(cfg, errores=errores)
    mostrar_errores(errores)
    guardar_analisis(cfg, "contrasenas", "data/contrasenas", hallazgos, [], errores=errores)


def opcion_evasion(cfg, ruta):
    validos, _ = cargar_validos(ruta)
    hallazgos = evasion_detector.analizar(validos, cfg)
    guardar_analisis(cfg, "evasion", ruta, hallazgos, validos)


def opcion_privilegios(cfg, ruta):
    errores = []
    hallazgos = privilege_audit.auditar(cfg, errores=errores)
    mostrar_errores(errores)
    guardar_analisis(cfg, "privilegios", "data/privilegios", hallazgos, [], errores=errores)


def cifrar_reportes(cfg, rutas):
    """Cifra cada reporte de la lista y muestra donde quedo la version cifrada."""
    for ruta in rutas:
        cifrado = crypto_service.cifrar_archivo(ruta, cfg["rutas"]["clave_cifrado"])
        print(f"[+] reporte cifrado (AES-256-GCM) en {cifrado}")


def analisis_completo(cfg, ruta):
    validos, errores_eventos = cargar_validos(ruta)
    errores_modulos = []
    hallazgos = list(integrity.verificar(ruta, cfg)["hallazgos"])
    red = network_analyzer.analizar(validos, cfg)
    hallazgos += red
    hallazgos += payload_analyzer.analizar(validos, cfg)
    hallazgos += evasion_detector.analizar(validos, cfg)
    artefactos, _ = hardening_audit.auditar_artefactos(cfg, errores=errores_modulos)
    indicadores = [h for h in red if h["regla"] == "PER-01"]
    hallazgos += artefactos + hardening_audit.corroborar(indicadores, artefactos, cfg)
    hallazgos += password_audit.auditar(cfg, errores=errores_modulos)
    hallazgos += privilege_audit.auditar(cfg, errores=errores_modulos)
    print(f"[+] eventos con error de formato o validacion: {len(errores_eventos)}")
    mostrar_errores(errores_modulos)
    errores = describir_errores(errores_eventos) + errores_modulos
    rutas = guardar_analisis(cfg, f"consolidado_{Path(ruta).stem}", ruta, hallazgos, validos,
                             con_json=True, errores=errores)
    # el cifrado es el ultimo paso: si falla (por ejemplo, falta la biblioteca), el reporte
    # en texto ya quedo guardado y el error se muestra sin detener el programa
    try:
        cifrar_reportes(cfg, rutas)
    except crypto_service.ErrorCifrado as error:
        print(f"[!] el reporte no se pudo cifrar: {error}")


def opcion_cifrar(cfg, ruta):
    rutas = [r for r in rutas_reporte_final(cfg, ruta) if r.exists()]
    if not rutas:
        print("[!] no hay reporte final de este archivo; ejecute primero la opcion 7")
        return
    try:
        cifrar_reportes(cfg, rutas)
    except crypto_service.ErrorCifrado as error:
        print(f"[!] {error}")


def opcion_descifrar(cfg, ruta):
    """Descifra el reporte final y compara su SHA-256 con el reporte original."""
    encontrado = False
    for original in rutas_reporte_final(cfg, ruta):
        cifrado = original.with_name(original.name + crypto_service.EXTENSION)
        if not cifrado.exists():
            continue
        encontrado = True
        try:
            descifrado = crypto_service.descifrar_archivo(cifrado, cfg["rutas"]["clave_cifrado"])
        except crypto_service.ErrorCifrado as error:
            print(f"[!] {cifrado.name}: {error}")
            continue
        print(f"[+] reporte descifrado en {descifrado}")
        if original.exists():
            iguales = (hashlib.sha256(original.read_bytes()).hexdigest()
                       == hashlib.sha256(descifrado.read_bytes()).hexdigest())
            print(f"[+] SHA-256 igual al reporte original: {'si' if iguales else 'no'}")
    if not encontrado:
        print("[!] no hay reporte cifrado de este archivo; ejecute primero la opcion 7 o la 10")


ACCIONES = {
    "1": opcion_ingesta,
    "2": opcion_integridad,
    "3": opcion_red,
    "4": opcion_patrones,
    "5": opcion_persistencia,
    "6": opcion_contrasenas,
    "7": analisis_completo,
    "8": opcion_evasion,
    "9": opcion_privilegios,
    "10": opcion_cifrar,
    "11": opcion_descifrar,
}


def mostrar_menu():
    print("\n[+] menu")
    for numero, nombre in MENU.items():
        print(f"[{numero}] {nombre}")


def main():
    try:
        cfg = configuracion.cargar()
    except configuracion.ErrorConfiguracion as error:
        print(f"[!] configuracion invalida: {error}")
        sys.exit(1)

    argumentos = sys.argv[1:]
    if "--completo" in argumentos:
        texto = next((a for a in argumentos if a != "--completo"), RUTA_PREDETERMINADA)
        try:
            analisis_completo(cfg, resolver_ruta(texto))
        except Exception as error:
            print(f"[!] error: {error}")
            sys.exit(1)
        return

    texto = input(f"[+] ruta del archivo de eventos [{RUTA_PREDETERMINADA}]: ").strip()
    ruta = resolver_ruta(texto or RUTA_PREDETERMINADA)
    print(f"[+] archivo recibido: {ruta}")

    while True:
        mostrar_menu()
        opcion = input("[+] elige una opcion: ").strip()
        if opcion == "0":
            print("[+] salida")
            break
        if opcion not in ACCIONES:
            print("[!] opcion no valida")
            continue
        try:
            ACCIONES[opcion](cfg, ruta)
        except Exception as error:  # el menu no debe caerse por un error de un modulo
            print(f"[!] error: {error}")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        # Ctrl+C o fin de la entrada: se cierra sin mostrar un traceback
        print("\n[+] programa cerrado por el usuario")
