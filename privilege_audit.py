"""PRI-01 a PRI-04: auditoria defensiva de privilegios sobre un dataset simulado.

No se revisa el equipo real ni se explota nada. Se leen dos archivos de laboratorio que
imitan lo que un administrador obtendria con "ls -l" o "find -perm" y con /etc/sudoers:

  data/privilegios/permisos.csv
      ruta,modo,propietario,equipo
      /usr/bin/find,4755,root,10.0.0.8

      'modo' son los permisos en octal (como en chmod). Los digitos significan:
        4000 = SUID (el programa corre con los permisos de su dueno, por ejemplo root)
        2000 = SGID (corre con los permisos del grupo)
        0002 = cualquier usuario puede escribir el archivo
        0004 = cualquier usuario puede leer el archivo

  data/privilegios/sudoers_simulado.txt
      Copia inventada de /etc/sudoers.

Reglas:
  PRI-01  Binario con SUID o SGID que no esta en la lista de permitidos.
  PRI-02  Archivo que cualquier usuario puede escribir, fuera de las carpetas temporales.
  PRI-03  Archivo sensible (por ejemplo /etc/shadow o una llave SSH privada) que otros
          usuarios pueden leer o escribir.
  PRI-04  Regla sudo que permite TODOS los comandos sin contrasena (NOPASSWD: ALL).

Las lineas con errores (modo que no es octal, columnas faltantes) se anotan en 'errores'
y se sigue con las demas: un dato malo no detiene la auditoria.
"""
import csv
from pathlib import Path

import risk_engine
from validation import escapar_control

COLUMNAS = ["ruta", "modo", "propietario", "equipo"]
SUID, SGID = 0o4000, 0o2000
ESCRIBIR_OTROS, LEER_OTROS = 0o002, 0o004
MODO_MAXIMO = 0o7777


def _anotar(errores, mensaje):
    if errores is not None:
        errores.append(mensaje)


def leer_modo(texto):
    """Convierte '4755' en un numero. Devuelve None si no es un modo octal valido."""
    texto = (texto or "").strip()
    if not texto or not texto.isascii() or any(c not in "01234567" for c in texto):
        return None
    modo = int(texto, 8)
    return modo if modo <= MODO_MAXIMO else None


def revisar_permisos(ruta_csv, cfg, errores=None):
    """Aplica PRI-01, PRI-02 y PRI-03 a cada fila de permisos.csv."""
    listas = cfg["listas"]
    hallazgos = []
    try:
        with open(ruta_csv, newline="", encoding="utf-8-sig") as archivo:
            lector = csv.reader(archivo)
            encabezado = next(lector, None)
            if [c.strip() for c in (encabezado or [])] != COLUMNAS:
                _anotar(errores, f"{ruta_csv.name} tiene un encabezado incorrecto (se esperaba {','.join(COLUMNAS)})")
                return []
            filas = list(lector)
    except (OSError, UnicodeDecodeError, csv.Error) as error:
        _anotar(errores, f"No se pudo leer {ruta_csv.name}: {error}")
        return []

    for numero, fila in enumerate(filas, start=2):  # la linea 1 es el encabezado
        if not fila or not "".join(fila).strip() or fila[0].lstrip().startswith("#"):
            continue
        if len(fila) != len(COLUMNAS):
            _anotar(errores, f"{ruta_csv.name} linea {numero}: se esperaban 4 columnas y hay {len(fila)}")
            continue
        ruta, texto_modo, propietario, equipo = (c.strip() for c in fila)
        modo = leer_modo(texto_modo)
        if modo is None:
            _anotar(errores, f"{ruta_csv.name} linea {numero}: modo no valido '{escapar_control(texto_modo)}'")
            continue

        extra = {"archivo": ruta_csv.name, "equipo": equipo}
        original = [f"{ruta_csv.name} linea {numero}: {','.join(fila)}"]
        origen = f"{escapar_control(ruta)} (modo {texto_modo}, dueno {propietario}, equipo {equipo})"

        if modo & (SUID | SGID) and ruta not in listas["binarios_suid_permitidos"]:
            bit = "SUID" if modo & SUID else "SGID"
            risk_engine.agregar(hallazgos, cfg, "PRI-01", f"{origen}: {bit} no autorizado",
                                lineas=[numero], originales=original, extra=extra)

        sensible = any(patron in ruta for patron in listas["archivos_sensibles"])
        temporal = any(ruta.startswith(carpeta) for carpeta in listas["carpetas_temporales"])
        if sensible and modo & (ESCRIBIR_OTROS | LEER_OTROS):
            risk_engine.agregar(hallazgos, cfg, "PRI-03", f"{origen}: archivo sensible accesible para otros usuarios",
                                lineas=[numero], originales=original, extra=extra)
        elif modo & ESCRIBIR_OTROS and not temporal:
            risk_engine.agregar(hallazgos, cfg, "PRI-02", f"{origen}: cualquier usuario puede escribirlo",
                                lineas=[numero], originales=original, extra=extra)
    return hallazgos


def revisar_sudoers(ruta_sudoers, cfg, errores=None):
    """PRI-04: busca reglas con NOPASSWD que permiten ALL (todos los comandos)."""
    hallazgos = []
    try:
        texto = ruta_sudoers.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        _anotar(errores, f"No se pudo leer {ruta_sudoers.name}: {error}")
        return []

    for numero, linea in enumerate(texto.splitlines(), start=1):
        limpia = linea.strip()
        if not limpia or limpia.startswith("#") or "NOPASSWD:" not in limpia:
            continue
        # lo que va despues de NOPASSWD: es la lista de comandos permitidos, separados por coma
        comandos = [c.strip() for c in limpia.split("NOPASSWD:", 1)[1].split(",")]
        if "ALL" in comandos:
            usuario = limpia.split()[0]
            texto_hallazgo = (f"{ruta_sudoers.name} linea {numero}: '{escapar_control(usuario)}' "
                              f"puede ejecutar cualquier comando como root sin contrasena")
            risk_engine.agregar(hallazgos, cfg, "PRI-04", texto_hallazgo, lineas=[numero],
                                originales=[f"{ruta_sudoers.name} linea {numero}: {linea}"],
                                extra={"archivo": ruta_sudoers.name})
    return hallazgos


def auditar(cfg, carpeta=None, errores=None):
    """Revisa permisos.csv y sudoers_simulado.txt. Devuelve la lista de hallazgos."""
    carpeta = Path(carpeta or cfg["rutas"]["privilegios"])
    hallazgos = revisar_permisos(carpeta / "permisos.csv", cfg, errores)
    hallazgos += revisar_sudoers(carpeta / "sudoers_simulado.txt", cfg, errores)
    return hallazgos
