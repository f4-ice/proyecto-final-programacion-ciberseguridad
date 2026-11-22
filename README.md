# CyberGuard Analyzer

Herramienta de linea de comandos en Python para analizar evidencia de laboratorio:
trafico de red, artefactos de configuracion simulados y contrasenas sinteticas.

Solo usa la biblioteca estandar de Python. No se conecta a redes ni prueba contrasenas contra sistemas reales.

## Requisitos

- Python 3.10 o superior.
- Sin dependencias externas (ver `requirements.txt`).

## Estructura

```
main.py                   menu de linea de comandos y modo --completo
configuracion.py          lee y valida config/reglas.json
ingestion.py              lee el archivo de eventos (csv.reader, valores originales)
validation.py             valida campos (ipaddress), escapa caracteres de control
network_analyzer.py       RED-01 a RED-07 y PER-01
payload_analyzer.py       PAT-01: cargas simuladas (ruta original y decodificada)
hardening_audit.py        PER-02, PER-03 y PER-04 sobre artefactos simulados
password_audit.py         PWD-01 a PWD-06 (nunca muestra contrasenas)
integrity.py              INT-01 e INT-02 con linea base firmada (HMAC-SHA256)
risk_engine.py            puntuacion, prioridad por IP y clasificacion de eventos
reporting.py              reportes TXT y JSON en output/
config/reglas.json        reglas, niveles, pesos, umbrales, listas y rutas
input/                    eventos de prueba (sinteticos): trafico_laboratorio.csv,
                          eventos_prueba.txt y eventos_avance1.txt (archivo del Avance 1)
data/artefactos/          crontab, authorized_keys, systemd y bashrc simulados
data/contrasenas/         contrasenas, diccionario y hashes sinteticos
tests/test_cyberguard.py  35 pruebas automaticas (CP-01 a CP-35)
output/                   reportes generados; solo se versionan los consolidados de ejemplo
```

## Uso

Menu interactivo:

```bash
python3 main.py
```

Analisis completo sin menu:

```bash
python3 main.py input/trafico_laboratorio.csv --completo
```

Opciones del menu:

| Opcion | Descripcion | Reporte |
|---|---|---|
| 1 | Ingesta y validacion de eventos | `output/reporte_ingesta.txt` |
| 2 | Integridad de la evidencia (HMAC) | `output/reporte_integridad.txt` |
| 3 | Analisis de trafico de red | `output/reporte_trafico_red.txt` |
| 4 | Patrones de carga simulada | `output/reporte_patrones.txt` |
| 5 | Persistencia y artefactos | `output/reporte_persistencia.txt` |
| 6 | Auditoria de contrasenas | `output/reporte_contrasenas.txt` |
| 7 | Analisis completo | `output/reporte_consolidado_<nombre>.txt` y `.json` |
| 8 | Salir | |

## Formato del archivo de eventos

- `.txt` separado por `|` o `.csv` separado por coma. Un campo con comas va entre comillas dobles.
- Las lineas vacias y las que empiezan con `#` (aunque tengan espacios antes) se ignoran.
- La primera linea con datos es el encabezado. Se aceptan dos formatos:
  - Actual (9 columnas): `fecha,origen,destino,puerto,protocolo,flags,metodo,ruta,bytes`
  - Avance 1 (10 columnas): `fecha|ip_origen|ip_destino|puerto_origen|puerto_destino|protocolo|flags|metodo|ruta|bytes`.
    El puerto de destino se usa como `puerto` y el puerto de origen se ignora.
- Protocolos validos: TCP, UDP, HTTP y HTTPS. Metodos validos: GET, POST, PUT, DELETE, HEAD,
  OPTIONS, PATCH, TRACE, CONNECT o `-` si no es HTTP.
- Limite: 5 MB por archivo. Se aceptan archivos con BOM (por ejemplo, los que exporta Excel).

## Manejo de errores

El programa no se detiene por una entrada mala:

- Un archivo inexistente, una carpeta, una extension no permitida, un archivo vacio, binario,
  de mas de 5 MB o con encabezado incorrecto se informa con un mensaje claro.
- Una linea con columnas de mas o de menos, o con datos invalidos, se lista con su numero de linea
  y el resto del archivo se analiza igual.
- Si falta un artefacto del inventario o un archivo de contrasenas, o una linea de hashes tiene
  formato incorrecto, se anota en "Errores de entrada controlados" del reporte y se sigue.
- Si `config/reglas.json` esta incompleto (falta una seccion, una clave o un campo de una regla),
  el programa no arranca y dice exactamente que falta.
- Ctrl+C o el fin de la entrada cierran el programa sin mostrar un traceback.

## Reglas y configuracion

Todas las reglas, niveles, pesos, umbrales, listas y rutas estan en `config/reglas.json`.
Para desactivar una regla sin tocar el codigo, cambiar su campo `"activa"` a `false`.
Si falta una seccion, una regla o un nivel no valido, el programa se detiene con un mensaje claro.

## Pruebas

Pruebas automaticas (35). CP-01 a CP-22 prueban las funciones del Avance 2; CP-23 a CP-35
prueban los errores que se corrigieron en la revision (cada una falla con el codigo anterior):

```bash
python3 -m unittest discover -s tests -v
```

Pruebas manuales:

- **CP-36:** ejecutar `python3 main.py`, responder la ruta y elegir la opcion `99`.
  Debe aparecer `[!] opcion no valida` y el menu debe volver a mostrarse.
- **CP-37:** ejecutar `python3 main.py input/trafico_laboratorio.csv --completo`.
  Deben generarse `output/reporte_consolidado_trafico_laboratorio.txt` y `.json`
  (indice 81/100 CRITICO, 38 hallazgos).

## Datos de prueba

Todos los datos son sinteticos:

- IP internas inventadas (10.0.0.0/24).
- IP externas de documentacion: 198.51.100.0/24 y 203.0.113.0/24 (RFC 5737).
- Llaves SSH falsas y contrasenas creadas para la practica.

## Linea base de integridad

`output/linea_base.txt` guarda el hash SHA-256 de cada evidencia y lo firma con HMAC-SHA256.
La clave se crea una sola vez en `~/.cyberguard/clave_hmac.key`, fuera del repositorio.
Las dos rutas se pueden cambiar en `config/reglas.json` (`rutas.linea_base` y `rutas.clave_hmac`).
En macOS y Linux la clave y la linea base quedan con permisos 600 y la carpeta de la clave con 700.

- Si la linea base no se puede leer, no tiene firma o la firma no coincide, el programa informa `ERROR_LINEA_BASE` y no escribe ninguna referencia nueva.
- Si la clave no existe pero la linea base si, el programa tampoco crea una clave nueva.

## Limitaciones

- Cada evento de red debe estar en una sola linea.
- Los archivos de eventos no pueden pasar de 5 MB.
- Las firmas de patrones son de texto: una carga ofuscada de otra forma no se detecta.
- La clave HMAC esta en el mismo equipo que la linea base: protege contra cambios accidentales, no contra quien controla todo el equipo.
- El indice de riesgo depende del puntaje de referencia (600): sirve para comparar ejecuciones con la misma configuracion.

## Pendiente para el Avance 3

Cifrado del reporte final, auditoria de permisos y privilegios sobre artefactos, deteccion de evasion y pruebas de limites.
