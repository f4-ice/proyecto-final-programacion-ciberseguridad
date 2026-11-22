# Correcciones y cambios del Avance 2

Este archivo lista los errores encontrados en el repositorio entregado, las correcciones
hechas y los cambios que el documento del Avance 2 debe tener.

## 1. Errores corregidos, por archivo

Nota: estos errores corresponden al commit `ec553cb`, que es la base de esta version. La version del
Avance 1 que reviso el docente (commit `ad56040` en GitHub) ya tenia corregidos varios de ellos
(por ejemplo, el ImportError de `integrity.py` y el `validation.py` incompleto).

| Archivo | Error encontrado | Correccion |
|---|---|---|
| main.py | La opcion 3 terminaba el programa (ImportError de `integrity`). No existian la opcion de analisis completo ni `--completo`. | Menu de 8 opciones, modo `--completo` y captura de errores por opcion. |
| integrity.py | Importaba `configure_logging` y `log_security_event`, que no existen en `ingestion.py`. | Import eliminado. El modulo ya no depende de ingestion. |
| integrity.py | La linea base no tenia firma: editar un hash a mano daba "INTEGRIDAD OK". | Linea base firmada con HMAC-SHA256. Clave fuera del repositorio con permisos 600. |
| integrity.py | Una linea base danada se ignoraba y se sobrescribia con una referencia nueva. | Si la base no es legible o la firma no coincide: `ERROR_LINEA_BASE` y no se escribe nada. |
| integrity.py | No existian INT-01 ni INT-02. | Agregados. |
| network_analyzer.py | El escaneo contaba puertos solo por IP de origen: reportaba escaneos que no lo eran (CP-06). | Agrupa por origen y destino dentro de 60 s. El hallazgo guarda las lineas que lo justifican. |
| network_analyzer.py | Faltaban RED-06 (intentos repetidos de login) y RED-07 (destino fuera de la red esperada). | Agregados. |
| network_analyzer.py | Faltaba el indicador PER-01. | Agregado. Solo indica revision, no confirma persistencia. |
| network_analyzer.py | Las IP no se validaban; las severidades eran ALTA/MEDIA/BAJA y los umbrales estaban escritos en el codigo. | Validacion en `validation.py`. Niveles, pesos y umbrales en `config/reglas.json`. |
| network_analyzer.py | El bloque `__main__` apuntaba a `data/trafico_sint.csv`, que no existe. | Eliminado. El modulo solo expone funciones. |
| validation.py | El archivo era el codigo de pruebas del MVP, no el modulo de validacion. | Reescrito: validacion con `ipaddress`, escape de caracteres de control y copia limpia para mostrar. |
| ingestion.py | Era un lector generico de CSV/TXT: no conservaba los valores originales ni la linea completa. | Reescrito con `csv.reader` por linea. Guarda el valor original y la linea completa. Maneja archivos inexistentes, vacios, binarios y con encabezado incorrecto. |
| hardening_audit.py | Revisaba tuplas `tipo\|ruta\|valor` con otras reglas. No revisaba crontab, authorized_keys, systemd ni .bashrc. | Revisa los cuatro artefactos del inventario. Implementa PER-02, PER-03 y PER-04. |
| password_audit.py | No usaba diccionario, no tenia PWD-03, PWD-05 ni PWD-06 y exigia 4 tipos de caracteres (el documento dice 3). | Reglas PWD-01 a PWD-06 segun el documento. El reporte nunca muestra la contrasena. |
| risk_engine.py | Formula, niveles y pesos distintos del documento. Sin indice 0-100 ni prioridad por IP. No estaba integrado en main. | Formula del documento. Prioridad por IP y clasificacion de eventos. Usado por el analisis completo. |
| reporting.py | Generaba un archivo cifrado (de Avance 3) y no generaba JSON. | Genera TXT y JSON con resumen, puntuacion, hallazgos con ID (H-001...) y anexo por modulo. |
| test_mvp.py | Tenia un error de sintaxis (``` al final), importaba `validation` esperando `normalizar_texto` (que no existe) y solo tenia 11 pruebas. | Reemplazado por `tests/test_cyberguard.py` con 22 pruebas (CP-01 a CP-22). |
| .validation.py | Copia oculta duplicada del archivo de pruebas. | Eliminado. |
| crypto_service.py | El cifrado es del Avance 3 y no estaba en el alcance del Avance 2. Requeria `cryptography`, que no estaba declarado. | Eliminado del Avance 2. |
| output/test.txt | Ejemplo con 13 columnas; el analizador de red espera 9. | Eliminado. |
| data/input, data/output, logs/ | Carpetas vacias o que el documento no declara. | Reemplazadas por `input/`, `data/` y `output/`. |
| requirements.txt | Vacio. El documento dice que solo usa biblioteca estandar. | Documentado: sin dependencias externas. |
| __pycache__/ | Archivos compilados versionados en git. | Eliminados. Incluidos en `.gitignore`. |
| (no existia) .gitignore | Claves y reportes podian subirse al repositorio. | Agregado. |

## 2. Pendientes del documento y su estado

| Pendiente | Estado |
|---|---|
| config/reglas.json con reglas, niveles, pesos, umbrales, listas y rutas | Hecho |
| configuracion.py: validar secciones y niveles, rutas absolutas | Hecho |
| payload_analyzer.py (PAT-01) en ruta original y decodificada | Hecho |
| Seis puntos de la retroalimentacion del Avance 1 | Hecho (ver tabla 1 del documento y las pruebas CP-02, CP-03, CP-04, CP-06, CP-10, CP-13 a CP-15) |
| Integracion de todos los modulos en main.py y opcion 7 / `--completo` | Hecho |
| Reporte consolidado TXT y JSON con H-001, anexo por modulo | Hecho |
| Linea base con HMAC-SHA256 y clave fuera del repositorio | Hecho |
| Suite de pruebas con 35 casos automaticos (CP-01 a CP-35) | Hecho |
| CP-36 y CP-37 (pruebas manuales) | Documentadas en README.md |
| Cifrado del reporte, auditoria de permisos, evasion y mas pruebas | Pendiente para el Avance 3 (fuera del alcance de este avance) |

## 3. Datos de prueba: cambio importante

Los datasets originales (`eventos_prueba.txt` del Avance 1 y `trafico_laboratorio.csv`) no se entregaron
en el ZIP. Los archivos de `input/` y `data/` se recrearon a partir de la descripcion del documento.
Por eso las cifras cambian. Resultados actuales:

- `eventos_prueba.txt`: 22 registros con formato, 1 linea malformada, 16 validos y 6 con error.
- `trafico_laboratorio.csv`: 68 registros con formato, 1 malformada, 67 validos y 1 con error.
- `eventos_avance1.txt` (el archivo original del Avance 1, recuperado del historial de git): 22 registros,
  1 malformada (linea 34), 16 validos y 6 con error, y los mismos 13 hallazgos de red que verifico el docente.
  Analisis completo: 35 hallazgos, indice 68/100 (ALTO).
- Analisis completo: 38 hallazgos (16 criticos, 20 sospechosos, 2 informativos), puntaje 488, indice 81/100 (CRITICO).
- IP prioritaria: 10.0.0.22, con 101 puntos y 4 reglas distintas. Prioridad 101 x 1,75 = 176,75.

## 4. Cambios que debe hacer el documento del Avance 2

1. **Cifras y figuras.** Reemplazar la Tabla 6, las figuras 2 a 9 y el texto de resultados con las salidas nuevas (ejecutar de nuevo el programa).
2. **Lineas de los datasets.** CP-01 (lineas malformadas y validos), CP-02 y CP-03 cambian de numero de linea porque el dataset se recreo. Actualizar la Tabla 5 y la Tabla 7 con las lineas de este repositorio.
3. **CP-17 tiene un error matematico.** Con 109 puntos, el indice es round(109 / 600 x 100) = 18, no 100. Corregir el valor esperado.
4. **Tabla 2 y tests/.** La carpeta `tests/` ya existe y contiene `test_cyberguard.py`. Agregar `configuracion.py` y `payload_analyzer.py` como modulos nuevos (ya estaban en el texto). Quitar cualquier referencia a `crypto_service.py`, que ya no esta.
5. **Tabla 8 (contribuciones).** Ajustar el reparto de trabajo. Las correcciones de este avance se hicieron sobre el repositorio entregado.
6. **Seccion de uso de inteligencia artificial.** Mantenerla y mencionar que las correcciones se revisaron y probaron.

## 5. Verificacion realizada

- Las 35 pruebas automaticas pasan: `python3 -m unittest discover -s tests -v`.
- Las 13 pruebas nuevas (CP-23 a CP-35) fallan con el codigo anterior a esta revision y pasan con el corregido.
- Se introdujeron nueve errores a proposito en una copia (por ejemplo: agrupar el escaneo solo por origen, quitar la verificacion de la firma, no decodificar URL, cambiar la formula de riesgo, quitar la validacion de IP, ignorar `activa`, mostrar la contrasena). Cada uno hizo fallar al menos una prueba.
- Se ejecutaron las seis opciones del menu, la opcion invalida y el modo `--completo`. La segunda ejecucion de integridad da `OK`.

## 6. Segunda revision: errores corregidos

| # | Archivo | Error | Correccion | Prueba |
|---|---|---|---|---|
| 1 | ingestion.py | El archivo del Avance 1 (10 columnas, comentarios antes del encabezado) daba "Encabezado incorrecto". | Acepta el formato del Avance 1 y lo convierte al actual. El encabezado es la primera linea que no es comentario. | CP-23 |
| 2 | validation.py | Un puerto o bytes con un digito como `²` pasaba `isdigit()` y `int()` fallaba: se caia el analisis de todo el archivo. | `es_entero` exige digitos ASCII; la linea queda como error y el resto se analiza. | CP-24 |
| 3 | ingestion.py | Un CSV con BOM (Excel) o con un comentario con sangria se rechazaba o se contaba como malformado. | Lectura con `utf-8-sig` y comentarios con `lstrip()`. | CP-25 |
| 4 | ingestion.py | Una carpeta con extension `.csv` daba `IsADirectoryError`; no habia limite de tamano. | Error controlado para carpetas y limite de 5 MB. | CP-26 |
| 5 | network_analyzer.py | PER-01 no detectaba rutas en mayusculas (`/etc/CRON.d`). | Comparacion en minusculas. | CP-27 |
| 6 | payload_analyzer.py | No detectaba cargas codificadas dos veces ni `union+select`; una firma en mayusculas en la configuracion nunca coincidia. | Decodifica hasta 3 veces, tambien con `+` como espacio, y pasa las firmas a minusculas. | CP-28 |
| 7 | network_analyzer.py | RED-06 agrupaba solo por origen y no detectaba `/login?next=/`. | Agrupa por origen y destino y compara la ruta sin parametros. | CP-29 |
| 8 | hardening_audit.py | Un artefacto faltante detenia el analisis completo; el inventario aceptaba rutas con `../`. | El error se anota y se sigue; solo se aceptan nombres simples. Los hallazgos guardan archivo y linea. | CP-30 |
| 9 | password_audit.py | Un comentario o una linea sin formato en `hashes_laboratorio.txt` detenia todo; los hashes en mayusculas no se comparaban; los hallazgos no tenian linea. | Errores anotados, hashes en minusculas, archivo y linea en cada hallazgo. | CP-31 |
| 10 | configuracion.py | Una regla sin `activa`, `peso` o `recomendacion` causaba un `KeyError` a mitad del analisis; una carpeta como configuracion daba traceback. | Se revisan todas las claves y campos al inicio. | CP-32 |
| 11 | integrity.py | La clave se creaba legible y luego se cambiaba a 600; la carpeta quedaba 755 y la linea base 644. Las rutas estaban fijas en el codigo. | Clave creada directamente con 600, carpeta 700, linea base 600. Rutas en `config/reglas.json`. | CP-33 |
| 12 | reporting.py y risk_engine.py | El reporte escribia el factor 0.25 fijo; la clasificacion de eventos podia mezclar lineas de otros archivos; los errores de entrada no salian en el reporte. | Factor leido de la configuracion, clasificacion solo con hallazgos de trafico y seccion de errores. | CP-34 |
| 13 | main.py | Ctrl+C o el fin de la entrada mostraban un traceback; `--completo` con error salia con codigo 0. | Cierre controlado y codigo de salida 1 si falla. | CP-35 |
| 14 | validation.py | `copia_limpia` no se usaba. | La opcion 1 lista los campos con caracteres no permitidos y su copia limpia. | CP-03 |
| 15 | .gitignore | No se versionaba ningun reporte de ejemplo, pero la entrega lo pide. | Se versionan los consolidados de `trafico_laboratorio` y `eventos_avance1`. | - |
