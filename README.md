# CyberGuard Analyzer

Herramienta de linea de comandos en Python para analizar evidencia de laboratorio:
trafico de red, artefactos de configuracion simulados, contrasenas sinteticas y un dataset
simulado de permisos y reglas sudo. Al final genera un reporte y lo cifra con AES-256-GCM.

No se conecta a redes, no prueba contrasenas contra sistemas reales y no ejecuta ninguna carga.
Todo lo que analiza son archivos locales con datos inventados.

## Requisitos

- Python 3.10 o superior.
- Una sola biblioteca externa: `cryptography` (para cifrar el reporte final).

```bash
pip install -r requirements.txt
```

Si `cryptography` no esta instalada, todas las opciones funcionan menos el cifrado, que muestra
un mensaje con la instruccion de instalacion.

## Estructura

```
main.py                   menu de linea de comandos y modo --completo
configuracion.py          lee config/reglas.json y valida secciones, tipos y rangos
ingestion.py              lee el archivo de eventos (csv.reader, valores originales)
validation.py             valida campos (ipaddress), escapa caracteres de control
network_analyzer.py       RED-01 a RED-07 y PER-01
payload_analyzer.py       PAT-01: cargas simuladas (ruta original y decodificada)
evasion_detector.py       EVA-01 a EVA-03: Base64, ofuscacion y codificacion en capas
hardening_audit.py        PER-02, PER-03 y PER-04 sobre artefactos simulados
privilege_audit.py        PRI-01 a PRI-04: SUID/SGID, permisos debiles y sudo NOPASSWD
password_audit.py         PWD-01 a PWD-06 (nunca muestra contrasenas)
integrity.py              INT-01 e INT-02 con linea base firmada (HMAC-SHA256)
risk_engine.py            puntuacion, prioridad por IP y clasificacion de eventos
reporting.py              reportes TXT y JSON en output/
crypto_service.py         cifra y descifra el reporte final (AES-256-GCM)
config/reglas.json        reglas, niveles, pesos, umbrales, listas y rutas
input/                    eventos de prueba (sinteticos): trafico_laboratorio.csv,
                          eventos_prueba.txt y eventos_avance1.txt (archivo del Avance 1)
data/artefactos/          crontab, authorized_keys, systemd y bashrc simulados
data/contrasenas/         contrasenas, diccionario y hashes sinteticos
data/privilegios/         permisos.csv y sudoers_simulado.txt (equipo simulado 10.0.0.8)
tests/test_cyberguard.py  50 pruebas automaticas (CP-01 a CP-35 y CP-38 a CP-52)
output/                   reportes generados; solo se versionan los consolidados de ejemplo
```

## Uso

Menu interactivo:

```bash
python3 main.py
```

Analisis completo sin menu (genera el reporte final y lo cifra):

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
| 7 | Analisis completo, reporte final y cifrado | `output/reporte_consolidado_<nombre>.txt`, `.json` y sus copias `.cifrado` |
| 8 | Deteccion de evasion | `output/reporte_evasion.txt` |
| 9 | Auditoria de privilegios | `output/reporte_privilegios.txt` |
| 10 | Cifrar el reporte final (si ya existe) | `...txt.cifrado` y `...json.cifrado` |
| 11 | Descifrar el reporte final y comparar su SHA-256 con el original | `..._descifrado.txt` y `..._descifrado.json` |
| 0 | Salir | |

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

## Formato de los datos de privilegios

`data/privilegios/permisos.csv` imita la salida de `ls -l` de un equipo simulado:

```
ruta,modo,propietario,equipo
/usr/bin/find,4755,root,10.0.0.8
```

`modo` va en octal, como en `chmod`. 4000 es SUID, 2000 es SGID, 0002 es "cualquiera escribe"
y 0004 es "cualquiera lee". `sudoers_simulado.txt` es una copia inventada de `/etc/sudoers`.

## Manejo de errores

El programa no se detiene por una entrada mala:

- Un archivo inexistente, una carpeta, una extension no permitida, un archivo vacio, binario,
  de mas de 5 MB o con encabezado incorrecto se informa con un mensaje claro.
- Una linea con columnas de mas o de menos, o con datos invalidos, se lista con su numero de linea
  y el resto del archivo se analiza igual.
- Si falta un artefacto, un archivo de contrasenas o de privilegios, o una linea tiene formato
  incorrecto (por ejemplo un modo `9755`), se anota en "Errores de entrada controlados" del reporte y se sigue.
- Si `config/reglas.json` esta incompleto o tiene un valor numerico con tipo o rango incorrecto,
  el programa no arranca y dice que parametro fallo y que valores se permiten.
- Si el reporte cifrado fue alterado o la clave no coincide, el descifrado falla con un mensaje y
  no se escribe ningun archivo.
- Ctrl+C o el fin de la entrada cierran el programa sin mostrar un traceback.

## Reglas y configuracion

Todas las reglas, niveles, pesos, umbrales, listas y rutas estan en `config/reglas.json`.
Para desactivar una regla sin tocar el codigo, cambiar su campo `"activa"` a `false`.

Al iniciar, `configuracion.py` revisa el tipo y el rango de cada valor numerico:

| Parametro | Tipo | Rango permitido |
|---|---|---|
| `reglas.<ID>.peso` | entero | 1 a 10 |
| `riesgo.pesos_nivel.*` | entero | 1 a 100, y informativo < sospechoso < critico |
| `riesgo.puntaje_referencia` | entero | 1 a 100000 |
| `riesgo.factor_reglas_distintas` | numero | 0 a 1 |
| `riesgo.niveles_globales.*` | entero | 0 a 100, uno tiene que empezar en 0 y sin repetidos |
| `umbrales.ventana_escaneo_s`, `ventana_login_s` | entero | 1 a 86400 |
| `umbrales.puertos_escaneo` | entero | 2 a 65535 |
| `umbrales.intentos_login` | entero | 2 a 1000 |
| `umbrales.bytes_exfiltracion` | entero | 1 a 10^12 |
| `umbrales.longitud_clave` | entero | 1 a 128 |
| `umbrales.tipos_clave` | entero | 1 a 4 |
| `umbrales.capas_codificacion` | entero | 2 a 10 |
| `umbrales.longitud_minima_base64` | entero | 8 a 4096 |
| `umbrales.red_esperada` | texto | red valida para `ipaddress` |
| `listas.puertos_http`, claves de `puertos_inseguros` | entero | 1 a 65535 |

`true`, `false`, textos como `"2"`, `NaN` e `Infinity` se rechazan aunque Python los pueda
convertir a numero.

## Cifrado del reporte final

- Algoritmo: AES-256-GCM con la biblioteca `cryptography`. GCM cifra y ademas detecta cualquier cambio.
- Clave: 32 bytes aleatorios (modulo `secrets`) en `~/.cyberguard/clave_reporte.key`, fuera del
  repositorio, con permisos 600. Es distinta de la clave HMAC de integridad.
- Al cifrar, si la clave no existe se crea. Al descifrar nunca se crea: sin la clave original no se puede leer el reporte.
- Formato del archivo: `CGA1` + nonce de 12 bytes + texto cifrado + etiqueta de 16 bytes.
  El nonce es nuevo en cada cifrado.
- Importante: si se borra la clave, los reportes cifrados con ella no se pueden recuperar.

## Pruebas

Pruebas automaticas (50). CP-01 a CP-22 prueban las funciones del Avance 2; CP-23 a CP-35
los errores corregidos en su revision; CP-38 a CP-52 el proyecto final (tipos y rangos de la
configuracion, evasion, privilegios, cifrado y flujo completo):

```bash
python3 -m unittest discover -s tests -v
```

Pruebas manuales:

- **CP-36:** ejecutar `python3 main.py`, responder la ruta y elegir la opcion `99`.
  Debe aparecer `[!] opcion no valida` y el menu debe volver a mostrarse.
- **CP-37:** ejecutar `python3 main.py input/trafico_laboratorio.csv --completo`.
  Deben generarse los reportes `.txt`, `.json` y sus copias `.cifrado`
  (indice 81/100 CRITICO, 53 hallazgos).
- **CP-53:** en el menu, elegir la opcion 11 despues de la 7. Debe decir
  `SHA-256 igual al reporte original: si` para el TXT y el JSON.
- **CP-54:** cambiar `"peso": 2` de RED-01 por `"peso": -2` en `config/reglas.json` y ejecutar
  `python3 main.py`. Debe salir `[!] configuracion invalida: 'RED-01.peso' esta fuera de rango`
  y el programa no debe arrancar. Despues, volver a dejar el valor en 2.

## Datos de prueba

Todos los datos son sinteticos:

- IP internas inventadas (10.0.0.0/24).
- IP externas de documentacion: 198.51.100.0/24 y 203.0.113.0/24 (RFC 5737).
- Llaves SSH falsas, contrasenas creadas para la practica y permisos de un equipo simulado.
- Las lineas 71 a 77 de `trafico_laboratorio.csv` son muestras de evasion (71 a 75) y dos casos
  negativos (76 y 77) agregados para el proyecto final.

## Linea base de integridad

`output/linea_base.txt` guarda el hash SHA-256 de cada evidencia y lo firma con HMAC-SHA256.
La clave se crea una sola vez en `~/.cyberguard/clave_hmac.key`, fuera del repositorio.
Las dos rutas se pueden cambiar en `config/reglas.json` (`rutas.linea_base` y `rutas.clave_hmac`).
En macOS y Linux la clave y la linea base quedan con permisos 600 y la carpeta de la clave con 700.

- Si la linea base no se puede leer, no tiene firma o la firma no coincide, el programa informa `ERROR_LINEA_BASE` y no escribe ninguna referencia nueva.
- Si la clave no existe pero la linea base si, el programa tampoco crea una clave nueva.
- Como `trafico_laboratorio.csv` se amplio para el proyecto final, la linea base del Avance 2 se
  guardo como `output/linea_base_avance2.bak` y se genero una nueva en la primera ejecucion.

## Limitaciones

- Cada evento de red debe estar en una sola linea y los archivos no pueden pasar de 5 MB.
- La deteccion de evasion cubre Base64, codificacion URL en capas, entidades HTML, escapes `\x`/`%u`,
  comentarios SQL y espacios variables. Otras formas (por ejemplo concatenar cadenas en JavaScript) no se detectan.
- La auditoria de privilegios revisa un dataset simulado, no el sistema de archivos real.
- Las claves HMAC y de cifrado estan en el mismo equipo que los reportes: protegen contra quien
  no tiene acceso a la clave, no contra quien controla todo el equipo.
- El indice de riesgo depende del puntaje de referencia (1000): sirve para comparar ejecuciones con la misma configuracion.
