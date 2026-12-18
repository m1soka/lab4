# Laboratorio de integridad de mensajes

¿Cómo distinguir un mensaje alterado de una trama incompleta? Este laboratorio en Python analiza registros PCAP y comprueba la autenticidad de mensajes cifrados. Las pruebas construyen una captura sintética en memoria y ejecutan el mismo lector y descifrador que los scripts originales.

## Ejecutar las pruebas

Desde la raíz del repositorio, con Python 3.12 en Linux o macOS

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip check
python -m unittest discover -s "evidencia lab" -v
```

En Windows se puede usar `py -3.12 -m venv .venv` y ejecutar los comandos de Python con `.venv\Scripts\python.exe`. [GitHub Actions](.github/workflows/integridad.yml) ejecuta la suite en Linux en cada envío de cambios y pull request.

## Flujo de verificación

1. El lector identifica la carga TCP de cada trama IPv4. El primer mensaje del ejemplo contiene una sal de 16 bytes y un PIN cifrado con RSA-OAEP, SHA-256 y MGF1 con SHA-256.
2. El receptor deriva una clave de 32 bytes con scrypt (`N=16384`, `r=8`, `p=1`). Las pruebas construyen los mensajes con `hashlib.scrypt` y el receptor usa `cryptography`.
3. AES-GCM autentica cada mensaje con un nonce de 12 bytes y una etiqueta de 16 bytes. Solo se interpreta el texto como UTF-8 después de autenticarlo.

La [suite](evidencia%20lab/test_integridad.py) genera un par RSA de 2048 bits por ejecución y una sal y un PIN por caso. Los mensajes de un mismo caso usan nonces distintos. Las claves, los mensajes y la captura permanecen en memoria. La suite no abre imágenes del laboratorio ni necesita archivos externos.

| Caso | Resultado esperado |
| --- | --- |
| Dos mensajes válidos | Se conserva el texto y el orden de las tramas |
| Etiqueta de contexto OAEP distinta | RSA rechaza el descifrado |
| Cambio de un bit en la sal | Falla la autenticación AES-GCM |
| Cambio de un bit en la etiqueta GCM de la segunda trama | Se rechaza la copia y el original permanece intacto |
| Registro PCAP truncado | El lector detecta la falta de bytes antes del descifrado |
| Carga AES-GCM demasiado corta | El script rechaza modificarla |
| Relleno al final de la trama | El script evita confundir el relleno con la etiqueta |

## Corrección y límites

Antes, [la función que modifica la copia](evidencia%20lab/probar_integridad.py) consultaba un archivo fijo para validar la segunda trama aunque recibiera la captura por parámetro. Una prueba de regresión preparada con asistencia de IA bloquea las lecturas externas y compara la copia completa con los bytes esperados. Ahora la función utiliza el [lector compartido](evidencia%20lab/resolver_actividad2.py) sobre la entrada recibida.

La prueba reproduce el formato académico. El PIN de cuatro cifras tiene poca entropía incluso con scrypt. Cada mensaje debe caber en una carga TCP y el lector admite PCAP clásico sin reensamblado de fragmentos IPv4. Los ejemplos omiten la validación de sumas de comprobación de red. La suite comprueba el procesamiento de mensajes y sus errores, sin certificar un protocolo para producción.

Las interfaces originales se conservan para el ejercicio local. Pueden mostrar resultados descifrados. No compartas sus salidas con datos reales ni subas claves o capturas privadas.
