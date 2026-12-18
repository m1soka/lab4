#!/usr/bin/env python3
"""Prueba de autenticidad AES-GCM del Laboratorio 4.

Usa la misma función `resolver` que el descifrador principal. Comprueba
la captura original y altera un solo bit del último byte del tag AES-GCM
de la trama 2, en una copia temporal del PCAP. No modifica los originales.

Uso: py -3 probar_integridad.py
Requiere resolver_actividad2.py y los archivos del profesor en la misma carpeta.
"""
from pathlib import Path
from tempfile import TemporaryDirectory

from resolver_actividad2 import AES_MARKER, resolver, tramas_tcp

CARPETA = Path(__file__).resolve().parent
CAPTURA = CARPETA / "transacciones_cifradas.pcap"
PRIVADA = CARPETA / "clave_privada.pem"
PUBLICA = CARPETA / "clave_publica.pem"


def alterar_tag_en_copia(original: bytes) -> bytes:
    """Altera exactamente un bit del tag de la trama AES-GCM 2."""
    for numero, carga, fin, relleno in tramas_tcp(original):
        if numero > 2:
            break
        if numero != 2:
            continue
        if not carga.startswith(AES_MARKER) or len(carga) < len(AES_MARKER) + 12 + 16:
            raise ValueError("La trama 2 no contiene una carga AES-GCM valida")
        if relleno:
            raise ValueError("No se pudo localizar el tag al final de la trama 2")
        datos = bytearray(original)
        datos[fin - 1] ^= 1
        return bytes(datos)
    raise ValueError("No se encontro la trama 2")


def main():
    for archivo in (CAPTURA, PRIVADA, PUBLICA):
        if not archivo.is_file():
            raise FileNotFoundError(f"Falta archivo: {archivo.name}")

    _, _, _, transacciones, _ = resolver(CAPTURA, PRIVADA, PUBLICA)
    if len(transacciones) != 40:
        raise AssertionError(f"Se esperaban 40 transacciones, se recuperaron {len(transacciones)}")
    print("PRUEBA 1 - Captura original: PASS")
    print("  Transacciones AES-GCM autenticadas: 40/40")

    copia_modificada = alterar_tag_en_copia(CAPTURA.read_bytes())
    with TemporaryDirectory(prefix="lab4_integridad_") as directorio:
        archivo_temporal = Path(directorio) / "captura_modificada_temporal.pcap"
        archivo_temporal.write_bytes(copia_modificada)
        try:
            resolver(archivo_temporal, PRIVADA, PUBLICA)
        except ValueError as exc:
            if "autenticaci" not in str(exc).lower() or "trama 2" not in str(exc).lower():
                raise AssertionError(f"Fallo inesperado: {exc}") from exc
        else:
            raise AssertionError("FALLO: el programa acepto un tag AES-GCM alterado")

    print("PRUEBA 2 - Tag AES-GCM modificado (trama 2): PASS")
    print("  Resultado esperado: autenticacion rechazada (InvalidTag)")
    print("RESULTADO FINAL: PASS (integridad y autenticidad verificadas)")
    print("Los archivos originales no fueron modificados.")


if __name__ == "__main__":
    main()
