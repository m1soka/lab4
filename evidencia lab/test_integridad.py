"""Pruebas de integración del formato del laboratorio sin archivos externos."""

import hashlib
from pathlib import Path
import secrets
import struct
import unittest
from unittest.mock import Mock, patch

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from probar_integridad import alterar_tag_en_copia
from resolver_actividad2 import AES_MARKER, RSA_MARKER, resolver


def archivo_en_memoria(datos):
    ruta = Mock(spec=Path)
    ruta.read_bytes.return_value = datos
    return ruta


def captura(*cargas, relleno_final=b""):
    """PCAP mínimo LINKTYPE_IPV4 con los campos que interpreta el lector."""
    datos = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 228))
    for numero, carga in enumerate(cargas, 1):
        cabecera = bytearray(40)
        cabecera[0] = 0x45  # IPv4, 20 bytes
        cabecera[9] = 6  # TCP
        cabecera[32] = 0x50  # Cabecera TCP de 20 bytes
        largo = len(cabecera) + len(carga)
        struct.pack_into(">H", cabecera, 2, largo)
        relleno = relleno_final if numero == len(cargas) else b""
        registro = largo + len(relleno)
        datos.extend(struct.pack("<IIII", 0, 0, registro, registro))
        datos.extend(cabecera)
        datos.extend(carga)
        datos.extend(relleno)
    return bytes(datos)


class IntegridadTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        par = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.publica = par.public_key()
        cls.pem_privada = archivo_en_memoria(par.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
        cls.pem_publica = archivo_en_memoria(cls.publica.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ))

    def setUp(self):
        self.pin = f"{secrets.randbelow(10000):04d}".encode("ascii")
        self.sal = secrets.token_bytes(16)
        self.sobre = self.envolver()
        # Derivación independiente del Scrypt de cryptography usado por resolver.
        clave = hashlib.scrypt(self.pin, salt=self.sal, n=2**14, r=8, p=1, dklen=32)
        aes = AESGCM(clave)
        self.mensajes = []
        for indice, texto in enumerate(("Medición de prueba", "Fin")):
            nonce = indice.to_bytes(12, "big")  # Único por clave efímera
            self.mensajes.append(AES_MARKER + nonce + aes.encrypt(nonce, texto.encode(), None))

    def envolver(self, etiqueta=None):
        oaep = padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=etiqueta,
        )
        return RSA_MARKER + self.sal + self.publica.encrypt(self.pin, oaep)

    def leer(self, datos):
        return resolver(archivo_en_memoria(datos), self.pem_privada, self.pem_publica)

    def test_dos_mensajes_autenticados_en_orden(self):
        numero, sal, pin, textos, total = self.leer(captura(self.sobre, *self.mensajes))
        self.assertEqual((numero, total), (1, 3))
        self.assertEqual(sal, self.sal)
        self.assertTrue(pin.encode() == self.pin)
        self.assertEqual(textos, [(2, "Medición de prueba"), (3, "Fin")])

    def test_oaep_rechaza_etiqueta_distinta(self):
        with self.assertRaises(ValueError):
            self.leer(captura(self.envolver(b"otro contexto"), *self.mensajes))

    def test_sal_distinta_invalida_autenticacion(self):
        cambio = bytearray(self.sobre)
        cambio[len(RSA_MARKER)] ^= 1
        with self.assertRaisesRegex(ValueError, "Trama 2: autenticación") as rechazo:
            self.leer(captura(cambio, *self.mensajes))
        self.assertIsInstance(rechazo.exception.__cause__, InvalidTag)

    def test_tag_alterado_solo_en_la_segunda_trama(self):
        original = captura(self.sobre, *self.mensajes)
        with patch.object(Path, "read_bytes", side_effect=AssertionError("Lectura externa")):
            copia = alterar_tag_en_copia(original)
        esperado = bytearray(self.mensajes[0])
        esperado[-1] ^= 1
        self.assertEqual(copia, captura(self.sobre, esperado, self.mensajes[1]))
        self.assertEqual(original, captura(self.sobre, *self.mensajes))
        with self.assertRaisesRegex(ValueError, "Trama 2: autenticación") as rechazo:
            self.leer(copia)
        self.assertIsInstance(rechazo.exception.__cause__, InvalidTag)

    def test_registro_incompleto_se_rechaza_antes_del_descifrado(self):
        with self.assertRaisesRegex(ValueError, "PCAP truncado"):
            self.leer(captura(self.sobre, *self.mensajes)[:-1])

    def test_no_modifica_una_trama_sin_tag_completo(self):
        with self.assertRaisesRegex(ValueError, "trama 2"):
            alterar_tag_en_copia(captura(self.sobre, AES_MARKER + bytes(27)))

    def test_no_confunde_relleno_con_tag(self):
        datos = captura(self.sobre, self.mensajes[0], relleno_final=b"\x00")
        with self.assertRaisesRegex(ValueError, "tag al final"):
            alterar_tag_en_copia(datos)
