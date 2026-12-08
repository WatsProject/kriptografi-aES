"""
pesan.py - Enkripsi/dekripsi pesan teks.
Teks -> byte (UTF-8) -> AES-GCM -> Base64 (agar bisa ditampilkan sebagai teks).
"""
import base64
import binascii

from aes_crypto import enkripsi, dekripsi, KunciSalahError


def enkripsi_teks(pesan: str, password: str) -> str:
    if not pesan:
        raise ValueError("Pesan tidak boleh kosong")
    paket = enkripsi(pesan.encode("utf-8"), password)   # teks -> byte -> terenkripsi
    return base64.b64encode(paket).decode("ascii")      # byte -> teks Base64


def dekripsi_teks(teks_b64: str, password: str) -> str:
    try:
        paket = base64.b64decode(teks_b64.strip(), validate=True)
    except (binascii.Error, ValueError):
        raise KunciSalahError("Format ciphertext bukan Base64 yang valid")
    return dekripsi(paket, password).decode("utf-8")
