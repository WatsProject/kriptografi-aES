"""
aes_crypto.py - Modul inti enkripsi/dekripsi AES-256 mode GCM.

Format paket hasil enkripsi (disimpan berurutan):
    salt (16 byte) + nonce (12 byte) + tag (16 byte) + ciphertext
"""
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes

# Ukuran tiap bagian paket (dalam byte)
UKURAN_SALT = 16
UKURAN_NONCE = 12
UKURAN_TAG = 16
UKURAN_KUNCI = 32          # 32 byte = 256 bit  -> AES-256
JUMLAH_ITERASI = 200_000   # makin besar makin sulit ditebak (brute force)


class KunciSalahError(Exception):
    """Dilempar jika kunci salah ATAU data sudah diubah/rusak."""


def buat_kunci(password: str, salt: bytes) -> bytes:
    """Mengubah password dari pengguna menjadi kunci AES 256 bit (PBKDF2-SHA256)."""
    return PBKDF2(password, salt, dkLen=UKURAN_KUNCI,
                  count=JUMLAH_ITERASI, hmac_hash_module=SHA256)


def enkripsi(data: bytes, password: str) -> bytes:
    """Mengenkripsi data (byte) dan mengembalikan paket salt+nonce+tag+ciphertext."""
    if not password:
        raise ValueError("Kunci tidak boleh kosong")

    salt = get_random_bytes(UKURAN_SALT)     # acak, agar kunci beda tiap enkripsi
    nonce = get_random_bytes(UKURAN_NONCE)   # acak, tidak boleh dipakai ulang
    kunci = buat_kunci(password, salt)

    cipher = AES.new(kunci, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(data)   # tag = penanda keaslian

    return salt + nonce + tag + ciphertext


def dekripsi(paket: bytes, password: str) -> bytes:
    """Mendekripsi paket hasil enkripsi(). Gagal jika kunci salah atau data diubah."""
    if not password:
        raise ValueError("Kunci tidak boleh kosong")

    ukuran_header = UKURAN_SALT + UKURAN_NONCE + UKURAN_TAG
    if len(paket) < ukuran_header:
        raise KunciSalahError("Data terenkripsi tidak valid (terlalu pendek)")

    # Memisahkan kembali bagian-bagian paket
    salt = paket[:UKURAN_SALT]
    nonce = paket[UKURAN_SALT:UKURAN_SALT + UKURAN_NONCE]
    tag = paket[UKURAN_SALT + UKURAN_NONCE:ukuran_header]
    ciphertext = paket[ukuran_header:]

    kunci = buat_kunci(password, salt)
    cipher = AES.new(kunci, AES.MODE_GCM, nonce=nonce)
    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError:
        raise KunciSalahError("Kunci salah atau data telah diubah")
