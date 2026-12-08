"""
berkas.py - Enkripsi/dekripsi file dokumen (PDF, DOCX, TXT).
File dibaca sebagai BINER ("rb") agar seluruh byte terproses tanpa berubah.
"""
import os

from aes_crypto import enkripsi, dekripsi

FORMAT_DIDUKUNG = (".pdf", ".docx", ".txt")
EKSTENSI_ENKRIPSI = ".enc"


def enkripsi_file(path_asal: str, password: str, path_hasil: str = None) -> str:
    """Mengenkripsi file. Default hasil: <nama file asli>.enc. Mengembalikan path hasil."""
    if not os.path.isfile(path_asal):
        raise FileNotFoundError(f"File tidak ditemukan: {path_asal}")

    ekstensi = os.path.splitext(path_asal)[1].lower()
    if ekstensi not in FORMAT_DIDUKUNG:
        raise ValueError(
            f"Format '{ekstensi}' tidak didukung. Gunakan: {', '.join(FORMAT_DIDUKUNG)}")

    if path_hasil is None:
        path_hasil = path_asal + EKSTENSI_ENKRIPSI

    with open(path_asal, "rb") as f:
        data = f.read()
    with open(path_hasil, "wb") as f:
        f.write(enkripsi(data, password))
    return path_hasil


def dekripsi_file(path_asal: str, password: str, path_hasil: str = None) -> str:
    """Mendekripsi file .enc. Default hasil: nama tanpa .enc, diberi awalan 'hasil_'."""
    if not os.path.isfile(path_asal):
        raise FileNotFoundError(f"File tidak ditemukan: {path_asal}")

    if path_hasil is None:
        folder, nama = os.path.split(path_asal)
        if nama.lower().endswith(EKSTENSI_ENKRIPSI):
            nama = nama[:-len(EKSTENSI_ENKRIPSI)]
        path_hasil = os.path.join(folder, "hasil_" + nama)

    with open(path_asal, "rb") as f:
        paket = f.read()

    data = dekripsi(paket, password)   # gagal di sini jika kunci salah / file diubah
    with open(path_hasil, "wb") as f:   # file baru hanya ditulis jika dekripsi berhasil
        f.write(data)
    return path_hasil
