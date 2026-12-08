"""
uji.py - Program pengujian untuk bahan tabel hasil (BAB III sub 3.4).

Jalankan:  python uji.py
Isi pengujian:
  1. Enkripsi & dekripsi pesan teks (kunci benar)
  2. Dekripsi dengan kunci salah
  3. Dekripsi pada data yang diubah (deteksi oleh tag GCM)
  4. File PDF, DOCX, TXT: bandingkan hash SHA-256 sebelum & sesudah
  5. Waktu proses untuk beberapa ukuran data

File uji diambil dari folder  contoh/  (taruh file PDF/DOCX/TXT asli di sana).
Jika folder kosong, dibuat file contoh sintetis agar pengujian tetap jalan.
"""
import hashlib
import os
import time

from aes_crypto import (KunciSalahError, buat_kunci, dekripsi, enkripsi,
                        UKURAN_SALT)
from berkas import FORMAT_DIDUKUNG, dekripsi_file, enkripsi_file
from pesan import dekripsi_teks, enkripsi_teks

FOLDER = "contoh"
KUNCI = "kunci-uji-123"


def sha256_file(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def status(ok: bool) -> str:
    return "BERHASIL" if ok else "GAGAL"


def uji_teks():
    print("\n[1] PESAN TEKS")
    pesan = "Halo, ini pesan rahasia untuk uji kriptografi AES-GCM."
    ct = enkripsi_teks(pesan, KUNCI)
    print("  Plaintext :", pesan)
    print("  Ciphertext:", ct)
    print("  Berbeda dari plaintext :", status(ct != pesan))
    print("  Dekripsi kunci benar   :", status(dekripsi_teks(ct, KUNCI) == pesan))

    # Pesan yang sama dienkripsi dua kali -> ciphertext harus berbeda (nonce acak)
    print("  Ciphertext acak tiap enkripsi:",
          status(enkripsi_teks(pesan, KUNCI) != enkripsi_teks(pesan, KUNCI)))


def uji_kunci_salah():
    print("\n[2] KUNCI SALAH")
    ct = enkripsi_teks("pesan rahasia", KUNCI)
    try:
        dekripsi_teks(ct, "kunci-yang-salah")
        print("  Hasil: dekripsi lolos (TIDAK SEHARUSNYA) -> GAGAL")
    except KunciSalahError as e:
        print("  Hasil: ditolak ->", e, "-> BERHASIL")


def uji_data_diubah():
    print("\n[3] DATA DIUBAH (integritas)")
    paket = bytearray(enkripsi(b"data penting", KUNCI))
    paket[-1] ^= 0x01        # ubah 1 bit pada ciphertext
    try:
        dekripsi(bytes(paket), KUNCI)
        print("  Hasil: perubahan tidak terdeteksi -> GAGAL")
    except KunciSalahError as e:
        print("  Hasil: terdeteksi ->", e, "-> BERHASIL")


def siapkan_file_uji():
    """Mengembalikan daftar path file uji (PDF/DOCX/TXT)."""
    os.makedirs(FOLDER, exist_ok=True)
    daftar = [os.path.join(FOLDER, n) for n in sorted(os.listdir(FOLDER))
              if n.lower().endswith(FORMAT_DIDUKUNG)
              and not n.startswith("hasil_")]
    if daftar:
        return daftar

    print("  (folder contoh/ kosong -> membuat file sintetis)")
    isi = {
        "uji.txt": "Ini file teks untuk pengujian.\n".encode() * 200,
        "uji.pdf": b"%PDF-1.4\n" + os.urandom(20_000) + b"\n%%EOF",
        "uji.docx": b"PK\x03\x04" + os.urandom(20_000),
    }
    for nama, data in isi.items():
        path = os.path.join(FOLDER, nama)
        with open(path, "wb") as f:
            f.write(data)
        daftar.append(path)
    return daftar


def uji_file():
    print("\n[4] FILE DOKUMEN (hash SHA-256 sebelum vs sesudah)")
    for path in siapkan_file_uji():
        hash_asli = sha256_file(path)
        enc = enkripsi_file(path, KUNCI)
        hasil = dekripsi_file(enc, KUNCI)
        hash_hasil = sha256_file(hasil)
        print(f"  {os.path.basename(path)}")
        print(f"    ukuran asli     : {os.path.getsize(path)} byte")
        print(f"    ukuran terenkripsi: {os.path.getsize(enc)} byte")
        print(f"    hash sama       : {status(hash_asli == hash_hasil)}")
        # bersihkan file hasil uji
        os.remove(enc)
        os.remove(hasil)


def uji_waktu():
    print("\n[5] WAKTU PROSES (rata-rata 5x, dalam ms)")
    print("  Catatan: waktu 'total' sudah termasuk pembuatan kunci (PBKDF2).")
    salt = b"\x00" * UKURAN_SALT
    t0 = time.perf_counter()
    for _ in range(5):
        buat_kunci(KUNCI, salt)
    kdf = (time.perf_counter() - t0) / 5 * 1000
    print(f"  Pembuatan kunci (PBKDF2) saja: {kdf:.2f} ms")
    print(f"  {'Ukuran':>10} | {'Enkripsi':>10} | {'Dekripsi':>10}")

    for label, n in [("1 KB", 1024), ("10 KB", 10 * 1024),
                     ("100 KB", 100 * 1024), ("1 MB", 1024 * 1024)]:
        data = os.urandom(n)
        t_enc = t_dec = 0.0
        for _ in range(5):
            t = time.perf_counter()
            paket = enkripsi(data, KUNCI)
            t_enc += time.perf_counter() - t
            t = time.perf_counter()
            dekripsi(paket, KUNCI)
            t_dec += time.perf_counter() - t
        print(f"  {label:>10} | {t_enc / 5 * 1000:>7.2f} ms | {t_dec / 5 * 1000:>7.2f} ms")


if __name__ == "__main__":
    print("=== PENGUJIAN AES-256-GCM ===")
    uji_teks()
    uji_kunci_salah()
    uji_data_diubah()
    uji_file()
    uji_waktu()
    print("\nSelesai.")
