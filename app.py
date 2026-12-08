"""
app.py - Aplikasi web Flask untuk enkripsi/dekripsi AES-256-GCM.

Menjalankan:   python app.py     lalu buka  http://127.0.0.1:5000
File yang diunggah diproses di memori dan TIDAK disimpan di server.
"""
import base64
import hashlib
import os
import time

from flask import Flask, render_template, request

from aes_crypto import KunciSalahError, dekripsi, enkripsi
from berkas import EKSTENSI_ENKRIPSI, FORMAT_DIDUKUNG
from pesan import dekripsi_teks, enkripsi_teks

app = Flask(__name__, static_folder="public", static_url_path="")
BATAS_MB = 5
app.config["MAX_CONTENT_LENGTH"] = BATAS_MB * 1024 * 1024   # batas ukuran upload


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@app.errorhandler(413)
def terlalu_besar(_):
    return render_template("file.html", error=f"Ukuran file melebihi {BATAS_MB} MB",
                           batas=BATAS_MB, format_didukung=FORMAT_DIDUKUNG), 413


@app.route("/")
def beranda():
    return render_template("index.html")


@app.route("/teks", methods=["GET", "POST"])
def halaman_teks():
    hasil = info = error = None

    if request.method == "POST":
        aksi = request.form.get("aksi")
        masukan = request.form.get("masukan", "")
        kunci = request.form.get("kunci", "")
        try:
            mulai = time.perf_counter()
            if aksi == "enkripsi":
                hasil = enkripsi_teks(masukan, kunci)
                label = "Enkripsi"
            else:
                hasil = dekripsi_teks(masukan, kunci)
                label = "Dekripsi"
            waktu = (time.perf_counter() - mulai) * 1000

            info = [
                ("Proses", f"{label} berhasil"),
                ("Panjang masukan", f"{len(masukan.encode('utf-8'))} byte"),
                ("Panjang hasil", f"{len(hasil.encode('utf-8'))} byte"),
                ("Waktu proses", f"{waktu:.2f} ms"),
            ]
        except KunciSalahError as e:
            error = str(e)
        except ValueError as e:
            error = str(e)

    return render_template("teks.html", hasil=hasil, info=info, error=error)


@app.route("/file", methods=["GET", "POST"])
def halaman_file():
    info = error = unduh = None

    if request.method == "POST":
        aksi = request.form.get("aksi")
        kunci = request.form.get("kunci", "")
        berkas = request.files.get("berkas")
        try:
            if not berkas or not berkas.filename:
                raise ValueError("Pilih file terlebih dahulu")

            # nama file dibersihkan agar aman dipakai sebagai nama unduhan
            nama = os.path.basename(berkas.filename).replace('"', "").replace("\\", "")
            data = berkas.read()
            if not data:
                raise ValueError("File kosong")

            mulai = time.perf_counter()
            if aksi == "enkripsi":
                ekstensi = os.path.splitext(nama)[1].lower()
                if ekstensi not in FORMAT_DIDUKUNG:
                    raise ValueError(
                        f"Format '{ekstensi}' tidak didukung. "
                        f"Gunakan: {', '.join(FORMAT_DIDUKUNG)}")
                hasil = enkripsi(data, kunci)
                nama_hasil = nama + EKSTENSI_ENKRIPSI
                label, hash_label, hash_nilai = "Enkripsi", "SHA-256 file asli", sha256_hex(data)
            else:
                if not nama.lower().endswith(EKSTENSI_ENKRIPSI):
                    raise ValueError("File yang didekripsi harus berekstensi .enc")
                hasil = dekripsi(data, kunci)
                nama_hasil = nama[:-len(EKSTENSI_ENKRIPSI)]
                label, hash_label, hash_nilai = "Dekripsi", "SHA-256 file hasil", sha256_hex(hasil)
            waktu = (time.perf_counter() - mulai) * 1000

            info = [
                ("Proses", f"{label} berhasil"),
                ("Nama file hasil", nama_hasil),
                ("Ukuran sebelum", f"{len(data)} byte"),
                ("Ukuran sesudah", f"{len(hasil)} byte"),
                ("Waktu proses", f"{waktu:.2f} ms"),
                (hash_label, hash_nilai),
            ]
            # hasil dikirim sebagai tautan unduh (data URI) -> tidak ada file di server
            unduh = {
                "nama": nama_hasil,
                "isi": base64.b64encode(hasil).decode("ascii"),
            }
        except KunciSalahError as e:
            error = str(e)
        except ValueError as e:
            error = str(e)

    return render_template("file.html", info=info, error=error, unduh=unduh,
                           batas=BATAS_MB, format_didukung=FORMAT_DIDUKUNG)


if __name__ == "__main__":
    app.run(debug=True)
