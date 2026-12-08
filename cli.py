"""
cli.py - Antarmuka terminal untuk pengujian.

Contoh pemakaian:
    python cli.py teks-enkripsi "Halo dunia"
    python cli.py teks-dekripsi "<ciphertext base64>"
    python cli.py file-enkripsi contoh/dokumen.pdf
    python cli.py file-dekripsi contoh/dokumen.pdf.enc
Kunci akan ditanyakan lewat prompt (tidak terlihat saat diketik).
Tambahkan  -k KUNCI  jika ingin langsung menuliskan kunci.
"""
import argparse
import getpass
import sys
import time

from aes_crypto import KunciSalahError
from pesan import enkripsi_teks, dekripsi_teks
from berkas import enkripsi_file, dekripsi_file


def ambil_kunci(args) -> str:
    return args.kunci if args.kunci else getpass.getpass("Masukkan kunci: ")


def main():
    parser = argparse.ArgumentParser(description="Enkripsi/dekripsi AES-256-GCM")
    parser.add_argument("perintah", choices=[
        "teks-enkripsi", "teks-dekripsi", "file-enkripsi", "file-dekripsi"])
    parser.add_argument("masukan", help="pesan teks / ciphertext / path file")
    parser.add_argument("-k", "--kunci", help="kunci (jika tidak diisi, akan ditanya)")
    parser.add_argument("-o", "--output", help="path file hasil (opsional)")
    args = parser.parse_args()

    try:
        kunci = ambil_kunci(args)
        mulai = time.perf_counter()

        if args.perintah == "teks-enkripsi":
            hasil = enkripsi_teks(args.masukan, kunci)
            print("Ciphertext (Base64):\n" + hasil)
        elif args.perintah == "teks-dekripsi":
            hasil = dekripsi_teks(args.masukan, kunci)
            print("Pesan asli:\n" + hasil)
        elif args.perintah == "file-enkripsi":
            hasil = enkripsi_file(args.masukan, kunci, args.output)
            print("File terenkripsi disimpan di:", hasil)
        else:
            hasil = dekripsi_file(args.masukan, kunci, args.output)
            print("File hasil dekripsi disimpan di:", hasil)

        print(f"Waktu proses: {(time.perf_counter() - mulai) * 1000:.2f} ms")

    except KunciSalahError as e:
        print("GAGAL:", e)
        sys.exit(1)
    except (ValueError, FileNotFoundError) as e:
        print("ERROR:", e)
        sys.exit(1)


if __name__ == "__main__":
    main()
