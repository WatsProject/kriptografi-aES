# Kriptografi AES-256-GCM (Pesan Teks & File Dokumen)

## Instalasi

    pip install -r requirements.txt

## Struktur

- `aes_crypto.py` : inti AES-256-GCM (buat_kunci, enkripsi, dekripsi)
- `pesan.py` : enkripsi/dekripsi pesan teks (UTF-8 <-> Base64)
- `berkas.py` : enkripsi/dekripsi file PDF, DOCX, TXT
- `cli.py` : antarmuka terminal
- `app.py` : aplikasi web Flask (templates/ dan static/)
- `uji.py` : pengujian otomatis
- `contoh/` : taruh file PDF/DOCX/TXT uji di sini

## Cara pakai (CLI)

    python cli.py teks-enkripsi "Halo dunia"
    python cli.py teks-dekripsi "<ciphertext>"
    python cli.py file-enkripsi contoh/dokumen_uji.pdf
    python cli.py file-dekripsi contoh/dokumen_uji.pdf.enc

Kunci ditanyakan lewat prompt; atau pakai `-k KUNCI`.

## Cara pakai (Web)

    python app.py

lalu buka http://127.0.0.1:5000 di browser.
File diproses di memori (tidak disimpan di server), maksimal 5 MB.

## Pengujian

    python uji.py

## Format paket terenkripsi

`salt (16 B) + nonce (12 B) + tag (16 B) + ciphertext`
Kunci 256 bit diturunkan dari password dengan PBKDF2-HMAC-SHA256 (200.000 iterasi).
