# Kriptografi AES-256-GCM (Pesan Teks & File Dokumen)

## Instalasi

    pip install -r requirements.txt

## Struktur

- `aes_crypto.py` : inti AES-256-GCM (buat_kunci, enkripsi, dekripsi)
- `pesan.py` : enkripsi/dekripsi pesan teks (UTF-8 <-> Base64)
- `berkas.py` : enkripsi/dekripsi file PDF, DOCX, TXT
- `cli.py` : antarmuka terminal
- `app.py` : aplikasi web Flask (templates/ dan public/)
- `public/` : file statis (style.css); folder ini juga yang dipakai Vercel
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

## Deploy ke Vercel

1. Push proyek ke GitHub.
2. Buka vercel.com/new, impor repositori, lalu klik Deploy (Flask terdeteksi otomatis dari `app.py`).

Catatan: di Vercel, ukuran permintaan dan respons dibatasi 4,5 MB. Karena hasil dikirim sebagai Base64,
file yang praktis bisa diproses maksimal sekitar 3 MB.

## Pengujian

    python uji.py

## Format paket terenkripsi

`salt (16 B) + nonce (12 B) + tag (16 B) + ciphertext`
Kunci 256 bit diturunkan dari password dengan PBKDF2-HMAC-SHA256 (200.000 iterasi).
