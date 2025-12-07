Aplikasi sederhana berbasis Flask yang memperlihatkan operasi kriptografi berikut:
- RSA: generate key, load PEM (private/public), encrypt (OAEP-SHA256) dan decrypt.
- ECC: generate key (P-256/P-384/P-521), load PEM (private/public), enkripsi berbasis ECDH+AES-GCM (menggunakan private Pair1 dan public Pair2) dan dekripsi (pair2 priv + pair1 pub).

Proyek ini bersifat demo/pendidikan — jangan digunakan di produksi tanpa audit dan perbaikan keamanan.

## Struktur proyek (file penting)

- `app.py` : Aplikasi Flask, route/endpoint untuk RSA dan ECC.
- `logic_rsa.py` : Logika RSA (pembuatan key, pem konversi, encrypt/decrypt menggunakan OAEP-SHA256).
- `logic_ecc.py` : Logika ECC (pembuatan key, ECDH -> HKDF -> AES-GCM untuk enkripsi simetris).
- `requirements.txt` : Daftar dependensi Python.
- `templates/index.html` : Front-end minimal (JS + fetch) untuk interaksi (generate, encrypt, decrypt).

## Prasyarat

- Python 3.8+ (direkomendasikan 3.8/3.9/3.10)
- Virtualenv/venv (opsional namun direkomendasikan)

## Instalasi

1. Buat virtual environment (opsional):

```bash
python -m venv .venv
source .venv/bin/activate
```

2. Install dependensi:

```bash
pip install -r requirements.txt
```

(Dependensi utama: `flask`, `cryptography`. `pyopenssl`, `matplotlib`, `pandas` tercantum di `requirements.txt` tetapi aplikasi inti hanya membutuhkan `flask` dan `cryptography`.)

## Menjalankan aplikasinya

Menjalankan server Flask lokal:

```bash
python app.py
```

Server akan berjalan di `http://0.0.0.0:5000/` (default). Buka browser ke `http://127.0.0.1:5000/` untuk menggunakan UI.

## Ringkasan endpoint API

Semua endpoint mengembalikan JSON.

- GET `/` : Halaman UI (render `index.html`).

RSA:
- POST `/rsa/generate` (form data: `size`) → Generate RSA private key. Mengembalikan `private_pem`, `public_pem`, `time`.
- POST `/rsa/load` (file `pem` atau form field `pem_text`) → Load private atau public PEM.
- POST `/rsa/encrypt` (form data: `plaintext`, optional `manual_pem`) → Enkripsi dengan public key (atau `manual_pem` jika diberikan). Mengembalikan `cipher_b64`.
- POST `/rsa/decrypt` (form data: `cipher_b64`, optional `manual_pem`) → Dekripsi dengan private key (atau `manual_pem` jika diberikan). Mengembalikan `plaintext`.

ECC (model Pair1=sender, Pair2=receiver):
- POST `/ecc/generate` (form: `curve` (e.g. `P-256`), `which` (`pair1`/`pair2`)) → Generate ECC keypair.
- POST `/ecc/load` (file `pem` atau `pem_text`, form `which`) → Load private/public PEM ke Pair1/Pair2.
- POST `/ecc/encrypt` (form: `plaintext`, optional manual PEMs `pair1_priv_pem`, `pair2_pub_pem`) → Encrypt plaintext memakai Pair1 private + Pair2 public. Mengembalikan `cipher_b64`.
- POST `/ecc/decrypt` (form: `cipher_b64`, optional `pair2_priv_pem`, `pair1_pub_pem`) → Dekripsi memakai Pair2 private + Pair1 public.

Contoh panggilan (curl) — RSA generate:

```bash
curl -X POST -d "size=2048" http://127.0.0.1:5000/rsa/generate
```

RSA encrypt (menggunakan public yang tersimpan di memori server):

```bash
curl -X POST -d "plaintext=hello world" http://127.0.0.1:5000/rsa/encrypt
```

ECC encrypt (setelah generate pair1 dan pair2 via UI atau API):

```bash
curl -X POST -d "plaintext=halo" http://127.0.0.1:5000/ecc/encrypt
```

## Implementasi teknis singkat

RSA (`logic_rsa.py`):
- Key generation menggunakan `cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key`.
- Export ke PEM (PKCS8) tanpa enkripsi.
- Enkripsi langsung menggunakan OAEP dengan MGF1+SHA256.
- Catatan: OAEP memiliki batas ukuran plaintext (key_bytes - 2*hLen - 2). Jika plaintext melebihi batas, operasi akan gagal. Untuk data besar, gunakan hybrid encryption (generate symmetric key, enkripsi data dengan AES-GCM, lalu enkripsi symmetric key dengan RSA).

ECC (`logic_ecc.py`):
- Key generation menggunakan `ec.generate_private_key` untuk kurva yang disediakan (`P-256`, `P-384`, `P-521`).
- Shared secret: `priv.exchange(ec.ECDH(), peer_pub)` lalu derivasi kunci simetris 32 byte dengan HKDF-SHA256.
- Symmetric encryption: `AESGCM` (nonce 12 byte + ciphertext/tag). Paket yang dikirim = `nonce || ciphertext`.
- Enkripsi memakai Pair1 private + Pair2 public. Dekripsi memakai Pair2 private + Pair1 public.

## Catatan keamanan / peringatan penting

- Demo ini menyimpan kunci di memori server (`state` dict). Ini untuk kemudahan demo saja. Jangan simpan private key di memori/penyimpanan publik tanpa proteksi.
- Private PEM disimpan/tampil tanpa enkripsi. Jangan upload private key sensitif sampai Anda memahami risikonya.
- Tidak ada autentikasi/otorisasi, tidak ada proteksi CSRF, dan tidak ada rate-limiting. Jangan mengekspos server ini ke internet publik.
- RSA direct encrypt hanya cocok untuk pesan singkat. Untuk file/stream/pesan panjang, gunakan hybrid scheme.

## Dependensi

Di `requirements.txt` tercantum:
- flask
- cryptography
- pyopenssl
- matplotlib
- pandas

Untuk menjalankan fitur kriptografi inti, pastikan `flask` dan `cryptography` terpasang.

## Lampiran / Tips penggunaan

- Anda dapat menyalin PEM dari UI (textarea) dan menyimpannya sebagai file `.pem`, lalu gunakan endpoint `/rsa/load` atau `/ecc/load` untuk mengunggahnya.
- Untuk debug/performance, response JSON menyertakan `time` (waktu proses) dari operasi kriptografi.

## File tambahan dan pemeliharaan

- Jika ingin menambah fitur: implementasikan hybrid RSA (untuk file besar), tambahkan penyimpanan aman (mis. enkripsi private key dengan password), dan implementasikan otentikasi/otorisasi untuk endpoint.

