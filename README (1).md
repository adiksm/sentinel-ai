# Sentinel: deteksi judi online dan penipuan

Isi folder ini:

| Folder | Isi |
|---|---|
| `backend/` | Server analisis (Python, Flask) dan model terlatih `model_judol_v2.pkl`. Wajib dijalankan. |
| `web/` | Situs Sentinel (beranda, scanner, edukasi, kuis, tim). |
| `extension/` | Ekstensi Chrome (Manifest V3). |
| `data/` | Data berlabel (`dataset_clean.csv`, 312 URL) dan lembar isian kasus sulit. |

Model `model_judol_v2.pkl` dilatih dari `dataset_clean.csv` yang lama (309 URL). Angka validasinya ada di `model_judol_v2.metrics.json`. Data ini masih kecil, jadi jangan anggap angkanya final.

## 1. Menjalankan server (wajib)

Butuh Python 3.12. Di Windows, pasang dengan `py install 3.12`. Jalankan semua perintah dari folder `backend`.

```
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

Di macOS atau Linux: `python3 -m venv .venv`, lalu `source .venv/bin/activate`, `pip install -r requirements.txt`, `python app.py`.

Server berjalan di `http://127.0.0.1:5000`. Biarkan jendela ini terbuka. Cek dengan membuka `http://127.0.0.1:5000/health`, yang harus menampilkan `"engine": "v2"`.

## 2. Menjalankan situs web

Buka `web/home.html` langsung di browser, atau dari folder `web`:

```
python -m http.server 5500
```

Lalu buka `http://127.0.0.1:5500/home.html`. Situs memanggil server di port 5000, jadi server harus berjalan.

## 3. Memasang ekstensi Chrome

1. Buka `chrome://extensions`.
2. Aktifkan **Developer mode**.
3. Pilih **Load unpacked**, lalu pilih folder `extension`.
4. Pastikan server dari langkah 1 sedang berjalan.

Ekstensi memeriksa setiap halaman yang kamu buka. Hasilnya muncul di ikon ekstensi dan di popup. Opsi **Baca halaman dari tab** meminta izin situs dari Chrome, dan dibutuhkan untuk situs yang isinya dibuat oleh JavaScript.

## 4. Menguji akurasi

```
cd backend
.\.venv\Scripts\python.exe uji_akurasi\uji_akurasi.py ..\data\dataset_clean.csv --url-only
```

Tanpa `--url-only`, skrip akan membuka situs langsung (butuh internet). Isi `uji_akurasi\hard_cases_template.csv` atau `data\hard_cases_to_label.csv` dengan kasus yang sudah kamu verifikasi, lalu jalankan dengan `--hard`.

## Yang belum selesai

- Model isi halaman (`backend/collect_pages.py`, `backend/train_content.py`) belum dipakai server. Butuh data berlabel nyata dulu.
- Kasus sulit (toko kecil, berita tentang judi) masih sedikit, sehingga model bisa salah menilai situs kecil yang sah.
- Ekstensi belum diuji di Chrome sungguhan oleh pembuat. Coba beberapa situs dan laporkan hasilnya.
