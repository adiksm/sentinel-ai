# Sentinel Backend v2.0

Server AI untuk ekstensi Chrome Sentinel v2.0 dan situs Sentinel.

## Berkas
- `url_features.py`: 12 fitur struktural URL + kamus judi/penipuan (dipakai saat latih DAN saat inferensi).
- `train_model.py`: melatih model (default: rata-rata regresi logistik + RandomForest terkalibrasi, lihat `sentinel_model.py`).
- `content_analyzer.py`: analisis isi halaman, cloaking UA desktop/iPhone/Android, redirect, form & input sensitif, banner trap, skrip mencurigakan.
- `app.py`: endpoint `/health`, `/predict`, `/analyze`.
- `tests/`: server uji lokal dan uji asap.

## Pasang
```
python -m pip install -r requirements.txt
```
Tidak perlu `flask-cors` lagi; CORS ditangani sendiri di `app.py`.

## Melatih ulang model (WAJIB, karena fitur berubah)
1. Siapkan CSV dengan kolom `url` dan `label` (1 = judol/penipuan, 0 = aman). Minimal 2.000 baris per kelas
   disarankan; di bawah itu, metrik tidak andal.
2. Jalankan:
   ```
   python train_model.py data/dataset.csv
   ```
   Hasil: `model_judol_v2.pkl` dan `model_judol_v2.metrics.json` (akurasi, presisi, recall, false positive rate, AUC, matriks kebingungan).
3. Uji alur tanpa data nyata (hasilnya TIDAK berarti apa-apa untuk akurasi):
   ```
   python train_model.py --demo --out model_demo.pkl
   SENTINEL_MODEL=model_demo.pkl SENTINEL_ALLOW_SYNTHETIC=1 python app.py
   ```

Jika `model_judol_v2.pkl` tidak ada, server memakai `model_judol.pkl` lama dengan fitur terbatas (ditandai `engine: v1-legacy`).

## Menjalankan
```
python app.py
```
Server berjalan di `http://127.0.0.1:5000`. Biarkan jendela ini terbuka saat memakai situs atau ekstensi.

## Variabel lingkungan
| Nama | Fungsi |
|---|---|
| `SENTINEL_MODEL` | path model v2 (default `model_judol_v2.pkl`) |
| `SENTINEL_ALLOW_SYNTHETIC=1` | izinkan model hasil `--demo` (hanya uji) |
| `SENTINEL_ALLOW_PRIVATE=1` | izinkan target alamat lokal (hanya uji lokal) |
| `SENTINEL_ORIGINS` | origin web tambahan yang boleh memanggil API, dipisah koma |
| `SENTINEL_DEBUG=1` | mode debug Flask (jangan untuk produksi) |

## Keamanan
- Alamat privat, loopback, link-local dan metadata cloud ditolak. IP hasil DNS dipin ke koneksi (mencegah DNS rebinding).
- Hanya skema http/https. Batas unduhan 1,5 MB, timeout 8 detik, maksimum 5 redirect.
- CORS hanya untuk ekstensi Chrome (`chrome-extension://`) dan origin lokal (`localhost:5000`, `5500`).
- Hanya halaman publik yang diakses. Tidak ada upaya masuk ke server atau basis data situs.

## Batasan yang harus diketahui
- Akurasi model baru dapat diukur hanya dengan data berlabel nyata. Jangan menampilkan angka akurasi di situs sebelum diukur.
- `\b` tidak dipakai untuk semua kata: kata judi yang khas dicocokkan sebagai bagian teks, kata pendek/umum memakai batas kata.
- Pola kritis (form sensitif ke domain asing atau ke `api.telegram.org`) menaikkan hasil ke 85% BAHAYA. Form login biasa di domain sendiri tidak memicu ini.
- Banner trap dan skrip mencurigakan hanya menambah skor bila juga ada sinyal judi/penipuan, agar situs biasa tidak tertandai.

## Model isi halaman (baru, belum dipakai server)
Model yang menilai apa yang dilakukan halaman dibuat dari data nyata, bukan dari tebakan:
1. Siapkan CSV `url,label` berisi situs yang sudah kamu verifikasi (1 = judol, 0 = aman).
2. Ambil fiturnya (mengunjungi setiap situs publik, butuh internet):
   ```
   python collect_pages.py data/labeled.csv -o data/page_features.csv
   ```
3. Latih dan lihat validasi silang per domain:
   ```
   python train_content.py data/page_features.csv -o model_content.pkl
   ```
Angka hanya berguna bila datanya cukup banyak (ratusan per kelas). Dengan data uji lokal, angkanya tidak bermakna.
