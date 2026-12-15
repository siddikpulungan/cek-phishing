# Bagian Nasywa: Dataset, Pengujian & Dokumentasi

## 1. Kumpulkan dataset (data/dataset.csv)
Kolom: `url,label,sumber,tanggal`
- `label`: isi `phishing` atau `aman` (huruf kecil semua)
- `sumber`: dari mana URL itu didapat, misalnya "PhishTank feed 10 Des 2026",
  "OpenPhish", atau "Alexa top 100 situs resmi"
- `tanggal`: kapan URL itu dikumpulkan (bukan tanggal pengujian)

Sumber URL phishing asli (bukan contoh buatan):
- https://openphish.com/ (feed gratis, update berkala)
- https://phishtank.org/developer_info.php (kalau sudah bisa akses)
- https://urlhaus.abuse.ch/

Sumber URL aman: situs resmi lembaga/kampus/bank yang memang dikenal sah.

`data/dataset_contoh.csv` HANYA contoh struktur, isinya URL phishing buatan
sendiri (bukan data lapangan). Jangan dipakai untuk laporan akhir — ganti
dengan `data/dataset.csv` berisi data asli yang sudah diverifikasi.

Target jumlah data: sesuaikan dengan panduan dosen (biasanya minimal 50-100,
berimbang antara phishing dan aman).

## 2. Pisahkan data latih/uji
Sudah otomatis di `scripts/evaluasi.py` (80% latih, 20% uji, acak tapi tetap
sama setiap dijalankan supaya hasilnya bisa diulang). Data latih dipakai kalau
mau menyesuaikan bobot skor bersama Jofan; data uji dipakai untuk melaporkan
akurasi akhir dan TIDAK dipakai untuk menyesuaikan apa pun.

## 3. Jalankan pengujian
Dari folder utama proyek, `.venv` aktif:

```bash
# cepat, tanpa kuota API (pakai skor lokal Jofan saja)
python scripts/evaluasi.py

# ikut VirusTotal & PhishTank (lambat: ~15 detik/URL karena kuota 4/menit)
python scripts/evaluasi.py --dengan-api
```

Hasilnya tersimpan di `docs/hasil_pengujian.csv`: ringkasan akurasi/presisi/
recall/F1/waktu respons, dan daftar prediksi per URL untuk dicek manual.

## 4. Hal yang perlu dicatat di laporan
- Berapa banyak data, dari sumber mana, kapan dikumpulkan
- Akurasi, presisi, recall mode cepat vs mode dengan API (biasanya mode
  dengan API lebih akurat tapi jauh lebih lambat — catat keduanya)
- Waktu respons rata-rata, dan berapa lama kalau diterapkan ke seluruh data
- Kasus yang salah (FP: URL aman dikira phishing; FN: phishing lolos) —
  ambil 2-3 contoh dari `docs/hasil_pengujian.csv` dan jelaskan kenapa

## 5. Tangkapan layar & video demo
Sesuai pembagian tugas: ambil tangkapan layar halaman web (Farel) saat
memeriksa URL aman dan URL phishing, serta tangkapan layar hasil
`scripts/evaluasi.py`.

## 6. Aturan penggabungan hasil (dokumen wajib panduan tugas)
Aturan dua tahap, penanganan konflik, dan penanganan API gagal sudah
ditulis lengkap di `docs/aturan_keputusan.md`. Pakai ini sebagai bagian
laporan, jangan ditulis ulang dari nol.
