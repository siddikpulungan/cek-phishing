# Konfigurasi API Pihak Ketiga

Dokumen ini mencatat akses, kuota, syarat akun, dan lisensi tiap layanan yang
dipakai sistem, sesuai panduan tugas. Kredensial **tidak** pernah ditulis di
kode atau dokumen ini.

Ketentuan di bawah dicatat saat dokumen ditulis (Desember 2026). Sebelum
laporan dikumpulkan, cek ulang halaman resmi masing-masing layanan karena
ketentuan bisa berubah.

## 1. VirusTotal API v3

| Aspek | Keterangan |
|---|---|
| Endpoint yang dipakai | `GET /api/v3/urls/{id}` (ambil hasil), `POST /api/v3/urls` (kirim URL baru yang belum pernah dianalisis) |
| Autentikasi | Header `x-apikey` |
| Cara mendapat key | Daftar akun gratis di virustotal.com, lalu buka halaman API key di profil |
| Kuota (akun publik/gratis) | **4 permintaan per menit**, **500 permintaan per hari** |
| Syarat penggunaan | Akun publik **tidak boleh dipakai dalam alur kerja bisnis atau produk komersial** yang tidak berkontribusi file baru ke komunitas. Proyek ini untuk tugas kuliah dan tidak komersial. |
| Lisensi | Mengikuti ketentuan layanan VirusTotal (Terms of Service dan Privacy Notice) |
| Penanganan di sistem | Timeout dan error 5xx dicatat sebagai `timeout`/`error`. Status 429 dicatat sebagai `quota_exceeded`. Status 401/403 dicatat sebagai `auth_error`. Tidak ada key dicatat sebagai `no_api_key`. Hasil gagal tidak disimpan di cache. |
| Catatan privasi | URL yang dikirim ke VirusTotal bersifat publik bagi komunitas. Parameter sensitif sudah disamarkan sebelum dikirim (lihat `samarkan()` di `app/history/store.py`). |

## 2. PhishTank Check URL API

| Aspek | Keterangan |
|---|---|
| Endpoint yang dipakai | `POST https://checkurl.phishtank.com/checkurl/` dengan `url`, `format=json`, dan opsional `app_key` |
| Autentikasi | **Opsional**. Sistem tetap berjalan tanpa key |
| Cara mendapat key | **Pendaftaran akun baru ditutup sejak 2020** (per Juni 2026 masih tertutup). Kalau tidak punya key, kolom `PHISHTANK_API_KEY` dibiarkan kosong. |
| Kuota | Tanpa key, batas akses lebih rendah. Dengan key (jika tersedia), batas lebih tinggi. Batas pastinya mengikuti kebijakan PhishTank. |
| Syarat penggunaan | Mengikuti ketentuan PhishTank. Gunakan `User-Agent` yang jelas (di sistem: `phishtank/siddikpulungan`). |
| Lisensi | Data PhishTank bisa dipakai, tetapi tunduk pada lisensi dan syaratnya. |
| Penanganan di sistem | Timeout dicatat `timeout`. Status 429 dan 509 dicatat `quota_exceeded`. Status 403 dicatat `blocked`. Respons tidak terbaca dicatat `error`. Hasil `in_database = false` **tidak** dianggap bersih. |

## 3. Layanan yang tidak dipakai

**Google Safe Browsing v4** sudah dinyatakan deprecated di dokumentasi resmi
Google, sehingga tidak dipakai. Dua layanan di atas sudah cukup memenuhi syarat
minimal satu sumber reputasi.

## 4. Pengelolaan kredensial

1. Setiap anggota memakai **key sendiri** di file `.env` masing-masing.
2. File `.env` masuk `.gitignore` dan **tidak pernah di-commit**.
3. Yang ada di repo hanya `.env.example`, berisi nama variabel tanpa nilai.
4. Key tidak ditampilkan di log, halaman web, maupun dokumen ini.
5. Kalau key terlanjur terekspos, **ganti key tersebut** di situs penyedia. Menghapus file saja tidak cukup.

## 5. Ringkasan untuk laporan

| Layanan | Status | Kuota | Akses |
|---|---|---|---|
| VirusTotal v3 | Aktif (wajib key) | 4/menit, 500/hari | Gratis, akun publik |
| PhishTank | Aktif (key opsional) | Mengikuti kebijakan PhishTank | Pendaftaran baru tertutup |
| Google Safe Browsing v4 | Tidak dipakai | — | Deprecated |
