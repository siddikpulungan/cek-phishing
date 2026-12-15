# Aturan Penggabungan Hasil (Tahap 1 + Tahap 2)

Sistem menggabungkan dua tahap menjadi satu status akhir: `phishing`,
`suspicious` (mencurigakan), `safe` (aman), atau `unknown` (belum bisa
dipastikan). Ditentukan di `app/analysis/analyzer.py`, fungsi `decide()`.

## Tahap 1 — Analisis struktur URL (lokal)
Setiap URL diperiksa terhadap 11 indikator (lihat `analyze_url()`), misalnya
memakai IP, pemendek link, domain meniru merek terkenal, kata umum penipuan,
dll. Tiap indikator yang terpicu menambah **skor 0–100**.

## Tahap 2 — Reputasi pihak ketiga (VirusTotal & PhishTank)
Dipanggil lewat `app/integrations/checker.py`. Setiap sumber mengembalikan
salah satu `status`:
- `ok` — berhasil diperiksa, hasil disertakan (`malicious`/`suspicious` dari
  VirusTotal, `in_database`/`is_phishing` dari PhishTank)
- `pending` — URL belum pernah dianalisis VirusTotal, belum ada hasil
- `timeout`, `quota_exceeded`, `auth_error`, `no_api_key`, `blocked`, `error`
  — pemeriksaan **gagal**, bukan berarti URL aman

Ketiga kondisi ini (hasil ditemukan, tidak ditemukan dalam database, dan
gagal diperiksa) **tidak pernah disamakan**. Keputusan akhir hanya memakai
sumber yang berstatus `ok`.

## Aturan penggabungan
1. **`phishing`** jika PhishTank menyatakan `is_phishing = true`, ATAU
   VirusTotal menandai ≥ 3 mesin sebagai `malicious`.
2. **`suspicious`** jika VirusTotal menandai 1–2 mesin sebagai
   `malicious`/`suspicious`, ATAU skor struktur lokal ≥ 30 — **termasuk saat
   API menyatakan bersih** (poin 4), karena situs phishing yang baru dibuat
   sering belum terdaftar di database reputasi.
3. **`safe`** hanya jika VirusTotal berstatus `ok`, tidak memiliki temuan
   `malicious` maupun `suspicious`, dan skor struktur lokal < 30. Hasil
   PhishTank `in_database = false` berarti URL tidak ditemukan di database,
   bukan bukti bahwa URL bersih.
4. **`unknown`** jika tidak ada temuan phishing, skor struktur lokal < 30,
   tetapi belum ada hasil reputasi bersih yang cukup untuk menyatakan `safe`.
   Ini mencakup PhishTank no-match, VirusTotal `pending`, atau layanan yang
   gagal diperiksa. Status ini **bukan jaminan aman** — ditampilkan terpisah
   dari `safe` di antarmuka dan dicatat berbeda di riwayat.

## Penanganan konflik
Konflik paling umum: **API menyatakan bersih, tetapi skor struktur lokal
tinggi** (mis. domain mirip bank tapi belum sempat dilaporkan ke VirusTotal/
PhishTank). Aturan #2 di atas memastikan kasus ini tetap menghasilkan
`suspicious`, bukan `safe` — struktur URL yang mencurigakan tidak pernah
"dikalahkan" oleh hasil API yang bersih, tetapi API yang menemukan ancaman
nyata (poin 1) tetap menang atas skor struktur yang rendah.

## Penanganan API gagal
- Kalau VirusTotal gagal tetapi PhishTank menyatakan `is_phishing = true`,
  hasil akhir tetap `phishing`.
- Kalau VirusTotal gagal dan PhishTank tidak menemukan URL (`in_database = false`),
  hasilnya `unknown` jika skor lokal < 30; no-match tidak dianggap bersih.
- Kalau PhishTank gagal tetapi VirusTotal berstatus `ok`, hasil VirusTotal
  tetap dipakai.
- Kalau kedua sumber gagal, keputusan hanya berdasar skor struktur lokal:
  `suspicious` jika skor >= 30, selain itu `unknown`.
- Status gagal per sumber (`timeout`, `quota_exceeded`, dst.) tetap
  ditampilkan ke pengguna di bagian "Sumber pemeriksaan", tidak disembunyikan.

## Waktu respons
Setiap pemeriksaan mencatat tiga waktu terpisah (`waktu_ms` pada hasil API,
dan kolom `lokal_ms`/`api_ms`/`total_ms` pada `docs/hasil_pengujian.csv`):
- **lokal** — waktu `analyze_url()` memproses struktur URL
- **api** — waktu total memanggil VirusTotal + PhishTank (0 jika dari cache)
- **total** — waktu keseluruhan satu pemeriksaan, dari awal sampai keputusan
