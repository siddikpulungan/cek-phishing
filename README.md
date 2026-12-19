# Cek Phishing

Prototipe pendeteksi link phishing berbasis analisis struktur URL dan pemeriksaan reputasi (VirusTotal dan PhishTank), dengan model ML sebagai pembanding.

## Cara menjalankan (Windows, Git Bash)

```bash
git clone https://github.com/siddikpulungan/cek-phishing.git
cd cek-phishing
python -m venv .venv
source .venv/Scripts/activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload
```

Isi `VT_API_KEY` di file `.env` dengan API key VirusTotal masing-masing.
Jangan upload atau bagikan file `.env`. File tersebut berisi rahasia API key; bagikan hanya `.env.example`.

Buka http://127.0.0.1:8000 untuk memeriksa URL.

## Tes

```bash
python -m pytest -q
```

## Model ML pembanding

Model ML memakai fitur dari string URL dan hanya menjadi indikator tambahan di halaman hasil. Status akhir tetap dari aturan.

- Latih ulang model: `python scripts/model_ml.py`
- Model tersimpan di `models/model_ml.joblib`
- Tes untuk model ada di `tests/test_ml.py`

## Evaluasi

- Tanpa API: `python scripts/evaluasi.py`
- Dengan VirusTotal dan PhishTank: `python scripts/evaluasi.py --dengan-api` (sekitar 5–7 menit karena batas kuota)

## Pembagian folder

| Folder | Isi | Anggota |
|---|---|---|
| app/integrations, app/services | VirusTotal, PhishTank, integrasi | Sidik |
| app/analysis | Analisis URL dan keputusan | Jofan |
| app/history | Riwayat dan ekspor | Farel |
| data, docs | Dataset dan laporan | Nasywa |

Pastikan tabel ini sesuai pembagian kerja yang sebenarnya sebelum dikumpulkan.

## Dokumentasi tambahan

- `docs/konfigurasi_api.md`: akses, kuota, dan syarat tiap API
- `docs/aturan_keputusan.md`: aturan penggabungan hasil