# Cek Phishing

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

Buka http://127.0.0.1:8000/docs untuk mencoba.

## Tes

```bash
python -m pytest -q
```

## Pembagian folder

| Folder | Isi | Anggota |
|---|---|---|
| app/integrations, app/services | VirusTotal, PhishTank, integrasi | Sidik |
| app/analysis | Analisis URL dan keputusan | Jofan |
| app/history | Riwayat dan ekspor | Farel |
| data, docs | Dataset dan laporan | Nasywa |

## Dokumentasi tambahan

- `docs/konfigurasi_api.md`: akses, kuota, dan syarat tiap API
- `docs/aturan_keputusan.md`: aturan penggabungan hasil
