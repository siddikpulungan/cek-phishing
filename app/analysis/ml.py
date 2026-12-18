"""Model ML pembanding (fitur dari string URL, tanpa API).

Hasilnya hanya indikator tambahan. Status akhir tetap ditentukan oleh decide().
"""
from pathlib import Path
from urllib.parse import urlsplit

from app.analysis.analyzer import KATA, PEMENDEK, adalah_ip, domain_tiruan, jumlah_subdomain, normalisasi

MODEL_PATH = Path(__file__).resolve().parents[2] / "models" / "model_ml.joblib"
_cache = {}


def fitur(url):
    url = normalisasi(url)
    b = urlsplit(url)
    host = b.hostname or ""
    teks = (host + b.path + "?" + b.query).lower()
    return [
        len(url),
        len(host),
        host.count("."),
        host.count("-"),
        url.count("@"),
        sum(c.isdigit() for c in url),
        int(adalah_ip(host)),
        int(b.scheme == "http"),
        jumlah_subdomain(host),
        int(b.port is not None),
        int(any(k in teks for k in KATA)),
        int(domain_tiruan(host)),
        int(host.removeprefix("www.") in PEMENDEK),
        int("xn--" in host or not host.isascii()),
        b.path.count("/"),
        url.count("?") + url.count("=") + url.count("&"),
        len(b.path),
    ]


def muat_model(path=None):
    """Mengembalikan model yang sudah dilatih, atau None kalau file belum ada atau gagal dimuat."""
    path = Path(path or MODEL_PATH)
    if not path.exists():
        return None
    if path not in _cache:
        try:
            import joblib
            _cache[path] = joblib.load(path)
        except Exception:
            return None
    return _cache[path]


def prediksi_ml(url, path=None):
    """Mengembalikan {"prediksi": ..., "peluang_phishing": ...}, atau None jika tidak tersedia."""
    model = muat_model(path)
    if model is None:
        return None
    try:
        x = [fitur(url)]
    except ValueError:
        return None
    peluang = float(model.predict_proba(x)[0][1])
    return {"prediksi": "phishing" if peluang >= 0.5 else "aman",
            "peluang_phishing": round(peluang, 3)}
