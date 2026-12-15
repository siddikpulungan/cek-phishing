import time
from app.integrations.virustotal import check_virustotal
from app.integrations.phishtank import check_phishtank

MASA_SIMPAN = 3600  # detik (1 jam)
_cache = {}

def pakai_cache(fungsi, url):
    kunci = (fungsi.__name__, url)
    if kunci in _cache:
        waktu, data = _cache[kunci]
        if time.time() - waktu < MASA_SIMPAN:
            return {**data, "cache": True, "ms": 0}  # dari cache, tidak memanggil API

    data = fungsi(url)
    if data["status"] == "ok":  # hasil gagal tidak disimpan
        _cache[kunci] = (time.time(), data)
    return data

def check_sources(url):
    return [
        pakai_cache(check_virustotal, url),
        pakai_cache(check_phishtank, url),
    ]
