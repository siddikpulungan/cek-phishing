import time
from datetime import datetime

from app.analysis.analyzer import analyze_url, decide
from app.analysis.ml import prediksi_ml
from app.integrations.checker import check_sources
from app.history.store import samarkan, save_history


def cek_url(url):
    mulai_total = time.perf_counter()

    mulai_lokal = time.perf_counter()
    analisis = analyze_url(url)
    url_aman = samarkan(analisis["url"])  # data pribadi tidak dikirim ke luar
    # Model ML berjalan lokal, tidak mengirim URL ke layanan luar
    ml = prediksi_ml(analisis["url"])  # None jika model belum tersedia
    lokal_ms = round((time.perf_counter() - mulai_lokal) * 1000)

    mulai_api = time.perf_counter()
    sumber = check_sources(url_aman)
    api_ms = round((time.perf_counter() - mulai_api) * 1000)

    keputusan = decide(analisis, sumber)
    waktu = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total_ms = round((time.perf_counter() - mulai_total) * 1000)

    hasil = {"url": url_aman, "waktu": waktu, **keputusan, "sources": sumber,
             "ml": ml,
             "waktu_ms": {"lokal": lokal_ms, "api": api_ms, "total": total_ms}}
    save_history(hasil)
    return hasil