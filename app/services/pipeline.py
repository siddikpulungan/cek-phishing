from datetime import datetime

from app.analysis.analyzer import analyze_url, decide
from app.integrations.checker import check_sources
from app.history.store import samarkan, save_history

def cek_url(url):
    analisis = analyze_url(url)
    url_aman = samarkan(analisis["url"])  # data pribadi tidak dikirim ke luar
    sumber = check_sources(url_aman)
    keputusan = decide(analisis, sumber)
    waktu = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    hasil = {"url": url_aman, "waktu": waktu, **keputusan, "sources": sumber}
    save_history(hasil)
    return hasil
