from app.analysis.analyzer import analyze_url, decide
from app.integrations.checker import check_sources
from app.history.store import save_history

def cek_url(url):
    analisis = analyze_url(url)
    sumber = check_sources(analisis["url"])
    keputusan = decide(analisis, sumber)
    hasil = {"url": analisis["url"], **keputusan, "sources": sumber}
    save_history(hasil)
    return hasil