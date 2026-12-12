from app.integrations.virustotal import check_virustotal

def check_sources(url):
    return [
        check_virustotal(url),
        {"name": "phishtank", "status": "belum_dibuat"},
    ]