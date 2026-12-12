from app.integrations.virustotal import check_virustotal
from app.integrations.phishtank import check_phishtank

def check_sources(url):
    return [check_virustotal(url), check_phishtank(url)]