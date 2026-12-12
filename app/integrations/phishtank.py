import httpx
from app.config import PHISHTANK_API_KEY, REQUEST_TIMEOUT

API = "https://checkurl.phishtank.com/checkurl/"

def hasil(status, **data):
    return {"name": "phishtank", "status": status, **data}

def benar(nilai):
    return str(nilai).lower() in ("true", "y", "yes")

def check_phishtank(url):
    data = {"url": url, "format": "json"}
    if PHISHTANK_API_KEY:
        data["app_key"] = PHISHTANK_API_KEY
    headers = {"User-Agent": "phishtank/siddikpulungan"}

    try:
        r = httpx.post(API, data=data, headers=headers,
                       timeout=REQUEST_TIMEOUT)
        r.raise_for_status()
        info = r.json()["results"]
        ada = benar(info["in_database"])
    except httpx.TimeoutException:
        return hasil("timeout")
    except httpx.HTTPStatusError as e:
        kode = e.response.status_code
        if kode in (429, 509):
            return hasil("quota_exceeded")
        if kode == 403:
            return hasil("blocked")
        return hasil("error")
    except (httpx.RequestError, KeyError, ValueError, TypeError):
        return hasil("error")

    phishing = ada and benar(info.get("verified")) and benar(info.get("valid"))
    return hasil("ok", in_database=ada, is_phishing=phishing)