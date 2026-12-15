import time
import httpx
from app.config import PHISHTANK_API_KEY, REQUEST_TIMEOUT

API = "https://checkurl.phishtank.com/checkurl/"

def hasil(status, mulai, **data):
    return {"name": "phishtank", "status": status,
            "ms": round((time.perf_counter() - mulai) * 1000), **data}

def benar(nilai):
    return str(nilai).lower() in ("true", "y", "yes")

def check_phishtank(url):
    mulai = time.perf_counter()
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
        return hasil("timeout", mulai)
    except httpx.HTTPStatusError as e:
        kode = e.response.status_code
        if kode in (429, 509):
            return hasil("quota_exceeded", mulai)
        if kode == 403:
            return hasil("blocked", mulai)
        return hasil("error", mulai)
    except (httpx.RequestError, KeyError, ValueError, TypeError):
        return hasil("error", mulai)

    phishing = ada and benar(info.get("verified")) and benar(info.get("valid"))
    return hasil("ok", mulai, in_database=ada, is_phishing=phishing)
