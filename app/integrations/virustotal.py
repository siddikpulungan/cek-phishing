import base64
import time
import httpx
from app.config import VT_API_KEY, REQUEST_TIMEOUT

BASE = "https://www.virustotal.com/api/v3"

def hasil(status, mulai, **data):
    return {"name": "virustotal", "status": status,
            "ms": round((time.perf_counter() - mulai) * 1000), **data}

def check_virustotal(url):
    mulai = time.perf_counter()
    if not VT_API_KEY:
        return hasil("no_api_key", mulai)

    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    headers = {"x-apikey": VT_API_KEY}

    try:
        r = httpx.get(f"{BASE}/urls/{url_id}", headers=headers,
                      timeout=REQUEST_TIMEOUT)
        if r.status_code == 404:  # belum pernah dianalisis
            r = httpx.post(f"{BASE}/urls", headers=headers,
                           data={"url": url}, timeout=REQUEST_TIMEOUT)
            r.raise_for_status()
            return hasil("pending", mulai)
        r.raise_for_status()
        stats = r.json()["data"]["attributes"]["last_analysis_stats"]
    except httpx.TimeoutException:
        return hasil("timeout", mulai)
    except httpx.HTTPStatusError as e:
        kode = e.response.status_code
        if kode == 429:
            return hasil("quota_exceeded", mulai)
        if kode in (401, 403):
            return hasil("auth_error", mulai)
        return hasil("error", mulai)
    except (httpx.RequestError, KeyError, ValueError):
        return hasil("error", mulai)

    if sum(stats.values()) == 0:  # analisis belum selesai
        return hasil("pending", mulai)
    return hasil("ok", mulai, malicious=stats.get("malicious", 0),
                 suspicious=stats.get("suspicious", 0))
