import httpx
import pytest
from app.integrations import virustotal, phishtank, checker

URL = "https://contoh.com"

def timeout(*args, **kwargs):
    raise httpx.TimeoutException("lambat")

def balas(kode):
    def tiruan(*args, **kwargs):
        return httpx.Response(kode, request=httpx.Request("GET", URL))
    return tiruan

@pytest.fixture(autouse=True)
def key_palsu(monkeypatch):
    monkeypatch.setattr(virustotal, "VT_API_KEY", "palsu")

def test_vt_timeout(monkeypatch):
    monkeypatch.setattr(httpx, "get", timeout)
    assert virustotal.check_virustotal(URL)["status"] == "timeout"

@pytest.mark.parametrize("kode, status", [
    (429, "quota_exceeded"),
    (401, "auth_error"),
    (500, "error"),
])
def test_vt_gagal(monkeypatch, kode, status):
    monkeypatch.setattr(httpx, "get", balas(kode))
    assert virustotal.check_virustotal(URL)["status"] == status

def test_vt_tanpa_key(monkeypatch):
    monkeypatch.setattr(virustotal, "VT_API_KEY", "")
    assert virustotal.check_virustotal(URL)["status"] == "no_api_key"

def test_pt_timeout(monkeypatch):
    monkeypatch.setattr(httpx, "post", timeout)
    assert phishtank.check_phishtank(URL)["status"] == "timeout"

def test_pt_kuota(monkeypatch):
    monkeypatch.setattr(httpx, "post", balas(509))
    assert phishtank.check_phishtank(URL)["status"] == "quota_exceeded"

def test_gagal_tidak_disimpan(monkeypatch):
    monkeypatch.setattr(httpx, "get", timeout)
    checker.pakai_cache(virustotal.check_virustotal, URL)
    assert not checker._cache