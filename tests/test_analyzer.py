import pytest
from app.analysis.analyzer import analyze_url, decide


def vt(malicious=0, suspicious=0, status="ok"):
    return {"name": "virustotal", "status": status,
            "malicious": malicious, "suspicious": suspicious}


def test_normalisasi():
    assert analyze_url("  HTTPS://Google.COM:443/a#x ")["url"] == "https://google.com/a"


@pytest.mark.parametrize("url", ["", "halo", "ftp://a.com", "a b.com", "http://a.com:99999"])
def test_input_salah(url):
    with pytest.raises(ValueError):
        analyze_url(url)


def test_domain_indonesia_tidak_dihukum():
    assert analyze_url("https://www.unp.ac.id")["skor"] == 0


@pytest.mark.parametrize("url, sumber, status", [
    ("https://google.com", [vt()], "safe"),
    ("https://google.com", [vt(status="timeout")], "unknown"),
    ("https://google.com", [vt(malicious=1)], "suspicious"),
    ("https://google.com", [vt(malicious=5)], "phishing"),
    ("http://192.168.1.1/login", [vt()], "suspicious"),
    ("https://google.com", [{"name": "phishtank", "status": "ok", "is_phishing": True}], "phishing"),
])
def test_keputusan(url, sumber, status):
    assert decide(analyze_url(url), sumber)["status"] == status

   

def test_domain_tiruan():
    assert analyze_url("https://g00gle.com")["skor"] >= 30
    assert analyze_url("https://paypa1-aman.com")["skor"] >= 30
    assert analyze_url("https://google.com")["skor"] == 0 

def test_phishtank_no_match_bukan_berarti_safe():
    sumber = [{"name": "phishtank", "status": "ok",
               "in_database": False, "is_phishing": False}]
    assert decide(analyze_url("https://contoh.com"), sumber)["status"] == "unknown"


def test_phishtank_no_match_dan_vt_gagal_tetap_unknown():
    sumber = [
        {"name": "virustotal", "status": "timeout"},
        {"name": "phishtank", "status": "ok",
         "in_database": False, "is_phishing": False},
    ]
    assert decide(analyze_url("https://contoh.com"), sumber)["status"] == "unknown"


def test_phishtank_positif_mengalahkan_vt_bersih():
    sumber = [
        vt(),
        {"name": "phishtank", "status": "ok",
         "in_database": True, "is_phishing": True},
    ]
    assert decide(analyze_url("https://contoh.com"), sumber)["status"] == "phishing"


def test_phishtank_no_match_tidak_mengalahkan_skor_lokal():
    sumber = [{"name": "phishtank", "status": "ok",
               "in_database": False, "is_phishing": False}]
    hasil = decide(analyze_url("http://192.168.1.1/login"), sumber)
    assert hasil["status"] == "suspicious"
