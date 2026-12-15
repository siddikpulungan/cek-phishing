import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import evaluasi


def test_bagi_latih_uji():
    baris = [{"url": f"https://a{i}.com", "label": "aman"} for i in range(10)]
    latih, uji = evaluasi.bagi_latih_uji(baris, rasio_uji=0.2)
    assert len(uji) == 2 and len(latih) == 8
    assert not set(u["url"] for u in uji) & set(l["url"] for l in latih)


def test_prediksi_lokal_bersih():
    status, waktu, salah = evaluasi.prediksi("https://google.com", dengan_api=False)
    assert status == "aman" and salah is None
    assert waktu["lokal_ms"] >= 0 and waktu["api_ms"] == 0


def test_prediksi_lokal_mencurigakan():
    status, _, _ = evaluasi.prediksi("http://192.168.1.1/login-verify-akun", dengan_api=False)
    assert status == "phishing"


def test_prediksi_url_salah():
    status, waktu, salah = evaluasi.prediksi("halo", dengan_api=False)
    assert status is None and salah and waktu == {}


def test_ringkas_hitung_metrik():
    w = [{"lokal_ms": 1, "api_ms": 10, "total_ms": 11}] * 2
    r = evaluasi.ringkas("tes", tp=3, tn=4, fp=1, fn=2, error=0, daftar_waktu=w)
    assert r["akurasi"] == 7 / 10
    assert round(r["presisi"], 2) == 0.75
    assert round(r["recall"], 2) == 0.6
    assert r["api_ms"] == 10
