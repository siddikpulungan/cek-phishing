import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from scripts import evaluasi


def test_bagi_latih_uji():
    data = [{"url": str(i)} for i in range(10)]
    latih, uji = evaluasi.bagi_latih_uji(data)
    assert len(latih) == 8 and len(uji) == 2


def test_prediksi_lokal_bersih():
    kons, ketat, waktu, salah = evaluasi.prediksi("https://google.com", dengan_api=False)
    assert kons == "aman" and ketat == "aman"
    assert salah is None
    assert "lokal_ms" in waktu


def test_prediksi_lokal_mencurigakan():
    kons, ketat, _, _ = evaluasi.prediksi("http://192.168.1.1/login-verify-akun", dengan_api=False)
    assert kons == "phishing" and ketat == "phishing"


def test_prediksi_url_salah():
    kons, ketat, _, salah = evaluasi.prediksi("halo", dengan_api=False)
    assert kons is None and ketat is None
    assert salah


def test_ringkas_hitung_metrik(capsys):
    w = [{"lokal_ms": 1, "api_ms": 10, "total_ms": 11}] * 2
    cm = {"konservatif": [3, 4, 1, 2], "ketat": [2, 4, 0, 3]}
    r = evaluasi.ringkas("tes", cm, error=0, daftar_waktu=w)
    kons, ketat = r[0], r[1]
    assert kons["tp"] == 3 and kons["fp"] == 1
    assert abs(kons["akurasi"] - 0.7) < 1e-9
    assert abs(kons["recall"] - 0.6) < 1e-9
    assert abs(kons["presisi"] - 0.75) < 1e-9
    assert ketat["fp"] == 0