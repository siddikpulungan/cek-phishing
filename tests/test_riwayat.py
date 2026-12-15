import pytest
from app.history import store


@pytest.fixture(autouse=True)
def db_sementara(tmp_path, monkeypatch):
    monkeypatch.setattr(store, "DB", str(tmp_path / "tes.db"))


def test_samarkan():
    url = "https://user:rahasia@a.com/u/budi@mail.com?token=abc123&q=sepatu"
    hasil = store.samarkan(url)
    for bocor in ("rahasia", "budi@mail.com", "abc123"):
        assert bocor not in hasil
    assert "q=sepatu" in hasil


def test_simpan_dan_ekspor():
    store.save_history({"waktu": "2026-12-14 10:00:00", "url": "https://a.com/?otp=999",
                        "status": "safe", "skor": 0, "indikator": []})
    assert store.ambil_riwayat()[0]["url"] == "https://a.com/?otp=***"
    assert "https://a.com" in store.ke_csv()
    assert store.ke_pdf().startswith(b"%PDF")
