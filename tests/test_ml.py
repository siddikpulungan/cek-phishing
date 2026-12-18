import sys
from pathlib import Path

import joblib
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.analysis import ml


def test_fitur_jumlah_17():
    assert len(ml.fitur("https://www.google.com")) == 17


def test_prediksi_tanpa_model_mengembalikan_none(tmp_path):
    assert ml.prediksi_ml("https://www.google.com", path=tmp_path / "tidak_ada.joblib") is None


def test_prediksi_dengan_model_kecil(tmp_path):
    X = [ml.fitur("https://www.google.com"), ml.fitur("http://192.168.1.1/login-verify-akun")] * 5
    y = [0, 1] * 5
    model = make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000))
    model.fit(X, y)
    path = tmp_path / "model_uji.joblib"
    joblib.dump(model, path)

    hasil = ml.prediksi_ml("http://192.168.1.1/login-verify-akun", path=path)
    assert hasil["prediksi"] == "phishing"
    assert 0 <= hasil["peluang_phishing"] <= 1
