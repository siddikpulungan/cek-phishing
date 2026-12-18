"""Model machine learning sederhana untuk deteksi URL phishing (fitur dari URL saja, tanpa API).

Pembagian data sama dengan scripts/evaluasi.py (acak, seed 42, 20% uji).
Setelah dievaluasi, model dilatih ulang dengan seluruh data dan disimpan ke models/model_ml.joblib.
"""
import csv
import random
import sys
from pathlib import Path

import joblib
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import cross_val_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from app.analysis.ml import MODEL_PATH, fitur

DATASET = ROOT / "data" / "dataset.csv"
HASIL = ROOT / "docs" / "hasil_ml.csv"
SEED = 42


def baca_dataset():
    hasil = []
    with DATASET.open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or "url" not in reader.fieldnames or "label" not in reader.fieldnames:
            raise SystemExit(f"Kolom 'url' dan 'label' tidak ditemukan. Kolom yang ada: {reader.fieldnames}")
        for baris in reader:
            try:
                x = fitur(baris["url"])
            except ValueError:
                continue
            y = 1 if "phishing" in baris["label"].lower() else 0
            hasil.append((x, y, baris["url"]))
    return hasil


def bagi(data, rasio_uji=0.2, acak=SEED):
    data = data[:]
    random.Random(acak).shuffle(data)
    batas = max(1, round(len(data) * rasio_uji))
    return data[batas:], data[:batas]


def buat_model():
    return make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000, random_state=SEED))


def main():
    baris = baca_dataset()
    jumlah_phishing = sum(b[1] for b in baris)
    print(f"Jumlah URL: {len(baris)} (phishing={jumlah_phishing}, legitimate={len(baris) - jumlah_phishing})")

    latih, uji = bagi(baris)
    print(f"Latih: {len(latih)}  |  uji: {len(uji)}")

    X_latih = [b[0] for b in latih]
    y_latih = [b[1] for b in latih]
    X_uji = [b[0] for b in uji]
    y_uji = [b[1] for b in uji]
    url_uji = [b[2] for b in uji]

    model = buat_model()
    cv = cross_val_score(model, X_latih, y_latih, cv=5, scoring="f1")
    print(f"F1 validasi silang (data latih, 5 lipatan): {cv.mean():.2%} (+/- {cv.std():.2%})")

    model.fit(X_latih, y_latih)
    prediksi = model.predict(X_uji)

    tn, fp, fn, tp = confusion_matrix(y_uji, prediksi, labels=[0, 1]).ravel()
    metrik = {
        "Data uji": len(y_uji),
        "TP": int(tp), "TN": int(tn), "FP": int(fp), "FN": int(fn),
        "Akurasi": accuracy_score(y_uji, prediksi),
        "Presisi": precision_score(y_uji, prediksi, zero_division=0),
        "Recall": recall_score(y_uji, prediksi, zero_division=0),
        "F1": f1_score(y_uji, prediksi, zero_division=0),
    }
    for nama, nilai in metrik.items():
        print(f"{nama}: {nilai:.2%}" if isinstance(nilai, float) else f"{nama}: {nilai}")

    print("\nURL salah prediksi:")
    for url, benar, tebak in zip(url_uji, y_uji, prediksi):
        if benar != tebak:
            print(f"  label={benar} prediksi={tebak} {url}")

    HASIL.parent.mkdir(parents=True, exist_ok=True)
    with HASIL.open("w", encoding="utf-8", newline="") as f:
        tulis = csv.writer(f)
        tulis.writerow(["metrik", "nilai"])
        for nama, nilai in metrik.items():
            tulis.writerow([nama, f"{nilai:.4f}" if isinstance(nilai, float) else nilai])
    print(f"\nHasil disimpan ke {HASIL}")

    # Model untuk aplikasi: dilatih ulang dengan seluruh data
    model_final = buat_model()
    model_final.fit([b[0] for b in baris], [b[1] for b in baris])
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model_final, MODEL_PATH)
    print(f"Model untuk aplikasi disimpan ke {MODEL_PATH}")


if __name__ == "__main__":
    main()
