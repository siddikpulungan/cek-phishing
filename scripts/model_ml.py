"""Model machine learning sederhana untuk deteksi URL phishing (fitur dari URL saja, tanpa API)."""
import csv
import sys
from pathlib import Path
from urllib.parse import urlsplit

from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import cross_val_score, train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.analysis.analyzer import KATA, PEMENDEK, adalah_ip, domain_tiruan, jumlah_subdomain, normalisasi

DATASET = Path("data/dataset.csv")
HASIL = Path("docs/hasil_ml.csv")
SEED = 42


def fitur(url):
    url = normalisasi(url)
    b = urlsplit(url)
    host = b.hostname or ""
    teks = (host + b.path + "?" + b.query).lower()
    return [
        len(url),
        len(host),
        host.count("."),
        host.count("-"),
        url.count("@"),
        sum(c.isdigit() for c in url),
        int(adalah_ip(host)),
        int(b.scheme == "http"),
        jumlah_subdomain(host),
        int(b.port is not None),
        int(any(k in teks for k in KATA)),
        int(domain_tiruan(host)),
        int(host.removeprefix("www.") in PEMENDEK),
        int("xn--" in host or not host.isascii()),
        b.path.count("/"),
        url.count("?") + url.count("=") + url.count("&"),
        len(b.path),
    ]


def baca_dataset():
    X, y, urls = [], [], []
    with DATASET.open(encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or "url" not in reader.fieldnames or "label" not in reader.fieldnames:
            raise SystemExit(f"Kolom 'url' dan 'label' tidak ditemukan. Kolom yang ada: {reader.fieldnames}")
        for baris in reader:
            try:
                X.append(fitur(baris["url"]))
            except ValueError:
                continue
            y.append(1 if "phishing" in baris["label"].lower() else 0)
            urls.append(baris["url"])
    return X, y, urls


def main():
    X, y, urls = baca_dataset()
    print(f"Jumlah URL: {len(y)} (phishing={sum(y)}, legitimate={len(y) - sum(y)})")

    X_latih, X_uji, y_latih, y_uji, _, url_uji = train_test_split(
        X, y, urls, test_size=0.2, random_state=SEED, stratify=y)

    model = make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000, random_state=SEED))

    cv = cross_val_score(model, X_latih, y_latih, cv=5, scoring="f1")
    print(f"F1 validasi silang (data latih, 5 lipatan): {cv.mean():.2%} (+/- {cv.std():.2%})")

    model.fit(X_latih, y_latih)
    prediksi = model.predict(X_uji)

    tn, fp, fn, tp = confusion_matrix(y_uji, prediksi, labels=[0, 1]).ravel()
    metrik = {
        "Data uji": len(y_uji),
        "TP": tp, "TN": tn, "FP": fp, "FN": fn,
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


if __name__ == "__main__":
    main()