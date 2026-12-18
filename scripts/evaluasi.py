"""Uji akurasi sistem terhadap dataset berlabel.

Cara pakai (dari folder utama proyek, .venv aktif):
    python scripts/evaluasi.py                   # hanya skor lokal, cepat, tanpa kuota API
    python scripts/evaluasi.py --dengan-api      # ikut VirusTotal & PhishTank, lambat (kuota terbatas)

Dataset: data/dataset.csv (kolom: url,label,sumber,tanggal)
label harus "phishing" atau "aman".

Dua versi hasil dilaporkan:
- konservatif: status phishing dan mencurigakan dihitung sebagai "phishing"
- ketat: hanya status phishing yang dihitung sebagai "phishing"
"""
import argparse
import csv
import random
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.analysis.analyzer import analyze_url, decide
from app.integrations.checker import check_sources

AMBANG_SKOR_LOKAL = 30  # skor lokal >= ini dianggap prediksi "phishing" saat tanpa API
MODE = {"konservatif": "phishing + mencurigakan", "ketat": "hanya phishing"}


def baca_dataset():
    jalur = ROOT / "data" / "dataset.csv"
    if not jalur.exists():
        raise SystemExit("data/dataset.csv tidak ditemukan")
    with open(jalur, newline="", encoding="utf-8") as f:
        return [b for b in csv.DictReader(f) if b.get("label")]


def bagi_latih_uji(baris, rasio_uji=0.2, acak=42):
    data = baris[:]
    random.Random(acak).shuffle(data)
    batas = max(1, round(len(data) * rasio_uji))
    return data[batas:], data[:batas]  # latih, uji


def prediksi(url, dengan_api):
    """Mengembalikan (status_konservatif, status_ketat, waktu, pesan_error)."""
    mulai_total = time.perf_counter()

    mulai_lokal = time.perf_counter()
    try:
        analisis = analyze_url(url)
    except ValueError as e:
        return None, None, {}, str(e)
    lokal_ms = (time.perf_counter() - mulai_lokal) * 1000

    api_ms = 0.0
    sumber = []
    if dengan_api:
        mulai_api = time.perf_counter()
        sumber = check_sources(analisis["url"])
        api_ms = (time.perf_counter() - mulai_api) * 1000

    hasil = decide(analisis, sumber)
    total_ms = (time.perf_counter() - mulai_total) * 1000

    if dengan_api and hasil["status"] != "unknown":
        mentah = hasil["status"]  # phishing, suspicious, atau safe
        konservatif = "phishing" if mentah in ("phishing", "suspicious") else "aman"
        ketat = "phishing" if mentah == "phishing" else "aman"
    else:
        # tanpa API, atau API tidak memberi keputusan (unknown): pakai skor lokal
        konservatif = ketat = "phishing" if analisis["skor"] >= AMBANG_SKOR_LOKAL else "aman"

    waktu = {"lokal_ms": lokal_ms, "api_ms": api_ms, "total_ms": total_ms}
    return konservatif, ketat, waktu, None


def catat(c, pred, asli):
    # c = [tp, tn, fp, fn]
    if pred == "phishing" and asli == "phishing":
        c[0] += 1
    elif pred == "aman" and asli == "aman":
        c[1] += 1
    elif pred == "phishing" and asli == "aman":
        c[2] += 1
    elif pred == "aman" and asli == "phishing":
        c[3] += 1


def jalankan(baris, dengan_api):
    cm = {"konservatif": [0, 0, 0, 0], "ketat": [0, 0, 0, 0]}
    error = 0
    daftar_waktu = []
    detail = []
    for i, b in enumerate(baris, 1):
        kons, ketat, waktu, salah = prediksi(b["url"], dengan_api)
        asli = b["label"].strip().lower()
        if kons is None:
            error += 1
            detail.append((b["url"], asli, "error", salah))
            continue
        daftar_waktu.append(waktu)
        catat(cm["konservatif"], kons, asli)
        catat(cm["ketat"], ketat, asli)
        detail.append((b["url"], asli, kons, ketat))
        print(f"[{i}/{len(baris)}] konservatif={kons:8s} ketat={ketat:8s} asli={asli:8s} "
              f"(lokal {waktu['lokal_ms']:.0f}ms, api {waktu['api_ms']:.0f}ms) {b['url']}")
        if dengan_api:
            time.sleep(15)  # jaga kuota VirusTotal: 4 permintaan/menit
    return cm, error, daftar_waktu, detail


def rerata(daftar_waktu, kunci):
    nilai = [w[kunci] for w in daftar_waktu]
    return sum(nilai) / len(nilai) if nilai else 0


def metrik(tp, tn, fp, fn):
    total = tp + tn + fp + fn
    akurasi = (tp + tn) / total if total else 0
    presisi = tp / (tp + fp) if (tp + fp) else 0
    recall = tp / (tp + fn) if (tp + fn) else 0
    f1 = 2 * presisi * recall / (presisi + recall) if (presisi + recall) else 0
    return total, akurasi, presisi, recall, f1


def ringkas(nama, cm, error, daftar_waktu):
    lokal = rerata(daftar_waktu, "lokal_ms")
    api = rerata(daftar_waktu, "api_ms")
    total_ms = rerata(daftar_waktu, "total_ms")
    hasil = []
    for kunci, (tp, tn, fp, fn) in cm.items():
        total, akurasi, presisi, recall, f1 = metrik(tp, tn, fp, fn)
        print(f"\n== {nama}, mode {kunci} ({MODE[kunci]}) ==")
        print(f"Data diuji        : {total} (error: {error})")
        print(f"Akurasi           : {akurasi:.1%}")
        print(f"Presisi           : {presisi:.1%}")
        print(f"Recall            : {recall:.1%}")
        print(f"F1-score          : {f1:.1%}")
        print(f"Waktu analisis lokal (rata-rata) : {lokal:.0f} ms")
        print(f"Waktu pemeriksaan API (rata-rata): {api:.0f} ms")
        print(f"Waktu keseluruhan (rata-rata)    : {total_ms:.0f} ms")
        print(f"Detail: TP={tp} TN={tn} FP={fp} FN={fn}")
        hasil.append({"nama": f"{nama} ({kunci})", "total": total, "error": error,
                      "akurasi": akurasi, "presisi": presisi, "recall": recall, "f1": f1,
                      "lokal_ms": lokal, "api_ms": api, "total_ms": total_ms,
                      "tp": tp, "tn": tn, "fp": fp, "fn": fn})
    return hasil


def simpan_csv(ringkasan_list, detail_uji):
    jalur = ROOT / "docs" / "hasil_pengujian.csv"
    jalur.parent.mkdir(exist_ok=True)
    with open(jalur, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["bagian", "total", "error", "akurasi", "presisi", "recall", "f1",
                    "lokal_ms", "api_ms", "total_ms", "tp", "tn", "fp", "fn"])
        for r in ringkasan_list:
            w.writerow([r["nama"], r["total"], r["error"], f"{r['akurasi']:.3f}",
                        f"{r['presisi']:.3f}", f"{r['recall']:.3f}", f"{r['f1']:.3f}",
                        f"{r['lokal_ms']:.0f}", f"{r['api_ms']:.0f}", f"{r['total_ms']:.0f}",
                        r["tp"], r["tn"], r["fp"], r["fn"]])
        w.writerow([])
        w.writerow(["url", "label_asli", "prediksi_konservatif", "prediksi_ketat"])
        for d in detail_uji:
            w.writerow(d)
    print(f"\nDisimpan ke {jalur}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--dengan-api", action="store_true",
                   help="ikut panggil VirusTotal & PhishTank (lambat, pakai kuota)")
    args = p.parse_args()

    baris = baca_dataset()
    latih, uji = bagi_latih_uji(baris)
    print(f"Total data: {len(baris)}  |  latih: {len(latih)}  |  uji: {len(uji)}\n")

    print("--- Menguji data UJI ---")
    cm, error, daftar_waktu, detail = jalankan(uji, args.dengan_api)
    hasil = ringkas("data uji", cm, error, daftar_waktu)
    simpan_csv(hasil, detail)


if __name__ == "__main__":
    main()