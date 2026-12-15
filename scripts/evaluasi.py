"""Uji akurasi sistem terhadap dataset berlabel.

Cara pakai (dari folder utama proyek, .venv aktif):
    python scripts/evaluasi.py                  # hanya skor lokal, cepat, tanpa kuota API
    python scripts/evaluasi.py --dengan-api      # ikut VirusTotal & PhishTank, lambat (kuota terbatas)

Dataset: data/dataset.csv (kolom: url,label,sumber,tanggal)
label harus "phishing" atau "aman".
Kalau data/dataset.csv belum ada, dipakai data/dataset_contoh.csv (contoh buatan,
BUKAN untuk laporan akhir).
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

AMBANG_SKOR_LOKAL = 30  # skor lokal >= ini dianggap prediksi "phishing" saat mode cepat


def baca_dataset():
    for nama in ("dataset.csv", "dataset_contoh.csv"):
        jalur = ROOT / "data" / nama
        if jalur.exists():
            with open(jalur, newline="", encoding="utf-8") as f:
                baris = [b for b in csv.DictReader(f) if b.get("label")]
            if nama == "dataset_contoh.csv":
                print("Peringatan: memakai data/dataset_contoh.csv (contoh buatan).")
                print("Ganti dengan data/dataset.csv berisi data asli untuk laporan akhir.\n")
            return baris
    raise SystemExit("Tidak ada data/dataset.csv atau data/dataset_contoh.csv")


def bagi_latih_uji(baris, rasio_uji=0.2, acak=42):
    data = baris[:]
    random.Random(acak).shuffle(data)
    batas = max(1, round(len(data) * rasio_uji))
    return data[batas:], data[:batas]  # latih, uji


def prediksi(url, dengan_api):
    mulai = time.perf_counter()
    try:
        analisis = analyze_url(url)
    except ValueError as e:
        return None, 0.0, str(e)

    sumber = check_sources(analisis["url"]) if dengan_api else []
    hasil = decide(analisis, sumber)
    lama = time.perf_counter() - mulai

    if dengan_api:
        status = hasil["status"]
        if status == "unknown":  # API gagal/tanpa key: pakai skor lokal saja
            status = "phishing" if analisis["skor"] >= AMBANG_SKOR_LOKAL else "aman"
        else:
            status = "phishing" if status in ("phishing", "suspicious") else "aman"
    else:
        status = "phishing" if analisis["skor"] >= AMBANG_SKOR_LOKAL else "aman"
    return status, lama, None


def jalankan(baris, dengan_api, label_set):
    tp = tn = fp = fn = error = 0
    waktu = []
    detail = []
    for i, b in enumerate(baris, 1):
        pred, lama, salah = prediksi(b["url"], dengan_api)
        asli = b["label"].strip().lower()
        if pred is None:
            error += 1
            detail.append((b["url"], asli, "error", salah))
            continue
        waktu.append(lama)
        if pred == "phishing" and asli == "phishing":
            tp += 1
        elif pred == "aman" and asli == "aman":
            tn += 1
        elif pred == "phishing" and asli == "aman":
            fp += 1
        elif pred == "aman" and asli == "phishing":
            fn += 1
        detail.append((b["url"], asli, pred, ""))
        print(f"[{i}/{len(baris)}] {pred:10s} asli={asli:10s} {b['url']}")
        if dengan_api:
            time.sleep(15)  # jaga kuota VirusTotal: 4 permintaan/menit
    return tp, tn, fp, fn, error, waktu, detail


def ringkas(nama, tp, tn, fp, fn, error, waktu):
    total = tp + tn + fp + fn
    akurasi = (tp + tn) / total if total else 0
    presisi = tp / (tp + fp) if (tp + fp) else 0
    recall = tp / (tp + fn) if (tp + fn) else 0
    f1 = 2 * presisi * recall / (presisi + recall) if (presisi + recall) else 0
    rerata = sum(waktu) / len(waktu) if waktu else 0
    print(f"\n== Hasil {nama} ==")
    print(f"Data diuji     : {total} (error: {error})")
    print(f"Akurasi        : {akurasi:.1%}")
    print(f"Presisi        : {presisi:.1%}  (dari yang diprediksi phishing, berapa % benar)")
    print(f"Recall         : {recall:.1%}  (dari phishing asli, berapa % terdeteksi)")
    print(f"F1-score       : {f1:.1%}")
    print(f"Waktu respons  : rata-rata {rerata*1000:.0f} ms, terlama {max(waktu, default=0)*1000:.0f} ms")
    print(f"Detail: TP={tp} TN={tn} FP={fp} FN={fn}")
    return {"nama": nama, "total": total, "error": error, "akurasi": akurasi,
            "presisi": presisi, "recall": recall, "f1": f1,
            "rerata_ms": rerata * 1000, "tp": tp, "tn": tn, "fp": fp, "fn": fn}


def simpan_csv(ringkasan_list, detail_uji):
    jalur = ROOT / "docs" / "hasil_pengujian.csv"
    jalur.parent.mkdir(exist_ok=True)
    with open(jalur, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["bagian", "total", "error", "akurasi", "presisi", "recall",
                   "f1", "rerata_ms", "tp", "tn", "fp", "fn"])
        for r in ringkasan_list:
            w.writerow([r["nama"], r["total"], r["error"], f"{r['akurasi']:.3f}",
                       f"{r['presisi']:.3f}", f"{r['recall']:.3f}", f"{r['f1']:.3f}",
                       f"{r['rerata_ms']:.0f}", r["tp"], r["tn"], r["fp"], r["fn"]])
        w.writerow([])
        w.writerow(["url", "label_asli", "prediksi", "catatan"])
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
    hasil_uji = jalankan(uji, args.dengan_api, {"phishing", "aman"})
    r_uji = ringkas("data uji", *hasil_uji[:6])

    simpan_csv([r_uji], hasil_uji[6])


if __name__ == "__main__":
    main()
