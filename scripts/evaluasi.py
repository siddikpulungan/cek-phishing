"""Uji akurasi sistem terhadap dataset berlabel.

Cara pakai (dari folder utama proyek, .venv aktif):
    python scripts/evaluasi.py                  # hanya skor lokal, cepat, tanpa kuota API
    python scripts/evaluasi.py --dengan-api      # ikut VirusTotal & PhishTank, lambat (kuota terbatas)

Dataset: data/dataset.csv (kolom: url,label,sumber,tanggal)
label harus "phishing" atau "aman".
Kalau data/dataset.csv belum ada, dipakai data/dataset_contoh.csv (contoh buatan,
BUKAN untuk laporan akhir).

Mencatat tiga waktu terpisah sesuai panduan tugas: waktu analisis lokal,
waktu pemeriksaan API, dan waktu keseluruhan.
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
    """Mengembalikan (status_prediksi, {lokal_ms, api_ms, total_ms}, pesan_error)."""
    mulai_total = time.perf_counter()

    mulai_lokal = time.perf_counter()
    try:
        analisis = analyze_url(url)
    except ValueError as e:
        return None, {}, str(e)
    lokal_ms = (time.perf_counter() - mulai_lokal) * 1000

    api_ms = 0.0
    sumber = []
    if dengan_api:
        mulai_api = time.perf_counter()
        sumber = check_sources(analisis["url"])
        api_ms = (time.perf_counter() - mulai_api) * 1000

    hasil = decide(analisis, sumber)
    total_ms = (time.perf_counter() - mulai_total) * 1000

    if dengan_api:
        status = hasil["status"]
        if status == "unknown":  # API gagal/tanpa key: pakai skor lokal saja
            status = "phishing" if analisis["skor"] >= AMBANG_SKOR_LOKAL else "aman"
        else:
            status = "phishing" if status in ("phishing", "suspicious") else "aman"
    else:
        status = "phishing" if analisis["skor"] >= AMBANG_SKOR_LOKAL else "aman"

    waktu = {"lokal_ms": lokal_ms, "api_ms": api_ms, "total_ms": total_ms}
    return status, waktu, None


def jalankan(baris, dengan_api):
    tp = tn = fp = fn = error = 0
    daftar_waktu = []
    detail = []
    for i, b in enumerate(baris, 1):
        pred, waktu, salah = prediksi(b["url"], dengan_api)
        asli = b["label"].strip().lower()
        if pred is None:
            error += 1
            detail.append((b["url"], asli, "error", salah))
            continue
        daftar_waktu.append(waktu)
        if pred == "phishing" and asli == "phishing":
            tp += 1
        elif pred == "aman" and asli == "aman":
            tn += 1
        elif pred == "phishing" and asli == "aman":
            fp += 1
        elif pred == "aman" and asli == "phishing":
            fn += 1
        detail.append((b["url"], asli, pred, ""))
        print(f"[{i}/{len(baris)}] {pred:10s} asli={asli:10s} "
              f"(lokal {waktu['lokal_ms']:.0f}ms, api {waktu['api_ms']:.0f}ms) {b['url']}")
        if dengan_api:
            time.sleep(15)  # jaga kuota VirusTotal: 4 permintaan/menit
    return tp, tn, fp, fn, error, daftar_waktu, detail


def rerata(daftar_waktu, kunci):
    nilai = [w[kunci] for w in daftar_waktu]
    return sum(nilai) / len(nilai) if nilai else 0


def ringkas(nama, tp, tn, fp, fn, error, daftar_waktu):
    total = tp + tn + fp + fn
    akurasi = (tp + tn) / total if total else 0
    presisi = tp / (tp + fp) if (tp + fp) else 0
    recall = tp / (tp + fn) if (tp + fn) else 0
    f1 = 2 * presisi * recall / (presisi + recall) if (presisi + recall) else 0
    lokal = rerata(daftar_waktu, "lokal_ms")
    api = rerata(daftar_waktu, "api_ms")
    total_ms = rerata(daftar_waktu, "total_ms")
    print(f"\n== Hasil {nama} ==")
    print(f"Data diuji        : {total} (error: {error})")
    print(f"Akurasi           : {akurasi:.1%}")
    print(f"Presisi           : {presisi:.1%}  (dari yang diprediksi phishing, berapa % benar)")
    print(f"Recall            : {recall:.1%}  (dari phishing asli, berapa % terdeteksi)")
    print(f"F1-score          : {f1:.1%}")
    print(f"Waktu analisis lokal (rata-rata) : {lokal:.0f} ms")
    print(f"Waktu pemeriksaan API (rata-rata): {api:.0f} ms")
    print(f"Waktu keseluruhan (rata-rata)    : {total_ms:.0f} ms")
    print(f"Detail: TP={tp} TN={tn} FP={fp} FN={fn}")
    return {"nama": nama, "total": total, "error": error, "akurasi": akurasi,
            "presisi": presisi, "recall": recall, "f1": f1,
            "lokal_ms": lokal, "api_ms": api, "total_ms": total_ms,
            "tp": tp, "tn": tn, "fp": fp, "fn": fn}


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
    hasil_uji = jalankan(uji, args.dengan_api)
    r_uji = ringkas("data uji", *hasil_uji[:6])

    simpan_csv([r_uji], hasil_uji[6])


if __name__ == "__main__":
    main()
