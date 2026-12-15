import csv
import io
import re
import sqlite3
from urllib.parse import urlsplit, urlunsplit

from fpdf import FPDF

DB = "data/riwayat.db"
SENSITIF = ("token", "password", "passwd", "pwd", "email", "key", "secret",
            "session", "auth", "otp", "pin", "code", "phone", "nik")
EMAIL = re.compile(r"[\w.+-]+(@|%40)[\w-]+\.[\w.-]+", re.I)
KOLOM = ["waktu", "url", "status", "skor", "indikator"]


def samarkan(url):
    """Ganti data pribadi di URL dengan *** (dipakai sebelum kirim dan simpan)."""
    b = urlsplit(url)
    netloc = b.netloc
    if "@" in netloc:
        netloc = "***@" + netloc.rsplit("@", 1)[1]

    parameter = []
    for item in b.query.split("&"):
        nama, sama, nilai = item.partition("=")
        if sama and any(k in nama.lower() for k in SENSITIF):
            nilai = "***"
        parameter.append(nama + sama + EMAIL.sub("***", nilai))

    return urlunsplit((b.scheme, netloc, EMAIL.sub("***", b.path),
                       "&".join(parameter), ""))


def buka():
    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    db.execute("CREATE TABLE IF NOT EXISTS riwayat (id INTEGER PRIMARY KEY, "
               "waktu TEXT, url TEXT, status TEXT, skor INTEGER, indikator TEXT)")
    return db


def save_history(hasil):
    db = buka()
    with db:
        db.execute(
            "INSERT INTO riwayat (waktu, url, status, skor, indikator) VALUES (?, ?, ?, ?, ?)",
            (hasil["waktu"], samarkan(hasil["url"]), hasil["status"],
             hasil["skor"], "; ".join(hasil["indikator"])),
        )
    db.close()


def ambil_riwayat(batas=100):
    db = buka()
    baris = db.execute("SELECT waktu, url, status, skor, indikator FROM riwayat "
                       "ORDER BY id DESC LIMIT ?", (batas,)).fetchall()
    db.close()
    return [dict(b) for b in baris]


def ke_csv():
    keluaran = io.StringIO()
    penulis = csv.DictWriter(keluaran, fieldnames=KOLOM)
    penulis.writeheader()
    penulis.writerows(ambil_riwayat(1000))
    return keluaran.getvalue()


def ke_pdf():
    def aman(teks):  # font bawaan PDF hanya mendukung latin-1
        return str(teks).encode("latin-1", "replace").decode("latin-1")

    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 10, "Laporan Pengecekan URL", new_x="LMARGIN", new_y="NEXT")
    for r in ambil_riwayat(200):
        pdf.set_font("Helvetica", "B", 10)
        judul = f"{r['waktu']}  |  {r['status']}  |  skor {r['skor']}"
        pdf.multi_cell(0, 6, aman(judul), new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(0, 5, aman(r["url"]), new_x="LMARGIN", new_y="NEXT",
                       wrapmode="CHAR")
        if r["indikator"]:
            pdf.multi_cell(0, 5, aman(r["indikator"]), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(3)
    return bytes(pdf.output())
