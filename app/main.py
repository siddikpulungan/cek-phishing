from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel
from app.history.store import ambil_riwayat, ke_csv, ke_pdf
from app.services.pipeline import cek_url

app = FastAPI()

class Permintaan(BaseModel):
    url: str

@app.get("/")
def halaman():
    return FileResponse("app/static/index.html")

@app.post("/api/check")
def check(data: Permintaan):
    try:
        return cek_url(data.url)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.get("/api/riwayat")
def riwayat():
    return ambil_riwayat()

def unduhan(isi, jenis, nama):
    return Response(isi, media_type=jenis,
                    headers={"Content-Disposition": f"attachment; filename={nama}"})

@app.get("/api/riwayat.csv")
def riwayat_csv():
    return unduhan(ke_csv(), "text/csv; charset=utf-8", "riwayat.csv")

@app.get("/api/riwayat.pdf")
def riwayat_pdf():
    return unduhan(ke_pdf(), "application/pdf", "riwayat.pdf")
