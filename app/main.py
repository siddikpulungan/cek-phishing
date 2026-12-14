from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from app.services.pipeline import cek_url

app = FastAPI()

class Permintaan(BaseModel):
    url: str

@app.get("/")
def root():
    return {"pesan": "Backend berjalan"}

@app.post("/api/check")
def check(data: Permintaan):
    try:
        return cek_url(data.url)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))