from fastapi import FastAPI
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
    return cek_url(data.url)