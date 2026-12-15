import ipaddress
from urllib.parse import urlsplit, urlunsplit

PEMENDEK = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "s.id", "is.gd", "cutt.ly"}
KATA = ("login", "verify", "verifikasi", "secure", "account", "akun",
        "update", "password", "bank", "hadiah")
AKHIRAN_GANDA = {"co", "ac", "go", "or", "web", "sch", "my", "biz"}
MEREK = {"google", "facebook", "instagram", "whatsapp", "paypal",
         "shopee", "tokopedia", "mandiri", "dana"}


def normalisasi(url):
    url = url.strip()
    if not url or len(url) > 2000 or any(c.isspace() for c in url):
        raise ValueError("URL kosong, terlalu panjang, atau mengandung spasi")
    if "://" not in url:
        url = "https://" + url
    bagian = urlsplit(url)
    skema = bagian.scheme.lower()
    host = (bagian.hostname or "").rstrip(".")
    port = bagian.port  # ValueError kalau port tidak sah
    if skema not in ("http", "https"):
        raise ValueError("Hanya URL http atau https yang bisa dicek")
    if "." not in host and ":" not in host:
        raise ValueError("Nama domain tidak valid")

    netloc = f"[{host}]" if ":" in host else host
    if port and port != {"http": 80, "https": 443}[skema]:
        netloc += f":{port}"
    if "@" in bagian.netloc:
        netloc = bagian.netloc.rsplit("@", 1)[0] + "@" + netloc
    return urlunsplit((skema, netloc, bagian.path, bagian.query, ""))


def adalah_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def jumlah_subdomain(host):
    label = host.removeprefix("www.").split(".")
    ganda = len(label) > 2 and len(label[-1]) == 2 and label[-2] in AKHIRAN_GANDA
    return max(len(label) - (3 if ganda else 2), 0)


def domain_tiruan(host):
    for kata in host.replace("-", ".").split("."):
        asli = kata.translate(str.maketrans("0135", "oles"))
        if asli != kata and asli in MEREK:
            return True
    return False


def analyze_url(url):
    url = normalisasi(url)
    b = urlsplit(url)
    host = b.hostname
    ip = adalah_ip(host)
    teks = (host + b.path + "?" + b.query).lower()

    aturan = [
        (ip, 30, "Memakai alamat IP, bukan nama domain"),
        (domain_tiruan(host), 30, "Domain meniru nama merek terkenal"),
        ("@" in b.netloc, 30, "Ada tanda @ yang menyamarkan tujuan"),
        ("xn--" in host or not host.isascii(), 25, "Domain memakai karakter mirip (punycode)"),
        (host.removeprefix("www.") in PEMENDEK, 30, "Memakai pemendek link"),
        (not ip and jumlah_subdomain(host) >= 3, 15, "Subdomain terlalu banyak"),
        (b.port is not None, 15, "Memakai port tidak umum"),
        (any(k in teks for k in KATA), 15, "Mengandung kata yang sering dipakai penipu"),
        (b.scheme == "http", 10, "Tidak memakai HTTPS"),
        (host.count("-") >= 2, 10, "Banyak tanda hubung pada domain"),
        (len(url) > 75, 10, "URL sangat panjang"),
    ]
    kena = [(poin, pesan) for cocok, poin, pesan in aturan if cocok]
    return {
        "url": url,
        "skor": min(sum(p for p, _ in kena), 100),
        "indikator": [pesan for _, pesan in kena],
    }


SARAN = {
    "phishing": "Jangan dibuka dan jangan isi data apa pun.",
    "suspicious": "Hati-hati. Pastikan alamatnya resmi sebelum membuka.",
    "safe": "Tidak ditemukan tanda bahaya, tetapi tetap waspada.",
    "unknown": "Belum bisa dipastikan. Jangan anggap aman, coba cek lagi nanti.",
}


def decide(analisis, sumber):
    # Tahap 1: hasil API. Tahap 2: digabung dengan skor lokal.
    data = {s["name"]: s for s in sumber if s["status"] == "ok"}
    vt = data.get("virustotal")
    pt = data.get("phishtank")
    jahat = vt["malicious"] if vt else 0
    curiga = vt["suspicious"] if vt else 0
    skor = analisis["skor"]

    if (pt and pt.get("is_phishing")) or jahat >= 3:
        status = "phishing"
    elif jahat or curiga or skor >= 30:
        status = "suspicious"  # indikator lokal tetap dihitung walau API tidak menemukan ancaman
    elif vt and jahat == 0 and curiga == 0:
        # Hanya hasil VT yang benar-benar bersih yang cukup untuk status safe.
        # PhishTank tidak menemukan URL (in_database=False) bukan bukti URL bersih.
        status = "safe"
    else:
        # Termasuk PhishTank no-match atau kedua layanan gagal/tidak tersedia.
        status = "unknown"
    return {"status": status, "saran": SARAN[status],
            "skor": skor, "indikator": analisis["indikator"]}