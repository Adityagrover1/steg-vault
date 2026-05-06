from fastapi import FastAPI, File, UploadFile, Form, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from cryptography.fernet import Fernet
from stegano import lsb
import base64, json, os, wave

app = FastAPI()


# ── SHA-256
_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

# First 32 bits of the fractional parts of the square roots of the first 8 primes
_H0 = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]

def _rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF

def sha256(data: bytes) -> bytes:
    msg = bytearray(data)
    bit_len = len(data) * 8
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0x00)
    msg += bit_len.to_bytes(8, "big")

    h = list(_H0)
    for i in range(0, len(msg), 64):
        chunk = msg[i : i + 64]
        w = [int.from_bytes(chunk[j : j + 4], "big") for j in range(0, 64, 4)]
        for j in range(16, 64):
            s0 = _rotr(w[j-15], 7)  ^ _rotr(w[j-15], 18) ^ (w[j-15] >> 3)
            s1 = _rotr(w[j-2],  17) ^ _rotr(w[j-2],  19) ^ (w[j-2]  >> 10)
            w.append((w[j-16] + s0 + w[j-7] + s1) & 0xFFFFFFFF)

        a, b, c, d, e, f, g, hh = h
        for j in range(64):
            S1    = _rotr(e, 6)  ^ _rotr(e, 11) ^ _rotr(e, 25)
            ch    = (e & f) ^ (~e & g)
            temp1 = (hh + S1 + ch + _K[j] + w[j]) & 0xFFFFFFFF
            S0    = _rotr(a, 2)  ^ _rotr(a, 13) ^ _rotr(a, 22)
            maj   = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (S0 + maj) & 0xFFFFFFFF
            hh, g, f, e = g, f, e, (d + temp1) & 0xFFFFFFFF
            d,  c, b, a = c, b, a, (temp1 + temp2) & 0xFFFFFFFF

        h = [(x + y) & 0xFFFFFFFF for x, y in zip(h, [a, b, c, d, e, f, g, hh])]

    return b"".join(x.to_bytes(4, "big") for x in h)


# ── HMAC-SHA256

def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    block = 64
    if len(key) > block:
        key = sha256(key)
    key = key.ljust(block, b"\x00")
    o_key = bytes(b ^ 0x5C for b in key)
    i_key = bytes(b ^ 0x36 for b in key)
    return sha256(o_key + sha256(i_key + msg))


# ── file integrity using custom SHA-256

def _hash(path: str) -> str:
    with open(path, "rb") as f:
        data = f.read()
    return sha256(data).hex()


UPLOAD_DIR = "uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)

app.mount("/static", StaticFiles(directory="static"), name="static")


# ── helpers

def _fix_b64(s: str) -> str:
    r = len(s) % 4
    return s + "=" * (4 - r) if r else s

def _split(key: bytes) -> list[str]:
    b64 = base64.urlsafe_b64encode(key).decode()
    n = len(b64) // 3
    return [b64[:n], b64[n:2*n], b64[2*n:]]

def _join(parts: list[str]) -> bytes:
    return base64.urlsafe_b64decode(_fix_b64("".join(parts).strip()))

async def _save(file: UploadFile, path: str) -> None:
    with open(path, "wb") as f:
        f.write(await file.read())


# ── steganography

def img_hide(src: str, secret: str, dst: str) -> None:
    lsb.hide(src, secret).save(dst)

def img_reveal(path: str) -> str:
    return lsb.reveal(path).strip()

def aud_hide(src: str, secret: str, dst: str) -> None:
    with wave.open(src, "rb") as w:
        params, frames = w.getparams(), bytearray(w.readframes(w.getnframes()))
    bits = format(len(secret), "016b") + "".join(format(ord(c), "08b") for c in secret)
    for i, b in enumerate(bits):
        frames[i] = (frames[i] & 0xFE) | int(b)
    with wave.open(dst, "wb") as w:
        w.setparams(params)
        w.writeframes(bytes(frames))

def aud_reveal(path: str) -> str:
    with wave.open(path, "rb") as w:
        frames = list(w.readframes(w.getnframes()))
    n = int("".join(str(frames[i] & 1) for i in range(16)), 2)
    bits = "".join(str(frames[i] & 1) for i in range(16, 16 + n * 8))
    return "".join(chr(int(bits[i : i + 8], 2)) for i in range(0, len(bits), 8)).strip()


# ── routes

@app.get("/")
async def index():
    return FileResponse("static/index.html")

@app.post("/encrypt")
async def encrypt(
    data: str = Form(...),
    image: UploadFile = File(...),
    image2: UploadFile = File(...),
    audio: UploadFile = File(...),
):
    key = Fernet.generate_key()
    encrypted = Fernet(key).encrypt(data.encode()).decode()
    parts = _split(key)

    img_in   = os.path.join(UPLOAD_DIR, "in_image.png")
    img2_in  = os.path.join(UPLOAD_DIR, "in_image2.png")
    aud_in   = os.path.join(UPLOAD_DIR, "in_audio.wav")
    img_out  = os.path.join(UPLOAD_DIR, "encoded_image.png")
    img2_out = os.path.join(UPLOAD_DIR, "encoded_image2.png")
    aud_out  = os.path.join(UPLOAD_DIR, "encoded_audio.wav")

    await _save(image,  img_in)
    await _save(image2, img2_in)
    await _save(audio,  aud_in)

    try:
        img_hide(img_in,  parts[0], img_out)
        img_hide(img2_in, parts[1], img2_out)
        aud_hide(aud_in,  parts[2], aud_out)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

    envelope = base64.urlsafe_b64encode(json.dumps({
        "msg": encrypted,
        "hashes": {
            "img":  _hash(img_out),
            "img2": _hash(img2_out),
            "aud":  _hash(aud_out),
        },
    }).encode()).decode()

    return {
        "ciphertext":     envelope,
        "encoded_image":  "/download/encoded_image.png",
        "encoded_image2": "/download/encoded_image2.png",
        "encoded_audio":  "/download/encoded_audio.wav",
    }

@app.post("/decrypt")
async def decrypt(
    ciphertext: str = Form(...),
    encoded_image: UploadFile = File(...),
    encoded_image2: UploadFile = File(...),
    encoded_audio: UploadFile = File(...),
):
    try:
        payload = json.loads(base64.urlsafe_b64decode(ciphertext).decode())
        msg, hashes = payload["msg"], payload["hashes"]
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid ciphertext format")

    img_path  = os.path.join(UPLOAD_DIR, "dec_image.png")
    img2_path = os.path.join(UPLOAD_DIR, "dec_image2.png")
    aud_path  = os.path.join(UPLOAD_DIR, "dec_audio.wav")

    await _save(encoded_image,  img_path)
    await _save(encoded_image2, img2_path)
    await _save(encoded_audio,  aud_path)

    for actual, expected, name in [
        (_hash(img_path),  hashes["img"],  "Image 1"),
        (_hash(img2_path), hashes["img2"], "Image 2"),
        (_hash(aud_path),  hashes["aud"],  "Audio"),
    ]:
        if actual != expected:
            raise HTTPException(status_code=403, detail=f"{name} file has been tampered with")

    try:
        parts = [img_reveal(img_path), img_reveal(img2_path), aud_reveal(aud_path)]
        key   = _join(parts)
        text  = Fernet(key).decrypt(msg.encode()).decode()
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Decryption failed: {e}")

    return {"decrypted_text": text}

@app.get("/download/{filename}")
async def download(filename: str):
    filename = os.path.basename(filename)
    path = os.path.join(UPLOAD_DIR, filename)
    if not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(path, filename=filename)
