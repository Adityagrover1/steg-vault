from fastapi import FastAPI, File, UploadFile, Form, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from cryptography.fernet import Fernet
from stegano import lsb
import base64, hashlib, json, os, wave
import cv2
import numpy as np

app = FastAPI()

UPLOAD_DIR = "uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)

app.mount("/static", StaticFiles(directory="static"), name="static")


# ── helpers ───────────────────────────────────────────────────────────────────

def _hash(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()

def _fix_b64(s: str) -> str:
    r = len(s) % 4
    return s + "=" * (4 - r) if r else s

def _split(key: bytes) -> list[str]:
    b64 = base64.urlsafe_b64encode(key).decode()
    n, rem = len(b64) // 3, len(b64) % 3
    parts, i = [], 0
    for k in range(3):
        size = n + (1 if k < rem else 0)
        parts.append(b64[i : i + size])
        i += size
    return parts

def _join(parts: list[str]) -> bytes:
    return base64.urlsafe_b64decode(_fix_b64("".join(parts).strip()))

async def _save(file: UploadFile, path: str) -> None:
    with open(path, "wb") as f:
        f.write(await file.read())


# ── steganography ─────────────────────────────────────────────────────────────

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

def vid_hide(src: str, secret: str, dst: str) -> None:
    cap = cv2.VideoCapture(src)
    if not cap.isOpened():
        raise ValueError("Cannot open video file")
    W = int(cap.get(cv2.CAP_PROP_FRAME_WIDTH))
    H = int(cap.get(cv2.CAP_PROP_FRAME_HEIGHT))
    fps = cap.get(cv2.CAP_PROP_FPS) or 25.0
    bits = format(len(secret), "032b") + "".join(format(ord(c), "08b") for c in secret)
    ret, frame = cap.read()
    if not ret:
        cap.release()
        raise ValueError("Cannot read first video frame")
    rest = []
    while True:
        ok, f = cap.read()
        if not ok:
            break
        rest.append(f)
    cap.release()

    flat = frame.flatten().copy()
    for i, b in enumerate(bits):
        flat[i] = (int(flat[i]) & 0xFE) | int(b)

    writer = cv2.VideoWriter(dst, cv2.VideoWriter_fourcc(*"png "), fps, (W, H))
    if not writer.isOpened():
        writer = cv2.VideoWriter(dst, cv2.VideoWriter_fourcc(*"ffv1"), fps, (W, H))
    writer.write(flat.reshape(frame.shape))
    for f in rest:
        writer.write(f)
    writer.release()

def vid_reveal(path: str) -> str:
    cap = cv2.VideoCapture(path)
    ret, frame = cap.read()
    cap.release()
    if not ret:
        raise ValueError("Cannot read video")
    flat = frame.flatten()
    n = int("".join(str(int(flat[i]) & 1) for i in range(32)), 2)
    if n == 0 or n > 1000:
        raise ValueError("Invalid embedded key length in video")
    bits = "".join(str(int(flat[i]) & 1) for i in range(32, 32 + n * 8))
    return "".join(chr(int(bits[i : i + 8], 2)) for i in range(0, len(bits), 8)).strip()


# ── routes ────────────────────────────────────────────────────────────────────

@app.get("/")
async def index():
    return FileResponse("static/index.html")

@app.post("/encrypt")
async def encrypt(
    data: str = Form(...),
    image: UploadFile = File(...),
    video: UploadFile = File(...),
    audio: UploadFile = File(...),
):
    key = Fernet.generate_key()
    encrypted = Fernet(key).encrypt(data.encode()).decode()
    parts = _split(key)

    vid_ext = os.path.splitext(video.filename or "")[1] or ".mp4"
    img_in  = os.path.join(UPLOAD_DIR, "in_image.png")
    vid_in  = os.path.join(UPLOAD_DIR, f"in_video{vid_ext}")
    aud_in  = os.path.join(UPLOAD_DIR, "in_audio.wav")
    img_out = os.path.join(UPLOAD_DIR, "encoded_image.png")
    vid_out = os.path.join(UPLOAD_DIR, "encoded_video.avi")
    aud_out = os.path.join(UPLOAD_DIR, "encoded_audio.wav")

    await _save(image, img_in)
    await _save(video, vid_in)
    await _save(audio, aud_in)

    try:
        img_hide(img_in, parts[0], img_out)
        vid_hide(vid_in, parts[1], vid_out)
        aud_hide(aud_in, parts[2], aud_out)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

    envelope = base64.urlsafe_b64encode(json.dumps({
        "msg": encrypted,
        "hashes": {
            "img": _hash(img_out),
            "vid": _hash(vid_out),
            "aud": _hash(aud_out),
        },
    }).encode()).decode()

    return {
        "ciphertext":    envelope,
        "encoded_image": "/download/encoded_image.png",
        "encoded_video": "/download/encoded_video.avi",
        "encoded_audio": "/download/encoded_audio.wav",
    }

@app.post("/decrypt")
async def decrypt(
    ciphertext: str = Form(...),
    encoded_image: UploadFile = File(...),
    encoded_video: UploadFile = File(...),
    encoded_audio: UploadFile = File(...),
):
    try:
        payload = json.loads(base64.urlsafe_b64decode(ciphertext).decode())
        msg, hashes = payload["msg"], payload["hashes"]
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid ciphertext format")

    vid_ext = os.path.splitext(encoded_video.filename or "")[1] or ".avi"
    img_path = os.path.join(UPLOAD_DIR, "dec_image.png")
    vid_path = os.path.join(UPLOAD_DIR, f"dec_video{vid_ext}")
    aud_path = os.path.join(UPLOAD_DIR, "dec_audio.wav")

    await _save(encoded_image, img_path)
    await _save(encoded_video, vid_path)
    await _save(encoded_audio, aud_path)

    for actual, expected, name in [
        (_hash(img_path), hashes["img"], "Image"),
        (_hash(vid_path), hashes["vid"], "Video"),
        (_hash(aud_path), hashes["aud"], "Audio"),
    ]:
        if actual != expected:
            raise HTTPException(status_code=403, detail=f"{name} file has been tampered with")

    try:
        parts = [img_reveal(img_path), vid_reveal(vid_path), aud_reveal(aud_path)]
        key   = _join(parts)
        text  = Fernet(key).decrypt(msg.encode()).decode()
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Decryption failed: {e}")

    return {"decrypted_text": text}

@app.get("/download/{filename}")
async def download(filename: str):
    filename = os.path.basename(filename)  # prevent path traversal
    path = os.path.join(UPLOAD_DIR, filename)
    if not os.path.isfile(path):
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(path, filename=filename)
