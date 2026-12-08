import hashlib
from fastapi import FastAPI, UploadFile, File
import uvicorn

app = FastAPI(title="Mock AI Detector (Local Testing)")


@app.post("/predict")
async def predict(file: UploadFile = File(...)):
    content = await file.read()
    # Simulasi deterministik berdasarkan nama file atau hash SHA-256
    name_lower = (file.filename or "").lower()
    if any(k in name_lower for k in ("ai", "fake", "gen", "sdxl", "midjourney", "dalle", "gemini")):
        prob = 0.88
    elif any(k in name_lower for k in ("normal", "asli", "real", "ori", "img_", "dsc", "pxl")):
        prob = 0.12
    else:
        digest = int(hashlib.sha256(content).hexdigest()[:4], 16)
        prob = round((digest % 100) / 100.0, 4)

    return {
        "ai_probability": prob,
        "normal_probability": round(1.0 - prob, 4),
        "prediction": "AI" if prob >= 0.5 else "Normal",
        "model": "mock-detector-v2",
    }


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
