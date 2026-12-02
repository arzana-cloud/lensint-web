import hashlib
from fastapi import FastAPI, UploadFile, File
import uvicorn

app = FastAPI(title="Mock AI Detector (Local Testing)")

@app.post("/predict")
async def predict(file: UploadFile = File(...)):
    content = await file.read()
    # Simulasi deterministik berdasarkan nama file atau hash SHA-256
    name_lower = (file.filename or "").lower()
    if "ai" in name_lower or "fake" in name_lower or "gen" in name_lower:
        prob = 0.88
    elif "asli" in name_lower or "real" in name_lower or "ori" in name_lower:
        prob = 0.12
    else:
        digest = int(hashlib.sha256(content).hexdigest()[:4], 16)
        prob = round((digest % 100) / 100.0, 4)

    return {"ai_probability": prob, "model": "mock-detector-v1"}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
