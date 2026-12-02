import io
import os
from contextlib import asynccontextmanager
from typing import List, Dict, Any
from PIL import Image
try:
    from pillow_heif import register_heif_opener
    register_heif_opener()
except ImportError:
    pass
import torch
from transformers import pipeline
from fastapi import FastAPI, UploadFile, File, HTTPException
import uvicorn

DEFAULT_MODELS = "umm-maybe/AI-image-detector"
MODEL_IDS = [
    m.strip()
    for m in os.getenv("DETECTOR_MODELS", os.getenv("DETECTOR_MODEL_ID", DEFAULT_MODELS)).split(",")
    if m.strip()
]

classifiers: List[Dict[str, Any]] = []


@asynccontextmanager
async def lifespan(app: FastAPI):
    global classifiers
    device = 0 if torch.cuda.is_available() else -1
    loaded = []
    for model_id in MODEL_IDS:
        try:
            print(f"[Lensint Detector] Memuat model '{model_id}' (device={'GPU' if device == 0 else 'CPU'})...")
            clf = pipeline("image-classification", model=model_id, device=device)
            loaded.append({"id": model_id, "pipeline": clf})
        except Exception as exc:
            print(f"[Lensint Detector] Peringatan: Gagal memuat '{model_id}': {exc}")

    if not loaded:
        raise RuntimeError("Tidak ada model detektor yang berhasil dimuat.")

    classifiers = loaded
    print(f"[Lensint Detector] {len(classifiers)} model siap menerima request di /predict")
    yield


app = FastAPI(title="Lensint Deep Learning Ensemble AI Detector", lifespan=lifespan)

AI_KEYWORDS = ("artificial", "ai", "fake", "generated", "synthetic", "sdxl", "midjourney", "dalle")
REAL_KEYWORDS = ("human", "real", "natural", "authentic", "photo")


def extract_ai_probability(predictions: list) -> float:
    ai_score = None
    real_score = None

    for item in predictions:
        label = str(item.get("label", "")).lower()
        score = float(item.get("score", 0.0))
        if any(k in label for k in AI_KEYWORDS):
            ai_score = score if ai_score is None else max(ai_score, score)
        elif any(k in label for k in REAL_KEYWORDS):
            real_score = score if real_score is None else max(real_score, score)

    if ai_score is not None:
        return round(max(0.0, min(1.0, ai_score)), 4)
    if real_score is not None:
        return round(max(0.0, min(1.0, 1.0 - real_score)), 4)

    if predictions:
        return round(float(predictions[0].get("score", 0.5)), 4)
    return 0.5


@app.get("/health")
async def health():
    return {
        "status": "online" if classifiers else "loading",
        "models": [c["id"] for c in classifiers],
        "device": "cuda" if torch.cuda.is_available() else "cpu",
    }


@app.post("/predict")
async def predict(file: UploadFile = File(...)):
    if not classifiers:
        raise HTTPException(status_code=503, detail="Model masih dimuat, coba lagi sebentar.")

    content = await file.read()
    try:
        image = Image.open(io.BytesIO(content)).convert("RGB")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"File citra tidak valid: {exc}")

    breakdown = []
    probs = []
    for clf in classifiers:
        preds = clf["pipeline"](image)
        prob = extract_ai_probability(preds)
        probs.append(prob)
        breakdown.append({
            "model": clf["id"],
            "ai_probability": prob,
            "natural_probability": round(1.0 - prob, 4),
        })

    avg_prob = round(sum(probs) / len(probs), 4)

    return {
        "ai_probability": avg_prob,
        "natural_probability": round(1.0 - avg_prob, 4),
        "model": " + ".join(c["id"] for c in classifiers),
        "model_breakdown": breakdown,
    }


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=5000)
