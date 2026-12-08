import io
import os
from contextlib import asynccontextmanager
from typing import List, Dict, Any
from PIL import Image, ImageOps
try:
    from pillow_heif import register_heif_opener
    register_heif_opener()
except ImportError:
    pass
import torch
from transformers import pipeline
from fastapi import FastAPI, UploadFile, File, HTTPException, Query
import uvicorn

DEFAULT_MODELS = "Organika/sdxl-detector,Ateeqq/ai-vs-human-image-detector,umm-maybe/AI-image-detector"
LOCAL_TRAINED_MODEL_DIR = os.getenv(
    "LOCAL_TRAINED_MODEL_DIR",
    os.path.join(os.path.dirname(__file__), "models", "lensint-ai-detector"),
).strip()
ENABLE_TTA = os.getenv("ENABLE_TTA", "1").strip() not in ("0", "false", "False", "no")

MODEL_WEIGHTS: Dict[str, float] = {
    "lensint-ai-detector": 2.0,
    "ateeqq/ai-vs-human-image-detector": 1.4,
    "organika/sdxl-detector": 1.3,
    "umm-maybe/ai-image-detector": 0.8,
}


def resolve_model_ids() -> List[str]:
    env_models = os.getenv("DETECTOR_MODELS", os.getenv("DETECTOR_MODEL_ID", "")).strip()
    ids: List[str] = []

    if os.path.isdir(LOCAL_TRAINED_MODEL_DIR) and os.path.isfile(os.path.join(LOCAL_TRAINED_MODEL_DIR, "config.json")):
        ids.append(os.path.abspath(LOCAL_TRAINED_MODEL_DIR))

    raw_list = env_models if env_models else DEFAULT_MODELS
    for m in raw_list.split(","):
        m_clean = m.strip()
        if m_clean and m_clean not in ids:
            ids.append(m_clean)
    return ids


classifiers: List[Dict[str, Any]] = []


def _model_weight(model_id: str) -> float:
    lower = model_id.lower()
    for key, weight in MODEL_WEIGHTS.items():
        if key in lower:
            return weight
    return 1.0


@asynccontextmanager
async def lifespan(app: FastAPI):
    global classifiers
    device = 0 if torch.cuda.is_available() else -1
    loaded = []
    for model_id in resolve_model_ids():
        try:
            print(f"[Lensint Detector] Memuat model '{model_id}' (device={'GPU' if device == 0 else 'CPU'})...")
            clf = pipeline("image-classification", model=model_id, device=device)
            loaded.append({"id": model_id, "pipeline": clf, "weight": _model_weight(model_id)})
        except Exception as exc:
            print(f"[Lensint Detector] Peringatan: Gagal memuat '{model_id}': {exc}")

    if not loaded:
        raise RuntimeError("Tidak ada model detektor yang berhasil dimuat.")

    classifiers = loaded
    print(f"[Lensint Detector] {len(classifiers)} model siap menerima request di /predict (TTA={'ON' if ENABLE_TTA else 'OFF'})")
    yield


app = FastAPI(title="Lensint Deep Learning Ensemble AI Detector", lifespan=lifespan)

AI_KEYWORDS = ("artificial", "ai", "fake", "generated", "synthetic", "sdxl", "midjourney", "dalle")
REAL_KEYWORDS = ("human", "real", "natural", "authentic", "photo", "normal")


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


def _center_square_crop(rgb_img: Image.Image) -> Image.Image:
    w, h = rgb_img.size
    side = min(w, h)
    left = (w - side) // 2
    top = (h - side) // 2
    return rgb_img.crop((left, top, left + side, top + side))


@app.get("/health")
async def health():
    return {
        "status": "online" if classifiers else "loading",
        "models": [c["id"] for c in classifiers],
        "weights": {c["id"]: c["weight"] for c in classifiers},
        "tta_enabled": ENABLE_TTA,
        "device": "cuda" if torch.cuda.is_available() else "cpu",
    }


@app.post("/predict")
async def predict(
    file: UploadFile = File(...),
    threshold: float = Query(0.5, ge=0.05, le=0.95),
):
    if not classifiers:
        raise HTTPException(status_code=503, detail="Model masih dimuat, coba lagi sebentar.")

    content = await file.read()
    try:
        image = Image.open(io.BytesIO(content)).convert("RGB")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"File citra tidak valid: {exc}")

    flipped = ImageOps.mirror(image) if ENABLE_TTA else None
    cropped = _center_square_crop(image) if ENABLE_TTA else None

    breakdown = []
    weighted_sum = 0.0
    total_weight = 0.0

    for clf in classifiers:
        pipe = clf["pipeline"]
        weight = float(clf["weight"])
        p_full = extract_ai_probability(pipe(image))
        if ENABLE_TTA and flipped is not None and cropped is not None:
            p_flip = extract_ai_probability(pipe(flipped))
            p_crop = extract_ai_probability(pipe(cropped))
            prob = round((0.50 * p_full) + (0.25 * p_flip) + (0.25 * p_crop), 4)
        else:
            prob = p_full

        weighted_sum += prob * weight
        total_weight += weight
        breakdown.append({
            "model": clf["id"],
            "weight": weight,
            "ai_probability": prob,
            "normal_probability": round(1.0 - prob, 4),
            "natural_probability": round(1.0 - prob, 4),
        })

    avg_prob = round(weighted_sum / total_weight, 4) if total_weight > 0 else 0.5
    prediction = "AI" if avg_prob >= threshold else "Normal"

    return {
        "ai_probability": avg_prob,
        "normal_probability": round(1.0 - avg_prob, 4),
        "natural_probability": round(1.0 - avg_prob, 4),
        "prediction": prediction,
        "tta_enabled": ENABLE_TTA,
        "model": " + ".join(c["id"] for c in classifiers),
        "model_breakdown": breakdown,
    }


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=5000)
