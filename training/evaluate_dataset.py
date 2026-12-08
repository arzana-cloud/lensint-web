"""
Lensint Benchmark & Dataset Evaluation Script (AI vs Normal)
==========================================================
Mengevaluasi akurasi model (lokal hasil training, model Hugging Face,
atau endpoint `/api/analyze` backend) pada folder dataset uji berlabel
`AI/` dan `Normal/`, lengkap dengan TTA 3-Crop, Confusion Matrix,
Specificity, Precision, Recall, F1-Score, ROC-AUC, dan ekspor CSV.
"""

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Dict, List

from PIL import Image, ImageOps

try:
    from pillow_heif import register_heif_opener
    register_heif_opener()
except ImportError:
    pass

import torch
from transformers import pipeline

from train_ai_detector import (
    compute_classification_metrics,
    scan_class_folder,
)

AI_KEYWORDS = ("artificial", "ai", "fake", "generated", "synthetic", "sdxl", "midjourney", "dalle")
REAL_KEYWORDS = ("human", "real", "natural", "authentic", "photo", "normal")


def extract_ai_prob(preds: list) -> float:
    ai_score = None
    real_score = None
    for item in preds:
        label = str(item.get("label", "")).lower()
        score = float(item.get("score", 0.0))
        if any(k in label for k in AI_KEYWORDS):
            ai_score = score if ai_score is None else max(ai_score, score)
        elif any(k in label for k in REAL_KEYWORDS):
            real_score = score if real_score is None else max(real_score, score)
    if ai_score is not None:
        return max(0.0, min(1.0, ai_score))
    if real_score is not None:
        return max(0.0, min(1.0, 1.0 - real_score))
    return float(preds[0].get("score", 0.5)) if preds else 0.5


def center_crop(img: Image.Image) -> Image.Image:
    w, h = img.size
    side = min(w, h)
    left = (w - side) // 2
    top = (h - side) // 2
    return img.crop((left, top, left + side, top + side))


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark Model AI vs Normal pada Dataset Lokal")
    parser.add_argument("--data-dir", type=str, required=True, help="Folder berisi subfolder AI/ dan Normal/")
    parser.add_argument(
        "--model",
        type=str,
        default="Organika/sdxl-detector",
        help="Path model lokal atau ID Hugging Face (pisahkan koma untuk ensemble)",
    )
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--no-tta", action="store_true", help="Matikan TTA 3-Crop")
    parser.add_argument("--out-dir", type=str, default="evaluation_output")
    args = parser.parse_args()

    samples = scan_class_folder(Path(args.data_dir))
    if not samples:
        print("Error: Tidak ada gambar di subfolder AI/ atau Normal/.", file=sys.stderr)
        sys.exit(1)

    device = 0 if torch.cuda.is_available() else -1
    model_ids = [m.strip() for m in args.model.split(",") if m.strip()]
    pipes = []
    for mid in model_ids:
        print(f"[Eval] Memuat {mid}...")
        pipes.append((mid, pipeline("image-classification", model=mid, device=device)))

    y_true: List[int] = []
    y_prob: List[float] = []
    rows: List[Dict[str, object]] = []

    for idx, (path, label_id) in enumerate(samples, start=1):
        with Image.open(path) as im:
            rgb = im.convert("RGB")
            probs_per_model = []
            for mid, pipe in pipes:
                p_full = extract_ai_prob(pipe(rgb))
                if not args.no_tta:
                    p_flip = extract_ai_prob(pipe(ImageOps.mirror(rgb)))
                    p_crop = extract_ai_prob(pipe(center_crop(rgb)))
                    p = (0.50 * p_full) + (0.25 * p_flip) + (0.25 * p_crop)
                else:
                    p = p_full
                probs_per_model.append(p)

        avg_prob = round(sum(probs_per_model) / len(probs_per_model), 4)
        pred_label = "AI" if avg_prob >= args.threshold else "Normal"
        true_label = "AI" if label_id == 1 else "Normal"
        y_true.append(label_id)
        y_prob.append(avg_prob)
        rows.append({
            "no": idx,
            "file": str(path),
            "label_aktual": true_label,
            "prediksi_sistem": pred_label,
            "prob_ai": avg_prob,
            "prob_normal": round(1.0 - avg_prob, 4),
            "cocok": pred_label == true_label,
        })
        if idx % 20 == 0 or idx == len(samples):
            print(f"[Eval] Diproses {idx}/{len(samples)} gambar...")

    metrics = compute_classification_metrics(y_true, y_prob, threshold=args.threshold)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    csv_path = out_dir / "evaluation_predictions.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    json_path = out_dir / "evaluation_summary.json"
    json_path.write_text(json.dumps({"models": model_ids, "tta": not args.no_tta, "metrics": metrics}, indent=2), encoding="utf-8")

    print("\n=== RINGKASAN EVALUASI (Positif=AI, Negatif=Normal) ===")
    print(json.dumps(metrics, indent=2))
    print(f"Disimpan ke: {csv_path} dan {json_path}")


if __name__ == "__main__":
    main()
