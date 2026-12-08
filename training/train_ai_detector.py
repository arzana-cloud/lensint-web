"""
Lensint Deep Learning Training Pipeline (AI vs Normal)
====================================================
Melatih / fine-tune model Vision Transformer / Swin / ConvNeXt untuk
klasifikasi citra digital:
  - Kelas 0: Normal (foto kamera autentik)
  - Kelas 1: AI (citra sintetis generatif)

Mendukung:
  1. Dataset lokal (folder AI/ dan Normal/, atau train/val/test/)
  2. Dataset skala besar Hugging Face (mis. Parveshiiii/AI-vs-Real,
     Rajarshi-Roy-research/Defactify_Image_Dataset)
  3. Augmentasi forensik (simulasi rekompresi JPEG, random crop, flip)
  4. Penyeimbangan kelas otomatis (weighted CrossEntropyLoss), Cosine LR,
     Early Stopping, dan evaluasi lengkap (Confusion Matrix, F1, Specificity, ROC-AUC).

Model terlatih disimpan ke `models/lensint-ai-detector/` dan otomatis dimuat
oleh `detector_server.py` serta `backend/main.py`.
"""

import argparse
import io
import json
import math
import os
import random
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
from PIL import Image, ImageEnhance, ImageOps

try:
    from pillow_heif import register_heif_opener
    register_heif_opener()
except ImportError:
    pass

import torch
import torch.nn as nn
from torch.utils.data import DataLoader, Dataset
from transformers import AutoImageProcessor, AutoModelForImageClassification

IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".bmp", ".tiff", ".tif", ".heic", ".heif"}
AI_DIR_ALIASES = {"ai", "fake", "generated", "synthetic", "artificial", "1"}
NORMAL_DIR_ALIASES = {"normal", "real", "asli", "human", "authentic", "natural", "photo", "0"}

LABEL2ID = {"Normal": 0, "AI": 1}
ID2LABEL = {0: "Normal", 1: "AI"}


def seed_everything(seed: int = 42) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def compute_roc_auc(y_true: List[int], y_scores: List[float]) -> Optional[float]:
    """Hitung ROC-AUC eksak (trapezoidal) tanpa ketergantungan eksternal."""
    if not y_true or len(set(y_true)) < 2:
        return None
    paired = sorted(zip(y_scores, y_true), key=lambda x: x[0], reverse=True)
    pos_total = sum(y_true)
    neg_total = len(y_true) - pos_total
    if pos_total == 0 or neg_total == 0:
        return None

    tp = 0
    fp = 0
    prev_tpr = 0.0
    prev_fpr = 0.0
    auc = 0.0
    prev_score = None

    for score, label in paired:
        if prev_score is not None and score != prev_score:
            tpr = tp / pos_total
            fpr = fp / neg_total
            auc += (fpr - prev_fpr) * (tpr + prev_tpr) * 0.5
            prev_tpr = tpr
            prev_fpr = fpr
        if label == 1:
            tp += 1
        else:
            fp += 1
        prev_score = score

    tpr = tp / pos_total
    fpr = fp / neg_total
    auc += (fpr - prev_fpr) * (tpr + prev_tpr) * 0.5
    return round(float(auc), 4)


def compute_classification_metrics(
    y_true: List[int], y_prob: List[float], threshold: float = 0.5
) -> Dict[str, object]:
    """Evaluasi metrik forensik lengkap dengan Kelas Positif = AI (1), Kelas Negatif = Normal (0)."""
    tp = tn = fp = fn = 0
    for yt, yp in zip(y_true, y_prob):
        pred = 1 if yp >= threshold else 0
        if yt == 1 and pred == 1:
            tp += 1
        elif yt == 0 and pred == 0:
            tn += 1
        elif yt == 0 and pred == 1:
            fp += 1
        else:
            fn += 1

    total = tp + tn + fp + fn
    acc = (tp + tn) / total if total else 0.0
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    spec = tn / (tn + fp) if (tn + fp) else 0.0
    f1 = (2 * prec * rec) / (prec + rec) if (prec + rec) else 0.0
    bal_acc = (rec + spec) / 2.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0
    auc = compute_roc_auc(y_true, y_prob)

    return {
        "threshold": threshold,
        "total": total,
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall_sensitivity": round(rec, 4),
        "specificity": round(spec, 4),
        "f1_score": round(f1, 4),
        "balanced_accuracy": round(bal_acc, 4),
        "fpr": round(fpr, 4),
        "fnr": round(fnr, 4),
        "roc_auc": auc,
    }


def _infer_label_from_dir(folder_name: str) -> Optional[int]:
    low = folder_name.strip().lower()
    if low in AI_DIR_ALIASES:
        return LABEL2ID["AI"]
    if low in NORMAL_DIR_ALIASES:
        return LABEL2ID["Normal"]
    return None


def scan_class_folder(root: Path) -> List[Tuple[Path, int]]:
    samples: List[Tuple[Path, int]] = []
    if not root.is_dir():
        return samples
    for sub in sorted(root.iterdir()):
        if not sub.is_dir():
            continue
        label = _infer_label_from_dir(sub.name)
        if label is None:
            continue
        for f in sorted(sub.rglob("*")):
            if f.is_file() and f.suffix.lower() in IMAGE_EXTS:
                samples.append((f, label))
    return samples


def stratified_split(
    samples: List[Tuple[object, int]],
    val_ratio: float = 0.15,
    test_ratio: float = 0.10,
    seed: int = 42,
) -> Tuple[List[Tuple[object, int]], List[Tuple[object, int]], List[Tuple[object, int]]]:
    rng = random.Random(seed)
    by_class: Dict[int, List[Tuple[object, int]]] = {0: [], 1: []}
    for item in samples:
        by_class[item[1]].append(item)

    train_set, val_set, test_set = [], [], []
    for cls, items in by_class.items():
        rng.shuffle(items)
        n = len(items)
        if n < 3:
            train_set.extend(items)
            continue
        n_test = max(1, int(round(n * test_ratio))) if test_ratio > 0 else 0
        n_val = max(1, int(round(n * val_ratio))) if val_ratio > 0 else 0
        if n_test + n_val >= n:
            n_test = 1 if n >= 4 else 0
            n_val = 1
        test_set.extend(items[:n_test])
        val_set.extend(items[n_test : n_test + n_val])
        train_set.extend(items[n_test + n_val :])

    rng.shuffle(train_set)
    rng.shuffle(val_set)
    rng.shuffle(test_set)
    return train_set, val_set, test_set


def load_local_dataset(
    data_dir: Path, val_ratio: float, test_ratio: float, seed: int, max_samples: int
) -> Tuple[List[Tuple[object, int]], List[Tuple[object, int]], List[Tuple[object, int]]]:
    train_dir = data_dir / "train"
    val_dir = data_dir / "val"
    test_dir = data_dir / "test"

    if train_dir.is_dir() and (val_dir.is_dir() or test_dir.is_dir()):
        train_s = scan_class_folder(train_dir)
        val_s = scan_class_folder(val_dir) if val_dir.is_dir() else []
        test_s = scan_class_folder(test_dir) if test_dir.is_dir() else []
        if not val_s and train_s:
            train_s, val_s, _ = stratified_split(train_s, val_ratio=val_ratio, test_ratio=0.0, seed=seed)
        if not test_s and val_s:
            test_s = val_s
    else:
        all_samples = scan_class_folder(data_dir)
        if max_samples > 0 and len(all_samples) > max_samples:
            random.Random(seed).shuffle(all_samples)
            all_samples = all_samples[:max_samples]
        train_s, val_s, test_s = stratified_split(all_samples, val_ratio=val_ratio, test_ratio=test_ratio, seed=seed)

    return train_s, val_s, test_s


HF_KNOWN_AI_INT_VALUE: Dict[str, int] = {
    "parveshiiii/ai-vs-real": 0,  # 0 = AI-generated, 1 = Real
    "rajarshi-roy-research/defactify_image_dataset": 1,  # Label_A: 0 = Real, 1 = AI
}


def load_hf_dataset_samples(
    hf_name: str,
    max_samples: int,
    val_ratio: float,
    test_ratio: float,
    seed: int,
    invert_labels: bool = False,
) -> Tuple[List[Tuple[object, int]], List[Tuple[object, int]], List[Tuple[object, int]]]:
    try:
        from datasets import load_dataset
    except ImportError as exc:
        raise RuntimeError(
            "Paket 'datasets' belum terinstal. Jalankan: pip install datasets"
        ) from exc

    try:
        ds_dict = load_dataset(hf_name, verification_mode="no_checks")
    except TypeError:
        ds_dict = load_dataset(hf_name)
    first_split = "train" if "train" in ds_dict else list(ds_dict.keys())[0]
    ref_ds = ds_dict[first_split]

    # Deteksi nama kolom gambar & label (termasuk binary_label dan Label_A)
    img_col = next((c for c in ("image", "img", "jpg", "png") if c in ref_ds.column_names), None)
    lbl_col = next(
        (c for c in ("label", "labels", "binary_label", "Label_A", "class", "target", "is_ai") if c in ref_ds.column_names),
        None,
    )
    if not img_col or not lbl_col:
        raise ValueError(f"Kolom dataset tidak dikenali: {ref_ds.column_names}")

    feat = ref_ds.features.get(lbl_col)
    names = getattr(feat, "names", None)
    hf_lower = hf_name.strip().lower()
    known_ai_val = HF_KNOWN_AI_INT_VALUE.get(hf_lower)

    def map_hf_label(raw_val) -> Optional[int]:
        mapped: Optional[int] = None
        if names and isinstance(raw_val, int) and 0 <= raw_val < len(names):
            txt = str(names[raw_val]).lower()
            if any(k in txt for k in ("ai", "fake", "artificial", "gen", "synth")):
                mapped = LABEL2ID["AI"]
            elif any(k in txt for k in ("real", "human", "normal", "natural", "photo", "auth")):
                mapped = LABEL2ID["Normal"]
        if mapped is None and isinstance(raw_val, str):
            txt = raw_val.lower()
            if any(k in txt for k in ("ai", "fake", "artificial", "gen", "synth")):
                mapped = LABEL2ID["AI"]
            elif any(k in txt for k in ("real", "human", "normal", "natural", "photo", "auth")):
                mapped = LABEL2ID["Normal"]
        if mapped is None and isinstance(raw_val, (int, bool)):
            iv = int(raw_val)
            if known_ai_val is not None:
                mapped = LABEL2ID["AI"] if iv == known_ai_val else LABEL2ID["Normal"]
            else:
                mapped = LABEL2ID["AI"] if bool(iv) else LABEL2ID["Normal"]

        if mapped is not None and invert_labels:
            mapped = 1 - mapped
        return mapped

    def extract_lazy_split(split_ds, limit: int) -> List[Tuple[object, int]]:
        raw_labels = split_ds[lbl_col]
        indices = list(range(len(raw_labels)))
        if limit > 0 and len(indices) > limit:
            random.Random(seed).shuffle(indices)
            indices = indices[:limit]
        out: List[Tuple[object, int]] = []
        for idx in indices:
            lbl = map_hf_label(raw_labels[idx])
            if lbl is not None:
                out.append((("hf", split_ds, idx, img_col), lbl))
        return out

    print(f"[Lensint Train] HF Dataset '{hf_name}' -> img='{img_col}', label='{lbl_col}' (names={names}, known_ai_val={known_ai_val})")

    val_split_name = "validation" if "validation" in ds_dict else ("val" if "val" in ds_dict else None)
    test_split_name = "test" if "test" in ds_dict else None

    if val_split_name or test_split_name:
        train_limit = max_samples if max_samples > 0 else 0
        eval_limit = max(1, int(max_samples * 0.2)) if max_samples > 0 else 0
        train_s = extract_lazy_split(ds_dict[first_split], train_limit)
        val_s = extract_lazy_split(ds_dict[val_split_name], eval_limit) if val_split_name else []
        test_s = extract_lazy_split(ds_dict[test_split_name], eval_limit) if test_split_name else []
        if not val_s and train_s:
            train_s, val_s, _ = stratified_split(train_s, val_ratio=val_ratio, test_ratio=0.0, seed=seed)
        if not test_s and val_s:
            test_s = val_s
        return train_s, val_s, test_s

    all_samples = extract_lazy_split(ref_ds, max_samples)
    return stratified_split(all_samples, val_ratio=val_ratio, test_ratio=test_ratio, seed=seed)


class ForensicImageDataset(Dataset):
    """Dataset citra dengan augmentasi forensik agar model tahan terhadap rekompresi dan variasi ukuran."""

    def __init__(
        self,
        samples: List[Tuple[object, int]],
        processor: AutoImageProcessor,
        is_train: bool = True,
        jpeg_aug_prob: float = 0.45,
    ):
        self.samples = samples
        self.processor = processor
        self.is_train = is_train
        self.jpeg_aug_prob = jpeg_aug_prob

    def __len__(self) -> int:
        return len(self.samples)

    def _apply_forensic_augmentations(self, img: Image.Image) -> Image.Image:
        if random.random() < 0.5:
            img = ImageOps.mirror(img)

        w, h = img.size
        if min(w, h) >= 128 and random.random() < 0.55:
            scale = random.uniform(0.75, 0.98)
            nw, nh = max(64, int(w * scale)), max(64, int(h * scale))
            left = random.randint(0, max(0, w - nw))
            top = random.randint(0, max(0, h - nh))
            img = img.crop((left, top, left + nw, top + nh))

        if random.random() < 0.35:
            img = ImageEnhance.Brightness(img).enhance(random.uniform(0.90, 1.10))
            img = ImageEnhance.Contrast(img).enhance(random.uniform(0.90, 1.10))

        # Simulasi kompresi JPEG (kritis agar foto Normal dari WhatsApp/web tidak salah deteksi sebagai AI)
        if random.random() < self.jpeg_aug_prob:
            buf = io.BytesIO()
            q = random.randint(55, 95)
            img.save(buf, format="JPEG", quality=q)
            buf.seek(0)
            img = Image.open(buf).convert("RGB")

        return img

    def __getitem__(self, idx: int) -> Dict[str, torch.Tensor]:
        src, label = self.samples[idx]
        try:
            if isinstance(src, (str, Path)):
                with Image.open(src) as im:
                    img = im.convert("RGB")
            elif isinstance(src, tuple) and len(src) == 4 and src[0] == "hf":
                _, hf_split, row_idx, col_name = src
                val = hf_split[int(row_idx)][col_name]
                img = val.convert("RGB") if isinstance(val, Image.Image) else Image.open(io.BytesIO(val["bytes"])).convert("RGB")
            elif isinstance(src, Image.Image):
                img = src.convert("RGB")
            else:
                img = Image.new("RGB", (224, 224), (128, 128, 128))
        except Exception:
            img = Image.new("RGB", (224, 224), (128, 128, 128))

        if self.is_train:
            img = self._apply_forensic_augmentations(img)

        encoded = self.processor(images=img, return_tensors="pt")
        return {
            "pixel_values": encoded["pixel_values"].squeeze(0),
            "labels": torch.tensor(label, dtype=torch.long),
        }


def load_and_align_model(base_model: str):
    """Muat model backbone dan selaraskan head klasifikasi agar 0=Normal dan 1=AI."""
    processor = AutoImageProcessor.from_pretrained(base_model)
    model = AutoModelForImageClassification.from_pretrained(
        base_model,
        num_labels=2,
        ignore_mismatched_sizes=True,
    )

    old_id2label = getattr(model.config, "id2label", {}) or {}
    if len(old_id2label) == 2:
        ai_idx = None
        norm_idx = None
        for idx, lbl in old_id2label.items():
            low = str(lbl).lower()
            if any(k in low for k in ("ai", "fake", "artificial", "generated", "synth")):
                ai_idx = int(idx)
            elif any(k in low for k in ("real", "human", "normal", "natural", "photo", "auth")):
                norm_idx = int(idx)

        # Jika urutan indeks pretrained terbalik (mis. 0=AI, 1=Normal), tukar baris head-nya!
        if norm_idx == 1 and ai_idx == 0:
            head = getattr(model, "classifier", None) or getattr(model, "head", None)
            if isinstance(head, nn.Linear) and head.weight.shape[0] == 2:
                with torch.no_grad():
                    head.weight.copy_(head.weight[[1, 0]])
                    if head.bias is not None:
                        head.bias.copy_(head.bias[[1, 0]])
                print("[Lensint Train] Menyelaraskan bobot head pretrained ke 0=Normal, 1=AI.")

    model.config.id2label = ID2LABEL
    model.config.label2id = LABEL2ID
    return processor, model


def evaluate_loader(model: nn.Module, loader: DataLoader, device: torch.device) -> Tuple[List[int], List[float]]:
    model.eval()
    y_true: List[int] = []
    y_prob: List[float] = []
    with torch.no_grad():
        for batch in loader:
            pixels = batch["pixel_values"].to(device)
            labels = batch["labels"].tolist()
            outputs = model(pixel_values=pixels)
            probs = torch.softmax(outputs.logits, dim=-1)[:, LABEL2ID["AI"]].detach().cpu().tolist()
            y_true.extend(labels)
            y_prob.extend(probs)
    return y_true, y_prob


def main() -> None:
    parser = argparse.ArgumentParser(description="Latih Model Deep Learning Lensint (AI vs Normal)")
    parser.add_argument("--data-dir", type=str, default="", help="Path folder dataset lokal (berisi AI/ & Normal/)")
    parser.add_argument("--hf-dataset", type=str, default="", help="ID dataset Hugging Face (mis. Parveshiiii/AI-vs-Real)")
    parser.add_argument("--base-model", type=str, default="Organika/sdxl-detector", help="Backbone pretrained Hugging Face")
    parser.add_argument(
        "--output-dir",
        type=str,
        default=str(Path(__file__).resolve().parent.parent / "models" / "lensint-ai-detector"),
        help="Direktori output model terlatih",
    )
    parser.add_argument("--epochs", type=int, default=8)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--lr", type=float, default=3e-5)
    parser.add_argument("--weight-decay", type=float, default=0.01)
    parser.add_argument("--freeze-backbone-epochs", type=int, default=1)
    parser.add_argument("--patience", type=int, default=3)
    parser.add_argument("--max-samples", type=int, default=0, help="0 = latih seluruh dataset")
    parser.add_argument("--val-ratio", type=float, default=0.15)
    parser.add_argument("--test-ratio", type=float, default=0.10)
    parser.add_argument("--invert-hf-labels", action="store_true", help="Balik label 0/1 dari Hugging Face jika diperlukan")
    parser.add_argument("--num-workers", type=int, default=0)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    if not args.data_dir and not args.hf_dataset:
        print("Error: Berikan --data-dir atau --hf-dataset.", file=sys.stderr)
        sys.exit(1)

    seed_everything(args.seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"[Lensint Train] Device: {device} | Base Model: {args.base_model}")

    if args.hf_dataset:
        train_s, val_s, test_s = load_hf_dataset_samples(
            args.hf_dataset,
            args.max_samples,
            args.val_ratio,
            args.test_ratio,
            args.seed,
            invert_labels=args.invert_hf_labels,
        )
    else:
        train_s, val_s, test_s = load_local_dataset(
            Path(args.data_dir), args.val_ratio, args.test_ratio, args.seed, args.max_samples
        )

    if not train_s or not val_s:
        print("Error: Dataset train/val kosong. Pastikan ada folder 'AI' dan 'Normal'.", file=sys.stderr)
        sys.exit(1)

    counts = Counter(lbl for _, lbl in train_s)
    print(
        f"[Lensint Train] Sampel -> Train: {len(train_s)} (Normal={counts[0]}, AI={counts[1]}) | "
        f"Val: {len(val_s)} | Test: {len(test_s)}"
    )

    processor, model = load_and_align_model(args.base_model)
    model.to(device)

    train_ds = ForensicImageDataset(train_s, processor, is_train=True)
    val_ds = ForensicImageDataset(val_s, processor, is_train=False)
    test_ds = ForensicImageDataset(test_s, processor, is_train=False) if test_s else None

    train_loader = DataLoader(train_ds, batch_size=args.batch_size, shuffle=True, num_workers=args.num_workers)
    val_loader = DataLoader(val_ds, batch_size=args.batch_size, shuffle=False, num_workers=args.num_workers)
    test_loader = (
        DataLoader(test_ds, batch_size=args.batch_size, shuffle=False, num_workers=args.num_workers)
        if test_ds
        else None
    )

    # Bobot kelas untuk mengatasi ketimpangan jumlah data AI vs Normal
    total_train = len(train_s)
    w0 = total_train / (2.0 * max(1, counts[0]))
    w1 = total_train / (2.0 * max(1, counts[1]))
    class_weights = torch.tensor([w0, w1], dtype=torch.float32, device=device)
    criterion = nn.CrossEntropyLoss(weight=class_weights)

    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=args.weight_decay)
    total_steps = max(1, args.epochs * len(train_loader))
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=total_steps, eta_min=1e-7)
    use_amp = device.type == "cuda"
    scaler = torch.amp.GradScaler("cuda", enabled=use_amp)

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    best_score = -1.0
    no_improve = 0
    history = []

    for epoch in range(1, args.epochs + 1):
        freeze_backbone = epoch <= args.freeze_backbone_epochs
        for name, param in model.named_parameters():
            if any(k in name for k in ("classifier", "head")):
                param.requires_grad = True
            else:
                param.requires_grad = not freeze_backbone

        model.train()
        running_loss = 0.0
        for batch in train_loader:
            optimizer.zero_grad(set_to_none=True)
            pixels = batch["pixel_values"].to(device)
            labels = batch["labels"].to(device)
            with torch.amp.autocast("cuda", enabled=use_amp):
                outputs = model(pixel_values=pixels)
                loss = criterion(outputs.logits, labels)
            scaler.scale(loss).backward()
            scaler.unscale_(optimizer)
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            scaler.step(optimizer)
            scaler.update()
            scheduler.step()
            running_loss += float(loss.item())

        avg_loss = round(running_loss / max(1, len(train_loader)), 4)
        vy_true, vy_prob = evaluate_loader(model, val_loader, device)
        val_metrics = compute_classification_metrics(vy_true, vy_prob, threshold=0.5)
        score = float(val_metrics["f1_score"]) * 0.5 + float(val_metrics["balanced_accuracy"]) * 0.5

        history.append({"epoch": epoch, "train_loss": avg_loss, "val": val_metrics})
        print(
            f"[Epoch {epoch}/{args.epochs}] loss={avg_loss:.4f} | "
            f"val_acc={val_metrics['accuracy']*100:.2f}% | "
            f"val_f1={val_metrics['f1_score']*100:.2f}% | "
            f"val_spec={val_metrics['specificity']*100:.2f}% | "
            f"auc={val_metrics['roc_auc']}"
        )

        if score > best_score:
            best_score = score
            no_improve = 0
            model.save_pretrained(out_dir)
            processor.save_pretrained(out_dir)
            print(f"  -> Checkpoint terbaik disimpan ke {out_dir}")
        else:
            no_improve += 1
            if no_improve >= args.patience:
                print(f"[Lensint Train] Early stopping pada epoch {epoch} (tidak ada peningkatan {args.patience} epoch).")
                break

    # Muat model terbaik & cari threshold optimal pada val, lalu uji pada test set
    best_model = AutoModelForImageClassification.from_pretrained(out_dir).to(device)
    vy_true, vy_prob = evaluate_loader(best_model, val_loader, device)

    best_thr = 0.5
    best_thr_score = -1.0
    for t in [round(0.30 + i * 0.05, 2) for i in range(11)]:
        m = compute_classification_metrics(vy_true, vy_prob, threshold=t)
        s = float(m["f1_score"]) + float(m["balanced_accuracy"])
        if s > best_thr_score:
            best_thr_score = s
            best_thr = t

    final_report: Dict[str, object] = {
        "base_model": args.base_model,
        "output_dir": str(out_dir),
        "classes": ID2LABEL,
        "recommended_threshold": best_thr,
        "dataset_sizes": {"train": len(train_s), "val": len(val_s), "test": len(test_s)},
        "val_metrics_at_0_5": compute_classification_metrics(vy_true, vy_prob, threshold=0.5),
        "val_metrics_at_best_threshold": compute_classification_metrics(vy_true, vy_prob, threshold=best_thr),
        "history": history,
    }

    if test_loader is not None:
        ty_true, ty_prob = evaluate_loader(best_model, test_loader, device)
        test_m_default = compute_classification_metrics(ty_true, ty_prob, threshold=0.5)
        test_m_opt = compute_classification_metrics(ty_true, ty_prob, threshold=best_thr)
        final_report["test_metrics_at_0_5"] = test_m_default
        final_report["test_metrics_at_best_threshold"] = test_m_opt
        print("\n=== HASIL EVALUASI TEST SET (Threshold 0.50) ===")
        print(json.dumps(test_m_default, indent=2))
        print(f"\n=== HASIL EVALUASI TEST SET (Threshold Optimal {best_thr}) ===")
        print(json.dumps(test_m_opt, indent=2))

    report_path = out_dir / "training_metrics.json"
    report_path.write_text(json.dumps(final_report, indent=2), encoding="utf-8")
    print(f"\n[Lensint Train] Selesai! Laporan metrik tersimpan di: {report_path}")


if __name__ == "__main__":
    main()
