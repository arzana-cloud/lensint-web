---
title: Lensint Web
emoji: 🔍
colorFrom: emerald
colorTo: cyan
sdk: docker
app_port: 7860
pinned: false
---

# Lensint Web v3.6 — Forensik Citra Digital & Deteksi Deep Learning (AI vs Normal)

Platform evaluasi komparatif dan audit forensik untuk menganalisis keaslian citra digital (**Normal** vs **AI**) dengan pendekatan multi-lapis:

## Fitur Utama
- **Forensik Citra Digital Multi-Lapis:**
  - Audit metadata **EXIF Hardware** lengkap (`Make`, `Model`, `LensModel`, `ExposureTime`, `FNumber`, `ISO`, `FocalLength`, `GPS`, serta skor kelengkapan EXIF).
  - Deteksi **C2PA / Content Credentials / XMP / PNG Generative Chunks** (DALL-E, Midjourney, Stable Diffusion, ComfyUI, Flux, Imagen, Firefly).
  - **Error Level Analysis (ELA Q=90)** kuantitatif (`Mean`, `Std`, `Max`, `Block-CV 4x4`) + peta visual.
  - **Noise Residual (Median High-Pass 3×3 & Spektrum FFT 2D)** + peta visual untuk mendeteksi kehalusan tekstur sintetis dan artefak upsampling.
- **Deep Learning Ensemble + TTA 3-Crop (`AI` vs `Normal`):**
  - Mendukung model fine-tuned lokal (`models/lensint-ai-detector/`), `Organika/sdxl-detector`, `Ateeqq/ai-vs-human-image-detector`, dan `umm-maybe/AI-image-detector` dengan Test-Time Augmentation (Original, Mirror, Center Crop).
- **Pipeline Pelatihan & Benchmark Dataset (`training/`):**
  - Skrip `training/train_ai_detector.py` dan `training/evaluate_dataset.py` untuk melatih model pada dataset lokal maupun dataset skala besar Hugging Face dengan augmentasi forensik (rekompresi JPEG, crop, flip).
- **Tamper-Evident Audit Chain & Evidence Vault AES-256-GCM:**
  - Pencatatan hash SHA-256 berantai (`audit_chain.json`) dan enkripsi bukti digital AES-256-GCM.
- **Evaluasi Metrik Lengkap & Ekspor CSV:**
  - Confusion Matrix (`Positif = AI`, `Negatif = Normal`), Akurasi, Presisi, Recall/Sensitivity, Specificity, F1-Score, Balanced Accuracy, FPR, dan FNR.
