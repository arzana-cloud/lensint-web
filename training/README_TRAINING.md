# Panduan Pelatihan Deep Learning & Protokol Pengambilan Citra Digital (AI vs Normal)

## 1. Protokol Pengambilan & Persiapan Dataset Citra Digital
Agar hasil pelatihan dan pengujian valid secara forensik:
1. **Citra Normal (Kamera Asli)**:
   - Ambil langsung dari kamera smartphone atau DSLR dalam format asli (`.jpg`, `.heic`, `.png`), **jangan** melalui aplikasi pesan (WhatsApp/Telegram/Instagram) yang mengompresi ulang citra dan menghapus EXIF hardware.
   - Kumpulkan variasi pencahayaan (indoor, outdoor, low-light), subjek (wajah, pemandangan, objek, dokumen), serta beberapa perangkat kamera berbeda.
2. **Citra AI (Sintetis)**:
   - Gunakan citra keluaran langsung dari generator modern (Midjourney v6, SDXL, Flux, DALL-E 3, Google Imagen/Gemini, Adobe Firefly) tanpa *screenshot* agar artefak frekuensi tinggi dan metadata C2PA/XMP tetap terjaga.
3. **Pembagian & Ukuran Dataset**:
   - Gunakan rasio seimbang antara kelas `AI` dan `Normal` (disarankan minimal ratusan hingga ribuan citra per kelas; makin banyak dan beragam generatornya, makin baik generalisasinya).
   - Susun ke struktur folder:
     ```text
     dataset/
       AI/
         img_ai_001.png
         ...
       Normal/
         IMG_20260101_001.jpg
         ...
     ```

## 2. Melatih Model dari Folder Dataset Lokal
```bash
python training/train_ai_detector.py \
  --data-dir ./dataset \
  --base-model Organika/sdxl-detector \
  --epochs 10 \
  --batch-size 16 \
  --lr 3e-5
```

## 3. Melatih Model Menggunakan Dataset Skala Besar Hugging Face
Pastikan paket `datasets` sudah terinstal (`pip install -r training/requirements-training.txt`):
```bash
python training/train_ai_detector.py \
  --hf-dataset Parveshiiii/AI-vs-Real \
  --base-model Organika/sdxl-detector \
  --epochs 6 \
  --batch-size 16 \
  --max-samples 0
```
*(Set `--max-samples 0` untuk melatih menggunakan seluruh dataset yang tersedia.)*

## 4. Integrasi Otomatis ke Aplikasi Web Lensint
Model terbaik otomatis disimpan ke `models/lensint-ai-detector/`.
Saat `detector_server.py` atau `backend/main.py` dijalankan, sistem otomatis mendeteksi dan memprioritaskan model hasil pelatihan tersebut untuk inferensi **AI vs Normal**.

## 5. Evaluasi & Benchmark Dataset Uji
```bash
python training/evaluate_dataset.py \
  --data-dir ./dataset_uji \
  --model ./models/lensint-ai-detector \
  --threshold 0.5
```
Skrip menghasilkan `evaluation_output/evaluation_predictions.csv` dan `evaluation_output/evaluation_summary.json` (TP, TN, FP, FN, Akurasi, Presisi, Recall/Sensitivity, Specificity, F1-Score, Balanced Accuracy, ROC-AUC).
