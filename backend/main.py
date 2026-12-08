import gc
import io
import os
import json
import math
import time
import base64
import hashlib
import statistics
import threading
from typing import List, Optional, Dict, Any
import httpx
from PIL import Image, ImageChops, ImageEnhance, ImageFilter, ImageOps, ImageStat, ExifTags
try:
    from pillow_heif import register_heif_opener
    register_heif_opener()
except ImportError:
    pass
from fastapi import Body, FastAPI, UploadFile, File, Form, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, Response

import excel_export
import zta_security as zta

app = FastAPI(
    title="Lensint Web API",
    description="Backend Forensik Citra Digital, Enkripsi Bukti Digital, Audit Chain & Deteksi AI vs Normal (Lensint v3.6 Web)",
    version="3.6.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

ACCESS_LOG_FILE = os.getenv("LENSINT_ACCESS_LOG", "access_visitors.jsonl")
_ACCESS_LOG_LOCK = threading.Lock()


def _extract_client_ip(request: Request) -> str:
    """Ambil IP asli pengunjung dari header Cloudflare/proxy atau koneksi langsung."""
    cf_ip = request.headers.get("cf-connecting-ip", "").strip()
    if cf_ip:
        return cf_ip
    xff = request.headers.get("x-forwarded-for", "").strip()
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


@app.middleware("http")
async def log_visitor_requests(request: Request, call_next):
    """Catat kunjungan (IP asli Cloudflare, negara, User-Agent, endpoint, dan durasi)."""
    start = time.perf_counter()
    status_code = 500
    try:
        response = await call_next(request)
        status_code = response.status_code
        return response
    finally:
        path = request.url.path
        is_noise_asset = (path.startswith("/assets/") or path == "/favicon.ico") and status_code < 400
        if not is_noise_asset:
            duration_ms = round((time.perf_counter() - start) * 1000, 1)
            ip = _extract_client_ip(request)
            country = request.headers.get("cf-ipcountry", "").strip() or "-"
            user_agent = request.headers.get("user-agent", "").strip() or "-"
            referer = request.headers.get("referer", "").strip() or None
            ts = zta.utc_now_iso()

            entry = {
                "timestamp_utc": ts,
                "ip": ip,
                "country": country,
                "method": request.method,
                "path": path,
                "status": status_code,
                "duration_ms": duration_ms,
                "user_agent": user_agent,
            }
            if referer:
                entry["referer"] = referer

            print(
                f"[VISITOR] {ts} | {ip} ({country}) | {request.method} {path} -> {status_code} ({duration_ms}ms) | {user_agent}",
                flush=True,
            )
            try:
                with _ACCESS_LOG_LOCK:
                    with open(ACCESS_LOG_FILE, "a", encoding="utf-8") as f:
                        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            except OSError:
                pass

DEFAULT_BUILTIN_MODEL_ID = "Organika/sdxl-detector"
FALLBACK_BUILTIN_MODEL_ID = "umm-maybe/AI-image-detector"
BUILTIN_MODEL_ID = os.getenv("DETECTOR_MODEL_ID", DEFAULT_BUILTIN_MODEL_ID)
LOCAL_TRAINED_MODEL_CANDIDATES = [
    os.getenv("LOCAL_TRAINED_MODEL_DIR", "").strip(),
    os.path.join(os.path.dirname(__file__), "models", "lensint-ai-detector"),
    os.path.join(os.path.dirname(__file__), "..", "models", "lensint-ai-detector"),
]
ENABLE_TTA = os.getenv("ENABLE_TTA", "1").strip() not in ("0", "false", "False", "no")
PREFER_ONNX = os.getenv("PREFER_ONNX", "0").strip() in ("1", "true", "True", "yes")
_builtin_classifier = None
_builtin_loaded_model_id = None
_onnx_session = None
_onnx_meta: Dict[str, Any] = {}

AI_STANDARD_DIMENSIONS = {
    (512, 512), (768, 768), (1024, 1024), (2048, 2048),
    (1024, 1792), (1792, 1024), (896, 1152), (1152, 896),
    (832, 1216), (1216, 832), (1344, 768), (768, 1344),
    (1024, 1536), (1536, 1024), (1024, 1280), (1280, 1024),
    (1408, 768), (768, 1408), (1280, 720),
}

FORENSIC_METHODOLOGY_STEPS = [
    "1. Akuisisi & Integritas Bukti: Validasi byte-signature citra dan kalkulasi digest kriptografis MD5 serta SHA-256 sebelum pemrosesan.",
    "2. Audit Metadata & Provenance: Ekstraksi parameter kamera EXIF (Make, Model, Exposure, Aperture, ISO, Focal Length, GPS) serta deteksi manifest C2PA/XMP dan signature generator AI.",
    "3. Error Level Analysis (ELA Q=90): Kompresi ulang JPEG kualitas 90 dan pengukuran statistik residual piksel (Mean, Std Dev, Max, dan Koefisien Variasi Blok 4x4).",
    "4. Analisis Noise Residual & Frekuensi Tinggi: Isolasi derau sensor melalui tapis Median High-Pass 3x3 (serta rasio spektrum FFT 2D bila tersedia) untuk mendeteksi kehalusan sintetis atau pola upsampling.",
    "5. Inferensi Deep Learning + TTA & Kalibrasi Forensik: Klasifikasi citra AI vs Normal dengan Test-Time Augmentation (Original, Flip, Center Crop) yang dikalibrasi dengan bukti provenance C2PA/EXIF.",
]
ALLOWED_MIME = {
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/bmp",
    "image/tiff",
    "image/heic",
    "image/heif",
}

# Batas ukuran per berkas (MB). Dapat diubah lewat variabel lingkungan MAX_UPLOAD_MB.
MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_MB", "25")) * 1024 * 1024


def _is_valid_image(content: bytes) -> bool:
    """Cek byte signature sebenarnya, bukan hanya MIME/ekstensi dari klien."""
    try:
        with Image.open(io.BytesIO(content)) as img:
            img.verify()
        return True
    except Exception:
        return False


def _dms_to_decimal(dms, ref: str) -> Optional[float]:
    try:
        degrees = float(dms[0])
        minutes = float(dms[1])
        seconds = float(dms[2])
        decimal = degrees + (minutes / 60.0) + (seconds / 3600.0)
        if ref in ("S", "W"):
            decimal = -decimal
        return round(decimal, 7)
    except Exception:
        return None


def _fmt_exif_val(val: Any, suffix: str = "") -> Optional[str]:
    if val is None:
        return None
    try:
        if isinstance(val, bytes):
            val = val.decode("utf-8", errors="ignore").strip("\x00 ")
        elif hasattr(val, "numerator") and hasattr(val, "denominator"):
            if val.denominator == 0:
                return None
            num = float(val.numerator) / float(val.denominator)
            if suffix == "s" and 0 < num < 1:
                return f"1/{round(1.0 / num)}s"
            return f"{round(num, 2):g}{suffix}"
        text = "".join(ch for ch in str(val) if ord(ch) >= 32 and ord(ch) != 127).strip()
        return f"{text}{suffix}" if text else None
    except Exception:
        return None


def _compute_tile_cv(gray_or_rgb_img: Image.Image, metric: str = "mean") -> Optional[float]:
    """Hitung koefisien variasi (std/mean) pada grid 4x4 untuk melihat konsistensi spasial artefak."""
    try:
        w, h = gray_or_rgb_img.size
        if w < 16 or h < 16:
            return None
        vals: List[float] = []
        tw, th = w // 4, h // 4
        for r in range(4):
            for c in range(4):
                tile = gray_or_rgb_img.crop((c * tw, r * th, (c + 1) * tw, (r + 1) * th))
                stat = ImageStat.Stat(tile)
                arr = stat.mean if metric == "mean" else stat.stddev
                vals.append(sum(arr) / len(arr))
        avg = statistics.mean(vals)
        if avg <= 1e-6:
            return 0.0
        return round(statistics.pstdev(vals) / avg, 4)
    except Exception:
        return None


def _compute_fft_high_freq_ratio(rgb_img: Image.Image) -> Optional[float]:
    """Hitung rasio energi spektrum frekuensi tinggi 2D FFT (opsional jika numpy tersedia)."""
    try:
        import numpy as np  # type: ignore

        gray = rgb_img.convert("L")
        if max(gray.size) > 512:
            gray = gray.copy()
            gray.thumbnail((512, 512))
        arr = np.asarray(gray, dtype=np.float32)
        f = np.fft.fftshift(np.fft.fft2(arr))
        mag = np.abs(f)
        h, w = mag.shape
        cy, cx = h // 2, w // 2
        yy, xx = np.ogrid[:h, :w]
        dist = np.sqrt((yy - cy) ** 2 + (xx - cx) ** 2)
        radius = min(h, w) * 0.25
        total_energy = float(np.sum(mag)) + 1e-9
        high_energy = float(np.sum(mag[dist >= radius]))
        return round(high_energy / total_energy, 4)
    except Exception:
        return None


def extract_forensic_image_data(content: bytes) -> Dict[str, Any]:
    """Ekstraksi forensik digital multi-lapis: EXIF hardware, C2PA/XMP, ELA kuantitatif, dan Noise Residual."""
    metadata: Dict[str, Any] = {
        "width": None,
        "height": None,
        "megapixels": None,
        "format": None,
        "color_mode": None,
        "bits_per_pixel": None,
        "make": None,
        "model": None,
        "lens_model": None,
        "software": None,
        "exposure_time": None,
        "f_number": None,
        "iso": None,
        "focal_length": None,
        "flash": None,
        "color_space": None,
        "create_date": None,
        "modify_date": None,
        "exif_completeness_score": 0,
        "exif_tags_found": 0,
        "gps": None,
    }
    c2pa_findings: List[str] = []
    ela_base64: Optional[str] = None
    noise_base64: Optional[str] = None
    preview_base64: Optional[str] = None
    ela_metrics: Dict[str, Any] = {
        "ela_mean": None,
        "ela_std": None,
        "ela_max": None,
        "ela_block_cv": None,
        "interpretation": "Tidak tersedia",
    }
    noise_metrics: Dict[str, Any] = {
        "noise_mean": None,
        "noise_std": None,
        "noise_block_cv": None,
        "fft_high_freq_ratio": None,
        "interpretation": "Tidak tersedia",
    }

    lower_bytes = content.lower()
    if any(
        marker in lower_bytes
        for marker in (
            b"jumbc2pa",
            b"c2pa.",
            b"urn:c2pa",
            b"c2pa:manifest",
            b"cabx",
            b"trainedalgorithmicmedia",
        )
    ):
        c2pa_findings.append("Blok XMP/JUMBF Manifest C2PA Terdeteksi")
    if b"contentcredentials" in lower_bytes:
        c2pa_findings.append("Content Credentials (CAI) Metadata")
    for sig, label in [
        (b"dall-e", "Signature Generator: DALL-E"),
        (b"midjourney", "Signature Generator: Midjourney"),
        (b"stable diffusion", "Signature Generator: Stable Diffusion"),
        (b"comfyui", "Signature Generator: ComfyUI"),
        (b"automatic1111", "Signature Generator: Automatic1111"),
        (b"adobe firefly", "Signature Generator: Adobe Firefly"),
        (b"imagen", "Signature Generator: Google Imagen"),
        (b"black forest labs", "Signature Generator: Flux (BFL)"),
        (b"leonardo.ai", "Signature Generator: Leonardo AI"),
        (b"bing image creator", "Signature Generator: Bing Image Creator"),
    ]:
        if sig in lower_bytes:
            c2pa_findings.append(label)

    try:
        with Image.open(io.BytesIO(content)) as img:
            width, height = img.size
            metadata["width"] = width
            metadata["height"] = height
            metadata["megapixels"] = round((width * height) / 1_000_000, 4)
            metadata["format"] = img.format
            metadata["color_mode"] = img.mode
            if width and height:
                metadata["bits_per_pixel"] = round((len(content) * 8) / (width * height), 4)

            exif_raw = img.getexif()
            if exif_raw:
                exif_map = {ExifTags.TAGS.get(k, k): v for k, v in exif_raw.items()}
                metadata["make"] = _fmt_exif_val(exif_map.get("Make"))
                metadata["model"] = _fmt_exif_val(exif_map.get("Model"))
                metadata["software"] = _fmt_exif_val(exif_map.get("Software"))
                metadata["modify_date"] = _fmt_exif_val(exif_map.get("DateTime"))
                metadata["exif_tags_found"] = len(exif_raw)

                try:
                    exif_ifd = exif_raw.get_ifd(ExifTags.IFD.Exif)
                    if exif_ifd:
                        sub_map = {ExifTags.TAGS.get(k, k): v for k, v in exif_ifd.items()}
                        metadata["exif_tags_found"] += len(exif_ifd)
                        if sub_map.get("DateTimeOriginal"):
                            metadata["create_date"] = _fmt_exif_val(sub_map.get("DateTimeOriginal"))
                        metadata["lens_model"] = _fmt_exif_val(sub_map.get("LensModel"))
                        metadata["exposure_time"] = _fmt_exif_val(sub_map.get("ExposureTime"), "s")
                        metadata["f_number"] = _fmt_exif_val(sub_map.get("FNumber"))
                        if metadata["f_number"]:
                            metadata["f_number"] = f"f/{metadata['f_number']}"
                        iso_val = sub_map.get("ISOSpeedRatings") or sub_map.get("PhotographicSensitivity")
                        metadata["iso"] = _fmt_exif_val(iso_val)
                        metadata["focal_length"] = _fmt_exif_val(sub_map.get("FocalLength"), " mm")
                        if sub_map.get("Flash") is not None:
                            try:
                                metadata["flash"] = "Ya" if (int(sub_map["Flash"]) & 1) else "Tidak"
                            except Exception:
                                metadata["flash"] = str(sub_map["Flash"])
                        if sub_map.get("ColorSpace") is not None:
                            cs = sub_map["ColorSpace"]
                            metadata["color_space"] = "sRGB" if cs == 1 else f"ColorSpace({cs})"
                except Exception:
                    pass

                try:
                    gps_ifd = exif_raw.get_ifd(ExifTags.IFD.GPSInfo)
                    if gps_ifd:
                        gps_map = {ExifTags.GPSTAGS.get(k, k): v for k, v in gps_ifd.items()}
                        lat = _dms_to_decimal(gps_map.get("GPSLatitude"), gps_map.get("GPSLatitudeRef", "N"))
                        lon = _dms_to_decimal(gps_map.get("GPSLongitude"), gps_map.get("GPSLongitudeRef", "E"))
                        if lat is not None and lon is not None:
                            metadata["gps"] = {
                                "lat": lat,
                                "lon": lon,
                                "maps_url": f"https://www.google.com/maps?q={lat},{lon}",
                                "address": None,
                            }
                except Exception:
                    pass

            hw_fields = [
                metadata["make"],
                metadata["model"],
                metadata["create_date"],
                metadata["exposure_time"],
                metadata["f_number"],
                metadata["iso"],
                metadata["focal_length"],
            ]
            metadata["exif_completeness_score"] = round((sum(1 for f in hw_fields if f) / len(hw_fields)) * 100)

            if hasattr(img, "info") and isinstance(img.info, dict):
                for key in ("parameters", "prompt", "workflow", "Software", "Comment", "Description"):
                    if key in img.info and isinstance(img.info[key], str):
                        val_lower = img.info[key].lower()
                        if any(
                            k in val_lower
                            for k in ("steps:", "sampler:", "cfg scale:", "negative prompt:", "comfy", "c2pa", "midjourney", "dall-e")
                        ):
                            c2pa_findings.append(f"Metadata Chunk '{key}' mengandung parameter generatif")

            rgb_img = img.convert("RGB")
            if img.format in ("HEIF", "HEIC", "TIFF"):
                prev_img = rgb_img.copy()
                prev_img.thumbnail((720, 720))
                prev_buf = io.BytesIO()
                prev_img.save(prev_buf, format="JPEG", quality=88)
                prev_b64 = base64.b64encode(prev_buf.getvalue()).decode("ascii")
                preview_base64 = f"data:image/jpeg;base64,{prev_b64}"

            # --- Error Level Analysis (ELA) Kuantitatif & Visual ---
            resaved_buf = io.BytesIO()
            rgb_img.save(resaved_buf, "JPEG", quality=90)
            resaved_buf.seek(0)
            with Image.open(resaved_buf) as resaved_img:
                raw_ela = ImageChops.difference(rgb_img, resaved_img)
                raw_stat = ImageStat.Stat(raw_ela)
                ela_mean = round(sum(raw_stat.mean) / len(raw_stat.mean), 3)
                ela_std = round(sum(raw_stat.stddev) / len(raw_stat.stddev), 3)
                extrema = raw_ela.getextrema()
                max_diff = max(ex[1] for ex in extrema) if extrema else 0
                ela_cv = _compute_tile_cv(raw_ela, metric="mean")

                if ela_cv is not None and ela_cv >= 0.65 and ela_std >= 3.5:
                    ela_interp = "Variasi blok residual tinggi (indikasi perbedaan kompresi lokal / potensi splicing atau inpainting)"
                elif ela_mean < 2.0 and (ela_cv is not None and ela_cv < 0.35):
                    ela_interp = "Residual kompresi rendah & seragam antar blok (tidak ditemukan tanda manipulasi/splicing lokal)"
                else:
                    ela_interp = "Distribusi residual kompresi moderat dan proporsional terhadap detail citra"

                ela_metrics = {
                    "ela_mean": ela_mean,
                    "ela_std": ela_std,
                    "ela_max": int(max_diff),
                    "ela_block_cv": ela_cv,
                    "interpretation": ela_interp,
                }

                scale = max(12.0, 255.0 / max(1, max_diff))
                ela_vis = ImageEnhance.Brightness(raw_ela).enhance(scale)
                ela_vis = ImageOps.autocontrast(ela_vis, cutoff=1)
                ela_vis.thumbnail((720, 720))
                out_buf = io.BytesIO()
                ela_vis.save(out_buf, format="PNG")
                ela_b64 = base64.b64encode(out_buf.getvalue()).decode("ascii")
                ela_base64 = f"data:image/png;base64,{ela_b64}"

            # --- High-Frequency Noise Residual (3x3 Median High-Pass) & FFT ---
            gray_img = rgb_img.convert("L")
            median_img = gray_img.filter(ImageFilter.MedianFilter(size=3))
            noise_res = ImageChops.difference(gray_img, median_img)
            noise_stat = ImageStat.Stat(noise_res)
            n_mean = round(noise_stat.mean[0], 3)
            n_std = round(noise_stat.stddev[0], 3)
            n_cv = _compute_tile_cv(noise_res, metric="stddev")
            fft_ratio = _compute_fft_high_freq_ratio(rgb_img)

            if n_mean < 0.85 and n_std < 1.6 and (n_cv is None or n_cv < 0.30):
                n_interp = "Energi noise frekuensi tinggi sangat rendah & seragam (indikasi tekstur sangat halus / sintesis AI)"
            elif n_cv is not None and n_cv < 0.22:
                n_interp = "Pola noise spasial sangat seragam antar blok (perlu verifikasi model DL)"
            else:
                n_interp = "Pola noise frekuensi tinggi bervariasi alami mengikuti struktur pencahayaan & tekstur"

            noise_metrics = {
                "noise_mean": n_mean,
                "noise_std": n_std,
                "noise_block_cv": n_cv,
                "fft_high_freq_ratio": fft_ratio,
                "interpretation": n_interp,
            }

            noise_vis = ImageOps.autocontrast(noise_res, cutoff=1)
            noise_vis = ImageEnhance.Contrast(noise_vis).enhance(1.6)
            noise_vis.thumbnail((720, 720))
            n_buf = io.BytesIO()
            noise_vis.save(n_buf, format="PNG")
            noise_base64 = f"data:image/png;base64,{base64.b64encode(n_buf.getvalue()).decode('ascii')}"
    except Exception:
        pass

    c2pa_list = list(dict.fromkeys(c2pa_findings))
    has_camera_exif = bool(metadata.get("make") or metadata.get("model"))
    is_ai_res = (metadata.get("width"), metadata.get("height")) in AI_STANDARD_DIMENSIONS

    # Ringkasan sinyal forensik & profil akuisisi citra digital
    signals: List[Dict[str, str]] = []
    forensic_score = 0.50

    if c2pa_list and not has_camera_exif:
        forensic_score = max(forensic_score, 0.92)
        signals.append({
            "indicator": "C2PA / Generator Provenance",
            "status": "ai_indicator",
            "detail": "; ".join(c2pa_list),
        })
    elif c2pa_list:
        signals.append({
            "indicator": "Metadata XMP/C2PA",
            "status": "neutral",
            "detail": "; ".join(c2pa_list),
        })

    if metadata["exif_completeness_score"] >= 50:
        forensic_score -= 0.24
        signals.append({
            "indicator": "EXIF Hardware Kamera",
            "status": "normal_indicator",
            "detail": f"Lengkap ({metadata['exif_completeness_score']}%): {metadata.get('make') or ''} {metadata.get('model') or ''}".strip(),
        })
    elif has_camera_exif:
        forensic_score -= 0.12
        signals.append({
            "indicator": "EXIF Hardware Kamera",
            "status": "normal_indicator",
            "detail": f"Parsial ({metadata['exif_completeness_score']}%): {metadata.get('make') or ''} {metadata.get('model') or ''}".strip(),
        })
    else:
        forensic_score += 0.10
        signals.append({
            "indicator": "EXIF Hardware Kamera",
            "status": "neutral",
            "detail": "Tidak ada metadata kamera (bisa berasal dari AI generator atau foto Normal yang terhapus EXIF-nya oleh media sosial)",
        })

    if is_ai_res and not has_camera_exif:
        forensic_score += 0.12
        signals.append({
            "indicator": "Dimensi Resolusi Citra",
            "status": "ai_indicator",
            "detail": f"Resolusi {metadata['width']}x{metadata['height']} cocok dengan preset standar generator AI tanpa EXIF kamera",
        })
    elif metadata.get("width") and metadata.get("height"):
        signals.append({
            "indicator": "Dimensi Resolusi Citra",
            "status": "neutral",
            "detail": f"{metadata['width']}x{metadata['height']} ({metadata['megapixels']} MP, {metadata.get('bits_per_pixel')} bpp)",
        })

    if ela_metrics["ela_mean"] is not None:
        ela_cv_val = ela_metrics["ela_block_cv"]
        ela_std_val = ela_metrics["ela_std"] or 0.0
        if ela_cv_val is not None and ela_cv_val >= 0.65 and ela_std_val >= 3.5 and not has_camera_exif:
            ela_status = "ai_indicator"
            forensic_score += 0.08
        elif ela_metrics["ela_mean"] < 2.0 and (ela_cv_val is not None and ela_cv_val < 0.35):
            ela_status = "normal_indicator"
            forensic_score -= 0.05
        else:
            ela_status = "neutral"
        signals.append({
            "indicator": "Error Level Analysis (ELA Q=90)",
            "status": ela_status,
            "detail": f"Mean={ela_metrics['ela_mean']}, Std={ela_metrics['ela_std']}, Max={ela_metrics['ela_max']}, Block-CV={ela_metrics['ela_block_cv']}",
        })

    if noise_metrics["noise_mean"] is not None:
        n_cv_val = noise_metrics["noise_block_cv"]
        if (
            noise_metrics["noise_mean"] < 0.85
            and (noise_metrics["noise_std"] or 0.0) < 1.6
            and (n_cv_val is None or n_cv_val < 0.30)
            and not has_camera_exif
        ):
            n_status = "ai_indicator"
            forensic_score += 0.08
        elif n_cv_val is not None and n_cv_val >= 0.35 and (noise_metrics["noise_std"] or 0.0) >= 2.0:
            n_status = "normal_indicator"
            forensic_score -= 0.04
        else:
            n_status = "neutral"
        fft_str = f", FFT-HF={noise_metrics['fft_high_freq_ratio']}" if noise_metrics["fft_high_freq_ratio"] is not None else ""
        signals.append({
            "indicator": "Noise Residual (Median High-Pass 3x3)",
            "status": n_status,
            "detail": f"Mean={noise_metrics['noise_mean']}, Std={noise_metrics['noise_std']}, Block-CV={noise_metrics['noise_block_cv']}{fft_str}",
        })

    forensic_score = round(max(0.0, min(1.0, forensic_score)), 4)

    if c2pa_list and not has_camera_exif:
        acquisition_profile = "Terindikasi Citra Generatif AI (Signature/C2PA Terdeteksi)"
    elif metadata["exif_completeness_score"] >= 50:
        acquisition_profile = "Akuisisi Kamera Asli / EXIF Hardware Utuh (Ideal untuk Evaluasi)"
    elif has_camera_exif:
        acquisition_profile = "Akuisisi Kamera Parsial (Sebagian Tag EXIF Terpotong)"
    elif metadata.get("bits_per_pixel") is not None and metadata["bits_per_pixel"] < 1.0 and metadata.get("format") == "JPEG":
        acquisition_profile = "Kemungkinan Rekompresi Media Sosial / Chat (EXIF Terhapus, BPP Rendah)"
    else:
        acquisition_profile = "Tanpa EXIF Kamera (Unduhan Web / Screenshot / Generator AI)"

    return {
        "metadata": metadata,
        "c2pa_detected": len(c2pa_list) > 0,
        "c2pa_details": c2pa_list,
        "ela_image": ela_base64,
        "noise_map_image": noise_base64,
        "preview_image": preview_base64,
        "ela_metrics": ela_metrics,
        "noise_metrics": noise_metrics,
        "forensic_analysis": {
            "forensic_score": forensic_score,
            "acquisition_profile": acquisition_profile,
            "signals": signals,
            "methodology_steps": FORENSIC_METHODOLOGY_STEPS,
        },
    }


def _resolve_onnx_model_path() -> Optional[str]:
    for candidate in LOCAL_TRAINED_MODEL_CANDIDATES:
        if not candidate:
            continue
        onnx_file = os.path.join(candidate, "model_int8.onnx")
        if os.path.isfile(onnx_file):
            return os.path.abspath(onnx_file)
        alt_onnx = os.path.join(candidate, "model.onnx")
        if os.path.isfile(alt_onnx):
            return os.path.abspath(alt_onnx)
    return None


def _onnx_detector_available() -> bool:
    if _resolve_onnx_model_path() is None:
        return False
    try:
        import numpy  # noqa: F401
        import onnxruntime  # noqa: F401
        return True
    except ImportError:
        return False


def _run_onnx_detector(content: bytes, threshold: float) -> dict:
    global _onnx_session, _onnx_meta
    import numpy as np
    import onnxruntime as ort

    onnx_path = _resolve_onnx_model_path()
    if not onnx_path:
        raise FileNotFoundError("Berkas model_int8.onnx tidak ditemukan")

    if _onnx_session is None:
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 1
        opts.inter_op_num_threads = 1
        _onnx_session = ort.InferenceSession(onnx_path, sess_options=opts, providers=["CPUExecutionProvider"])

        model_dir = os.path.dirname(onnx_path)
        width, height = 224, 224
        mean = [0.485, 0.456, 0.406]
        std = [0.229, 0.224, 0.225]
        rescale = 1.0 / 255.0
        resample = Image.Resampling.BICUBIC
        ai_idx = 1

        prep_path = os.path.join(model_dir, "preprocessor_config.json")
        if os.path.isfile(prep_path):
            try:
                with open(prep_path, "r", encoding="utf-8") as f:
                    prep = json.load(f)
                sz = prep.get("size") or {}
                width = int(sz.get("width", 224))
                height = int(sz.get("height", 224))
                mean = [float(x) for x in prep.get("image_mean", mean)]
                std = [float(x) for x in prep.get("image_std", std)]
                rescale = float(prep.get("rescale_factor", rescale))
                resample_code = int(prep.get("resample", 3))
                resample = Image.Resampling(resample_code)
            except Exception:
                pass

        cfg_path = os.path.join(model_dir, "config.json")
        if os.path.isfile(cfg_path):
            try:
                with open(cfg_path, "r", encoding="utf-8") as f:
                    cfg = json.load(f)
                id2label = cfg.get("id2label") or {}
                for k, v in id2label.items():
                    if "ai" in str(v).lower():
                        ai_idx = int(k)
                        break
            except Exception:
                pass

        _onnx_meta = {
            "path": onnx_path,
            "input_name": _onnx_session.get_inputs()[0].name,
            "output_name": _onnx_session.get_outputs()[0].name,
            "width": width,
            "height": height,
            "mean": np.array(mean, dtype=np.float32),
            "std": np.array(std, dtype=np.float32),
            "rescale": np.float32(rescale),
            "resample": resample,
            "ai_idx": ai_idx,
        }

    def _infer_pil(pil_img: Image.Image) -> float:
        resized = pil_img.resize((_onnx_meta["width"], _onnx_meta["height"]), _onnx_meta["resample"])
        arr = np.asarray(resized, dtype=np.float32) * _onnx_meta["rescale"]
        arr = (arr - _onnx_meta["mean"]) / _onnx_meta["std"]
        inp = np.transpose(arr, (2, 0, 1))[None, ...]
        logits = _onnx_session.run([_onnx_meta["output_name"]], {_onnx_meta["input_name"]: inp})[0][0]
        exp_l = np.exp(logits - np.max(logits))
        probs = exp_l / np.sum(exp_l)
        return float(probs[_onnx_meta["ai_idx"]])

    with Image.open(io.BytesIO(content)) as img:
        rgb_img = img.convert("RGB")
        if ENABLE_TTA:
            prob_full = _infer_pil(rgb_img)
            prob_flip = _infer_pil(ImageOps.mirror(rgb_img))
            prob_crop = _infer_pil(_center_square_crop(rgb_img))
            prob = (0.50 * prob_full) + (0.25 * prob_flip) + (0.25 * prob_crop)
        else:
            prob = _infer_pil(rgb_img)

    prob = round(max(0.0, min(1.0, prob)), 4)
    model_label = f"lensint-ai-detector (ONNX INT8)"
    tta_label = " + TTA 3-Crop" if ENABLE_TTA else ""
    return {
        "ai_probability": prob,
        "normal_probability": round(1.0 - prob, 4),
        "dl_ai_probability": prob,
        "prediction": "AI" if prob >= threshold else "Normal",
        "status_detail": f"Built-in ONNX INT8 ({os.path.basename(onnx_path)}{tta_label})",
        "model": model_label,
        "model_breakdown": [
            {
                "model": model_label,
                "ai_probability": prob,
                "normal_probability": round(1.0 - prob, 4),
            }
        ],
    }


def _resolve_builtin_model_target() -> str:
    """Prioritaskan model hasil fine-tuning lokal jika tersedia, lalu model HF terkonfigurasi."""
    for candidate in LOCAL_TRAINED_MODEL_CANDIDATES:
        if candidate and os.path.isdir(candidate) and os.path.isfile(os.path.join(candidate, "config.json")):
            return os.path.abspath(candidate)
    return BUILTIN_MODEL_ID


def _builtin_detector_available() -> bool:
    try:
        import transformers  # noqa: F401
        import torch  # noqa: F401
        return True
    except ImportError:
        return False


def _extract_ai_prob_from_preds(preds: list) -> float:
    ai_keywords = ("artificial", "ai", "fake", "generated", "synthetic", "sdxl", "midjourney", "dalle")
    real_keywords = ("human", "real", "natural", "authentic", "photo", "normal")
    ai_score = None
    real_score = None
    for item in preds:
        label = str(item.get("label", "")).lower()
        score = float(item.get("score", 0.0))
        if any(k in label for k in ai_keywords):
            ai_score = score if ai_score is None else max(ai_score, score)
        elif any(k in label for k in real_keywords):
            real_score = score if real_score is None else max(real_score, score)

    if ai_score is not None:
        return max(0.0, min(1.0, ai_score))
    if real_score is not None:
        return max(0.0, min(1.0, 1.0 - real_score))
    return float(preds[0].get("score", 0.5)) if preds else 0.5


def _center_square_crop(rgb_img: Image.Image) -> Image.Image:
    w, h = rgb_img.size
    side = min(w, h)
    left = (w - side) // 2
    top = (h - side) // 2
    return rgb_img.crop((left, top, left + side, top + side))


def _run_builtin_detector(content: bytes, threshold: float) -> dict:
    global _builtin_classifier, _builtin_loaded_model_id
    from transformers import pipeline
    import torch

    if _builtin_classifier is None:
        device = 0 if torch.cuda.is_available() else -1
        target_model = _resolve_builtin_model_target()
        try:
            _builtin_classifier = pipeline("image-classification", model=target_model, device=device)
            _builtin_loaded_model_id = target_model
        except Exception:
            if target_model != FALLBACK_BUILTIN_MODEL_ID:
                _builtin_classifier = pipeline("image-classification", model=FALLBACK_BUILTIN_MODEL_ID, device=device)
                _builtin_loaded_model_id = FALLBACK_BUILTIN_MODEL_ID
            else:
                raise

    with Image.open(io.BytesIO(content)) as img:
        rgb_img = img.convert("RGB")
        if ENABLE_TTA:
            prob_full = _extract_ai_prob_from_preds(_builtin_classifier(rgb_img))
            prob_flip = _extract_ai_prob_from_preds(_builtin_classifier(ImageOps.mirror(rgb_img)))
            prob_crop = _extract_ai_prob_from_preds(_builtin_classifier(_center_square_crop(rgb_img)))
            prob = (0.50 * prob_full) + (0.25 * prob_flip) + (0.25 * prob_crop)
        else:
            prob = _extract_ai_prob_from_preds(_builtin_classifier(rgb_img))

    prob = round(prob, 4)
    model_name = _builtin_loaded_model_id or BUILTIN_MODEL_ID
    tta_label = " + TTA 3-Crop" if ENABLE_TTA else ""
    return {
        "ai_probability": prob,
        "normal_probability": round(1.0 - prob, 4),
        "dl_ai_probability": prob,
        "prediction": "AI" if prob >= threshold else "Normal",
        "status_detail": f"Built-in Deep Learning ({model_name}{tta_label})",
        "model": model_name,
        "model_breakdown": [
            {
                "model": model_name,
                "ai_probability": prob,
                "normal_probability": round(1.0 - prob, 4),
            }
        ],
    }


def _prepare_upload_image(filename: str, content: bytes, content_type: str) -> tuple[str, bytes, str]:
    """Konversi HEIC/HEIF ke JPEG agar kompatibel dengan layanan detektor eksternal."""
    send_filename = filename
    send_content = content
    send_mime = content_type or "image/jpeg"

    if send_mime in ("image/heic", "image/heif") or filename.lower().endswith((".heic", ".heif")):
        with Image.open(io.BytesIO(content)) as img:
            buf = io.BytesIO()
            img.convert("RGB").save(buf, format="JPEG", quality=95)
            send_content = buf.getvalue()
            send_filename = f"{os.path.splitext(filename)[0]}.jpg"
            send_mime = "image/jpeg"

    return send_filename, send_content, send_mime


async def _run_sightengine_detector(
    filename: str,
    content: bytes,
    content_type: str,
    threshold: float,
    api_user: str,
    api_secret: str,
) -> dict:
    """Deteksi citra sintetis via Sightengine GenAI API (ringan untuk hosting 512 MB RAM)."""
    try:
        send_filename, send_content, send_mime = _prepare_upload_image(filename, content, content_type)
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.post(
                "https://api.sightengine.com/1.0/check.json",
                data={"models": "genai", "api_user": api_user, "api_secret": api_secret},
                files={"media": (send_filename, send_content, send_mime)},
            )
            resp.raise_for_status()
            data = resp.json()

        raw_score = data.get("type", {}).get("ai_generated")
        if raw_score is None:
            raw_score = data.get("genai", {}).get("is_ai")
        if raw_score is None:
            msg = data.get("error", {}).get("message") or "Respons Sightengine tidak memiliki skor AI"
            raise ValueError(msg)

        prob = round(max(0.0, min(1.0, float(raw_score))), 4)
        return {
            "ai_probability": prob,
            "normal_probability": round(1.0 - prob, 4),
            "dl_ai_probability": prob,
            "prediction": "AI" if prob >= threshold else "Normal",
            "status_detail": "Sightengine GenAI API",
            "model": "sightengine/genai",
            "model_breakdown": [
                {
                    "model": "sightengine/genai",
                    "ai_probability": prob,
                    "normal_probability": round(1.0 - prob, 4),
                }
            ],
        }
    except Exception as exc:
        return {
            "ai_probability": None,
            "normal_probability": None,
            "dl_ai_probability": None,
            "prediction": "Tidak pasti",
            "status_detail": f"Sightengine API gagal: {str(exc)}",
            "model": None,
            "model_breakdown": [],
        }


async def ai_detector(filename: str, content: bytes, content_type: str, threshold: float) -> dict:
    detector_url = os.getenv("AI_DETECTOR_URL", "").strip()
    se_user = os.getenv("SIGHTENGINE_API_USER", "").strip()
    se_secret = os.getenv("SIGHTENGINE_API_SECRET", "").strip()

    if not detector_url:
        if se_user and se_secret:
            return await _run_sightengine_detector(filename, content, content_type, threshold, se_user, se_secret)
        has_local_pt = os.path.isdir(_resolve_builtin_model_target())
        if _onnx_detector_available() and (PREFER_ONNX or not _builtin_detector_available() or not has_local_pt):
            try:
                return _run_onnx_detector(content, threshold)
            except Exception as exc:
                return {
                    "ai_probability": None,
                    "normal_probability": None,
                    "dl_ai_probability": None,
                    "prediction": "Tidak pasti",
                    "status_detail": f"ONNX INT8 detektor gagal: {str(exc)}",
                    "model": None,
                    "model_breakdown": [],
                }
        if _builtin_detector_available():
            try:
                return _run_builtin_detector(content, threshold)
            except Exception as exc:
                return {
                    "ai_probability": None,
                    "normal_probability": None,
                    "dl_ai_probability": None,
                    "prediction": "Tidak pasti",
                    "status_detail": f"Built-in detektor gagal: {str(exc)}",
                    "model": None,
                    "model_breakdown": [],
                }
        return {
            "ai_probability": None,
            "normal_probability": None,
            "dl_ai_probability": None,
            "prediction": "Tidak pasti",
            "status_detail": "Detektor belum dikonfigurasi (isi AI_DETECTOR_URL atau SIGHTENGINE_API_USER/SECRET)",
            "model": None,
            "model_breakdown": [],
        }

    try:
        send_filename, send_content, send_mime = _prepare_upload_image(filename, content, content_type)

        async with httpx.AsyncClient(timeout=60.0) as client:
            files = {"file": (send_filename, send_content, send_mime)}
            resp = await client.post(detector_url, files=files)
            resp.raise_for_status()
            data = resp.json()

            if "ai_probability" not in data:
                raise ValueError("Respons JSON tidak memiliki key 'ai_probability'")

            prob = round(max(0.0, min(1.0, float(data["ai_probability"]))), 4)
            prediction = "AI" if prob >= threshold else "Normal"
            return {
                "ai_probability": prob,
                "normal_probability": round(1.0 - prob, 4),
                "dl_ai_probability": prob,
                "prediction": prediction,
                "status_detail": "Terhubung ke layanan detektor ensemble",
                "model": data.get("model"),
                "model_breakdown": data.get("model_breakdown", []),
            }
    except Exception as exc:
        return {
            "ai_probability": None,
            "normal_probability": None,
            "dl_ai_probability": None,
            "prediction": "Tidak pasti",
            "status_detail": f"Koneksi detektor gagal: {str(exc)}",
            "model": None,
            "model_breakdown": [],
        }


@app.get("/api/health")
async def health_check():
    detector_url = os.getenv("AI_DETECTOR_URL", "").strip()
    se_ok = bool(os.getenv("SIGHTENGINE_API_USER", "").strip() and os.getenv("SIGHTENGINE_API_SECRET", "").strip())
    builtin_ok = _builtin_detector_available()
    onnx_ok = _onnx_detector_available()
    resolved_model = _resolve_builtin_model_target()
    has_local_pt = os.path.isdir(resolved_model)
    use_onnx = onnx_ok and (PREFER_ONNX or not builtin_ok or not has_local_pt)

    if detector_url:
        target = detector_url
    elif se_ok:
        target = "Sightengine GenAI API"
    elif use_onnx:
        target = f"Built-in ONNX INT8 ({os.path.basename(_resolve_onnx_model_path() or 'model_int8.onnx')})"
    elif builtin_ok:
        target = f"Built-in ({resolved_model})"
    else:
        target = None

    return {
        "status": "online",
        "version": "3.6.0",
        "encryption": "AES-256-GCM",
        "detector_configured": bool(detector_url) or se_ok or onnx_ok or builtin_ok,
        "detector_target": target,
        "tta_enabled": ENABLE_TTA,
        "audit_records": len(zta.load_chain()),
    }


@app.get("/api/audit")
async def get_audit_chain():
    chain = zta.load_chain()
    return {"count": len(chain), "chain": chain}


@app.get("/api/audit/verify")
async def verify_audit_chain_endpoint():
    return zta.verify_audit_chain()


@app.post("/api/analyze")
async def analyze_images(
    files: List[UploadFile] = File(...),
    threshold: Optional[float] = Form(0.5),
):
    if not files:
        raise HTTPException(status_code=400, detail="Tidak ada file citra yang diunggah.")

    username = "operator"
    role = "penyidik"
    safe_threshold = max(0.05, min(0.95, float(threshold or 0.5)))
    results = []

    for file in files:
        content = await file.read()

        # Batas ukuran berkas (kontrol DoS).
        if len(content) > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"Ukuran berkas '{file.filename}' melebihi batas {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.",
            )

        file_md5 = hashlib.md5(content).hexdigest()
        file_sha256 = hashlib.sha256(content).hexdigest()
        mime = file.content_type or "application/octet-stream"

        # Berkas harus lolos cek MIME/ekstensi DAN byte signature citra yang sebenarnya.
        is_supported = (
            mime in ALLOWED_MIME
            or (file.filename or "").lower().endswith(
                (".jpg", ".jpeg", ".png", ".webp", ".bmp", ".tiff", ".heic", ".heif")
            )
        ) and _is_valid_image(content)

        if not is_supported:
            det = {
                "ai_probability": None,
                "normal_probability": None,
                "dl_ai_probability": None,
                "prediction": "Tidak pasti",
                "status_detail": f"Berkas bukan citra valid atau format tidak didukung ({mime})",
            }
            forensics = {
                "metadata": {},
                "c2pa_detected": False,
                "c2pa_details": [],
                "ela_image": None,
                "noise_map_image": None,
                "ela_metrics": {},
                "noise_metrics": {},
                "forensic_analysis": None,
            }
        else:
            det = await ai_detector(file.filename, content, mime, safe_threshold)
            forensics = extract_forensic_image_data(content)

            if forensics["metadata"].get("gps"):
                gps = forensics["metadata"]["gps"]
                gps["address"] = await zta.reverse_geocode_gps(gps["lat"], gps["lon"], username, role)

            has_camera_exif = bool(
                forensics["metadata"].get("make") or forensics["metadata"].get("model")
            )
            exif_completeness = forensics["metadata"].get("exif_completeness_score", 0)

            if forensics["c2pa_detected"] and not has_camera_exif:
                base_prob = det["ai_probability"] if det["ai_probability"] is not None else 0.95
                fused_prob = round(max(base_prob, 0.95), 4)
                det["ai_probability"] = fused_prob
                det["normal_probability"] = round(1.0 - fused_prob, 4)
                det["prediction"] = "AI" if fused_prob >= safe_threshold else "Normal"
                det["status_detail"] = f"{det['status_detail']} + C2PA/AI Provenance Terdeteksi"
            elif (
                exif_completeness >= 60
                and not forensics["c2pa_detected"]
                and det["ai_probability"] is not None
                and 0.45 <= det["ai_probability"] <= 0.62
            ):
                calibrated_prob = round(max(0.0, det["ai_probability"] - 0.08), 4)
                det["ai_probability"] = calibrated_prob
                det["normal_probability"] = round(1.0 - calibrated_prob, 4)
                det["prediction"] = "AI" if calibrated_prob >= safe_threshold else "Normal"
                det["status_detail"] = f"{det['status_detail']} + Kalibrasi EXIF Hardware Utuh"

        evidence_id = f"EV-{file_sha256[:8].upper()}"
        vault_encrypted = False

        if is_supported:
            manifest_payload = {
                "evidence_id": evidence_id,
                "filename": file.filename,
                "mime_type": mime,
                "size_bytes": len(content),
                "file_md5": file_md5,
                "file_sha256": file_sha256,
                "threshold": safe_threshold,
                "ai_probability": det["ai_probability"],
                "normal_probability": det.get("normal_probability"),
                "dl_ai_probability": det.get("dl_ai_probability"),
                "prediction": det["prediction"],
                "metadata": forensics["metadata"],
                "c2pa_detected": forensics["c2pa_detected"],
                "c2pa_details": forensics["c2pa_details"],
                "ela_metrics": forensics.get("ela_metrics"),
                "noise_metrics": forensics.get("noise_metrics"),
                "forensic_analysis": forensics.get("forensic_analysis"),
            }
            zta.encrypt_to_vault(evidence_id, content, manifest_payload, file_sha256)
            vault_encrypted = True

        audit_entry = zta.append_audit_chain(
            user=username,
            role=role,
            action="analyze_and_store" if vault_encrypted else "analyze_unsupported",
            evidence_id=evidence_id,
            sha256_reference=file_sha256,
            result="success" if is_supported else "unsupported",
            reason=f"Analisis {file.filename} ({det['prediction']})",
            extra={
                "filename": file.filename,
                "prediction": det["prediction"],
                "vault_encrypted": vault_encrypted,
            },
        )

        results.append(
            {
                "id": f"{audit_entry['index']}-{file_sha256[:8]}",
                "evidence_id": evidence_id,
                "vault_encrypted": vault_encrypted,
                "filename": file.filename,
                "mime_type": mime,
                "size_bytes": len(content),
                "file_md5": file_md5,
                "file_sha256": file_sha256,
                "threshold": safe_threshold,
                "ai_probability": det["ai_probability"],
                "normal_probability": det.get("normal_probability"),
                "dl_ai_probability": det.get("dl_ai_probability"),
                "prediction": det["prediction"],
                "status_detail": det["status_detail"],
                "detector_model": det.get("model"),
                "model_breakdown": det.get("model_breakdown", []),
                "metadata": forensics["metadata"],
                "c2pa_detected": forensics["c2pa_detected"],
                "c2pa_details": forensics["c2pa_details"],
                "ela_image": forensics["ela_image"],
                "noise_map_image": forensics.get("noise_map_image"),
                "ela_metrics": forensics.get("ela_metrics"),
                "noise_metrics": forensics.get("noise_metrics"),
                "forensic_analysis": forensics.get("forensic_analysis"),
                "preview_image": forensics.get("preview_image"),
                "chain_index": audit_entry["index"],
                "prev_hash": audit_entry["prev_hash"],
                "chain_hash": audit_entry["hash"],
                "timestamp": audit_entry["timestamp_utc"],
            }
        )
        del content
        gc.collect()

    return {"count": len(results), "threshold": safe_threshold, "results": results}


@app.get("/api/vault/{evidence_id}")
async def verify_and_decrypt_vault(evidence_id: str):
    try:
        raw_bytes, manifest = zta.decrypt_from_vault(evidence_id)
        zta.append_audit_chain(
            user="operator",
            role="penyidik",
            action="vault_decrypt_verify",
            evidence_id=evidence_id,
            sha256_reference=manifest.get("file_sha256", "-"),
            result="success",
            reason="Dekripsi AES-256-GCM & verifikasi SHA-256 berhasil",
        )
        return {
            "verified": True,
            "evidence_id": evidence_id,
            "algorithm": "AES-256-GCM",
            "decrypted_size_bytes": len(raw_bytes),
            "sha256_verified": manifest.get("file_sha256"),
            "manifest": manifest,
        }
    except Exception as exc:
        msg = str(exc) or "Autentikasi tag AES-GCM gagal (data vault berubah)"
        zta.append_audit_chain(
            user="operator",
            role="penyidik",
            action="vault_decrypt_verify",
            evidence_id=evidence_id,
            result="tamper_or_error",
            reason=msg,
        )
        raise HTTPException(status_code=409, detail=f"Verifikasi integritas vault gagal: {msg}")


@app.post("/api/export/xlsx")
async def export_xlsx_report(payload: Dict[str, Any] = Body(...)):
    """Ekspor laporan evaluasi dan metrik forensik ke format Excel (.xlsx) siap pakai."""
    results_list = payload.get("results") or []
    metrics_obj = payload.get("metrics") or {}
    if not isinstance(results_list, list) or not results_list:
        raise HTTPException(status_code=400, detail="Tidak ada data hasil untuk diekspor.")

    xlsx_bytes = excel_export.build_lensint_xlsx(results_list, metrics_obj)
    filename = f"lensint_audit_evaluasi_{time.strftime('%Y-%m-%d')}.xlsx"
    return Response(
        content=xlsx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


if os.path.isdir("static"):
    STATIC_ROOT = os.path.realpath("static")
    assets_dir = os.path.join("static", "assets")
    if os.path.isdir(assets_dir):
        app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

    @app.get("/{full_path:path}")
    async def serve_frontend(full_path: str):
        if full_path:
            # Selesaikan '..' dan tautan simbolik, lalu pastikan hasilnya
            # masih berada di dalam folder static (mencegah path traversal).
            candidate = os.path.realpath(os.path.join(STATIC_ROOT, full_path))
            if candidate.startswith(STATIC_ROOT + os.sep) and os.path.isfile(candidate):
                return FileResponse(candidate)
        return FileResponse(os.path.join(STATIC_ROOT, "index.html"))