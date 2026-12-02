import io
import os
import json
import time
import base64
import hashlib
import threading
from typing import List, Optional, Dict, Any
import httpx
from PIL import Image, ImageChops, ImageEnhance, ImageOps, ExifTags
try:
    from pillow_heif import register_heif_opener
    register_heif_opener()
except ImportError:
    pass
from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

import zta_security as zta

app = FastAPI(
    title="Lensint Web API",
    description="Backend Forensik OSINT, Enkripsi Bukti Digital & Audit Chain (Lensint v3.5 Web)",
    version="3.5.0",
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

BUILTIN_MODEL_ID = os.getenv("DETECTOR_MODEL_ID", "umm-maybe/AI-image-detector")
_builtin_classifier = None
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


def extract_forensic_image_data(content: bytes) -> Dict[str, Any]:
    """Ekstraksi metadata EXIF, GPS, deteksi manifest C2PA/XMP, dan render Error Level Analysis (ELA)."""
    metadata: Dict[str, Any] = {
        "width": None,
        "height": None,
        "megapixels": None,
        "format": None,
        "make": None,
        "model": None,
        "software": None,
        "create_date": None,
        "modify_date": None,
        "gps": None,
    }
    c2pa_findings: List[str] = []
    ela_base64: Optional[str] = None
    preview_base64: Optional[str] = None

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

            exif_raw = img.getexif()
            if exif_raw:
                exif_map = {ExifTags.TAGS.get(k, k): v for k, v in exif_raw.items()}
                metadata["make"] = str(exif_map.get("Make")).strip() if exif_map.get("Make") else None
                metadata["model"] = str(exif_map.get("Model")).strip() if exif_map.get("Model") else None
                metadata["software"] = str(exif_map.get("Software")).strip() if exif_map.get("Software") else None
                metadata["modify_date"] = str(exif_map.get("DateTime")).strip() if exif_map.get("DateTime") else None

                try:
                    exif_ifd = exif_raw.get_ifd(ExifTags.IFD.Exif)
                    if exif_ifd:
                        sub_map = {ExifTags.TAGS.get(k, k): v for k, v in exif_ifd.items()}
                        if sub_map.get("DateTimeOriginal"):
                            metadata["create_date"] = str(sub_map["DateTimeOriginal"]).strip()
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

            if hasattr(img, "info") and isinstance(img.info, dict):
                for key in ("parameters", "prompt", "workflow", "Software", "Comment"):
                    if key in img.info and isinstance(img.info[key], str):
                        val_lower = img.info[key].lower()
                        if any(k in val_lower for k in ("steps:", "sampler:", "cfg scale:", "comfy", "c2pa")):
                            c2pa_findings.append(f"Metadata Chunk '{key}' mengandung parameter generatif")

            rgb_img = img.convert("RGB")
            if img.format in ("HEIF", "HEIC", "TIFF"):
                prev_img = rgb_img.copy()
                prev_img.thumbnail((720, 720))
                prev_buf = io.BytesIO()
                prev_img.save(prev_buf, format="JPEG", quality=88)
                prev_b64 = base64.b64encode(prev_buf.getvalue()).decode("ascii")
                preview_base64 = f"data:image/jpeg;base64,{prev_b64}"

            resaved_buf = io.BytesIO()
            rgb_img.save(resaved_buf, "JPEG", quality=90)
            resaved_buf.seek(0)
            with Image.open(resaved_buf) as resaved_img:
                ela_img = ImageChops.difference(rgb_img, resaved_img)
                extrema = ela_img.getextrema()
                max_diff = max(ex[1] for ex in extrema) if extrema else 1
                if max_diff == 0:
                    max_diff = 1
                scale = max(12.0, 255.0 / max_diff)
                ela_img = ImageEnhance.Brightness(ela_img).enhance(scale)
                ela_img = ImageOps.autocontrast(ela_img, cutoff=1)

                ela_img.thumbnail((720, 720))
                out_buf = io.BytesIO()
                ela_img.save(out_buf, format="PNG")
                ela_b64 = base64.b64encode(out_buf.getvalue()).decode("ascii")
                ela_base64 = f"data:image/png;base64,{ela_b64}"
    except Exception:
        pass

    return {
        "metadata": metadata,
        "c2pa_detected": len(c2pa_findings) > 0,
        "c2pa_details": list(dict.fromkeys(c2pa_findings)),
        "ela_image": ela_base64,
        "preview_image": preview_base64,
    }


def _builtin_detector_available() -> bool:
    try:
        import transformers  # noqa: F401
        import torch  # noqa: F401
        return True
    except ImportError:
        return False


def _run_builtin_detector(content: bytes, threshold: float) -> dict:
    global _builtin_classifier
    from transformers import pipeline
    import torch

    if _builtin_classifier is None:
        device = 0 if torch.cuda.is_available() else -1
        _builtin_classifier = pipeline("image-classification", model=BUILTIN_MODEL_ID, device=device)

    with Image.open(io.BytesIO(content)) as img:
        preds = _builtin_classifier(img.convert("RGB"))

    ai_keywords = ("artificial", "ai", "fake", "generated", "synthetic", "sdxl", "midjourney", "dalle")
    real_keywords = ("human", "real", "natural", "authentic", "photo")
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
        prob = max(0.0, min(1.0, ai_score))
    elif real_score is not None:
        prob = max(0.0, min(1.0, 1.0 - real_score))
    else:
        prob = float(preds[0].get("score", 0.5)) if preds else 0.5

    prob = round(prob, 4)
    return {
        "ai_probability": prob,
        "prediction": "AI" if prob >= threshold else "Asli",
        "status_detail": f"Built-in Deep Learning ({BUILTIN_MODEL_ID})",
        "model": BUILTIN_MODEL_ID,
        "model_breakdown": [
            {
                "model": BUILTIN_MODEL_ID,
                "ai_probability": prob,
                "natural_probability": round(1.0 - prob, 4),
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
            "prediction": "AI" if prob >= threshold else "Asli",
            "status_detail": "Sightengine GenAI API",
            "model": "sightengine/genai",
            "model_breakdown": [
                {
                    "model": "sightengine/genai",
                    "ai_probability": prob,
                    "natural_probability": round(1.0 - prob, 4),
                }
            ],
        }
    except Exception as exc:
        return {
            "ai_probability": None,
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
        if _builtin_detector_available():
            try:
                return _run_builtin_detector(content, threshold)
            except Exception as exc:
                return {
                    "ai_probability": None,
                    "prediction": "Tidak pasti",
                    "status_detail": f"Built-in detektor gagal: {str(exc)}",
                    "model": None,
                    "model_breakdown": [],
                }
        return {
            "ai_probability": None,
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

            prob = float(data["ai_probability"])
            prob = max(0.0, min(1.0, prob))
            prediction = "AI" if prob >= threshold else "Asli"
            return {
                "ai_probability": round(prob, 4),
                "prediction": prediction,
                "status_detail": "Terhubung ke layanan detektor",
                "model": data.get("model"),
                "model_breakdown": data.get("model_breakdown", []),
            }
    except Exception as exc:
        return {
            "ai_probability": None,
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
    target = (
        detector_url
        if detector_url
        else ("Sightengine GenAI API" if se_ok else (f"Built-in ({BUILTIN_MODEL_ID})" if builtin_ok else None))
    )
    return {
        "status": "online",
        "version": "3.5.0",
        "encryption": "AES-256-GCM",
        "detector_configured": bool(detector_url) or se_ok or builtin_ok,
        "detector_target": target,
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
                "prediction": "Tidak pasti",
                "status_detail": f"Berkas bukan citra valid atau format tidak didukung ({mime})",
            }
            forensics = {
                "metadata": {},
                "c2pa_detected": False,
                "c2pa_details": [],
                "ela_image": None,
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
            if forensics["c2pa_detected"] and not has_camera_exif:
                base_prob = det["ai_probability"] if det["ai_probability"] is not None else 0.95
                fused_prob = round(max(base_prob, 0.95), 4)
                det["ai_probability"] = fused_prob
                det["prediction"] = "AI" if fused_prob >= safe_threshold else "Asli"
                det["status_detail"] = f"{det['status_detail']} + C2PA/AI Provenance Terdeteksi"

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
                "prediction": det["prediction"],
                "metadata": forensics["metadata"],
                "c2pa_detected": forensics["c2pa_detected"],
                "c2pa_details": forensics["c2pa_details"],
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
                "prediction": det["prediction"],
                "status_detail": det["status_detail"],
                "detector_model": det.get("model"),
                "model_breakdown": det.get("model_breakdown", []),
                "metadata": forensics["metadata"],
                "c2pa_detected": forensics["c2pa_detected"],
                "c2pa_details": forensics["c2pa_details"],
                "ela_image": forensics["ela_image"],
                "preview_image": forensics.get("preview_image"),
                "chain_index": audit_entry["index"],
                "prev_hash": audit_entry["prev_hash"],
                "chain_hash": audit_entry["hash"],
                "timestamp": audit_entry["timestamp_utc"],
            }
        )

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