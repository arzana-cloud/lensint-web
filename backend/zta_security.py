import os
import json
import time
import hmac
import base64
import hashlib
import secrets
import threading
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List, Tuple
from urllib.parse import urlparse

import pyotp
import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VAULT_DIR = os.getenv("LENSINT_VAULT_DIR", "evidence_vault")
KMS_DIR = os.getenv("LENSINT_KMS_DIR", "kms_keys")
AUDIT_FILE = os.getenv("LENSINT_AUDIT_FILE", "audit_chain.json")
SESSION_SECRET = os.getenv("LENSINT_SESSION_SECRET", "").encode("utf-8") or secrets.token_bytes(32)
TOKEN_TTL_SECONDS = int(os.getenv("LENSINT_TOKEN_TTL", "7200"))

EGRESS_ALLOWLIST = {
    "nominatim.openstreetmap.org",
    "api.sightengine.com",
    "api.imgbb.com",
    "facecheck.id",
}

# Rate limiting store for brute-force protection (S3)
_FAILED_LOGINS: Dict[str, List[float]] = {}
_AUDIT_LOCK = threading.RLock()
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 60


def _hash_password(password: str, salt: Optional[str] = None) -> str:
    salt_val = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_val.encode("utf-8"), 120_000)
    return f"{salt_val}${dk.hex()}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        salt_val, expected_hex = stored.split("$", 1)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_val.encode("utf-8"), 120_000)
        return hmac.compare_digest(dk.hex(), expected_hex)
    except Exception:
        return False


# Default lab users matching Tabel 3.6 RBAC (Administrator, Penyidik, Auditor, Pengguna Biasa)
# TOTP secrets are deterministic in lab mode only if env is not set, so evaluator/tester can pair Authenticator
USERS_DB: Dict[str, Dict[str, Any]] = {
    "penyidik01": {
        "username": "penyidik01",
        "full_name": "Penyidik Forensik 01",
        "role": "penyidik",
        "password_hash": _hash_password(os.getenv("LENSINT_PASS_PENYIDIK", "Penyidik#2026"), "salt_pen01"),
        "totp_secret": os.getenv("LENSINT_TOTP_PENYIDIK", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"),
    },
    "auditor01": {
        "username": "auditor01",
        "full_name": "Auditor Sistem 01",
        "role": "auditor",
        "password_hash": _hash_password(os.getenv("LENSINT_PASS_AUDITOR", "Auditor#2026"), "salt_aud01"),
        "totp_secret": os.getenv("LENSINT_TOTP_AUDITOR", "KRSXG5CTMVRXEZLUKRSXG5CTMVRXEZLU"),
    },
    "admin": {
        "username": "admin",
        "full_name": "Administrator ZTA",
        "role": "admin",
        "password_hash": _hash_password(os.getenv("LENSINT_PASS_ADMIN", "AdminZTA#2026"), "salt_adm01"),
        "totp_secret": os.getenv("LENSINT_TOTP_ADMIN", "MFRGGZDFMZTWQ2LKMFRGGZDFMZTWQ2LK"),
    },
    "user01": {
        "username": "user01",
        "full_name": "Pengguna Biasa 01",
        "role": "user",
        "password_hash": _hash_password(os.getenv("LENSINT_PASS_USER", "User#2026"), "salt_usr01"),
        "totp_secret": os.getenv("LENSINT_TOTP_USER", "NB2W45DFOIZTINJWNB2W45DFOIZTINJW"),
    },
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_chain() -> list:
    with _AUDIT_LOCK:
        if not os.path.exists(AUDIT_FILE):
            return []
        try:
            with open(AUDIT_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return []


def append_audit_chain(
    *,
    user: str,
    role: str,
    action: str,
    evidence_id: str = "-",
    sha256_reference: str = "-",
    result: str = "success",
    reason: str = "-",
    extra: Optional[Dict[str, Any]] = None,
) -> dict:
    with _AUDIT_LOCK:
        chain = load_chain()
        prev_hash = chain[-1]["hash"] if chain else "0" * 64
        entry = {
            "timestamp_utc": utc_now_iso(),
            "user": user,
            "role": role,
            "action": action,
            "evidence_id": evidence_id,
            "sha256_reference": sha256_reference,
            "result": result,
            "reason": reason,
        }
        if extra:
            entry.update(extra)

        payload = json.dumps({**entry, "prev_hash": prev_hash}, sort_keys=True)
        current_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()

        record = {
            "index": len(chain) + 1,
            **entry,
            "prev_hash": prev_hash,
            "hash": current_hash,
        }
        chain.append(record)
        tmp_path = f"{AUDIT_FILE}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(chain, f, indent=2)
        os.replace(tmp_path, AUDIT_FILE)
        return record


def verify_audit_chain() -> dict:
    """Algoritma Verifikasi Hash Chain (Lampiran 2): cek kesinambungan hash & keterurutan timestamp_utc."""
    chain = load_chain()
    expected_prev = "0" * 64
    prev_ts: Optional[str] = None

    for record in chain:
        idx = record.get("index")
        if record.get("prev_hash") != expected_prev:
            return {
                "valid": False,
                "blocks": len(chain),
                "broken_at": idx,
                "reason": f"Rantai prev_hash putus pada blok #{idx}",
            }

        entry_only = {k: v for k, v in record.items() if k not in ("index", "hash")}
        payload = json.dumps(entry_only, sort_keys=True)
        expected_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        if record.get("hash") != expected_hash:
            return {
                "valid": False,
                "blocks": len(chain),
                "broken_at": idx,
                "reason": f"Hash tidak cocok (indikasi tampering) pada blok #{idx}",
            }

        ts = record.get("timestamp_utc") or record.get("timestamp")
        if prev_ts and ts and ts < prev_ts:
            return {
                "valid": False,
                "blocks": len(chain),
                "broken_at": idx,
                "reason": f"Cap waktu mundur pada blok #{idx} ({ts} < {prev_ts})",
            }

        prev_ts = ts
        expected_prev = expected_hash

    return {
        "valid": True,
        "blocks": len(chain),
        "broken_at": None,
        "anchor_hash": expected_prev if chain else None,
        "reason": "Seluruh blok hash dan urutan waktu UTC valid.",
    }


def _sign_payload(data: dict) -> str:
    raw = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii")
    sig = hmac.new(SESSION_SECRET, b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def _verify_signed_payload(token: str) -> Optional[dict]:
    try:
        b64, sig = token.split(".", 1)
        expected_sig = hmac.new(SESSION_SECRET, b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        data = json.loads(base64.urlsafe_b64decode(b64.encode("ascii")).decode("utf-8"))
        if data.get("exp", 0) < time.time():
            return None
        return data
    except Exception:
        return None


def check_rate_limit(username: str) -> Tuple[bool, int]:
    now = time.time()
    attempts = [t for t in _FAILED_LOGINS.get(username, []) if now - t < LOCKOUT_SECONDS]
    _FAILED_LOGINS[username] = attempts
    if len(attempts) >= MAX_FAILED_ATTEMPTS:
        retry_after = int(LOCKOUT_SECONDS - (now - attempts[0]))
        return False, max(1, retry_after)
    return True, 0


def record_failed_login(username: str) -> None:
    _FAILED_LOGINS.setdefault(username, []).append(time.time())


def clear_failed_login(username: str) -> None:
    _FAILED_LOGINS.pop(username, None)


def authenticate_step1(username: str, password: str) -> Tuple[bool, str, Optional[str]]:
    allowed, retry = check_rate_limit(username)
    if not allowed:
        append_audit_chain(
            user=username,
            role="unknown",
            action="login_blocked",
            result="denied",
            reason=f"Terlalu banyak percobaan gagal (rate limit {retry}s)",
        )
        return False, f"Akun dikunci sementara ({retry} detik) karena percobaan gagal berulang.", None

    user = USERS_DB.get(username)
    if not user or not _verify_password(password, user["password_hash"]):
        record_failed_login(username)
        append_audit_chain(
            user=username,
            role=user["role"] if user else "unknown",
            action="login_password",
            result="failed",
            reason="Username atau kata sandi salah",
        )
        return False, "Username atau kata sandi salah.", None

    challenge = _sign_payload(
        {
            "sub": username,
            "role": user["role"],
            "stage": "mfa_pending",
            "exp": int(time.time()) + 300,
        }
    )
    return True, "Masukkan kode MFA (TOTP 6-digit).", challenge


def authenticate_step2(challenge_token: str, totp_code: str) -> Tuple[bool, str, Optional[dict]]:
    data = _verify_signed_payload(challenge_token)
    if not data or data.get("stage") != "mfa_pending":
        return False, "Sesi tantangan MFA tidak valid atau kedaluwarsa.", None

    username = data["sub"]
    user = USERS_DB.get(username)
    if not user:
        return False, "Pengguna tidak ditemukan.", None

    totp = pyotp.TOTP(user["totp_secret"])
    if not totp.verify(totp_code.strip(), valid_window=1):
        record_failed_login(username)
        append_audit_chain(
            user=username,
            role=user["role"],
            action="login_mfa",
            result="failed",
            reason="Kode TOTP MFA tidak valid",
        )
        return False, "Kode MFA (TOTP) tidak valid.", None

    clear_failed_login(username)
    session_token = _sign_payload(
        {
            "sub": username,
            "role": user["role"],
            "full_name": user["full_name"],
            "stage": "authenticated",
            "exp": int(time.time()) + TOKEN_TTL_SECONDS,
        }
    )
    append_audit_chain(
        user=username,
        role=user["role"],
        action="login_success",
        result="success",
        reason="Autentikasi MFA TOTP berhasil",
    )
    return True, "Autentikasi Zero Trust berhasil.", {
        "access_token": session_token,
        "expires_in": TOKEN_TTL_SECONDS,
        "user": {
            "username": username,
            "role": user["role"],
            "full_name": user["full_name"],
        },
    }


def verify_session_token(token: str) -> Optional[dict]:
    data = _verify_signed_payload(token)
    if not data or data.get("stage") != "authenticated":
        return None
    return data


# ================= KMS & AES-256-GCM ENVELOPE ENCRYPTION =================

def _get_or_create_kek() -> bytes:
    os.makedirs(KMS_DIR, exist_ok=True)
    kek_path = os.path.join(KMS_DIR, "master.kek")
    if os.path.exists(kek_path):
        with open(kek_path, "rb") as f:
            raw = f.read()
        if len(raw) == 32:
            return raw
    kek = AESGCM.generate_key(bit_length=256)
    with open(kek_path, "wb") as f:
        f.write(kek)
    return kek


def encrypt_to_vault(evidence_id: str, raw_image: bytes, manifest: dict, sha256_ref: str) -> str:
    """Skema Envelope Encryption AES-256-GCM (Subbab 3.8.1)."""
    os.makedirs(VAULT_DIR, exist_ok=True)
    kek = _get_or_create_kek()
    dek = AESGCM.generate_key(bit_length=256)

    nonce_img = os.urandom(12)
    nonce_meta = os.urandom(12)
    nonce_dek = os.urandom(12)

    aes_dek = AESGCM(dek)
    ct_image = aes_dek.encrypt(nonce_img, raw_image, evidence_id.encode("utf-8"))
    manifest_bytes = json.dumps(manifest, sort_keys=True).encode("utf-8")
    ct_manifest = aes_dek.encrypt(nonce_meta, manifest_bytes, evidence_id.encode("utf-8"))

    # Wrap DEK with KEK and clear plaintext DEK reference
    aes_kek = AESGCM(kek)
    wrapped_dek = aes_kek.encrypt(nonce_dek, dek, evidence_id.encode("utf-8"))
    del dek

    envelope = {
        "evidence_id": evidence_id,
        "algorithm": "AES-256-GCM",
        "sha256_reference": sha256_ref,
        "nonce_dek": base64.b64encode(nonce_dek).decode("ascii"),
        "wrapped_dek": base64.b64encode(wrapped_dek).decode("ascii"),
        "nonce_image": base64.b64encode(nonce_img).decode("ascii"),
        "ciphertext_image": base64.b64encode(ct_image).decode("ascii"),
        "nonce_manifest": base64.b64encode(nonce_meta).decode("ascii"),
        "ciphertext_manifest": base64.b64encode(ct_manifest).decode("ascii"),
        "stored_at_utc": utc_now_iso(),
    }
    vault_path = os.path.join(VAULT_DIR, f"{evidence_id}.enc")
    with open(vault_path, "w", encoding="utf-8") as f:
        json.dump(envelope, f)
    return vault_path


def decrypt_from_vault(evidence_id: str) -> Tuple[bytes, dict]:
    """Dekripsi dari Evidence Vault + verifikasi tag GCM & SHA-256 acuan."""
    vault_path = os.path.join(VAULT_DIR, f"{evidence_id}.enc")
    if not os.path.exists(vault_path):
        raise FileNotFoundError(f"Bukti {evidence_id} tidak ditemukan di Evidence Vault.")

    with open(vault_path, "r", encoding="utf-8") as f:
        envelope = json.load(f)

    kek = _get_or_create_kek()
    aes_kek = AESGCM(kek)
    dek = aes_kek.decrypt(
        base64.b64decode(envelope["nonce_dek"]),
        base64.b64decode(envelope["wrapped_dek"]),
        evidence_id.encode("utf-8"),
    )

    aes_dek = AESGCM(dek)
    raw_image = aes_dek.decrypt(
        base64.b64decode(envelope["nonce_image"]),
        base64.b64decode(envelope["ciphertext_image"]),
        evidence_id.encode("utf-8"),
    )
    manifest_bytes = aes_dek.decrypt(
        base64.b64decode(envelope["nonce_manifest"]),
        base64.b64decode(envelope["ciphertext_manifest"]),
        evidence_id.encode("utf-8"),
    )
    del dek

    actual_sha256 = hashlib.sha256(raw_image).hexdigest()
    if actual_sha256 != envelope["sha256_reference"]:
        raise ValueError("Hash SHA-256 hasil dekripsi tidak cocok dengan hash acuan!")

    return raw_image, json.loads(manifest_bytes.decode("utf-8"))


# ================= EGRESS PROXY & NOMINATIM (Z6) =================

async def egress_get_json(url: str, params: Optional[dict] = None, headers: Optional[dict] = None, user: str = "system", role: str = "system") -> dict:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or host not in EGRESS_ALLOWLIST:
        append_audit_chain(
            user=user,
            role=role,
            action="egress_blocked",
            result="denied",
            reason=f"Tujuan egress '{host}' tidak masuk allow-list Z6",
        )
        raise PermissionError(f"Egress diblokir oleh kebijakan Z6: {host}")

    async with httpx.AsyncClient(timeout=8.0) as client:
        resp = await client.get(url, params=params, headers=headers)
        resp.raise_for_status()
        return resp.json()


async def reverse_geocode_gps(lat: float, lon: float, user: str, role: str) -> Optional[str]:
    try:
        data = await egress_get_json(
            "https://nominatim.openstreetmap.org/reverse",
            params={"format": "jsonv2", "lat": str(lat), "lon": str(lon)},
            headers={"User-Agent": "LensintForensicWeb/3.5"},
            user=user,
            role=role,
        )
        return data.get("display_name")
    except Exception:
        return None
