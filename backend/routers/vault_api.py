import os
import uuid
import base64
import hashlib
import hmac
import logging
import secrets
import json
import re
import urllib.request
import smtplib
from email.message import EmailMessage
from datetime import datetime, timedelta, timezone
from typing import Annotated, Optional, List

import numpy as np
import cv2
import torch
from cryptography.fernet import Fernet
from dotenv import load_dotenv
from fastapi import APIRouter, HTTPException, Response, Query, Header, Request
from pydantic import BaseModel, Field

from core.database import supabase
from core_ai.network import CoreMobileFaceNet
from core_ai.preprocessor import preprocess_face
from core_ai.anti_spoofing import (
    compute_fft_moire_score,
    compute_lbp_texture_score,
    compute_rppg_pulse_score
)

load_dotenv()
router = APIRouter()
logger = logging.getLogger("hush.security")
MAX_FRAME_B64_CHARS = 1_500_000
Base64Frame = Annotated[str, Field(max_length=MAX_FRAME_B64_CHARS)]

# ==========================================
# 1. KHỞI TẠO MÔ HÌNH CORE AI TỪ SUPABASE STORAGE & KHÓA KMS
# ==========================================
os.makedirs("weights", exist_ok=True)
WEIGHTS_PATH = os.path.join("weights", "core_biometric_model.pth")

if not os.path.exists(WEIGHTS_PATH):
    try:
        model_bytes = supabase.storage.from_("ai_models").download("core_biometric_model.pth")
        with open(WEIGHTS_PATH, "wb") as f:
            f.write(model_bytes)
        print("[SUPABASE STORAGE] Đã tải trọng số Core AI về thành công!")
    except Exception as e:
        print(f"[CẢNH BÁO] Chưa có file model trên Supabase Storage (ai_models): {e}")

DEVICE = torch.device("cuda" if torch.cuda.is_available() else "cpu")
BIOMETRIC_MODEL = CoreMobileFaceNet(embedding_dim=128).to(DEVICE)

if os.path.exists(WEIGHTS_PATH):
    BIOMETRIC_MODEL.load_state_dict(torch.load(WEIGHTS_PATH, map_location=DEVICE))
    print("[CORE AI] Đã nạp trọng số mô hình tự huấn luyện vào bộ nhớ!")
BIOMETRIC_MODEL.eval()

# Tạo khóa Fernet 32-byte chuẩn từ biến SERVER_KEK trong .env
_raw_kek = os.getenv("SERVER_KEK", "").encode()
if len(_raw_kek) < 32:
    raise RuntimeError("SERVER_KEK phải có ít nhất 32 byte ngẫu nhiên trong backend/.env")
SESSION_SIGNING_KEY = os.getenv("API_SESSION_SECRET", "").encode()
if len(SESSION_SIGNING_KEY) < 32:
    raise RuntimeError("API_SESSION_SECRET phải có ít nhất 32 byte ngẫu nhiên trong backend/.env")
_fernet_key = base64.urlsafe_b64encode(hashlib.sha256(_raw_kek).digest())
SERVER_CIPHER = Fernet(_fernet_key)

GAS_WEBHOOK_URL = os.getenv("GAS_WEBHOOK_URL", "")


def issue_vault_session(wallet: str) -> str:
    expires = int(datetime.now(timezone.utc).timestamp()) + 3600
    nonce = secrets.token_urlsafe(16)
    payload = f"{wallet}.{expires}.{nonce}"
    signature = hmac.new(SESSION_SIGNING_KEY, payload.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f"{payload}.{signature}".encode()).decode().rstrip("=")


def require_vault_session(wallet: str, authorization: str | None) -> None:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Cần xác thực lại két.")
    try:
        encoded = authorization[7:]
        token = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).decode()
        token_wallet, expires, nonce, signature = token.split(".")
        payload = f"{token_wallet}.{expires}.{nonce}"
        expected = hmac.new(SESSION_SIGNING_KEY, payload.encode(), hashlib.sha256).hexdigest()
        valid = hmac.compare_digest(signature, expected) and int(expires) > int(datetime.now(timezone.utc).timestamp())
    except (ValueError, UnicodeError):
        valid = False
        token_wallet = ""
    if not valid or not hmac.compare_digest(token_wallet, wallet):
        raise HTTPException(status_code=401, detail="Phiên không hợp lệ hoặc không thuộc két này.")


def otp_digest(wallet: str, code: str) -> str:
    message = f"hush-otp-v1:{wallet}:{code.strip()}".encode()
    return hmac.new(SESSION_SIGNING_KEY, message, hashlib.sha256).hexdigest()


def enforce_ip_rate_limit(request: Request, scope: str, maximum: int, window_seconds: int) -> None:
    client_ip = request.client.host if request.client else "unknown"
    bucket = hmac.new(SESSION_SIGNING_KEY, f"rate:{scope}:{client_ip}".encode(), hashlib.sha256).hexdigest()
    allowed = supabase.rpc("consume_api_rate_limit", {
        "p_bucket": bucket, "p_limit": maximum, "p_window_seconds": window_seconds,
    }).execute().data
    if allowed is not True:
        raise HTTPException(status_code=429, detail="Đã vượt giới hạn yêu cầu. Vui lòng thử lại sau.")


def decode_base64_image(b64_str: str) -> np.ndarray:
    if "," in b64_str:
        b64_str = b64_str.split(",")[1]
    if len(b64_str) > 6_000_000:
        raise ValueError("Khung hình vượt giới hạn kích thước.")
    img_bytes = base64.b64decode(b64_str, validate=True)
    np_arr = np.frombuffer(img_bytes, np.uint8)
    image = cv2.imdecode(np_arr, cv2.IMREAD_COLOR)
    if image is not None and (image.shape[0] > 1920 or image.shape[1] > 1920):
        raise ValueError("Độ phân giải khung hình vượt giới hạn.")
    return image


def verify_active_flash(pre_b64: str, post_b64: str, flash_color: str) -> bool:
    """
    Kiểm tra phản xạ ánh sáng 3D:
    1. Vùng khuôn mặt (gần màn hình) phải ánh đúng màu nháy mạnh hơn hẳn vùng nền (xa màn hình).
    2. Độ lệch màu trên mặt phải có độ phân tán 3D (chống filter màu phủ toàn khung hoặc mặt kính phẳng).
    """
    pre_img = decode_base64_image(pre_b64)
    post_img = decode_base64_image(post_b64)
    if pre_img is None or post_img is None or pre_img.shape != post_img.shape:
        return False

    h, w, _ = pre_img.shape
    diff = post_img.astype(np.float32) - pre_img.astype(np.float32)

    # OpenCV sử dụng thứ tự kênh BGR
    color = flash_color.strip().lower()
    if len(color) != 7 or not color.startswith("#"):
        return False
    try:
        rgb = tuple(int(color[index:index + 2], 16) for index in (1, 3, 5))
    except ValueError:
        return False
    dominant_rgb = int(np.argmax(rgb))
    if rgb[dominant_rgb] < 200 or max(rgb[(dominant_rgb + 1) % 3], rgb[(dominant_rgb + 2) % 3]) > 64:
        return False
    dominant_bgr = 2 - dominant_rgb
    other_channels = [channel for channel in range(3) if channel != dominant_bgr]
    target_map = diff[:, :, dominant_bgr] - (diff[:, :, other_channels[0]] + diff[:, :, other_channels[1]]) / 2.0

    # Vùng trung tâm khuôn mặt (36% giữa khung hình)
    face_zone = target_map[int(h * 0.32):int(h * 0.68), int(w * 0.32):int(w * 0.68)]

    # Vùng nền ở 4 góc khung hình (cách xa màn hình -> ít nhận ánh sáng nháy)
    ch, cw = int(h * 0.18), int(w * 0.18)
    bg_corners = np.concatenate([
        target_map[:ch, :cw].ravel(),
        target_map[:ch, -cw:].ravel(),
        target_map[-ch:, :cw].ravel(),
        target_map[-ch:, -cw:].ravel(),
    ])

    face_gain = float(np.mean(face_zone))
    bg_gain = float(np.mean(bg_corners))
    spatial_std = float(np.std(face_zone))

    return (
        face_gain >= 2.5
        and (face_gain - bg_gain) >= 1.5
        and spatial_std >= 1.2
    )


def send_email_notification(to_email: str, subject: str, html_body: str) -> bool:
    if GAS_WEBHOOK_URL:
        try:
            payload = {"email": to_email, "subject": subject, "html": html_body}
            req = urllib.request.Request(
                GAS_WEBHOOK_URL,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=10):
                return True
        except (OSError, ValueError):
            pass

    sender_email = os.getenv("SENDER_EMAIL", "").strip()
    sender_password = os.getenv("SENDER_PASSWORD", "").strip()
    if not sender_email or not sender_password:
        return False

    try:
        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = sender_email
        message["To"] = to_email
        message.set_content("Mã xác thực Hush được gửi dưới dạng HTML.")
        message.add_alternative(html_body, subtype="html")

        smtp_host = os.getenv("SMTP_HOST", "smtp.gmail.com").strip()
        smtp_port = int(os.getenv("SMTP_PORT", "587"))
        with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(sender_email, sender_password)
            server.send_message(message)
        return True
    except (OSError, ValueError, smtplib.SMTPException):
        return False


# ==========================================
# 2. SCHEMAS DỮ LIỆU ĐẦU VÀO
# ==========================================
class BiometricRegisterRequest(BaseModel):
    wallet_address: str
    frames_base64: List[Base64Frame] = Field(min_length=6, max_length=20)
    raw_master_key: str
    recovery_email: str
    device_id: Optional[str] = None
    encrypted_key_recovery: Optional[str] = None
    cos_thresh: float = Field(default=0.42, ge=0.30, le=0.50)
    fft_thresh: float = 0.45
    lbp_thresh: float = 0.40
    rppg_thresh: float = 0.20


class BiometricIdentifyRequest(BaseModel):
    frames_base64: List[Base64Frame] = Field(min_length=6, max_length=20)
    nonce: str
    device_id: Optional[str] = None
    device_info: str = "Unknown Browser"
    wallet_address: Optional[str] = None
    pre_flash_frame: Optional[str] = Field(default=None, max_length=2_000_000)
    post_flash_frame: Optional[str] = Field(default=None, max_length=2_000_000)
    flash_color: Optional[str] = Field(default=None, max_length=7)
    cos_thresh: float = 0.40
    fft_thresh: float = 0.55
    lbp_thresh: float = 0.50
    rppg_thresh: float = 0.45
    gamma_target: float = Field(default=1.20, ge=0.8, le=1.4)
    margin_thresh: float = 0.08


class OTPRequest(BaseModel):
    wallet_address: str
    pin_change_token: str


class EmailOTPRequest(BaseModel):
    email: str


class OTPVerify(BaseModel):
    otp_challenge: str
    otp_code: str
    new_device_id: Optional[str] = None


class CompleteRecoveryRequest(BaseModel):
    wallet_address: str
    recovery_token: str
    proof: str = Field(min_length=64, max_length=64)


class ChangePinRequest(BaseModel):
    wallet_address: str
    pin_change_token: str
    otp_code: str
    new_encrypted_key_recovery: str = Field(min_length=1, max_length=4096)


class ChangeRecoveryEmailRequest(BaseModel):
    wallet_address: str
    old_email: Optional[str] = None
    otp_code: Optional[str] = None
    new_email: str
    new_encrypted_key_recovery: str = Field(min_length=1, max_length=4096)
    device_id: Optional[str] = None


class UploadMetadataRequest(BaseModel):
    filename: str
    wallet_address: str
    is_private: bool = False
    thumbnail: str = ""
    iv: str
    auth_tag: str
    sha256_hash: str


# ==========================================
# 3. API SINH TRẮC HỌC CORE AI & ĐỒNG BỘ KHÓA LIÊN TRÌNH DUYỆT
# ==========================================

@router.get("/biometrics/nonce")
async def get_auth_nonce(request: Request):
    """Tạo nonce một lần và gắn màu flash ngẫu nhiên do server chọn vào challenge."""
    enforce_ip_rate_limit(request, "biometric-nonce", 60, 60)
    supabase.table("auth_nonces").delete().lt("expires_at", datetime.now(timezone.utc).isoformat()).execute()
    dominant = secrets.randbelow(3)
    channels = [secrets.randbelow(65) for _ in range(3)]
    channels[dominant] = 220 + secrets.randbelow(36)
    flash_color = "#" + "".join(f"{channel:02x}" for channel in channels)
    nonce = f"{secrets.token_urlsafe(24)}|{flash_color}"
    expires_at = (datetime.now(timezone.utc) + timedelta(seconds=90)).isoformat()
    supabase.table("auth_nonces").insert({"nonce": nonce, "expires_at": expires_at}).execute()
    return {"nonce": nonce, "flash_color": flash_color, "expires_in": 90}


@router.post("/biometrics/register")
async def register_biometrics(req: BiometricRegisterRequest, request: Request):
    """
    Đăng ký khuôn mặt có kiểm tra chống giả mạo (FFT, LBP, rPPG),
    kiểm tra trùng email & chống trùng lặp khuôn mặt 1:N:
    - encrypted_key_face: mã hóa bằng SERVER_CIPHER để mở nhanh khi khuôn mặt khớp.
    - encrypted_key_recovery: lưu bản mã hóa Zero-Knowledge bằng Mã PIN riêng từ client.
    """
    try:
        enforce_ip_rate_limit(request, "biometric-register", 10, 3600)
        clean_wallet = req.wallet_address.strip()
        clean_email = req.recovery_email.strip().lower()

        if not hmac.compare_digest(hashlib.sha256(req.raw_master_key.encode()).hexdigest(), clean_wallet):
            raise HTTPException(status_code=400, detail="Khóa chủ không khớp địa chỉ két.")
        if not req.encrypted_key_recovery or not req.encrypted_key_recovery.strip():
            raise HTTPException(status_code=400, detail="Thiếu bản bọc khóa khôi phục do trình duyệt tạo.")
        if len(req.encrypted_key_recovery) > 4096:
            raise HTTPException(status_code=400, detail="Bản bọc khóa vượt giới hạn cho phép.")
        current = supabase.table("passkeys").select("wallet_address, encrypted_key_face").eq(
            "wallet_address", clean_wallet
        ).limit(1).execute()
        if current.data and current.data[0].get("encrypted_key_face"):
            raise HTTPException(status_code=409, detail="Két đã đăng ký. Không thể ghi đè hồ sơ hiện có.")

        if not clean_email or "@" not in clean_email:
            raise HTTPException(status_code=400, detail="Vui lòng cung cấp địa chỉ Email khôi phục hợp lệ!")

        # 1. Kiểm tra trùng Email trước khi xử lý AI
        dup_email = (
            supabase.table("passkeys")
            .select("wallet_address")
            .ilike("recovery_email", clean_email)
            .execute()
        )
        for row in (dup_email.data or []):
            if row["wallet_address"] != clean_wallet:
                raise HTTPException(
                    status_code=409,
                    detail="Email này đã được liên kết với một Két khác. Vui lòng dùng Email khác!"
                )

        frames = [decode_base64_image(b64) for b64 in req.frames_base64 if b64]
        if len(frames) < 6:
            raise HTTPException(
                status_code=400,
                detail="Cần tối thiểu 6 khung hình đa góc để tổng hợp mẫu sinh trắc học chính xác!"
            )

        mid_frame = frames[len(frames) // 2]
        fft_score = compute_fft_moire_score(mid_frame)
        lbp_score = compute_lbp_texture_score(mid_frame)
        rppg_score = compute_rppg_pulse_score(frames)

        if fft_score < 0.45 or lbp_score < 0.40 or rppg_score < 0.25:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Không thể đăng ký: phát hiện dấu hiệu giả mạo hoặc thiếu tín hiệu sống "
                    f"(FFT={fft_score:.2f}, LBP={lbp_score:.2f}, rPPG={rppg_score:.2f})."
                )
            )

        # Lấy tối đa 9 khung hình rải đều qua các góc (trái - phải - lên - xuống - cười)
        sample_frames = frames[::max(1, len(frames) // 9)][:9]
        vectors = []
        with torch.no_grad():
            for frame in sample_frames:
                tensor_img = torch.tensor(
                    preprocess_face(frame),
                    dtype=torch.float32
                ).unsqueeze(0).to(DEVICE)
                vec = BIOMETRIC_MODEL(tensor_img).squeeze(0).cpu().numpy()
                norm_vec = vec / (np.linalg.norm(vec) + 1e-8)
                vectors.append(norm_vec)

        raw_matrix = np.array(vectors, dtype=np.float32)
        rough_mean = np.mean(raw_matrix, axis=0)
        rough_mean = rough_mean / (np.linalg.norm(rough_mean) + 1e-8)

        filtered_vectors = [
            v for v in vectors if float(1.0 - np.dot(v, rough_mean)) <= 0.65
        ]
        clean_matrix = np.array(
            filtered_vectors if len(filtered_vectors) >= 3 else vectors,
            dtype=np.float32
        )
        mean_vec = np.mean(clean_matrix, axis=0)
        v_template = mean_vec / (np.linalg.norm(mean_vec) + 1e-8)

        # 2. Kiểm tra chống trùng lặp 1:N trên toàn bộ bảng passkeys
        all_users = supabase.table("passkeys").select("wallet_address, face_embedding").execute()
        for user in (all_users.data or []):
            if user.get("face_embedding") and user["wallet_address"] != clean_wallet:
                raw_db_vec = np.array(user["face_embedding"], dtype=np.float32)
                db_norm = np.linalg.norm(raw_db_vec)
                if db_norm < 1e-6:
                    continue
                db_vec = raw_db_vec / db_norm
                dist = float(1.0 - np.dot(v_template, db_vec))
                if dist <= min(req.cos_thresh, 0.42):
                    raise HTTPException(
                        status_code=409,
                        detail="Khuôn mặt này đã gắn với một két khác !"
                    )

        # 3. Lưu khóa mở bằng khuôn mặt & khóa khôi phục Zero-Knowledge (mã hóa bằng Mã PIN riêng ở client)
        encrypted_key_face = SERVER_CIPHER.encrypt(req.raw_master_key.encode()).decode()
        encrypted_key_recovery = req.encrypted_key_recovery.strip()

        payload = {
            "face_embedding": v_template.tolist(),
            "encrypted_key_face": encrypted_key_face,
            "encrypted_key_recovery": encrypted_key_recovery,
            "recovery_email": clean_email,
            "failed_attempts": 0,
            "locked_until": None,
        }
        if req.device_id:
            payload["active_device_id"] = req.device_id
            payload["trusted_devices"] = [req.device_id]

        res = supabase.table("passkeys").insert({"wallet_address": clean_wallet, **payload}).execute()

        if not res.data:
            raise HTTPException(
                status_code=500,
                detail="Không thể ghi dữ liệu lên Supabase. Kiểm tra lại SUPABASE_SERVICE_ROLE_KEY trong backend/.env!"
            )

        return {
            "status": "success",
            "message": "Đã xác thực người thật đa góc và đồng bộ khóa két lên Supabase!",
            "session_token": issue_vault_session(clean_wallet),
            "telemetry": {
                "fft_score": round(fft_score, 3),
                "lbp_score": round(lbp_score, 3),
                "rppg_score": round(rppg_score, 3)
            }
        }
    except HTTPException as he:
        raise he
    except Exception as e:
        logger.exception("Biometric registration failed")
        raise HTTPException(status_code=500, detail="Không thể hoàn tất đăng ký sinh trắc học.")


@router.post("/biometrics/identify")
async def identify_and_unlock_vault(req: BiometricIdentifyRequest, request: Request):
    """
    Mở két bằng nhận diện khuôn mặt 1:N trên mọi thiết bị:
    - Kiểm tra mã Nonce chống phát lại.
    - Kiểm tra Active Flash Liveness 3D & 3 bộ lọc Anti-Spoofing (2D FFT, LBP, rPPG).
    - So khớp Cosine 1:N -> Khớp mặt là cập nhật thiết bị hiện tại và mở két trực tiếp (không cần OTP).
    - Nếu có truyền wallet_address (quét mặt xác thực từ trong két để đổi PIN) -> cấp thêm pin_change_token.
    """
    try:
        enforce_ip_rate_limit(request, "biometric-identify", 30, 60)
        if not req.flash_color or "|" not in req.nonce:
            raise HTTPException(status_code=401, detail="Challenge liveness không hợp lệ.")
        _, expected_flash_color = req.nonce.rsplit("|", 1)
        if not hmac.compare_digest(expected_flash_color.lower(), req.flash_color.strip().lower()):
            raise HTTPException(status_code=401, detail="Màu flash không khớp challenge server.")
        consumed_expiry = supabase.rpc("consume_auth_nonce", {"p_nonce": req.nonce}).execute().data
        if not consumed_expiry:
            raise HTTPException(status_code=401, detail="Mã phiên Nonce không hợp lệ hoặc đã được sử dụng!")

        exp = datetime.fromisoformat(str(consumed_expiry).replace("Z", "+00:00"))
        if exp < datetime.now(timezone.utc):
            raise HTTPException(status_code=401, detail="Phiên quét mặt đã hết hạn (30s). Vui lòng thử lại!")

        frames = [decode_base64_image(b64) for b64 in req.frames_base64 if b64]
        if len(frames) < 6 or any(frame is None or min(frame.shape[:2]) < 16 for frame in frames):
            raise HTTPException(status_code=400, detail="Khung hình camera bị thiếu hoặc không hợp lệ.")

        # Sensitive biometric actions always require an active flash challenge.
        if not (req.pre_flash_frame and req.post_flash_frame and req.flash_color):
            raise HTTPException(status_code=400, detail="Thiếu dữ liệu liveness flash.")
        # 1. Kiểm tra Active Flash Liveness 3D
        if req.pre_flash_frame and req.post_flash_frame and req.flash_color:
            flash_ok = verify_active_flash(req.pre_flash_frame, req.post_flash_frame, req.flash_color)
            if not flash_ok:
                return {
                    "status": "spoof_detected",
                    "message": "Cảnh báo giả mạo! Không phát hiện phản xạ ánh sáng 3D tự nhiên trên khuôn mặt."
                }

        # 2. Chạy 3 bộ lọc Anti-Spoofing (2D FFT, LBP, rPPG)
        mid_frame = frames[len(frames) // 2]
        fft_score = compute_fft_moire_score(mid_frame)
        lbp_score = compute_lbp_texture_score(mid_frame)
        rppg_score = compute_rppg_pulse_score(frames)

        telemetry = {
            "fft_score": round(fft_score, 3),
            "lbp_score": round(lbp_score, 3),
            "rppg_score": round(rppg_score, 3)
        }

        if fft_score < 0.45 or lbp_score < 0.40 or rppg_score < 0.25:
            return {
                "status": "spoof_detected",
                "message": "Cảnh báo giả mạo! Phát hiện hình ảnh qua màn hình, giấy in/mặt nạ hoặc thiếu tín hiệu sinh học.",
                "telemetry": telemetry
            }

        # 3. Trích xuất vector & so khớp Cosine 1:N
        sample_frames = frames[::max(1, len(frames) // 5)][:5]
        vectors = []
        with torch.no_grad():
            for frm in sample_frames:
                tensor_img = torch.tensor(
                    preprocess_face(frm, gamma_target=req.gamma_target),
                    dtype=torch.float32
                ).unsqueeze(0).to(DEVICE)
                vec = BIOMETRIC_MODEL(tensor_img).squeeze(0).cpu().numpy()
                vectors.append(vec)

        mean_vec = np.mean(np.array(vectors), axis=0)
        v_check = mean_vec / (np.linalg.norm(mean_vec) + 1e-8)

        query = supabase.table("passkeys").select("*")
        if req.wallet_address:
            query = query.eq("wallet_address", req.wallet_address)
        candidates = query.execute().data or []

        matches = []
        for user in candidates:
            if not user.get("face_embedding"):
                continue
            v_template = np.array(user["face_embedding"], dtype=np.float32)
            cos_dist = float(1.0 - np.dot(v_template, v_check))
            matches.append((cos_dist, user))

        if not matches:
            raise HTTPException(status_code=404, detail="Hệ thống chưa có dữ liệu khuôn mặt nào!")

        matches.sort(key=lambda x: x[0])
        best_dist, best_user = matches[0]
        telemetry["cosine_distance"] = round(best_dist, 4)
        telemetry["threshold_used"] = 0.50

        # 4. Kiểm tra tài khoản đích có đang bị khóa tạm 15 phút do quét sai nhiều lần không
        locked_until_str = best_user.get("locked_until")
        if locked_until_str:
            locked_until = datetime.fromisoformat(locked_until_str.replace("Z", "+00:00"))
            if locked_until > datetime.now(timezone.utc):
                mins_left = max(1, int((locked_until - datetime.now(timezone.utc)).total_seconds() // 60) + 1)
                return {
                    "status": "locked",
                    "message": f"Quét khuôn mặt tạm khóa {mins_left} phút do sai quá 5 lần. Hãy mở khóa bằng Email OTP + Mã PIN bên phải.",
                    "telemetry": telemetry
                }

        # 5. Nếu khuôn mặt không đạt ngưỡng -> ghi nhận số lần thử sai
        if best_dist > 0.50:
            if best_dist <= 0.68 or req.wallet_address:
                new_fails = int(best_user.get("failed_attempts") or 0) + 1
                fail_update = {"failed_attempts": new_fails}
                if new_fails >= 5:
                    lock_time = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()
                    fail_update["locked_until"] = lock_time
                    if best_user.get("recovery_email"):
                        send_email_notification(
                            best_user["recovery_email"],
                            "🚨 Cảnh báo khóa tạm thời Két sắt do quét mặt sai 5 lần",
                            f"<p>Két sắt <b>{best_user['wallet_address']}</b> vừa bị tạm khóa mở bằng khuôn mặt trong 15 phút do có 5 lần thử không khớp liên tiếp từ thiết bị: <b>{req.device_info}</b>.</p>"
                        )
                supabase.table("passkeys").update(fail_update).eq(
                    "wallet_address", best_user["wallet_address"]
                ).execute()

            return {
                "status": "rejected",
                "message": "Từ chối truy cập! Khuôn mặt không khớp, hãy thử lại.",
                "telemetry": telemetry
            }

        if len(matches) > 1 and not req.wallet_address:
            second_dist = matches[1][0]
            if second_dist <= 0.50 and (second_dist - best_dist) < 0.08:
                return {
                    "status": "ambiguous_match",
                    "message": "Phát hiện nhiều khuôn mặt tương đồng. Vui lòng mở khóa bằng Email OTP + Mã PIN.",
                    "telemetry": telemetry
                }

        # 6. Khớp khuôn mặt -> cập nhật thiết bị mới & giải mã mở két ngay (không cần OTP)
        trusted_devices = best_user.get("trusted_devices") or []
        if isinstance(trusted_devices, str):
            trusted_devices = json.loads(trusted_devices)

        update_payload = {
            "failed_attempts": 0,
            "locked_until": None,
        }
        if req.device_id:
            if req.device_id not in trusted_devices:
                trusted_devices.append(req.device_id)
            update_payload["active_device_id"] = req.device_id
            update_payload["trusted_devices"] = trusted_devices

        supabase.table("passkeys").update(update_payload).eq(
            "wallet_address", best_user["wallet_address"]
        ).execute()

        raw_master_key = SERVER_CIPHER.decrypt(best_user["encrypted_key_face"].encode()).decode()

        # Cấp token phiên 5 phút nếu quét mặt để xác thực đổi Mã PIN
        pin_change_token = secrets.token_urlsafe(32)
        token_exp = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
        supabase.table("auth_nonces").insert({
            "nonce": f"pin_change:{best_user['wallet_address']}:{pin_change_token}",
            "expires_at": token_exp
        }).execute()

        return {
            "status": "success",
            "wallet_address": best_user["wallet_address"],
            "master_key": raw_master_key,
            "pin_change_token": pin_change_token,
            "session_token": issue_vault_session(best_user["wallet_address"]),
            "telemetry": telemetry
        }
    except HTTPException as he:
        raise he
    except Exception as e:
        logger.exception("Biometric identification failed")
        raise HTTPException(status_code=500, detail="Không thể hoàn tất xác thực sinh trắc học.")


# ==========================================
# 4. LUỒNG DỰ PHÒNG, ĐỔI EMAIL & ĐỔI MÃ PIN: EMAIL OTP + MÃ PIN RIÊNG
# ==========================================

@router.post("/auth/request-otp-by-email")
async def request_otp_by_email(data: EmailOTPRequest, request: Request):
    """Gửi OTP với phản hồi không tiết lộ email có liên kết két hay không."""
    clean_email = data.email.strip().lower()
    enforce_ip_rate_limit(request, "login-otp-request", 10, 900)
    if not clean_email or "@" not in clean_email:
        raise HTTPException(status_code=400, detail="Địa chỉ Email không hợp lệ.")

    response = (
        supabase.table("passkeys")
        .select("wallet_address, recovery_email, otp_request_token")
        .eq("recovery_email", clean_email)
        .limit(1)
        .execute()
    )
    otp_challenge_token = secrets.token_urlsafe(32)
    generic_response = {
        "status": "accepted",
        "message": "Nếu email khớp với một két, mã xác minh sẽ được gửi.",
        "otp_challenge": otp_challenge_token,
    }
    if not response.data:
        return generic_response

    record = response.data[0]
    wallet_address = record["wallet_address"]
    user_email = record["recovery_email"]
    otp_code = f"{secrets.randbelow(1000000):06d}"
    code_hash = otp_digest(wallet_address, otp_code)
    issue = supabase.rpc("issue_login_otp", {
        "p_wallet": wallet_address, "p_otp_hash": code_hash,
        "p_request_token": otp_challenge_token,
    }).execute().data
    if issue != "ok":
        if record.get("otp_request_token"):
            generic_response["otp_challenge"] = record["otp_request_token"]
        return generic_response

    otp_challenge = f"otp_login:{otp_challenge_token}:{wallet_address}"
    expires_at = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
    supabase.table("auth_nonces").insert({"nonce": otp_challenge, "expires_at": expires_at}).execute()

    sent = send_email_notification(
        user_email,
        "🔒 Mã xác thực OTP Két sắt Hush",
        f"<p>Mã xác thực OTP của bạn là: <b>{otp_code}</b>. Có hiệu lực trong 5 phút.</p>"
    )
    if not sent:
        supabase.table("passkeys").update({"otp_code_hash": None, "otp_request_token": None, "otp_expires_at": None}).eq(
            "wallet_address", wallet_address
        ).eq("otp_code_hash", code_hash).execute()
        supabase.table("auth_nonces").delete().eq("nonce", otp_challenge).execute()
        return generic_response
    return generic_response


@router.post("/request-otp")
async def request_otp(data: OTPRequest):
    response = supabase.table("passkeys").select("recovery_email").eq("wallet_address", data.wallet_address).execute()
    if not response.data or not response.data[0].get("recovery_email"):
        raise HTTPException(status_code=400, detail="Két sắt chưa liên kết email bảo mật!")

    otp_code = f"{secrets.randbelow(1000000):06d}"
    code_hash = otp_digest(data.wallet_address, otp_code)
    result = supabase.rpc("issue_vault_otp", {
        "p_wallet": data.wallet_address,
        "p_face_token": data.pin_change_token,
        "p_otp": code_hash,
    }).execute().data
    if result.get("status") != "ok":
        status = result.get("status")
        if status == "face_expired":
            raise HTTPException(status_code=401, detail="Challenge khuôn mặt đã hết hạn. Hãy quét lại.")
        if status == "vault_missing":
            raise HTTPException(status_code=404, detail="Không tìm thấy email khôi phục của két.")
        raise HTTPException(status_code=429, detail="Chờ 60 giây trước khi gửi lại OTP." if status == "cooldown" else "Đã hết lượt gửi OTP trong 15 phút.")
    user_email = result["email"]
    sent = send_email_notification(
        user_email,
        "🔒 Mã xác thực OTP Két sắt Hush",
        f"<p>Mã xác thực OTP của bạn là: <b>{otp_code}</b>. Có hiệu lực trong 5 phút.</p>"
    )
    if not sent:
        supabase.table("passkeys").update({"pin_otp_code": None, "pin_otp_expires_at": None,
            "pin_otp_face_token": None, "pin_otp_email": None}).eq(
            "wallet_address", data.wallet_address
        ).eq("pin_otp_face_token", data.pin_change_token).eq("pin_otp_code", code_hash).execute()
        raise HTTPException(status_code=502, detail="Không gửi được email OTP. Kiểm tra SMTP hoặc GAS webhook trong backend/.env.")
    return {
        "status": "ok",
        "message": "Mã OTP đã sẵn sàng.",
        "recovery_email": user_email
    }


@router.post("/verify-otp")
async def verify_otp(data: OTPVerify, request: Request):
    enforce_ip_rate_limit(request, "login-otp-verify", 30, 300)
    clean_code = data.otp_code.strip()
    if not re.fullmatch(r"\d{6}", clean_code):
        raise HTTPException(status_code=400, detail="Mã OTP không chính xác hoặc đã hết hạn.")
    challenge_token = data.otp_challenge.strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{40,64}", challenge_token):
        raise HTTPException(status_code=400, detail="Mã OTP không chính xác hoặc đã hết hạn.")
    owners = supabase.table("passkeys").select("wallet_address").eq(
        "otp_request_token", challenge_token
    ).limit(1).execute().data or []
    if not owners:
        raise HTTPException(status_code=400, detail="Mã OTP không chính xác hoặc đã hết hạn.")
    wallet = owners[0]["wallet_address"]
    otp_challenge = f"otp_login:{challenge_token}:{wallet}"
    challenge_rows = supabase.table("auth_nonces").select("expires_at").eq(
        "nonce", otp_challenge
    ).limit(1).execute().data or []
    if not challenge_rows:
        raise HTTPException(status_code=400, detail="Mã OTP không chính xác hoặc đã hết hạn.")
    try:
        challenge_expiry = datetime.fromisoformat(str(challenge_rows[0]["expires_at"]).replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(status_code=400, detail="Mã OTP không chính xác hoặc đã hết hạn.")
    if challenge_expiry <= datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="Mã OTP không chính xác hoặc đã hết hạn.")

    recovery_token = secrets.token_urlsafe(32)
    recovery_challenge = f"recovery:{wallet}:{recovery_token}"
    result = supabase.rpc("consume_login_otp", {
        "p_wallet": wallet,
        "p_otp_hash": otp_digest(wallet, clean_code),
        "p_request_token": challenge_token,
        "p_otp_challenge": otp_challenge,
        "p_recovery_challenge": recovery_challenge,
    }).execute().data
    status_messages = {
        "request_expired": (400, "Mã OTP không chính xác hoặc đã hết hạn."),
        "otp_expired": (400, "Mã OTP không chính xác hoặc đã hết hạn."),
        "otp_wrong": (400, "Mã OTP không chính xác hoặc đã hết hạn."),
        "challenge_mismatch": (400, "Mã OTP không chính xác hoặc đã hết hạn."),
        "otp_locked": (429, "Đã vượt quá số lần nhập OTP. Hãy yêu cầu mã mới sau.")
    }
    if result != "ok":
        code, message = status_messages.get(result, (400, "Mã OTP không chính xác hoặc đã hết hạn."))
        raise HTTPException(status_code=code, detail=message)

    vault_rows = supabase.table("passkeys").select("encrypted_key_recovery").eq(
        "wallet_address", wallet
    ).limit(1).execute().data or []
    recovery_blob = vault_rows[0].get("encrypted_key_recovery") if vault_rows else None
    if not recovery_blob or recovery_blob.startswith("gAAAAAB"):
        supabase.table("auth_nonces").delete().eq("nonce", recovery_challenge).execute()
        raise HTTPException(status_code=409, detail="Két cũ cần mở bằng Face ID; OTP không thể cấp quyền cho hồ sơ này.")
    return {
        "status": "success",
        "message": "OTP hợp lệ. Nhập PIN để mở két.",
        "wallet_address": wallet,
        "encrypted_key_recovery": recovery_blob,
        "recovery_token": recovery_token,
        "requires_pin": True,
    }


@router.post("/auth/complete-recovery")
async def complete_recovery(req: CompleteRecoveryRequest):
    wallet = req.wallet_address.strip().lower()
    if not re.fullmatch(r"[a-f0-9]{64}", wallet):
        raise HTTPException(status_code=400, detail="Địa chỉ két không hợp lệ.")
    challenge = f"recovery:{wallet}:{req.recovery_token.strip()}"
    rows = supabase.table("passkeys").select("encrypted_key_face").eq("wallet_address", wallet).limit(1).execute().data or []
    if not rows or not rows[0].get("encrypted_key_face"):
        raise HTTPException(status_code=401, detail="Không thể xác minh PIN khôi phục.")
    try:
        master_key = SERVER_CIPHER.decrypt(rows[0]["encrypted_key_face"].encode()).decode()
    except Exception:
        raise HTTPException(status_code=500, detail="Không thể xác minh khóa của két.")
    if hashlib.sha256(master_key.encode()).hexdigest() != wallet:
        raise HTTPException(status_code=409, detail="Hồ sơ khóa không tương thích.")
    expected = hmac.new(master_key.encode(), f"{wallet}:{req.recovery_token.strip()}".encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, req.proof.lower()):
        supabase.rpc("register_recovery_failure", {
            "p_wallet": wallet, "p_challenge": challenge
        }).execute()
        raise HTTPException(status_code=401, detail="PIN khôi phục không chính xác.")
    consumed = supabase.rpc("consume_recovery_challenge", {
        "p_wallet": wallet, "p_challenge": challenge
    }).execute().data
    if not consumed:
        raise HTTPException(status_code=401, detail="Quyền mở két đã hết hạn hoặc đã được sử dụng.")
    return {"status": "success", "session_token": issue_vault_session(wallet)}


@router.post("/auth/change-pin")
async def change_recovery_pin(req: ChangePinRequest):
    """
    Đổi Mã PIN khôi phục yêu cầu xác thực kép phía Server (2FA):
    1. pin_change_token hợp lệ (chứng minh vừa quét mặt 1:1 khớp chủ két).
    2. otp_code khớp và còn hạn 5 phút (chứng minh quyền sở hữu Email bảo mật).
    """
    try:
        clean_wallet = req.wallet_address.strip()
        clean_token = req.pin_change_token.strip()
        clean_otp = req.otp_code.strip()
        new_blob = req.new_encrypted_key_recovery.strip()

        if not clean_wallet or not clean_token or not clean_otp or not new_blob:
            raise HTTPException(status_code=400, detail="Thiếu thông tin xác thực đổi Mã PIN!")
        if len(new_blob) > 4096:
            raise HTTPException(status_code=400, detail="Bản bọc khóa vượt giới hạn cho phép.")

        result = supabase.rpc("consume_pin_change", {
            "p_wallet": clean_wallet,
            "p_face_token": clean_token,
            "p_otp": otp_digest(clean_wallet, clean_otp),
            "p_new_recovery": new_blob,
        }).execute().data
        messages = {
            "face_expired": (401, "Phiên xác thực khuôn mặt không hợp lệ hoặc đã hết hạn."),
            "challenge_mismatch": (401, "OTP không thuộc challenge khuôn mặt này. Hãy xác thực lại."),
            "email_changed": (409, "Email khôi phục đã thay đổi trong lúc đặt lại. Hãy xác thực và gửi OTP lại."),
            "vault_missing": (404, "Không tìm thấy két sắt."),
            "otp_locked": (429, "Đã vượt quá số lần nhập OTP cho phép."),
            "otp_expired": (410, "Mã OTP đã hết hạn."),
            "otp_wrong": (400, "Mã OTP không chính xác."),
        }
        if result != "ok":
            code, message = messages.get(result, (500, "Không thể cập nhật PIN."))
            raise HTTPException(status_code=code, detail=message)

        return {
            "status": "success",
            "message": "Đã cập nhật Mã PIN khôi phục mới thành công!"
        }
    except HTTPException as he:
        raise he
    except Exception as e:
        logger.exception("Recovery PIN update failed")
        raise HTTPException(status_code=500, detail="Không thể cập nhật bản bọc PIN khôi phục.")


@router.get("/vault/recovery-envelope")
async def get_recovery_envelope(wallet_address: str, authorization: str | None = Header(default=None)):
    require_vault_session(wallet_address, authorization)
    try:
        response = supabase.table("passkeys").select(
            "recovery_email, encrypted_key_recovery"
        ).eq("wallet_address", wallet_address).limit(1).execute()
        if not response.data:
            raise HTTPException(status_code=404, detail="Không tìm thấy két.")
        return response.data[0]
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=500, detail="Không thể đọc thiết lập khôi phục.")


@router.post("/change-recovery-email")
async def change_recovery_email(payload: ChangeRecoveryEmailRequest, authorization: str | None = Header(default=None)):
    """
    Cập nhật Email khôi phục (vượt RLS an toàn phía Server bằng service_role):
    - Nếu két đã có Email cũ -> bắt buộc xác thực mã OTP gửi về Email cũ trước khi ghi đè.
    - Kiểm tra Email mới không trùng với két sắt khác.
    - Ghi đè recovery_email, đồng bộ encrypted_key_recovery (mã hóa bằng Email mới + PIN) và tiêu hủy OTP.
    """
    try:
        clean_wallet = payload.wallet_address.strip()
        clean_new_email = payload.new_email.strip().lower()

        if not clean_wallet:
            raise HTTPException(status_code=400, detail="Thiếu địa chỉ ví của két sắt.")
        require_vault_session(clean_wallet, authorization)
        if "@" not in clean_new_email:
            raise HTTPException(status_code=400, detail="Địa chỉ Email mới không hợp lệ.")

        # 1. Lấy thông tin email, OTP & thiết bị hiện tại của két trên bảng passkeys
        existing_res = (
            supabase.table("passkeys")
            .select("recovery_email, trusted_devices")
            .eq("wallet_address", clean_wallet)
            .execute()
        )
        vault = existing_res.data[0] if existing_res.data else None
        current_email = (vault or {}).get("recovery_email")

        # 2. Nếu két đã có Email cũ -> bắt buộc xác thực mã OTP gửi về Email cũ
        if current_email:
            clean_otp = (payload.otp_code or "").strip()
            if not clean_otp:
                raise HTTPException(status_code=400, detail="Thiếu mã OTP xác thực email cũ.")

            otp_result = supabase.rpc("consume_email_change_otp", {
                "p_wallet": clean_wallet, "p_otp_hash": otp_digest(clean_wallet, clean_otp)
            }).execute().data
            if otp_result != "ok":
                raise HTTPException(status_code=400, detail="Mã OTP xác thực email cũ không chính xác hoặc đã hết hạn.")

        # 3. Kiểm tra Email mới có bị trùng với két sắt khác không (không phân biệt hoa/thường)
        dup_res = (
            supabase.table("passkeys")
            .select("wallet_address")
            .eq("recovery_email", clean_new_email)
            .neq("wallet_address", clean_wallet)
            .execute()
        )
        if dup_res.data:
            raise HTTPException(status_code=409, detail="Email này đã được liên kết với một két sắt khác.")

        # 4. Cập nhật Email mới, đồng bộ khóa khôi phục & tiêu hủy OTP đã dùng
        update_data = {
            "recovery_email": clean_new_email,
            "encrypted_key_recovery": payload.new_encrypted_key_recovery.strip(),
            "otp_code": None,
            "otp_code_hash": None,
            "otp_request_token": None,
            "otp_expires_at": None,
        }
        if payload.device_id:
            trusted_devices = (vault or {}).get("trusted_devices") or []
            if isinstance(trusted_devices, str):
                trusted_devices = json.loads(trusted_devices)
            if payload.device_id not in trusted_devices:
                trusted_devices.append(payload.device_id)
            update_data["active_device_id"] = payload.device_id
            update_data["trusted_devices"] = trusted_devices

        if vault:
            supabase.table("passkeys").update(update_data).eq("wallet_address", clean_wallet).execute()
        else:
            supabase.table("passkeys").insert({"wallet_address": clean_wallet, **update_data}).execute()

        return {"status": "success", "recovery_email": clean_new_email}
    except HTTPException as he:
        raise he
    except Exception as e:
        logger.exception("Recovery email update failed")
        raise HTTPException(status_code=500, detail="Không thể cập nhật email khôi phục.")


@router.post("/auth/request-email-change-otp")
async def request_email_change_otp(wallet_address: str, request: Request, authorization: str | None = Header(default=None)):
    enforce_ip_rate_limit(request, "email-change-otp", 5, 900)
    wallet = wallet_address.strip()
    require_vault_session(wallet, authorization)
    rows = supabase.table("passkeys").select("recovery_email").eq("wallet_address", wallet).limit(1).execute().data or []
    if not rows or not rows[0].get("recovery_email"):
        raise HTTPException(status_code=404, detail="Két chưa có email khôi phục.")
    code = f"{secrets.randbelow(1000000):06d}"
    digest = otp_digest(wallet, code)
    result = supabase.rpc("issue_email_change_otp", {"p_wallet": wallet, "p_otp_hash": digest}).execute().data
    if result != "ok":
        raise HTTPException(status_code=429, detail="Chờ 60 giây hoặc thử lại sau khi hết giới hạn gửi OTP.")
    email = rows[0]["recovery_email"]
    sent = send_email_notification(email, "🔒 Xác nhận đổi email Hush", f"<p>Mã OTP xác nhận đổi email của bạn là: <b>{code}</b>. Có hiệu lực trong 5 phút.</p>")
    if not sent:
        supabase.table("passkeys").update({"otp_code_hash": None, "otp_expires_at": None}).eq(
            "wallet_address", wallet
        ).eq("otp_code_hash", digest).execute()
        raise HTTPException(status_code=502, detail="Không gửi được email OTP. Kiểm tra cấu hình mail backend.")
    return {"status": "ok", "recovery_email": email}


# ==========================================
# 5. QUẢN LÝ KHO LƯU TRỮ SUPABASE (PRESIGNED URL + AES-256-GCM)
# ==========================================

@router.get("/upload/presigned-url")
async def create_presigned_upload_url(wallet_address: str, authorization: str | None = Header(default=None)):
    require_vault_session(wallet_address, authorization)
    """Cấp Presigned Upload URL đầy đủ để Frontend đẩy thẳng Encrypted Blob lên Supabase Storage."""
    try:
        filename = f"{wallet_address}/{uuid.uuid4()}.enc"
        signed_res = supabase.storage.from_("vault_images").create_signed_upload_url(filename)
        upload_url = signed_res.get("signed_url") or signed_res.get("signedURL") or ""

        # Nếu supabase-py trả về đường dẫn tương đối -> ghép thêm SUPABASE_URL/storage/v1
        if upload_url and not upload_url.startswith("http"):
            base_url = os.getenv("SUPABASE_URL", "").rstrip("/")
            if not upload_url.startswith("/storage/v1"):
                upload_url = f"{base_url}/storage/v1{upload_url}"
            else:
                upload_url = f"{base_url}{upload_url}"

        return {
            "filename": filename,
            "signed_url": upload_url,
            "token": signed_res.get("token")
        }
    except Exception as e:
        logger.exception("Failed to create signed upload URL")
        raise HTTPException(status_code=500, detail="Không thể chuẩn bị tải tệp lên.") from e


@router.post("/upload/metadata")
async def save_upload_metadata(req: UploadMetadataRequest, authorization: str | None = Header(default=None)):
    require_vault_session(req.wallet_address, authorization)
    if not req.filename.startswith(req.wallet_address + "/"):
        raise HTTPException(status_code=403, detail="Tệp không thuộc két này.")
    """Lưu thông số giải mã AES-256-GCM (IV, AuthTag, SHA-256) vào bảng photos trên Supabase."""
    try:
        supabase.table("photos").insert({
            "filename": req.filename,
            "wallet_address": req.wallet_address,
            "is_private": req.is_private,
            "thumbnail": req.thumbnail,
            "iv": req.iv,
            "auth_tag": req.auth_tag,
            "sha256_hash": req.sha256_hash
        }).execute()
        return {"status": "success", "filename": req.filename}
    except Exception as e:
        logger.exception("Failed to save upload metadata")
        raise HTTPException(status_code=500, detail="Không thể lưu thông tin tệp.") from e


@router.get("/download/{filename:path}")
async def download_encrypted_file(filename: str, authorization: str | None = Header(default=None)):
    wallet = filename.split("/", 1)[0]
    require_vault_session(wallet, authorization)
    """Tải Encrypted Blob trực tiếp từ bucket vault_images của Supabase Storage."""
    try:
        file_bytes = supabase.storage.from_("vault_images").download(filename)
        return Response(content=file_bytes, media_type="application/octet-stream")
    except Exception as e:
        logger.exception("Failed to download encrypted vault object")
        raise HTTPException(status_code=404, detail="Không tìm thấy tệp trong két.") from e


@router.get("/photos")
async def get_all_photos(wallet_address: str, authorization: str | None = Header(default=None)):
    require_vault_session(wallet_address, authorization)
    try:
        response = supabase.table("photos").select(
            "filename, is_private, thumbnail, iv, auth_tag, sha256_hash"
        ).eq("wallet_address", wallet_address).execute()
        return {"photos": response.data}
    except Exception as e:
        logger.exception("Failed to list vault photos")
        raise HTTPException(status_code=500, detail="Không thể tải danh sách tệp.") from e


@router.delete("/delete/{filename:path}")
async def delete_photo(filename: str, authorization: str | None = Header(default=None)):
    wallet = filename.split("/", 1)[0]
    require_vault_session(wallet, authorization)
    try:

        supabase.storage.from_("vault_images").remove([filename])
        supabase.table("photos").delete().eq("filename", filename).eq("wallet_address", wallet).execute()
        return {"status": "success", "message": "Đã tiêu hủy"}
    except HTTPException as he:
        raise he
    except Exception as e:
        logger.exception("Failed to delete vault photo")
        raise HTTPException(status_code=500, detail="Không thể xóa tệp.") from e
