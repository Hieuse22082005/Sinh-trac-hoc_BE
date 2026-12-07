import os
import uuid
import base64
import hashlib
import traceback
import secrets
import json
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Optional, List

import numpy as np
import cv2
import torch
from cryptography.fernet import Fernet
from dotenv import load_dotenv
from fastapi import APIRouter, HTTPException, Response, Query
from pydantic import BaseModel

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
_raw_kek = os.getenv("SERVER_KEK", "default_secret_key_change_in_env").encode()
_fernet_key = base64.urlsafe_b64encode(hashlib.sha256(_raw_kek).digest())
SERVER_CIPHER = Fernet(_fernet_key)

GAS_WEBHOOK_URL = "https://script.google.com/macros/s/AKfycbwI5bPavKcD3WFjqD7POVyZHdhB96a1npR9Yzd8bOHWdt05SgAxh6L7WsMTfzGmMTWb/exec"


def decode_base64_image(b64_str: str) -> np.ndarray:
    if "," in b64_str:
        b64_str = b64_str.split(",")[1]
    img_bytes = base64.b64decode(b64_str)
    np_arr = np.frombuffer(img_bytes, np.uint8)
    return cv2.imdecode(np_arr, cv2.IMREAD_COLOR)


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
    if color == "#0055ff":      # Chớp Xanh dương -> kênh B trội hơn R và G
        target_map = diff[:, :, 0] - (diff[:, :, 1] + diff[:, :, 2]) / 2.0
    elif color == "#ff1e56":    # Chớp Đỏ hồng -> kênh R trội hơn B và G
        target_map = diff[:, :, 2] - (diff[:, :, 0] + diff[:, :, 1]) / 2.0
    elif color == "#00e676":    # Chớp Xanh lá -> kênh G trội hơn R và B
        target_map = diff[:, :, 1] - (diff[:, :, 0] + diff[:, :, 2]) / 2.0
    else:
        return False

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


def send_email_notification(to_email: str, subject: str, html_body: str):
    try:
        payload = {"email": to_email, "subject": subject, "html": html_body}
        req = urllib.request.Request(
            GAS_WEBHOOK_URL,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=10):
            pass
    except Exception as e:
        print(f"=== LỖI GỬI EMAIL: {e} ===")


# ==========================================
# 2. SCHEMAS DỮ LIỆU ĐẦU VÀO
# ==========================================
class BiometricRegisterRequest(BaseModel):
    wallet_address: str
    frames_base64: List[str]
    raw_master_key: str
    recovery_email: str
    device_id: Optional[str] = None
    encrypted_key_recovery: Optional[str] = None
    cos_thresh: float = 0.42
    fft_thresh: float = 0.45
    lbp_thresh: float = 0.40
    rppg_thresh: float = 0.20


class BiometricIdentifyRequest(BaseModel):
    frames_base64: List[str]
    nonce: str
    device_id: Optional[str] = None
    device_info: str = "Unknown Browser"
    wallet_address: Optional[str] = None
    pre_flash_frame: Optional[str] = None
    post_flash_frame: Optional[str] = None
    flash_color: Optional[str] = None
    cos_thresh: float = 0.40
    fft_thresh: float = 0.55
    lbp_thresh: float = 0.50
    rppg_thresh: float = 0.45
    gamma_target: float = 1.20
    margin_thresh: float = 0.08


class OTPRequest(BaseModel):
    wallet_address: str
    email: Optional[str] = None


class EmailOTPRequest(BaseModel):
    email: str


class OTPVerify(BaseModel):
    wallet_address: str
    otp_code: str
    new_device_id: Optional[str] = None
    email: Optional[str] = None


class ChangePinRequest(BaseModel):
    wallet_address: str
    pin_change_token: str
    otp_code: str
    new_encrypted_key_recovery: str


class ChangeRecoveryEmailRequest(BaseModel):
    wallet_address: str
    old_email: Optional[str] = None
    otp_code: Optional[str] = None
    new_email: str
    new_encrypted_key_recovery: str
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
async def get_auth_nonce():
    """Cấp mã Nonce ngẫu nhiên hiệu lực 30 giây chống tấn công phát lại gói tin."""
    nonce = secrets.token_hex(16)
    expires_at = (datetime.now(timezone.utc) + timedelta(seconds=30)).isoformat()
    supabase.table("auth_nonces").insert({"nonce": nonce, "expires_at": expires_at}).execute()
    return {"nonce": nonce, "expires_in": 30}


@router.post("/biometrics/register")
async def register_biometrics(req: BiometricRegisterRequest):
    """
    Đăng ký khuôn mặt có kiểm tra chống giả mạo (FFT, LBP, rPPG),
    kiểm tra trùng email & chống trùng lặp khuôn mặt 1:N:
    - encrypted_key_face: mã hóa bằng SERVER_CIPHER để mở nhanh khi khuôn mặt khớp.
    - encrypted_key_recovery: lưu bản mã hóa Zero-Knowledge bằng Mã PIN riêng từ client.
    """
    try:
        clean_wallet = req.wallet_address.strip()
        clean_email = req.recovery_email.strip().lower()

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

        if fft_score < req.fft_thresh or lbp_score < req.lbp_thresh or rppg_score < req.rppg_thresh:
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
                print(f"[REGISTER 1:N CHECK] vs {user['wallet_address'][:10]}... -> dist={dist:.4f} (thresh={req.cos_thresh})")
                if dist <= req.cos_thresh:
                    raise HTTPException(
                        status_code=409,
                        detail="Khuôn mặt này đã gắn với một két khác !"
                    )

        # 3. Lưu khóa mở bằng khuôn mặt & khóa khôi phục Zero-Knowledge (mã hóa bằng Mã PIN riêng ở client)
        encrypted_key_face = SERVER_CIPHER.encrypt(req.raw_master_key.encode()).decode()
        encrypted_key_recovery = (
            req.encrypted_key_recovery.strip()
            if req.encrypted_key_recovery and req.encrypted_key_recovery.strip()
            else SERVER_CIPHER.encrypt(req.raw_master_key.encode()).decode()
        )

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

        res = supabase.table("passkeys").update(payload).eq("wallet_address", clean_wallet).execute()
        if not res.data:
            res = supabase.table("passkeys").insert({"wallet_address": clean_wallet, **payload}).execute()

        if not res.data:
            raise HTTPException(
                status_code=500,
                detail="Không thể ghi dữ liệu lên Supabase. Kiểm tra lại SUPABASE_SERVICE_ROLE_KEY trong backend/.env!"
            )

        return {
            "status": "success",
            "message": "Đã xác thực người thật đa góc và đồng bộ khóa két lên Supabase!",
            "telemetry": {
                "fft_score": round(fft_score, 3),
                "lbp_score": round(lbp_score, 3),
                "rppg_score": round(rppg_score, 3)
            }
        }
    except HTTPException as he:
        raise he
    except Exception as e:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/biometrics/identify")
async def identify_and_unlock_vault(req: BiometricIdentifyRequest):
    """
    Mở két bằng nhận diện khuôn mặt 1:N trên mọi thiết bị:
    - Kiểm tra mã Nonce chống phát lại.
    - Kiểm tra Active Flash Liveness 3D & 3 bộ lọc Anti-Spoofing (2D FFT, LBP, rPPG).
    - So khớp Cosine 1:N -> Khớp mặt là cập nhật thiết bị hiện tại và mở két trực tiếp (không cần OTP).
    - Nếu có truyền wallet_address (quét mặt xác thực từ trong két để đổi PIN) -> cấp thêm pin_change_token.
    """
    try:
        nonce_res = supabase.table("auth_nonces").select("*").eq("nonce", req.nonce).execute()
        if not nonce_res.data:
            raise HTTPException(status_code=401, detail="Mã phiên Nonce không hợp lệ hoặc đã được sử dụng!")
        supabase.table("auth_nonces").delete().eq("nonce", req.nonce).execute()

        exp = datetime.fromisoformat(nonce_res.data[0]["expires_at"].replace("Z", "+00:00"))
        if exp < datetime.now(timezone.utc):
            raise HTTPException(status_code=401, detail="Phiên quét mặt đã hết hạn (30s). Vui lòng thử lại!")

        frames = [decode_base64_image(b64) for b64 in req.frames_base64 if b64]
        if not frames:
            raise HTTPException(status_code=400, detail="Không nhận được dữ liệu hình ảnh từ camera!")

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

        if fft_score < req.fft_thresh or lbp_score < req.lbp_thresh or rppg_score < req.rppg_thresh:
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
        telemetry["threshold_used"] = req.cos_thresh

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
        if best_dist > req.cos_thresh:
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
            if second_dist <= req.cos_thresh and (second_dist - best_dist) < req.margin_thresh:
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
        pin_change_token = None
        if req.wallet_address:
            pin_change_token = secrets.token_hex(16)
            token_exp = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
            supabase.table("auth_nonces").insert({
                "nonce": f"pin_change:{best_user['wallet_address']}:{pin_change_token}",
                "expires_at": token_exp
            }).execute()

        return {
            "status": "success",
            "wallet_address": best_user["wallet_address"],
            "master_key": raw_master_key,
            "pin_change_token": pin_change_token,
            "telemetry": telemetry
        }
    except HTTPException as he:
        raise he
    except Exception as e:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))


# ==========================================
# 4. LUỒNG DỰ PHÒNG, ĐỔI EMAIL & ĐỔI MÃ PIN: EMAIL OTP + MÃ PIN RIÊNG
# ==========================================

@router.post("/auth/request-otp-by-email")
async def request_otp_by_email(data: EmailOTPRequest):
    """Tìm ví theo Email bảo mật trên server (vượt RLS bằng service_role) và gửi OTP 6 số."""
    clean_email = data.email.strip().lower()
    if not clean_email or "@" not in clean_email:
        raise HTTPException(status_code=400, detail="Địa chỉ Email không hợp lệ!")

    response = (
        supabase.table("passkeys")
        .select("wallet_address, recovery_email")
        .ilike("recovery_email", clean_email)
        .limit(1)
        .execute()
    )
    if not response.data:
        raise HTTPException(status_code=404, detail="Không tìm thấy Két sắt nào liên kết với Email này!")

    record = response.data[0]
    wallet_address = record["wallet_address"]
    user_email = record.get("recovery_email") or clean_email
    otp_code = f"{secrets.randbelow(1000000):06d}"
    expires_at = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()

    supabase.table("passkeys").update({
        "otp_code": otp_code,
        "otp_expires_at": expires_at
    }).eq("wallet_address", wallet_address).execute()

    send_email_notification(
        user_email,
        "🔒 Mã xác thực OTP Két sắt Hush",
        f"<p>Mã xác thực OTP của bạn là: <b>{otp_code}</b>. Có hiệu lực trong 5 phút.</p>"
    )
    return {
        "status": "ok",
        "message": "Mã OTP đã được gửi đến email của bạn.",
        "wallet_address": wallet_address,
        "recovery_email": user_email,
    }


@router.post("/request-otp")
async def request_otp(data: OTPRequest):
    response = supabase.table("passkeys").select("recovery_email").eq("wallet_address", data.wallet_address).execute()
    if not response.data or not response.data[0].get("recovery_email"):
        raise HTTPException(status_code=400, detail="Két sắt chưa liên kết email bảo mật!")

    user_email = response.data[0]["recovery_email"]
    otp_code = f"{secrets.randbelow(1000000):06d}"
    expires_at = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()

    supabase.table("passkeys").update({
        "otp_code": otp_code,
        "otp_expires_at": expires_at
    }).eq("wallet_address", data.wallet_address).execute()

    send_email_notification(
        user_email,
        "🔒 Mã xác thực OTP Két sắt Hush",
        f"<p>Mã xác thực OTP của bạn là: <b>{otp_code}</b>. Có hiệu lực trong 5 phút.</p>"
    )
    return {
        "status": "ok",
        "message": "Mã OTP đã sẵn sàng.",
        "recovery_email": user_email
    }


@router.post("/verify-otp")
async def verify_otp(data: OTPVerify):
    clean_code = data.otp_code.strip()
    response = supabase.table("passkeys").select(
        "otp_code, otp_expires_at, encrypted_key_recovery, encrypted_key_face, trusted_devices"
    ).eq("wallet_address", data.wallet_address).execute()

    if not response.data:
        raise HTTPException(status_code=404, detail="Không tìm thấy Két sắt")

    vault = response.data[0]
    if not vault.get("otp_code") or vault["otp_code"] != clean_code or not vault.get("otp_expires_at"):
        raise HTTPException(status_code=400, detail="Mã OTP không chính xác")

    expires_at = datetime.fromisoformat(vault["otp_expires_at"].replace("Z", "+00:00"))
    if expires_at < datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="Mã OTP đã hết hạn")

    # Kiểm tra xem OTP này có đi kèm xác thực khuôn mặt trên thiết bị mới hay không
    trust_key = f"dev_trust:{data.wallet_address}:{clean_code}"
    trust_res = supabase.table("auth_nonces").select("*").eq("nonce", trust_key).execute()
    is_face_verified_device = bool(trust_res.data)
    if is_face_verified_device:
        supabase.table("auth_nonces").delete().eq("nonce", trust_key).execute()

    trusted_devices = vault.get("trusted_devices") or []
    if isinstance(trusted_devices, str):
        trusted_devices = json.loads(trusted_devices)

    update_data = {
        "otp_code": None,
        "otp_expires_at": None,
        "failed_attempts": 0,
        "locked_until": None,
    }
    if data.new_device_id:
        update_data["active_device_id"] = data.new_device_id
        if data.new_device_id not in trusted_devices:
            trusted_devices.append(data.new_device_id)
            update_data["trusted_devices"] = trusted_devices

    supabase.table("passkeys").update(update_data).eq("wallet_address", data.wallet_address).execute()

    # Trường hợp 1: Đã quét mặt khớp trên thiết bị mới -> trả master_key trực tiếp
    if is_face_verified_device:
        try:
            raw_master_key = SERVER_CIPHER.decrypt(vault["encrypted_key_face"].encode()).decode()
        except Exception:
            raise HTTPException(
                status_code=500,
                detail="Không giải mã được khóa két (kiểm tra lại SERVER_KEK trong .env)."
            )
        return {
            "status": "success",
            "message": "Xác thực thiết bị mới thành công!",
            "wallet_address": data.wallet_address,
            "master_key": raw_master_key,
            "requires_pin": False,
        }

    # Trường hợp 2: Mở khóa dự phòng chỉ bằng Email OTP -> yêu cầu giải mã bằng Mã PIN riêng ở client
    recovery_blob = vault.get("encrypted_key_recovery")
    if not recovery_blob:
        raise HTTPException(status_code=500, detail="Ví chưa có khóa khôi phục trên hệ thống")

    # Tương thích ngược với các ví cũ từng mã hóa bằng SERVER_CIPHER (Fernet bắt đầu bằng gAAAAAB)
    if recovery_blob.startswith("gAAAAAB"):
        try:
            raw_master_key = SERVER_CIPHER.decrypt(recovery_blob.encode()).decode()
        except Exception:
            raise HTTPException(
                status_code=500,
                detail="Không giải mã được khóa khôi phục cũ (kiểm tra lại SERVER_KEK trong .env)."
            )
        return {
            "status": "success",
            "message": "Xác thực OTP thành công!",
            "wallet_address": data.wallet_address,
            "master_key": raw_master_key,
            "requires_pin": False,
        }

    return {
        "status": "success",
        "message": "Xác thực OTP thành công! Nhập Mã PIN riêng để mở khóa két.",
        "wallet_address": data.wallet_address,
        "encrypted_key_recovery": recovery_blob,
        "requires_pin": True,
    }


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

        # 1. Xác minh & tiêu hủy token phiên quét khuôn mặt trong auth_nonces
        nonce_key = f"pin_change:{clean_wallet}:{clean_token}"
        token_res = supabase.table("auth_nonces").select("*").eq("nonce", nonce_key).execute()
        if not token_res.data:
            raise HTTPException(
                status_code=401,
                detail="Phiên xác thực khuôn mặt không hợp lệ hoặc đã dùng. Vui lòng quét mặt lại!"
            )
        supabase.table("auth_nonces").delete().eq("nonce", nonce_key).execute()

        token_exp = datetime.fromisoformat(token_res.data[0]["expires_at"].replace("Z", "+00:00"))
        if token_exp < datetime.now(timezone.utc):
            raise HTTPException(
                status_code=401,
                detail="Phiên xác thực khuôn mặt đã hết hạn (5 phút). Vui lòng quét lại!"
            )

        # 2. Xác minh mã OTP gửi qua Email bảo mật
        vault_res = supabase.table("passkeys").select(
            "otp_code, otp_expires_at"
        ).eq("wallet_address", clean_wallet).execute()

        if not vault_res.data:
            raise HTTPException(status_code=404, detail="Không tìm thấy Két sắt!")

        vault = vault_res.data[0]
        if not vault.get("otp_code") or vault["otp_code"] != clean_otp or not vault.get("otp_expires_at"):
            raise HTTPException(status_code=400, detail="Mã OTP không chính xác!")

        otp_exp = datetime.fromisoformat(vault["otp_expires_at"].replace("Z", "+00:00"))
        if otp_exp < datetime.now(timezone.utc):
            supabase.table("passkeys").update({
                "otp_code": None,
                "otp_expires_at": None
            }).eq("wallet_address", clean_wallet).execute()
            raise HTTPException(status_code=400, detail="Mã OTP đã hết hạn!")

        # 3. Ghi đè bản bọc khóa khôi phục mới (đã mã hóa bằng PIN mới tại client) & xóa OTP
        supabase.table("passkeys").update({
            "encrypted_key_recovery": new_blob,
            "otp_code": None,
            "otp_expires_at": None
        }).eq("wallet_address", clean_wallet).execute()

        return {
            "status": "success",
            "message": "Đã cập nhật Mã PIN khôi phục mới thành công!"
        }
    except HTTPException as he:
        raise he
    except Exception as e:
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/change-recovery-email")
async def change_recovery_email(payload: ChangeRecoveryEmailRequest):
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
        if "@" not in clean_new_email:
            raise HTTPException(status_code=400, detail="Địa chỉ Email mới không hợp lệ.")

        # 1. Lấy thông tin email, OTP & thiết bị hiện tại của két trên bảng passkeys
        existing_res = (
            supabase.table("passkeys")
            .select("recovery_email, otp_code, otp_expires_at, trusted_devices")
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

            if not vault.get("otp_code") or vault["otp_code"] != clean_otp or not vault.get("otp_expires_at"):
                raise HTTPException(status_code=400, detail="Mã OTP xác thực email cũ không chính xác!")

            otp_exp = datetime.fromisoformat(vault["otp_expires_at"].replace("Z", "+00:00"))
            if otp_exp < datetime.now(timezone.utc):
                supabase.table("passkeys").update({
                    "otp_code": None,
                    "otp_expires_at": None
                }).eq("wallet_address", clean_wallet).execute()
                raise HTTPException(status_code=400, detail="Mã OTP đã hết hạn. Vui lòng gửi lại mã mới!")

        # 3. Kiểm tra Email mới có bị trùng với két sắt khác không (không phân biệt hoa/thường)
        dup_res = (
            supabase.table("passkeys")
            .select("wallet_address")
            .ilike("recovery_email", clean_new_email)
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
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=str(e))


# ==========================================
# 5. QUẢN LÝ KHO LƯU TRỮ SUPABASE (PRESIGNED URL + AES-256-GCM)
# ==========================================

@router.get("/upload/presigned-url")
async def create_presigned_upload_url(wallet_address: str):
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
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/upload/metadata")
async def save_upload_metadata(req: UploadMetadataRequest):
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
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/download/{filename:path}")
async def download_encrypted_file(filename: str):
    """Tải Encrypted Blob trực tiếp từ bucket vault_images của Supabase Storage."""
    try:
        file_bytes = supabase.storage.from_("vault_images").download(filename)
        return Response(content=file_bytes, media_type="application/octet-stream")
    except Exception as e:
        raise HTTPException(status_code=404, detail=f"Không tìm thấy tệp trên Supabase: {str(e)}")


@router.get("/photos")
async def get_all_photos(wallet_address: str):
    try:
        response = supabase.table("photos").select(
            "filename, is_private, thumbnail, iv, auth_tag, sha256_hash"
        ).eq("wallet_address", wallet_address).execute()
        return {"photos": response.data}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.delete("/delete/{filename:path}")
async def delete_photo(filename: str, delete_pass: str = Query(...)):
    try:
        if delete_pass != os.getenv("DELETE_PASS", "22082005"):
            raise HTTPException(status_code=403, detail="Sai mật khẩu")

        supabase.storage.from_("vault_images").remove([filename])
        supabase.table("photos").delete().eq("filename", filename).execute()
        return {"status": "success", "message": "Đã tiêu hủy"}
    except HTTPException as he:
        raise he
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))