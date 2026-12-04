import time
import base64
import cv2
import numpy as np
import httpx

from core_ai.anti_spoofing import compute_fft_moire_score, compute_lbp_texture_score

BASE_URL = "http://127.0.0.1:8000"
WALLET_ADDRESS = "test_wallet_hieu"


def extract_all_facial_points(frame_bgr: np.ndarray):
    """
    Tự viết thuật toán định vị khung mặt YCbCr, tìm các điểm mốc giải phẫu
    (lông mày, đồng tử mắt, sống mũi, lỗ mũi, môi, viền cằm) và các điểm
    đặc trưng cục bộ (nốt ruồi, kết cấu da) bằng NumPy & OpenCV cơ bản.
    """
    h, w, _ = frame_bgr.shape
    ry1, ry2 = int(h * 0.12), int(h * 0.88)
    rx1, rx2 = int(w * 0.22), int(w * 0.78)
    roi = frame_bgr[ry1:ry2, rx1:rx2]

    B = roi[:, :, 0].astype(np.float32)
    G = roi[:, :, 1].astype(np.float32)
    R = roi[:, :, 2].astype(np.float32)

    cr = 128.0 + 0.5 * R - 0.418688 * G - 0.081312 * B
    cb = 128.0 - 0.168736 * R - 0.331264 * G + 0.5 * B
    skin_mask = (cr >= 133.0) & (cr <= 173.0) & (cb >= 77.0) & (cb <= 127.0)

    cols = np.where(skin_mask.mean(axis=0) > 0.28)[0]
    rows = np.where(skin_mask.mean(axis=1) > 0.25)[0]

    if len(cols) < 40 or len(rows) < 40:
        return None

    x1 = rx1 + int(cols[0])
    x2 = rx1 + int(cols[-1])
    fw = x2 - x1

    # Căn chỉnh biên trên/dưới theo tỷ lệ khuôn mặt chuẩn (tránh lấy thừa tóc hoặc cổ)
    y_bottom = ry1 + int(rows[-1])
    y1 = max(0, y_bottom - int(fw * 1.28))
    y2 = min(h, y_bottom)
    fh = y2 - y1
    if fw < 50 or fh < 60:
        return None

    face_roi = frame_bgr[y1:y2, x1:x2]
    gray = cv2.cvtColor(face_roi, cv2.COLOR_BGR2GRAY)
    blur = cv2.GaussianBlur(gray, (5, 5), 0)

    # 1. Dò tâm 2 mắt (tìm điểm tối cục bộ của đồng tử trong vùng hốc mắt)
    ey1, ey2 = int(fh * 0.28), int(fh * 0.48)
    lx1, lx2 = int(fw * 0.18), int(fw * 0.44)
    rx_l, rx_r = int(fw * 0.56), int(fw * 0.82)

    _, _, min_loc_l, _ = cv2.minMaxLoc(blur[ey1:ey2, lx1:lx2])
    _, _, min_loc_r, _ = cv2.minMaxLoc(blur[ey1:ey2, rx_l:rx_r])

    left_eye = (x1 + lx1 + min_loc_l[0], y1 + ey1 + min_loc_l[1])
    right_eye = (x1 + rx_l + min_loc_r[0], y1 + ey1 + min_loc_r[1])

    eye_points = [
        left_eye,
        (left_eye[0] - int(fw * 0.06), left_eye[1]),
        (left_eye[0] + int(fw * 0.06), left_eye[1]),
        right_eye,
        (right_eye[0] - int(fw * 0.06), right_eye[1]),
        (right_eye[0] + int(fw * 0.06), right_eye[1]),
    ]

    # 2. Điểm lông mày (nằm phía trên tâm 2 mắt)
    brow_offset = int(fh * 0.09)
    brow_points = [
        (left_eye[0] - int(fw * 0.08), left_eye[1] - brow_offset + 2),
        (left_eye[0], left_eye[1] - brow_offset),
        (left_eye[0] + int(fw * 0.08), left_eye[1] - brow_offset + 2),
        (right_eye[0] - int(fw * 0.08), right_eye[1] - brow_offset + 2),
        (right_eye[0], right_eye[1] - brow_offset),
        (right_eye[0] + int(fw * 0.08), right_eye[1] - brow_offset + 2),
    ]

    # 3. Sống mũi, đầu mũi (điểm sáng phản chiếu) và 2 cánh mũi/lỗ mũi
    ny1, ny2 = int(fh * 0.48), int(fh * 0.66)
    nx1, nx2 = int(fw * 0.38), int(fw * 0.62)
    _, _, _, max_loc_nose = cv2.minMaxLoc(blur[ny1:ny2, nx1:nx2])
    nose_tip = (x1 + nx1 + max_loc_nose[0], y1 + ny1 + max_loc_nose[1])
    nose_bridge = ((left_eye[0] + right_eye[0]) // 2, (left_eye[1] + right_eye[1]) // 2 + int(fh * 0.05))
    nose_points = [
        nose_bridge,
        ((nose_bridge[0] + nose_tip[0]) // 2, (nose_bridge[1] + nose_tip[1]) // 2),
        nose_tip,
        (nose_tip[0] - int(fw * 0.07), nose_tip[1] + int(fh * 0.03)),
        (nose_tip[0] + int(fw * 0.07), nose_tip[1] + int(fh * 0.03)),
    ]

    # 4. Khóe miệng và viền môi (tìm rãnh tối ngang giữa 2 môi)
    my1, my2 = int(fh * 0.69), int(fh * 0.86)
    mx1, mx2 = int(fw * 0.30), int(fw * 0.70)
    mouth_band = blur[my1:my2, mx1:mx2]
    lip_row = int(np.argmin(mouth_band.mean(axis=1)))
    mouth_cy = y1 + my1 + lip_row
    mouth_cx = nose_tip[0]
    mw_half = int(fw * 0.14)
    mouth_points = [
        (mouth_cx - mw_half, mouth_cy),
        (mouth_cx - mw_half // 2, mouth_cy - int(fh * 0.025)),
        (mouth_cx, mouth_cy - int(fh * 0.02)),
        (mouth_cx + mw_half // 2, mouth_cy - int(fh * 0.025)),
        (mouth_cx + mw_half, mouth_cy),
        (mouth_cx, mouth_cy + int(fh * 0.035)),
    ]

    # 5. Đường viền xương hàm và cằm (Jawline contour)
    jaw_points = [
        (x1 + int(fw * 0.12), y1 + int(fh * 0.45)),
        (x1 + int(fw * 0.16), y1 + int(fh * 0.68)),
        (x1 + int(fw * 0.28), y1 + int(fh * 0.87)),
        (mouth_cx, y2 - int(fh * 0.02)),
        (x2 - int(fw * 0.28), y1 + int(fh * 0.87)),
        (x2 - int(fw * 0.16), y1 + int(fh * 0.68)),
        (x2 - int(fw * 0.12), y1 + int(fh * 0.45)),
    ]

    # 6. Các điểm đặc trưng vi mô trên bề mặt da (nốt ruồi, nếp nhăn, điểm tương phản cao)
    inner_mask = np.zeros_like(gray)
    cv2.ellipse(
        inner_mask,
        (fw // 2, int(fh * 0.54)),
        (int(fw * 0.34), int(fh * 0.38)),
        0, 0, 360, 255, -1
    )
    corners = cv2.goodFeaturesToTrack(
        gray, maxCorners=32, qualityLevel=0.02, minDistance=9, mask=inner_mask
    )
    micro_points = []
    if corners is not None:
        for pt in np.int32(corners).reshape(-1, 2):
            micro_points.append((x1 + int(pt[0]), y1 + int(pt[1])))

    return {
        "box": (x1, y1, x2, y2),
        "eyes": eye_points,
        "brows": brow_points,
        "nose": nose_points,
        "mouth": mouth_points,
        "jaw": jaw_points,
        "micro": micro_points,
    }


def draw_biometric_mesh(frame: np.ndarray, data: dict):
    """Vẽ trực quan toàn bộ điểm mốc giải phẫu và điểm đặc trưng vi mô lên khung hình."""
    x1, y1, x2, y2 = data["box"]
    cv2.rectangle(frame, (x1, y1), (x2, y2), (0, 255, 0), 2)

    # Nối đường viền hàm, lông mày, sống mũi, môi
    cv2.polylines(frame, [np.array(data["jaw"], dtype=np.int32)], False, (0, 200, 120), 1)
    cv2.polylines(frame, [np.array(data["brows"][:3], dtype=np.int32)], False, (255, 200, 0), 1)
    cv2.polylines(frame, [np.array(data["brows"][3:], dtype=np.int32)], False, (255, 200, 0), 1)
    cv2.polylines(frame, [np.array(data["nose"][:3], dtype=np.int32)], False, (0, 255, 255), 1)
    cv2.polylines(frame, [np.array(data["mouth"], dtype=np.int32)], True, (180, 105, 255), 1)

    # Chấm các điểm đặc trưng vi mô (nốt ruồi, kết cấu da) màu xanh ngọc nhỏ
    for pt in data["micro"]:
        cv2.circle(frame, pt, 2, (255, 255, 0), -1)

    # Chấm các điểm mốc giải phẫu chính
    for pt in data["eyes"]:
        cv2.circle(frame, pt, 3, (0, 0, 255), -1)
    for pt in data["nose"]:
        cv2.circle(frame, pt, 3, (0, 255, 255), -1)
    for pt in data["mouth"]:
        cv2.circle(frame, pt, 3, (180, 105, 255), -1)
    for pt in data["jaw"]:
        cv2.circle(frame, pt, 3, (0, 255, 0), -1)

    total_pts = (
        len(data["eyes"]) + len(data["brows"]) + len(data["nose"])
        + len(data["mouth"]) + len(data["jaw"]) + len(data["micro"])
    )
    cv2.putText(
        frame, f"Biometric Mesh: {total_pts} Keypoints",
        (x1, max(25, y1 - 10)), cv2.FONT_HERSHEY_SIMPLEX, 0.58, (0, 255, 0), 2
    )


def frame_to_base64(frame_bgr: np.ndarray) -> str:
    _, buffer = cv2.imencode(".jpg", frame_bgr, [int(cv2.IMWRITE_JPEG_QUALITY), 90])
    return base64.b64encode(buffer).decode("utf-8")


def capture_burst_frames(cap, count: int = 10) -> list:
    """Chụp liên tiếp 10 khung hình trong ~1.1s để bắt trọn 1 chu kỳ nhịp tim rPPG."""
    frames_b64 = []
    for _ in range(count):
        ret, frm = cap.read()
        if ret:
            frames_b64.append(frame_to_base64(frm))
        time.sleep(0.11)
    return frames_b64


def main():
    cap = cv2.VideoCapture(0)
    if not cap.isOpened():
        print("Không mở được Webcam! Kiểm tra lại quyền truy cập camera trên Windows.")
        return

    status_text = "San sang: Nhan [R] Dang ky | [SPACE] Quet mo ket | [Q] Thoat"
    status_color = (0, 255, 255)

    with httpx.Client(timeout=30.0) as client:
        while True:
            ret, frame = cap.read()
            if not ret:
                break

            display = frame.copy()
            face_data = extract_all_facial_points(display)

            fft_val = compute_fft_moire_score(frame)
            lbp_val = compute_lbp_texture_score(frame)

            if face_data is not None:
                draw_biometric_mesh(display, face_data)

            cv2.putText(
                display, f"Live Anti-Spoof | FFT: {fft_val:.2f} | LBP: {lbp_val:.2f}",
                (15, 28), cv2.FONT_HERSHEY_SIMPLEX, 0.62, (255, 220, 0), 2
            )
            cv2.putText(
                display, status_text, (15, display.shape[0] - 18),
                cv2.FONT_HERSHEY_SIMPLEX, 0.56, status_color, 2
            )

            cv2.imshow("Test Sinh Trac Hoc Core AI (Webcam Truc Tiep)", display)
            key = cv2.waitKey(1) & 0xFF

            if key == ord("q"):
                break

            elif key == ord("r"):
                print("\n[ĐANG ĐĂNG KÝ] Đang chụp 10 khung hình từ webcam...")
                frames_b64 = capture_burst_frames(cap, count=10)
                res = client.post(f"{BASE_URL}/biometrics/register", json={
                    "wallet_address": WALLET_ADDRESS,
                    "frames_base64": frames_b64,
                    "raw_master_key": "MASTER_KEY_WEBCAM_THUC_TE_2026",
                    "encrypted_key_recovery": "recovery_key_demo",
                    "cos_thresh": 0.42
                })
                data = res.json()
                print("Kết quả Đăng ký:", res.status_code, data)
                if res.status_code == 200:
                    status_text = "Dang ky thanh cong! Nhan [SPACE] de mo ket"
                    status_color = (0, 255, 0)
                else:
                    status_text = f"Loi dang ky: {data.get('detail', 'Loi')}"
                    status_color = (0, 0, 255)

            elif key == 32:
                print("\n[ĐANG QUÉT MỞ KÉT] Đang lấy Nonce & chụp chuỗi khung hình...")
                nonce = client.get(f"{BASE_URL}/biometrics/nonce").json()["nonce"]
                frames_b64 = capture_burst_frames(cap, count=10)
                res = client.post(f"{BASE_URL}/biometrics/identify", json={
                    "frames_base64": frames_b64,
                    "nonce": nonce,
                    "device_info": "Webcam Test Script",
                    "cos_thresh": 0.5,
                    "fft_thresh": 0.45,
                    "lbp_thresh": 0.40,
                    "rppg_thresh": 0.20
                })
                data = res.json()
                print("Kết quả Mở két:", res.status_code, data)
                if data.get("status") == "success":
                    dist = data["telemetry"]["cosine_distance"]
                    status_text = f"MO KET THANH CONG! d={dist} | Master Key da ve RAM"
                    status_color = (0, 255, 0)
                else:
                    status_text = f"TU CHOI: {data.get('status')} (Xem chi tiet o Terminal)"
                    status_color = (0, 0, 255)

    cap.release()
    cv2.destroyAllWindows()


if __name__ == "__main__":
    main()