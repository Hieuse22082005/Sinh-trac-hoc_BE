import numpy as np
import cv2


def detect_and_crop_face(img_bgr: np.ndarray) -> np.ndarray:
    """
    Định vị khuôn mặt bằng không gian màu YCbCr + lọc tỷ lệ khung mặt hợp lý
    để tránh bị cổ, cánh tay hoặc vùng nền kéo giãn lệch tâm.
    """
    if img_bgr is None or img_bgr.size == 0:
        return np.zeros((112, 112, 3), dtype=np.uint8)

    h, w, _ = img_bgr.shape
    if max(h, w) > 480:
        scale = 480.0 / max(h, w)
        img_bgr = cv2.resize(img_bgr, (int(w * scale), int(h * scale)), interpolation=cv2.INTER_AREA)
        h, w, _ = img_bgr.shape

    ry1, ry2 = int(h * 0.08), int(h * 0.85)
    rx1, rx2 = int(w * 0.18), int(w * 0.82)
    roi = img_bgr[ry1:ry2, rx1:rx2]

    B = roi[:, :, 0].astype(np.float32)
    G = roi[:, :, 1].astype(np.float32)
    R = roi[:, :, 2].astype(np.float32)

    cr = 128.0 + 0.5 * R - 0.418688 * G - 0.081312 * B
    cb = 128.0 - 0.168736 * R - 0.331264 * G + 0.5 * B
    skin_mask = ((cr >= 133.0) & (cr <= 173.0) & (cb >= 77.0) & (cb <= 127.0)).astype(np.uint8)

    kernel = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (5, 5))
    skin_mask = cv2.morphologyEx(skin_mask, cv2.MORPH_OPEN, kernel)
    num_labels, _, stats, _ = cv2.connectedComponentsWithStats(skin_mask)

    best_box = None
    best_score = -1.0
    frame_cx = w * 0.5

    for i in range(1, num_labels):
        bx, by, bw, bh, area = stats[i]
        if bw < 35 or bh < 40 or area < 900:
            continue
        aspect = bh / float(bw + 1e-6)
        # Khuôn mặt thường có tỷ lệ cao/rộng trong khoảng 0.85 - 1.85
        if not (0.85 <= aspect <= 1.85):
            continue

        abs_x1 = rx1 + bx
        abs_y1 = ry1 + by
        abs_x2 = abs_x1 + bw
        abs_y2 = abs_y1 + bh
        box_cx = 0.5 * (abs_x1 + abs_x2)

        center_penalty = abs(box_cx - frame_cx) / float(w)
        score = float(area) * max(0.2, 1.0 - center_penalty)
        if score > best_score:
            best_score = score
            best_box = (abs_x1, abs_y1, abs_x2, abs_y2)

    if best_box is not None:
        x1, y1, x2, y2 = best_box
        fw = x2 - x1
        y2 = min(h, max(y2, y1 + int(fw * 1.25)))
        pad_w = int(fw * 0.10)
        pad_h = int((y2 - y1) * 0.10)
        cx1, cy1 = max(0, x1 - pad_w), max(0, y1 - pad_h)
        cx2, cy2 = min(w, x2 + pad_w), min(h, y2 + pad_h)
        return img_bgr[cy1:cy2, cx1:cx2]

    return img_bgr[int(h * 0.18):int(h * 0.82), int(w * 0.22):int(w * 0.78)]


def adaptive_gamma_and_hist_eq(img_bgr: np.ndarray, gamma_target: float = 1.2) -> np.ndarray:
    """
    Cân bằng độ sáng nhẹ trên kênh Y (YCrCb) để giữ cấu trúc tương phản
    của khuôn mặt ổn định giữa các điều kiện sáng.
    """
    ycrcb = cv2.cvtColor(img_bgr, cv2.COLOR_BGR2YCrCb)
    y_channel = ycrcb[:, :, 0].astype(np.float32) / 255.0

    mean_luminance = float(np.mean(y_channel)) + 1e-6
    dynamic_gamma = float(np.clip(np.log(0.5) / np.log(mean_luminance), 0.65, 1.8)) * (gamma_target / 1.2)
    y_gamma = np.power(y_channel, dynamic_gamma)

    y_uint8 = np.clip(y_gamma * 255.0, 0, 255).astype(np.uint8)
    hist, _ = np.histogram(y_uint8.flatten(), bins=256, range=[0, 256])
    cdf = hist.cumsum()
    cdf_masked = np.ma.masked_equal(cdf, 0)
    cdf_normalized = (cdf_masked - cdf_masked.min()) * 255 / (cdf_masked.max() - cdf_masked.min() + 1e-6)
    cdf_final = np.ma.filled(cdf_normalized, 0).astype(np.uint8)

    y_eq = cdf_final[y_uint8]
    # Ưu tiên giữ 75% ảnh gamma tự nhiên, 25% cân bằng histogram để tránh cháy/bệt sắc tố
    ycrcb[:, :, 0] = (0.75 * y_uint8 + 0.25 * y_eq).astype(np.uint8)
    return cv2.cvtColor(ycrcb, cv2.COLOR_YCrCb2BGR)


def estimate_5_landmarks_from_crop(crop_bgr: np.ndarray) -> np.ndarray:
    """
    Ước lượng 5 mốc giải phẫu cơ bản (mắt trái, mắt phải, đầu mũi, mép trái, mép phải)
    trên vùng khuôn mặt đã cắt để chuẩn hóa vị trí/tỷ lệ bằng SVD.
    """
    ch, cw, _ = crop_bgr.shape
    gray = cv2.cvtColor(crop_bgr, cv2.COLOR_BGR2GRAY)
    blur = cv2.GaussianBlur(gray, (5, 5), 0)

    ey1, ey2 = max(1, int(ch * 0.25)), max(2, int(ch * 0.46))
    lx1, lx2 = max(1, int(cw * 0.16)), max(2, int(cw * 0.45))
    rx1, rx2 = max(1, int(cw * 0.55)), max(2, int(cw * 0.84))

    _, _, min_l, _ = cv2.minMaxLoc(blur[ey1:ey2, lx1:lx2])
    _, _, min_r, _ = cv2.minMaxLoc(blur[ey1:ey2, rx1:rx2])

    left_eye = [float(lx1 + min_l[0]), float(ey1 + min_l[1])]
    right_eye = [float(rx1 + min_r[0]), float(ey1 + min_r[1])]

    ny1, ny2 = max(1, int(ch * 0.45)), max(2, int(ch * 0.68))
    nx1, nx2 = max(1, int(cw * 0.35)), max(2, int(cw * 0.65))
    _, _, _, max_n = cv2.minMaxLoc(blur[ny1:ny2, nx1:nx2])
    nose = [float(nx1 + max_n[0]), float(ny1 + max_n[1])]

    mouth_y = float(ch * 0.76)
    left_mouth = [float(cw * 0.34), mouth_y]
    right_mouth = [float(cw * 0.66), mouth_y]

    return np.array([left_eye, right_eye, nose, left_mouth, right_mouth], dtype=np.float32)


def svd_similarity_transform(src_pts: np.ndarray, dst_pts: np.ndarray) -> np.ndarray:
    """
    Giải bài toán căn chỉnh hình học khuôn mặt bằng SVD (Umeyama).
    """
    num, dim = src_pts.shape
    src_mean = src_pts.mean(axis=0)
    dst_mean = dst_pts.mean(axis=0)

    src_demean = src_pts - src_mean
    dst_demean = dst_pts - dst_mean

    A = (dst_demean.T @ src_demean) / num
    d = np.ones((dim,), dtype=np.float64)
    if np.linalg.det(A) < 0:
        d[dim - 1] = -1

    U, S, Vt = np.linalg.svd(A)
    R = U @ np.diag(d) @ Vt

    var_src = np.var(src_demean, axis=0).sum()
    scale = 1.0 / (var_src + 1e-8) * (S @ d)
    t = dst_mean - scale * (R @ src_mean)

    M = np.zeros((2, 3), dtype=np.float32)
    M[:2, :2] = scale * R
    M[:, 2] = t
    return M


def preprocess_face(img_bgr: np.ndarray, landmarks: np.ndarray = None, gamma_target: float = 1.2) -> np.ndarray:
    """Pipeline tiền xử lý: Cắt mặt -> Cân bằng sáng -> Căn chỉnh SVD -> Chuẩn hóa Tensor (3, 112, 112)."""
    cropped = detect_and_crop_face(img_bgr)
    lit_img = adaptive_gamma_and_hist_eq(cropped, gamma_target=gamma_target)

    ref_landmarks = np.array([
        [38.2946, 51.6963],
        [73.5318, 51.5014],
        [56.0252, 71.7366],
        [41.5493, 92.3655],
        [70.7299, 92.2041]
    ], dtype=np.float32)

    pts = landmarks if (landmarks is not None and len(landmarks) == 5) else estimate_5_landmarks_from_crop(lit_img)
    M = svd_similarity_transform(np.array(pts, dtype=np.float32), ref_landmarks)
    aligned = cv2.warpAffine(lit_img, M, (112, 112), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_REPLICATE)

    rgb = cv2.cvtColor(aligned, cv2.COLOR_BGR2RGB).astype(np.float32)
    norm_img = (rgb - 127.5) / 128.0
    return np.transpose(norm_img, (2, 0, 1))