import numpy as np
import cv2


def compute_fft_moire_score(img_bgr: np.ndarray) -> float:
    """
    Phân tích phổ tần số không gian 2D FFT để phát hiện vân lưới Moiré từ màn hình điện tử.
    Trả về điểm thật (Liveness Score) trong khoảng [0.0, 1.0].
    """
    gray = cv2.cvtColor(cv2.resize(img_bgr, (128, 128)), cv2.COLOR_BGR2GRAY).astype(np.float32)
    hann_1d = np.hanning(128).astype(np.float32)
    window_2d = np.outer(hann_1d, hann_1d)
    f_transform = np.fft.fft2(gray * window_2d)
    f_shift = np.fft.fftshift(f_transform)
    magnitude = np.log1p(np.abs(f_shift))

    cy, cx = 64, 64
    y, x = np.ogrid[:128, :128]
    dist = np.sqrt((x - cx) ** 2 + (y - cy) ** 2)

    mid_band = magnitude[(dist >= 8) & (dist < 32)]
    high_band = magnitude[(dist >= 35) & (dist <= 62)]

    mid_mean = float(np.mean(mid_band)) + 1e-6
    high_mean = float(np.mean(high_band))
    high_peak = float(np.percentile(high_band, 99.5))

    energy_ratio = high_mean / mid_mean
    peak_sharpness = high_peak / (high_mean + 1e-6)

    spoof_penalty = max(0.0, (energy_ratio - 0.58) * 1.8) + max(0.0, (peak_sharpness - 1.55) * 0.45)
    liveness_score = float(np.clip(1.0 - spoof_penalty, 0.0, 1.0))
    return round(liveness_score, 3)


def compute_lbp_texture_score(img_bgr: np.ndarray) -> float:
    """
    Trích xuất đặc trưng vi kết cấu bề mặt da bằng Local Binary Patterns (LBP 8 lân cận)
    viết bằng NumPy thuần để phân biệt độ nhám lỗ chân lông với bề mặt phẳng giấy in/kính màn hình.
    """
    gray = cv2.cvtColor(cv2.resize(img_bgr, (128, 128)), cv2.COLOR_BGR2GRAY)
    center = gray[1:-1, 1:-1]

    neighbors = [
        gray[:-2, :-2], gray[:-2, 1:-1], gray[:-2, 2:],
        gray[1:-1, 2:], gray[2:, 2:], gray[2:, 1:-1],
        gray[2:, :-2], gray[1:-1, :-2]
    ]

    lbp = np.zeros_like(center, dtype=np.uint8)
    for idx, neighbor in enumerate(neighbors):
        lbp |= ((neighbor >= center).astype(np.uint8) << idx)

    hist, _ = np.histogram(lbp.ravel(), bins=256, range=(0, 256))
    hist = hist.astype(np.float32) / (hist.sum() + 1e-6)

    entropy = -np.sum(hist * np.log2(hist + 1e-9))
    score = np.clip((entropy - 4.0) / 3.2, 0.0, 1.0)
    return round(float(score), 3)


def compute_rppg_pulse_score(frames_bgr: list) -> float:
    """
    Phân tích biến thiên vi sắc tố mạch máu dưới da (rPPG - kênh màu Xanh lá) qua chuỗi khung hình
    để xác nhận chủ thể sống có tuần hoàn máu thay vì ảnh tĩnh.
    """
    if len(frames_bgr) < 4:
        return 0.50

    green_means = []
    for frame in frames_bgr:
        h, w, _ = frame.shape
        roi = frame[int(h * 0.35):int(h * 0.65), int(w * 0.35):int(w * 0.65)]
        green_means.append(float(np.mean(roi[:, :, 1])))

    signal = np.array(green_means, dtype=np.float32)
    signal = signal - np.mean(signal)
    std_val = float(np.std(signal))

    if std_val < 0.05:
        return 0.10

    diff_sign_changes = np.sum(np.diff(np.sign(np.diff(signal))) != 0)
    rhythm_ratio = diff_sign_changes / max(1, len(signal) - 2)
    score = np.clip(0.35 + (std_val * 0.25) + (rhythm_ratio * 0.45), 0.0, 1.0)
    return round(float(score), 3)


compute_rppg_liveness_score = compute_rppg_pulse_score


def evaluate_liveness(frames_bgr: list, fft_thresh: float = 0.45, lbp_thresh: float = 0.40, rppg_thresh: float = 0.35):
    """Tổng hợp 3 tầng kiểm tra người thật trước khi cho phép nhận diện khuôn mặt."""
    mid_frame = frames_bgr[len(frames_bgr) // 2]
    fft_score = compute_fft_moire_score(mid_frame)
    lbp_score = compute_lbp_texture_score(mid_frame)
    rppg_score = compute_rppg_pulse_score(frames_bgr)

    telemetry = {
        "fft_score": fft_score,
        "lbp_score": lbp_score,
        "rppg_score": rppg_score,
    }
    is_live = (fft_score >= fft_thresh) and (lbp_score >= lbp_thresh) and (rppg_score >= rppg_thresh)
    return is_live, telemetry