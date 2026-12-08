# ⚙️ Hush - Backend (Secure Vault API)

Hệ thống máy chủ xử lý logic trung tâm và trí tuệ nhân tạo cho ứng dụng két sắt bảo mật **Hush**. Backend được thiết kế theo nguyên tắc **Zero-Knowledge** đối với nội dung tệp (chỉ nhận và lưu trữ blob đã mã hóa), tập trung vào nhận diện khuôn mặt bằng mô hình học sâu tự huấn luyện, chống giả mạo sinh trắc học đa tầng, cấp phiên API ký số, định tuyến OTP và giám sát thiết bị.

## ✨ Tính năng nổi bật
- **Nhận diện khuôn mặt bằng mô hình Core AI tự huấn luyện:**
  - Sử dụng kiến trúc mạng học sâu **`CoreMobileFaceNet` (128 chiều)** xây dựng trên **PyTorch** (nạp trọng số từ Supabase Storage) để trích xuất đặc trưng khuôn mặt và so khớp khoảng cách Cosine 1:N kèm kiểm tra biên độ phân tách chống nhận nhầm.
  - Khóa cứng toàn bộ ngưỡng nhận diện và chống giả mạo phía server, chống ghi đè hồ sơ và chống trùng lặp khuôn mặt/email (`409 Conflict`).
- **Chống giả mạo sinh trắc học đa tầng (Active & Passive Anti-Spoofing):**
  - **Chủ động (Active Flash Liveness 3D):** Phân tích độ lệch phản xạ ánh sáng màu trên không gian 3D khuôn mặt so với nền trước và sau khi màn hình chớp màu ngẫu nhiên, chặn camera ảo, ảnh phẳng và video phát lại.
  - **Thụ động (Passive Liveness):** Kết hợp 3 bộ lọc phân tích tín hiệu hình ảnh gồm **2D FFT** (phát hiện vân Moiré từ màn hình), **LBP** (vi kết cấu bề mặt da thật) và **rPPG** (tín hiệu nhịp mạch máu quang học).
- **Quản lý Passkeys, Phiên ký số & Thiết bị:**
  - Liên kết chuỗi băm `wallet_address` (SHA-256) với thiết bị duy nhất và email bảo mật thông qua **Supabase**.
  - Cấp quyền truy cập API media thông qua session token ký số bằng `API_SESSION_SECRET` (lưu trữ trên RAM của frontend), kèm mã `nonce` dùng một lần (30 giây) và khóa tạm thời 15 phút nếu quét sai 5 lần liên tiếp.
- **Hệ thống Email OTP chống lạm dụng:** Ưu tiên gửi qua Google Apps Script (GAS) Webhook và tự động dự phòng bằng Gmail SMTP (App Password); chỉ xác nhận thành công khi máy chủ thư chấp nhận yêu cầu.
- **Lưu trữ & Mã hóa Media đa phiên bản:** Cầu nối upload/delete tệp vào bucket private `vault_images` trên Supabase Storage; hỗ trợ định dạng mã hóa mới **AES-GCM (`HUSHv2`)** đồng thời duy trì khả năng đọc các tệp **AES-CBC** cũ.

## 🛠 Công nghệ sử dụng
- **Framework:** FastAPI (Python)
- **AI & Thị giác máy tính:** PyTorch (`CoreMobileFaceNet`), OpenCV, NumPy (`2D FFT`, `LBP`, `rPPG`, `Active Flash 3D`)
- **Database & Storage:** Supabase (PostgreSQL & Private Storage)
- **Mật mã & Bảo mật:** `cryptography` (Fernet KMS `SERVER_KEK`), HMAC-SHA256 Session/OTP, AES-GCM (`HUSHv2`)
- **Mail Service:** Google Apps Script Webhook / Gmail SMTP

---

## 🚀 Hướng dẫn cài đặt & Khởi chạy

### 1. Cài đặt môi trường ảo và thư viện
Từ thư mục gốc của repository, khởi tạo môi trường ảo và cài đặt các gói phụ thuộc:

```bash
python -m venv venv
source venv/bin/activate        # Trên Windows: venv\Scripts\activate
pip install -r backend/requirements.txt
```

### 2. Cấu hình biến môi trường (`backend/.env`)
Tạo tệp `backend/.env` từ `backend/.env.example` và điền đầy đủ các thông số sau:

```ini
# Supabase
SUPABASE_URL=[https://your-project.supabase.co](https://your-project.supabase.co)
SUPABASE_SERVICE_ROLE_KEY=your-server-only-service-role-key

# Khóa bảo mật bắt buộc (Mỗi khóa phải ngẫu nhiên, độc lập và dài tối thiểu 32 byte)
SERVER_KEK=at-least-32-random-bytes-secret-key
API_SESSION_SECRET=different-at-least-32-random-bytes-secret

# CORS (Mặc định đã bật localhost/127.0.0.1 ở các cổng dev; bổ sung domain frontend khi chạy production)
CORS_ALLOWED_ORIGINS=[https://your-frontend-domain.com](https://your-frontend-domain.com)

# Cấu hình gửi OTP (Ưu tiên GAS_WEBHOOK_URL; nếu không dùng webhook thì cấu hình Gmail SMTP)
GAS_WEBHOOK_URL=[https://script.google.com/macros/s/your-webhook-id/exec](https://script.google.com/macros/s/your-webhook-id/exec)
SENDER_EMAIL=your-email@gmail.com
SENDER_PASSWORD=your-16-char-gmail-app-password
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
```

> **Lưu ý quan trọng về khóa và email:**
> - **Bắt buộc khi khởi động:** Thiếu `SERVER_KEK` hoặc `API_SESSION_SECRET` sẽ khiến server dừng ngay lập tức lúc khởi chạy.
> - **Bảo toàn dữ liệu cũ:** Tuyệt đối **giữ nguyên `SERVER_KEK` cũ** cho tới khi đã xác minh mở thành công toàn bộ các hồ sơ két hiện hữu; thay đổi khóa này sẽ làm mất khả năng giải mã bản bọc khóa khuôn mặt của các két đã tạo trước đó.
> - **Gmail SMTP:** Bắt buộc sử dụng **App Password** của Google, không dùng mật khẩu đăng nhập Gmail thông thường.

### 3. Áp dụng Database Migrations (Bắt buộc)
Ứng dụng **không tự động chạy migration** khi khởi động. Trước khi chạy backend mới, hãy mở **Supabase Dashboard → SQL Editor**, dán và thực thi thủ công từng tệp SQL theo đúng thứ tự dưới đây:

1. `backend/sql/20261208_security_hardening.sql`
   - Chuyển bucket `vault_images` sang chế độ `private`.
   - Ràng buộc OTP đặt lại PIN với `wallet_address`, thử thách quét khuôn mặt và email bảo mật đang lưu.
   - Áp dụng giới hạn gửi tối đa **3 lần** và nhập sai tối đa **5 lần** trong 15 phút (thời gian chờ giữa các lần gửi tối thiểu **60 giây**).
2. `backend/sql/20261209_recovery_security.sql` *(⚠️ Chưa được chạy/xác nhận trên dự án Supabase từ repo này — cần chạy thủ công và kiểm tra kết quả trước khi bật backend)*
   - Bổ sung giới hạn tốc độ (rate limiting) API trực tiếp ở tầng database.
   - Chuyển đổi lưu trữ OTP sang dạng băm **HMAC digest**, bổ sung **nonce dùng một lần** và giới hạn số lần thử khôi phục.

### 4. Khởi chạy máy chủ API
Di chuyển vào thư mục `backend` và chạy `uvicorn` (**không dùng cờ `--reload`** để tránh tiến trình watcher chiếm dụng CPU hoặc giữ cổng trên môi trường local):

```bash
cd backend
../venv/bin/uvicorn main:app --host 127.0.0.1 --port 8000
# Trên Windows: ..\venv\Scripts\uvicorn main:app --host 127.0.0.1 --port 8000
```

- Tài liệu API tương tác (Swagger UI): [http://localhost:8000/docs](http://localhost:8000/docs)

---

## 🔐 Kiến trúc Bảo mật, Core AI & Khôi phục PIN

| Thành phần | Cơ chế hoạt động |
| :--- | :--- |
| **Core AI & Anti-Spoofing** | Mô hình `CoreMobileFaceNet` (128-dim) kết hợp **Active Flash 3D**, **2D FFT**, **LBP** và **rPPG** với ngưỡng khóa cứng trên server; mỗi lượt quét gắn với `nonce` 30 giây dùng một lần. |
| **API Session** | Backend xác thực danh tính và cấp session token ký số bằng `API_SESSION_SECRET`; frontend chỉ lưu token này trong RAM để gọi các endpoint truy xuất media. |
| **Mã hóa Media** | Tệp ảnh/video tải lên mới được mã hóa chuẩn **AES-GCM** gắn nhãn phiên bản `HUSHv2`. Frontend vẫn duy trì khả năng giải mã ngược cho các tệp **AES-CBC** cũ. |
| **Luồng đặt lại PIN** | Yêu cầu đồng thời phiên quét khuôn mặt hợp lệ, đúng ví và mã OTP HMAC gửi tới email đã đăng ký; tự động khóa tạm thời khi vượt ngưỡng gửi hoặc nhập sai. |

---

## 🛠️ Xử lý sự cố thường gặp

- **Trình duyệt báo không kết nối được backend khi quét mặt:**
  1. Kiểm tra cửa sổ terminal chạy `uvicorn` xem server đã khởi động thành công và nạp xong trọng số `core_biometric_model.pth` chưa (nếu thiếu `SERVER_KEK` hoặc `API_SESSION_SECRET`, tiến trình sẽ thoát ngay khi khởi động).
  2. Nếu truy cập từ domain hoặc cổng khác `localhost`/`127.0.0.1`, hãy kiểm tra lại giá trị `CORS_ALLOWED_ORIGINS` trong `backend/.env`.
- **Lỗi xác thực OTP hoặc lỗi truy vấn bảng khi khôi phục PIN:**
  - Kiểm tra lại trên **Supabase Dashboard → SQL Editor** để đảm bảo cả hai tệp migration `20261208_security_hardening.sql` và `20261209_recovery_security.sql` đã được chạy thành công theo đúng thứ tự.
