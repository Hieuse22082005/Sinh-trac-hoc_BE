# ⚙️ Hush - Backend (Secure Vault API)

Hệ thống máy chủ xử lý logic trung tâm cho ứng dụng két sắt **Hush**. Backend được thiết kế theo nguyên tắc **Zero-Knowledge** đối với nội dung tệp (chỉ nhận và lưu trữ blob đã mã hóa), tập trung xử lý xác thực đa lớp, cấp phiên API ký số, định tuyến OTP và quản lý trạng thái thiết bị.

## ✨ Tính năng nổi bật
- **Quản lý Passkeys & Thiết bị:** Liên kết chuỗi băm `wallet_address` (SHA-256) với thiết bị duy nhất và email bảo mật thông qua supabase.
- **Xác thực Sinh trắc học & Phiên ký số:** Xác minh thử thách sinh trắc học phía server và cấp quyền truy cập API media thông qua session token ký số (lưu trữ trên RAM của frontend).
- **Hệ thống Email OTP chống lạm dụng:** Ưu tiên gửi qua Google Apps Script (GAS) Webhook và tự động dự phòng bằng Gmail SMTP (App Password); chỉ xác nhận thành công khi máy chủ thư chấp nhận yêu cầu.
- **Lưu trữ & Mã hóa Media đa phiên bản:** Cầu nối upload/delete tệp vào bucket private `vault_images` trên Supabase Storage; hỗ trợ định dạng mã hóa mới **AES-GCM (`HUSHv2`)** đồng thời duy trì khả năng đọc các tệp **AES-CBC** cũ.

## 🛠 Công nghệ sử dụng
- **Framework:** FastAPI (Python)
- **Database & Storage:** Supabase (PostgreSQL & Private Storage)
- **Authentication & Cryptography:** `webauthn`, HMAC-SHA256 Session/OTP, AES-GCM (`HUSHv2`)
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
> - **Bảo toàn dữ liệu cũ:** Tuyệt đối **giữ nguyên `SERVER_KEK` cũ** cho tới khi đã xác minh mở thành công toàn bộ các hồ sơ két hiện hữu; thay đổi khóa này sẽ làm mất khả năng giải mã các két đã tạo trước đó.
> - **Gmail SMTP:** Bắt buộc sử dụng **App Password** của Google, không dùng mật khẩu đăng nhập Gmail thông thường.

### 3. Áp dụng Database Migrations (Bắt buộc)
Ứng dụng **không tự động chạy migration** khi khởi động. Trước khi chạy backend mới, hãy mở **Supabase Dashboard → SQL Editor**, dán và thực thi thủ công từng tệp SQL theo đúng thứ tự dưới đây:

1. `backend/sql/20261208_security_hardening.sql`
   - Chuyển bucket `vault_images` sang chế độ `private`.
   - Ràng buộc OTP đặt lại PIN với `wallet_address`, thử thách Face ID và email bảo mật đang lưu.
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

## 🔐 Kiến trúc Bảo mật, Phiên API & Khôi phục PIN

| Thành phần | Cơ chế hoạt động |
| :--- | :--- |
| **API Session** | Backend xác thực danh tính và cấp session token ký số bằng `API_SESSION_SECRET`; frontend chỉ lưu token này trong RAM để gọi các endpoint truy xuất media. |
| **Mã hóa Media** | Tệp ảnh/video tải lên mới được mã hóa chuẩn **AES-GCM** gắn nhãn phiên bản `HUSHv2`. Frontend vẫn duy trì khả năng giải mã ngược cho các tệp **AES-CBC** cũ. |
| **Luồng đặt lại PIN** | Yêu cầu đồng thời phiên quét khuôn mặt hợp lệ, đúng ví và mã OTP HMAC gửi tới email đã đăng ký; tự động khóa tạm thời khi vượt ngưỡng gửi hoặc nhập sai. |

---

## 🛠️ Xử lý sự cố thường gặp

- **Trình duyệt báo không kết nối được backend khi quét mặt:**
  1. Kiểm tra cửa sổ terminal chạy `uvicorn` xem server đã khởi động thành công chưa (nếu thiếu `SERVER_KEK` hoặc `API_SESSION_SECRET`, tiến trình sẽ thoát ngay khi khởi động).
  2. Nếu truy cập từ domain hoặc cổng khác `localhost`/`127.0.0.1`, hãy kiểm tra lại giá trị `CORS_ALLOWED_ORIGINS` trong `backend/.env`.
- **Lỗi xác thực OTP hoặc lỗi truy vấn bảng khi khôi phục PIN:**
  - Kiểm tra lại trên **Supabase Dashboard → SQL Editor** để đảm bảo cả hai tệp migration `20261208_security_hardening.sql` và `20261209_recovery_security.sql` đã được chạy thành công theo đúng thứ tự.