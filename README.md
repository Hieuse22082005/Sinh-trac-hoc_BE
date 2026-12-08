# ⚙️ Hush - Backend (Secure Vault API)

Hệ thống máy chủ xử lý logic trung tâm cho ứng dụng két sắt Hush. Backend được thiết kế theo nguyên tắc "Zero-Knowledge" đối với nội dung file (chỉ nhận và lưu trữ blob đã mã hóa), tập trung xử lý xác thực, định tuyến OTP và quản lý trạng thái thiết bị.

## ✨ Tính năng nổi bật
* **Quản lý Passkeys:** Liên kết chuỗi băm `wallet_address` (SHA-256) với thiết bị duy nhất và email bảo mật thông qua PostgreSQL.
* **Xác thực WebAuthn (Server-side):** Tạo cấu hình challenge và verify thông tin sinh trắc học gửi từ Frontend.
* **Hệ thống gửi Email OTP:** Ưu tiên Google Apps Script Webhook; nếu chưa cấu hình hoặc webhook lỗi, dùng SMTP Gmail qua App Password.
* **Quản lý Storage trung gian:** Cầu nối upload/delete file vào bucket của Supabase Storage.

## 🛠 Công nghệ sử dụng
* **Framework:** FastAPI (Python)
* **Database & Storage:** Supabase (PostgreSQL)
* **Authentication:** `webauthn` (Python Library)
* **Mail Service:** HTTP Webhook (GAS)

## 🚀 Hướng dẫn cài đặt

1. Từ thư mục gốc repo, tạo môi trường ảo và cài đặt thư viện:
   ```bash
   python -m venv venv
   source venv/bin/activate
   pip install -r backend/requirements.txt
   ```
   *(Lưu ý: Trên Windows, lệnh kích hoạt môi trường ảo là `venv\Scripts\activate`)*

2. Tạo `backend/.env` từ `backend/.env.example`. Cấu hình `SUPABASE_URL`, service role key, `SERVER_KEK`, `API_SESSION_SECRET`, webhook email và origin frontend. Hai secret phải ngẫu nhiên, độc lập và dài tối thiểu 32 byte. Giữ đúng `SERVER_KEK` đã dùng cho hồ sơ cũ:
   ```ini
   SUPABASE_URL=https://your-project.supabase.co
   SUPABASE_SERVICE_ROLE_KEY=server-only-key
   SERVER_KEK=at-least-32-random-bytes
   API_SESSION_SECRET=different-at-least-32-random-bytes
   ```

3. Khởi chạy API từ thư mục `backend` (không dùng `--reload` để tránh tiến trình watcher giữ CPU/cổng trong môi trường local):
   ```bash
   cd backend
   ../venv/bin/uvicorn main:app --host 127.0.0.1 --port 8000
   ```
   *API Docs (Swagger UI) sẽ có mặt tại: [http://localhost:8000/docs](http://localhost:8000/docs)*

## API session và PIN khôi phục

Tạo `backend/.env` từ `backend/.env.example`. Đặt `SERVER_KEK` và `API_SESSION_SECRET` thành hai giá trị ngẫu nhiên độc lập, mỗi giá trị tối thiểu 32 byte. Giữ nguyên `SERVER_KEK` đang dùng để mở két cũ. Cập nhật `CORS_ALLOWED_ORIGINS` với domain frontend khi chạy production.

Gửi OTP cần cấu hình `GAS_WEBHOOK_URL` hoặc cặp `SENDER_EMAIL`/`SENDER_PASSWORD`. Với Gmail SMTP, dùng App Password, `SMTP_HOST=smtp.gmail.com` và `SMTP_PORT=587`; không dùng mật khẩu đăng nhập Gmail thông thường. API chỉ báo gửi thành công khi webhook/SMTP chấp nhận thư.

Nếu trình duyệt báo không kết nối được backend khi quét mặt, kiểm tra cửa sổ `uvicorn` đã khởi động thành công. Backend hiện yêu cầu `SERVER_KEK` cũ và `API_SESSION_SECRET`; thiếu một trong hai sẽ làm server dừng ngay lúc khởi động. Không thay `SERVER_KEK` bằng khóa mới nếu cần mở hồ sơ đã tạo trước đây. CORS cho `localhost`/`127.0.0.1` ở cổng dev được bật sẵn; origin khác cần thêm vào `CORS_ALLOWED_ORIGINS`.

Áp dụng lần lượt migration `backend/sql/20261208_security_hardening.sql` rồi `backend/sql/20261209_recovery_security.sql` trên Supabase SQL Editor trước khi dùng các luồng xác thực mới. Bản ngày 8/12 chuyển bucket `vault_images` sang private và ràng buộc OTP đặt lại PIN với wallet, challenge Face ID, email đang lưu; giới hạn gửi ba lần và nhập sai năm lần trong 15 phút (cách nhau ít nhất 60 giây). Bản ngày 9/12 thêm giới hạn tốc độ API phía database, OTP dạng HMAC digest, nonce dùng một lần và quyền recovery có giới hạn lần thử. Backend cấp quyền API media qua session ký số được giữ trong RAM frontend.

Không chạy migration tự động khi khởi động ứng dụng. Mở **Supabase Dashboard → SQL Editor**, dán nội dung từng tệp theo đúng thứ tự trên, chạy và kiểm tra kết quả trước khi cập nhật backend. Migration ngày 9/12 chưa được chạy hoặc xác nhận trên dự án Supabase từ repo này.

Ảnh/video mới dùng AES-GCM có version `HUSHv2`. Frontend tiếp tục đọc tệp AES-CBC cũ. Giữ `SERVER_KEK` cũ cho tới khi đã xác minh khả năng mở các két hiện hữu.
