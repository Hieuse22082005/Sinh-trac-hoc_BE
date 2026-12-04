import os
import json
import base64
import httpx
from supabase import create_client, Client, ClientOptions
from dotenv import load_dotenv

load_dotenv()

url: str = os.environ.get("SUPABASE_URL", "")
# Ưu tiên SUPABASE_SERVICE_ROLE_KEY, nếu chưa đặt thì lấy SUPABASE_KEY
key: str = os.environ.get("SUPABASE_SERVICE_ROLE_KEY") or os.environ.get("SUPABASE_KEY", "")

if not url or not key:
    raise RuntimeError("Thiếu SUPABASE_URL hoặc SUPABASE_SERVICE_ROLE_KEY / SUPABASE_KEY trong file .env")

# Kiểm tra nhanh xem key đang nạp có phải anon key không (tránh bị lỗi khi bật RLS)
try:
    parts = key.split(".")
    if len(parts) == 3:
        padded = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
        if claims.get("role") == "anon":
            print("[CẢNH BÁO] Backend đang dùng 'anon' key! Hãy đổi sang 'service_role' key trong .env trước khi bật RLS.")
except Exception:
    pass

# --- BÍ QUYẾT UP VIDEO NẶNG: Ép Supabase chờ 10 phút thay vì 5 giây mặc định ---
opts = ClientOptions(
    postgrest_client_timeout=600,
    storage_client_timeout=600
)
supabase: Client = create_client(url, key, options=opts)

# Cưỡng chế can thiệp thẳng vào lõi mạng
custom_timeout = httpx.Timeout(600.0)
if hasattr(supabase.storage, 'client'):
    supabase.storage.client.timeout = custom_timeout
elif hasattr(supabase.storage, '_client'):
    supabase.storage._client.timeout = custom_timeout