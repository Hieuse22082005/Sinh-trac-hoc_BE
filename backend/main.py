import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

# Nhập khẩu cái "Trạm trung chuyển" API mà ta vừa tạo
from routers import vault_api

app = FastAPI()

allowed_origins = [origin.strip() for origin in os.getenv("CORS_ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",") if origin.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    # Local Next dev servers may move to 3001/3002 if port 3000 is occupied.
    allow_origin_regex=r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$",
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

# Gắn toàn bộ các API đã viết ở file kia vào ứng dụng chính
app.include_router(vault_api.router)
