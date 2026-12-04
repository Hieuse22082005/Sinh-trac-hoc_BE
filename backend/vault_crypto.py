import os
from cryptography.fernet import Fernet

_secret = os.getenv("SERVER_SECRET_KEY")
if not _secret:
    raise RuntimeError("Thiếu biến môi trường SERVER_SECRET_KEY trong file .env")

_fernet = Fernet(_secret.encode("utf-8"))

def encrypt_master_key(raw_master_key: str) -> str:
    return _fernet.encrypt(raw_master_key.encode("utf-8")).decode("utf-8")

def decrypt_master_key(encrypted_token: str) -> str:
    return _fernet.decrypt(encrypted_token.encode("utf-8")).decode("utf-8")