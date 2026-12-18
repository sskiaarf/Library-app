import os
from datetime import timedelta

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
_DB = os.environ.get("DB_PATH", os.path.join(BASE_DIR, "instance", "library.db"))


class Config:
    # Semua secret dibaca dari environment variable (tidak ada yang ditulis di kode)
    SECRET_KEY = os.environ.get("SECRET_KEY")
    DB_PATH = _DB
    UPLOAD_DIR = os.path.join(os.path.dirname(_DB), "uploads")
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024          # batas upload cover 2 MB

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
    SESSION_MINUTES = int(os.environ.get("SESSION_MINUTES", "30"))
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=SESSION_MINUTES)

    LOAN_DAYS = int(os.environ.get("LOAN_DAYS", "7"))
    MAX_ACTIVE_LOANS = 3
    MAX_FAILED_LOGIN = 5
    LOCK_MINUTES = 5
