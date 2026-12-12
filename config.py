"""Application configuration for the File Encryption and Decryption Tool."""
import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY") or os.urandom(32).hex()
    DATABASE_PATH = os.path.join(BASE_DIR, "instance", "database.db")
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
    ENCRYPTED_FOLDER = os.path.join(BASE_DIR, "encrypted_files")
    DECRYPTED_FOLDER = os.path.join(BASE_DIR, "decrypted_files")
    MAX_CONTENT_LENGTH = 100 * 1024 * 1024  # 100 MB upload limit
    ALLOWED_EXTENSIONS = {"txt", "pdf", "png", "jpg", "jpeg", "gif", "bmp",
                          "webp", "docx", "xlsx", "csv", "md"}
    MIN_PASSWORD_LENGTH = 8
    PBKDF2_ITERATIONS = 600_000
    ENCRYPTED_EXTENSION = ".enc"
