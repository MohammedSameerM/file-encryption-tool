"""Encryption using AES-256-GCM with a key derived from the password (PBKDF2-HMAC-SHA256).

Encrypted file layout:
    MAGIC (4) | VERSION (1) | SALT (16) | NONCE (12) | CIPHERTEXT + TAG (16 bytes at end)

The 33-byte header is authenticated as associated data, so any change to the
salt, nonce or version makes decryption fail. The encrypted payload is
NAME_LENGTH (2 bytes) | ORIGINAL_FILENAME | FILE_CONTENTS, so the original file
name is hidden and protected as well.
"""
import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from config import Config

MAGIC = b"FENC"
VERSION = 1
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32  # 256 bits
TAG_SIZE = 16
HEADER_SIZE = len(MAGIC) + 1 + SALT_SIZE + NONCE_SIZE  # 33 bytes
MAX_NAME_BYTES = 255


class CryptoError(Exception):
    """An error that is safe to show to the user. Never contains the password or key."""


def allowed_file(filename):
    """Return True if the file extension is one the tool supports."""
    return "." in filename and filename.rsplit(".", 1)[1].lower() in Config.ALLOWED_EXTENSIONS


def validate_password(password):
    """Raise CryptoError if the password is empty or too short."""
    if not password or not password.strip():
        raise CryptoError("Password is required.")
    if len(password) < Config.MIN_PASSWORD_LENGTH:
        raise CryptoError(f"Password must be at least {Config.MIN_PASSWORD_LENGTH} characters.")


def derive_key(password, salt, iterations=Config.PBKDF2_ITERATIONS):
    """Derive a 256-bit AES key from the password and salt."""
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_SIZE,
                     salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))


def encrypt_data(data, password, original_filename, iterations=Config.PBKDF2_ITERATIONS):
    """Encrypt bytes and return the complete encrypted file contents.

    A fresh random salt and nonce are generated for every call, so encrypting
    the same file twice produces different outputs.
    """
    validate_password(password)
    name_bytes = original_filename.encode("utf-8")
    if not name_bytes or len(name_bytes) > MAX_NAME_BYTES:
        raise CryptoError("The file name is not valid.")

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    header = MAGIC + bytes([VERSION]) + salt + nonce
    payload = struct.pack(">H", len(name_bytes)) + name_bytes + data
    key = derive_key(password, salt, iterations)
    return header + AESGCM(key).encrypt(nonce, payload, header)
