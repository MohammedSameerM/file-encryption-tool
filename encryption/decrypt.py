"""Decryption and authentication check for files made by encrypt.py."""
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from config import Config
from .encrypt import HEADER_SIZE, MAGIC, TAG_SIZE, VERSION, CryptoError, derive_key

INVALID_MSG = "This is not a valid encrypted file."
AUTH_FAILED_MSG = ("Authentication failed: the password is incorrect "
                   "or the file has been modified.")
MIN_ENCRYPTED_SIZE = HEADER_SIZE + TAG_SIZE + 2


def decrypt_data(blob, password, iterations=Config.PBKDF2_ITERATIONS):
    """Verify and decrypt an encrypted file.

    Returns (plaintext_bytes, original_filename). Raises CryptoError when the
    password is wrong or the file was modified. Nothing is returned in that
    case, so the caller never writes a partial output file.
    """
    if not password or not password.strip():
        raise CryptoError("Password is required.")
    if len(blob) < MIN_ENCRYPTED_SIZE or blob[:4] != MAGIC or blob[4] != VERSION:
        raise CryptoError(INVALID_MSG)

    header = blob[:HEADER_SIZE]
    salt = header[5:21]
    nonce = header[21:33]
    ciphertext = blob[HEADER_SIZE:]

    key = derive_key(password, salt, iterations)
    try:
        payload = AESGCM(key).decrypt(nonce, ciphertext, header)
    except InvalidTag:
        raise CryptoError(AUTH_FAILED_MSG)

    if len(payload) < 2:
        raise CryptoError(INVALID_MSG)
    name_len = struct.unpack(">H", payload[:2])[0]
    if len(payload) < 2 + name_len:
        raise CryptoError(INVALID_MSG)
    try:
        original_name = payload[2:2 + name_len].decode("utf-8")
    except UnicodeDecodeError:
        raise CryptoError(INVALID_MSG)
    return payload[2 + name_len:], original_name
