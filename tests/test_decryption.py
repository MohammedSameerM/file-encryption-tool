"""Tests for decryption, authentication failures and the web routes."""
import io
import os
import shutil
import sqlite3
import tempfile
import unittest

from app import create_app
from config import Config
from encryption.decrypt import decrypt_data
from encryption.encrypt import CryptoError, encrypt_data

FAST = 1000
PASSWORD = "StrongPass1"


class DecryptionTests(unittest.TestCase):

    def setUp(self):
        self.blob = encrypt_data(b"confidential", PASSWORD, "doc.txt", FAST)

    def test_correct_password_restores_file(self):
        data, name = decrypt_data(self.blob, PASSWORD, FAST)
        self.assertEqual(data, b"confidential")
        self.assertEqual(name, "doc.txt")

    def test_incorrect_password_shows_error(self):
        with self.assertRaisesRegex(CryptoError, "password is incorrect"):
            decrypt_data(self.blob, "WrongPass99", FAST)

    def test_modified_ciphertext_fails_authentication(self):
        tampered = bytearray(self.blob)
        tampered[-5] ^= 0x01  # flip one bit in the ciphertext
        with self.assertRaisesRegex(CryptoError, "Authentication failed"):
            decrypt_data(bytes(tampered), PASSWORD, FAST)

    def test_modified_header_fails_authentication(self):
        tampered = bytearray(self.blob)
        tampered[10] ^= 0x01  # change a byte of the salt
        with self.assertRaises(CryptoError):
            decrypt_data(bytes(tampered), PASSWORD, FAST)

    def test_random_file_is_not_valid(self):
        with self.assertRaisesRegex(CryptoError, "not a valid encrypted file"):
            decrypt_data(os.urandom(200), PASSWORD, FAST)

    def test_empty_input_is_not_valid(self):
        with self.assertRaisesRegex(CryptoError, "not a valid"):
            decrypt_data(b"", PASSWORD, FAST)

    def test_empty_password_on_decrypt_is_rejected(self):
        with self.assertRaisesRegex(CryptoError, "required"):
            decrypt_data(self.blob, "", FAST)


class RouteTests(unittest.TestCase):
    """End-to-end tests through Flask, using a temporary folder and database."""

    def setUp(self):
        tmp = tempfile.mkdtemp()
        self.tmp = tmp

        class TestConfig(Config):
            TESTING = True
            PBKDF2_ITERATIONS = FAST
            DATABASE_PATH = os.path.join(tmp, "instance", "test.db")
            UPLOAD_FOLDER = os.path.join(tmp, "uploads")
            ENCRYPTED_FOLDER = os.path.join(tmp, "encrypted_files")
            DECRYPTED_FOLDER = os.path.join(tmp, "decrypted_files")

        self.app = create_app(TestConfig)
        self.client = self.app.test_client()
        self.db_path = TestConfig.DATABASE_PATH
        self.encrypted_dir = TestConfig.ENCRYPTED_FOLDER
        self.decrypted_dir = TestConfig.DECRYPTED_FOLDER

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _encrypt(self, name, data, password=PASSWORD, confirm=None):
        form = {"file": (io.BytesIO(data), name), "password": password}
        if confirm is not None:
            form["confirm_password"] = confirm
        return self.client.post("/encrypt", data=form, content_type="multipart/form-data")

    def _decrypt(self, name, data, password=PASSWORD):
        return self.client.post(
            "/decrypt",
            data={"file": (io.BytesIO(data), name), "password": password},
            content_type="multipart/form-data")

    def _count(self, sql):
        conn = sqlite3.connect(self.db_path)
        try:
            return conn.execute(sql).fetchone()[0]
        finally:
            conn.close()

    def test_dashboard_and_history_load(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/history").status_code, 200)
        self.assertEqual(self.client.get("/encrypt").status_code, 200)
        self.assertEqual(self.client.get("/decrypt").status_code, 200)

    def test_full_encrypt_download_decrypt_download_flow(self):
        original = b"Hello, this is a confidential note."
        response = self._encrypt("note.txt", original)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Encryption successful", response.data)

        encrypted = self.client.get("/download/1")
        self.assertEqual(encrypted.status_code, 200)
        self.assertNotIn(original, encrypted.data)

        response = self._decrypt("note.txt.enc", encrypted.data)
        self.assertIn(b"Decryption successful", response.data)

        restored = self.client.get("/download/2")
        self.assertEqual(restored.status_code, 200)
        self.assertEqual(restored.data, original)
        self.assertEqual(self._count("SELECT COUNT(*) FROM file_operations "
                                     "WHERE operation_status='Success'"), 2)

    def test_wrong_password_shows_error_and_writes_no_output(self):
        encrypted = self._encrypt("secret.txt", b"private")
        blob = self.client.get("/download/1").data
        response = self._decrypt("secret.txt.enc", blob, password="WrongPass99")
        self.assertIn(b"Authentication failed", response.data)
        self.assertEqual(os.listdir(self.decrypted_dir), [])
        self.assertEqual(self._count("SELECT COUNT(*) FROM file_operations "
                                     "WHERE operation_status='Failed'"), 1)

    def test_modified_file_is_rejected_without_partial_output(self):
        self._encrypt("data.txt", b"untouched data")
        blob = bytearray(self.client.get("/download/1").data)
        blob[-3] ^= 0xFF
        response = self._decrypt("data.txt.enc", bytes(blob))
        self.assertIn(b"Authentication failed", response.data)
        self.assertEqual(os.listdir(self.decrypted_dir), [])

    def test_unsupported_file_type_is_rejected(self):
        response = self._encrypt("malware.exe", b"MZ....")
        self.assertIn(b"not supported", response.data)
        self.assertEqual(os.listdir(self.encrypted_dir), [])

    def test_decrypt_requires_enc_extension(self):
        response = self._decrypt("plain.txt", b"whatever")
        self.assertIn(b"extension", response.data)

    def test_empty_password_is_a_validation_error(self):
        response = self._encrypt("a.txt", b"x", password="")
        self.assertIn(b"Password is required", response.data)
        self.assertEqual(os.listdir(self.encrypted_dir), [])

    def test_short_password_is_a_validation_error(self):
        response = self._encrypt("a.txt", b"x", password="abc")
        self.assertIn(b"at least 8 characters", response.data)

    def test_mismatched_confirm_password_is_rejected(self):
        response = self._encrypt("a.txt", b"x", confirm="DifferentPass1")
        self.assertIn(b"do not match", response.data)

    def test_empty_file_flow_through_web(self):
        response = self._encrypt("empty.txt", b"")
        self.assertIn(b"Encryption successful", response.data)

    def test_failed_download_returns_404(self):
        self._decrypt("x.txt.enc", b"not a real file")
        self.assertEqual(self.client.get("/download/1").status_code, 404)
        self.assertEqual(self.client.get("/download/999").status_code, 404)


if __name__ == "__main__":
    unittest.main()
