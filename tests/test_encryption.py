"""Tests for the encryption module (AES-256-GCM with a PBKDF2-derived key)."""
import os
import unittest

from config import Config
from encryption.decrypt import decrypt_data
from encryption.encrypt import MAGIC, CryptoError, allowed_file, encrypt_data, validate_password

# Low iteration count keeps the tests fast. The app uses Config.PBKDF2_ITERATIONS.
FAST = 1000
PASSWORD = "StrongPass1"


class EncryptionTests(unittest.TestCase):

    def test_encrypt_txt_then_decrypt_restores_original(self):
        data = b"Student Name: Rahul\nRoll Number: 101\n"
        blob = encrypt_data(data, PASSWORD, "student_record.txt", FAST)
        restored, name = decrypt_data(blob, PASSWORD, FAST)
        self.assertEqual(restored, data)
        self.assertEqual(name, "student_record.txt")

    def test_encrypt_pdf_round_trip(self):
        pdf = b"%PDF-1.4\n" + os.urandom(2048) + b"\n%%EOF"
        blob = encrypt_data(pdf, PASSWORD, "report.pdf", FAST)
        restored, _ = decrypt_data(blob, PASSWORD, FAST)
        self.assertEqual(restored, pdf)

    def test_encrypt_image_round_trip(self):
        png = b"\x89PNG\r\n\x1a\n" + os.urandom(4096)
        blob = encrypt_data(png, PASSWORD, "photo.png", FAST)
        restored, name = decrypt_data(blob, PASSWORD, FAST)
        self.assertEqual(restored, png)
        self.assertEqual(name, "photo.png")

    def test_output_is_unreadable_ciphertext(self):
        blob = encrypt_data(b"secret contents", PASSWORD, "notes.txt", FAST)
        self.assertTrue(blob.startswith(MAGIC))
        self.assertNotIn(b"secret contents", blob)
        self.assertNotIn(b"notes.txt", blob)  # the file name is encrypted too

    def test_same_file_twice_gives_different_outputs(self):
        data = b"identical input"
        first = encrypt_data(data, PASSWORD, "a.txt", FAST)
        second = encrypt_data(data, PASSWORD, "a.txt", FAST)
        self.assertNotEqual(first, second)

    def test_empty_file_is_handled(self):
        blob = encrypt_data(b"", PASSWORD, "empty.txt", FAST)
        restored, name = decrypt_data(blob, PASSWORD, FAST)
        self.assertEqual(restored, b"")
        self.assertEqual(name, "empty.txt")

    def test_large_file_is_handled(self):
        data = os.urandom(5 * 1024 * 1024)  # 5 MB
        blob = encrypt_data(data, PASSWORD, "big.bin", FAST)
        restored, _ = decrypt_data(blob, PASSWORD, FAST)
        self.assertEqual(restored, data)

    def test_default_iterations_round_trip(self):
        blob = encrypt_data(b"production settings", PASSWORD, "p.txt", Config.PBKDF2_ITERATIONS)
        restored, _ = decrypt_data(blob, PASSWORD, Config.PBKDF2_ITERATIONS)
        self.assertEqual(restored, b"production settings")

    def test_empty_password_is_rejected(self):
        with self.assertRaisesRegex(CryptoError, "required"):
            validate_password("")
        with self.assertRaisesRegex(CryptoError, "required"):
            encrypt_data(b"x", "   ", "a.txt", FAST)

    def test_short_password_is_rejected(self):
        with self.assertRaisesRegex(CryptoError, "at least"):
            encrypt_data(b"x", "short", "a.txt", FAST)

    def test_supported_and_unsupported_extensions(self):
        for name in ("a.txt", "b.PDF", "c.png", "d.jpg", "e.docx"):
            self.assertTrue(allowed_file(name), name)
        for name in ("program.exe", "script.sh", "noextension"):
            self.assertFalse(allowed_file(name), name)


if __name__ == "__main__":
    unittest.main()
