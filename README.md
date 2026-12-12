# File Encryption and Decryption Tool

A beginner-friendly cybersecurity project written in Python. It encrypts and decrypts
files with **AES-256-GCM**, derives the key from a password with **PBKDF2-HMAC-SHA256**,
stores operation history in **SQLite**, and provides a web interface built with **Flask**,
**HTML, CSS and Bootstrap**.

## Introduction
The tool converts readable files into unreadable ciphertext. Only someone who knows the
correct password can restore the original file. The project demonstrates practical
symmetric encryption, password-based key derivation, authenticated encryption, secure
file handling and basic database and web development.

## Problem Statement
Confidential files stored or shared without encryption can be read by unauthorized people,
especially if a laptop or USB drive is lost or stolen. This tool gives a simple, local way
to protect such files.

## Features
- Select any supported file from the computer (TXT, PDF, PNG, JPG, JPEG, GIF, BMP, WEBP,
  DOCX, XLSX, CSV, MD) and encrypt it with a password.
- Optional confirm-password field.
- Save encrypted output as a `.enc` file, and download it.
- Decrypt a `.enc` file with the correct password and restore the original file unchanged.
- Authentication: a wrong password or any modification of the file shows an error, and no
  partial output file is written.
- Dashboard with total files encrypted and decrypted, recent activity and navigation.
- Operation history (encrypt, decrypt, success and failure) stored in SQLite.
- Validation: empty or short passwords, mismatched confirmation, unsupported file types,
  empty files and files over 100 MB are rejected with clear messages.

## Technology Stack

| Component | Technology |
|---|---|
| Programming language | Python 3.10+ |
| Frontend | HTML, CSS, Bootstrap 5 |
| Backend | Flask |
| Encryption algorithm | AES-256-GCM |
| Key derivation | PBKDF2-HMAC-SHA256 (600,000 iterations, random 16-byte salt) |
| Cryptography library | Python `cryptography` |
| Database | SQLite (Python `sqlite3`) |
| Development environment | VS Code |
| Version control | Git and GitHub |

## Installation Instructions

1. Install Python 3.10 or later, then download or clone this project.
2. Open a terminal in the project folder.
3. Create and activate a virtual environment:
   - Windows: `python -m venv venv` then `venv\Scripts\activate`
   - Linux / macOS: `python3 -m venv venv` then `source venv/bin/activate`
4. Install the dependencies: `pip install -r requirements.txt`
5. Run the application: `python app.py`
6. Open `http://127.0.0.1:5000` in your browser.

To run the tests: `python -m unittest discover -s tests -v`

## Project Structure

```
file-encryption-tool/
├── app.py                  Main Flask application and routes
├── config.py               Settings (folders, size limit, iterations, allowed types)
├── requirements.txt        Python dependencies
├── encryption/
│   ├── encrypt.py          Encryption logic (AES-256-GCM, PBKDF2)
│   └── decrypt.py          Decryption and authentication check
├── database/
│   └── models.py           SQLite tables and queries
├── templates/
│   ├── base.html           Shared layout and navigation
│   ├── index.html          Dashboard
│   ├── encrypt.html        File encryption page
│   ├── decrypt.html        File decryption page
│   ├── history.html        Operation history
│   └── _activity_table.html
├── static/
│   ├── css/style.css
│   └── js/script.js
├── uploads/                Reserved folder (kept empty by git)
├── encrypted_files/        Encrypted (.enc) output files
├── decrypted_files/        Restored output files
├── instance/database.db    SQLite database (created on first run)
└── tests/
    ├── test_encryption.py
    └── test_decryption.py
```

### Purpose of Important Files

| File | Responsibility |
|---|---|
| `app.py` | Main Flask application: routes for dashboard, encrypt, decrypt, history and download |
| `encryption/encrypt.py` | Encryption logic |
| `encryption/decrypt.py` | Decryption logic |
| `database/models.py` | Database tables and queries |
| `templates/index.html` | Main dashboard |
| `templates/encrypt.html` | File encryption page |
| `templates/decrypt.html` | File decryption page |
| `templates/history.html` | Operation history |
| `tests/test_encryption.py` | Encryption tests |
| `tests/test_decryption.py` | Decryption and web-route tests |

## Screenshots
Add screenshots of the dashboard, encryption page, decryption page and history page here
(for example `docs/dashboard.png`).

## How to Use the Application

**Encrypt a file**
1. Click **Encrypt File**.
2. Choose a supported file, or drag it into the box.
3. Enter a password of at least 8 characters (optionally confirm it).
4. Click **Encrypt File**, then **Download encrypted file**.

**Decrypt a file**
1. Click **Decrypt File**.
2. Choose the `.enc` file.
3. Enter the original password and click **Decrypt File**.
4. Click **Save decrypted file** to download the restored file.

**View history:** click **History** to see every operation and its status.

## Security Considerations
- **AES-256-GCM** encrypts the data and also verifies it: any change to the file is detected.
- A **random salt** and **random 12-byte nonce** are generated for every encryption, so the
  same file encrypted twice gives different output. A nonce is never reused with the same key.
- **PBKDF2-HMAC-SHA256** turns the password into a 256-bit key, which makes guessing passwords slow.
- The original file name is stored inside the encrypted data, not in plain text.
- The database never stores passwords, encryption keys or file contents. It stores only
  file names, sizes, operation types, statuses and timestamps.
- No partial output is written when authentication fails.
- Passwords are never logged.
- Limitations: the whole file is held in memory, so the 100 MB limit applies. The app has
  no login, so it is intended for one local user; anyone who can open the app on this
  computer can download its outputs. Keep the app bound to localhost. Anyone with the
  correct password can decrypt a file, and a forgotten password cannot be recovered.

## Future Enhancements
- RSA encryption for key exchange
- Cloud storage integration
- Multi-user support with login
- Secure file sharing and QR-based key sharing
- Password generator
- Android application
- Chunked, authenticated encryption for very large files
