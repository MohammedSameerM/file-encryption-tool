"""SQLite tables: file_operations and application_settings.

The users table is not created because the application has no login
(the specification marks authentication as optional for a single local user).
No passwords or encryption keys are ever written to the database.
"""
import sqlite3
from datetime import datetime

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS file_operations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    original_filename VARCHAR(255) NOT NULL,
    encrypted_filename VARCHAR(255),
    output_filename VARCHAR(255),
    operation_type VARCHAR(20) NOT NULL,
    file_size BIGINT NOT NULL DEFAULT 0,
    operation_status VARCHAR(30) NOT NULL,
    created_at DATETIME NOT NULL
);
CREATE TABLE IF NOT EXISTS application_settings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    default_output_path TEXT NOT NULL,
    theme VARCHAR(20) NOT NULL DEFAULT 'dark',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);
"""


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE_PATH"])
        g.db.row_factory = sqlite3.Row
    return g.db


def _close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_app(app):
    """Create the tables and a default settings row if they are missing."""
    app.teardown_appcontext(_close_db)
    with app.app_context():
        db = get_db()
        db.executescript(SCHEMA)
        if db.execute("SELECT COUNT(*) FROM application_settings").fetchone()[0] == 0:
            now = _now()
            db.execute(
                "INSERT INTO application_settings "
                "(default_output_path, theme, created_at, updated_at) VALUES (?, ?, ?, ?)",
                ("decrypted_files", "dark", now, now),
            )
        db.commit()


def record_operation(original_filename, encrypted_filename, output_filename,
                     operation_type, file_size, status):
    db = get_db()
    cur = db.execute(
        "INSERT INTO file_operations (original_filename, encrypted_filename, output_filename, "
        "operation_type, file_size, operation_status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (original_filename, encrypted_filename, output_filename,
         operation_type, file_size, status, _now()),
    )
    db.commit()
    return cur.lastrowid


def get_operation(op_id):
    return get_db().execute(
        "SELECT * FROM file_operations WHERE id = ?", (op_id,)).fetchone()


def list_operations(limit=None):
    return get_db().execute(
        "SELECT * FROM file_operations ORDER BY id DESC LIMIT ?",
        (limit if limit else -1,)).fetchall()


def count_successful(operation_type):
    return get_db().execute(
        "SELECT COUNT(*) FROM file_operations "
        "WHERE operation_type = ? AND operation_status = 'Success'",
        (operation_type,)).fetchone()[0]


def get_settings():
    return get_db().execute(
        "SELECT * FROM application_settings ORDER BY id LIMIT 1").fetchone()
