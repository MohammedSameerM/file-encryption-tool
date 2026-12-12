"""File Encryption and Decryption Tool: Flask application entry point.

Run with:  python app.py   then open http://127.0.0.1:5000
"""
import os
import uuid

from flask import Flask, abort, current_app, render_template, request, send_from_directory
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

from config import Config
from database import models
from encryption.decrypt import decrypt_data
from encryption.encrypt import CryptoError, allowed_file, encrypt_data, validate_password

UNSUPPORTED_MSG = "This file type is not supported. Choose one of the allowed types."


def format_size(num_bytes):
    size = float(num_bytes or 0)
    for unit in ("bytes", "KB", "MB"):
        if size < 1024:
            return f"{size:.0f} bytes" if unit == "bytes" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


def _inject_settings():
    return {"theme": models.get_settings()["theme"]}


def create_app(config_object=Config):
    app = Flask(__name__)
    app.config.from_object(config_object)

    for key in ("UPLOAD_FOLDER", "ENCRYPTED_FOLDER", "DECRYPTED_FOLDER"):
        os.makedirs(app.config[key], exist_ok=True)
    os.makedirs(os.path.dirname(app.config["DATABASE_PATH"]), exist_ok=True)

    models.init_app(app)
    app.jinja_env.filters["filesize"] = format_size
    app.jinja_env.globals["allowed_accept"] = ",".join(
        "." + ext for ext in sorted(app.config["ALLOWED_EXTENSIONS"]))
    app.context_processor(_inject_settings)

    _register_routes(app)
    _register_errors(app)
    return app


def _register_routes(app):

    @app.route("/")
    def index():
        stats = {
            "encrypted": models.count_successful("Encrypt"),
            "decrypted": models.count_successful("Decrypt"),
        }
        return render_template("index.html", stats=stats,
                               operations=models.list_operations(limit=5))

    @app.route("/encrypt", methods=["GET", "POST"])
    def encrypt_page():
        if request.method == "GET":
            return render_template("encrypt.html")

        upload = request.files.get("file")
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if upload is None or not upload.filename:
            return render_template("encrypt.html", error="Please select a file to encrypt.")
        original_name = secure_filename(upload.filename)
        if not allowed_file(original_name):
            return render_template("encrypt.html", error=UNSUPPORTED_MSG)
        try:
            validate_password(password)
            if confirm and confirm != password:
                raise CryptoError("The passwords do not match.")
        except CryptoError as exc:
            return render_template("encrypt.html", error=str(exc))

        data = upload.read()
        try:
            blob = encrypt_data(data, password, original_name,
                                iterations=current_app.config["PBKDF2_ITERATIONS"])
        except CryptoError as exc:
            return render_template("encrypt.html", error=str(exc))

        out_name = uuid.uuid4().hex + Config.ENCRYPTED_EXTENSION
        with open(os.path.join(current_app.config["ENCRYPTED_FOLDER"], out_name), "wb") as fh:
            fh.write(blob)
        op_id = models.record_operation(original_name, out_name, out_name,
                                        "Encrypt", len(data), "Success")
        return render_template("encrypt.html", result=models.get_operation(op_id))

    @app.route("/decrypt", methods=["GET", "POST"])
    def decrypt_page():
        if request.method == "GET":
            return render_template("decrypt.html")

        upload = request.files.get("file")
        password = request.form.get("password", "")

        if upload is None or not upload.filename:
            return render_template("decrypt.html", error="Please select an encrypted file.")
        enc_name = secure_filename(upload.filename)
        if not enc_name.lower().endswith(Config.ENCRYPTED_EXTENSION):
            return render_template("decrypt.html",
                                   error="Please select a file with the .enc extension.")
        if not password or not password.strip():
            return render_template("decrypt.html", error="Password is required.")

        data = upload.read()
        try:
            plaintext, restored_name = decrypt_data(
                data, password, iterations=current_app.config["PBKDF2_ITERATIONS"])
        except CryptoError as exc:
            # Nothing was written to disk. Record the failed attempt (no password stored).
            models.record_operation(enc_name, enc_name, None, "Decrypt", len(data), "Failed")
            return render_template("decrypt.html", error=str(exc))

        safe_name = secure_filename(restored_name) or "decrypted_file"
        out_name = f"{uuid.uuid4().hex}_{safe_name}"
        # Written only after authentication succeeded, so no partial output can exist.
        with open(os.path.join(current_app.config["DECRYPTED_FOLDER"], out_name), "wb") as fh:
            fh.write(plaintext)
        op_id = models.record_operation(safe_name, enc_name, out_name,
                                        "Decrypt", len(data), "Success")
        return render_template("decrypt.html", result=models.get_operation(op_id))

    @app.route("/history")
    def history():
        return render_template("history.html", operations=models.list_operations())

    @app.route("/download/<int:op_id>")
    def download(op_id):
        op = models.get_operation(op_id)
        if op is None or op["operation_status"] != "Success" or not op["output_filename"]:
            abort(404)
        if op["operation_type"] == "Encrypt":
            folder = current_app.config["ENCRYPTED_FOLDER"]
            download_name = op["encrypted_filename"]
        else:
            folder = current_app.config["DECRYPTED_FOLDER"]
            download_name = op["original_filename"]
        return send_from_directory(folder, op["output_filename"],
                                   as_attachment=True, download_name=download_name)


def _register_errors(app):

    @app.errorhandler(RequestEntityTooLarge)
    def file_too_large(_err):
        limit = format_size(app.config["MAX_CONTENT_LENGTH"])
        template = "decrypt.html" if request.path.startswith("/decrypt") else "encrypt.html"
        return render_template(template,
                               error=f"The file is too large. The maximum size is {limit}."), 413


if __name__ == "__main__":
    create_app().run(debug=False)
