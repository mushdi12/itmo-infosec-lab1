import os
import sqlite3

import click

from flask import Flask, g, jsonify, request
from markupsafe import escape

from auth import (
    create_token,
    hash_password,
    verify_password,
    token_required,
)
from database import get_db, init_app

BEARER_SCHEME = "Bearer"


def create_app(test_config=None):
    app = Flask(__name__)

    app.config.from_mapping(
        DATABASE=os.path.join(app.instance_path, "app.db"),
        JWT_SECRET=os.environ.get("JWT_SECRET"),
        MAX_CONTENT_LENGTH=16 * 1024,
    )

    if test_config is not None:
        app.config.update(test_config)

    secret = app.config["JWT_SECRET"]

    if not secret or len(secret.encode("utf-8")) < 32:
        raise RuntimeError("JWT_SECRET must be at least 32 bytes")

    os.makedirs(app.instance_path, exist_ok=True)

    init_app(app)

    @app.cli.command("create-user")
    @click.argument("username")
    @click.password_option()
    def create_user(username, password):
        if not username.strip() or len(username) > 64:
            raise click.ClickException("Invalid username")

        if len(password) < 12 or len(password.encode("utf-8")) > 72:
            raise click.ClickException("Invalid password length")

        db = get_db()

        try:
            db.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, hash_password(password)),
            )
            db.commit()
        except sqlite3.IntegrityError:
            raise click.ClickException("User already exists")

        click.echo("User created")

    @app.post("/auth/login")
    def login():
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return jsonify({"error": "Invalid JSON"}), 400

        username = data.get("username")
        password = data.get("password")

        if not isinstance(username, str) or not isinstance(password, str):
            return jsonify({"error": "Invalid credentials"}), 400

        if not username or len(username) > 64:
            return jsonify({"error": "Invalid credentials"}), 400

        if not password or len(password.encode("utf-8")) > 72:
            return jsonify({"error": "Invalid credentials"}), 400

        user = get_db().execute(
            "SELECT id, password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        if user is None or not verify_password(
            password, user["password_hash"]
        ):
            return jsonify({"error": "Invalid credentials"}), 401

        return jsonify({
            "access_token": create_token(user["id"]),
            "token_type": BEARER_SCHEME,
            "expires_in": 1800,
        })

    @app.get("/api/data")
    @token_required
    def get_notes():
        rows = get_db().execute(
            "SELECT id, content FROM notes WHERE user_id = ? ORDER BY id",
            (g.user_id,),
        ).fetchall()

        return jsonify([
            {
                "id": row["id"],
                "content": str(escape(row["content"])),
            }
            for row in rows
        ])

    @app.post("/api/data")
    @token_required
    def create_note():
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return jsonify({"error": "Invalid JSON"}), 400

        content = data.get("content")

        if not isinstance(content, str):
            return jsonify({"error": "Invalid content"}), 400

        if not content.strip() or len(content) > 2000:
            return jsonify({"error": "Invalid content length"}), 400

        db = get_db()

        cursor = db.execute(
            "INSERT INTO notes (user_id, content) VALUES (?, ?)",
            (g.user_id, content),
        )

        db.commit()

        return jsonify({
            "id": cursor.lastrowid,
            "content": str(escape(content)),
        }), 201

    @app.after_request
    def security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "default-src 'none'"
        response.headers["Cache-Control"] = "no-store"
        return response

    return app
