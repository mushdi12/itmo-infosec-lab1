from datetime import datetime, timedelta, timezone
from functools import wraps

import bcrypt
import jwt

from flask import current_app, g, jsonify, request


def hash_password(password):
    return bcrypt.hashpw(
        password.encode("utf-8"),
        bcrypt.gensalt()
    ).decode("utf-8")


def verify_password(password, password_hash):
    return bcrypt.checkpw(
        password.encode("utf-8"),
        password_hash.encode("utf-8")
    )


def create_token(user_id):
    now = datetime.now(timezone.utc)

    payload = {
        "sub": str(user_id),
        "iat": now,
        "exp": now + timedelta(minutes=30)
    }

    return jwt.encode(
        payload,
        current_app.config["JWT_SECRET"],
        algorithm="HS256"
    )


def token_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        parts = header.split()

        if len(parts) != 2 or parts[0].lower() != "bearer":
            return jsonify({
                "error": "Bearer token required"
            }), 401

        try:
            payload = jwt.decode(
                parts[1],
                current_app.config["JWT_SECRET"],
                algorithms=["HS256"],
                options={
                    "require": ["sub", "iat", "exp"]
                }
            )

            g.user_id = int(payload["sub"])

        except jwt.ExpiredSignatureError:
            return jsonify({
                "error": "Token expired"
            }), 401

        except (jwt.InvalidTokenError, ValueError, TypeError):
            return jsonify({
                "error": "Invalid token"
            }), 401

        return func(*args, **kwargs)

    return wrapper
