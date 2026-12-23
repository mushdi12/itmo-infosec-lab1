import secrets

import pytest

from app import create_app
from auth import hash_password
from database import get_db


@pytest.fixture
def client(tmp_path):
    app = create_app({
        "TESTING": True,
        "DATABASE": str(tmp_path / "test.db"),
        "JWT_SECRET": secrets.token_hex(32),
    })

    with app.app_context():
        db = get_db()

        for username in ("alice", "bob"):
            db.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, hash_password("TestPassword123!")),
            )

        db.commit()

    return app.test_client()


def login(client, username="alice"):
    response = client.post("/auth/login", json={
        "username": username,
        "password": "TestPassword123!",
    })
    assert response.status_code == 200

    return {
        "Authorization": "Bearer " + response.json["access_token"]
    }


def test_login(client):
    assert login(client)


def test_wrong_password(client):
    response = client.post("/auth/login", json={
        "username": "alice",
        "password": "wrong",
    })
    assert response.status_code == 401


def test_missing_token(client):
    assert client.get("/api/data").status_code == 401


def test_invalid_token(client):
    response = client.get("/api/data", headers={
        "Authorization": "Bearer invalid-token"
    })
    assert response.status_code == 401


def test_create_and_read_note(client):
    headers = login(client)

    response = client.post(
        "/api/data",
        headers=headers,
        json={"content": "Test note"},
    )
    assert response.status_code == 201

    response = client.get("/api/data", headers=headers)
    assert response.status_code == 200
    assert response.json[0]["content"] == "Test note"


def test_html_escaping(client):
    response = client.post(
        "/api/data",
        headers=login(client),
        json={"content": "<b>Test</b>"},
    )
    assert response.status_code == 201
    assert response.json["content"] == "&lt;b&gt;Test&lt;/b&gt;"


def test_user_isolation(client):
    client.post(
        "/api/data",
        headers=login(client, "alice"),
        json={"content": "Private note"},
    )

    response = client.get(
        "/api/data",
        headers=login(client, "bob"),
    )
    assert response.status_code == 200
    assert response.json == []


def test_empty_note(client):
    response = client.post(
        "/api/data",
        headers=login(client),
        json={"content": ""},
    )
    assert response.status_code == 400


def test_security_headers(client):
    response = client.get("/api/data")

    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Content-Security-Policy"] == "default-src 'none'"
