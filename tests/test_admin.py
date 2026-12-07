"""Pruebas del rol de administrador (RBAC).  Ejecutar:  python -m pytest -v"""
import base64
import logging
import os
import uuid

from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app.bootstrap import ensure_admin_user, run_migrations
from app.database import Base

ADMIN_EMAIL = "admin.test@example.com"  # el valor de conftest, ya normalizado
ADMIN_PASSWORD = "Adm1n!Passw0rd#Test"
USER_PASSWORD = "Str0ng!Passw0rd#"
FORBIDDEN_WORDS = ["password_hash", "kdf_salt", "kdf_iterations", "ciphertext", "argon2", '"iv"']


def login(client, email, password):
    response = client.post("/api/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    client.headers.update({"X-CSRF-Token": response.json()["csrf_token"]})
    return response.json()


def normal_user(make_client):
    client = make_client()
    email = f"user_{uuid.uuid4().hex[:10]}@example.com"
    r = client.post(
        "/api/auth/register",
        json={"email": email, "display_name": "Usuario Prueba", "password": USER_PASSWORD},
    )
    assert r.status_code == 201, r.text
    login(client, email, USER_PASSWORD)
    return client, email


def admin_client(make_client):
    client = make_client()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    return client


def fake_note():
    return {
        "ciphertext": base64.b64encode(os.urandom(48)).decode(),
        "iv": base64.b64encode(os.urandom(12)).decode(),
    }


# ---------- Seed del admin y campo role ----------
def test_admin_is_seeded_from_env_and_me_includes_role(make_client):
    client = make_client()
    session = login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    assert session["user"]["role"] == "admin"
    me = client.get("/api/auth/me").json()
    assert me["user"]["role"] == "admin"
    assert me["kdf_salt"] and me["csrf_token"]  # el seed creó la sal E2EE igual que /register


def test_normal_user_has_role_user(make_client):
    client, _ = normal_user(make_client)
    assert client.get("/api/auth/me").json()["user"]["role"] == "user"


def test_registering_admin_email_does_not_duplicate_or_take_over(make_client):
    client = make_client()
    r = client.post(
        "/api/auth/register",
        json={"email": "ADMIN.TEST@example.com", "display_name": "Intruso", "password": USER_PASSWORD},
    )
    assert r.status_code == 409  # ya existe (la creó el seed)


def test_seed_never_logs_the_password(caplog):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    secret = "Sup3r!Secreta#Unica99"
    with caplog.at_level(logging.DEBUG):
        ensure_admin_user(factory, email="  Otro.Admin@Example.com ", password=secret)
        ensure_admin_user(factory, email="otro.admin@example.com", password=secret)  # 2.ª vez: idempotente
    assert secret not in caplog.text
    with factory() as db:
        rows = db.execute(text("SELECT email, role FROM users")).all()
    assert rows == [("otro.admin@example.com", "admin")]


def test_seed_skips_weak_password_and_missing_password():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    ensure_admin_user(factory, email="a@example.com", password="debil")
    ensure_admin_user(factory, email="b@example.com", password="")
    with factory() as db:
        assert db.execute(text("SELECT count(*) FROM users")).scalar() == 0


def test_seed_promotes_existing_account_without_touching_password():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    with factory() as db:
        db.execute(text(
            "INSERT INTO users (email, display_name, password_hash, kdf_salt, kdf_iterations, "
            "failed_attempts, token_version, role, created_at) "
            "VALUES ('jefe@example.com','Jefe','HASH-ORIGINAL','c2FsdHNhbHRzYWx0c2FsdA==',600000,0,0,'user',CURRENT_TIMESTAMP)"
        ))
        db.commit()
    ensure_admin_user(factory, email="JEFE@example.com", password="Adm1n!Passw0rd#Otra")
    with factory() as db:
        row = db.execute(text("SELECT role, password_hash FROM users")).one()
    assert tuple(row) == ("admin", "HASH-ORIGINAL")


# ---------- Migración de una BD vieja ----------
def test_migration_adds_role_column_to_existing_table():
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        conn.execute(text(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(254) NOT NULL, "
            "display_name VARCHAR(40) NOT NULL, password_hash VARCHAR(255) NOT NULL, "
            "kdf_salt VARCHAR(32) NOT NULL, kdf_iterations INTEGER NOT NULL, "
            "failed_attempts INTEGER NOT NULL, locked_until DATETIME, token_version INTEGER NOT NULL, "
            "created_at DATETIME NOT NULL)"
        ))
        conn.execute(text(
            "INSERT INTO users VALUES (1,'viejo@example.com','Viejo','h','s',600000,0,NULL,0,'2026-11-01 10:00:00')"
        ))
    assert run_migrations(engine) is True
    assert run_migrations(engine) is False  # idempotente
    with engine.connect() as conn:
        assert conn.execute(text("SELECT role FROM users")).scalar() == "user"


# ---------- RBAC en /api/admin/* ----------
def test_admin_routes_require_session(make_client):
    client = make_client()
    assert client.get("/api/admin/stats").status_code == 401
    assert client.get("/api/admin/users").status_code == 401


def test_normal_user_gets_403_and_it_is_audited(make_client, caplog):
    client, email = normal_user(make_client)
    with caplog.at_level(logging.WARNING, logger="safenotes.audit"):
        assert client.get("/api/admin/stats").status_code == 403
        assert client.get("/api/admin/users").status_code == 403
    denied = [r.getMessage() for r in caplog.records if r.name == "safenotes.audit"]
    assert any("acceso admin DENEGADO" in m and email in m and "/api/admin/stats" in m for m in denied)
    assert any("/api/admin/users" in m for m in denied)


def test_admin_stats_shape_and_values(make_client):
    user_client, _ = normal_user(make_client)
    user_client.post("/api/notes", json=fake_note())
    user_client.post("/api/notes", json=fake_note())

    admin = admin_client(make_client)
    response = admin.get("/api/admin/stats?days=7")
    assert response.status_code == 200
    stats = response.json()
    assert set(stats) == {
        "total_users", "total_notes", "avg_notes_per_user",
        "new_users_last_7_days", "period_days", "registrations_by_day",
    }
    assert stats["total_users"] >= 2 and stats["total_notes"] >= 2
    assert stats["period_days"] == 7 and len(stats["registrations_by_day"]) == 7
    assert stats["new_users_last_7_days"] >= 2
    assert sum(d["count"] for d in stats["registrations_by_day"]) == stats["new_users_last_7_days"]
    assert stats["avg_notes_per_user"] == round(stats["total_notes"] / stats["total_users"], 2)
    assert admin.get("/api/admin/stats?days=0").status_code == 422
    assert admin.get("/api/admin/stats?days=1000").status_code == 422


def test_admin_users_only_metadata_and_correct_counts(make_client):
    user_client, email = normal_user(make_client)
    for _ in range(3):
        assert user_client.post("/api/notes", json=fake_note()).status_code == 201

    admin = admin_client(make_client)
    response = admin.get("/api/admin/users?limit=500")
    assert response.status_code == 200
    users = response.json()

    for u in users:
        assert set(u) == {"id", "email", "role", "created_at", "notes_count"}
    mine = next(u for u in users if u["email"] == email)
    assert mine["notes_count"] == 3 and mine["role"] == "user"
    assert next(u for u in users if u["email"] == ADMIN_EMAIL)["role"] == "admin"

    body = response.text.lower()
    for word in FORBIDDEN_WORDS:
        assert word.lower() not in body, word


def test_admin_cannot_read_note_content_of_others(make_client):
    user_client, _ = normal_user(make_client)
    note_id = user_client.post("/api/notes", json=fake_note()).json()["id"]
    admin = admin_client(make_client)
    assert admin.get(f"/api/notes/{note_id}").status_code == 404  # IDOR sigue cerrado, también para admin
    assert all(n["id"] != note_id for n in admin.get("/api/notes").json())
