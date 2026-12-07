"""Tareas de arranque: migración de la BD y creación/aseguramiento de la cuenta admin.

Por qué existe:
- `Base.metadata.create_all()` crea tablas que NO existen, pero no agrega columnas a una tabla
  que ya existe. Si ya hay un `safenotes.db` de la versión anterior, aquí se le añade `role`.
- En Render (plan gratuito) la base SQLite puede reiniciarse. Como la cuenta admin se define con
  las variables de entorno ADMIN_EMAIL y ADMIN_PASSWORD, se vuelve a crear sola en cada arranque.
"""
import logging

from pydantic import ValidationError
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import IntegrityError

from .config import settings
from .database import SessionLocal, engine
from .models import User
from .schemas import RegisterIn
from .users import ROLE_ADMIN, create_user

audit = logging.getLogger("safenotes.audit")


def run_migrations(bind=engine) -> bool:
    """Agrega la columna `users.role` si la tabla viene de una versión anterior.

    Devuelve True si hizo el cambio. Es idempotente: se puede llamar en cada arranque.
    """
    inspector = inspect(bind)
    if "users" not in inspector.get_table_names():
        return False  # tabla nueva: create_all ya la crea con `role`
    columns = {col["name"] for col in inspector.get_columns("users")}
    if "role" in columns:
        return False
    with bind.begin() as conn:
        conn.execute(text("ALTER TABLE users ADD COLUMN role VARCHAR(16) NOT NULL DEFAULT 'user'"))
    audit.info("migración: se agregó la columna users.role")
    return True


def ensure_admin_user(session_factory=SessionLocal, email=None, password=None) -> None:
    """Seed seguro de la cuenta de administrador.

    - Sin ADMIN_EMAIL: no hace nada.
    - Si la cuenta no existe y hay ADMIN_PASSWORD válida: la crea con la misma lógica que /register.
    - Si la cuenta ya existe: solo se asegura de que su rol sea "admin" (no cambia su contraseña).
    - La contraseña NUNCA se escribe en los logs.
    """
    email = settings.admin_email if email is None else email.strip().lower()
    password = settings.admin_password if password is None else password
    if not email:
        return

    with session_factory() as db:
        user = db.scalar(select(User).where(User.email == email))

        if user is None:
            if not password:
                audit.warning("seed admin omitido: ADMIN_EMAIL está definido pero falta ADMIN_PASSWORD")
                return
            try:
                data = RegisterIn(email=email, display_name="Administrador", password=password)
            except ValidationError:
                # No se registra el detalle del error: podría incluir el valor recibido.
                audit.error(
                    "seed admin omitido: ADMIN_EMAIL o ADMIN_PASSWORD no cumplen la política "
                    "de validación (la contraseña necesita 12+ caracteres con mayúscula, minúscula, "
                    "número y símbolo, sin espacios)"
                )
                return
            try:
                create_user(db, data, role=ROLE_ADMIN)
            except IntegrityError:
                # Otro proceso la creó al mismo tiempo (varios workers): seguimos y verificamos el rol.
                db.rollback()
                user = db.scalar(select(User).where(User.email == email))
            else:
                audit.info("seed: cuenta de administrador creada (%s)", email)
                return

        if user is not None and user.role != ROLE_ADMIN:
            user.role = ROLE_ADMIN
            db.commit()
            audit.info("rol admin asegurado para %s (coincide con ADMIN_EMAIL)", email)
