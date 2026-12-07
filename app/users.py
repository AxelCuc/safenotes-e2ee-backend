"""Creación de usuarios y regla de roles.

Un único lugar crea cuentas: lo usan tanto `POST /api/auth/register` como el seed del
administrador al arrancar, así ambos aplican exactamente el mismo Argon2id, la misma sal
para PBKDF2 (E2EE) y los mismos campos.
"""
from sqlalchemy.orm import Session

from .config import settings
from .models import User
from .schemas import RegisterIn
from .security import hash_password, new_kdf_salt

ROLE_USER = "user"
ROLE_ADMIN = "admin"


def role_for_email(email: str) -> str:
    """Rol que corresponde a un correo: "admin" solo si coincide con ADMIN_EMAIL.

    Ignora mayúsculas y espacios (ADMIN_EMAIL ya viene normalizado desde config.py y los
    correos de la API ya vienen normalizados por Pydantic; aquí se normaliza por seguridad).
    """
    if settings.admin_email and email.strip().lower() == settings.admin_email:
        return ROLE_ADMIN
    return ROLE_USER


def create_user(db: Session, data: RegisterIn, role: str = None) -> User:
    """Crea la cuenta y hace commit. Puede lanzar IntegrityError si el correo ya existe."""
    user = User(
        email=data.email,
        display_name=data.display_name,
        password_hash=hash_password(data.password),  # Argon2id
        kdf_salt=new_kdf_salt(),
        kdf_iterations=settings.kdf_iterations,
        role=role or role_for_email(data.email),
    )
    db.add(user)
    db.commit()
    return user
