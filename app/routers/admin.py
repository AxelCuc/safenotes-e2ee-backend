"""Vista de administrador (RBAC). Todo el router exige sesión válida + role == "admin".

Zero-Knowledge intacto: estas consultas solo leen METADATOS (correo, rol, fechas y CONTEOS).
Nunca seleccionan password_hash, kdf_salt, ni la columna ciphertext/iv de las notas, así que
ni siquiera el administrador puede ver contenido. Son de solo lectura (GET), por eso no
requieren token CSRF.
"""
import logging
from datetime import datetime, time, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..database import get_db
from ..deps import require_admin
from ..models import Note, User, utcnow
from ..ratelimit import rate_limit
from ..schemas import AdminStatsOut, AdminUserOut, DailyCount

router = APIRouter(
    prefix="/api/admin",
    tags=["admin"],
    dependencies=[Depends(rate_limit("admin", 60, 60)), Depends(require_admin)],
)
audit = logging.getLogger("safenotes.audit")


@router.get("/stats", response_model=AdminStatsOut)
def stats(
    days: int = Query(14, ge=1, le=90, description="Días hacia atrás para registrations_by_day"),
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    now = utcnow()
    total_users = db.scalar(select(func.count()).select_from(User)) or 0
    total_notes = db.scalar(select(func.count()).select_from(Note)) or 0
    new_7d = db.scalar(
        select(func.count()).select_from(User).where(User.created_at >= now - timedelta(days=7))
    ) or 0

    # Registros por día (UTC). Los días sin registros se devuelven con 0 para que la gráfica no tenga huecos.
    first_day = now.date() - timedelta(days=days - 1)
    rows = db.execute(
        select(func.date(User.created_at), func.count())
        .where(User.created_at >= datetime.combine(first_day, time.min))
        .group_by(func.date(User.created_at))
    ).all()
    per_day = {str(day): count for day, count in rows}
    series = []
    for i in range(days):
        day_str = (first_day + timedelta(days=i)).isoformat()
        series.append(DailyCount(date=day_str, count=per_day.get(day_str, 0)))

    audit.info("admin: %s consultó /api/admin/stats", admin.email)
    return AdminStatsOut(
        total_users=total_users,
        total_notes=total_notes,
        avg_notes_per_user=round(total_notes / total_users, 2) if total_users else 0.0,
        new_users_last_7_days=new_7d,
        period_days=days,
        registrations_by_day=series,
    )


@router.get("/users", response_model=list[AdminUserOut])
def list_users(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0, le=100_000),
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    # Se seleccionan columnas concretas (no la entidad completa): password_hash y kdf_salt
    # ni siquiera salen de la base de datos.
    rows = db.execute(
        select(
            User.id,
            User.email,
            User.role,
            User.created_at,
            func.count(Note.id).label("notes_count"),
        )
        .outerjoin(Note, Note.owner_id == User.id)
        .group_by(User.id)
        .order_by(User.created_at.desc(), User.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    audit.info("admin: %s consultó /api/admin/users (%s filas)", admin.email, len(rows))
    return [
        AdminUserOut(
            id=r.id, email=r.email, role=r.role, created_at=r.created_at, notes_count=r.notes_count
        )
        for r in rows
    ]
