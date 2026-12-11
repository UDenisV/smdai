"""Инициализация при запуске: схема БД, роли, администратор, проверка целостности."""

from __future__ import annotations

import logging

from sqlalchemy import select

from smdai.db.models import Base, IpWhitelistEntry, Role, User
from smdai.db.upgrade import upgrade_schema
from smdai.services.admin import run_integrity_check
from smdai.services.context import AppContext
from smdai.services.exports import recover_interrupted
from smdai.services.maintenance import ensure_tasks
from smdai.services.monitoring import DEFAULT_WHITELIST
from smdai.services.security import ROLE_PERMISSIONS, ROLE_TITLES, RoleName, hash_password

log = logging.getLogger("smdai")


def bootstrap(ctx: AppContext) -> None:
    upgrade_schema(ctx.db.engine)
    Base.metadata.create_all(ctx.db.engine)
    with ctx.db.sessions() as db:
        # роли и их права синхронизируются с кодом при каждом запуске
        for name, perms in ROLE_PERMISSIONS.items():
            role = db.scalar(select(Role).where(Role.name == name.value))
            if role is None:
                role = Role(name=name.value)
                db.add(role)
            role.title = ROLE_TITLES[name]
            role.permissions = sorted(p.value for p in perms)
        db.flush()

        if db.scalar(select(User).limit(1)) is None:
            password = ctx.settings.bootstrap_admin_password
            if not password:
                raise RuntimeError("Первый запуск: задайте SMDAI_BOOTSTRAP_ADMIN_PASSWORD")
            admin_role = db.scalar(select(Role).where(Role.name == RoleName.ADMIN.value))
            db.add(
                User(
                    username=ctx.settings.bootstrap_admin_username,
                    full_name="Администратор системы",
                    password_hash=hash_password(password),
                    role=admin_role,
                )
            )
            log.info("Создана учётная запись администратора %s", ctx.settings.bootstrap_admin_username)

        if db.scalar(select(IpWhitelistEntry).limit(1)) is None:
            db.add_all(IpWhitelistEntry(cidr=c, description=d) for c, d in DEFAULT_WHITELIST)
        db.commit()

        recovered = recover_interrupted(db)
        if recovered:
            log.warning("Прервано выгрузок при остановке сервера: %d (доступно возобновление)", recovered)

        ensure_tasks(db)

      
        result = run_integrity_check(ctx, db, None, None, trigger="startup")
        if not (result.registry_ok and result.audit_ok):
            log.critical("Нарушена целостность реестра/журнала: %s", result)
