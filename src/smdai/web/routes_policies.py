"""Веб-интерфейс и API: политики маркировки (правила на регулярных выражениях и масках)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from smdai.api.deps import ClientIp, Db, require
from smdai.core.policy import PolicyError, Rule, RuleAction, RuleKind, RuleSyntax
from smdai.db.models import User
from smdai.services import policies
from smdai.services.errors import Invalid, ServiceError
from smdai.services.security import Permission
from smdai.web.routes import Perm, paginate, render

router = APIRouter(include_in_schema=False)
api = APIRouter(prefix="/api/admin/policies", tags=["Политики маркировки"])

PolicyAdmin = Annotated[User, Depends(require(Permission.ADMIN_POLICIES))]


# ---------------------------------------------------------------- веб-интерфейс


HISTORY_PAGE = 20


def _history(request: Request, db, page: int = 0):
    return paginate(
        request,
        lambda limit, offset, as_of: policies.history(db, limit, offset, as_of),
        page,
        HISTORY_PAGE,
        path="/admin/policies/history",
    )


def _rules_block(request: Request, db, **extra) -> HTMLResponse:
    return render(request, "partials/policy_rules.html", policy=policies.current(db), history=_history(request, db), **extra)


@router.get("/admin/policies")
def policies_page(request: Request, _: Perm(Permission.ADMIN_POLICIES), db: Db):
    return render(
        request,
        "admin_policies.html",
        policy=policies.current(db),
        history=_history(request, db),
        presets=policies.PRESETS,
    )


@router.get("/admin/policies/history")
def policies_history(request: Request, _: Perm(Permission.ADMIN_POLICIES), db: Db, page: int = 0):
    return render(request, "partials/policy_history_rows.html", history=_history(request, db, page))


@router.post("/admin/policies/rules")
def policies_add(
    request: Request,
    admin: Perm(Permission.ADMIN_POLICIES),
    db: Db,
    ip: ClientIp,
    title: Annotated[str, Form()] = "",
    kind: Annotated[str, Form()] = "value",
    syntax: Annotated[str, Form()] = "regex",
    pattern: Annotated[str, Form()] = "",
    action: Annotated[str, Form()] = "protect",
):
    try:
        rule = Rule(title.strip() or "Без названия", RuleKind(kind), RuleSyntax(syntax), pattern, RuleAction(action))
        rule.compile()
        policies.add_rule(db, admin, ip, rule)
    except (PolicyError, ValueError) as e:
        return _rules_block(request, db, error=str(e))
    except ServiceError as e:
        return _rules_block(request, db, error=e.message)
    return _rules_block(request, db, message=f"Правило «{rule.title}» добавлено")


@router.post("/admin/policies/presets")
def policies_presets(request: Request, admin: Perm(Permission.ADMIN_POLICIES), db: Db, ip: ClientIp):
    try:
        policies.add_presets(db, admin, ip)
    except ServiceError as e:
        return _rules_block(request, db, error=e.message)
    return _rules_block(request, db, message="Типовые правила добавлены")


@router.post("/admin/policies/rules/{index}")
def policies_change(
    request: Request,
    admin: Perm(Permission.ADMIN_POLICIES),
    db: Db,
    ip: ClientIp,
    index: int,
    action: Annotated[str, Form()],
):
    try:
        if action == "delete":
            policies.remove_rule(db, admin, ip, index)
        else:
            policies.toggle_rule(db, admin, ip, index)
    except ServiceError as e:
        return _rules_block(request, db, error=e.message)
    return _rules_block(request, db, message="Политика обновлена")


@router.post("/admin/policies/test")
def policies_test(
    request: Request,
    _: Perm(Permission.ADMIN_POLICIES),
    db: Db,
    column: Annotated[str, Form()] = "",
    values: Annotated[str, Form()] = "",
):
    samples = [v for v in values.splitlines() if v.strip()][:200]
    results = policies.test_values(policies.current(db), column.strip() or None, samples)
    return render(request, "partials/policy_test.html", results=results, column=column.strip())


# ---------------------------------------------------------------- API


class RuleIn(BaseModel):
    title: str
    kind: RuleKind
    syntax: RuleSyntax
    pattern: str
    action: RuleAction
    enabled: bool = True


class PolicyIn(BaseModel):
    rules: list[RuleIn]
    comment: str = ""


class PolicyOut(BaseModel):
    version: int
    rules: list[RuleIn]


@api.get("", response_model=PolicyOut)
def api_current(_: PolicyAdmin, db: Db):
    p = policies.current(db)
    return PolicyOut(version=p.version, rules=[RuleIn(**r.to_dict()) for r in p.rules])


@api.put("", response_model=PolicyOut)
def api_replace(admin: PolicyAdmin, db: Db, ip: ClientIp, body: PolicyIn):
    """Замена набора правил — создаёт новую версию политики."""
    try:
        rules = [Rule.from_dict(r.model_dump()) for r in body.rules]
    except PolicyError as e:
        raise Invalid(str(e)) from e
    p = policies.save(db, admin, ip, rules, body.comment or "Изменение через API")
    return PolicyOut(version=p.version, rules=[RuleIn(**r.to_dict()) for r in p.rules])
