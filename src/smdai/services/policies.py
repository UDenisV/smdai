"""Управление политиками маркировки.

Действующая политика — последняя версия. Версии неизменяемы и кэшируются:
верификация перебирает все версии, поэтому изменение правил не мешает
атрибуции файлов, маркированных ранее.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from smdai.core.policy import DEFAULT_POLICY, MarkingPolicy, PolicyError, Rule, RuleAction, RuleKind, RuleSyntax
from smdai.db.models import MarkingPolicyVersion, User
from smdai.services import audit
from smdai.services.audit import Event
from smdai.services.errors import Invalid, NotFound

# Типовые правила для быстрого старта.
PRESETS: list[Rule] = [
    Rule("ФИО", RuleKind.COLUMN, RuleSyntax.GLOB, "*name*", RuleAction.PROTECT),
    Rule("ФИО", RuleKind.COLUMN, RuleSyntax.GLOB, "*фио*", RuleAction.PROTECT),
    Rule("Адреса", RuleKind.COLUMN, RuleSyntax.GLOB, "*address*", RuleAction.PROTECT),
    Rule("Паспорт РФ", RuleKind.VALUE, RuleSyntax.MASK, "9999 999999", RuleAction.PROTECT),
    Rule("СНИЛС", RuleKind.VALUE, RuleSyntax.MASK, "999-999-999 99", RuleAction.PROTECT),
    Rule("Телефон", RuleKind.VALUE, RuleSyntax.REGEX, r"\+7[\s(-]*\d{3}[\s)-]*\d{3}[\s-]*\d{2}[\s-]*\d{2}", RuleAction.PROTECT),
    Rule("Электронная почта", RuleKind.COLUMN, RuleSyntax.GLOB, "*email*", RuleAction.EXCLUDE),
    Rule("Статусы и коды", RuleKind.COLUMN, RuleSyntax.GLOB, "*status*", RuleAction.EXCLUDE),
    Rule("Идентификаторы", RuleKind.COLUMN, RuleSyntax.REGEX, r"(.*_)?(id|uuid|code)", RuleAction.EXCLUDE),
]

# Кэш скомпилированных версий: ключ — (адрес БД, номер и время создания версии),
# чтобы пересозданная база с той же нумерацией не получила чужие правила.
_cache: dict[tuple, MarkingPolicy] = {}


def _build(db: Session, row: MarkingPolicyVersion) -> MarkingPolicy:
    key = (str(db.get_bind().url), row.version, row.created_at.isoformat())
    policy = _cache.get(key)
    if policy is None:
        policy = MarkingPolicy(row.version, [Rule.from_dict(d) for d in row.rules])
        _cache[key] = policy
    return policy


def current(db: Session) -> MarkingPolicy:
    row = db.scalar(select(MarkingPolicyVersion).order_by(MarkingPolicyVersion.version.desc()).limit(1))
    return _build(db, row) if row else DEFAULT_POLICY


def get(db: Session, version: int) -> MarkingPolicy:
    if version == 0:
        return DEFAULT_POLICY
    row = db.get(MarkingPolicyVersion, version)
    if row is None:
        raise NotFound(f"Версия политики {version} не найдена")
    return _build(db, row)


def all_versions(db: Session) -> list[MarkingPolicy]:
    """Все версии — для верификации файлов, маркированных при любой из них."""
    return [_build(db, r) for r in db.scalars(select(MarkingPolicyVersion).order_by(MarkingPolicyVersion.version))]


def history(db: Session, limit: int = 50, offset: int = 0, until: datetime | None = None) -> list[MarkingPolicyVersion]:
    q = select(MarkingPolicyVersion).order_by(MarkingPolicyVersion.version.desc())
    if until:
        q = q.where(MarkingPolicyVersion.created_at <= until)
    return list(db.scalars(q.limit(limit).offset(offset)).unique())


def save(db: Session, admin: User, ip: str | None, rules: list[Rule], comment: str) -> MarkingPolicy:
    for r in rules:
        try:
            r.compile()
        except PolicyError as e:
            raise Invalid(f"Правило «{r.title}»: {e}") from e
    row = MarkingPolicyVersion(rules=[r.to_dict() for r in rules], comment=comment, created_by_id=admin.id)
    db.add(row)
    db.flush()
    audit.record(
        db, Event.POLICY_CHANGED, user=admin, ip=ip, version=row.version, comment=comment, rules=len(rules)
    )
    db.commit()
    return _build(db, row)


def add_rule(db: Session, admin: User, ip: str | None, rule: Rule) -> MarkingPolicy:
    rules = list(current(db).rules)
    rules.append(rule)
    return save(db, admin, ip, rules, f"Добавлено правило «{rule.title}»")


def add_presets(db: Session, admin: User, ip: str | None) -> MarkingPolicy:
    rules = list(current(db).rules)
    known = {(r.kind, r.syntax, r.pattern) for r in rules}
    added = [p for p in PRESETS if (p.kind, p.syntax, p.pattern) not in known]
    if not added:
        raise Invalid("Типовые правила уже добавлены")
    return save(db, admin, ip, rules + added, f"Добавлены типовые правила ({len(added)})")


def remove_rule(db: Session, admin: User, ip: str | None, index: int) -> MarkingPolicy:
    rules = list(current(db).rules)
    if not 0 <= index < len(rules):
        raise NotFound("Правило не найдено")
    removed = rules.pop(index)
    return save(db, admin, ip, rules, f"Удалено правило «{removed.title}»")


def toggle_rule(db: Session, admin: User, ip: str | None, index: int) -> MarkingPolicy:
    rules = list(current(db).rules)
    if not 0 <= index < len(rules):
        raise NotFound("Правило не найдено")
    r = rules[index]
    rules[index] = Rule(r.title, r.kind, r.syntax, r.pattern, r.action, not r.enabled)
    return save(db, admin, ip, rules, f"Правило «{r.title}» {'включено' if not r.enabled else 'отключено'}")


@dataclass
class TestResult:
    value: str
    rules: list[Rule]
    carrier: bool
    reason: str


def test_values(policy: MarkingPolicy, column: str | None, values: list[str]) -> list[TestResult]:
    """Проверка правил на примерах значений (для администратора)."""
    out = []
    for v in values:
        rules = [policy.rules[i] for i in policy.matches(v, column)]
        actions = {r.action for r in rules}
        carrier = policy.eligible(v, column)
        if RuleAction.EXCLUDE in actions:
            reason = "не изменяется (правило)"
        elif RuleAction.PROTECT in actions:
            reason = "маркируется обязательно (правило)"
        else:
            reason = "маркируется (эвристика)" if carrier else "не маркируется (эвристика)"
        out.append(TestResult(v, rules, carrier, reason))
    return out


test_values.__test__ = False  # не тест pytest
