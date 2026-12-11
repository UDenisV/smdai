"""Политики маркировки: правила на основе регулярных выражений и масок данных.

Правило определяет тип контента и действие с ним:
  * PROTECT — конфиденциальный контент, маркировать обязательно (значение
    становится носителем, даже если эвристика сочла бы его кодом или числом);
  * EXCLUDE — служебные данные, не изменять никогда (имеет приоритет).

Правило проверяет либо имя поля (столбец CSV, ключ JSON, столбец в INSERT/COPY),
либо само значение. Синтаксис шаблона:
  * regex — регулярное выражение (значение должно совпасть целиком);
  * mask  — маска данных: 9 — цифра, A — буква, X — буква или цифра,
            ? — любой символ, * — любая последовательность, \\ — экранирование;
  * glob  — шаблон имени поля: * и ?, без учёта регистра.

Решение принимается по канонической форме значения (без невидимых символов,
гомоглифы приведены к латинице), поэтому набор носителей в исходном и
маркированном файлах совпадает.
"""

from __future__ import annotations

import fnmatch
import re
from collections import Counter
from dataclasses import dataclass, field
from enum import StrEnum

from smdai.core.textutil import canonical, is_text_value


class RuleKind(StrEnum):
    COLUMN = "column"
    VALUE = "value"


class RuleSyntax(StrEnum):
    REGEX = "regex"
    MASK = "mask"
    GLOB = "glob"


class RuleAction(StrEnum):
    PROTECT = "protect"
    EXCLUDE = "exclude"


# сообщения модуля re → понятный текст для интерфейса
_REGEX_REASONS = {
    "missing ), unterminated subpattern": "не закрыта скобка «(»",
    "unbalanced parenthesis": "лишняя закрывающая скобка «)»",
    "unterminated character set": "не закрыта квадратная скобка «[»",
    "nothing to repeat": "квантификатор (* + ? {}) не к чему применить",
    "multiple repeat": "два квантификатора подряд",
    "bad escape": "недопустимая escape-последовательность",
    "bad character range": "неверный диапазон символов",
    "missing ), unterminated name": "не закрыто имя группы",
    "unknown extension": "неизвестная конструкция (?…)",
    "look-behind requires fixed-width pattern": "просмотр назад должен иметь фиксированную длину",
}


class PolicyError(ValueError):
    """Некорректное правило."""


def mask_to_regex(mask: str) -> str:
    out, escaped = [], False
    for ch in mask:
        if escaped:
            out.append(re.escape(ch))
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == "9":
            out.append(r"\d")
        elif ch == "A":
            out.append(r"[^\W\d_]")
        elif ch == "X":
            out.append(r"[^\W_]")
        elif ch == "?":
            out.append(".")
        elif ch == "*":
            out.append(".*")
        else:
            out.append(re.escape(ch))
    return "".join(out)


@dataclass(frozen=True)
class Rule:
    title: str  # тип контента, например «Паспорт РФ»
    kind: RuleKind
    syntax: RuleSyntax
    pattern: str
    action: RuleAction
    enabled: bool = True

    def compile(self) -> re.Pattern[str]:
        if not self.pattern.strip():
            raise PolicyError("Пустой шаблон")
        if self.kind is RuleKind.COLUMN and self.syntax is RuleSyntax.MASK:
            raise PolicyError("Для имени поля используйте glob или regex")
        if self.kind is RuleKind.VALUE and self.syntax is RuleSyntax.GLOB:
            raise PolicyError("Для значения используйте regex или маску")
        if self.syntax is RuleSyntax.REGEX:
            source = self.pattern
        elif self.syntax is RuleSyntax.MASK:
            source = mask_to_regex(self.pattern)
        else:
            source = fnmatch.translate(self.pattern)
        flags = re.IGNORECASE if self.kind is RuleKind.COLUMN else 0
        try:
            return re.compile(source, flags | re.DOTALL)
        except re.error as e:
            reason = next((ru for en, ru in _REGEX_REASONS.items() if e.msg.startswith(en)), e.msg)
            where = f" (позиция {e.pos + 1})" if e.pos is not None and self.syntax is RuleSyntax.REGEX else ""
            raise PolicyError(f"Ошибка в регулярном выражении: {reason}{where}") from e

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "kind": self.kind.value,
            "syntax": self.syntax.value,
            "pattern": self.pattern,
            "action": self.action.value,
            "enabled": self.enabled,
        }

    @classmethod
    def from_dict(cls, d: dict) -> Rule:
        try:
            return cls(
                title=str(d.get("title") or "").strip() or "Без названия",
                kind=RuleKind(d["kind"]),
                syntax=RuleSyntax(d["syntax"]),
                pattern=str(d["pattern"]),
                action=RuleAction(d["action"]),
                enabled=bool(d.get("enabled", True)),
            )
        except (KeyError, ValueError) as e:
            raise PolicyError(f"Некорректное описание правила: {e}") from e


@dataclass
class MarkingPolicy:
    """Неизменяемая версия политики. version 0 — встроенная эвристика без правил."""

    version: int = 0
    rules: list[Rule] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._compiled = [(i, r, r.compile()) for i, r in enumerate(self.rules) if r.enabled]
        self._cache: dict[tuple[str, str | None], bool] = {}

    @property
    def is_default(self) -> bool:
        return not self._compiled

    def matches(self, value: str, column: str | None) -> list[int]:
        """Индексы правил, которым соответствует значение (для классификации контента)."""
        c = canonical(value).strip()
        hits = []
        for i, rule, rx in self._compiled:
            target = column if rule.kind is RuleKind.COLUMN else c
            if target is not None and rx.fullmatch(target):
                hits.append(i)
        return hits

    def eligible(self, value: str, column: str | None = None) -> bool:
        """Может ли значение служить носителем текстовых методов маркировки."""
        if not self._compiled:
            return is_text_value(value)
        key = (value, column)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        hits = self.matches(value, column)
        actions = {self.rules[i].action for i in hits}
        if RuleAction.EXCLUDE in actions:
            result = False
        elif RuleAction.PROTECT in actions:
            result = bool(canonical(value).strip())
        else:
            result = is_text_value(value)
        if len(self._cache) < 200_000:
            self._cache[key] = result
        return result

    def fingerprint(self) -> tuple:
        """Набор действующих правил — версии с одинаковыми правилами дают одинаковые носители."""
        return tuple((r.kind, r.syntax, r.pattern, r.action) for r in self.rules if r.enabled)


DEFAULT_POLICY = MarkingPolicy()


class ContentClassifier:
    """Обёртка для анализа файла: считает срабатывания правил по всем значениям."""

    def __init__(self, policy: MarkingPolicy):
        self.policy = policy
        self.hits: Counter[int] = Counter()

    def __call__(self, value: str, column: str | None = None) -> bool:
        if not self.policy.is_default and value.strip():
            for i in self.policy.matches(value, column):
                self.hits[i] += 1
        return self.policy.eligible(value, column)

    def report(self) -> list[tuple[Rule, int]]:
        return [(self.policy.rules[i], n) for i, n in sorted(self.hits.items())]
