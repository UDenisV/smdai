"""Текстовые примитивы маркировки: алфавиты носителей и эвристики.

Здесь собраны:
  * алфавит невидимых символов (метод «невидимые символы»);
  * таблица гомоглифов латиница/кириллица (метод «стеганография»);
  * каноническая форма строки, инвариантная к маркировке — по ней
    принимаются все решения о пригодности значения, поэтому набор носителей
    в исходном и маркированном документах совпадает;
  * разбор escape-последовательностей внутри строковых литералов, чтобы
    не повредить синтаксис (\\u00e9 в JSON, '' в SQL, "" в CSV).
"""

from __future__ import annotations

import functools
import re
from enum import StrEnum

# ---------------------------------------------------------------- невидимые символы

ZW_START = "\u2062"  # INVISIBLE TIMES — начало кадра
ZW_END = "\u2063"  # INVISIBLE SEPARATOR — конец кадра
ZW_SYMBOLS = "\u200b\u200c\u200d\u2060"  # 4 символа = 2 бита на символ
ZW_ALL = ZW_START + ZW_END + ZW_SYMBOLS + "\ufeff"

# ---------------------------------------------------------------- гомоглифы

_LATIN = "aceopxyABCEHKMOPTX"
_CYRILLIC = "асеорхуАВСЕНКМОРТХ"
LATIN_TO_CYR = dict(zip(_LATIN, _CYRILLIC))
CYR_TO_LATIN = dict(zip(_CYRILLIC, _LATIN))
HOMOGLYPHS = frozenset(_LATIN + _CYRILLIC)

# Каноническая форма: невидимые символы удаляются, гомоглифы приводятся к латинице.
_CANON_TABLE = str.maketrans({**{c: None for c in ZW_ALL}, **CYR_TO_LATIN})


def canonical(text: str) -> str:
    return text.translate(_CANON_TABLE)


# Экранированные \uXXXX-формы наших символов (после json.dumps(ensure_ascii=True)).
_ESCAPED_MARK_CHARS = re.compile(
    r"\\u(" + "|".join(f"{ord(c):04x}" for c in ZW_ALL + _CYRILLIC) + ")",
    re.IGNORECASE,
)


def normalize_for_detection(text: str) -> str:
    """Раскрывает \\uXXXX-экранирование маркерных символов перед поиском."""
    return _ESCAPED_MARK_CHARS.sub(lambda m: chr(int(m.group(1), 16)), text)


# ---------------------------------------------------------------- пригодность значения

_NOT_TEXT = re.compile(
    "|".join(
        [
            r"[\w.+-]+@[\w-]+(\.[\w-]+)+",  # e-mail
            r"[a-z][a-z0-9+.-]*://\S+",  # URL
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",  # UUID
            r"\d{4}-\d{2}-\d{2}([ T][\d:.+\-Z]*)?",  # дата/время ISO
            r"[+-]?(\d+([.,]\d*)?|[.,]\d+)([eE][+-]?\d+)?",  # число
            r"(0x)?[0-9a-f]+",  # hex
            r"true|false|null|none|nan",
        ]
    ),
    re.I,
)
_HAS_LETTER = re.compile(r"[^\W\d_]")
_IDENT_CHARS = re.compile(r"[\d_/\\.@:#=]")


@functools.lru_cache(maxsize=1 << 16)
def is_text_value(value: str) -> bool:
    """Похоже ли значение на человекочитаемый текст, который безопасно маркировать.

    Не маркируются идентификаторы, коды, e-mail, URL, даты, числа, а также
    одиночные слова в нижнем/верхнем регистре (обычно это значения-перечисления
    вроде 'active' или коды вроде 'RUB', от которых зависит логика приложений).
    Результат кэшируется: в реальных выгрузках значения часто повторяются.
    """
    c = canonical(value).strip()
    if len(c) < 3 or not _HAS_LETTER.search(c) or _NOT_TEXT.fullmatch(c):
        return False
    if " " not in c and not any(ch.isspace() for ch in c):
        if _IDENT_CHARS.search(c):
            return False  # user_42, AB-123, report.pdf, C:\path
        if c.islower() or c.isupper():
            return False  # active, RUB
    return True


# ---------------------------------------------------------------- escape-последовательности


class Escape(StrEnum):
    NONE = "none"
    BACKSLASH = "backslash"  # JSON-строки, E'..' и COPY в PostgreSQL
    DOUBLE_QUOTE = "double_quote"  # CSV: "" внутри кавычек
    DOUBLE_APOS = "double_apos"  # SQL: '' внутри '...'


_ESCAPE_RE = {
    Escape.BACKSLASH: re.compile(
        r"\\(u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|x[0-9a-fA-F]{1,2}|[0-7]{1,3}|.)", re.S
    ),
    Escape.DOUBLE_QUOTE: re.compile(r'""'),
    Escape.DOUBLE_APOS: re.compile(r"''"),
}


def escape_spans(raw: str, escape: Escape) -> list[tuple[int, int]]:
    rx = _ESCAPE_RE.get(escape)
    return [m.span() for m in rx.finditer(raw)] if rx else []


def plain_mask(raw: str, escape: Escape) -> list[bool]:
    """True для символов, не входящих в escape-последовательности."""
    mask = [True] * len(raw)
    for start, end in escape_spans(raw, escape):
        for i in range(start, end):
            mask[i] = False
    return mask


def safe_insert_index(raw: str, escape: Escape) -> int:
    """Позиция для вставки невидимого кадра: после первого пробела или в середине.

    Позиция никогда не попадает внутрь escape-последовательности и не стоит
    на краях строки (кадр переживает trim/strip).
    """
    spans = escape_spans(raw, escape)

    def inside(i: int) -> bool:
        return any(s < i < e for s, e in spans)

    space = next((i + 1 for i, ch in enumerate(raw) if ch == " " and not inside(i + 1) and 0 < i < len(raw) - 1), None)
    if space is not None:
        return space
    for i in range(len(raw) // 2, len(raw)):
        if i > 0 and not inside(i):
            return i
    return len(raw)
