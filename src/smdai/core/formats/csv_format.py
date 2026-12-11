"""Разбор CSV (RFC 4180) с сохранением исходного представления.

Каждое поле хранится как 4 фрагмента: [открывающая кавычка, содержимое,
закрывающая кавычка, разделитель]. Для поля без кавычек кавычки — пустые
строки. Это позволяет переключать необязательные кавычки (структурный
носитель) и редактировать содержимое, не трогая остальной текст.
"""

from __future__ import annotations

import csv
import io
import re

from smdai.core.formats.base import DataFormat, Document, Eligible, FormatError, SlotKind, StructSlot, TextSlot, default_eligible
from smdai.core.textutil import Escape

_CANDIDATE_DELIMITERS = ",;\t|"


def sniff_delimiter(text: str) -> str:
    """Разделитель — самый частый кандидат в первой строке вне кавычек."""
    head = re.sub(r'"(?:[^"]|"")*"', "", text[:65536]).splitlines()
    first = head[0] if head else ""
    counts = {d: first.count(d) for d in _CANDIDATE_DELIMITERS}
    best = max(counts, key=counts.get)
    return best if counts[best] else ","


def _field_regex(d: str) -> re.Pattern[str]:
    d = re.escape(d)
    # поле в кавычках принимается, только если за ним идёт разделитель/конец строки,
    # иначе (например "abc"x) поле разбирается «как есть» без кавычек
    return re.compile(rf'"((?:[^"]|"")*)"(?=[{d}\r\n]|\Z)|([^{d}\r\n]*)')


def _struct_eligible(value: str, d: str) -> bool:
    """Можно ли безопасно снять/поставить кавычки, не меняя значение поля."""
    return (
        value != ""  # для PostgreSQL COPY "" и пустое поле различаются (строка / NULL)
        and value == value.strip()
        and d not in value
        and not any(ch in value for ch in '"\r\n')
    )


_EOL = re.compile(r"\r\n|\n|\r")


def parse_csv(
    text: str,
    delimiter: str | None = None,
    has_header: bool = True,
    eligible: Eligible = default_eligible,
    columns: list[str] | None = None,
) -> Document:
    """columns — имена столбцов для фрагмента без заголовка (порции выгрузки из СУБД)."""
    d = delimiter or sniff_delimiter(text)
    rx = _field_regex(d)
    doc = Document(DataFormat.CSV)
    parts, text_slots, struct_slots = doc.parts, doc.text_slots, doc.struct_slots
    n = len(text)
    pos = row = 0
    names: list[str] = list(columns or [])
    col = 0

    def add_field(content: str, quoted: bool, sep: str) -> None:
        nonlocal col
        value = content.replace('""', '"') if quoted else content
        q = '"' if quoted else ""
        base = len(parts)
        parts.extend((q, content, q, sep))
        if _struct_eligible(value, d):
            struct_slots.append(StructSlot(SlotKind.QUOTE, base))
        if row == 0 and has_header:
            names.append(value.strip())
        elif eligible(value, names[col] if col < len(names) else None):
            text_slots.append(TextSlot(base + 1, Escape.DOUBLE_QUOTE if quoted else Escape.NONE))
        col = 0 if sep not in ("", d) else col + 1

    while pos < n:
        eol = _EOL.search(text, pos)
        line_end = eol.start() if eol else n
        if text.find('"', pos, line_end) < 0:
            # быстрый путь: запись без кавычек
            fields = text[pos:line_end].split(d)
            last = len(fields) - 1
            for i, value in enumerate(fields):
                add_field(value, False, d if i < last else (eol.group() if eol else ""))
            pos = eol.end() if eol else n
            row += 1
            continue
        # общий путь: поля в кавычках могут содержать разделители и переводы строк
        while True:
            m = rx.match(text, pos)
            quoted = m.group(1) is not None
            pos = m.end()
            if pos < n and text[pos] == d:
                add_field(m.group(1) if quoted else m.group(2), quoted, d)
                pos += 1
                continue
            sep = "" if pos >= n else ("\r\n" if text.startswith("\r\n", pos) else text[pos])
            add_field(m.group(1) if quoted else m.group(2), quoted, sep)
            pos += len(sep)
            row += 1
            break
    return doc


def read_rows(text: str) -> list[list[str]]:
    """Строки CSV с точки зрения стандартного парсера (для проверок)."""
    try:
        return list(csv.reader(io.StringIO(text, newline=""), delimiter=sniff_delimiter(text), strict=True))
    except csv.Error as e:
        msg = str(e)
        reason = next((ru for en, ru in _CSV_REASONS.items() if en in msg), f"ошибка разбора ({msg})")
        raise FormatError(f"CSV: {reason}") from e


# сообщения модуля csv → понятный текст для интерфейса
_CSV_REASONS = {
    "expected after '\"'": "после закрывающей кавычки ожидается разделитель",
    "unexpected end of data": "файл обрывается внутри значения в кавычках",
    "field larger than field limit": "слишком длинное значение поля",
    "new-line character seen in unquoted field": "перевод строки внутри значения без кавычек",
    "line contains NUL": "файл содержит нулевые байты — вероятно, это не текстовый CSV",
}


def validate_csv(text: str) -> None:
    rows = read_rows(text)
    if not rows:
        raise FormatError("CSV: файл пуст")
    widths = {len(r) for r in rows if r}
    if len(widths) > 1:
        raise FormatError(f"CSV: разное число полей в строках ({min(widths)}–{max(widths)})")
