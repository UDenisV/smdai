"""Разбор JSON с сохранением исходного представления.

Токенизатор не строит дерево, а лишь размечает исходный текст:
  * строки: [", содержимое, "]; строка-значение (не ключ) — TextSlot;
  * разделители , и : — за каждым идёт фрагмент горизонтальных пробелов
    (StructSlot WS). Пробелы между токенами JSON семантически незначимы.
Токенизатор устойчив к обрывкам JSON (фрагмент, найденный в утечке).
"""

from __future__ import annotations

import json
import re

from smdai.core.formats.base import DataFormat, Document, Eligible, FormatError, SlotKind, StructSlot, TextSlot, default_eligible
from smdai.core.textutil import Escape

_TOKEN = re.compile(r'"((?:[^"\\]|\\.)*)"|([,:])([ \t]*)|[^",:]+|"', re.S)
_KEY_FOLLOWS = re.compile(r"\s*:")


def _decoded(content: str) -> str:
    if "\\" not in content:
        return content
    try:
        return json.loads(f'"{content}"')
    except ValueError:
        return content


def parse_json(text: str, eligible: Eligible = default_eligible) -> Document:
    doc = Document(DataFormat.JSON)
    parts = doc.parts
    last_key: str | None = None  # имя поля для значения — ближайший предшествующий ключ
    for m in _TOKEN.finditer(text):
        content, sep = m.group(1), m.group(2)
        if content is not None:
            base = len(parts)
            parts += ['"', content, '"']
            if _KEY_FOLLOWS.match(text, m.end()) is not None:
                last_key = _decoded(content)
            elif eligible(_decoded(content), last_key):
                doc.text_slots.append(TextSlot(base + 1, Escape.BACKSLASH))
        elif sep is not None:
            parts.append(sep)
            doc.struct_slots.append(StructSlot(SlotKind.WS, len(parts)))
            parts.append(m.group(3))
        else:
            parts.append(m.group(0))
    return doc


def validate_json(text: str) -> object:
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        reason = next((ru for en, ru in _JSON_REASONS.items() if e.msg.startswith(en)), e.msg)
        raise FormatError(f"Некорректный JSON: {reason} (строка {e.lineno}, позиция {e.colno})") from e
    except ValueError as e:
        raise FormatError(f"Некорректный JSON: {e}") from e


# сообщения стандартного парсера json → понятный текст для интерфейса
_JSON_REASONS = {
    "Expecting ',' delimiter": "ожидается запятая",
    "Expecting ':' delimiter": "ожидается двоеточие",
    "Expecting value": "ожидается значение",
    "Expecting property name enclosed in double quotes": "имя поля должно быть в двойных кавычках",
    "Unterminated string starting at": "незакрытая строка",
    "Extra data": "лишние данные после конца документа",
    "Invalid control character at": "недопустимый управляющий символ",
    "Invalid \\escape": "недопустимая escape-последовательность",
    "Invalid \\uXXXX escape": "недопустимая escape-последовательность \\uXXXX",
    "Illegal trailing comma before end of object": "лишняя запятая перед концом объекта",
    "Illegal trailing comma before end of array": "лишняя запятая перед концом массива",
}
