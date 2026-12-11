"""Разбор SQL-дампов (диалект PostgreSQL) с сохранением исходного текста.

Лексер распознаёт комментарии, строковые литералы ('..', E'..', $$..$$),
идентификаторы в кавычках — внутри них ничего не считается разделителем.
Всё остальное (ключевые слова, числа, скобки, пробелы) поглощается крупными
«неинтересными» фрагментами — так лексер работает в разы быстрее.

Носители:
  * StructSlot WS — горизонтальные пробелы после каждой запятой вне
    литералов и комментариев (семантически незначимы);
  * TextSlot — строковые литералы только внутри операторов INSERT и поля
    блоков данных COPY ... FROM stdin (формат pg_dump). Литералы в DDL и
    служебных командах (SET client_encoding = 'UTF8' и т.п.) не трогаются.
"""

from __future__ import annotations

import re

from smdai.core.formats.base import DataFormat, Document, Eligible, FormatError, SlotKind, StructSlot, TextSlot, default_eligible
from smdai.core.textutil import Escape

_TOKEN = re.compile(
    r"""
     (?P<run>[^,;'"$\-/]+)
    |(?P<comma>,[ \t]*)
    |(?P<str>'(?:[^']|'')*')
    |(?P<semi>;)
    |(?P<lc>--[^\r\n]*)
    |(?P<bc>/\*.*?\*/)
    |(?P<dollar>\$\$.*?\$\$|\$(?P<tag>[A-Za-z_]\w*)\$.*?\$(?P=tag)\$)
    |(?P<qid>"(?:[^"]|"")*")
    |(?P<other>.)
    """,
    re.S | re.X,
)
_ESTR = re.compile(r"'((?:[^'\\]|\\.|'')*)'", re.S)
_WORD = re.compile(r"[A-Za-z_]\w*")
_COPY_STDIN = re.compile(r"\bFROM\s+STDIN\b", re.I)
_DOLLAR_OPEN = re.compile(r"\$(?:[A-Za-z_]\w*)?\$")
_COPY_END = re.compile(r"^\\\.\r?$", re.M)
_NAME = r'(?:"(?:[^"]|"")*"|[\w$]+)'
_INSERT_HEAD = re.compile(rf"INSERT\s+INTO\s+{_NAME}(?:\s*\.\s*{_NAME})?\s*\(([^)]*)\)\s*VALUES", re.I | re.S)
_COPY_HEAD = re.compile(rf"COPY\s+{_NAME}(?:\s*\.\s*{_NAME})?\s*\(([^)]*)\)\s*FROM", re.I | re.S)


def _column_list(raw: str) -> list[str]:
    names = []
    for item in raw.split(","):
        item = item.strip()
        if item.startswith('"') and item.endswith('"') and len(item) >= 2:
            item = item[1:-1].replace('""', '"')
        names.append(item)
    return names


def _is_estring_prefix(text: str, quote: int) -> bool:
    """Литерал вида E'...' (с backslash-экранированием)."""
    return (
        quote > 0
        and text[quote - 1] in "eE"
        and (quote == 1 or not (text[quote - 2].isalnum() or text[quote - 2] == "_"))
    )


def parse_sql(text: str, eligible: Eligible = default_eligible) -> Document:
    doc = Document(DataFormat.SQL)
    parts = doc.parts
    text_slots, struct_slots = doc.text_slots, doc.struct_slots
    n = len(text)
    pos = stmt_start = 0
    first_word: str | None = None
    # INSERT INTO t (a, b, c) VALUES (...): имя столбца строкового литерала по его позиции в кортеже
    insert_cols: list[str] = []
    values_at = n
    depth = idx = 0
    while pos < n:
        m = _TOKEN.match(text, pos)
        kind = m.lastgroup
        tok = m.group(0)
        if kind == "run":
            if first_word is None:
                w = _WORD.search(tok)
                if w:
                    first_word = w.group(0).upper()
                    head = _INSERT_HEAD.match(text, pos + w.start()) if first_word == "INSERT" else None
                    if head:
                        insert_cols, values_at = _column_list(head.group(1)), head.end()
            if m.end() > values_at and ("(" in tok or ")" in tok):
                for i in range(max(0, values_at - pos), len(tok)):
                    if tok[i] == "(":
                        depth += 1
                        if depth == 1:
                            idx = 0
                    elif tok[i] == ")":
                        depth -= 1
            parts.append(tok)
        elif kind == "comma":
            if pos >= values_at and depth == 1:
                idx += 1
            parts.append(",")
            struct_slots.append(StructSlot(SlotKind.WS, len(parts)))
            parts.append(tok[1:])
        elif kind == "str":
            if _is_estring_prefix(text, pos):
                em = _ESTR.match(text, pos)
                if em is None:
                    doc.errors.append("SQL: незакрытый строковый литерал")
                    parts.append(text[pos:])
                    break
                content, escape, m = em.group(1), Escape.BACKSLASH, em
            else:
                content, escape = tok[1:-1], Escape.DOUBLE_APOS
            base = len(parts)
            parts += ["'", content, "'"]
            if first_word == "INSERT":
                column = insert_cols[idx] if pos >= values_at and depth == 1 and idx < len(insert_cols) else None
                if eligible(content.replace("''", "'"), column):
                    text_slots.append(TextSlot(base + 1, escape))
        elif kind == "semi":
            parts.append(";")
            is_copy = first_word == "COPY" and _COPY_STDIN.search(text, stmt_start, pos)
            copy_head = _COPY_HEAD.search(text, stmt_start, pos) if is_copy else None
            first_word = None
            insert_cols, values_at, depth, idx = [], n, 0, 0
            stmt_start = m.end()
            if is_copy:
                cols = _column_list(copy_head.group(1)) if copy_head else []
                stmt_start = _copy_block(text, m.end(), doc, eligible, cols)
                pos = stmt_start
                continue
        else:
            if kind == "other" and (tok == "'" or (tok == "$" and _DOLLAR_OPEN.match(text, pos))):
                doc.errors.append("SQL: незакрытый строковый литерал")
            parts.append(tok)
        pos = m.end()
    return doc


def _copy_block(text: str, pos: int, doc: Document, eligible: Eligible, columns: list[str]) -> int:
    """Блок данных COPY ... FROM stdin: строки с полями через TAB до строки '\\.'."""
    parts = doc.parts
    nl = text.find("\n", pos)
    if nl < 0:
        return pos
    parts.append(text[pos : nl + 1])  # остаток строки с командой COPY
    end = _COPY_END.search(text, nl + 1)
    stop = end.start() if end else len(text)
    for line in text[nl + 1 : stop].splitlines(keepends=True):
        body = line.rstrip("\r\n")
        for i, value in enumerate(body.split("\t")):
            if i:
                parts.append("\t")
            if eligible(value, columns[i] if i < len(columns) else None):
                doc.text_slots.append(TextSlot(len(parts), Escape.BACKSLASH))
            parts.append(value)
        parts.append(line[len(body) :])
    return stop


def validate_sql(text: str, doc: Document | None = None) -> None:
    doc = doc or parse_sql(text)
    if doc.errors:
        raise FormatError(doc.errors[0])
    if not re.search(r"\b(INSERT|COPY|CREATE|UPDATE|SELECT)\b", text, re.I):
        raise FormatError("SQL: не найдено ни одного SQL-оператора")
