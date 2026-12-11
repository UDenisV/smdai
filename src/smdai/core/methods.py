"""Методы встраивания и извлечения маркера.

  ZERO_WIDTH — невидимые символы. Кадр START + 48 символов (2 бита на
      символ) + END целиком вставляется внутрь части текстовых значений.
      Кадр самодостаточен: для атрибуции достаточно одной уцелевшей
      ячейки. Извлечение не зависит от формата (работает и по фрагменту
      текста, вставленному в мессенджер или на форум).

  STRUCTURE — микроизменения структуры: необязательные кавычки полей CSV,
      чётность пробелов после разделителей в JSON и SQL. Значения данных
      не меняются вовсе (проверяется эквивалентностью разбора).

  HOMOGLYPH — текстовая стеганография: замена латинских букв визуально
      идентичными кириллическими и наоборот (a/а, e/е, o/о, ...). Бит =
      «буква кириллическая».

STRUCTURE и HOMOGLYPH используют циклическое избыточное кодирование
(smdai.core.codec) и требуют не менее 112 носителей.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from enum import StrEnum

from smdai.core import codec
from smdai.core.formats.base import Document
from smdai.core.signature import PAYLOAD_BYTES
from smdai.core.textutil import (
    CYR_TO_LATIN,
    HOMOGLYPHS,
    LATIN_TO_CYR,
    ZW_END,
    ZW_START,
    ZW_SYMBOLS,
    plain_mask,
    safe_insert_index,
)


class Method(StrEnum):
    ZERO_WIDTH = "zero_width"
    STRUCTURE = "structure"
    HOMOGLYPH = "homoglyph"


METHOD_TITLES = {
    Method.ZERO_WIDTH: "Невидимые символы",
    Method.STRUCTURE: "Микроизменения структуры",
    Method.HOMOGLYPH: "Стеганография (гомоглифы)",
}


class CapacityError(ValueError):
    """В документе недостаточно носителей для выбранного метода."""


@dataclass(frozen=True, slots=True)
class EmbedStats:
    carriers: int  # всего носителей метода в документе
    modified: int  # сколько носителей использовано/изменено
    copies: float  # число полных копий маркера


# ---------------------------------------------------------------- невидимые символы

ZW_FRAME_LEN = 2 + PAYLOAD_BYTES * 4
_ZW_FRAME_RE = re.compile(f"{ZW_START}([{ZW_SYMBOLS}]{{{PAYLOAD_BYTES * 4}}}){ZW_END}")
# Маркировка не должна раздувать файл более чем на ~10 %, но кадр
# встраивается не реже чем в каждое 30-е текстовое значение.
ZW_OVERHEAD = 0.10
ZW_MAX_STRIDE = 30


def zw_encode(payload: bytes) -> str:
    symbols = []
    for byte in payload:
        for shift in (6, 4, 2, 0):
            symbols.append(ZW_SYMBOLS[(byte >> shift) & 3])
    return ZW_START + "".join(symbols) + ZW_END


def zw_decode_all(text: str) -> list[tuple[bytes, int]]:
    """Все кадры невидимых символов в тексте: (payload, число вхождений)."""
    counts: dict[bytes, int] = {}
    for m in _ZW_FRAME_RE.finditer(text):
        out = bytearray()
        sym = m.group(1)
        for i in range(0, len(sym), 4):
            byte = 0
            for ch in sym[i : i + 4]:
                byte = (byte << 2) | ZW_SYMBOLS.index(ch)
            out.append(byte)
        counts[bytes(out)] = counts.get(bytes(out), 0) + 1
    return list(counts.items())


def zw_stride(doc: Document) -> int:
    slots = len(doc.text_slots)
    size = max(1, sum(map(len, doc.parts)))
    frame_bytes = ZW_FRAME_LEN * 3  # UTF-8
    return min(ZW_MAX_STRIDE, max(1, math.ceil(slots * frame_bytes / (ZW_OVERHEAD * size))))


def embed_zero_width(doc: Document, payload: bytes, offset: int = 0) -> EmbedStats:
    if not doc.text_slots and offset == 0:
        raise CapacityError("В документе нет текстовых значений для встраивания невидимых символов")
    if not doc.text_slots:
        return EmbedStats(carriers=0, modified=0, copies=0)
    frame = zw_encode(payload)
    stride = zw_stride(doc)
    used = 0
    # В k-м блоке из stride значений выбирается позиция k mod stride: кадры чередуются
    # по столбцам, и удаление одного столбца не уничтожает маркер целиком
    # (при простом шаге stride все кадры могли бы попасть в один столбец).
    n = len(doc.text_slots)
    chosen = [k * stride + k % stride for k in range(-(-n // stride))]
    for slot in (doc.text_slots[i] for i in chosen if i < n):
        raw = doc.parts[slot.part]
        i = safe_insert_index(raw, slot.escape)
        doc.parts[slot.part] = raw[:i] + frame + raw[i:]
        used += 1
    return EmbedStats(carriers=len(doc.text_slots), modified=used, copies=used)


# ---------------------------------------------------------------- гомоглифы


def _homoglyph_positions(doc: Document) -> list[tuple[int, int]]:
    positions = []
    for slot in doc.text_slots:
        raw = doc.parts[slot.part]
        mask = plain_mask(raw, slot.escape)
        positions.extend((slot.part, i) for i, ch in enumerate(raw) if ch in HOMOGLYPHS and mask[i])
    return positions


def homoglyph_bits(doc: Document) -> bytearray:
    return bytearray(1 if doc.parts[p][i] in CYR_TO_LATIN else 0 for p, i in _homoglyph_positions(doc))


def embed_homoglyph(doc: Document, payload: bytes, offset: int = 0) -> EmbedStats:
    positions = _homoglyph_positions(doc)
    if offset == 0:  # продолжение потока (следующая порция выгрузки) может быть сколь угодно коротким
        _check_capacity(len(positions), Method.HOMOGLYPH)
    bits = codec.spread(payload, len(positions), offset)
    # группируем правки по фрагментам, чтобы пересобирать каждую строку один раз
    edits: dict[int, list[str]] = {}
    modified = 0
    for (part, i), bit in zip(positions, bits):
        chars = edits.setdefault(part, list(doc.parts[part]))
        ch = chars[i]
        target = (LATIN_TO_CYR.get(ch, ch)) if bit else (CYR_TO_LATIN.get(ch, ch))
        if target != ch:
            chars[i] = target
            modified += 1
    for part, chars in edits.items():
        doc.parts[part] = "".join(chars)
    return EmbedStats(carriers=len(positions), modified=modified, copies=len(positions) / codec.FRAME_BITS)


# ---------------------------------------------------------------- структура


def structure_bits(doc: Document) -> bytearray:
    return bytearray(doc.get_bit(s) for s in doc.struct_slots)


def embed_structure(doc: Document, payload: bytes, offset: int = 0) -> EmbedStats:
    slots = doc.struct_slots
    if offset == 0:
        _check_capacity(len(slots), Method.STRUCTURE)
    modified = 0
    for slot, bit in zip(slots, codec.spread(payload, len(slots), offset)):
        if doc.get_bit(slot) != bit:
            doc.set_bit(slot, bit)
            modified += 1
    return EmbedStats(carriers=len(slots), modified=modified, copies=len(slots) / codec.FRAME_BITS)


# ---------------------------------------------------------------- общее


def _check_capacity(n: int, method: Method) -> None:
    if n < codec.FRAME_BITS:
        raise CapacityError(
            f"Метод «{METHOD_TITLES[method]}»: в документе {n} носителей, "
            f"требуется не менее {codec.FRAME_BITS}. Выберите другой метод."
        )


def capacity(doc: Document) -> dict[Method, int]:
    """Число носителей каждого метода — для автоматического выбора метода."""
    return {
        Method.ZERO_WIDTH: len(doc.text_slots),
        Method.STRUCTURE: len(doc.struct_slots),
        Method.HOMOGLYPH: len(_homoglyph_positions(doc)),
    }


EMBEDDERS = {
    Method.ZERO_WIDTH: embed_zero_width,
    Method.STRUCTURE: embed_structure,
    Method.HOMOGLYPH: embed_homoglyph,
}
