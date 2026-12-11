"""Общая модель разобранного документа.

Документ хранится как список фрагментов исходного текста (parts), склейка
которых даёт исходный файл байт-в-байт. Маркировка изменяет только
отдельные фрагменты, на которые ссылаются слоты:

  * TextSlot — содержимое строкового значения данных (ячейка CSV,
    строковое значение JSON, строковый литерал в INSERT/COPY). Сюда
    вставляются невидимые символы и подменяются гомоглифы.
  * StructSlot — структурный носитель одного бита, не влияющий на
    семантику данных:
      - WS: горизонтальные пробелы после разделителя (бит = чётность длины);
      - QUOTE: необязательные кавычки поля CSV (бит = поле в кавычках).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum

from smdai.core.textutil import Escape, is_text_value

# Решение «может ли значение служить носителем»: (значение, имя поля) -> bool.
# По умолчанию — встроенная эвристика; политика маркировки подставляет свои правила.
Eligible = Callable[[str, "str | None"], bool]


def default_eligible(value: str, column: str | None = None) -> bool:
    return is_text_value(value)


class DataFormat(StrEnum):
    CSV = "csv"
    JSON = "json"
    SQL = "sql"


class FormatError(ValueError):
    """Файл не соответствует заявленному формату."""


class SlotKind(StrEnum):
    WS = "ws"
    QUOTE = "quote"


@dataclass(slots=True)
class TextSlot:
    part: int
    escape: Escape


@dataclass(slots=True)
class StructSlot:
    kind: SlotKind
    part: int  # WS: фрагмент пробелов; QUOTE: открывающая кавычка (закрывающая — part + 2)


@dataclass
class Document:
    format: DataFormat
    parts: list[str] = field(default_factory=list)
    text_slots: list[TextSlot] = field(default_factory=list)
    struct_slots: list[StructSlot] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)  # синтаксические ошибки, найденные при разборе

    def render(self) -> str:
        return "".join(self.parts)

    def get_bit(self, slot: StructSlot) -> int:
        if slot.kind is SlotKind.WS:
            return len(self.parts[slot.part]) & 1
        return 1 if self.parts[slot.part] == '"' else 0

    def set_bit(self, slot: StructSlot, bit: int) -> None:
        if slot.kind is SlotKind.WS:
            # минимальное изменение: при несовпадении чётности добавляем один пробел
            if len(self.parts[slot.part]) & 1 != bit:
                self.parts[slot.part] += " "
        else:
            quote = '"' if bit else ""
            self.parts[slot.part] = self.parts[slot.part + 2] = quote

    def struct_neutral(self) -> str:
        """Текст без структурных носителей — для проверки семантической эквивалентности."""
        parts = list(self.parts)
        for slot in self.struct_slots:
            if slot.kind is SlotKind.WS:
                parts[slot.part] = ""
            else:
                parts[slot.part] = parts[slot.part + 2] = ""
        return "".join(parts)
