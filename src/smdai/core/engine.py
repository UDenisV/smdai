"""Оркестратор маркировки и сигнатурного анализа.

MarkingEngine.mark():
  1. декодирование байтов (UTF-8 / UTF-8 BOM / cp1251) и проверка формата;
  2. разбор документа и выбор метода (вручную или автоматически);
  3. встраивание маркера;
  4. контроль целостности: маркированный файл синтаксически корректен и
     эквивалентен исходному (для STRUCTURE — совпадение разобранных данных,
     для остальных — совпадение канонической формы текста);
  5. самопроверка: маркер извлекается из результата.

MarkingEngine.detect() ищет маркеры всех методов в файле или фрагменте
и возвращает коды с подтверждённой HMAC-контрольной суммой.
"""

from __future__ import annotations

import codecs
from dataclasses import dataclass
from pathlib import PurePath

from smdai.core import codec
from smdai.core.formats.base import DataFormat, Document, FormatError, default_eligible
from smdai.core.formats.csv_format import parse_csv, read_rows, validate_csv  # noqa: F401
from smdai.core.formats.json_format import parse_json, validate_json
from smdai.core.formats.sql_format import parse_sql, validate_sql
from smdai.core.methods import (
    EMBEDDERS,
    CapacityError,
    EmbedStats,
    Method,
    capacity,
    homoglyph_bits,
    structure_bits,
    zw_decode_all,
)
from smdai.core.policy import DEFAULT_POLICY, ContentClassifier, MarkingPolicy
from smdai.core.signature import SignatureCodec
from smdai.core.textutil import canonical, normalize_for_detection

MAX_OBJECT_SIZE = 50 * 1024 * 1024

_PARSERS = {DataFormat.CSV: parse_csv, DataFormat.JSON: parse_json, DataFormat.SQL: parse_sql}
_VALIDATORS = {DataFormat.CSV: validate_csv, DataFormat.JSON: validate_json}


class MarkingError(RuntimeError):
    """Маркировка не прошла контроль целостности."""


@dataclass(frozen=True, slots=True)
class DecodedText:
    text: str
    encoding: str  # "utf-8" | "cp1251"
    bom: bool


@dataclass(frozen=True, slots=True)
class MarkOutcome:
    content: bytes
    format: DataFormat
    method: Method
    stats: EmbedStats
    encoding: str


@dataclass(frozen=True, slots=True)
class ChunkOutcome:
    text: str
    method: Method
    carriers: int  # носителей использовано в порции (для смещения фазы следующей)


@dataclass(frozen=True, slots=True)
class Detection:
    code: int
    method: Method
    format: DataFormat | None  # None — найдено без разбора формата
    copies: float
    agreement: float  # 1.0 — все носители согласны с маркером


# ---------------------------------------------------------------- ввод/вывод


# Кодировки с меткой порядка байтов (BOM). UTF-16 сохраняют Excel («Текст в Юникоде»)
# и многие программы Windows; без распознавания такой файл читался бы как мусор.
_BOMS = {"utf-8": codecs.BOM_UTF8, "utf-16-le": codecs.BOM_UTF16_LE, "utf-16-be": codecs.BOM_UTF16_BE}


def decode_bytes(data: bytes) -> DecodedText:
    for encoding, bom in _BOMS.items():
        if data.startswith(bom):
            try:
                return DecodedText(data[len(bom) :].decode(encoding), encoding, True)
            except UnicodeDecodeError as e:
                raise FormatError(f"Файл повреждён: метка кодировки {encoding.upper()} не соответствует содержимому") from e
    try:
        return DecodedText(data.decode("utf-8"), "utf-8", False)
    except UnicodeDecodeError:
        pass
    try:
        return DecodedText(data.decode("cp1251"), "cp1251", False)
    except UnicodeDecodeError as e:
        raise FormatError("Не удалось определить кодировку файла (ожидается UTF-8 или Windows-1251)") from e


def encode_text(text: str, encoding: str, bom: bool) -> bytes:
    try:
        body = text.encode(encoding)
    except UnicodeEncodeError as e:
        raise CapacityError(
            f"Кодировка {encoding} не может представить маркер; используйте метод "
            f"«Микроизменения структуры» или перекодируйте файл в UTF-8"
        ) from e
    return (_BOMS[encoding] if bom else b"") + body


def detect_format(filename: str | None, text: str) -> DataFormat:
    if filename:
        ext = PurePath(filename).suffix.lower().lstrip(".")
        if ext in DataFormat._value2member_map_:
            return DataFormat(ext)
        raise FormatError(f"Неподдерживаемый формат файла: .{ext} (поддерживаются .csv, .json, .sql)")
    head = text.lstrip()[:1]
    if head in "{[" and head:
        return DataFormat.JSON
    upper = text[:65536].upper()
    if any(kw in upper for kw in ("INSERT INTO", "CREATE TABLE", "COPY ")):
        return DataFormat.SQL
    return DataFormat.CSV


def parse(text: str, fmt: DataFormat, policy: MarkingPolicy | ContentClassifier | None = None, **kwargs) -> Document:
    """Разбор документа; политика определяет, какие значения служат текстовыми носителями."""
    if policy is None:
        eligible = default_eligible
    elif isinstance(policy, ContentClassifier):
        eligible = policy
    else:
        eligible = policy.eligible
    return _PARSERS[fmt](text, eligible=eligible, **kwargs)


def validate(text: str, fmt: DataFormat, doc: Document | None = None) -> None:
    if not text.strip():
        raise FormatError("Файл пуст")
    if fmt is DataFormat.SQL:
        validate_sql(text, doc)  # ошибки SQL выявляет лексер, повторный разбор не нужен
        return
    if doc is not None and doc.errors:
        raise FormatError(doc.errors[0])
    _VALIDATORS[fmt](text)


def choose_method(doc: Document, encoding: str = "utf-8") -> Method:
    """Автовыбор: невидимые символы, если есть текстовые значения (наиболее
    устойчивы к пересохранению и обрезке), иначе структура, иначе гомоглифы.
    В однобайтовой кодировке (Windows-1251) невидимые символы непредставимы."""
    cap = capacity(doc)
    if cap[Method.ZERO_WIDTH] > 0 and encoding in _BOMS:
        return Method.ZERO_WIDTH
    if cap[Method.STRUCTURE] >= codec.FRAME_BITS:
        return Method.STRUCTURE
    if cap[Method.HOMOGLYPH] >= codec.FRAME_BITS:
        return Method.HOMOGLYPH
    raise CapacityError("Документ слишком мал: ни один метод маркировки не может быть применён")


# ---------------------------------------------------------------- движок


class MarkingEngine:
    def __init__(self, signatures: SignatureCodec):
        self.signatures = signatures

    def mark(
        self,
        data: bytes,
        fmt: DataFormat,
        code: int,
        method: Method | None = None,
        policy: MarkingPolicy | None = None,
    ) -> MarkOutcome:
        if len(data) > MAX_OBJECT_SIZE:
            raise FormatError("Размер объекта превышает 50 МБ")
        src = decode_bytes(data)
        doc = parse(src.text, fmt, policy)
        validate(src.text, fmt, doc)
        method = method or choose_method(doc, src.encoding)
        neutral_before = doc.struct_neutral() if method is Method.STRUCTURE and fmt is DataFormat.SQL else ""

        stats = EMBEDDERS[method](doc, self.signatures.pack(code))
        marked = doc.render()

        # результат разбирается заново «с нуля», как его увидит верификатор
        marked_doc = parse(marked, fmt, policy)
        self._check_integrity(src.text, marked, marked_doc, fmt, method, neutral_before)
        found = {d.code for d in self._detect_structured(marked_doc, fmt, method)}
        if method is Method.ZERO_WIDTH:
            found |= {self.signatures.unpack(p) for p, _ in zw_decode_all(marked)}
        if code not in found:
            raise MarkingError("Самопроверка не пройдена: маркер не извлекается из результата")
        return MarkOutcome(encode_text(marked, src.encoding, src.bom), fmt, method, stats, src.encoding)

    @staticmethod
    def _check_integrity(
        original: str, marked: str, marked_doc: Document, fmt: DataFormat, method: Method, neutral_before: str
    ) -> None:
        try:
            validate(marked, fmt, marked_doc)
        except FormatError as e:
            raise MarkingError(f"Маркировка нарушила синтаксис файла: {e}") from e
        if method is Method.STRUCTURE:
            if fmt is DataFormat.JSON:
                same = validate_json(original) == validate_json(marked)
            elif fmt is DataFormat.CSV:
                same = read_rows(original) == read_rows(marked)
            else:
                same = marked_doc.struct_neutral() == neutral_before
        else:
            same = canonical(original) == canonical(marked)
        if not same:
            raise MarkingError("Маркировка изменила содержимое данных")

    def _detect_structured(self, doc: Document, fmt: DataFormat, only: Method | None = None) -> list[Detection]:
        """Маркеры методов с битовым потоком (структура, гомоглифы) в разобранном документе."""
        out = []
        streams = {Method.STRUCTURE: structure_bits, Method.HOMOGLYPH: homoglyph_bits}
        for method, extract in streams.items():
            if only is not None and method is not only:
                continue
            for frame in codec.decode(extract(doc)):
                code = self.signatures.unpack(frame.payload)
                if code is not None:
                    out.append(Detection(code, method, fmt, frame.copies, frame.agreement))
        return out

    def mark_chunk(
        self,
        text: str,
        fmt: DataFormat,
        code: int,
        method: Method | None,
        carrier_offset: int,
        first: bool,
        policy: MarkingPolicy | None = None,
        columns: list[str] | None = None,
    ) -> ChunkOutcome:
        """Маркировка одной порции потоковой выгрузки из СУБД.

        Порция — фрагмент итогового файла (строки CSV, объекты JSON-массива,
        операторы INSERT), поэтому синтаксис целого файла здесь не проверяется;
        контролируется эквивалентность порции до и после маркировки.
        carrier_offset продолжает фазу циклического кадра между порциями;
        columns — имена столбцов CSV для порций без строки заголовка.
        """

        def parse_chunk(t: str) -> Document:
            if fmt is DataFormat.CSV:
                return parse(t, fmt, policy, delimiter=",", has_header=first, columns=None if first else columns)
            return parse(t, fmt, policy)

        doc = parse_chunk(text)
        method = method or choose_method(doc)
        neutral_before = doc.struct_neutral()
        stats = EMBEDDERS[method](doc, self.signatures.pack(code), carrier_offset)
        marked = doc.render()
        if method is Method.STRUCTURE:
            same = parse_chunk(marked).struct_neutral() == neutral_before
        else:
            same = canonical(marked) == canonical(text)
        if not same:
            raise MarkingError("Маркировка изменила содержимое данных")
        return ChunkOutcome(marked, method, stats.carriers)

    def detect(
        self, data: bytes, fmt: DataFormat | None = None, policies: list[MarkingPolicy] | None = None
    ) -> list[Detection]:
        return self.detect_text(decode_bytes(data).text, fmt, policies)

    def detect_text(
        self, text: str, fmt: DataFormat | None = None, policies: list[MarkingPolicy] | None = None
    ) -> list[Detection]:
        """Поиск маркеров всеми методами.

        policies — все версии политики маркировки, когда-либо действовавшие:
        от политики зависит набор носителей метода гомоглифов, а файл мог быть
        маркирован при любой из них. Носители невидимых символов и структуры
        от политики не зависят и извлекаются один раз.
        """
        text = normalize_for_detection(text)
        variants: dict[tuple, MarkingPolicy] = {(): DEFAULT_POLICY}
        for p in policies or []:
            variants.setdefault(p.fingerprint(), p)
        found: dict[tuple[int, Method], Detection] = {}

        def add(det: Detection) -> None:
            key = (det.code, det.method)
            if key not in found or det.copies > found[key].copies:
                found[key] = det

        for payload, count in zw_decode_all(text):
            code = self.signatures.unpack(payload)
            if code is not None:
                add(Detection(code, Method.ZERO_WIDTH, None, float(count), 1.0))

        # формат фрагмента из внешнего источника заранее неизвестен — пробуем все
        formats = [fmt] if fmt else list(DataFormat)
        for f in formats:
            for det in self._detect_structured(parse(text, f), f):
                add(det)
            for policy in list(variants.values())[1:]:
                for det in self._detect_structured(parse(text, f, policy), f, only=Method.HOMOGLYPH):
                    add(det)
        return sorted(found.values(), key=lambda d: -d.copies)
