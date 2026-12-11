import csv
import io
import json
import random

import pytest

import samples
from smdai.core import codec
from smdai.core.engine import MarkingEngine, decode_bytes, detect_format
from smdai.core.formats.base import DataFormat, FormatError
from smdai.core.methods import CapacityError, Method
from smdai.core.signature import SignatureCodec
from smdai.core.textutil import ZW_ALL, canonical, is_text_value

SECRET = b"test-secret-key-0123456789abcdef"


@pytest.fixture
def engine():
    return MarkingEngine(SignatureCodec(SECRET))


@pytest.fixture
def code(engine):
    return engine.signatures.generate().code


SOURCES = {
    DataFormat.CSV: samples.csv_text,
    DataFormat.JSON: samples.json_text,
    DataFormat.SQL: samples.sql_text,
}


def middle(text: str, start: float, end: float) -> str:
    """Фрагмент утечки: строки из середины файла."""
    lines = text.splitlines(keepends=True)
    return "".join(lines[int(len(lines) * start) : int(len(lines) * end)])


# ---------------------------------------------------------------- сигнатуры и кодек


def test_signature_roundtrip_and_tamper():
    sc = SignatureCodec(SECRET)
    sig = sc.generate()
    assert sc.unpack(sig.payload) == sig.code
    tampered = bytes([sig.payload[0] ^ 1]) + sig.payload[1:]
    assert sc.unpack(tampered) is None
    assert SignatureCodec(b"another-secret-key-000000").unpack(sig.payload) is None


@pytest.mark.parametrize("offset", [0, 1, 57, 111])
def test_codec_recovers_cut_and_noisy_stream(offset):
    rnd = random.Random(offset)
    for _ in range(20):
        payload = SignatureCodec(SECRET).pack(rnd.getrandbits(63))
        bits = codec.spread(payload, codec.FRAME_BITS * 10)[offset:]
        for i in rnd.sample(range(len(bits)), len(bits) // 20):  # 5 % искажённых носителей
            bits[i] ^= 1
        assert payload in {f.payload for f in codec.decode(bits)}


def test_codec_finds_two_spliced_markers():
    sc = SignatureCodec(SECRET)
    a, b = sc.generate().payload, sc.generate().payload
    bits = codec.spread(a, codec.FRAME_BITS * 20)[30:] + codec.spread(b, codec.FRAME_BITS * 20)
    assert {a, b} <= {f.payload for f in codec.decode(bits)}


# ---------------------------------------------------------------- маркировка


@pytest.mark.parametrize("fmt", list(DataFormat))
@pytest.mark.parametrize("method", list(Method))
def test_mark_and_detect(engine, code, fmt, method):
    original = SOURCES[fmt]().encode()
    out = engine.mark(original, fmt, code, method)
    marked = out.content.decode()
    assert out.method is method and out.content != original
    assert canonical(marked) == canonical(original.decode()) or method is Method.STRUCTURE
    found = engine.detect(out.content, fmt)
    assert code in {d.code for d in found}
    # без указания формата — тоже находим
    assert code in {d.code for d in engine.detect(out.content)}


@pytest.mark.parametrize("fmt", list(DataFormat))
@pytest.mark.parametrize("method", list(Method))
def test_leaked_fragment_is_attributed(engine, code, fmt, method):
    out = engine.mark(SOURCES[fmt]().encode(), fmt, code, method)
    fragment = middle(out.content.decode(), 0.3, 0.7)
    assert code in {d.code for d in engine.detect_text(fragment)}


def test_single_row_is_enough_for_zero_width(engine, code):
    out = engine.mark(samples.csv_text().encode(), DataFormat.CSV, code, Method.ZERO_WIDTH)
    lines = out.content.decode().splitlines()
    marked_rows = [ln for ln in lines[1:] if any(ch in ZW_ALL for ch in ln)]
    assert len(marked_rows) >= len(lines) // 31
    assert [d.code for d in engine.detect_text(marked_rows[0])] == [code]


def test_structure_keeps_data_identical(engine, code):
    src = samples.csv_text()
    out = engine.mark(src.encode(), DataFormat.CSV, code, Method.STRUCTURE).content.decode()
    assert list(csv.reader(io.StringIO(src))) == list(csv.reader(io.StringIO(out)))
    src = samples.json_text(indent=None)
    out = engine.mark(src.encode(), DataFormat.JSON, code, Method.STRUCTURE).content.decode()
    assert json.loads(src) == json.loads(out)


def test_sql_marks_only_insert_literals(engine, code):
    out = engine.mark(samples.sql_text().encode(), DataFormat.SQL, code, Method.ZERO_WIDTH).content.decode()
    head = out.split("INSERT", 1)[0]
    assert "'UTF8'" in head and "DEFAULT 'active'" in head
    assert not any(ch in ZW_ALL for ch in head)


def test_pg_dump_copy_block(engine, code):
    src = samples.pg_dump_text()
    out = engine.mark(src.encode(), DataFormat.SQL, code, Method.HOMOGLYPH).content.decode()
    assert "set_config('search_path', '', false)" in out
    assert out.splitlines()[3].split("\t")[0] == "1" and out.rstrip().endswith("\\.")
    assert code in {d.code for d in engine.detect_text(middle(out, 0.2, 0.8))}


def test_survives_resave(engine, code):
    # CSV пересохранён стандартным csv-модулем (как делают Excel/pandas)
    out = engine.mark(samples.csv_text().encode(), DataFormat.CSV, code, Method.ZERO_WIDTH).content.decode()
    buf = io.StringIO()
    csv.writer(buf, quoting=csv.QUOTE_ALL).writerows(csv.reader(io.StringIO(out)))
    assert code in {d.code for d in engine.detect_text(buf.getvalue())}
    # JSON перезаписан json.dumps с экранированием всех не-ASCII символов
    for method in (Method.ZERO_WIDTH, Method.HOMOGLYPH):
        out = engine.mark(samples.json_text().encode(), DataFormat.JSON, code, method).content.decode()
        resaved = json.dumps(json.loads(out), indent=4, ensure_ascii=True)
        assert code in {d.code for d in engine.detect_text(resaved)}, method


def test_no_false_positives_on_clean_data(engine):
    for fmt, gen in SOURCES.items():
        for n in (50, 300, 1000):
            assert engine.detect_text(gen(n)) == []
    rnd = random.Random(7)
    for _ in range(200):
        bits = bytearray(rnd.getrandbits(1) for _ in range(codec.FRAME_BITS * 4))
        assert all(engine.signatures.unpack(f.payload) is None for f in codec.decode(bits))


def test_foreign_key_marker_not_attributed(engine, code):
    other = MarkingEngine(SignatureCodec(b"foreign-organisation-key-xyz"))
    out = other.mark(samples.csv_text().encode(), DataFormat.CSV, code, Method.ZERO_WIDTH)
    assert engine.detect(out.content) == []


def test_auto_method_and_remark_detection(engine, code):
    out = engine.mark(samples.json_text().encode(), DataFormat.JSON, code)
    assert out.method is Method.ZERO_WIDTH
    assert engine.detect(out.content)  # повторная маркировка будет обнаружена


def test_validation_errors(engine, code):
    with pytest.raises(FormatError):
        detect_format("report.xlsx", "")
    with pytest.raises(FormatError):
        engine.mark(b'{"a": [1, 2', DataFormat.JSON, code)
    with pytest.raises(FormatError):
        engine.mark(b"INSERT INTO t VALUES ('oops);", DataFormat.SQL, code)
    with pytest.raises(FormatError):
        engine.mark(b"a,b\n1,2,3\n", DataFormat.CSV, code)
    with pytest.raises(CapacityError):
        engine.mark(b"id,amount\n1,2\n", DataFormat.CSV, code, Method.STRUCTURE)


def test_cp1251_and_bom_preserved(engine, code):
    src = samples.csv_text(delimiter=";")
    out = engine.mark(src.encode("cp1251"), DataFormat.CSV, code, Method.STRUCTURE)
    assert out.encoding == "cp1251" and decode_bytes(out.content).encoding == "cp1251"
    assert code in {d.code for d in engine.detect(out.content)}
    with pytest.raises(CapacityError):
        engine.mark(src.encode("cp1251"), DataFormat.CSV, code, Method.ZERO_WIDTH)
    bom = b"\xef\xbb\xbf" + samples.csv_text().encode()
    assert engine.mark(bom, DataFormat.CSV, code).content.startswith(b"\xef\xbb\xbf")


def test_cp1251_automatic_method(engine, code):
    """Невидимые символы непредставимы в Windows-1251 — автовыбор не должен на них падать."""
    for fmt, text in ((DataFormat.CSV, samples.csv_text()), (DataFormat.JSON, samples.json_text()), (DataFormat.SQL, samples.sql_text())):
        out = engine.mark(text.encode("cp1251"), fmt, code)
        assert out.encoding == "cp1251" and out.method is not Method.ZERO_WIDTH
        out.content.decode("cp1251")
        assert code in {d.code for d in engine.detect(out.content)}


@pytest.mark.parametrize("encoding,bom", [("utf-16-le", b"\xff\xfe"), ("utf-16-be", b"\xfe\xff")])
def test_utf16_files(engine, code, encoding, bom):
    """UTF-16 с меткой (Excel «Текст в Юникоде»): маркировка сохраняет кодировку, утечка атрибутируется."""
    data = bom + samples.csv_text().encode(encoding)
    assert decode_bytes(data).text == samples.csv_text()
    out = engine.mark(data, DataFormat.CSV, code)
    assert out.content.startswith(bom) and decode_bytes(out.content).encoding == encoding
    lines = decode_bytes(out.content).text.splitlines()[100:140]
    leak = bom + "\r\n".join(lines).encode(encoding)  # фрагмент в той же кодировке
    assert code in {d.code for d in engine.detect(leak)}


@pytest.mark.parametrize(
    "text,reason",
    [
        ('{"a": [1, 2', "ожидается запятая"),
        ('{"a" 1}', "ожидается двоеточие"),
        ("{a: 1}", "имя поля должно быть в двойных кавычках"),
        ('{"a": 1,}', "лишняя запятая"),
        ("[1] 2", "лишние данные"),
    ],
)
def test_json_errors_in_russian(text, reason):
    from smdai.core.engine import validate

    with pytest.raises(FormatError, match=f"Некорректный JSON: {reason}.*строка 1, позиция"):
        validate(text, DataFormat.JSON)


@pytest.mark.parametrize(
    "text,reason",
    [('a,b\n"1"2,3\n', "после закрывающей кавычки ожидается разделитель"), ('a,b\n"1,2\n', "обрывается внутри значения")],
)
def test_csv_errors_in_russian(text, reason):
    from smdai.core.engine import validate

    with pytest.raises(FormatError, match=f"CSV: .*{reason}"):
        validate(text, DataFormat.CSV)


@pytest.mark.parametrize(
    "pattern,reason",
    [("(abc", "не закрыта скобка"), ("[a-", "не закрыта квадратная скобка"), ("*x", "не к чему применить"), ("[z-a]", "неверный диапазон")],
)
def test_regex_errors_in_russian(pattern, reason):
    from smdai.core.policy import PolicyError, Rule, RuleAction, RuleKind, RuleSyntax

    with pytest.raises(PolicyError, match=f"Ошибка в регулярном выражении: .*{reason}.*позиция"):
        Rule("t", RuleKind.VALUE, RuleSyntax.REGEX, pattern, RuleAction.PROTECT).compile()


def test_db_error_messages_are_readable():
    """Сообщения PostgreSQL распознаются на английском и на русском (lc_messages сервера)."""
    import psycopg

    from smdai.services.sources import pg_error_message as _pg_error

    prefix = 'connection failed: connection to server at "10.0.0.5", port 5432 failed: '
    cases = {
        prefix + 'FATAL:  password authentication failed for user "u"': "Неверное имя пользователя или пароль",
        prefix + 'ВАЖНО:  пользователь "u" не прошёл проверку подлинности (по паролю)': "Неверное имя пользователя или пароль",
        prefix + 'FATAL:  database "x" does not exist': "База данных не существует",
        prefix + 'ВАЖНО:  база данных "x" не существует': "База данных не существует",
        prefix + 'ВАЖНО:  нет записи в pg_hba.conf для компьютера "10.0.0.9"': "Сервер СУБД запрещает подключение с этого адреса (pg_hba.conf)",
        "failed to resolve host 'db.local': [Errno 11001] getaddrinfo failed": "Сервер не найден: проверьте имя или адрес сервера",
        prefix + "ВАЖНО:  слишком много подключений": "слишком много подключений",
    }
    for raw, expected in cases.items():
        assert _pg_error(psycopg.OperationalError(raw)) == expected


@pytest.mark.parametrize(
    "value,expected",
    [
        ("Иван Петров", True),
        ("Москва", True),
        ("Постоянный клиент", True),
        ("active", False),
        ("RUB", False),
        ("user1@example.com", False),
        ("2024-01-31", False),
        ("12345.67", False),
        ("AB-123", False),
        ("report.pdf", False),
        ("https://example.com/x", False),
    ],
)
def test_text_value_heuristic(value, expected):
    assert is_text_value(value) is expected
