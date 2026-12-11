"""Политики маркировки: правила, маски, влияние на носители, версии."""

import csv
import io
import json
import re

import pytest

import samples
from smdai.core.engine import MarkingEngine, parse
from smdai.core.formats.base import DataFormat
from smdai.core.methods import Method
from smdai.core.policy import (
    ContentClassifier,
    MarkingPolicy,
    PolicyError,
    Rule,
    RuleAction,
    RuleKind,
    RuleSyntax,
    mask_to_regex,
)
from smdai.core.signature import SignatureCodec
from smdai.core.textutil import ZW_ALL, canonical
from smdai.services import exports

PASSPORT = Rule("Паспорт РФ", RuleKind.VALUE, RuleSyntax.MASK, "9999 999999", RuleAction.PROTECT)
NO_NAMES = Rule("ФИО", RuleKind.COLUMN, RuleSyntax.GLOB, "*name*", RuleAction.EXCLUDE)


@pytest.fixture
def engine():
    return MarkingEngine(SignatureCodec(b"policy-test-secret-0123456789abcdef"))


def with_passports(n=300) -> str:
    rows = [["id", "full_name", "passport", "city", "comment"]]
    for r in samples.rows(n):
        rows.append([r["id"], r["full_name"], f"{4500 + r['id'] % 99} {100000 + r['id'] * 7:06d}", r["city"], r["comment"]])
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerows(rows)
    return buf.getvalue()


def column(text: str, name: str) -> list[str]:
    rows = list(csv.reader(io.StringIO(text)))
    i = rows[0].index(name)
    return [r[i] for r in rows[1:]]


def test_zero_width_frames_spread_across_columns(engine):
    """Удаление любого одного столбца не уничтожает маркер невидимых символов."""
    code = engine.signatures.generate().code
    out = engine.mark(samples.csv_text(600).encode(), DataFormat.CSV, code, Method.ZERO_WIDTH).content.decode()
    rows = list(csv.reader(io.StringIO(out)))
    for drop in ("full_name", "city", "comment"):
        i = rows[0].index(drop)
        rest = "\n".join(",".join(r[:i] + r[i + 1 :]) for r in rows)
        assert code in {d.code for d in engine.detect_text(rest)}, drop


def test_mask_syntax():
    assert re.fullmatch(mask_to_regex("9999 999999"), "4510 123456")
    assert not re.fullmatch(mask_to_regex("9999 999999"), "4510-123456")
    assert re.fullmatch(mask_to_regex("AA-999"), "Ав-123")
    assert re.fullmatch(mask_to_regex(r"\9X*"), "9z anything")


def test_invalid_rules_rejected():
    with pytest.raises(PolicyError):
        Rule("x", RuleKind.VALUE, RuleSyntax.REGEX, "([unclosed", RuleAction.PROTECT).compile()
    with pytest.raises(PolicyError):
        Rule("x", RuleKind.COLUMN, RuleSyntax.MASK, "999", RuleAction.PROTECT).compile()
    with pytest.raises(PolicyError):
        Rule("x", RuleKind.VALUE, RuleSyntax.REGEX, " ", RuleAction.PROTECT).compile()


def test_protect_rule_makes_passports_carriers(engine):
    code = engine.signatures.generate().code
    src = with_passports()
    policy = MarkingPolicy(1, [PASSPORT])
    out = engine.mark(src.encode(), DataFormat.CSV, code, Method.ZERO_WIDTH, policy).content.decode()
    default = engine.mark(src.encode(), DataFormat.CSV, code, Method.ZERO_WIDTH).content.decode()
    assert any(ch in ZW_ALL for v in column(out, "passport") for ch in v)
    assert not any(ch in ZW_ALL for v in column(default, "passport") for ch in v)  # эвристика паспорт не трогает
    assert code in {d.code for d in engine.detect_text(out)}


@pytest.mark.parametrize("fmt", list(DataFormat))
def test_exclude_rule_by_field_name(engine, fmt):
    """Имя поля известно во всех форматах: заголовок CSV, ключ JSON, список столбцов INSERT."""
    code = engine.signatures.generate().code
    policy = MarkingPolicy(1, [NO_NAMES])
    src = {DataFormat.CSV: samples.csv_text, DataFormat.JSON: samples.json_text, DataFormat.SQL: samples.sql_text}[fmt]()
    out = engine.mark(src.encode(), fmt, code, Method.HOMOGLYPH, policy).content.decode()
    names = {r["full_name"] for r in samples.rows()}
    # ФИО не изменены ни одним символом, остальные текстовые поля — маркированы
    assert all(n in out for n in names)
    assert canonical(out) == canonical(src) and out != src


def test_pg_dump_copy_columns(engine):
    code = engine.signatures.generate().code
    out = engine.mark(samples.pg_dump_text().encode(), DataFormat.SQL, code, Method.HOMOGLYPH, MarkingPolicy(1, [NO_NAMES]))
    assert all(r["full_name"] in out.content.decode() for r in samples.rows())


def test_old_policy_versions_still_attributed(engine):
    """Файл, маркированный по политике v1, находится и после смены политики — по списку версий."""
    code = engine.signatures.generate().code
    v1 = MarkingPolicy(1, [NO_NAMES])
    out = engine.mark(samples.json_text().encode(), DataFormat.JSON, code, Method.HOMOGLYPH, v1).content.decode()
    assert code not in {d.code for d in engine.detect_text(out)}  # без знания версии носители не совпадают
    v2 = MarkingPolicy(2, [PASSPORT])
    assert code in {d.code for d in engine.detect_text(out, policies=[v2, v1])}


def test_chunked_export_uses_column_names(engine):
    """В порциях CSV без заголовка правило по имени столбца применяется так же, как в целом файле."""
    code = engine.signatures.generate().code
    policy = MarkingPolicy(1, [NO_NAMES])
    cols = list(samples.rows(1)[0].keys())
    rows = [tuple(r.values()) for r in samples.rows(900)]
    ser = exports.Serializer(DataFormat.CSV, "public", "clients", cols)
    parts, offset = [], 0
    for i in range(0, len(rows), 200):
        first = i == 0
        chunk = engine.mark_chunk((ser.header() if first else "") + ser.rows(rows[i : i + 200], first),
                                  DataFormat.CSV, code, Method.HOMOGLYPH, offset, first, policy, cols)
        parts.append(chunk.text)
        offset += chunk.carriers
    whole = "".join(parts)
    assert column(whole, "full_name") == [r[1] for r in rows]
    found = [d for d in engine.detect_text(whole, DataFormat.CSV, [policy]) if d.code == code]
    assert found and found[0].agreement == 1.0


def test_content_classifier_counts():
    classifier = ContentClassifier(MarkingPolicy(1, [PASSPORT, NO_NAMES]))
    parse(with_passports(100), DataFormat.CSV, classifier)
    counts = {rule.title: n for rule, n in classifier.report()}
    assert counts == {"Паспорт РФ": 100, "ФИО": 100}


# ---------------------------------------------------------------- через приложение


def test_policy_admin_and_marking(client, admin_web, officer_web):
    a, ahx = admin_web
    r = a.post("/admin/policies/rules", data={"title": "Паспорт РФ", "kind": "value", "syntax": "mask",
                                              "pattern": "9999 999999", "action": "protect"}, headers=ahx)
    assert "добавлено" in r.text and "версия 1" in r.text
    r = a.post("/admin/policies/rules", data={"title": "x", "kind": "value", "syntax": "regex", "pattern": "([", "action": "protect"}, headers=ahx)
    assert "Ошибка в регулярном выражении" in r.text
    r = a.post("/admin/policies/test", data={"column": "", "values": "4510 123456\nactive"}, headers=ahx)
    assert "маркируется обязательно" in r.text and "не маркируется (эвристика)" in r.text

    b, hx = officer_web
    src = with_passports().encode()
    r = b.post("/mark/analyze", files={"file": ("p.csv", src)}, headers=hx)
    assert "Паспорт РФ: 300" in r.text
    r = b.post("/mark", files={"file": ("p.csv", src)}, data={"recipient": "Отдел кадров", "method": "homoglyph"}, headers=hx)
    object_id = re.search(r"/api/objects/([0-9a-f-]{36})/download", r.text).group(1)
    marked = b.get(f"/api/objects/{object_id}/download").content

    # администратор меняет политику — старый файл по-прежнему атрибутируется
    r = a.post("/admin/policies/presets", headers=ahx)
    assert "версия 2" in r.text
    leak = "\n".join(marked.decode().splitlines()[:150])
    r = b.post("/verify", data={"text": leak}, headers=hx)
    assert "Утечка подтверждена" in r.text and "Отдел кадров" in r.text
    assert "Изменение политики маркировки" in a.get("/audit").text
    assert b.get("/admin/policies").status_code == 403


def test_policy_api(client, admin, officer):
    body = {"rules": [{"title": "ФИО", "kind": "column", "syntax": "glob", "pattern": "*name*", "action": "exclude"}], "comment": "API"}
    r = client.put("/api/admin/policies", json=body, headers=admin)
    assert r.status_code == 200 and r.json()["version"] == 1
    assert client.get("/api/admin/policies", headers=officer).status_code == 403
    r = client.post("/api/objects/analyze", files={"file": ("c.json", samples.json_text().encode())}, headers=officer)
    assert r.json()["policy_version"] == 1 and r.json()["content_types"][0]["title"] == "ФИО"
    bad = {"rules": [{"title": "x", "kind": "value", "syntax": "glob", "pattern": "*", "action": "exclude"}]}
    assert client.put("/api/admin/policies", json=bad, headers=admin).status_code == 422
    json.dumps(r.json())
