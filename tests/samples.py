"""Генераторы тестовых наборов данных (детерминированные)."""

from __future__ import annotations

import json
import random

FIRST = ["Иван", "Мария", "Пётр", "Анна", "Olga", "Сергей", "Елена", "John", "Алексей", "Татьяна"]
LAST = ["Иванов", "Петрова", "Сидоров", "Кузнецова", "Smith", "Попов", "Орлова", "Brown", "Волков", "Козлова"]
CITIES = ["Москва", "Санкт-Петербург", "Казань", "Новосибирск", "London", "Екатеринбург"]
COMMENTS = [
    "Постоянный клиент, скидка 5%",
    "Просил перезвонить после обеда",
    "VIP customer since 2019",
    "Оплата по безналичному расчёту",
    "Доставка курьером до двери",
    "Contract renewal expected in Q3",
]
STATUSES = ["active", "blocked", "pending"]


def rows(n: int = 300, seed: int = 1) -> list[dict]:
    rnd = random.Random(seed)
    out = []
    for i in range(1, n + 1):
        out.append(
            {
                "id": i,
                "full_name": f"{rnd.choice(FIRST)} {rnd.choice(LAST)}",
                "email": f"user{i}@example.com",
                "city": rnd.choice(CITIES),
                "status": rnd.choice(STATUSES),
                "comment": rnd.choice(COMMENTS),
                "amount": round(rnd.uniform(100, 99999), 2),
            }
        )
    return out


def csv_text(n: int = 300, delimiter: str = ",") -> str:
    data = rows(n)
    header = delimiter.join(data[0].keys())
    lines = [header]
    for r in data:
        vals = []
        for v in r.values():
            s = str(v)
            if delimiter in s or '"' in s:
                s = '"' + s.replace('"', '""') + '"'
            vals.append(s)
        lines.append(delimiter.join(vals))
    return "\r\n".join(lines) + "\r\n"


def json_text(n: int = 300, indent: int | None = 2) -> str:
    return json.dumps({"customers": rows(n)}, ensure_ascii=False, indent=indent)


def sql_text(n: int = 300) -> str:
    out = [
        "SET client_encoding = 'UTF8';",
        "CREATE TABLE customers (id integer PRIMARY KEY, full_name text, email text, city text, "
        "status text DEFAULT 'active', comment text, amount numeric(12, 2));",
    ]
    for r in rows(n):
        vals = ", ".join(
            str(v) if isinstance(v, (int, float)) else "'" + str(v).replace("'", "''") + "'" for v in r.values()
        )
        out.append(f"INSERT INTO customers (id, full_name, email, city, status, comment, amount) VALUES ({vals});")
    return "\n".join(out) + "\n"


def pg_dump_text(n: int = 300) -> str:
    out = [
        "SET client_encoding = 'UTF8';",
        "SELECT pg_catalog.set_config('search_path', '', false);",
        "COPY public.customers (id, full_name, email, city, status, comment, amount) FROM stdin;",
    ]
    for r in rows(n):
        out.append("\t".join(str(v) for v in r.values()))
    out.append("\\.")
    out.append("")
    return "\n".join(out)
