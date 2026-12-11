"""Демонстрационные данные.

* Правдоподобные наборы данных (клиенты, договоры, сотрудники, контрагенты):
  ФИО согласованы по роду, адреса почты образованы транслитерацией имени.
* Заполнение чистого реестра историей работы примерно за год — приём сотрудников,
  повседневные выдачи с сезонностью, выгрузки из СУБД, проверки и расследования утечек.

Все операции выполняются штатными сервисами системы (подписи сигнатур,
журнал, оповещения — настоящие). Затем события переносятся на дни сценария
и хэш-цепочка журнала пересчитывается — поэтому заполнять можно только
чистую установку.
"""

from __future__ import annotations

import codecs
import csv
import io
import json
import random
import secrets
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from sqlalchemy import DateTime, func, select, update

from smdai.core.formats.base import DataFormat
from smdai.core.methods import Method
from smdai.db.models import Alert, AuditLog, Base, DataObject, DataSource, ExportJob, Incident, User
from smdai.services import admin as admin_service
from smdai.services import audit, exports, maintenance, policies, sources
from smdai.services.audit import Event
from smdai.services.auth import authenticate
from smdai.services.context import AppContext
from smdai.services.errors import Invalid
from smdai.services.marking import MarkRequest, mark_object
from smdai.services.monitoring import register_access
from smdai.services.verification import verify_fragment

# ---------------------------------------------------------------- справочники

LAST = [
    ("Иванов", "ivanov"), ("Смирнов", "smirnov"), ("Кузнецов", "kuznetsov"), ("Попов", "popov"),
    ("Васильев", "vasiliev"), ("Петров", "petrov"), ("Соколов", "sokolov"), ("Михайлов", "mikhailov"),
    ("Новиков", "novikov"), ("Фёдоров", "fedorov"), ("Морозов", "morozov"), ("Волков", "volkov"),
    ("Алексеев", "alekseev"), ("Лебедев", "lebedev"), ("Семёнов", "semenov"), ("Егоров", "egorov"),
    ("Павлов", "pavlov"), ("Козлов", "kozlov"), ("Степанов", "stepanov"), ("Николаев", "nikolaev"),
    ("Орлов", "orlov"), ("Андреев", "andreev"), ("Макаров", "makarov"), ("Никитин", "nikitin"),
    ("Захаров", "zakharov"), ("Зайцев", "zaitsev"), ("Соловьёв", "soloviev"), ("Борисов", "borisov"),
    ("Яковлев", "yakovlev"), ("Григорьев", "grigoriev"), ("Романов", "romanov"), ("Воробьёв", "vorobiev"),
    ("Сергеев", "sergeev"), ("Кузьмин", "kuzmin"), ("Фролов", "frolov"), ("Александров", "aleksandrov"),
    ("Дмитриев", "dmitriev"), ("Королёв", "korolev"), ("Гусев", "gusev"), ("Киселёв", "kiselev"),
]
MALE = [
    ("Александр", "aleksandr"), ("Дмитрий", "dmitry"), ("Максим", "maksim"), ("Сергей", "sergey"),
    ("Андрей", "andrey"), ("Алексей", "aleksey"), ("Артём", "artem"), ("Илья", "ilya"), ("Кирилл", "kirill"),
    ("Михаил", "mikhail"), ("Никита", "nikita"), ("Матвей", "matvey"), ("Роман", "roman"), ("Егор", "egor"),
    ("Арсений", "arseny"), ("Иван", "ivan"), ("Денис", "denis"), ("Евгений", "evgeny"), ("Тимофей", "timofey"),
    ("Владимир", "vladimir"),
]
FEMALE = [
    ("Анастасия", "anastasia"), ("Мария", "maria"), ("Анна", "anna"), ("Виктория", "viktoria"),
    ("Екатерина", "ekaterina"), ("Наталья", "natalia"), ("Марина", "marina"), ("Полина", "polina"),
    ("София", "sofia"), ("Дарья", "daria"), ("Алиса", "alisa"), ("Ксения", "ksenia"),
    ("Александра", "aleksandra"), ("Елена", "elena"), ("Ольга", "olga"), ("Татьяна", "tatiana"),
    ("Ирина", "irina"), ("Юлия", "yulia"), ("Светлана", "svetlana"), ("Вероника", "veronika"),
]
PATRONYMIC = [
    "Александров", "Дмитриев", "Сергеев", "Андреев", "Алексеев", "Михайлов", "Иванов", "Владимиров",
    "Николаев", "Викторов", "Петров", "Юрьев", "Олегов", "Игорев", "Евгеньев",
]
CITIES = ["Москва"] * 4 + ["Санкт-Петербург"] * 2 + [
    "Новосибирск", "Екатеринбург", "Казань", "Нижний Новгород", "Челябинск", "Самара", "Омск",
    "Ростов-на-Дону", "Уфа", "Красноярск", "Воронеж", "Пермь", "Волгоград", "Тюмень",
]
SEGMENTS = ["Розничный"] * 4 + ["Корпоративный"] * 2 + ["Премиальный"]
COMMENTS = [
    "Постоянный клиент, скидка 5%", "Просил перезвонить после 15:00", "Оплата по безналичному расчёту",
    "Доставка курьером до двери", "Предпочитает связь по электронной почте", "Интересовался рассрочкой на 12 месяцев",
    "Жалоба на сроки доставки урегулирована", "Участник программы лояльности", "Требуется закрывающий пакет документов",
    "Новый клиент, пришёл по рекомендации", "Уточнить реквизиты перед отгрузкой", "Не звонить в выходные дни",
]
DOMAINS = ["mail.ru", "yandex.ru", "gmail.com", "bk.ru", "inbox.ru", "rambler.ru", "list.ru"]
SUBJECTS = [
    "Поставка оборудования", "Техническое обслуживание", "Консультационные услуги", "Аренда помещения",
    "Внедрение программного обеспечения", "Обучение персонала", "Аудит информационной безопасности",
    "Сопровождение бухгалтерского учёта",
]
DEPARTMENTS = [
    ("Отдел продаж", "Менеджер по продажам"), ("Бухгалтерия", "Бухгалтер"), ("Отдел аналитики", "Аналитик данных"),
    ("Техническая служба", "Инженер"), ("Юридический отдел", "Юрисконсульт"), ("Отдел маркетинга", "Маркетолог"),
]
COMPANY_WORDS = [
    "Северный ветер", "Техноресурс", "Волга-Транс", "ИнфоСистемы", "Уральская сталь", "Медиаград",
    "Агроальянс", "СтройИнвест", "Балтийская логистика", "ЭнергоПром", "Сибирский лес", "Фармацевт",
    "Городские сети", "Кондитерская фабрика «Заря»", "ДатаЦентр", "Аудит-Консалт",
]


def person(rnd: random.Random) -> tuple[str, str]:
    """ФИО и адрес почты, согласованные по роду."""
    last_ru, last_en = rnd.choice(LAST)
    patr = rnd.choice(PATRONYMIC)
    if rnd.random() < 0.5:
        first_ru, first_en = rnd.choice(FEMALE)
        last_ru, last_en, patr = last_ru + "а", last_en + "a", patr + "на"
    else:
        first_ru, first_en = rnd.choice(MALE)
        patr += "ич"
    suffix = rnd.choice(["", "", "", str(rnd.randint(10, 99))])
    return f"{last_ru} {first_ru} {patr}", f"{first_en}.{last_en}{suffix}@{rnd.choice(DOMAINS)}"


def phone(rnd: random.Random) -> str:
    return f"+7 (9{rnd.randint(0, 99):02d}) {rnd.randint(0, 999):03d}-{rnd.randint(0, 99):02d}-{rnd.randint(0, 99):02d}"


def clients(n: int = 300, seed: int = 2026) -> list[dict]:
    rnd = random.Random(seed)
    rows = []
    for i in range(1, n + 1):
        name, email = person(rnd)
        rows.append({
            "id": i,
            "full_name": name,
            "email": email,
            "phone": phone(rnd),
            "city": rnd.choice(CITIES),
            "segment": rnd.choice(SEGMENTS),
            "comment": rnd.choice(COMMENTS),
            "balance": round(rnd.uniform(0, 950_000), 2),
            "created_on": (date(2019, 1, 1) + timedelta(days=rnd.randint(0, 2700))).isoformat(),
        })
    return rows


def contracts(n: int = 200, seed: int = 45) -> list[dict]:
    rnd = random.Random(seed)
    rows = []
    for i in range(1, n + 1):
        signed = date(2026, 1, 1) + timedelta(days=rnd.randint(0, 270))
        rows.append({
            "number": f"Д-{signed.year}/{i:05d}",
            "client": person(rnd)[0],
            "subject": rnd.choice(SUBJECTS),
            "amount": round(rnd.uniform(15_000, 4_800_000), 2),
            "signed_on": signed.isoformat(),
            "manager": person(rnd)[0],
        })
    return rows


def employees(n: int = 150, seed: int = 7) -> list[dict]:
    rnd = random.Random(seed)
    rows = []
    for i in range(1, n + 1):
        name, _ = person(rnd)
        department, position = rnd.choice(DEPARTMENTS)
        rows.append({
            "id": i,
            "full_name": name,
            "position": position,
            "department": department,
            "phone_ext": str(rnd.randint(1000, 4999)),
            "salary": round(rnd.uniform(65_000, 240_000), -2),
        })
    return rows


def partners(n: int = 120, seed: int = 11) -> list[dict]:
    rnd = random.Random(seed)
    rows = []
    for i in range(1, n + 1):
        contact, email = person(rnd)
        rows.append({
            "id": i,
            "company": f"{rnd.choice(['ООО', 'АО', 'ПАО', 'ООО'])} «{rnd.choice(COMPANY_WORDS)}»",
            "inn": "".join(str(rnd.randint(0, 9)) for _ in range(10)),
            "contact": contact,
            "email": email,
            "city": rnd.choice(CITIES),
            "status": rnd.choice(["Действующий", "Действующий", "На проверке", "Приостановлен"]),
        })
    return rows


# ---------------------------------------------------------------- форматы


def to_csv(rows: list[dict]) -> bytes:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0]), lineterminator="\r\n")
    writer.writeheader()
    writer.writerows(rows)
    return codecs.BOM_UTF8 + buf.getvalue().encode()  # BOM — чтобы Excel открыл без искажений


def to_json(rows: list[dict], key: str) -> bytes:
    return json.dumps({key: rows}, ensure_ascii=False, indent=2).encode()


def to_sql(rows: list[dict], table: str) -> bytes:
    def sql_type(v) -> str:
        return "numeric(14, 2)" if isinstance(v, float) else "integer" if isinstance(v, int) else "text"

    def literal(v) -> str:
        return str(v) if isinstance(v, (int, float)) else "'" + str(v).replace("'", "''") + "'"

    cols = list(rows[0])
    defs = ", ".join(f"{c} {sql_type(rows[0][c])}{' PRIMARY KEY' if c == 'id' else ''}" for c in cols)
    out = ["SET client_encoding = 'UTF8';", f"CREATE TABLE {table} ({defs});"]
    out += [f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join(literal(r[c]) for c in cols)});" for r in rows]
    return ("\n".join(out) + "\n").encode()


def example_files() -> dict[str, bytes]:
    rows = clients(300)
    return {"clients.csv": to_csv(rows), "clients.json": to_json(rows, "clients"), "clients.sql": to_sql(rows, "clients")}


def write_examples(out: Path) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for name, data in example_files().items():
        (out / name).write_bytes(data)
        written.append(out / name)
    return written


# ---------------------------------------------------------------- перенос событий во времени


class _Timeline:
    """Переносит записи, созданные в шаге сценария, на заданный момент."""

    def __init__(self, ctx: AppContext):
        self.ctx = ctx
        self._columns = [
            (table, col)
            for table in Base.metadata.sorted_tables
            if table.name not in ("scheduled_tasks", "system_settings")
            for col in table.columns
            if isinstance(col.type, DateTime)
        ]

    @contextmanager
    def at(self, moment: datetime, everything: bool = False) -> Iterator[None]:
        started = datetime.now(UTC)
        yield
        shift = moment - started
        with self.ctx.db.engine.begin() as conn:
            for table, col in self._columns:
                cond = col.is_not(None) if everything else col >= started
                pk = list(table.primary_key.columns)
                for row in conn.execute(select(*pk, col).where(cond)).all():
                    value = row[-1] if row[-1].tzinfo else row[-1].replace(tzinfo=UTC)
                    conn.execute(update(table).where(*(c == v for c, v in zip(pk, row[:-1]))).values({col.name: value + shift}))

    def rechain(self) -> None:
        """Хэш-цепочка журнала заново по перенесённым меткам времени (только для чистой установки)."""
        with self.ctx.db.sessions() as db:
            prev = audit.GENESIS
            for rec in db.scalars(select(AuditLog).order_by(AuditLog.id)):
                rec.prev_hash = prev
                rec.hash = audit._digest(prev, rec)
                prev = rec.hash
            db.commit()


# ---------------------------------------------------------------- сценарий

INSTALL_AGO = 400  # система установлена столько дней назад
ADMIN_IP = "10.20.1.5"

# имя входа, ФИО, роль, принят (дней назад), рабочий IP
STAFF = [
    ("officer", "Орлова Екатерина Викторовна", "officer", 396, "10.20.31.15"),
    ("ivanov.ap", "Иванов Алексей Петрович", "officer", 352, "10.20.31.22"),
    ("lebedeva.ov", "Лебедева Ольга Владимировна", "officer", 287, "10.20.34.8"),
    ("kuznetsov.ds", "Кузнецов Денис Сергеевич", "admin", 214, "10.20.1.9"),
    ("grigorieva.ma", "Григорьева Марина Андреевна", "officer", 118, "10.20.31.40"),
]
# отпуска: (с — дней назад, по — дней назад)
VACATIONS = {
    "officer": [(205, 191), (12, 6)],
    "ivanov.ap": [(150, 136), (41, 35)],
    "lebedeva.ov": [(170, 156)],
    "grigorieva.ma": [(62, 55)],
}
HOLIDAYS = {(1, d) for d in range(1, 9)} | {(2, 23), (3, 8), (5, 1), (5, 9), (6, 12), (11, 4)}
LEBEDEVA_LEFT = 3  # деактивирована после расследования утечки

INTERNAL = [
    "отдел продаж", "бухгалтерия", "отдел аналитики", "юридический отдел", "отдел маркетинга",
    "служба качества", "контакт-центр", "финансовый отдел",
]
EXTERNAL = [
    ("ООО «Аудит-Консалт»", "Внешний аудит, договор № {n}/{yy}"),
    ("АО «Кадровый центр»", "Расчёт компенсационного пакета, письмо № {n}-К"),
    ("ООО «ИнфоСистемы»", "Миграция данных в новую CRM, договор № {n}/{yy}"),
    ("ООО «Медиаград»", "Подготовка рекламной рассылки, договор № {n}/{yy}"),
    ("ООО «Балтийская логистика»", "Адреса доставки, договор № {n}/{yy}"),
    ("ПАО «ЭнергоПром»", "Сверка взаиморасчётов, запрос № {n}"),
]
PURPOSES = [
    "Служебная записка № {n}: сверка клиентской базы", "Квартальная отчётность", "Подготовка рассылки по сегменту",
    "Запрос руководителя направления № {n}", "Проверка качества данных", "Расчёт премий по итогам месяца",
    "Анализ дебиторской задолженности", "Подготовка к совещанию по продажам",
]
CITY_SLUGS = ["moscow", "spb", "kazan", "ekb", "nsk", "samara", "rostov", "ufa"]
FOUND_AT = [
    "https://t.me/s/example_leaks/{n}", "https://forum.example.org/threads/{n}", "https://pastebin.example.com/raw/{n}",
    "Носитель, изъятый при служебной проверке № {n}", "Письмо на общий ящик, обращение № {n}",
]


def _short(full_name: str) -> str:
    last, first, patr = full_name.split()
    return f"{last} {first[0]}.{patr[0]}."


def _dataset(rnd: random.Random, day: date) -> tuple[str, bytes, str]:
    """Имя файла, содержимое и база-источник для повседневной выдачи."""
    seed = rnd.randint(1, 10**6)
    quarter = f"{day.year}q{(day.month - 1) // 3 + 1}"
    kind = rnd.choices(["clients", "contracts", "employees", "partners", "loyalty"], weights=[5, 3, 1, 2, 2])[0]
    if kind == "clients":
        return f"clients_{rnd.choice(CITY_SLUGS)}.csv", to_csv(clients(rnd.randint(40, 160), seed)), "crm"
    if kind == "contracts":
        return f"contracts_{quarter}.json", to_json(contracts(rnd.randint(30, 110), seed), "contracts"), "crm"
    if kind == "employees":
        return f"employees_{rnd.choice(['sales', 'finance', 'it', 'legal'])}.sql", to_sql(employees(rnd.randint(30, 90), seed), "employees"), "hr"
    if kind == "partners":
        return "partners_check.json", to_json(partners(rnd.randint(30, 100), seed), "partners"), "crm"
    return f"loyalty_{quarter}.csv", to_csv(clients(rnd.randint(50, 140), seed)), "crm"


def _recipient(rnd: random.Random) -> tuple[str, str]:
    n, yy = rnd.randint(100, 999), rnd.randint(25, 26)
    if rnd.random() < 0.25:
        name, purpose = rnd.choice(EXTERNAL)
        return name, purpose.format(n=n, yy=yy)
    return f"{_short(person(rnd)[0])}, {rnd.choice(INTERNAL)}", rnd.choice(PURPOSES).format(n=n)


def _intensity(day: date) -> float:
    """Среднее число выдач в день: будни, праздники, отпускной сезон, конец квартала и года."""
    if (day.month, day.day) in HOLIDAYS:
        return 0.0
    if day.weekday() >= 5:
        return 0.05
    k = 1.25
    if day.month in (7, 8):
        k *= 0.5
    if day.month == 12 and day.day >= 10:
        k *= 1.9
    elif day.month in (3, 6, 9) and day.day >= 20:
        k *= 1.7
    if day.month == 1:
        k *= 0.7
    return k


def _poisson(rnd: random.Random, lam: float) -> int:
    limit, k, p = pow(2.718281828, -lam), 0, 1.0
    while True:
        p *= rnd.random()
        if p <= limit:
            return k
        k += 1


def seed(ctx: AppContext, crm_host: str = "demo-db", log: Callable[[str], None] = print) -> dict:
    """Заполнение чистого реестра историей работы примерно за год."""
    with ctx.db.sessions() as db:
        busy = db.scalar(select(func.count()).select_from(DataObject)) + db.scalar(select(func.count()).select_from(Incident))
        if busy:
            raise Invalid("В реестре уже есть объекты или инциденты — демо-данные заполняются только в чистую установку")
        if db.scalar(select(func.count()).select_from(User)) > 1:
            raise Invalid("В системе уже есть учётные записи помимо администратора — демо-данные не заполнены")

    ctx.settings.export_inline = True  # выгрузки выполняются синхронно, по порядку сценария
    tl = _Timeline(ctx)
    rnd = random.Random(2026)
    now = datetime.now(UTC).replace(second=0, microsecond=0)
    today = now.date()

    def day(ago: int, hour: int, minute: int = 0) -> datetime:
        # часы — по Москве (UTC+3)
        return (now - timedelta(days=ago)).replace(hour=hour - 3, minute=minute)

    ips = {u: ip for u, _, _, _, ip in STAFF}
    # пароль известен только у officer (вход в демо); остальным — случайные
    passwords = {"officer": "Officer-password-1"}
    initial = {u: passwords.get(u, f"Demo-{secrets.token_urlsafe(12)}-1") for u, *_ in STAFF}
    clock = {"day": today}  # дата события сценария, которое выполняется сейчас
    stats = {"users": 0, "objects": 0, "exports": 0, "incidents": 0}
    ids: dict[str, str] = {}
    logged: set[tuple[str, date]] = set()

    def user_of(db, username: str) -> User:
        return db.scalar(select(User).where(User.username == username))

    def login(db, username: str) -> User:
        """Вход сотрудника: настоящая проверка пароля один раз за день, дальше — уже открытая сессия."""
        key = (username, clock["day"])
        user = user_of(db, username)
        if key not in logged:
            logged.add(key)
            if username in passwords:
                user, _ = authenticate(ctx, db, username, passwords[username], ips[username])
            else:
                audit.record(db, Event.LOGIN, user=user, ip=ips[username])
                user.last_login_at = datetime.now(UTC)
                db.commit()
        return user

    # --- установка системы: всё, что создано при первом запуске
    with tl.at(day(INSTALL_AGO, 9, 5), everything=True):
        with ctx.db.sessions() as db:
            admin = db.scalar(select(User).order_by(User.created_at).limit(1))
            if admin is None:
                raise Invalid("Нет учётной записи администратора — сначала запустите систему")
            admin.full_name = "Смирнов Дмитрий Андреевич"
            db.commit()
            admin_name = admin.username
    ips[admin_name] = ADMIN_IP
    log("Установка системы")

    # Сценарий собирается в список событий и выполняется в хронологическом порядке:
    # тогда и идентификаторы записей журнала идут в порядке времени.
    events: list[tuple[datetime, int, Callable[[], None]]] = []

    def at(moment: datetime, fn: Callable[[], None]) -> None:
        events.append((moment, len(events), fn))

    def step(moment: datetime, fn: Callable[[], None]) -> None:
        def run():
            clock["day"] = moment.date()
            with tl.at(moment):
                fn()
        at(moment, run)

    def admin_task(ago: int, hour: int, minute: int, username: str, fn: Callable) -> None:
        def run():
            with ctx.db.sessions() as db:
                fn(db, login(db, username))
        step(day(ago, hour, minute), run)

    # --- учётные записи: каждого сотрудника заводят в день приёма на работу
    for username, full_name, role, hired, _ in STAFF:
        creator = "kuznetsov.ds" if hired < 214 else admin_name

        def create(db, adm, username=username, full_name=full_name, role=role):
            admin_service.create_user(db, adm, ips[adm.username], username, full_name, initial[username], role)
            stats["users"] += 1
        admin_task(hired, 10, 20, creator, create)

    # --- источники данных и политика маркировки
    def add_sources(db, adm):
        src = sources.create_source(
            ctx, db, adm, ADMIN_IP, name="crm_demo", host=crm_host, port=5432, dbname="crm",
            username="smdai_reader", password="Demo-reader-1", sslmode="disable", allowed_tables=["crm.*"],
        )
        sources.check_source(ctx, db, src, adm, ADMIN_IP)
        old = sources.create_source(
            ctx, db, adm, ADMIN_IP, name="billing_archive", host="billing-db.corp.local", port=5432,
            dbname="billing", username="smdai_reader", password="Archive-reader-1", sslmode="require",
        )
        ids["source"], ids["billing"] = str(src.id), str(old.id)
    admin_task(INSTALL_AGO - 1, 11, 0, admin_name, add_sources)
    admin_task(INSTALL_AGO - 2, 14, 30, admin_name, lambda db, adm: policies.add_presets(db, adm, ADMIN_IP))

    def retire_billing(db, adm):
        sources.update_source(db, adm, ips["kuznetsov.ds"], db.get(DataSource, ids["billing"]), is_active=False)
    admin_task(150, 16, 40, "kuznetsov.ds", retire_billing)

    # --- выдача файла и выгрузка из СУБД
    def mark(username: str, filename: str, data: bytes, recipient: str, details: str, source_db: str,
             method: Method | None, moment: datetime, key: str | None = None) -> None:
        def run():
            with ctx.db.sessions() as db:
                user = login(db, username)
                try:
                    obj = mark_object(ctx, db, user, MarkRequest(filename, data, recipient, method, details, source_db), ips[username])
                except Exception:
                    if method is None:
                        raise
                    db.rollback()
                    obj = mark_object(ctx, db, user, MarkRequest(filename, data, recipient, None, details, source_db), ips[username])
                register_access(db, user, obj, ips[username])  # получатель забирает файл
                stats["objects"] += 1
                if key:
                    ids[key] = str(obj.id)
        step(moment, run)

    def export(username: str, table: str, fmt: DataFormat, method: Method | None, recipient: str, details: str,
               moment: datetime, key: str | None = None) -> None:
        def run():
            with ctx.db.sessions() as db:
                user = login(db, username)
                job = exports.create_export(
                    ctx, db, user, ips[username], source_id=ids["source"], schema="crm", table=table, columns=[],
                    fmt=fmt, method=method, recipient=recipient, recipient_details=details,
                )
            with ctx.db.sessions() as db:
                job = db.get(ExportJob, job.id)
                if job.status != "completed":
                    raise RuntimeError(f"Выгрузка {table} не завершена: {job.error}")
                register_access(db, db.get(User, job.created_by_id), db.get(DataObject, job.data_object_id), ips[username])
                stats["exports"] += 1
                if key:
                    ids[key] = str(job.data_object_id)
        step(moment, run)

    def leaked(key: str, start: int, count: int) -> bytes:
        with ctx.db.sessions() as db:
            path = Path(db.get(DataObject, ids[key]).storage_path)
        lines = path.read_text(encoding="utf-8-sig").splitlines()
        return "\n".join(lines[start:start + count]).encode()

    def investigate(username: str, filename: str, data: Callable[[], bytes], url: str, moment: datetime,
                    report: bool = False) -> None:
        def run():
            with ctx.db.sessions() as db:
                user = login(db, username)
                inc = verify_fragment(ctx, db, user, filename, data(), url, ips[username])
                if report:
                    audit.record(db, Event.REPORT, user=user, ip=ips[username], incident_id=str(inc.id), format="pdf")
                    db.commit()
                stats["incidents"] += 1
        step(moment, run)

    def acknowledge(ago: int, hour: int, username: str, kinds: list[str]) -> None:
        def fn(db, adm):
            for alert in db.scalars(select(Alert).where(Alert.kind.in_(kinds), Alert.acknowledged.is_(False))):
                alert.acknowledged = True
            db.commit()
        admin_task(ago, hour, 10, username, fn)

    def outside(ago: int, hour: int, username: str, key: str, ip: str) -> None:
        def run():
            with ctx.db.sessions() as db:
                register_access(db, user_of(db, username), db.get(DataObject, ids[key]), ip)
        step(day(ago, hour, 40), run)

    # --- повседневная работа за год
    officers = [(u, hired) for u, _, role, hired, _ in STAFF if role == "officer"]
    routine = 0
    for ago in range(INSTALL_AGO - 4, 0, -1):
        d = today - timedelta(days=ago)
        present = [
            u for u, hired in officers
            if hired > ago
            and not any(to <= ago <= frm for frm, to in VACATIONS.get(u, []))
            and not (u == "lebedeva.ov" and ago <= LEBEDEVA_LEFT + 1)
        ]
        if not present:
            continue
        for _ in range(min(6, _poisson(rnd, _intensity(d)))):
            who = rnd.choice(present)
            moment = day(ago, rnd.randint(9, 17), rnd.choice([0, 5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55]))
            filename, data, source_db = _dataset(rnd, d)
            recipient, details = _recipient(rnd)
            method = rnd.choice([Method.HOMOGLYPH, Method.ZERO_WIDTH]) if rnd.random() < 0.2 else None
            mark(who, filename, data, recipient, details, source_db, method, moment)
            routine += 1
        # проверка найденных в сети данных — примерно раз в две недели, обычно не наши
        if d.weekday() < 5 and rnd.random() < 0.08:
            who = rnd.choice(present)
            sample = to_csv(clients(rnd.randint(20, 80), rnd.randint(10**6, 2 * 10**6)))
            investigate(who, f"found_{rnd.randint(1000, 9999)}.csv", lambda s=sample: s,
                        rnd.choice(FOUND_AT).format(n=rnd.randint(100, 99999)), day(ago, rnd.randint(10, 17), 30))
        # администраторы заходят проверить состояние системы
        if d.weekday() == 0:
            adm = "kuznetsov.ds" if ago < 214 and rnd.random() < 0.6 else admin_name
            admin_task(ago, 9, rnd.randint(0, 50), adm, lambda db, user: None)

    # --- полгода назад: файл для логистического партнёра оказался на форуме
    mark("ivanov.ap", "clients_spb_delivery.csv", to_csv(clients(220, 501)), "ООО «Балтийская логистика»",
         "Адреса доставки, договор № 318/25", "crm", Method.HOMOGLYPH, day(214, 11, 35), key="baltic")
    investigate("officer", "forum_post_77120.csv", lambda: leaked("baltic", 40, 30),
                "https://forum.example.org/threads/77120", day(190, 15, 10), report=True)
    acknowledge(189, 10, "kuznetsov.ds", ["leak_confirmed"])

    # --- три месяца назад: рассылочная база подрядчика в Telegram
    mark("officer", "loyalty_mailing.csv", to_csv(clients(260, 777)), "ООО «Медиаград»",
         "Подготовка рекламной рассылки, договор № 102/26", "crm", None, day(121, 12, 20), key="media")
    investigate("grigorieva.ma", "tg_base_spb.csv", lambda: leaked("media", 100, 40),
                "https://t.me/s/example_leaks/215", day(96, 11, 5), report=True)
    acknowledge(95, 9, "kuznetsov.ds", ["leak_confirmed"])

    # --- обращения к объектам из-за периметра (с домашнего адреса, из командировки)
    mark("ivanov.ap", "contracts_review.json", to_json(contracts(90, 314), "contracts"), "Ковалёв П.С., юридический отдел",
         "Подготовка к судебному заседанию", "crm", None, day(240, 17, 50), key="remote1")
    outside(239, 22, "ivanov.ap", "remote1", "198.51.100.23")
    acknowledge(238, 9, admin_name, ["external_access"])

    # --- последний месяц: утечка выгрузки клиентов через аналитика
    mark("officer", "clients_moscow.csv", to_csv(clients(300, 1)), "Захаров Илья Петрович, отдел продаж",
         "Служебная записка № 1182: сверка клиентской базы", "crm", None, day(25, 10, 40))
    mark("ivanov.ap", "contracts_2026.json", to_json(contracts(), "contracts"), "ООО «Аудит-Консалт» (договор № 45/2026)",
         "Внешний аудит договорной работы", "crm", Method.HOMOGLYPH, day(22, 15, 10), key="contracts")
    mark("officer", "employees.sql", to_sql(employees(), "employees"), "АО «Кадровый центр»",
         "Расчёт компенсационного пакета, письмо № 77-К", "hr", Method.STRUCTURE, day(19, 11, 25))
    export("lebedeva.ov", "clients", DataFormat.CSV, None, "Лебедева Ольга Владимировна, отдел аналитики",
           "Аналитика оттока клиентов за 2026 год", day(15, 9, 50), key="leak")
    mark("ivanov.ap", "clients_vip.csv", to_csv([r for r in clients(1200, 3) if r["segment"] == "Премиальный"]),
         "Козлова Елена Андреевна, отдел маркетинга", "Рассылка для премиальных клиентов", "crm", None,
         day(12, 16, 5), key="vip")
    export("grigorieva.ma", "contracts", DataFormat.JSON, Method.HOMOGLYPH, "ООО «ФинКонтроль» (внешний аудит)",
           "Договор оказания услуг № 112/2026", day(10, 12, 15))
    mark("officer", "partners.json", to_json(partners(), "partners"), "Николаев Сергей Игоревич, юридический отдел",
         "Проверка благонадёжности контрагентов", "crm", None, day(5, 14, 45))
    outside(9, 21, "ivanov.ap", "vip", "203.0.113.45")

    def denied():
        with ctx.db.sessions() as db:
            user = login(db, "grigorieva.ma")
            audit.record(db, Event.ACCESS_DENIED, user=user, ip=ips[user.username], severity="warning",
                         permission="admin_users", path="/admin/users", method="GET")
            audit.raise_alert(db, "access_denied", f"Попытка несанкционированного доступа: {user.username} → GET /admin/users",
                              username=user.username, permission="admin_users", ip=ips[user.username])
            db.commit()
    step(day(8, 13, 5), denied)

    investigate("officer", "forum_dump_48213.csv", lambda: leaked("leak", 120_000, 60),
                "https://forum.example.org/threads/48213", day(3, 10, 30), report=True)
    admin_task(LEBEDEVA_LEFT, 12, 0, "kuznetsov.ds",
               lambda db, adm: admin_service.update_user(db, adm, ips["kuznetsov.ds"], user_of(db, "lebedeva.ov").id, is_active=False))
    investigate("ivanov.ap", "telegram_clients.csv", lambda: to_csv(clients(80, 99)), "https://t.me/s/example_leaks/310",
                day(2, 15, 20))
    investigate("ivanov.ap", "paste_Xk3p9.json", lambda: leaked("contracts", 400, 160),
                "https://pastebin.example.com/raw/Xk3p9", day(1, 11, 45), report=True)
    acknowledge(0, 9, admin_name, ["access_denied", "external_access"])

    events.sort(key=lambda e: (e[0], e[1]))
    for n, (_, _, fn) in enumerate(events, 1):
        fn()
        if n % 100 == 0:
            log(f"  событий сценария: {n} из {len(events)}")
    log(f"Учётные записи: {', '.join(u for u, *_ in STAFF)}")
    log(f"Выдачи файлов: {stats['objects']} (повседневных {routine}), выгрузки из СУБД: {stats['exports']}")
    log(f"Верификации: {stats['incidents']}")

    # Цепочка пересчитывается после переноса всех событий; проверка целостности и
    # копия — только после этого (раньше проверка увидела бы «разрывы» от переноса).
    tl.rechain()
    integrity = maintenance.run_task(ctx, "integrity", trigger="manual")
    if not integrity.ok:
        raise RuntimeError(f"Проверка целостности после заполнения не пройдена: {integrity.message}")
    result = maintenance.run_task(ctx, "backup", trigger="manual")
    log(f"Целостность: {integrity.message}; резервная копия: {result.message}")
    return stats
