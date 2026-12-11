"""Отчёт об инциденте в формате PDF — техническое заключение об атрибуции.

Структура документа:
  1. Заключение (подтверждена ли утечка, сколько источников).
  2. Сведения об исследованном материале (файл, SHA-256, где обнаружен).
  3. Результаты атрибуции: получатель, БД, сессия выгрузки, объект, метод,
     код сигнатуры и показатели надёжности по каждому источнику.
  4. Журнал передачи объекта: кто, когда и с какого IP получал объект.
  5. Методика исследования и оценка достоверности.
Шрифты DejaVu входят в пакет, поэтому кириллица одинаково отображается
на любой ОС и в Docker-образе.
"""

from __future__ import annotations

import io
from datetime import UTC, datetime
from pathlib import Path
from xml.sax.saxutils import escape
from zoneinfo import ZoneInfo

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from smdai import __version__
from smdai.core.codec import FRAME_BITS
from smdai.db.models import AuditLog, Incident

FONTS_DIR = Path(__file__).parent / "fonts"

INK = colors.HexColor("#1c2433")
MUTED = colors.HexColor("#667085")
BORDER = colors.HexColor("#d0d7e2")
HEAD_BG = colors.HexColor("#f1f4f8")
DANGER = colors.HexColor("#c4320a")
DANGER_BG = colors.HexColor("#fdece6")
SUCCESS = colors.HexColor("#12805c")
SUCCESS_BG = colors.HexColor("#e3f5ee")

_fonts_ready = False


def _register_fonts() -> None:
    global _fonts_ready
    if _fonts_ready:
        return
    pdfmetrics.registerFont(TTFont("DejaVu", FONTS_DIR / "DejaVuSans.ttf"))
    pdfmetrics.registerFont(TTFont("DejaVu-Bold", FONTS_DIR / "DejaVuSans-Bold.ttf"))
    pdfmetrics.registerFont(TTFont("DejaVu-Mono", FONTS_DIR / "DejaVuSansMono.ttf"))
    pdfmetrics.registerFontFamily("DejaVu", normal="DejaVu", bold="DejaVu-Bold", italic="DejaVu", boldItalic="DejaVu-Bold")
    _fonts_ready = True


def _styles() -> dict[str, ParagraphStyle]:
    # splitLongWords: слово длиннее строки (адрес, имя файла без пробелов) переносится по символам
    base = ParagraphStyle("base", fontName="DejaVu", fontSize=9.5, leading=13, textColor=INK, splitLongWords=1)
    return {
        "base": base,
        "title": ParagraphStyle("title", base, fontName="DejaVu-Bold", fontSize=16, leading=20, spaceAfter=2),
        "subtitle": ParagraphStyle("subtitle", base, textColor=MUTED, fontSize=9),
        # keepWithNext: заголовок раздела не остаётся один внизу страницы
        "h2": ParagraphStyle("h2", base, fontName="DejaVu-Bold", fontSize=11.5, leading=15, spaceBefore=12, spaceAfter=6, keepWithNext=1),
        "label": ParagraphStyle("label", base, textColor=MUTED),
        "mono": ParagraphStyle("mono", base, fontName="DejaVu-Mono", fontSize=8.5),
        "small": ParagraphStyle("small", base, fontSize=8, leading=11, textColor=MUTED),
        "verdict": ParagraphStyle("verdict", base, fontName="DejaVu-Bold", fontSize=13, leading=17),
        "cell": ParagraphStyle("cell", base, fontSize=8.5, leading=11),
        "cellhead": ParagraphStyle("cellhead", base, fontName="DejaVu-Bold", fontSize=8, leading=10, textColor=MUTED),
        "center": ParagraphStyle("center", base, alignment=TA_CENTER, textColor=MUTED, fontSize=8),
    }


# Строка таблицы не может быть выше страницы (ReportLab не разрывает ячейку), поэтому очень
# длинные значения сокращаются; полный текст остаётся в JSON-отчёте и в карточке инцидента.
CELL_LIMIT = 1200


def _p(text: object, style: ParagraphStyle) -> Paragraph:
    if text in (None, ""):
        return Paragraph("—", style)
    value = str(text)
    if len(value) > CELL_LIMIT:
        value = value[:CELL_LIMIT].rstrip() + f"… (сокращено, всего {len(value)} символов; полный текст — в JSON-отчёте)"
    return Paragraph(escape(value), style)


class _Ctx:
    def __init__(self, tz: ZoneInfo):
        self.tz = tz
        self.s = _styles()

    def dt(self, value: datetime | str | None) -> str:
        if value is None:
            return "—"
        if isinstance(value, str):
            value = datetime.fromisoformat(value)
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.astimezone(self.tz).strftime("%d.%m.%Y %H:%M:%S")

    def props(self, rows: list[tuple[str, object, str]]) -> Table:
        """Таблица «поле — значение»; третий элемент — стиль значения."""
        data = [[_p(k, self.s["label"]), _p(v, self.s[style])] for k, v, style in rows]
        t = Table(data, colWidths=[52 * mm, None])
        t.setStyle(
            TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LINEBELOW", (0, 0), (-1, -2), 0.4, BORDER),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ]
            )
        )
        return t

    def grid(self, header: list[str], rows: list[list[object]], widths: list[float], highlight: set[int] = frozenset()) -> Table:
        data = [[_p(h, self.s["cellhead"]) for h in header]]
        data += [[_p(c, self.s["cell"]) for c in r] for r in rows]
        t = Table(data, colWidths=widths, repeatRows=1)
        style = [
            ("BACKGROUND", (0, 0), (-1, 0), HEAD_BG),
            ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]
        style += [("BACKGROUND", (0, i + 1), (-1, i + 1), DANGER_BG) for i in highlight]
        t.setStyle(TableStyle(style))
        return t


def _verdict_box(c: _Ctx, inc: Incident, sources: int) -> Table:
    if inc.status == "confirmed":
        title, text, fg, bg = (
            "УТЕЧКА ПОДТВЕРЖДЕНА",
            f"Исследованный материал содержит скрытые сигнатуры организации. "
            f"Источник утечки установлен по {sources} сигнатур{'е' if sources == 1 else 'ам'} (см. раздел 2).",
            DANGER,
            DANGER_BG,
        )
    else:
        title, text, fg, bg = (
            "МАРКЕРЫ ОРГАНИЗАЦИИ НЕ ОБНАРУЖЕНЫ",
            "В исследованном материале не найдено сигнатур, выданных системой. Данные не проходили маркировку, "
            "не принадлежат организации либо маркеры были уничтожены.",
            SUCCESS,
            SUCCESS_BG,
        )
    t = Table([[Paragraph(title, ParagraphStyle("v", c.s["verdict"], textColor=fg))], [_p(text, c.s["base"])]], colWidths=[None])
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), bg),
                ("BOX", (0, 0), (-1, -1), 0.8, fg),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (0, 0), 8),
                ("BOTTOMPADDING", (0, -1), (-1, -1), 8),
            ]
        )
    )
    return t


def incident_pdf(
    inc: Incident,
    transfers: dict[str, list[AuditLog]],
    generated_by: str,
    tz: str = "Europe/Moscow",
) -> bytes:
    """PDF-заключение по инциденту.

    transfers — события журнала (выдачи, внешние обращения) по каждому
    атрибутированному объекту: {object_id: [AuditLog, ...]}.
    """
    _register_fonts()
    c = _Ctx(ZoneInfo(tz))
    s = c.s
    attributed = [f for f in inc.findings if f.get("registered")]
    unregistered = [f for f in inc.findings if not f.get("registered")]
    generated_at = datetime.now(UTC)

    story: list = [
        Paragraph("Техническое заключение об атрибуции источника утечки", s["title"]),
        _p(f"Инцидент {inc.id} · сформировано {c.dt(generated_at)}", s["subtitle"]),
        Spacer(1, 10),
        _verdict_box(c, inc, len(attributed)),
        Paragraph("1. Сведения об исследовании", s["h2"]),
        c.props(
            [
                ("Дата и время верификации", c.dt(inc.created_at), "base"),
                ("Аналитик", inc.created_by.full_name or inc.created_by.username, "base"),
                ("Исследованный материал", inc.filename, "base"),
                ("Размер", f"{inc.size:,} байт".replace(",", " "), "base"),
                ("Хэш SHA-256", inc.sha256, "mono"),
                ("Место обнаружения", inc.source_url, "base"),
            ]
        ),
    ]

    story.append(Paragraph("2. Результаты атрибуции", s["h2"]))
    if not attributed:
        story.append(_p("Сигнатуры, зарегистрированные в реестре, не обнаружены.", s["base"]))
    for n, f in enumerate(attributed, 1):
        if f["method"] == "zero_width":
            reliability = f"найдено кадров сигнатуры: {int(f['copies'])}"
        else:
            reliability = (
                f"копий маркера: {f['copies']:.1f}; согласованность носителей: {f['agreement'] * 100:.1f} %"
            )
        block = [
            Paragraph(
                f"Источник № {n}" if len(attributed) > 1 else "Источник утечки",
                ParagraphStyle("h3", s["base"], fontName="DejaVu-Bold", spaceBefore=4, spaceAfter=4, keepWithNext=1),
            ),
            c.props(
                [
                    ("Получатель", f["recipient"], "base"),
                    ("Сведения о получателе", f.get("recipient_details"), "base"),
                    ("База данных (сегмент)", f.get("source_db"), "base"),
                    ("Сессия выгрузки", f["export_session"], "mono"),
                    ("Маркированный объект", f["object_filename"], "base"),
                    ("Идентификатор объекта", f["object_id"], "mono"),
                    ("Дата выдачи", c.dt(f["issued_at"]), "base"),
                    ("Выдал", f["issued_by"], "base"),
                    ("Метод обнаружения", f["method_title"], "base"),
                    ("Код сигнатуры", f["code"], "mono"),
                    ("Идентификатор сигнатуры", f["signature_id"], "mono"),
                    ("Показатели надёжности", reliability, "base"),
                ]
            ),
            Spacer(1, 6),
        ]
        # заголовок держится вместе с таблицей (keepWithNext); таблица выше страницы
        # продолжается на следующей, а не переносится целиком, оставляя пустую страницу
        story.extend(block)
    if unregistered:
        story.append(
            _p(
                "Дополнительно обнаружены подлинные маркеры (контрольная сумма HMAC верна), отсутствующие в реестре: "
                + ", ".join(f["code"] for f in unregistered)
                + ". Возможно повреждение реестра сигнатур.",
                ParagraphStyle("warn", s["base"], textColor=DANGER),
            )
        )

    if attributed:
        story.append(Paragraph("3. Журнал передачи объекта", s["h2"]))
        story.append(_p("Обращения к атрибутированным объектам, зафиксированные системой (выдача и сетевой мониторинг).", s["small"]))
        story.append(Spacer(1, 4))
        titles = {"mark": "Маркировка и выдача", "download": "Скачивание", "external_access": "Обращение с внешнего IP"}
        for f in attributed:
            events = transfers.get(f["object_id"], [])
            rows, external = [], set()
            for i, e in enumerate(events):
                rows.append([c.dt(e.ts), titles.get(e.event, e.event), e.username or "—", e.ip or "—"])
                if e.event == "external_access":
                    external.add(i)
            if len(attributed) > 1:
                story.append(_p(f"Объект «{f['object_filename']}», получатель «{f['recipient']}»", s["label"]))
            if rows:
                story.append(c.grid(["Время", "Событие", "Пользователь", "IP-адрес"], rows, [38 * mm, 48 * mm, 40 * mm, None], external))
            else:
                story.append(_p("Событий нет.", s["base"]))
            story.append(Spacer(1, 6))

    story += [
        Paragraph(f"{4 if attributed else 3}. Методика и достоверность", s["h2"]),
        _p(
            "Перед передачей каждый объект маркируется уникальной скрытой сигнатурой: 63-битный код, "
            "защищённый контрольной суммой HMAC-SHA256 на секретном ключе организации. Сигнатура встраивается "
            "одним из методов: невидимые символы Unicode, микроизменения структуры (необязательные кавычки, "
            "незначимые пробелы) или замена букв визуально идентичными (гомоглифы). Связь сигнатуры с получателем, "
            "базой данных и сессией выгрузки хранится в реестре, целостность записей которого защищена HMAC.",
            s["base"],
        ),
        Spacer(1, 4),
        # последний абзац и подпись не разрываются между листами
        KeepTogether(
            [
                _p(
                    f"При верификации маркер извлекается всеми методами без учёта формата материала. Для структурных "
                    f"методов кадр ({FRAME_BITS} бит: синхрослово и маркер) многократно повторяется и восстанавливается "
                    "мажоритарным голосованием, что обеспечивает устойчивость к обрезке и частичному искажению данных. "
                    "Вероятность ложной атрибуции (ошибка первого рода) не превышает 10⁻⁹: случайные данные проходят "
                    "проверку синхрослова и контрольной суммы с вероятностью 2⁻⁴⁸, а найденный код дополнительно "
                    "должен присутствовать в реестре.",
                    s["base"],
                ),
                Spacer(1, 16),
                Table(
                    [[_p("Заключение сформировал", s["label"]), _p(generated_by, s["base"]), _p("____________ (подпись)", s["label"])]],
                    colWidths=[50 * mm, None, 48 * mm],
                    style=[("LEFTPADDING", (0, 0), (0, 0), 0), ("VALIGN", (0, 0), (-1, -1), "BOTTOM")],
                ),
            ]
        ),
    ]

    def on_page(canvas, doc):
        canvas.saveState()
        canvas.setFont("DejaVu", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(18 * mm, 10 * mm, f"СМДАИ {__version__} · Инцидент {inc.id}")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Лист {doc.page}")
        canvas.setStrokeColor(BORDER)
        canvas.line(18 * mm, 13 * mm, A4[0] - 18 * mm, 13 * mm)
        canvas.restoreState()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=16 * mm,
        bottomMargin=20 * mm,
        title=f"Заключение по инциденту {inc.id}",
        author="СМДАИ",
        subject="Техническое заключение об атрибуции источника утечки",
    )
    doc.build(story, onFirstPage=on_page, onLaterPages=on_page)
    return buf.getvalue()
