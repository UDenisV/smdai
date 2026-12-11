"""Технические отчёты об инцидентах: JSON (для SIEM) и PDF (заключение об атрибуции)."""

from smdai.reports.json_report import incident_report
from smdai.reports.pdf_report import incident_pdf

__all__ = ["incident_pdf", "incident_report"]
