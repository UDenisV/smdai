"""Ошибки прикладного уровня (общие для HTTP API и веб-интерфейса)."""

from __future__ import annotations


class ServiceError(Exception):
    def __init__(self, status_code: int, message: str):
        super().__init__(message)
        self.status_code = status_code
        self.message = message


class NotFound(ServiceError):
    def __init__(self, message: str = "Объект не найден"):
        super().__init__(404, message)


class Invalid(ServiceError):
    def __init__(self, message: str):
        super().__init__(422, message)


class Conflict(ServiceError):
    def __init__(self, message: str):
        super().__init__(409, message)
