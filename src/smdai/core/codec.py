"""Избыточное кодирование маркера в битовый поток носителей.

Методы «микроизменения структуры» и «стеганография» дают упорядоченную
последовательность позиций-носителей, каждая из которых хранит один бит
(чётность пробелов после запятой, латинская/кириллическая буква и т.п.).

Кадр = синхрослово (16 бит) + маркер (96 бит) = 112 бит. Кадр повторяется
циклически по всем носителям документа: носитель i хранит бит кадра i mod 112.

Декодирование устойчиво к обрезке (утёк фрагмент из середины файла) и к
частичной порче:
  1. для каждого остатка r = i mod 112 считаются голоса «за 1» и «за 0»;
  2. для каждой из 112 возможных фаз собирается кадр мажоритарным
     голосованием, проверяется синхрослово, затем HMAC маркера;
  3. помимо всего потока декодируются перекрывающиеся окна — так
     находятся несколько разных маркеров в склеенных фрагментах.

Оценка ошибки первого рода: на одну попытку декодирования случайный поток
проходит синхрослово и HMAC с вероятностью 2^-16 * 2^-32 = 2^-48 ≈ 3.6e-15.
С учётом перебора «ничьих» (×16) и окон даже для 10^4 окон (файл 50 МБ)
это ≈ 6e-10 < 10^-9, а найденный код дополнительно должен присутствовать
в реестре (вероятность ~N/2^63).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from smdai.core.signature import PAYLOAD_BITS, PAYLOAD_BYTES

SYNC_WORD = 0xE5B2
SYNC_BITS = 16
FRAME_BITS = SYNC_BITS + PAYLOAD_BITS  # 112

_SYNC = [(SYNC_WORD >> (SYNC_BITS - 1 - i)) & 1 for i in range(SYNC_BITS)]

# Окна для поиска нескольких маркеров в одном документе.
WINDOW_FRAMES = 8
# Максимум перебираемых «ничейных» битов: увеличивает число попыток не более чем в 16 раз.
MAX_TIES = 4


def bytes_to_bits(data: bytes) -> list[int]:
    return [(byte >> (7 - i)) & 1 for byte in data for i in range(8)]


def bits_to_bytes(bits: Sequence[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for bit in bits[i : i + 8]:
            byte = (byte << 1) | bit
        out.append(byte)
    return bytes(out)


def build_frame(payload: bytes) -> list[int]:
    if len(payload) != PAYLOAD_BYTES:
        raise ValueError("Неверная длина маркера")
    return _SYNC + bytes_to_bits(payload)


def spread(payload: bytes, n_carriers: int, offset: int = 0) -> bytearray:
    """Битовая последовательность для n носителей: кадр, повторённый циклически.

    offset — сколько носителей уже использовано в предыдущих порциях потока:
    при порционной выгрузке фаза кадра продолжается, и весь файл декодируется
    как единый поток.
    """
    frame = build_frame(payload)
    shift = offset % FRAME_BITS
    frame = frame[shift:] + frame[:shift]
    reps, rest = divmod(n_carriers, FRAME_BITS)
    return bytearray(frame * reps + frame[:rest])


@dataclass(frozen=True, slots=True)
class DecodedFrame:
    payload: bytes
    copies: float  # сколько полных копий кадра покрыто носителями
    agreement: float  # доля носителей, согласных с восстановленным кадром


def _decode_segment(bits: bytes | bytearray) -> list[DecodedFrame]:
    n = len(bits)
    L = FRAME_BITS
    if n < L:
        return []
    ones = [bits[r::L].count(1) for r in range(L)]
    total = [(n - r + L - 1) // L for r in range(L)]
    voted = [1 if 2 * ones[r] > total[r] else 0 for r in range(L)]
    tied = [2 * ones[r] == total[r] for r in range(L)]
    agreement = sum(max(ones[r], total[r] - ones[r]) for r in range(L)) / n

    found = []
    for phase in range(L):
        # носитель с остатком r хранит бит кадра (phase + r) mod L
        if any(voted[(j - phase) % L] != _SYNC[j] and not tied[(j - phase) % L] for j in range(SYNC_BITS)):
            continue
        frame = [voted[(j - phase) % L] for j in range(L)]
        # «ничьи» голосования (чётное число копий, поровну 0 и 1) перебираются:
        # верный вариант отберёт HMAC. Перебор ограничен MAX_TIES битами.
        ties = [j for j in range(SYNC_BITS, L) if tied[(j - phase) % L]][:MAX_TIES]
        for mask in range(1 << len(ties)):
            for k, j in enumerate(ties):
                frame[j] = (mask >> k) & 1
            found.append(DecodedFrame(bits_to_bytes(frame[SYNC_BITS:]), copies=n / L, agreement=agreement))
    return found


def decode(bits: bytes | bytearray) -> list[DecodedFrame]:
    """Все кандидаты-маркеры из потока (HMAC проверяется вызывающей стороной)."""
    candidates = list(_decode_segment(bits))
    window = WINDOW_FRAMES * FRAME_BITS
    if len(bits) > 2 * window:
        step = window // 2
        for start in range(0, len(bits) - window + 1, step):
            candidates.extend(_decode_segment(bits[start : start + window]))

    best: dict[bytes, DecodedFrame] = {}
    for c in candidates:
        prev = best.get(c.payload)
        if prev is None or c.copies > prev.copies:
            best[c.payload] = c
    return list(best.values())
