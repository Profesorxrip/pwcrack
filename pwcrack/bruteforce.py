"""Kaba kuvvet (brute-force) motoru.

Arama uzayı [min_len, max_len] aralığındaki tüm uzunluklar için
charset^length kombinasyonlarının birleşiminden oluşur. Her adaya global
bir indeks atanır, böylece iş parçacıkları/süreçler arasında çakışmadan
paylaştırılabilir (indeks -> kelime dönüşümü sabit tabanlı sayma ile yapılır).
"""

from __future__ import annotations

import multiprocessing as mp
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable, Iterator, Optional


def length_bucket_sizes(charset_len: int, min_len: int, max_len: int) -> list[int]:
    return [charset_len**length for length in range(min_len, max_len + 1)]


def total_keyspace(charset_len: int, min_len: int, max_len: int) -> int:
    return sum(length_bucket_sizes(charset_len, min_len, max_len))


def index_to_word(global_index: int, charset: str, min_len: int, max_len: int) -> str:
    """Global indeksi (0 tabanlı) karşılık gelen kelimeye çevirir."""
    c = len(charset)
    remaining = global_index
    for length in range(min_len, max_len + 1):
        bucket_size = c**length
        if remaining < bucket_size:
            digits = []
            idx = remaining
            for _ in range(length):
                digits.append(charset[idx % c])
                idx //= c
            digits.reverse()
            return "".join(digits)
        remaining -= bucket_size
    raise IndexError("global_index arama uzayının dışında")


def iter_words(charset: str, min_len: int, max_len: int, start: int = 0, stop: Optional[int] = None) -> Iterator[str]:
    """[start, stop) aralığındaki kelimeleri sırayla üretir."""
    total = total_keyspace(len(charset), min_len, max_len)
    stop = total if stop is None else min(stop, total)
    for i in range(start, stop):
        yield index_to_word(i, charset, min_len, max_len)


@dataclass
class CrackResult:
    found: bool
    word: Optional[str]
    attempts: int
    elapsed_seconds: float


def _worker_scan_range(args) -> Optional[str]:
    """Bir alt-aralığı tarar; bulursa kelimeyi, bulamazsa None döndürür."""
    verifier, charset, min_len, max_len, start, stop = args
    for i in range(start, stop):
        word = index_to_word(i, charset, min_len, max_len)
        if verifier(word):
            return word
    return None


def crack(
    verifier: Callable[[str], bool],
    charset: str,
    min_len: int,
    max_len: int,
    workers: int = 1,
    chunk_size: int = 20_000,
    progress_callback: Optional[Callable[[int, int, float], None]] = None,
) -> CrackResult:
    """Verilen verifier'ı sağlayan kelimeyi kaba kuvvetle arar.

    workers=1 ise tek süreçte (bcrypt/scrypt gibi ağır hash'ler için genelde
    yeterlidir), workers>1 ise ProcessPoolExecutor ile paralel tarama yapar.
    """
    total = total_keyspace(len(charset), min_len, max_len)
    start_time = time.monotonic()

    if workers <= 1:
        attempts = 0
        for i in range(total):
            word = index_to_word(i, charset, min_len, max_len)
            attempts += 1
            if verifier(word):
                return CrackResult(True, word, attempts, time.monotonic() - start_time)
            if progress_callback and attempts % chunk_size == 0:
                progress_callback(attempts, total, time.monotonic() - start_time)
        return CrackResult(False, None, attempts, time.monotonic() - start_time)

    # Çok süreçli tarama
    chunks = []
    i = 0
    while i < total:
        j = min(i + chunk_size, total)
        chunks.append((verifier, charset, min_len, max_len, i, j))
        i = j

    attempts_done = 0
    found_word = None
    ctx = mp.get_context("spawn")
    with ProcessPoolExecutor(max_workers=workers, mp_context=ctx) as executor:
        futures = {executor.submit(_worker_scan_range, c): c for c in chunks}
        try:
            for future in as_completed(futures):
                c = futures[future]
                attempts_done += c[5] - c[4]
                result = future.result()
                if progress_callback:
                    progress_callback(attempts_done, total, time.monotonic() - start_time)
                if result is not None:
                    found_word = result
                    for f in futures:
                        f.cancel()
                    break
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

    return CrackResult(
        found=found_word is not None,
        word=found_word,
        attempts=attempts_done,
        elapsed_seconds=time.monotonic() - start_time,
    )
