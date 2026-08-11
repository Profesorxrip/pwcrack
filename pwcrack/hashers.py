"""Desteklenen hash türleri için doğrulama (verify) fonksiyonları.

Her `build_verifier` çağrısı, bir adayı (str) alıp True/False döndüren
saf bir fonksiyon üretir. Bu fonksiyonlar `multiprocessing` worker'larına
gönderilebilecek şekilde picklable tutulur (closure yerine partial/callable
sınıflar kullanılır).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

try:
    import bcrypt as _bcrypt
except ImportError:  # pragma: no cover
    _bcrypt = None

FAST_ALGOS = {
    "md5": hashlib.md5,
    "sha1": hashlib.sha1,
    "sha256": hashlib.sha256,
    "sha512": hashlib.sha512,
}

SUPPORTED_TYPES = tuple(FAST_ALGOS) + ("bcrypt", "scrypt")


@dataclass(frozen=True)
class FastHashVerifier:
    algo: str
    target_hex: str

    def __call__(self, word: str) -> bool:
        h = FAST_ALGOS[self.algo](word.encode("utf-8", errors="ignore")).hexdigest()
        return h == self.target_hex


@dataclass(frozen=True)
class BcryptVerifier:
    target: str  # tam bcrypt hash string, örn: $2b$12$....

    def __call__(self, word: str) -> bool:
        if _bcrypt is None:
            raise RuntimeError(
                "bcrypt paketi kurulu değil. `pip install bcrypt` ile kurun."
            )
        try:
            return _bcrypt.checkpw(
                word.encode("utf-8", errors="ignore"), self.target.encode("utf-8")
            )
        except ValueError:
            return False


@dataclass(frozen=True)
class ScryptVerifier:
    target_hex: str
    salt: bytes
    n: int
    r: int
    p: int
    dklen: int

    def __call__(self, word: str) -> bool:
        digest = hashlib.scrypt(
            word.encode("utf-8", errors="ignore"),
            salt=self.salt,
            n=self.n,
            r=self.r,
            p=self.p,
            dklen=self.dklen,
        )
        return digest.hex() == self.target_hex


def build_verifier(hash_type: str, target: str, **kwargs):
    """CLI argümanlarından bir verifier nesnesi üretir (picklable)."""
    hash_type = hash_type.lower()

    if hash_type in FAST_ALGOS:
        return FastHashVerifier(algo=hash_type, target_hex=target.strip().lower())

    if hash_type == "bcrypt":
        return BcryptVerifier(target=target.strip())

    if hash_type == "scrypt":
        salt_hex = kwargs.get("salt")
        if not salt_hex:
            raise ValueError("scrypt için --salt (hex) gereklidir.")
        return ScryptVerifier(
            target_hex=target.strip().lower(),
            salt=bytes.fromhex(salt_hex),
            n=kwargs.get("n", 16384),
            r=kwargs.get("r", 8),
            p=kwargs.get("p", 1),
            dklen=kwargs.get("dklen", 32),
        )

    raise ValueError(
        f"Desteklenmeyen hash türü: {hash_type!r}. Geçerli değerler: {', '.join(SUPPORTED_TYPES)}"
    )


def detect_hash_type(target: str) -> str | None:
    """Hash string'inden basit sezgisel tür tespiti (kesin değildir)."""
    target = target.strip()
    if target.startswith(("$2a$", "$2b$", "$2y$")):
        return "bcrypt"
    if all(c in "0123456789abcdefABCDEF" for c in target):
        length = len(target)
        if length == 32:
            return "md5"
        if length == 40:
            return "sha1"
        if length == 64:
            return "sha256"
        if length == 128:
            return "sha512"
    return None
