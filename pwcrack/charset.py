"""Kaba kuvvet denemeleri için karakter kümesi (charset) tanımları."""

import string

DIGITS = string.digits                                  # 0-9
LOWER = string.ascii_lowercase                           # a-z
UPPER = string.ascii_uppercase                           # A-Z
LOWER_DIGITS = LOWER + DIGITS
ALNUM = LOWER + UPPER + DIGITS                            # a-zA-Z0-9
SPECIAL = "!@#$%^&*()-_=+"
ALNUM_SPECIAL = ALNUM + SPECIAL

PRESETS = {
    "digits": DIGITS,
    "lower": LOWER,
    "upper": UPPER,
    "lower+digits": LOWER_DIGITS,
    "alnum": ALNUM,
    "alnum+special": ALNUM_SPECIAL,
}


def resolve_charset(name: str, custom: str | None = None) -> str:
    """Bir preset adından ya da özel bir dizeden charset döndürür."""
    if custom:
        # Yinelenen karakterleri kaldır, sırayı koru
        seen = []
        for ch in custom:
            if ch not in seen:
                seen.append(ch)
        return "".join(seen)

    if name not in PRESETS:
        valid = ", ".join(PRESETS)
        raise ValueError(f"Bilinmeyen charset preset: {name!r}. Geçerli değerler: {valid}")
    return PRESETS[name]
