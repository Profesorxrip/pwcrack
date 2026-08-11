"""pwcrack komut satırı arayüzü."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .bruteforce import crack, total_keyspace
from .charset import PRESETS, resolve_charset
from .hashers import SUPPORTED_TYPES, build_verifier, detect_hash_type

BANNER = r"""
 _ __  __      ___ _ __ __ _  ___| | __
| '_ \\ \ /\ / / __| '__/ _` |/ __| |/ /
| |_) \ V  V | (__| | | (_| | (__|   <
| .__/ \_/\_/ \___|_|  \__,_|\___|_|\_\
|_|            brute-force ogrenim araci
"""

DISCLAIMER = """\
ONEMLI - YASAL KULLANIM UYARISI
--------------------------------
Bu arac SADECE asagidaki durumlar icin tasarlanmistir:
  * CTF / guvenlik egitimi
  * Kendinize ait hash/sifrelerin kurtarilmasi
  * Acikca yetki verilmis (yazili izinli) pentest calismalari

Baskasina ait hesap/sisteme izinsiz erisim denemek suctur ve bu aracin
amaci disindadir. Devam ederek bu hash/sifre uzerinde yasal hakkiniz
oldugunu (ya da acik yetkiniz oldugunu) onayliyorsunuz.
"""


def _confirm(auto_yes: bool) -> bool:
    if auto_yes:
        return True
    try:
        answer = input("Devam etmek istiyor musunuz? [evet/hayir]: ").strip().lower()
    except EOFError:
        return False
    return answer in ("evet", "e", "yes", "y")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pwcrack",
        description="Egitim/CTF amacli kaba kuvvet (brute-force) hash kirma araci.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    crack_p = sub.add_parser("crack", help="Bir hash'i kaba kuvvetle kirmayi dener")
    crack_p.add_argument("--hash", required=True, help="Hedef hash (veya bcrypt icin tam hash string'i)")
    crack_p.add_argument(
        "--type",
        choices=list(SUPPORTED_TYPES) + ["auto"],
        default="auto",
        help="Hash turu (varsayilan: auto -> hash formatindan tahmin eder)",
    )
    crack_p.add_argument(
        "--charset",
        default="lower+digits",
        choices=list(PRESETS),
        help="Kullanilacak karakter kumesi preset'i (varsayilan: lower+digits)",
    )
    crack_p.add_argument("--charset-custom", default=None, help="Ozel charset (preset yerine kullanilir)")
    crack_p.add_argument("--min-len", type=int, default=1, help="Minimum sifre uzunlugu (varsayilan: 1)")
    crack_p.add_argument("--max-len", type=int, default=4, help="Maksimum sifre uzunlugu (varsayilan: 4)")
    crack_p.add_argument("--workers", type=int, default=1, help="Paralel surec sayisi (varsayilan: 1)")
    crack_p.add_argument("--yes", action="store_true", help="Yasal kullanim onayini otomatik kabul et (dikkatli kullanin)")

    # scrypt icin ek parametreler
    crack_p.add_argument("--salt", default=None, help="scrypt icin hex-encoded salt")
    crack_p.add_argument("--n", type=int, default=16384, help="scrypt N parametresi (varsayilan: 16384)")
    crack_p.add_argument("--r", type=int, default=8, help="scrypt r parametresi (varsayilan: 8)")
    crack_p.add_argument("--p", type=int, default=1, help="scrypt p parametresi (varsayilan: 1)")
    crack_p.add_argument("--dklen", type=int, default=32, help="scrypt cikti uzunlugu (bayt, varsayilan: 32)")

    keyspace_p = sub.add_parser("keyspace", help="Bir arama uzayinin boyutunu hesaplar (kirmaya baslamadan)")
    keyspace_p.add_argument("--charset", default="lower+digits", choices=list(PRESETS))
    keyspace_p.add_argument("--charset-custom", default=None)
    keyspace_p.add_argument("--min-len", type=int, default=1)
    keyspace_p.add_argument("--max-len", type=int, default=4)

    return parser


def cmd_keyspace(args: argparse.Namespace) -> int:
    charset = resolve_charset(args.charset, args.charset_custom)
    total = total_keyspace(len(charset), args.min_len, args.max_len)
    print(f"Charset boyutu : {len(charset)}  ({charset})")
    print(f"Uzunluk araligi: {args.min_len}-{args.max_len}")
    print(f"Toplam kombinasyon: {total:,}")
    return 0


def cmd_crack(args: argparse.Namespace) -> int:
    print(BANNER)
    print(DISCLAIMER)
    if not _confirm(args.yes):
        print("Iptal edildi.")
        return 1

    hash_type = args.type
    if hash_type == "auto":
        detected = detect_hash_type(args.hash)
        if not detected:
            print("Hash turu otomatik tespit edilemedi. Lutfen --type ile belirtin.", file=sys.stderr)
            return 2
        hash_type = detected
        print(f"[*] Tespit edilen hash turu: {hash_type}")

    try:
        verifier = build_verifier(
            hash_type,
            args.hash,
            salt=args.salt,
            n=args.n,
            r=args.r,
            p=args.p,
            dklen=args.dklen,
        )
    except (ValueError, RuntimeError) as exc:
        print(f"Hata: {exc}", file=sys.stderr)
        return 2

    charset = resolve_charset(args.charset, args.charset_custom)
    total = total_keyspace(len(charset), args.min_len, args.max_len)
    print(f"[*] Charset: {charset!r} (boyut={len(charset)})")
    print(f"[*] Uzunluk araligi: {args.min_len}-{args.max_len}")
    print(f"[*] Toplam kombinasyon: {total:,}")

    if hash_type in ("bcrypt", "scrypt") and total > 2_000_000:
        print(
            "[!] Uyari: bcrypt/scrypt kasitli olarak yavastir; bu buyuklukte bir "
            "arama uzayi cok uzun surebilir. --max-len degerini dusurmeyi dusunun.",
            file=sys.stderr,
        )

    def on_progress(done: int, total_: int, elapsed: float) -> None:
        rate = done / elapsed if elapsed > 0 else 0
        pct = (done / total_ * 100) if total_ else 0
        print(f"\r[*] {done:,}/{total_:,} (%{pct:5.1f}) ~{rate:,.0f} deneme/sn", end="", flush=True)

    result = crack(
        verifier,
        charset,
        args.min_len,
        args.max_len,
        workers=max(1, args.workers),
        progress_callback=on_progress,
    )
    print()  # ilerleme satirindan sonra yeni satir

    if result.found:
        print(f"[+] BULUNDU: {result.word!r}")
        print(f"[+] Deneme sayisi: {result.attempts:,}  Sure: {result.elapsed_seconds:.2f}s")
        return 0

    print(f"[-] Bulunamadi. Deneme sayisi: {result.attempts:,}  Sure: {result.elapsed_seconds:.2f}s")
    print("[-] Charset veya uzunluk araligini genisletmeyi deneyin.")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "crack":
        return cmd_crack(args)
    if args.command == "keyspace":
        return cmd_keyspace(args)

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
