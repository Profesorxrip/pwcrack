import hashlib

import pytest

from pwcrack.hashers import build_verifier, detect_hash_type


@pytest.mark.parametrize("algo", ["md5", "sha1", "sha256", "sha512"])
def test_fast_hash_verifier_matches(algo):
    word = "sifre123"
    digest = getattr(hashlib, algo)(word.encode()).hexdigest()
    verifier = build_verifier(algo, digest)
    assert verifier(word) is True
    assert verifier("yanlis") is False


def test_scrypt_verifier_matches():
    word = "gizli1"
    salt = bytes.fromhex("aabbccddeeff00112233445566778899")
    n, r, p, dklen = 16, 1, 1, 32  # test icin kucuk parametreler (hizli)
    digest = hashlib.scrypt(word.encode(), salt=salt, n=n, r=r, p=p, dklen=dklen).hex()

    verifier = build_verifier(
        "scrypt", digest, salt=salt.hex(), n=n, r=r, p=p, dklen=dklen
    )
    assert verifier(word) is True
    assert verifier("baska") is False


def test_bcrypt_verifier_matches():
    bcrypt = pytest.importorskip("bcrypt")
    word = b"kisasifre"
    hashed = bcrypt.hashpw(word, bcrypt.gensalt(rounds=4)).decode()

    verifier = build_verifier("bcrypt", hashed)
    assert verifier(word.decode()) is True
    assert verifier("yanlissifre") is False


def test_detect_hash_type():
    assert detect_hash_type("d41d8cd98f00b204e9800998ecf8427e") == "md5"
    assert detect_hash_type("da39a3ee5e6b4b0d3255bfef95601890afd80709") == "sha1"
    assert detect_hash_type("$2b$12$" + "x" * 53) == "bcrypt"
    assert detect_hash_type("gecersiz-format") is None


def test_build_verifier_unknown_type_raises():
    with pytest.raises(ValueError):
        build_verifier("md6", "abc")


def test_scrypt_without_salt_raises():
    with pytest.raises(ValueError):
        build_verifier("scrypt", "aa")
