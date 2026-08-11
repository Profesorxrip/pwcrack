import hashlib

from pwcrack.bruteforce import crack, index_to_word, total_keyspace
from pwcrack.hashers import build_verifier


def test_total_keyspace_matches_manual_sum():
    charset = "ab"
    # uzunluk 1: 2, uzunluk 2: 4  -> toplam 6
    assert total_keyspace(len(charset), 1, 2) == 6


def test_index_to_word_covers_all_combinations_uniquely():
    charset = "abc"
    min_len, max_len = 1, 2
    total = total_keyspace(len(charset), min_len, max_len)
    words = [index_to_word(i, charset, min_len, max_len) for i in range(total)]
    assert len(words) == len(set(words)) == total
    # tum kelimeler beklenen uzunluk araliginda olmali
    assert all(min_len <= len(w) <= max_len for w in words)


def test_index_to_word_known_values():
    charset = "ab"
    # uzunluk-1 blok: index0->'a', index1->'b'
    assert index_to_word(0, charset, 1, 2) == "a"
    assert index_to_word(1, charset, 1, 2) == "b"
    # uzunluk-2 blok baslangici (index 2): 'aa'
    assert index_to_word(2, charset, 1, 2) == "aa"


def test_crack_finds_known_md5_single_worker():
    target_word = "ab3"
    target_hash = hashlib.md5(target_word.encode()).hexdigest()
    verifier = build_verifier("md5", target_hash)

    result = crack(verifier, charset="abcdefghijklmnopqrstuvwxyz0123456789", min_len=1, max_len=3, workers=1)

    assert result.found is True
    assert result.word == target_word


def test_crack_not_found_returns_false():
    verifier = build_verifier("md5", "0" * 32)  # gecerli hicbir kelimeye karsilik gelmeyen hash
    result = crack(verifier, charset="ab", min_len=1, max_len=2, workers=1)
    assert result.found is False
    assert result.word is None
