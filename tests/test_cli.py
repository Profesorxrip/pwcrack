import hashlib

from pwcrack.cli import main


def test_keyspace_command_runs(capsys):
    rc = main(["keyspace", "--charset", "digits", "--min-len", "1", "--max-len", "3"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "Toplam kombinasyon" in out


def test_crack_command_finds_password(capsys):
    target_word = "42"
    target_hash = hashlib.md5(target_word.encode()).hexdigest()

    rc = main(
        [
            "crack",
            "--hash",
            target_hash,
            "--type",
            "md5",
            "--charset",
            "digits",
            "--min-len",
            "1",
            "--max-len",
            "2",
            "--yes",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "BULUNDU" in out
    assert "'42'" in out


def test_crack_command_requires_confirmation(capsys, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _: "hayir")
    rc = main(
        [
            "crack",
            "--hash",
            "d41d8cd98f00b204e9800998ecf8427e",
            "--type",
            "md5",
            "--min-len",
            "1",
            "--max-len",
            "1",
        ]
    )
    assert rc == 1
