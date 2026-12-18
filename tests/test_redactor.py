import json

from promptshield.redactor import redact, restore, vault_from_json, vault_to_json

TEXT = (
    "OPENAI_API_KEY=sk-proj-Zx8Kq2LmN4pR7tVw9YbC1dF3gH6jK8mQ0sT2uV4wX6yZ\n"
    "again sk-proj-Zx8Kq2LmN4pR7tVw9YbC1dF3gH6jK8mQ0sT2uV4wX6yZ\n"
    "second sk-proj-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
    "DATABASE_URL=postgres://appuser:S3cr3tP%40ss@db.internal:5432/app\n"
    "mail bob@example.com and bob@example.com\n"
)


def test_typed_placeholders_and_numbering():
    red, vault, findings = redact(TEXT)
    assert "sk-proj" not in red and "bob@example.com" not in red
    assert red.count("<OPENAI_API_KEY_1>") == 2
    assert "<OPENAI_API_KEY_2>" in red
    assert "<POSTGRES_URL_1>" in red
    assert red.count("<EMAIL_1>") == 2
    assert vault["<EMAIL_1>"] == "bob@example.com"
    assert len(findings) == 6


def test_deterministic():
    assert redact(TEXT)[0] == redact(TEXT)[0]
    assert redact(TEXT)[1] == redact(TEXT)[1]


def test_roundtrip_restore():
    red, vault, _ = redact(TEXT)
    back, n = restore(red, vault)
    assert back == TEXT
    assert n == 6


def test_restore_leaves_unknown_placeholders():
    out, n = restore("x <EMAIL_9> y", {"<EMAIL_1>": "a@b.c"})
    assert out == "x <EMAIL_9> y" and n == 0


def test_restore_does_not_confuse_1_and_10():
    vault = {"<EMAIL_%d>" % i: "u%d@example.com" % i for i in range(1, 11)}
    out, n = restore("<EMAIL_10> <EMAIL_1>", vault)
    assert out == "u10@example.com u1@example.com" and n == 2


def test_existing_placeholder_in_input_is_skipped():
    red, vault, _ = redact("see <EMAIL_1> mail zed@example.com")
    assert "<EMAIL_2>" in red and vault == {"<EMAIL_2>": "zed@example.com"}
    assert restore(red, vault)[0] == "see <EMAIL_1> mail zed@example.com"


def test_multiline_private_key_roundtrip():
    pem = "k:\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\nend"
    red, vault, _ = redact(pem)
    assert "<PRIVATE_KEY_1>" in red and "b3Blbn" not in red
    assert restore(red, vault)[0] == pem


def test_vault_json_roundtrip_and_unicode():
    _, vault, _ = redact("联系 张三 zhang.san@example.com")
    s = vault_to_json(vault)
    assert json.loads(s)["version"] == 1
    assert vault_from_json(s) == vault
    assert vault_from_json(json.dumps(vault)) == vault


def test_merge_existing_map_keeps_numbering():
    _, v1, _ = redact("a@example.com")
    red, v2, _ = redact("b@example.com a@example.com", existing_map=v1)
    assert v2["<EMAIL_1>"] == "a@example.com" and v2["<EMAIL_2>"] == "b@example.com"
    assert red == "<EMAIL_2> <EMAIL_1>"


def test_category_limited_redaction():
    red, vault, _ = redact("a@example.com sk-proj-Zx8Kq2LmN4pR7tVw9YbC1dF3gH6jK8mQ0sT2uV4wX6yZ", categories=["api_keys"])
    assert "a@example.com" in red and "<OPENAI_API_KEY_1>" in red
