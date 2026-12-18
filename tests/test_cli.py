import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECRET = "sk-proj-Zx8Kq2LmN4pR7tVw9YbC1dF3gH6jK8mQ0sT2uV4wX6yZ"


def run(*args, stdin=None, cwd=None):
    return subprocess.run([sys.executable, "-m", "promptshield", *args], input=stdin, capture_output=True, text=True, cwd=cwd or ROOT)


def test_patterns_lists_all():
    p = run("patterns")
    assert p.returncode == 0 and "38 built-in detectors" in p.stdout
    j = json.loads(run("patterns", "--json").stdout)
    assert len(j) >= 30


def test_scan_json_and_fail(tmp_path):
    (tmp_path / ".env").write_text("OPENAI_API_KEY=%s\nEMAIL=me@example.com\n" % SECRET)
    (tmp_path / "ok.py").write_text("print('hello')\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text(SECRET)
    p = run("scan", str(tmp_path), "--json")
    data = json.loads(p.stdout)
    assert p.returncode == 0
    assert data["files_scanned"] == 2
    assert data["total_findings"] == 2
    assert SECRET not in p.stdout  # masked
    assert run("scan", str(tmp_path), "--fail-on-secrets").returncode == 1
    assert run("scan", str(tmp_path / "ok.py"), "--fail-on-secrets").returncode == 0


def test_fail_on_secrets_ignores_pii_unless_included(tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("mail me@example.com\n")
    assert run("scan", str(f), "--fail-on-secrets").returncode == 0
    assert run("scan", str(f), "--fail-on-secrets", "--include-pii").returncode == 1


def test_redact_restore_cli_files_and_stdin(tmp_path):
    src = tmp_path / "prompt.txt"
    src.write_text("key %s mail me@example.com\n" % SECRET)
    vault = tmp_path / "vault.json"
    p = run("redact", str(src), "--map", str(vault))
    assert p.returncode == 0
    assert "<OPENAI_API_KEY_1>" in p.stdout and SECRET not in p.stdout
    assert oct(os.stat(vault).st_mode & 0o777) == "0o600"
    ai_reply = "Use <OPENAI_API_KEY_1> and notify <EMAIL_1>."
    q = run("restore", "--map", str(vault), stdin=ai_reply)
    assert q.stdout == "Use %s and notify me@example.com." % SECRET
    r = run("redact", stdin="x " + SECRET)
    assert "<OPENAI_API_KEY_1>" in r.stdout


def test_restore_requires_map():
    assert run("restore", stdin="x").returncode == 2


def test_no_command_prints_help():
    p = run()
    assert p.returncode == 0 and "scan" in p.stdout
