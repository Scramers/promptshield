import pytest

from promptshield.detectors import DETECTORS, cn_id_ok, detect, luhn_ok, shannon_entropy

PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEpAIBAAKCAQEA1234567890abcdefFAKEFAKEFAKEFAKEFAKEFAKEFAKE\n"
    "abcdef==\n"
    "-----END RSA PRIVATE KEY-----"
)

CASES = [
    ("openai_api_key", "OPENAI_API_KEY=sk-proj-Zx8Kq2LmN4pR7tVw9YbC1dF3gH6jK8mQ0sT2uV4wX6yZ"),
    ("openai_api_key", "key: sk-abcdefghijklmnopqrstuvwxyz1234567890ABCDEFGHIJ"),
    ("anthropic_api_key", "ANTHROPIC_API_KEY=sk-ant-api03-Qw9Er7Ty5Ui3Op1As2Df4Gh6Jk8Lz0Xc2Vb4Nm6"),
    ("xai_api_key", "XAI_API_KEY=xai-Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"),
    ("aws_access_key_id", "aws_access_key_id = AKIAIOSFODNN7EXAMPLE"),
    ("aws_access_key_id", "temp: ASIAIOSFODNN7EXAMPLE"),
    ("aws_secret_access_key", "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    ("google_api_key", "GOOGLE_API_KEY=AIzaSyD-9tJ3kLmN0pQrStUvWxYz1234567890a"),
    ("google_oauth_client_secret", "secret GOCSPX-abcdefghijklmnopqrstuvwxyz12"),
    ("github_pat", "token ghp_AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"),
    ("github_fine_grained_pat", "GH_FINE=github_pat_11ABCDEFG0aBcDeFgHiJkL_mNoPqRsTuVwXyZ0123456789AbCdEfGhIjKlMnOp"),
    ("github_other_token", "ghs_AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"),
    ("gitlab_pat", "glpat-AbCdEfGhIjKlMnOpQrSt"),
    ("huggingface_token", "hf_AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEfGhIj"),
    ("stripe_secret_key", "STRIPE_SECRET=sk_live_51H8xYzAbCdEfGhIjKlMnOpQr"),
    ("stripe_restricted_key", "STRIPE_RK=rk_live_51H8xYzAbCdEfGhIjKlMn"),
    ("stripe_webhook_secret", "whsec_AbCdEfGhIjKlMnOpQrStUvWx"),
    ("slack_token", "SLACK_BOT=xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"),
    ("slack_webhook", "hook https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"),
    ("sendgrid_api_key", "SG.abcdefghijklmnop.qrstuvwxyzABCDEFGH"),
    ("twilio_api_key", "SK0123456789abcdef0123456789abcdef"),
    ("npm_token", "npm_AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"),
    ("telegram_bot_token", "bot 123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"),
    ("bearer_token", "Authorization: Bearer abcdef1234567890ABCDEF1234567890xyz"),
    ("generic_secret", "SESSION_SECRET=9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"),
    ("generic_secret", '"password": "Xk29#mLp0Qw!zR7vT"'),
    ("postgres_url", "DATABASE_URL=postgres://appuser:S3cr3tP%40ss@db.internal:5432/app"),
    ("postgres_url", "postgresql://u:p4ssw0rd@localhost/db"),
    ("mysql_url", "MYSQL_URL=mysql://root:r00tPassw0rd@127.0.0.1:3306/shop"),
    ("mongodb_url", "MONGO=mongodb+srv://svc:MoNg0Pw@cluster0.abcd.mongodb.net/prod"),
    ("redis_url", "REDIS_URL=redis://:redisPw123@cache.internal:6379/0"),
    ("amqp_url", "amqp://guest:guestpw@rabbit:5672/"),
    ("url_basic_auth", "https://admin:hunter2pass@example.org/path"),
    ("private_key_pem", PEM),
    ("jwt", "jwt eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"),
    ("email", "contact: alice.wong@example.com"),
    ("ipv4_private", "db host 10.0.12.7 and 192.168.1.1 and 172.20.0.5"),
    ("ipv4_public", "server 203.0.113.42"),
    ("cn_id_card", "id 11010519491231002X"),
    ("cn_mobile_phone", "phone 13812345678"),
    ("phone_international", "intl +1 415-555-2671"),
    ("credit_card", "card 4242 4242 4242 4242"),
    ("credit_card", "card 5555-5555-5555-4444"),
]


def test_at_least_30_detectors():
    assert len(DETECTORS) >= 30
    assert len({d.id for d in DETECTORS}) == len(DETECTORS)


@pytest.mark.parametrize("detector,text", CASES)
def test_detector_hits(detector, text):
    ids = [f.detector for f in detect(text)]
    assert detector in ids, (detector, ids)


def test_all_detectors_covered_by_cases():
    covered = {c[0] for c in CASES}
    assert {d.id for d in DETECTORS} <= covered, {d.id for d in DETECTORS} - covered


@pytest.mark.parametrize("text", [
    "def hello_world(name):\n    return 'hi ' + name\n",
    "version = 1.2.3 and pi 3.14159",
    "const x = 1234;",
    "card 4242 4242 4242 4241",  # fails Luhn
    "id 110105194912310021",  # fails CN checksum
    "ip 999.1.2.3",
    "API_KEY=your_api_key_here_placeholder",
    "password = changeme",
    "TOKEN_NAME = MY_LONG_CONSTANT_NAME_HERE",
])
def test_no_false_positives(text):
    assert detect(text) == [], [f.detector for f in detect(text)]


def test_luhn_and_cn_id_helpers():
    assert luhn_ok("4242424242424242")
    assert not luhn_ok("4242424242424241")
    assert cn_id_ok("11010519491231002X")
    assert not cn_id_ok("110105194912310021")
    assert shannon_entropy("aaaa") == 0.0


def test_findings_have_line_numbers_and_masking():
    fs = detect("a\nb\nkey sk-proj-Zx8Kq2LmN4pR7tVw9YbC1dF3gH6jK8mQ0sT2uV4wX6yZ\n")
    f = fs[0]
    assert f.line == 3 and f.column == 5
    assert "Zx8Kq2" not in f.masked and f.masked.startswith("sk-p")


def test_category_filter():
    text = "mail a@example.com key sk-proj-Zx8Kq2LmN4pR7tVw9YbC1dF3gH6jK8mQ0sT2uV4wX6yZ"
    assert [f.detector for f in detect(text, categories=["pii"])] == ["email"]


def test_openai_not_confused_with_anthropic():
    fs = detect("sk-ant-api03-Qw9Er7Ty5Ui3Op1As2Df4Gh6Jk8Lz0Xc2Vb4Nm6")
    assert [f.type for f in fs] == ["ANTHROPIC_API_KEY"]
