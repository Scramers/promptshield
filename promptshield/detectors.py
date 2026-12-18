"""High-precision secret & PII detectors for PromptShield (pure stdlib)."""
from __future__ import annotations

import bisect
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence, Tuple

CAT_API_KEYS = "api_keys"
CAT_CLOUD_DB = "cloud_db"
CAT_KEYS_JWT = "private_keys_jwt"
CAT_PII = "pii"
CATEGORIES = (CAT_API_KEYS, CAT_CLOUD_DB, CAT_KEYS_JWT, CAT_PII)

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def luhn_ok(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


_CN_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_CN_ID_CHECK = "10X98765432"


def cn_id_ok(value: str) -> bool:
    v = value.upper()
    if not re.fullmatch(r"\d{17}[\dX]", v):
        return False
    y, m, d = int(v[6:10]), int(v[10:12]), int(v[12:14])
    if not (1900 <= y <= 2099 and 1 <= m <= 12 and 1 <= d <= 31):
        return False
    s = sum(int(v[i]) * _CN_ID_WEIGHTS[i] for i in range(17))
    return _CN_ID_CHECK[s % 11] == v[17]


def _valid_ipv4(ip: str) -> bool:
    parts = ip.split(".")
    return len(parts) == 4 and all(
        p.isdigit() and 0 <= int(p) <= 255 and (p == "0" or not p.startswith("0")) for p in parts
    )


def is_private_ipv4(ip: str) -> bool:
    a, b = int(ip.split(".")[0]), int(ip.split(".")[1])
    return (
        a == 10
        or a == 127
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
        or (a == 169 and b == 254)
        or a == 0
    )


def _ip_private(v: str) -> bool:
    return _valid_ipv4(v) and is_private_ipv4(v)


def _ip_public(v: str) -> bool:
    if not _valid_ipv4(v) or is_private_ipv4(v):
        return False
    return int(v.split(".")[0]) < 224


_PLACEHOLDER_WORDS = {"changeme", "password", "your_api_key_here", "example", "placeholder"}


def _entropy_secret(v: str) -> bool:
    if len(v) < 16:
        return False
    if v.startswith(("<", "$", "{", "%", "[")) or v.lower() in _PLACEHOLDER_WORDS:
        return False
    if re.fullmatch(r"[A-Z][A-Z0-9_]*_\d+", v):
        return False
    classes = sum(bool(re.search(p, v)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if classes < 2:
        return False
    if re.fullmatch(r"[A-Za-z_\-./]+", v) and re.search(r"[_\-./]", v) and not re.search(r"\d", v):
        return False  # identifiers / paths
    return shannon_entropy(v) >= 3.6


def _bearer_ok(v: str) -> bool:
    return len(v) >= 16 and shannon_entropy(v) >= 3.0


@dataclass(frozen=True)
class Detector:
    id: str
    type: str
    category: str
    severity: str
    description: str
    pattern: "re.Pattern[str]"
    group: int = 0
    validator: Optional[Callable[[str], bool]] = None
    priority: int = 50


def _d(id, type_, cat, sev, desc, regex, group=0, validator=None, priority=50, flags=0):
    return Detector(id, type_, cat, sev, desc, re.compile(regex, flags), group, validator, priority)


_B = r"(?<![A-Za-z0-9_\-])"
_E = r"(?![A-Za-z0-9_\-])"

DETECTORS: List[Detector] = [
    # ---------------- API keys ----------------
    _d("anthropic_api_key", "ANTHROPIC_API_KEY", CAT_API_KEYS, "critical", "Anthropic API key (sk-ant-...)",
       _B + r"sk-ant-[A-Za-z0-9_\-]{20,}" + _E, priority=95),
    _d("openai_api_key", "OPENAI_API_KEY", CAT_API_KEYS, "critical", "OpenAI API / project key (sk-..., sk-proj-..., sk-svcacct-...)",
       _B + r"sk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}" + _E, priority=90),
    _d("xai_api_key", "XAI_API_KEY", CAT_API_KEYS, "critical", "xAI / Grok API key (xai-...)",
       _B + r"xai-[A-Za-z0-9]{20,}" + _E, priority=90),
    _d("google_api_key", "GCP_API_KEY", CAT_API_KEYS, "high", "Google Cloud / Gemini API key (AIza...)",
       _B + r"AIza[0-9A-Za-z_\-]{35}" + _E, priority=90),
    _d("google_oauth_client_secret", "GOOGLE_OAUTH_SECRET", CAT_API_KEYS, "high", "Google OAuth client secret (GOCSPX-...)",
       _B + r"GOCSPX-[A-Za-z0-9_\-]{28}" + _E, priority=90),
    _d("github_pat", "GITHUB_PAT", CAT_API_KEYS, "critical", "GitHub personal access token (ghp_...)",
       _B + r"ghp_[A-Za-z0-9]{36,}" + _E, priority=90),
    _d("github_fine_grained_pat", "GITHUB_FINE_GRAINED_PAT", CAT_API_KEYS, "critical", "GitHub fine-grained PAT (github_pat_...)",
       _B + r"github_pat_[A-Za-z0-9_]{22,}" + _E, priority=92),
    _d("github_other_token", "GITHUB_TOKEN", CAT_API_KEYS, "critical", "GitHub OAuth / App / refresh token (gho_, ghu_, ghs_, ghr_)",
       _B + r"gh[ousr]_[A-Za-z0-9]{36,}" + _E, priority=90),
    _d("gitlab_pat", "GITLAB_PAT", CAT_API_KEYS, "critical", "GitLab personal access token (glpat-...)",
       _B + r"glpat-[A-Za-z0-9_\-]{20,}" + _E, priority=90),
    _d("huggingface_token", "HUGGINGFACE_TOKEN", CAT_API_KEYS, "high", "Hugging Face access token (hf_...)",
       _B + r"hf_[A-Za-z0-9]{30,}" + _E, priority=90),
    _d("stripe_secret_key", "STRIPE_SECRET_KEY", CAT_API_KEYS, "critical", "Stripe secret key (sk_live_..., sk_test_...)",
       _B + r"sk_(?:live|test)_[A-Za-z0-9]{16,}" + _E, priority=90),
    _d("stripe_restricted_key", "STRIPE_RESTRICTED_KEY", CAT_API_KEYS, "critical", "Stripe restricted key (rk_live_..., rk_test_...)",
       _B + r"rk_(?:live|test)_[A-Za-z0-9]{16,}" + _E, priority=90),
    _d("stripe_webhook_secret", "STRIPE_WEBHOOK_SECRET", CAT_API_KEYS, "high", "Stripe webhook signing secret (whsec_...)",
       _B + r"whsec_[A-Za-z0-9]{16,}" + _E, priority=90),
    _d("slack_token", "SLACK_TOKEN", CAT_API_KEYS, "critical", "Slack token (xoxb-, xoxp-, xoxa-, xoxr-, xoxs-, xapp-)",
       _B + r"(?:xox[baprs]|xapp)-[A-Za-z0-9\-]{10,}" + _E, priority=90),
    _d("slack_webhook", "SLACK_WEBHOOK", CAT_API_KEYS, "high", "Slack incoming webhook URL",
       r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_\-+]{20,}", priority=92),
    _d("sendgrid_api_key", "SENDGRID_API_KEY", CAT_API_KEYS, "high", "SendGrid API key (SG.x.y)",
       _B + r"SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}" + _E, priority=90),
    _d("twilio_api_key", "TWILIO_API_KEY", CAT_API_KEYS, "high", "Twilio API key SID (SK + 32 hex)",
       _B + r"SK[0-9a-fA-F]{32}" + _E, priority=85),
    _d("npm_token", "NPM_TOKEN", CAT_API_KEYS, "high", "npm access token (npm_...)",
       _B + r"npm_[A-Za-z0-9]{36}" + _E, priority=90),
    _d("telegram_bot_token", "TELEGRAM_BOT_TOKEN", CAT_API_KEYS, "high", "Telegram bot token",
       r"(?<![A-Za-z0-9_:])\d{8,10}:AA[A-Za-z0-9_\-]{32,}" + _E, priority=85),
    _d("bearer_token", "BEARER_TOKEN", CAT_API_KEYS, "high", "HTTP Authorization: Bearer token",
       r"(?i:\bBearer)\s+([A-Za-z0-9\-._~+/]{16,}={0,2})", group=1, validator=_bearer_ok, priority=40),
    _d("generic_secret", "GENERIC_SECRET", CAT_API_KEYS, "high", "Generic high-entropy secret assigned to key/secret/token/password",
       r"""(?i:\b[a-z0-9_\-]*(?:api[_\-]?key|secret|token|password|passwd|pwd|access[_\-]?key|private[_\-]?key|auth)[a-z0-9_\-]*)\s*["']?\s*[:=]\s*["']?([^\s"'`,;]{16,})""",
       group=1, validator=_entropy_secret, priority=20),
    # ---------------- Cloud / DB ----------------
    _d("aws_access_key_id", "AWS_ACCESS_KEY_ID", CAT_CLOUD_DB, "critical", "AWS access key ID (AKIA..., ASIA...)",
       _B + r"(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}" + _E, priority=90),
    _d("aws_secret_access_key", "AWS_SECRET_ACCESS_KEY", CAT_CLOUD_DB, "critical", "AWS secret access key (40-char, keyed by name)",
       r"""(?i:aws[_\-]?secret[_\-]?access[_\-]?key|aws[_\-]?secret[_\-]?key|secret[_\-]?access[_\-]?key)\s*["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])""",
       group=1, priority=88),
    _d("postgres_url", "POSTGRES_URL", CAT_CLOUD_DB, "critical", "PostgreSQL connection URI with credentials",
       r"(?i:\bpostgres(?:ql)?)://[^\s:/@'\"]+:[^\s@'\"]+@[^\s'\"<>]+", priority=85),
    _d("mysql_url", "MYSQL_URL", CAT_CLOUD_DB, "critical", "MySQL / MariaDB connection URI with credentials",
       r"(?i:\b(?:mysql|mariadb)(?:\+[a-z0-9]+)?)://[^\s:/@'\"]+:[^\s@'\"]+@[^\s'\"<>]+", priority=85),
    _d("mongodb_url", "MONGODB_URL", CAT_CLOUD_DB, "critical", "MongoDB connection URI with credentials",
       r"(?i:\bmongodb(?:\+srv)?)://[^\s:/@'\"]+:[^\s@'\"]+@[^\s'\"<>]+", priority=85),
    _d("redis_url", "REDIS_URL", CAT_CLOUD_DB, "critical", "Redis connection URI with credentials",
       r"(?i:\brediss?)://[^\s@'\"/]*:[^\s@'\"]+@[^\s'\"<>]+", priority=85),
    _d("amqp_url", "AMQP_URL", CAT_CLOUD_DB, "high", "RabbitMQ / AMQP connection URI with credentials",
       r"(?i:\bamqps?)://[^\s:/@'\"]+:[^\s@'\"]+@[^\s'\"<>]+", priority=85),
    _d("url_basic_auth", "URL_CREDENTIALS", CAT_CLOUD_DB, "high", "Other URL containing embedded user:password credentials",
       r"\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@'\"]+:[^\s@'\"]+@[^\s'\"<>]+", priority=75),
    # ---------------- Private keys / JWT ----------------
    _d("private_key_pem", "PRIVATE_KEY", CAT_KEYS_JWT, "critical", "PEM / OpenSSH / PGP private key block",
       r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----",
       priority=99),
    _d("jwt", "JWT", CAT_KEYS_JWT, "high", "JSON Web Token (three base64url segments)",
       _B + r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}" + _E, priority=80),
    # ---------------- PII ----------------
    _d("email", "EMAIL", CAT_PII, "medium", "Email address",
       r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}(?![A-Za-z0-9\-])", priority=60),
    _d("ipv4_private", "PRIVATE_IP", CAT_PII, "low", "Private / loopback IPv4 address (RFC 1918, 127/8, 169.254/16)",
       r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", validator=_ip_private, priority=55),
    _d("ipv4_public", "PUBLIC_IP", CAT_PII, "medium", "Public IPv4 address",
       r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", validator=_ip_public, priority=55),
    _d("cn_id_card", "CN_ID", CAT_PII, "high", "Mainland China resident ID number (18 digits, checksum validated)",
       r"(?<![0-9A-Za-z])\d{17}[\dXx](?![0-9A-Za-z])", validator=cn_id_ok, priority=70),
    _d("cn_mobile_phone", "CN_PHONE", CAT_PII, "medium", "Mainland China mobile number (1[3-9]xxxxxxxxx, optional +86)",
       r"(?<![\d\-+])(?:\+?86[\s\-]?)?1[3-9]\d{9}(?!\d)", priority=65),
    _d("phone_international", "PHONE", CAT_PII, "medium", "International phone number (+country code) or US-style formatted number",
       r"(?<![\w\-])(?:\+\d{1,3}[\s.\-]?\(?\d{1,4}\)?(?:[\s.\-]?\d{2,4}){2,4}|\(\d{3}\)\s?\d{3}[\s.\-]\d{4}|\d{3}[\s.\-]\d{3}[\s.\-]\d{4})(?!\d)",
       priority=50),
    _d("credit_card", "CREDIT_CARD", CAT_PII, "critical", "Payment card number (Luhn validated)",
       r"(?<![\d\-])(?:\d[ \-]?){12,18}\d(?![\d\-])", validator=luhn_ok, priority=68),
]


@dataclass
class Finding:
    detector: str
    type: str
    category: str
    severity: str
    start: int
    end: int
    value: str = field(repr=False)
    line: int = 1
    column: int = 1

    @property
    def masked(self) -> str:
        return mask(self.value)


def mask(value: str) -> str:
    v = value.replace("\n", "\\n")
    if len(v) <= 8:
        return "*" * len(v)
    return v[:4] + "*" * min(12, len(v) - 6) + v[-2:]


def detectors_by_category(categories: Optional[Sequence[str]] = None) -> List[Detector]:
    if not categories:
        return list(DETECTORS)
    cats = set(categories)
    return [d for d in DETECTORS if d.category in cats]


def detect(text: str, categories: Optional[Sequence[str]] = None, disabled: Sequence[str] = ()) -> List[Finding]:
    """Return non-overlapping findings sorted by position."""
    cands: List[Tuple[int, int, Detector]] = []
    for det in detectors_by_category(categories):
        if det.id in disabled:
            continue
        for m in det.pattern.finditer(text):
            s, e = m.span(det.group)
            if s < 0 or e <= s:
                continue
            val = text[s:e]
            if det.validator and not det.validator(val):
                continue
            cands.append((s, e, det))
    cands.sort(key=lambda c: (-c[2].priority, -(c[1] - c[0]), c[0]))
    chosen: List[Tuple[int, int, Detector]] = []
    for s, e, det in cands:
        if any(not (e <= cs or s >= ce) for cs, ce, _ in chosen):
            continue
        chosen.append((s, e, det))
    chosen.sort(key=lambda c: c[0])
    line_starts = [0] + [i + 1 for i, ch in enumerate(text) if ch == "\n"]
    out: List[Finding] = []
    for s, e, det in chosen:
        li = bisect.bisect_right(line_starts, s) - 1
        out.append(Finding(det.id, det.type, det.category, det.severity, s, e, text[s:e], li + 1, s - line_starts[li] + 1))
    return out
