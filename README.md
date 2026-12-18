# PromptShield

**Scrub secrets & PII out of prompts before they reach ChatGPT, Claude, Cursor or Codex — and put them back locally afterwards.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)
[![Sponsor](https://img.shields.io/badge/Sponsor-GitHub%20Sponsors-ea4aaa.svg)](https://github.com/sponsors/Scramers)

- 🌐 **Online scrubber (runs 100% in your browser, nothing uploaded):** https://scramers.github.io/promptshield/
- 📦 **Source:** https://github.com/Scramers/promptshield
- 💸 **Sibling tool — TokenGuard** (AI coding spend, prompt-cache & MCP context bloat auditor): https://scramers.github.io/tokenguard/ · https://github.com/Scramers/tokenguard

## Why

Developers paste .env files, stack traces, SQL dumps and JSON logs into AI assistants every day. Those pastes routinely contain API keys, database passwords, private keys and customer PII. PromptShield replaces each unique secret with a **typed, deterministic placeholder** such as `<OPENAI_API_KEY_1>` and writes a **local vault map**. You send the scrubbed text to the model; when the reply comes back, `promptshield restore` swaps the real values back in — on your machine.

    before:  DATABASE_URL=postgres://app:S3cret@db:5432/app   -> ChatGPT
    after:   DATABASE_URL=<POSTGRES_URL_1>                    -> ChatGPT (safe)
    reply:   "Check that <POSTGRES_URL_1> uses TLS"
    restore: "Check that postgres://app:S3cret@db:5432/app uses TLS"

## Install

    pip install git+https://github.com/Scramers/promptshield.git
    # or just run from a clone (zero dependencies, pure stdlib):
    git clone https://github.com/Scramers/promptshield.git && cd promptshield
    python3 -m promptshield --help

## Quickstart

    # 1. Audit a repo or file (values are masked in the output)
    promptshield scan . --fail-on-secrets        # exit 1 if secrets found (CI-friendly)
    promptshield scan .env --json

    # 2. Scrub a prompt and keep the vault map locally
    promptshield redact prompt.txt --map vault.json > safe_prompt.txt
    cat error.log | promptshield redact - --map vault.json

    # 3. Paste safe_prompt.txt into your LLM, copy its reply, then restore
    promptshield restore reply.txt --map vault.json

vault.json holds the real values. It is written with 0600 permissions and is git-ignored by default — never commit or share it.

Other commands:

    promptshield patterns                         # list all 38 detectors
    promptshield redact f.txt --categories api_keys,cloud_db --map v.json
    promptshield redact g.txt --map v.json --merge   # extend an existing vault across files

## Detectors (38)

| Category | Detectors |
|---|---|
| API keys | OpenAI sk-/sk-proj-, Anthropic sk-ant-, xAI xai-, Google/GCP AIza, Google OAuth GOCSPX-, GitHub ghp_/github_pat_/gho_/ghs_, GitLab glpat-, Hugging Face hf_, Stripe sk_live_/rk_live_/whsec_, Slack tokens & webhooks, SendGrid, Twilio, npm, Telegram, Bearer tokens, generic high-entropy secrets (Shannon entropy) |
| Cloud / DB | AWS access key ID, AWS secret access key, PostgreSQL, MySQL/MariaDB, MongoDB, Redis, AMQP URIs with credentials, other URLs with embedded user:pass@ |
| Private keys / JWT | PEM / OpenSSH / PGP private key blocks, JWTs |
| PII | Emails, private IPv4, public IPv4, China resident ID (checksum-validated), China mobile numbers, international phone numbers, payment cards (Luhn-validated) |

## Python API

    from promptshield import redact, restore

    safe, vault, findings = redact(open("prompt.txt").read())
    # ... send safe to the model, get reply ...
    final, n = restore(reply, vault)

## Open-core vs Pro Kit

| | Open source (MIT) | Pro Kit — Solo $29 / Team $79 |
|---|---|---|
| 38 detectors, reversible redact/restore | ✅ | ✅ |
| Browser scrubber | ✅ | ✅ |
| GitHub Actions PR secret-leak gate (comments redacted line numbers, blocks merges on critical leaks) | — | ✅ |
| Drop-in Git pre-commit hook | — | ✅ |
| SOC 2 / HIPAA / PIPL compliance rule pack | — | ✅ |
| Executive HTML secret-audit report | — | ✅ |

Get the Pro Kit: [Buy Pro Kit — $29 (Instant Download · PayPal & Card)](https://payhip.com/b/zEBCb) · Team ($79) / enterprise: [request a license via GitHub Issue](https://github.com/Scramers/promptshield/issues/new?title=PromptShield+Pro+Kit+License+Request)

Direct payment: Base USDC `0x87c372788808f03E7250a335497EF3236aC949b2` · PayPal `zgj7334@gmail.com`

## Limitations

Pattern-based detection is high-precision but not exhaustive. Always review scrubbed output before sharing it. PromptShield reduces accidental exposure; it is not a replacement for secret rotation if a key has already leaked.

## License

MIT
