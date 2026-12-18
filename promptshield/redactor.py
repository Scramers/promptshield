"""Deterministic, reversible redaction engine for PromptShield."""
from __future__ import annotations

import json
import re
from typing import Dict, List, Optional, Sequence, Tuple

from .detectors import Finding, detect

VAULT_VERSION = 1
PLACEHOLDER_RE = re.compile(r"<([A-Z][A-Z0-9_]*?)_(\d+)>")


def placeholder_for(type_: str, n: int) -> str:
    return "<%s_%d>" % (type_, n)


def redact(
    text: str,
    categories: Optional[Sequence[str]] = None,
    disabled: Sequence[str] = (),
    existing_map: Optional[Dict[str, str]] = None,
) -> Tuple[str, Dict[str, str], List[Finding]]:
    """Replace every unique finding with a typed placeholder.

    Returns (redacted_text, vault_map, findings). The same secret value always
    gets the same placeholder (deterministic). existing_map lets callers
    extend a previous vault so numbering stays stable across files.
    """
    findings = detect(text, categories=categories, disabled=disabled)
    vault: Dict[str, str] = dict(existing_map or {})
    value_to_ph = {v: k for k, v in vault.items()}
    counters: Dict[str, int] = {}
    for ph in vault:
        m = PLACEHOLDER_RE.fullmatch(ph)
        if m:
            counters[m.group(1)] = max(counters.get(m.group(1), 0), int(m.group(2)))

    present = {m.group(0) for m in PLACEHOLDER_RE.finditer(text)}

    out: List[str] = []
    pos = 0
    for f in findings:
        out.append(text[pos:f.start])
        ph = value_to_ph.get(f.value)
        if ph is None:
            n = counters.get(f.type, 0)
            while True:
                n += 1
                cand = placeholder_for(f.type, n)
                if cand not in present and cand not in vault:
                    break
            counters[f.type] = n
            ph = cand
            vault[ph] = f.value
            value_to_ph[f.value] = ph
        out.append(ph)
        pos = f.end
    out.append(text[pos:])
    return "".join(out), vault, findings


def restore(text: str, vault: Dict[str, str]) -> Tuple[str, int]:
    """Put original values back. Returns (restored_text, replacements_count)."""
    count = 0

    def sub(m: "re.Match[str]") -> str:
        nonlocal count
        key = m.group(0)
        if key in vault:
            count += 1
            return vault[key]
        return key

    return PLACEHOLDER_RE.sub(sub, text), count


def vault_to_json(vault: Dict[str, str]) -> str:
    return json.dumps({"version": VAULT_VERSION, "placeholders": vault}, indent=2, ensure_ascii=False) + "\n"


def vault_from_json(data: str) -> Dict[str, str]:
    obj = json.loads(data)
    if isinstance(obj, dict) and "placeholders" in obj:
        obj = obj["placeholders"]
    if not isinstance(obj, dict):
        raise ValueError("vault map must be a JSON object")
    return {str(k): str(v) for k, v in obj.items()}
