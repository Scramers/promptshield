"""PromptShield: scrub secrets & PII from prompts before they reach an LLM, restore them locally after."""
from .detectors import DETECTORS, Finding, detect, mask
from .redactor import redact, restore, vault_from_json, vault_to_json

__version__ = "1.0.0"
__all__ = [
    "DETECTORS", "Finding", "detect", "mask", "redact", "restore",
    "vault_from_json", "vault_to_json", "__version__",
]
