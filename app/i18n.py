"""100% JSON-driven Multi-Language Internationalization (i18n) via app/locales/*.json."""
from __future__ import annotations

import json
import re
from pathlib import Path

LOCALES_DIR = Path(__file__).resolve().parent / "locales"
LOCALES: dict[str, dict[str, str]] = {}
LANG_META: dict[str, dict[str, str]] = {}
LANG_MESSAGES: dict[str, dict[str, str]] = {}
LANG_PATTERNS: dict[str, list[tuple[re.Pattern[str], str]]] = {}


def load_locales() -> None:
    LOCALES.clear()
    LANG_META.clear()
    LANG_MESSAGES.clear()
    LANG_PATTERNS.clear()
    if not LOCALES_DIR.is_dir():
        return
    for p in sorted(LOCALES_DIR.glob("*.json")):
        code = p.stem.lower()
        data = json.loads(p.read_text(encoding="utf-8"))
        meta = data.pop("_meta", {"code": code, "name": code.upper(), "dir": "ltr"})
        msgs = data.pop("_messages", {})
        pats = data.pop("_patterns", [])
        LOCALES[code] = {str(k): str(v) for k, v in data.items()}
        LANG_META[code] = meta
        LANG_MESSAGES[code] = {str(k): str(v) for k, v in msgs.items()}
        LANG_PATTERNS[code] = [(re.compile(pat), repl) for pat, repl in pats]


load_locales()


def available_langs() -> list[dict[str, str]]:
    return list(LANG_META.values())


def is_rtl(lang: str) -> bool:
    return LANG_META.get(lang, {}).get("dir", "rtl") == "rtl"


def t(key: str, lang: str = "en", **kwargs) -> str:
    """Translate a locale key for `lang` with safe fallback to en -> fa -> key."""
    table = LOCALES.get(lang) or LOCALES.get("fa") or {}
    val = table.get(key) or LOCALES.get("en", {}).get(key) or LOCALES.get("fa", {}).get(key) or key
    if kwargs:
        try:
            return val.format(**kwargs)
        except Exception:
            return val
    return val


def translate_msg(msg: str, lang: str = "en") -> str:
    """Translate a locale key or exact service/router message from locales/<lang>.json."""
    if not msg:
        return ""
    if msg in LOCALES.get(lang, {}):
        return t(msg, lang)
    if lang == "fa":
        return t(msg, "fa") if msg in LOCALES.get("fa", {}) else msg
    msgs = LANG_MESSAGES.get(lang) or LANG_MESSAGES.get("en") or {}
    if msg in msgs:
        return msgs[msg]
    for rx, repl in (LANG_PATTERNS.get(lang) or LANG_PATTERNS.get("en") or []):
        if rx.match(msg):
            return rx.sub(repl, msg)
    return msg
