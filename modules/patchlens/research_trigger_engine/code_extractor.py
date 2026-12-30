"""Bounded text import for offline linting. Extraction never grants approval."""
import re

LIMIT = 16 * 1024


def extract_c_code(raw_content: str) -> str | None:
    """Accept one complete fenced or raw translation unit, without surrounding prose."""
    if not isinstance(raw_content, str) or len(raw_content) > LIMIT or "\0" in raw_content:
        return None
    try:
        if len(raw_content.encode("utf-8")) > LIMIT:
            return None
    except UnicodeError:
        return None
    text = raw_content.strip().replace("\r\n", "\n")
    if "```" in text:
        if text.count("```") != 2:
            return None
        match = re.fullmatch(r"```[cC]?[ \t]*\n(.*)\n```", text, re.S)
        if not match:
            return None
        text = match[1].strip()
    if not re.search(r"(?m)^\s*#\s*include\b", text) or not re.search(r"\bmain\s*\(", text):
        return None
    if not text.endswith("}") or text.count("{") != text.count("}"):
        return None
    return text + "\n" if len((text + "\n").encode()) <= LIMIT else None
