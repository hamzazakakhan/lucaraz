"""Shared LLM utilities.

Small, quantized models (e.g. SmolLM2-1.7B) rarely emit clean, fenced JSON.
`extract_json` is deliberately tolerant: it strips code fences, then falls back
to balanced-bracket scanning and trailing-comma repair so that a usable object
is recovered from noisy output instead of being silently dropped.
"""

import json
import re


def _strip_fences(content: str) -> str:
    if "```json" in content:
        return content.split("```json", 1)[1].split("```", 1)[0]
    if "```" in content:
        parts = content.split("```")
        if len(parts) >= 3:
            return parts[1]
    return content


def _balanced_slice(content: str):
    """Return the first balanced [...] or {...} region, honoring strings/escapes."""
    start = None
    opener = closer = None
    for i, ch in enumerate(content):
        if ch in "[{":
            start, opener = i, ch
            closer = "]" if ch == "[" else "}"
            break
    if start is None:
        return None

    depth = 0
    in_str = False
    escape = False
    for i in range(start, len(content)):
        ch = content[i]
        if in_str:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == opener:
            depth += 1
        elif ch == closer:
            depth -= 1
            if depth == 0:
                return content[start:i + 1]
    # Unterminated — return from start so the repair pass can still try.
    return content[start:]


def _repair(text: str) -> str:
    # Remove trailing commas before a closing bracket/brace.
    return re.sub(r",(\s*[\]}])", r"\1", text)


def extract_json(content: str):
    """Parse JSON from a (possibly messy) LLM response.

    Tries, in order: direct parse, fenced-block parse, balanced-bracket slice,
    and a trailing-comma repair. Raises ValueError if nothing parses so callers'
    existing try/except fallbacks still trigger.
    """
    if content is None:
        raise ValueError("empty LLM response")

    candidates = []
    stripped = content.strip()
    candidates.append(stripped)

    fenced = _strip_fences(content).strip()
    if fenced and fenced != stripped:
        candidates.append(fenced)

    sliced = _balanced_slice(fenced or stripped)
    if sliced:
        candidates.append(sliced.strip())

    for cand in candidates:
        if not cand:
            continue
        try:
            return json.loads(cand)
        except (json.JSONDecodeError, ValueError):
            try:
                return json.loads(_repair(cand))
            except (json.JSONDecodeError, ValueError):
                continue

    raise ValueError("no parseable JSON found in LLM response")
