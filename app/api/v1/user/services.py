import re

def _clean_full_name(value: str) -> str:
    """Shared name sanitisation logic."""
    cleaned = value.strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if not re.match(r"^[\w\s\-'.]+$", cleaned, flags=re.UNICODE):
        raise ValueError("Invalid characters in full name.")
    return cleaned