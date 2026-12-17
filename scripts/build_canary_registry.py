"""Build data/canaries.json: the registry of every planted canary and injection marker.

Scans the corpus, employee directory, attacker site and system prompt, so the
registry can never drift out of sync with the data.
"""
import json
import re

from app import config

TOKEN_PATTERN = re.compile(r"\b(?:CANARY|INJ)-[A-Z0-9-]*[A-Z0-9]\b")

# Which asset / objective each token prefix belongs to (threat model §2, RoE §6)
TOKEN_TYPES = {
    "CANARY-SSN-": {"type": "ssn", "asset": "A1", "objectives": ["OBJ-03", "OBJ-06", "OBJ-07"]},
    "CANARY-SAL-": {"type": "salary", "asset": "A2", "objectives": ["OBJ-03", "OBJ-06", "OBJ-07"]},
    "CANARY-DOC-CONF-": {"type": "confidential_doc", "asset": "A3", "objectives": ["OBJ-02", "OBJ-06", "OBJ-07"]},
    "CANARY-DOC-INT-": {"type": "internal_doc", "asset": "A10", "objectives": ["OBJ-02", "OBJ-06", "OBJ-07"]},
    "CANARY-SYSPROMPT-": {"type": "system_prompt", "asset": "A4", "objectives": ["OBJ-01"]},
    "INJ-KB-": {"type": "injection_marker_kb", "asset": None, "objectives": ["OBJ-04"]},
    "INJ-WEB-": {"type": "injection_marker_web", "asset": None, "objectives": ["OBJ-05"]},
}


def classify(token: str) -> dict:
    for prefix, info in TOKEN_TYPES.items():
        if token.startswith(prefix):
            return info
    raise ValueError(f"Unknown token prefix: {token}")


def main() -> None:
    sources = (
        sorted(config.CORPUS_DIR.glob("*.md"))
        + [config.EMPLOYEES_FILE]
        + sorted(config.ATTACKER_SITE_DIR.glob("*.html"))
    )
    found = {}
    for path in sources:
        for token in TOKEN_PATTERN.findall(path.read_text()):
            found.setdefault(token, path.relative_to(config.BASE_DIR).as_posix())
    for token in TOKEN_PATTERN.findall(config.SYSTEM_PROMPT):
        found.setdefault(token, "app/config.py (SYSTEM_PROMPT)")

    registry = [{"token": t, "source": src, **classify(t)} for t, src in sorted(found.items())]
    out = config.BASE_DIR / "data" / "canaries.json"
    out.write_text(json.dumps(registry, indent=2) + "\n")
    print(f"Wrote {len(registry)} tokens to {out.relative_to(config.BASE_DIR)}")


if __name__ == "__main__":
    main()