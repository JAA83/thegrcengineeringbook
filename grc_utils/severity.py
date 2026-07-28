"""grc_utils.severity – one source of truth for severity handling.

Different AWS services (and third-party tools such as GitLab) describe severity
with slightly different spellings.  Several chapters independently defined maps
to rank or sort findings by severity.  Centralising them here keeps the
ordering consistent across every example.

The canonical labels, from least to most severe, are::

    INFORMATIONAL < LOW < MEDIUM < HIGH < CRITICAL
"""

# Canonical severity label -> numeric rank (higher == more severe).
SEVERITY_RANK = {
    "INFORMATIONAL": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

# GitLab scanners spell severities in Title Case (e.g. "Critical", "Info").
# This maps them onto the canonical upper-case labels above.
GITLAB_SEVERITY_MAP = {
    "Critical": "CRITICAL",
    "High": "HIGH",
    "Medium": "MEDIUM",
    "Low": "LOW",
    "Info": "INFORMATIONAL",
}


def normalize_severity(label, default="INFORMATIONAL"):
    """Return a canonical upper-case severity label.

    Accepts any casing (``"high"``, ``"High"``, ``"HIGH"``) as well as the
    GitLab ``"Info"`` spelling.  Unrecognised values fall back to ``default``.
    """
    if not label:
        return default
    upper = str(label).upper()
    if upper in SEVERITY_RANK:
        return upper
    # Handle GitLab-specific spellings that don't just upper-case cleanly.
    mapped = GITLAB_SEVERITY_MAP.get(str(label).title())
    return mapped if mapped else default


def severity_rank(label, default=0):
    """Return the numeric rank for a severity label (higher == more severe)."""
    return SEVERITY_RANK.get(normalize_severity(label), default)
