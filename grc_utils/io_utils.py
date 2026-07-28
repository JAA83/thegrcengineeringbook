"""grc_utils.io_utils – small filesystem / JSON helpers.

These utilities remove boilerplate that showed up in several chapters: reading
a JSON evidence file and making sure a report's output directory exists before
writing to it.
"""

import json
import os


def load_json_file(path, key=None, default=None, missing_ok=False):
    """Load a JSON file and optionally return a single top-level key.

    Args:
        path: Path to the JSON file.
        key: If given, return ``data[key]`` instead of the whole document.
        default: Value returned for a missing ``key`` (defaults to ``None``),
            and also the value returned when ``missing_ok`` is True and the
            file does not exist.
        missing_ok: When True, a missing file is not an error – a message is
            printed and ``default`` (or ``[]`` when ``default`` is ``None`` and
            a ``key`` was requested) is returned instead of raising.

    Returns:
        The parsed JSON document, or the value stored under ``key``.
    """
    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        if missing_ok:
            print(f"No {path} found, skipping...")
            if default is None and key is not None:
                return []
            return default
        raise

    if key is not None:
        return data.get(key, [] if default is None else default)
    return data


def ensure_parent_dir(path):
    """Create the parent directory of ``path`` if it does not already exist.

    Handles the common case where ``path`` has no directory component (a bare
    filename), in which case the current directory is used.
    """
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
