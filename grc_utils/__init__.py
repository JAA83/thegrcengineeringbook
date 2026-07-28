"""grc_utils – shared helpers for the *GRC Engineering for AWS* code examples.

Several chapters repeat the same small pieces of logic: loading JSON evidence
files, creating a validated boto3 session, normalising severity labels, and
writing report files to disk.  To keep the examples DRY (Don't Repeat
Yourself), those patterns live here and are imported by the individual chapter
scripts.

Because the chapter scripts are meant to be run directly from inside their
chapter directory (for example ``python aws_data_fetcher.py``), each script
adds the repository root to ``sys.path`` before importing this package::

    import os, sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from grc_utils import load_json_file
"""

from grc_utils.aws import create_aws_session, get_client
from grc_utils.io_utils import ensure_parent_dir, load_json_file
from grc_utils.severity import (
    GITLAB_SEVERITY_MAP,
    SEVERITY_RANK,
    normalize_severity,
    severity_rank,
)

__all__ = [
    "create_aws_session",
    "get_client",
    "ensure_parent_dir",
    "load_json_file",
    "GITLAB_SEVERITY_MAP",
    "SEVERITY_RANK",
    "normalize_severity",
    "severity_rank",
]
