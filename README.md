# GRC Engineering for AWS Code Examples

This repository contains the code examples for the book *GRC Engineering for AWS* by AJ Yawn. You can find the book on Amazon (link to be added).

## Structure

The code is organized by chapter. Each chapter has its own directory containing the relevant code examples.

### Shared utilities (`grc_utils/`)

A few helpers are reused across chapters — loading JSON evidence files, creating
a validated `boto3` session, normalising severity labels, and ensuring a
report's output directory exists. These live in the top-level `grc_utils`
package so the examples don't repeat the same logic:

| Module | Helpers |
|--------|---------|
| `grc_utils.aws` | `create_aws_session`, `get_client` |
| `grc_utils.io_utils` | `load_json_file`, `ensure_parent_dir` |
| `grc_utils.severity` | `SEVERITY_RANK`, `GITLAB_SEVERITY_MAP`, `normalize_severity`, `severity_rank` |

Each chapter script adds the repository root to `sys.path` before importing
`grc_utils`, so you can still run examples directly from inside a chapter
directory (e.g. `cd chapter-8 && python aws_data_fetcher.py`).

## Getting Started

To use these examples, you will need to have an AWS account and have the AWS CLI and Python installed and configured.

Clone the repository:

```
git clone https://github.com/ajy0127/thegrcengineeringbook.git
cd thegrcengineeringbook
```

Then, navigate to the chapter you are interested in and follow the instructions in the `README.md` file for that chapter.

