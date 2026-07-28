import json
import sys

# Function to load bucket data from a JSON file
def load_buckets(path):
    """
    Reads a JSON file containing a list of bucket configurations
    and returns it as a Python list of dictionaries.

    Raises ValueError with a readable message when the file is missing,
    malformed, or does not contain a list. An unreadable input must never be
    mistaken for "no buckets to audit".
    """
    try:
        with open(path) as f:
            buckets = json.load(f)
    except FileNotFoundError as e:
        raise ValueError(f"Bucket inventory not found: {path}") from e
    except json.JSONDecodeError as e:
        raise ValueError(f"{path} is not valid JSON: {e}") from e

    if not isinstance(buckets, list):
        raise ValueError(f"{path} must contain a list of bucket objects, got {type(buckets).__name__}")

    return buckets

# Function to check whether a bucket has server-side encryption enabled
def check_encryption(bucket):
    """
    Examines the bucket dictionary for the 'ServerSideEncryptionConfiguration' key.
    If that key exists (and is non-null), we consider the bucket encrypted.
    Returns True if encrypted, False otherwise.
    """
    return bucket.get("ServerSideEncryptionConfiguration") is not None

# Main entry point of the script
def main():
    # Load the list of buckets from an input JSON file. Any problem here is
    # fatal: reporting on a partial inventory would understate risk.
    try:
        buckets = load_buckets("buckets.json")
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    unencrypted = 0
    skipped = 0

    # Open (or create) a CSV file to record encryption status
    with open("encryption_report.csv", "w") as report:
        # Write the header row for the CSV
        report.write("Bucket,Encrypted\n")

        # Iterate over each bucket configuration
        for index, b in enumerate(buckets):
            # A record without a name cannot be reported on. Say so loudly
            # instead of crashing halfway through or dropping it quietly.
            if not isinstance(b, dict) or "Name" not in b:
                print(f"Error: entry {index} has no 'Name' field; skipping", file=sys.stderr)
                skipped += 1
                continue

            name      = b["Name"]                # Bucket name
            encrypted = check_encryption(b)      # Boolean result of our check

            # Write a line in the CSV: bucket name and True/False
            report.write(f"{name},{encrypted}\n")

            # If the bucket is not encrypted, print a console warning
            # This provides immediate feedback when running the script manually
            if not encrypted:
                unencrypted += 1
                print(f"Warning: {name} is not encrypted")

    print(f"Audited {len(buckets) - skipped} buckets: {unencrypted} unencrypted, {skipped} skipped")

    # Exit non-zero when the audit is incomplete or found violations, so that a
    # CI job or cron wrapper notices instead of assuming everything is fine.
    if skipped or unencrypted:
        return 1
    return 0

# This conditional ensures that main() only runs when the script is executed directly,
# and not when imported as a module in another script or test suite.
if __name__ == "__main__":
    sys.exit(main())
