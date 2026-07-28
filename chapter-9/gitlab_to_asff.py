"""gitlab_to_asff.py

This script is designed to run inside a GitLab CI/CD pipeline **after** your security
scanning stages (for example, SAST and DAST).  

Its job is very simple:
1. Load the JSON reports produced by GitLab security scans.
2. Convert each finding into the AWS Security Finding Format (ASFF) so that the
   findings can be ingested by AWS Security Hub.
3. Call the `BatchImportFindings` API to push the data to Security Hub.

Why would you want to do this?
--------------------------------------------------------------------
Security Hub can aggregate vulnerabilities from many AWS services, but it has no
native understanding of GitLab’s report format. By translating the report into
ASFF you get *application-layer* findings side-by-side with *infrastructure*
findings, giving your security team a single place to triage and track risk.

How to use this file in your own pipeline
--------------------------------------------------------------------
A minimal job definition is provided in `gitlab-ci-example.yml`, but the high-
level steps are:

*   Install the Python dependencies (`boto3` only).
*   Export your AWS credentials as environment variables – the IAM user or role
    only needs the **`securityhub:BatchImportFindings`** permission.
*   Make sure the GitLab scan artifacts (usually `gl-sast-report.json` and
    `gl-dast-report.json`) are present in the working directory.
*   Execute `python gitlab_to_asff.py`.

For beginners: don’t worry if ASFF looks overwhelming. The
`transform_to_asff()` function below builds the required dictionary for you –
you only need to supply a few high-level parameters.
"""

import datetime
import json
import os
import sys

import boto3
from botocore.exceptions import BotoCoreError, ClientError


class FindingImportError(RuntimeError):
    """Raised when findings could not be read or imported."""


def load_gitlab_findings(filename):
    """Load GitLab security scan results from JSON report file.

    Returns (findings, found) where `found` is False when the report file does
    not exist. A missing artifact is a pipeline configuration problem, not an
    all-clear, so the caller decides what to do about it.

    Raises:
        FindingImportError: the report exists but cannot be parsed.
    """
    if not os.path.exists(filename):
        print(f"No {filename} found, skipping...")
        return [], False

    try:
        with open(filename, 'r') as f:
            gitlab_report = json.load(f)
    except json.JSONDecodeError as e:
        raise FindingImportError(f"{filename} is not valid JSON: {e}") from e
    except OSError as e:
        raise FindingImportError(f"Could not read {filename}: {e}") from e

    return gitlab_report.get('vulnerabilities', []), True

def transform_to_asff(finding, product_name, region, aws_account):
    """Transform GitLab finding to ASFF format for Security Hub."""
    now = datetime.datetime.utcnow().isoformat() + 'Z'
    
    # Map GitLab severity to AWS Security Hub severity
    severity_map = {
        "Critical": "CRITICAL",
        "High": "HIGH", 
        "Medium": "MEDIUM",
        "Low": "LOW",
        "Info": "INFORMATIONAL"
    }
    
    return {
        "SchemaVersion": "2018-10-08",
        "Id": f"{product_name}-{finding.get('id', 'unknown')}",
        "ProductArn": f"arn:aws:securityhub:{region}:{aws_account}:product/{aws_account}/default",
        "GeneratorId": f"{product_name}-Scanner",
        "AwsAccountId": aws_account,
        "Types": ["Software and Configuration Checks/Vulnerabilities"],
        "CreatedAt": now,
        "UpdatedAt": now,
        "Severity": {
            "Label": severity_map.get(finding.get('severity', 'Unknown'), "INFORMATIONAL")
        },
        "Title": finding.get('name', f"{product_name} Security Finding"),
        "Description": finding.get('description', 'Security vulnerability detected'),
        "Resources": [{
            "Type": "Other",
            "Id": finding.get('location', {}).get('file', 'Unknown file')
        }],
        "Remediation": {
            "Recommendation": {
                "Text": finding.get('solution', 'Review GitLab security report for remediation guidance')
            }
        },
        "RecordState": "ACTIVE",
        "WorkflowState": "NEW"
    }

def send_to_security_hub(asff_findings, region='us-east-1'):
    """Send ASFF findings to AWS Security Hub.

    Raises:
        FindingImportError: a batch call failed, or Security Hub rejected any
            individual finding. Rejected findings never reach the security
            team, so they must not be reported as a successful import.
    """
    if not asff_findings:
        print("No findings to send to Security Hub")
        return
    
    sh_client = boto3.client('securityhub', region_name=region)
    
    # Security Hub accepts max 100 findings per batch
    batch_size = 100
    failures = []
    for i in range(0, len(asff_findings), batch_size):
        batch = asff_findings[i:i + batch_size]
        try:
            response = sh_client.batch_import_findings(Findings=batch)
        except (BotoCoreError, ClientError) as e:
            raise FindingImportError(
                f"Batch {i//batch_size + 1} of {len(batch)} findings could not be imported: {e}"
            ) from e

        print(f"Sent batch {i//batch_size + 1}: {response['SuccessCount']} successful, {response['FailureCount']} failed")
        failures.extend(response.get('FailedFindings', []))

    if failures:
        details = ", ".join(
            f"{f.get('Id', 'unknown')}: {f.get('ErrorMessage', 'no error message')}"
            for f in failures[:5]
        )
        raise FindingImportError(
            f"Security Hub rejected {len(failures)} of {len(asff_findings)} findings ({details})"
        )

def main():
    # These would be passed as environment variables in a real CI/CD pipeline
    region = os.environ.get('AWS_DEFAULT_REGION', 'us-east-1')
    aws_account = os.environ.get('AWS_ACCOUNT_ID', '123456789012')  # Replace with your AWS Account ID
    
    # In a real pipeline, these files would be artifacts from previous stages
    sast_report_file = 'gl-sast-report.json'
    dast_report_file = 'gl-dast-report.json'

    # Load and transform SAST findings
    sast_findings, sast_found = load_gitlab_findings(sast_report_file)
    dast_findings, dast_found = load_gitlab_findings(dast_report_file)

    # Neither artifact exists: the scan stages did not run or their artifacts
    # were not passed to this job. Fail the pipeline rather than printing a
    # reassuring "no findings".
    if not sast_found and not dast_found:
        raise FindingImportError(
            f"Neither {sast_report_file} nor {dast_report_file} was found; "
            "check that the scan stages ran and published their artifacts"
        )
    
    all_findings_asff = []
    
    for finding in sast_findings:
        all_findings_asff.append(transform_to_asff(finding, "GitLab-SAST", region, aws_account))
    
    for finding in dast_findings:
        all_findings_asff.append(transform_to_asff(finding, "GitLab-DAST", region, aws_account))
    
    if all_findings_asff:
        send_to_security_hub(all_findings_asff, region)
        print(f"Successfully processed {len(all_findings_asff)} security findings")
    else:
        print("No security findings detected in scans")

if __name__ == "__main__":
    try:
        main()
    except FindingImportError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
