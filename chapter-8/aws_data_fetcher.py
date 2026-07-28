"""aws_data_fetcher.py

This module contains helper functions that **pull raw evidence from AWS**.  It
is used throughout the book to demonstrate how you can programmatically collect
compliance data.  Each function here is *read-only* – no changes are made to
your AWS environment.

Key Concepts for Beginners
--------------------------------------------------------------------
• **boto3** – the official AWS SDK for Python. Think of it as a set of pre-built
  HTTP clients; you don’t need to craft REST requests by hand.
• **Sessions vs. Clients** – a *session* stores credentials; a *client* maps to
  a specific AWS service (Security Hub, Config, CloudTrail, …).
• **Pagination** – most AWS APIs return up to 1,000 records; you often need to
  loop over pages to get the full result set.  These examples handle that for
  you.

All functions return plain Python data structures (lists / dicts) so that later
chapters can transform or export them.
"""

import logging
from datetime import datetime, timedelta

import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, ProfileNotFound

logger = logging.getLogger(__name__)


class EvidenceCollectionError(RuntimeError):
    """Raised when evidence could not be collected from AWS.

    Evidence collection failures must be loud. Returning an empty list on an
    API error would look exactly like a clean account, and a compliance report
    built on that assumption is worse than no report at all.
    """


def create_aws_session(profile_name=None, region_name='us-east-1'):
    """
    Create an AWS session with optional profile and region.
    
    AWS sessions encapsulate your credentials and configuration,
    allowing you to make API calls to AWS services. This function
    creates a session and tests it to ensure credentials are valid.
    
    Args:
        profile_name: AWS CLI profile name (None for default profile)
        region_name: AWS region to connect to (defaults to us-east-1)
    
    Returns:
        boto3.Session object
    
    Raises:
        EvidenceCollectionError: credentials are missing, invalid, or the
            requested profile does not exist.
    """
    try:
        if profile_name:
            session = boto3.Session(profile_name=profile_name, region_name=region_name)
        else:
            session = boto3.Session(region_name=region_name)
        
        # Test the session by calling AWS STS (Security Token Service)
        # This verifies our credentials work without doing anything destructive
        session.client('sts').get_caller_identity()
        return session
    
    except NoCredentialsError as e:
        raise EvidenceCollectionError(
            "AWS credentials not found. Please configure your credentials."
        ) from e
    except ProfileNotFound as e:
        raise EvidenceCollectionError(f"AWS profile '{profile_name}' does not exist") from e
    except (BotoCoreError, ClientError) as e:
        raise EvidenceCollectionError(f"Error creating AWS session: {e}") from e

def fetch_securityhub_failures(session, severity_labels):
    """
    Returns a list of Security Hub findings with ComplianceStatus=FAILED
    and SeverityLabel matching the specified severity levels.
    """
    client = session.client("securityhub")
    paginator = client.get_paginator("get_findings")
    filters = {
        "ComplianceStatus": [{"Value": "FAILED", "Comparison": "EQUALS"}],
        "SeverityLabel": [
            {"Value": lbl, "Comparison": "EQUALS"} for lbl in severity_labels
        ]
    }
    
    findings = []
    try:
        for page in paginator.paginate(Filters=filters):
            findings.extend(page["Findings"])
    except (BotoCoreError, ClientError) as e:
        # Pagination may have failed halfway through, so `findings` is a
        # partial result. Report how much we had, then fail.
        logger.error("Security Hub pagination failed after %d findings", len(findings))
        raise EvidenceCollectionError(f"Error fetching Security Hub findings: {e}") from e
    
    return findings

def fetch_config_noncompliance(session, rule_name):
    """
    Returns a list of evaluation results where ComplianceType=NON_COMPLIANT
    for the specified Config rule.
    """
    client = session.client("config")
    paginator = client.get_paginator("get_compliance_details_by_config_rule")

    results = []
    try:
        for page in paginator.paginate(ConfigRuleName=rule_name):
            for evaluation in page["EvaluationResults"]:
                if evaluation["ComplianceType"] == "NON_COMPLIANT":
                    results.append(evaluation)
    except (BotoCoreError, ClientError) as e:
        logger.error("Config pagination failed after %d results for rule %s", len(results), rule_name)
        raise EvidenceCollectionError(
            f"Error fetching Config compliance details for rule {rule_name}: {e}"
        ) from e

    return results

def fetch_cloudtrail_events(session, lookup_attributes,
                            start_time=None, end_time=None):
    """
    Returns a list of CloudTrail events matching lookup_attributes
    within the specified time range.
    """
    client = session.client("cloudtrail")
    paginator = client.get_paginator("lookup_events")

    if end_time is None:
        end_time = datetime.utcnow()
    if start_time is None:
        start_time = end_time - timedelta(days=1)

    events = []
    try:
        for page in paginator.paginate(
            LookupAttributes=lookup_attributes,
            StartTime=start_time,
            EndTime=end_time
        ):
            events.extend(page["Events"])
                
    except (BotoCoreError, ClientError) as e:
        logger.error("CloudTrail pagination failed after %d events", len(events))
        raise EvidenceCollectionError(f"Error fetching CloudTrail events: {e}") from e

    return events

if __name__ == '__main__':
    import sys

    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

    try:
        # Example usage: Replace 'default' with your AWS CLI profile if needed
        aws_session = create_aws_session(profile_name='default')
        print("Successfully created AWS session.")

        # 1. Fetch HIGH and CRITICAL severity findings from Security Hub
        print("\nFetching high/critical Security Hub findings...")
        high_sev_findings = fetch_securityhub_failures(aws_session, ["HIGH", "CRITICAL"])
        print(f"Found {len(high_sev_findings)} findings.")
        if high_sev_findings:
            print(f"  Example Finding ID: {high_sev_findings[0]['Id']}")

        # 2. Fetch non-compliant resources for a specific Config rule
        print("\nFetching non-compliant resources for 's3-bucket-public-access-prohibited'...")
        s3_violations = fetch_config_noncompliance(aws_session, 's3-bucket-public-access-prohibited')
        print(f"Found {len(s3_violations)} non-compliant S3 buckets.")

        # 3. Fetch recent user creation events from CloudTrail
        print("\nFetching 'CreateUser' events from the last 24 hours...")
        user_creation_events = fetch_cloudtrail_events(aws_session, [{'AttributeKey': 'EventName', 'AttributeValue': 'CreateUser'}])
        print(f"Found {len(user_creation_events)} 'CreateUser' events.")

    except EvidenceCollectionError as e:
        # Exit non-zero so a scheduled run or CI job treats this as a failure
        # rather than as an account with nothing to report.
        print(f"Evidence collection failed: {e}", file=sys.stderr)
        sys.exit(1)
