"""grc_utils.aws – helpers for talking to AWS with ``boto3``.

Multiple chapters need a boto3 *session* (which stores credentials) or a
service-specific *client*.  Creating these in one place means every example
gets the same credential validation and friendly error messages.
"""

import boto3
from botocore.exceptions import ClientError, NoCredentialsError


def create_aws_session(profile_name=None, region_name="us-east-1"):
    """Create and validate an AWS session.

    AWS sessions encapsulate your credentials and configuration, allowing you
    to make API calls to AWS services.  This function creates a session and
    tests it (via a harmless ``sts:GetCallerIdentity`` call) to ensure the
    credentials are valid before you rely on them.

    Args:
        profile_name: AWS CLI profile name (``None`` for the default profile).
        region_name: AWS region to connect to (defaults to ``us-east-1``).

    Returns:
        A ``boto3.Session`` object if successful, or ``None`` if credentials
        are missing or invalid.
    """
    try:
        if profile_name:
            session = boto3.Session(profile_name=profile_name, region_name=region_name)
        else:
            session = boto3.Session(region_name=region_name)

        # Test the session by calling AWS STS (Security Token Service).
        # This verifies our credentials work without doing anything destructive.
        session.client("sts").get_caller_identity()
        return session

    except NoCredentialsError:
        print("AWS credentials not found. Please configure your credentials.")
        return None
    except ClientError as e:
        print(f"Error creating AWS session: {e}")
        return None


def get_client(service_name, region_name="us-east-1", session=None):
    """Return a boto3 client for ``service_name``.

    Args:
        service_name: AWS service id, e.g. ``"securityhub"`` or ``"s3"``.
        region_name: AWS region (ignored when ``session`` is provided).
        session: An existing ``boto3.Session``.  When omitted, a client is
            created directly from your default credentials.
    """
    if session is not None:
        return session.client(service_name)
    return boto3.client(service_name, region_name=region_name)
