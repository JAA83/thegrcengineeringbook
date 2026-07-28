import json
import logging
import os
from datetime import datetime

import boto3
from botocore.exceptions import BotoCoreError, ClientError

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# The SNS topic that receives high-severity alerts. Set this in the Lambda
# function's environment variables when you deploy.
ALERT_TOPIC_ARN_ENV_VAR = "ALERT_TOPIC_ARN"


class NotificationError(RuntimeError):
    """Raised when a high-severity violation could not be announced."""


def lambda_handler(event, context):
    """
    Log compliance violations and send notifications.

    Any failure to notify is re-raised so that Lambda marks the invocation as
    failed. A silently dropped alert is worse than a noisy one: the EventBridge
    retry policy and your Lambda error alarms only fire on real failures.
    """
    # Extract violation details from the event
    violation_type = event.get('detail', {}).get('configRuleName', 'unknown')
    resource_id = event.get('detail', {}).get('resourceId', 'unknown')
    account_id = event.get('detail', {}).get('awsAccountId', 'unknown')
    
    # Create detailed log entry
    log_entry = {
        'timestamp': datetime.now().isoformat(),
        'violation_type': violation_type,
        'resource_id': resource_id,
        'account_id': account_id,
        'severity': determine_severity(violation_type),
        'function_name': context.function_name,
        'request_id': context.aws_request_id
    }
    
    # Log the violation (appears in CloudWatch Logs)
    logger.info("COMPLIANCE VIOLATION: %s", json.dumps(log_entry))
    
    # Send notification for high-severity violations
    if log_entry['severity'] == 'HIGH':
        try:
            send_notification(log_entry)
        except (BotoCoreError, ClientError) as e:
            logger.exception("Failed to publish alert for %s", resource_id)
            raise NotificationError(
                f"Could not notify on high-severity violation {violation_type} "
                f"for resource {resource_id}"
            ) from e
    
    return {
        'statusCode': 200,
        'body': json.dumps('Compliance violation processed successfully')
    }

def determine_severity(violation_type):
    """Determine violation severity based on rule type"""
    high_severity_rules = [
        's3-bucket-public-access-prohibited',
        'iam-root-access-key-check',
        'encrypted-volumes'
    ]
    
    if violation_type in high_severity_rules:
        return 'HIGH'
    return 'MEDIUM'

def send_notification(log_entry):
    """Send SNS notification for high-severity violations"""
    topic_arn = os.environ.get(ALERT_TOPIC_ARN_ENV_VAR)
    if not topic_arn:
        raise NotificationError(
            f"{ALERT_TOPIC_ARN_ENV_VAR} is not set; cannot alert on high-severity violations"
        )

    sns = boto3.client('sns')
    
    message = f"""
    URGENT: High-severity compliance violation detected
    
    Rule: {log_entry['violation_type']}
    Resource: {log_entry['resource_id']}
    Account: {log_entry['account_id']}
    Time: {log_entry['timestamp']}
    """
    
    sns.publish(
        TopicArn=topic_arn,
        Message=message,
        Subject="AWS Compliance Alert - Immediate Action Required"
    )
