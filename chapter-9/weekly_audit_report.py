"""weekly_audit_report.py

Purpose
====================================================================
This file implements the **“Friday Excel”** Lambda described in the book. Its
goal is to remove the weekly grind of manually downloading screenshots and
exporting CSV files for your auditors.  The Lambda performs *five* high-level
steps every time it runs:

1. **Download assessment metadata** – we ask Audit Manager which control sets
   and controls exist in the chosen assessment.
2. **Gather evidence** – for each control we retrieve the latest evidence
   folders and the individual evidence items inside them (CloudTrail events,
   Security Hub findings, screenshots, etc.).
3. **Calculate compliance** – simple heuristics determine whether a control is
   `PASSED`, `FAILED` or `WARNING` based on the evidence.
4. **Generate an Excel workbook** – four sheets are created using `pandas` and
   `xlsxwriter`:
   * Executive Summary (KPIs)
   * Control Status (one row per control)
   * Failed Findings (sorted by severity)
   * All Evidence Details (full dump for power users)
5. **Store & Notify** – the workbook is uploaded to S3 and viewers receive a
   pre-signed URL via Amazon SES.

If you are new to AWS Lambda or Audit Manager don’t worry – each function below
contains inline comments to guide you through the logic.
"""

import json
import boto3
import pandas as pd
from datetime import datetime, timedelta
from io import BytesIO
import logging
import os

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class EvidenceCollectionError(RuntimeError):
    """Raised when no usable evidence could be collected.

    A report built from evidence we failed to fetch would tell auditors that
    controls are untested when in reality we never looked, so this is fatal.
    """

class AuditReportGenerator:
    """Generates comprehensive SOC 2 audit reports from AWS Audit Manager evidence."""
    
    def __init__(self, region='us-east-1'):
        self.region = region
        # Populated by collect_evidence_by_control with per-control failures.
        self.collection_errors = []
        self.audit_manager = boto3.client('auditmanager', region_name=region)
        self.s3 = boto3.client('s3', region_name=region)
        self.ses = boto3.client('ses', region_name=region)
        
        # Configuration - these should come from environment variables in production
        self.assessment_id = os.environ.get("ASSESSMENT_ID", "12345678-abcd-efgh-ijkl-1234567890ab")
        self.s3_bucket = os.environ.get("S3_BUCKET", "fafo-audit-reports")
        self.report_recipients = os.environ.get("REPORT_RECIPIENTS", "auditor@example.com").split(',')
        self.sender_email = os.environ.get("SENDER_EMAIL", "grc-automation@example.com")
    
    def fetch_assessment_evidence(self):
        """Retrieve complete assessment structure from AWS Audit Manager."""
        try:
            logger.info(f"Fetching assessment {self.assessment_id}")
            response = self.audit_manager.get_assessment(assessmentId=self.assessment_id)
            assessment = response['assessment']
            logger.info(f"Retrieved assessment with {len(assessment['framework']['controlSets'])} control sets")
            return assessment
        except Exception as e:
            logger.error(f"Error fetching assessment: {e}")
            raise
    
    def collect_evidence_by_control(self, control_sets):
        """Collect the latest evidence for each SOC 2 control.

        A control that cannot be read is recorded as an ERROR row (not as a
        benign "no evidence" row) so the failure is visible in the workbook.
        If every control fails we raise instead of shipping a hollow report.
        """
        evidence_records = []
        evidence_cutoff = (datetime.utcnow() - timedelta(days=7)).date()
        controls_seen = 0
        self.collection_errors = []
        
        for cs in control_sets:
            logger.info(f"Processing control set: {cs.get('name')}")
            for control in cs.get('controls', []):
                controls_seen += 1
                try:
                    folders = self.audit_manager.get_evidence_folders_by_assessment_control(
                        assessmentId=self.assessment_id, controlSetId=cs['id'], controlId=control['id']
                    ).get('evidenceFolders', [])
                    
                    if not folders:
                        evidence_records.append(self._create_placeholder_record(cs, control))
                        continue

                    latest_evidence = []
                    for folder in folders:
                        if datetime.strptime(folder['date'], '%Y-%m-%d').date() >= evidence_cutoff:
                            items = self._fetch_evidence_items(cs['id'], control['id'], folder['id'])
                            latest_evidence.extend(self._process_evidence_items(items, cs, control, folder))

                    if not latest_evidence:
                        latest_folder = max(folders, key=lambda x: x['date'])
                        items = self._fetch_evidence_items(cs['id'], control['id'], latest_folder['id'])
                        latest_evidence.extend(self._process_evidence_items(items, cs, control, latest_folder))

                    evidence_records.extend(latest_evidence)

                except Exception as e:
                    logger.exception("Error processing control %s", control.get('id'))
                    self.collection_errors.append(f"{control.get('id')}: {e}")
                    evidence_records.append(self._create_error_record(cs, control, str(e)))
        
        if controls_seen and len(self.collection_errors) == controls_seen:
            raise EvidenceCollectionError(
                f"Evidence collection failed for all {controls_seen} controls; "
                f"first error: {self.collection_errors[0]}"
            )

        if self.collection_errors:
            logger.error(
                "Evidence collection failed for %d of %d controls",
                len(self.collection_errors), controls_seen
            )

        logger.info(f"Collected {len(evidence_records)} evidence records")
        return evidence_records

    def _process_evidence_items(self, items, cs, control, folder):
        processed = []
        for item in items:
            processed.append({
                'ControlSetName': cs.get('name'), 'ControlId': control['id'], 'ControlName': control.get('name'),
                'EvidenceDate': folder.get('date'), 'EvidenceType': item.get('dataSource'),
                'ComplianceStatus': self._determine_compliance_status(item),
                'Finding': item.get('textResponse', ''),
                'ResourceArn': self._extract_resource_arn(item),
                'Severity': self._extract_severity(item)
            })
        return processed

    def _fetch_evidence_items(self, cs_id, ctrl_id, folder_id):
        # Errors propagate to the per-control handler in
        # collect_evidence_by_control; an empty list here would be read as
        # "folder contains no evidence".
        return self.audit_manager.get_evidence_by_evidence_folder(
            assessmentId=self.assessment_id, controlSetId=cs_id, evidenceFolderId=folder_id
        ).get('evidence', [])

    def _create_placeholder_record(self, cs, control, reason='No evidence found'):
        return {
            'ControlSetName': cs.get('name'), 'ControlId': control['id'], 'ControlName': control.get('name'),
            'EvidenceDate': 'No Evidence', 'EvidenceType': 'Manual Review Required',
            'ComplianceStatus': 'UNKNOWN', 'Finding': reason,
            'ResourceArn': 'N/A', 'Severity': 'LOW'
        }

    def _create_error_record(self, cs, control, reason):
        return {
            'ControlSetName': cs.get('name'), 'ControlId': control.get('id'), 'ControlName': control.get('name'),
            'EvidenceDate': 'Collection Failed', 'EvidenceType': 'Manual Review Required',
            'ComplianceStatus': 'ERROR', 'Finding': f"Evidence collection failed: {reason}",
            'ResourceArn': 'N/A', 'Severity': 'HIGH'
        }

    def _determine_compliance_status(self, evidence):
        if 'complianceCheck' in evidence: return evidence['complianceCheck'].get('status', 'UNKNOWN').upper()
        if 'findingComplianceStatus' in evidence.get('attributes', {}): return evidence['attributes']['findingComplianceStatus'].upper()
        return 'UNKNOWN'

    def _extract_resource_arn(self, evidence):
        res = evidence.get('resourcesIncluded', [])
        return res[0].get('arn', 'N/A') if res else 'N/A'

    def _extract_severity(self, evidence):
        if 'findingSeverity' in evidence.get('attributes', {}): return evidence['attributes']['findingSeverity'].upper()
        return 'MEDIUM' if self._determine_compliance_status(evidence) == 'FAILED' else 'LOW'

    def generate_excel_report(self, evidence_records):
        df = pd.DataFrame(evidence_records)
        if df.empty: df = pd.DataFrame([self._create_placeholder_record({}, {'id':'N/A', 'name':'N/A'})])
        
        excel_buffer = BytesIO()
        with pd.ExcelWriter(excel_buffer, engine='xlsxwriter') as writer:
            self._create_executive_summary_sheet(df, writer)
            self._create_control_status_sheet(df, writer)
            self._create_failed_findings_sheet(df, writer)
            df.to_excel(writer, sheet_name='All Evidence Details', index=False)
        excel_buffer.seek(0)
        return excel_buffer

    def _create_executive_summary_sheet(self, df, writer):
        total = df['ControlId'].nunique()
        passed = df[df['ComplianceStatus'] == 'PASSED']['ControlId'].nunique()
        failed = df[df['ComplianceStatus'] == 'FAILED']['ControlId'].nunique()
        errored = df[df['ComplianceStatus'] == 'ERROR']['ControlId'].nunique()
        rate = (passed / total * 100) if total > 0 else 0
        summary_df = pd.DataFrame({
            'Metric': ['Total Controls', 'Passing', 'Failing', 'Collection Errors',
                       'Compliance Rate (%)', 'Generated'],
            'Value': [total, passed, failed, errored, f"{rate:.1f}%",
                      datetime.now().strftime('%Y-%m-%d %H:%M')]
        })
        summary_df.to_excel(writer, sheet_name='Executive Summary', index=False)

    def _create_control_status_sheet(self, df, writer):
        status_df = df.groupby(['ControlSetName', 'ControlId', 'ControlName']).agg(
            ComplianceStatus=('ComplianceStatus', 'first'), EvidenceDate=('EvidenceDate', 'max')
        ).reset_index()
        status_df.to_excel(writer, sheet_name='Control Status', index=False)

    def _create_failed_findings_sheet(self, df, writer):
        failed_df = df[df['ComplianceStatus'].isin(['FAILED', 'WARNING', 'ERROR'])].copy()
        if failed_df.empty:
            failed_df = pd.DataFrame([{'Status': 'No failed findings'}])
        else:
            sev_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
            failed_df['SevSort'] = failed_df['Severity'].map(sev_order)
            failed_df = failed_df.sort_values('SevSort')
        failed_df.to_excel(writer, sheet_name='Failed Findings', index=False)

    def store_report_in_s3(self, excel_buffer):
        date_path = datetime.now().strftime('%Y/%m/%d')
        filename = f"SOC2_Weekly_Report_{datetime.now().strftime('%Y%m%d_%H%M')}.xlsx"
        s3_key = f"weekly-reports/{date_path}/{filename}"
        self.s3.put_object(Bucket=self.s3_bucket, Key=s3_key, Body=excel_buffer.getvalue())
        logger.info(f"Stored report in S3: s3://{self.s3_bucket}/{s3_key}")
        return s3_key

    def send_notification(self, s3_key):
        presigned_url = self.s3.generate_presigned_url('get_object', 
            Params={'Bucket': self.s3_bucket, 'Key': s3_key}, ExpiresIn=604800)
        subject = f"Weekly SOC 2 Audit Report - {datetime.now().strftime('%Y-%m-%d')}"
        body = f"The weekly SOC 2 compliance report is ready.\n\nDownload (expires in 7 days):\n{presigned_url}"
        if self.collection_errors:
            # Tell the reader the report is incomplete instead of letting them
            # assume the missing controls simply had no evidence.
            body += (
                f"\n\nWARNING: evidence collection failed for "
                f"{len(self.collection_errors)} control(s). See the "
                "'Failed Findings' sheet for details."
            )
        self.ses.send_email(
            Source=self.sender_email,
            Destination={'ToAddresses': self.report_recipients},
            Message={'Subject': {'Data': subject}, 'Body': {'Text': {'Data': body}}}
        )
        logger.info(f"Sent notifications to {len(self.report_recipients)} recipients")

# ---------------------------------------------------------------------------
# Lambda entry-point
# ---------------------------------------------------------------------------
# AWS will execute the `lambda_handler` function automatically whenever the
# EventBridge schedule defined in `lambda-scheduler.yml` fires (every Friday).
# ---------------------------------------------------------------------------

def lambda_handler(event, context):
    try:
        logger.info("Starting weekly audit report generation")
        generator = AuditReportGenerator()
        assessment = generator.fetch_assessment_evidence()
        evidence = generator.collect_evidence_by_control(assessment['framework']['controlSets'])
        report = generator.generate_excel_report(evidence)
        s3_key = generator.store_report_in_s3(report)
        generator.send_notification(s3_key)
        return {
            'statusCode': 200,
            'body': json.dumps({
                'message': 'Report generated successfully',
                's3Key': s3_key,
                'controlsWithCollectionErrors': len(generator.collection_errors)
            })
        }
    except Exception:
        # Re-raise: a scheduled Lambda that returns a 500 body still counts as
        # a successful invocation, so no alarm fires and nobody notices that
        # the auditors never got their report.
        logger.exception("Failed to generate report")
        raise
