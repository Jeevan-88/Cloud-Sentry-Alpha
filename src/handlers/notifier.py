import boto3
import logging
from src.config import AWS_REGION, SNS_TOPIC_ARN
logger = logging.getLogger(__name__)
sns = boto3.client('sns', region_name=AWS_REGION)


def send_critical_alert(service_name, issue_detail):
    """Formats and sends a production-grade alert."""
    message = f"🚨 CRITICAL VULNERABILITY\nService: {service_name}\nDetail: {issue_detail}"
    
    try:
        sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Message=message,
            Subject=f"Cloud-Sentry Alert: {service_name}"
        )
        logger.info(f"Alert sent successfully for {service_name}")
    except Exception as e:
        logger.error(f"Failed to send alert: {str(e)}")