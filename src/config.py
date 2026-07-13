import os
from dotenv import load_dotenv

load_dotenv()

AWS_REGION = os.getenv("SENTRY_AWS_REGION", "us-east-1")
AZURE_SUBSCRIPTION_ID = os.getenv("SENTRY_AZURE_SUBSCRIPTION_ID", "")
GCP_PROJECT_ID = os.getenv("SENTRY_GCP_PROJECT_ID", "")
SNS_TOPIC_ARN = os.getenv("SENTRY_SNS_TOPIC_ARN", "")
DRY_RUN = os.getenv("SENTRY_DRY_RUN", "true").lower() == "true"


def validate_config(provider: str):
    if provider == "gcp" and not GCP_PROJECT_ID:
        raise ValueError(
            "SENTRY_GCP_PROJECT_ID environment variable is not set. "
            "Copy .env.example to .env and fill in your GCP project ID."
        )
    if provider == "azure" and not AZURE_SUBSCRIPTION_ID:
        raise ValueError(
            "SENTRY_AZURE_SUBSCRIPTION_ID environment variable is not set. "
            "Copy .env.example to .env and fill in your Azure subscription ID."
        )
