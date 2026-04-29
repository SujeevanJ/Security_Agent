# PCI-DSS Security Rules for Banking Code

## Never hardcode credentials
Domain: banking
Standard: PCI-DSS Requirement 8.2
Severity: critical

Hardcoding passwords, API keys, or tokens directly in source code violates 
PCI-DSS Requirement 8.2. Any credential in source code can be extracted by 
anyone with repository access.

Bad code example:
db_password = "myBankDB@2024"
api_key = "sk_live_abc123"

Correct approach:
import os
db_password = os.environ.get("DB_PASSWORD")
api_key = os.environ.get("PAYMENT_API_KEY")

## Encrypt all cardholder data
Domain: banking
Standard: PCI-DSS Requirement 3.4
Severity: critical

Card numbers, CVV, and expiry dates must never be stored in plaintext.
Always use AES-256 encryption minimum.

## Log all authentication events
Domain: banking
Standard: PCI-DSS Requirement 10.2
Severity: high

Every login attempt, success or failure, must be logged with timestamp,
user ID, and IP address for audit trail compliance.