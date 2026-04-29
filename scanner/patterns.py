import re
from dataclasses import dataclass

@dataclass
class PatternMatch:
    pattern_name: str
    matched_value: str
    line_number:   int
    severity:      str
    description:   str
    suggestion:    str

# ── Master pattern registry ────────────────────────────────────────────────────
# Each entry: (regex, severity, description, fix suggestion)
SECRET_PATTERNS = {

    # ── Cloud providers ────────────────────────────────────────────────────────
    "aws_access_key": (
        r"AKIA[0-9A-Z]{16}",
        "critical",
        "AWS Access Key ID detected — grants access to your AWS account",
        "Revoke this key immediately at AWS IAM console. Use os.environ.get('AWS_ACCESS_KEY_ID')"
    ),
    "aws_secret_key": (
        r"(?i)aws.{0,20}secret.{0,20}['\"][0-9a-zA-Z/+=]{40}['\"]",
        "critical",
        "AWS Secret Access Key detected",
        "Move to environment variable: os.environ.get('AWS_SECRET_ACCESS_KEY')"
    ),
    "aws_session_token": (
        r"(?i)aws.{0,20}token.{0,20}['\"][A-Za-z0-9/+=]{100,}['\"]",
        "critical",
        "AWS Session Token detected",
        "Never hardcode session tokens — they rotate automatically, use IAM roles"
    ),
    "gcp_api_key": (
        r"AIza[0-9A-Za-z\-_]{35}",
        "critical",
        "Google Cloud API key detected",
        "Restrict key in GCP Console and move to os.environ.get('GCP_API_KEY')"
    ),
    "gcp_service_account": (
        r'"type"\s*:\s*"service_account"',
        "critical",
        "GCP Service Account JSON file content detected in code",
        "Never embed service account JSON — use GOOGLE_APPLICATION_CREDENTIALS env var"
    ),
    "azure_storage_key": (
        r"(?i)AccountKey=[a-zA-Z0-9+/=]{80,}",
        "critical",
        "Azure Storage Account Key detected",
        "Use Azure Managed Identity or os.environ.get('AZURE_STORAGE_KEY')"
    ),

    # ── Version control tokens ─────────────────────────────────────────────────
    "github_token_classic": (
        r"ghp_[a-zA-Z0-9]{36}",
        "critical",
        "GitHub Personal Access Token (classic) detected",
        "Revoke at GitHub Settings → Developer settings → Personal access tokens"
    ),
    "github_token_fine": (
        r"github_pat_[a-zA-Z0-9_]{82}",
        "critical",
        "GitHub Fine-Grained Personal Access Token detected",
        "Revoke immediately at GitHub Settings → Personal access tokens"
    ),
    "github_oauth": (
        r"gho_[a-zA-Z0-9]{36}",
        "critical",
        "GitHub OAuth token detected",
        "Revoke this OAuth token from your GitHub application settings"
    ),
    "gitlab_token": (
        r"glpat-[a-zA-Z0-9\-_]{20}",
        "critical",
        "GitLab Personal Access Token detected",
        "Revoke at GitLab → User Settings → Access Tokens"
    ),

    # ── Payment processors ─────────────────────────────────────────────────────
    "stripe_live_secret": (
        r"sk_live_[0-9a-zA-Z]{24,}",
        "critical",
        "Stripe LIVE secret key detected — real money is at risk",
        "Revoke immediately at Stripe Dashboard. Use os.environ.get('STRIPE_SECRET_KEY')"
    ),
    "stripe_test_secret": (
        r"sk_test_[0-9a-zA-Z]{24,}",
        "high",
        "Stripe TEST secret key detected in code",
        "Even test keys should not be hardcoded. Use os.environ.get('STRIPE_TEST_KEY')"
    ),
    "stripe_publishable": (
        r"pk_(live|test)_[0-9a-zA-Z]{24,}",
        "medium",
        "Stripe publishable key detected — lower risk but still poor practice",
        "Move to environment variable even for publishable keys"
    ),
    "paypal_client_id": (
        r"(?i)paypal.{0,10}client.{0,10}['\"][A-Za-z0-9\-_]{80,}['\"]",
        "high",
        "PayPal Client ID or Secret detected",
        "Use os.environ.get('PAYPAL_CLIENT_ID') instead"
    ),

    # ── Communication services ─────────────────────────────────────────────────
    "twilio_account_sid": (
        r"AC[a-zA-Z0-9]{32}",
        "high",
        "Twilio Account SID detected",
        "Use os.environ.get('TWILIO_ACCOUNT_SID')"
    ),
    "twilio_auth_token": (
        r"(?i)twilio.{0,20}['\"][a-f0-9]{32}['\"]",
        "critical",
        "Twilio Auth Token detected — allows sending SMS/calls on your behalf",
        "Revoke at Twilio Console. Use os.environ.get('TWILIO_AUTH_TOKEN')"
    ),
    "sendgrid_api_key": (
        r"SG\.[a-zA-Z0-9\-_]{22}\.[a-zA-Z0-9\-_]{43}",
        "high",
        "SendGrid API key detected — allows sending emails as your domain",
        "Revoke at SendGrid Settings → API Keys"
    ),
    "slack_bot_token": (
        r"xoxb-[0-9]{11}-[0-9]{11}-[a-zA-Z0-9]{24}",
        "high",
        "Slack Bot Token detected — allows posting as your bot",
        "Revoke at api.slack.com/apps → OAuth tokens"
    ),
    "slack_webhook": (
        r"https://hooks\.slack\.com/services/T[a-zA-Z0-9]+/B[a-zA-Z0-9]+/[a-zA-Z0-9]+",
        "high",
        "Slack Incoming Webhook URL detected",
        "Regenerate webhook at api.slack.com/apps → Incoming Webhooks"
    ),
    "discord_token": (
        r"(?i)discord.{0,10}['\"][MN][a-zA-Z0-9]{23}\.[a-zA-Z0-9\-_]{6}\.[a-zA-Z0-9\-_]{27}['\"]",
        "high",
        "Discord Bot Token detected",
        "Revoke at Discord Developer Portal → Applications → Bot"
    ),

    # ── Auth tokens and JWT ────────────────────────────────────────────────────
    "jwt_token": (
        r"eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*",
        "high",
        "JWT token hardcoded — tokens should never be in source code",
        "Never hardcode JWT tokens. They expire and should be generated at runtime"
    ),
    "jwt_secret_hardcoded": (
        r"(?i)(jwt|json.web.token).{0,20}secret.{0,10}['\"][^'\"]{8,}['\"]",
        "critical",
        "JWT signing secret hardcoded — anyone with this can forge tokens",
        "Use os.environ.get('JWT_SECRET') — minimum 256-bit random secret"
    ),
    "bearer_token": (
        r"(?i)bearer\s+[a-zA-Z0-9\-_.~+/]+=*",
        "high",
        "Bearer token hardcoded in code",
        "Never hardcode bearer tokens — load from environment or secret manager"
    ),

    # ── Database credentials ───────────────────────────────────────────────────
    "postgres_url": (
        r"postgres(?:ql)?://[^:]+:[^@]+@[^\s'\"]+",
        "critical",
        "PostgreSQL connection URL with credentials detected",
        "Use os.environ.get('DATABASE_URL') — never embed DB credentials in code"
    ),
    "mysql_url": (
        r"mysql(?:\+\w+)?://[^:]+:[^@]+@[^\s'\"]+",
        "critical",
        "MySQL connection URL with credentials detected",
        "Use os.environ.get('DATABASE_URL')"
    ),
    "mongodb_url": (
        r"mongodb(?:\+srv)?://[^:]+:[^@]+@[^\s'\"]+",
        "critical",
        "MongoDB connection string with credentials detected",
        "Use os.environ.get('MONGODB_URI')"
    ),
    "redis_url": (
        r"redis://(?:[^:]+:[^@]+@)[^\s'\"]+",
        "high",
        "Redis URL with password detected",
        "Use os.environ.get('REDIS_URL')"
    ),

    # ── Private keys and certificates ─────────────────────────────────────────
    "rsa_private_key": (
        r"-----BEGIN RSA PRIVATE KEY-----",
        "critical",
        "RSA private key detected in source code",
        "NEVER commit private keys. Store in secure secret manager or encrypted vault"
    ),
    "ec_private_key": (
        r"-----BEGIN EC PRIVATE KEY-----",
        "critical",
        "EC private key detected in source code",
        "Move to a secrets manager — this key must be considered compromised"
    ),
    "generic_private_key": (
        r"-----BEGIN (?:OPENSSH|DSA|PGP) PRIVATE KEY-----",
        "critical",
        "Private key file content detected in source code",
        "Private keys must never be committed — add *.pem, *.key to .gitignore"
    ),
    "certificate": (
        r"-----BEGIN CERTIFICATE-----",
        "medium",
        "Certificate content embedded in code",
        "Load certificates from files using open() — do not hardcode them"
    ),

    # ── Platform-specific API keys ─────────────────────────────────────────────
    "openai_api_key": (
        r"sk-[a-zA-Z0-9]{48}",
        "critical",
        "OpenAI API key detected — charges to your account per token used",
        "Revoke at platform.openai.com/api-keys. Use os.environ.get('OPENAI_API_KEY')"
    ),
    "anthropic_api_key": (
        r"sk-ant-[a-zA-Z0-9\-_]{95}",
        "critical",
        "Anthropic API key detected",
        "Revoke at console.anthropic.com. Use os.environ.get('ANTHROPIC_API_KEY')"
    ),
    "firebase_key": (
        r"(?i)firebase.{0,20}['\"][a-zA-Z0-9\-_]{40,}['\"]",
        "high",
        "Firebase API key or credential detected",
        "Use Firebase App Check and restrict key domains in Firebase Console"
    ),
    "heroku_api_key": (
        r"(?i)heroku.{0,20}['\"][0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}['\"]",
        "critical",
        "Heroku API key detected",
        "Revoke at Heroku Account Settings → API Key"
    ),
    "mailgun_api_key": (
        r"key-[0-9a-zA-Z]{32}",
        "high",
        "Mailgun API key detected",
        "Use os.environ.get('MAILGUN_API_KEY')"
    ),

    # ── Generic dangerous patterns ─────────────────────────────────────────────
    "generic_password_assignment": (
        r"(?i)(?:password|passwd|pwd)\s*=\s*['\"][^'\"]{6,}['\"]",
        "high",
        "Plaintext password assignment detected",
        "Use environment variables or a secrets manager — never hardcode passwords"
    ),
    "generic_secret_assignment": (
        r"(?i)(?:secret|api_key|apikey|auth_token|access_token)\s*=\s*['\"][^'\"]{8,}['\"]",
        "high",
        "Generic secret or token assignment detected",
        "Move to os.environ.get() or your company's secret manager"
    ),
    "dotenv_file_in_code": (
        r'open\([\'"][^\'"]*.env[^\'"]*.env[\'"]',
        "medium",
        ".env file being read — ensure .env is in .gitignore",
        "Add .env to .gitignore immediately. Use python-dotenv to load at runtime"
    ),
    "hardcoded_ip_with_creds": (
        r"(?i)(username|user|login)\s*=\s*['\"][^'\"]+['\"].{0,50}(password|pass|pwd)\s*=\s*['\"][^'\"]+['\"]",
        "critical",
        "Username and password pair hardcoded together",
        "Use environment variables for both username and password"
    ),
}

# ── Main scan function ─────────────────────────────────────────────────────────
def scan_with_patterns(source_code: str) -> list[PatternMatch]:
    matches = []
    lines   = source_code.splitlines()

    for line_num, line in enumerate(lines, start=1):
        # Skip comments
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("//"):
            continue
        # Skip lines that are clearly already safe
        if "os.environ" in line or "getenv" in line or "secret_manager" in line:
            continue

        for pattern_name, (regex, severity, description, suggestion) in SECRET_PATTERNS.items():
            match = re.search(regex, line)
            if match:
                matched_val = match.group()
                # Redact middle of matched value for safe display
                safe_val = _redact(matched_val)
                matches.append(PatternMatch(
                    pattern_name  = pattern_name,
                    matched_value = safe_val,
                    line_number   = line_num,
                    severity      = severity,
                    description   = description,
                    suggestion    = suggestion
                ))

    return matches

def _redact(value: str) -> str:
    if len(value) <= 8:
        return "***"
    return value[:4] + "***" + value[-3:]

# ── Quick self-test ────────────────────────────────────────────────────────────
if __name__ == "__main__":
    test_code = """
import os

# Safe — should NOT be flagged
db_url = os.environ.get("DATABASE_URL")

# Dangerous — should be flagged
AWS_KEY    = "AKIAIOSFODNN7EXAMPLE"
stripe_key = "sk_live_abc123XYZ789def456"
password   = "SuperSecret@123"
token      = "ghp_abc123def456ghi789jkl012mno345pqr"
jwt_secret = "mySuperSecretJWTSigningKey2024"
db         = "postgres://admin:p@ssw0rd@prod-server:5432/mydb"
"""

    results = scan_with_patterns(test_code)
    print(f"Pattern scanner found {len(results)} issues:\n")
    for r in results:
        print(f"  Line {r.line_number:>3} | {r.severity.upper():<8} | {r.pattern_name}")
        print(f"           Value:  {r.matched_value}")
        print(f"           Issue:  {r.description}")
        print(f"           Fix:    {r.suggestion}")
        print()