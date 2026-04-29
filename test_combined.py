import json
from scanner.scorer import scan, print_scan_result

TEST_FILES = [
    {
        "filename": "config.py",
        "code": """
# False positive tests
safe_url = "https://my-bucket.s3.amazonaws.com/very/long/path/with/lots/of/slashes/and-data.json"
user_uuid = "550e8400-e29b-41d4-a716-446655440000"
config_value = "just a normal configuration string here"

# True positive tests
aws_key = "AKIAIOSFODNN7EXAMPLE"
secret_token = "xK9mN2pQ7rT4vW1yA6bD3fH8jL5nP0sU"
db = "postgres://admin:p@ssw0rd@prod-db.company.com:5432/myapp"
        """
    },
    {
        "filename": "app.js",
        "code": """
const App = () => {
    // True positive
    const t = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJuYW1lIjoiSm9obiBEb2UiLCJpYXQiOjE1MTYyMzkwMjJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    
    // False positive test
    const dummy_password = "changeme"; // common in templates
    const color = "#ff00ff00ff00ff00";
    
    return <div>{t}</div>;
}
        """
    },
    {
        "filename": ".env",
        "code": """
APP_ENV=production
# False positive
APP_DESC=This is a very long text that shouldn't be flagged as a secret because it's just normal words in english that happen to be long.
# True positive
STRIPE_SECRET=sk_live_DUMMY_SECRET_KEY_FOR_TESTING_123456
DATABASE_URL=postgres://user:super_secret_db_pass_123@db:5432/main
"""
    },
    {
        "filename": "main.go",
        "code": """
package main

const (
    // False positive
    DefaultVersion = "1.0.4.5.66.777.888"
    
    // True positive
    PrivateKey = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpQIBAAKCAQEA..."
    OAuthToken = "gho_abc123def456ghi789jkl012mno345pqr"
)
"""
    }
]

print("Running Combined Aggressive Tests...\n" + "="*60)

for test in TEST_FILES:
    print(f"\nScanning: {test['filename']}")
    result = scan(test['code'], filename=test['filename'])
    print_scan_result(result)
