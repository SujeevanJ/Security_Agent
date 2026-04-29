import sys
import json
from scanner.entropy import scan_with_entropy

test_cases = {
    "1_Python_Minified_Long_Line": '''def func(): x="normal string"; config_val="AKIAIOSFODNN7EXAMPLE"; y="another string"; z="sk_live_51H_DUMMY_KEY_FOR_TESTING_1234567890"''',
    
    "2_JavaScript_React_JWT": '''const App = () => { const t = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJuYW1lIjoiSm9obiBEb2UiLCJpYXQiOjE1MTYyMzkwMjJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"; return <div>{t}</div>; }''',
    
    "3_Yaml_Bare_Values": '''
production:
  db_password: a3f5b8c2d9e1f4a7b0c3d6e9f2a5b8c1d4e7f0a3
  stripe_key: rk_live_DUMMY_RESTRICTED_KEY_12345
  api_token: 9876543210qwertyuiopasdfghjklzxcvbnm
''',

    "4_DotEnv_File": '''
APP_ENV=production
DATABASE_URL=postgres://user:super_secret_db_pass_123@db:5432/main
STRIPE_SECRET=sk_test_DUMMY_TEST_KEY_1234567890
''',

    "5_CSharp_Connection_String": '''var connStr = "Server=myServerAddress;Database=myDataBase;User Id=myUsername;Password=ThisIsAVeryHighEntropyPassword!@#123;";''',
    
    "6_Go_Hardcoded_RSA_Key": '''
    privateKey := "-----BEGIN RSA PRIVATE KEY-----\nMIIEpQIBAAKCAQEA..."
    const Secret = "xK9mN2pQ7rT4vW1yA6bD3fH8jL5nP0sU"
    ''',

    "7_False_Positives_Test": '''
    // These should NOT be flagged despite being long
    const uuid = "550e8400-e29b-41d4-a716-446655440000";
    const date = "2024-04-29T10:15:30Z";
    const myUrl = "https://my-bucket.s3.amazonaws.com/very/long/path/with/lots/of/slashes/and-data.json";
    const paragraph = "This is just a very long sentence that contains a lot of english words and should have low entropy because english text is highly predictable.";
    const hexColor = "#FFAA00BB";
    const version = "1.0.4.5.66.777.888";
    '''
}

print("Running Aggressive Entropy Scanner Tests...\n" + "="*60)

for name, code in test_cases.items():
    print(f"\n[TEST] {name}")
    print("-" * 60)
    results = scan_with_entropy(code)
    
    if not results:
        print("  [OK] No secrets detected.")
    else:
        for r in results:
            # Reconstruct the redacted value output
            print(f"  [!] [{r.severity.upper()}] entropy={r.entropy}")
            print(f"     Match:  {r.value}")
            print(f"     Reason: {r.reason}")
