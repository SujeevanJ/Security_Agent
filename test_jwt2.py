from scanner.entropy import is_safe_value, SAFE_PATTERNS, SAFE_VALUE_INDICATORS
import re

value = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJuYW1lIjoiSm9obiBEb2UiLCJpYXQiOjE1MTYyMzkwMjJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
value_lower = value.lower()

print("Testing patterns...")
for pattern in SAFE_PATTERNS:
    if re.match(pattern, value, re.IGNORECASE):
        print("Matched pattern:", pattern)

print("Testing indicators...")
for indicator in SAFE_VALUE_INDICATORS:
    if indicator in value_lower:
        print("Matched indicator:", indicator)

word_chars = sum(1 for c in value if c.isalpha())
print("Alpha ratio:", word_chars / len(value))
