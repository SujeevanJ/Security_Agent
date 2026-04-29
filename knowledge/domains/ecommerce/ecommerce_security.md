# E-commerce Platform Security Rules

## Payment data must never be stored in plain text

Domain: payments
Standard: PCI-DSS
Severity: critical

Sensitive payment information such as card numbers, CVV, and expiry dates must never be stored in plain text. This can lead to severe financial fraud and legal penalties.

Bad code:
card_number = "4111111111111111"

Correct:
Use tokenization or payment gateways (e.g., Stripe, Razorpay)
Store only masked data if required

---

## Authentication must enforce strong password policies

Domain: authentication
Standard: OWASP A07
Severity: high

Weak passwords increase the risk of account takeover attacks.

Bad code:
if len(password) > 4:
allow_login()

Correct:

* Minimum 8–12 characters
* Include uppercase, lowercase, numbers, symbols
* Use hashing (bcrypt/argon2)

---

## Passwords must be hashed securely

Domain: authentication
Standard: OWASP A02
Severity: critical

Storing passwords in plain text exposes all users if the database is compromised.

Bad code:
password = "user123"

Correct:
hashed_password = bcrypt.hashpw(password.encode(), bcrypt.gensalt())

---

## APIs must implement authentication and authorization

Domain: api
Standard: OWASP API Top 10 (API2)
Severity: critical

Unprotected APIs allow attackers to access or manipulate user data.

Bad code:
@app.route('/orders')
def get_orders():
return all_orders

Correct:

* Use JWT/OAuth tokens
* Validate user roles before access

---

## Input validation must be enforced

Domain: input-validation
Standard: OWASP A03
Severity: critical

Improper input validation leads to SQL Injection, XSS, and command injection.

Bad code:
query = "SELECT * FROM products WHERE id=" + product_id

Correct:
cursor.execute("SELECT * FROM products WHERE id=%s", [product_id])

---

## HTTPS must be enforced for all transactions

Domain: network
Standard: OWASP A05
Severity: critical

Unencrypted traffic can be intercepted (MITM attacks), exposing user credentials and payment data.

Correct:

* Use HTTPS with TLS 1.2+
* Redirect all HTTP traffic to HTTPS

---

## Session management must be secure

Domain: session
Standard: OWASP A07
Severity: high

Improper session handling can allow session hijacking.

Bad code:
session_id = user_id

Correct:

* Use secure, random session IDs
* Set cookies with HttpOnly, Secure flags
* Implement session expiration

---

## Admin access must be restricted and monitored

Domain: authorization
Standard: OWASP A01
Severity: critical

Admin panels are high-value targets for attackers.

Correct:

* IP whitelisting or VPN access
* Multi-factor authentication (MFA)
* Audit logging of all admin actions

---

## Rate limiting must be implemented

Domain: api
Standard: OWASP API Top 10 (API4)
Severity: high

Prevents brute-force attacks and API abuse.

Correct:

* Limit login attempts
* Use CAPTCHA after failed attempts
* Apply API throttling

---

## File uploads must be validated

Domain: file-handling
Standard: OWASP A03
Severity: high

Malicious file uploads can lead to remote code execution.

Bad code:
save(file)

Correct:

* Validate file type and size
* Store outside web root
* Rename files securely

---

## Logging and monitoring must be enabled

Domain: monitoring
Standard: OWASP A09
Severity: high

Lack of logging delays detection of breaches.

Correct:

* Log login attempts, transactions, errors
* Use centralized logging system
* Set up alerts for suspicious activity

---

## Third-party integrations must be secured

Domain: integration
Standard: OWASP A06
Severity: high

External services (payment, shipping) can introduce vulnerabilities.

Correct:

* Validate API responses
* Use secure API keys (env variables)
* Rotate keys periodically

---

## Data privacy and compliance must be maintained

Domain: compliance
Standard: GDPR / PCI-DSS
Severity: critical

User data must be handled responsibly and legally.

Correct:

* Encrypt sensitive data at rest
* Provide data deletion options
* Limit data collection to necessary fields

---
