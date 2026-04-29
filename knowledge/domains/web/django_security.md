# Web Framework Security Rules

## Django SECRET_KEY must never be hardcoded
Domain: web
Standard: OWASP A02
Severity: critical

The Django SECRET_KEY signs sessions and CSRF tokens. Exposing it
allows attackers to forge sessions and bypass CSRF protection.

Bad code:
SECRET_KEY = "django-insecure-abc123xyz"

Correct:
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY")

## SQL queries must use ORM or parameterized queries
Domain: web
Standard: OWASP A03
Severity: critical

Never use string concatenation to build SQL queries.

Bad code:
query = "SELECT * FROM users WHERE name = '" + username + "'"

Correct:
User.objects.filter(name=username)
cursor.execute("SELECT * FROM users WHERE name = %s", [username])

## Debug mode must be False in production
Domain: web
Standard: OWASP A05
Severity: high

DEBUG = True exposes full stack traces and environment variables
to anyone who triggers an error. Always use environment variable.

Correct:
DEBUG = os.environ.get("DEBUG", "False") == "True"