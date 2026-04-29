# HIPAA Security Rules for Healthcare Code

## Protected Health Information (PHI) must never be logged
Domain: healthcare
Standard: HIPAA Security Rule 164.312
Severity: critical

Patient names, dates of birth, medical record numbers, diagnosis codes
must never appear in application logs, error messages, or debug output.

Bad code example:
print(f"Processing patient: {patient.name}, DOB: {patient.dob}")
logger.debug(f"Diagnosis: {patient.diagnosis}")

Correct approach:
logger.debug(f"Processing patient ID: {patient.id}")

## All PHI transmission must be encrypted
Domain: healthcare
Standard: HIPAA 164.312(e)(1)
Severity: critical

Any network transmission containing patient data must use TLS 1.2 minimum.
Never transmit PHI over unencrypted HTTP endpoints.

## Access control for patient records
Domain: healthcare
Standard: HIPAA 164.312(a)(1)
Severity: high

Every access to patient records must verify the requesting user has 
explicit permission. Implement role-based access control (RBAC).