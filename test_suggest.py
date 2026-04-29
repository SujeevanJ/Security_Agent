import requests
res = requests.post("http://localhost:8765/suggest", json={"code": "print('hello')", "filename": "test.py", "issue": {"issue_type": "test", "severity": "high"}, "mode": "senior"})
print(res.status_code)
print(res.json())
