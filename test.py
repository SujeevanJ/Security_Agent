import re

line = "      - DB_PASS=j9#kL2!pQx8$vM5*nB3@rC7&hW4%tY1"
pattern = r"""[=:]\s*([^'"\s][^\s]*)"""
print(re.findall(pattern, line))

line2 = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
print(re.findall(pattern, line2))

line3 = "password: mysecretpassword123!"
print(re.findall(pattern, line3))