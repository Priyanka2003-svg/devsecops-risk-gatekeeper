"""
sample_code/insecure.py
A deliberately insecure Python snippet used to demo HIGH risk detection.
"""

import pickle
import os
import sqlite3
import hashlib
import random

# ❌ Hard-coded credentials (secret_findings hit)
password = "SuperSecret123!"
api_key  = "sk-prod-ABCDEF1234567890abcdef"
db_pass  = "admin_db_password_2024"

# ❌ Unsafe deserialization (vulnerability hit)
def load_user_data(raw_bytes):
    return pickle.loads(raw_bytes)

# ❌ OS command injection (vulnerability hit)
def run_cleanup(path):
    os.system(f"rm -rf {path}")

# ❌ Raw SQL concatenation → SQL injection (vulnerability hit)
def get_user(conn, username):
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE name = '" + username + "'")
    return cursor.fetchall()

# ❌ Weak hash for passwords
def hash_password(pwd):
    return hashlib.md5(pwd.encode()).hexdigest()

# ❌ Unsafe eval on user input
def calculate(expr):
    return eval(expr)

# ❌ Weak random for token generation
def generate_token():
    return str(random.random())

# ❌ Complex branching (raises cyclomatic complexity)
def complex_auth(user, role, token, ip, time_of_day):
    if user:
        if role == "admin":
            if token:
                if ip.startswith("10."):
                    if time_of_day < 18:
                        return True
                    else:
                        if token.startswith("SUPER"):
                            return True
                        else:
                            return False
                elif ip.startswith("192.168."):
                    return True
                else:
                    return False
            else:
                return False
        elif role == "manager":
            if token:
                return True
            else:
                return False
        else:
            return False
    else:
        return False
