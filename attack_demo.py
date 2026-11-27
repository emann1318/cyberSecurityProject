import hashlib
import os
import sys
import time

import wallet_v1 as v1
import wallet_v2 as v2

WORDS = ["123456", "password", "password123", "qwerty", "letmein", "admin",
         "admin123", "welcome", "iloveyou", "monkey", "dragon", "abc123",
         "football", "111111", "master", "login", "pakistan", "karachi123"]
if len(sys.argv) > 1 and os.path.exists(sys.argv[1]):
    with open(sys.argv[1], errors="ignore") as f:
        WORDS = [w.strip() for w in f if w.strip()]


def banner(t):
    print("\n" + "=" * 64 + f"\n{t}\n" + "=" * 64)


v1.seed()
secrets = v2.seed(quiet=True)

# 1. Offline lookup-table attack (attacker has a leaked DB) ------------------
banner("1. OFFLINE LOOKUP-TABLE ATTACK (leaked database)")
table = {hashlib.sha256(w.encode()).hexdigest(): w for w in WORDS}
db1 = v1.load()
print("v1 stored hashes:")
for u, r in db1.items():
    print(f"  {u:6} {r['pw'][:24]}...  ->  cracked: {table.get(r['pw'], 'no')}")
print(f"  alice and bob share a hash: {db1['alice']['pw'] == db1['bob']['pw']}")

db2 = v2.load()
print("\nv2 stored hashes (same lookup table):")
for u, r in db2.items():
    print(f"  {u:6} {r['pw'][:24]}...  ->  cracked: {table.get(r['pw'], 'no')}")
a, b = v2.hash_password("password123"), v2.hash_password("password123")
print(f"  same password hashed twice gives different output: {a != b}")

# 2. Cost per guess -----------------------------------------------------------
banner("2. COST PER GUESS (why scrypt slows offline cracking)")
n = 20000
t0 = time.perf_counter()
for i in range(n):
    hashlib.sha256(str(i).encode()).hexdigest()
sha_rate = n / (time.perf_counter() - t0)
m = 20
t0 = time.perf_counter()
for i in range(m):
    v2.hash_password(str(i))
sc_rate = m / (time.perf_counter() - t0)
print(f"  SHA-256 : {sha_rate:>12,.0f} guesses/sec")
print(f"  scrypt  : {sc_rate:>12,.1f} guesses/sec  (~{sha_rate / sc_rate:,.0f}x slower)")

# 3. Online brute force -------------------------------------------------------
banner("3. ONLINE BRUTE-FORCE LOGIN")
tries = 0
for w in WORDS:
    tries += 1
    if v1.login("admin", w):
        print(f"v1: admin password found after {tries} attempts: '{w}' (no lockout, no 2FA)")
        break
else:
    print("v1: wordlist exhausted (try a bigger list)")

ok, msg = v2.authenticate("bob", "Bob#Secure2026!x", "000000")
print(f"v2: CORRECT password but no valid OTP -> {ok}, '{msg}'")
tries = 0
for w in WORDS:
    tries += 1
    ok, msg = v2.authenticate("alice", w, "000000")
    if ok or "locked" in msg.lower():
        break
print(f"v2: alice -> '{msg}' after {tries} attempts (limit {v2.MAX_FAILS}, "
      f"lock {v2.LOCK_SECONDS}s)")

# 4. Broken access control ----------------------------------------------------
banner("4. ACCESS CONTROL (customer calls an admin function)")
print("v1 alice ->", v1.admin_list_all("alice"))
try:
    v2.admin_list_all("alice")
except PermissionError as e:
    print("v2 alice -> DENIED:", e)

# 5. Negative-amount transfer --------------------------------------------------
banner("5. INPUT VALIDATION (negative transfer)")
print("v1:", v1.transfer("alice", "bob", -500),
      "| alice balance now", v1.load()["alice"]["balance"], "(she gained money)")
print("v2:", v2.transfer("alice", "bob", -500))

print("\nValid v2 OTP shown for reference:", v2.totp(secrets["alice"]))
print("Done. See audit_v2.log for the defender's view of the attack.")
