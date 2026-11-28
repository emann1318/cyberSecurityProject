
import hashlib
import os
import sys
import time

import wallet_v1 as v1
import wallet_v2 as v2


# ---------- Test Wordlist ----------

WORDS = [
    "123456", "password", "password123", "qwerty",
    "letmein", "admin", "admin123", "welcome",
    "iloveyou", "monkey", "dragon", "abc123",
    "football", "111111", "master", "login",
    "pakistan", "karachi123"
]

if len(sys.argv) > 1 and os.path.exists(sys.argv[1]):
    with open(sys.argv[1], errors="ignore") as f:
        WORDS = [w.strip() for w in f if w.strip()]


# ---------- Display Helper ----------

def banner(title):
    print("\n" + "=" * 64)
    print(title)
    print("=" * 64)


# ---------- Reset Synthetic Accounts ----------

print("\nPreparing synthetic test accounts...")

v1.seed()
secrets = v2.seed(quiet=True)

print("Version 1 and Version 2 databases reset successfully.")


# ---------- 1. Offline Lookup-Table Attack ----------

banner("1. OFFLINE LOOKUP-TABLE ATTACK (LEAKED DATABASE)")

table = {
    hashlib.sha256(word.encode()).hexdigest(): word
    for word in WORDS
}

db1 = v1.load()

print("\nVersion 1 stored password hashes:")

for username, record in db1.items():
    result = table.get(record["pw"], "Not cracked")

    print(
        f"{username:6} {record['pw'][:24]}... "
        f"-> {result}"
    )

print(
    "\nAlice and Bob share the same hash:",
    db1["alice"]["pw"] == db1["bob"]["pw"]
)


db2 = v2.load()

print("\nVersion 2 stored password hashes:")

for username, record in db2.items():
    print(
        f"{username:6} {record['pw'][:24]}... "
        "-> Not matched by SHA-256 lookup table"
    )

# Demonstrate random salts
hash1 = v2.hash_password("password123")
hash2 = v2.hash_password("password123")

print(
    "\nSame password produces different salted hashes:",
    hash1 != hash2
)


# ---------- 2. Cost Per Guess ----------

banner("2. COST PER GUESS (SHA-256 VS SCRYPT)")

n = 20000

start = time.perf_counter()

for i in range(n):
    hashlib.sha256(str(i).encode()).hexdigest()

sha_time = time.perf_counter() - start
sha_rate = n / sha_time


m = 20

start = time.perf_counter()

for i in range(m):
    v2.hash_password(str(i))

scrypt_time = time.perf_counter() - start
scrypt_rate = m / scrypt_time

print(f"\nSHA-256: {sha_rate:,.0f} guesses/second")
print(f"scrypt : {scrypt_rate:,.1f} guesses/second")

print(
    f"Approximate slowdown: "
    f"{sha_rate / scrypt_rate:,.0f}x"
)


# ---------- 3. Online Brute-Force Login ----------

banner("3. ONLINE BRUTE-FORCE LOGIN")

print("\nTesting Version 1:")

tries = 0

for word in WORDS:

    tries += 1

    if v1.login("admin", word):

        print(
            f"Version 1: Admin password found "
            f"after {tries} attempts: '{word}'"
        )

        break

else:

    print("Version 1: Wordlist exhausted.")


print("\nTesting Version 2:")

# Correct password but deliberately incorrect OTP
session, message = v2.authenticate(
    "bob",
    "Bob#Secure2026!x",
    "000000"
)

print(
    "Correct password but invalid OTP:",
    message
)

# Authenticate Bob correctly for the later security tests.
# The OTP is generated locally from the synthetic test secret.
bob_otp = v2.totp(secrets["bob"])

bob_session, message = v2.authenticate(
    "bob",
    "Bob#Secure2026!x",
    bob_otp
)

if bob_session is None:
    raise RuntimeError(
        "Could not authenticate Bob for the remaining tests: "
        + message
    )

print("Bob successfully authenticated with password and OTP.")


# Attempt repeated incorrect passwords against Alice.
tries = 0

for word in WORDS:

    tries += 1

    session, message = v2.authenticate(
        "alice",
        word,
        "000000"
    )

    if session is not None or "locked" in message.lower():
        break

print(
    f"Version 2: Alice -> '{message}' "
    f"after {tries} attempts."
)

print(
    f"Lockout policy: {v2.MAX_FAILS} failed attempts, "
    f"{v2.LOCK_SECONDS}-second lockout."
)


# ---------- 4. Broken Access Control ----------

banner("4. ACCESS CONTROL (CUSTOMER CALLS ADMIN FUNCTION)")

print("\nVersion 1:")

print(
    "Alice accessing all account balances:",
    v1.admin_list_all("alice")
)

print("\nVersion 2:")

try:

    # Bob is a real authenticated customer session.
    v2.admin_list_all(bob_session)

    print("Unexpected result: access was granted.")

except PermissionError as error:

    print("Customer access denied:", error)


# ---------- 5. Negative-Amount Transfer ----------

banner("5. INPUT VALIDATION (NEGATIVE TRANSFER)")

print("\nVersion 1:")

alice_before = v1.load()["alice"]["balance"]
bob_before = v1.load()["bob"]["balance"]

print("Alice balance before:", alice_before)
print("Bob balance before:", bob_before)

result = v1.transfer("alice", "bob", -500)

print("Transfer result:", result)

alice_after = v1.load()["alice"]["balance"]
bob_after = v1.load()["bob"]["balance"]

print("Alice balance after:", alice_after)
print("Bob balance after:", bob_after)


print("\nVersion 2:")

bob_before = v2.load()["bob"]["balance"]
alice_before = v2.load()["alice"]["balance"]

print("Bob balance before:", bob_before)
print("Alice balance before:", alice_before)

# Attempt a negative transfer using a valid customer session.
result = v2.transfer(
    bob_session,
    "alice",
    -500
)

print("Transfer result:", result)

bob_after = v2.load()["bob"]["balance"]
alice_after = v2.load()["alice"]["balance"]

print("Bob balance after:", bob_after)
print("Alice balance after:", alice_after)


# ---------- Finish ----------

banner("ATTACK DEMONSTRATION COMPLETED")

print("Version 1: Vulnerabilities demonstrated.")
print("Version 2: Security controls tested.")

v2.logout(bob_session)

print("\nReview audit_v2.log for recorded security events.")
print("All tests used synthetic accounts and local application files.")
