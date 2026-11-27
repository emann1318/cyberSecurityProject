import getpass
import hashlib
import hmac
import json
import os
import time

import pyotp

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "users_v2.json")
LOG = os.path.join(BASE, "audit_v2.log")
MAX_FAILS, LOCK_SECONDS = 5, 60
SCRYPT = dict(n=2**14, r=8, p=1, dklen=32)

PERMISSIONS = {
    "customer": {"view_own_balance", "transfer", "view_own_history"},
    "admin": {"view_all_accounts", "view_audit_log"},
}


# ---------- password hashing ----------
def hash_password(pw: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, **SCRYPT)
    return f"{salt.hex()}${dk.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    salt_hex, dk_hex = stored.split("$")
    cand = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt_hex), **SCRYPT)
    return hmac.compare_digest(cand.hex(), dk_hex)


def policy_ok(pw: str) -> bool:
    return (len(pw) >= 12 and any(c.isupper() for c in pw)
            and any(c.islower() for c in pw) and any(c.isdigit() for c in pw))


_DUMMY = hash_password("dummy-for-constant-timing")


# ---------- TOTP 2FA (pyotp, same approach as Assignment 2) ----------
def new_secret() -> str:
    return pyotp.random_base32()


def totp(secret: str) -> str:
    """Current OTP. Testing/demo convenience only - a real system never shows this."""
    return pyotp.TOTP(secret).now()


def verify_totp(secret: str, code: str) -> bool:
    return pyotp.TOTP(secret).verify(code, valid_window=1)  # +/-1 step clock drift


# ---------- storage / logging ----------
def load() -> dict:
    with open(DB) as f:
        return json.load(f)


def save(db: dict) -> None:
    with open(DB, "w") as f:
        json.dump(db, f, indent=2)


def log(event: str) -> None:
    with open(LOG, "a") as f:
        f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {event}\n")


def seed(quiet: bool = False) -> dict:
    users = {
        "alice": ("Alice#Secure2026!", "customer", 10000),
        "bob": ("Bob#Secure2026!x", "customer", 5000),
        "admin": ("Admin#Secure2026!", "admin", 0),
    }
    db, secrets = {}, {}
    for u, (pw, role, bal) in users.items():
        secrets[u] = new_secret()
        db[u] = {"pw": hash_password(pw), "totp_secret": secrets[u], "role": role,
                 "balance": bal, "history": [], "fails": 0, "locked_until": 0}
    save(db)
    if os.path.exists(LOG):
        os.remove(LOG)
    if not quiet:
        print("Seeded synthetic users. TOTP secrets (add to an authenticator app):")
        for u, s in secrets.items():
            print(f"  {u}: {s}")
    return secrets


# ---------- authentication ----------
def authenticate(username: str, password: str, otp: str) -> tuple[bool, str]:
    db = load()
    rec = db.get(username)
    if rec is None:
        verify_password(password, _DUMMY)          # equalise timing
        log(f"LOGIN_FAIL unknown_user={username}")
        return False, "Invalid credentials"
    if rec["locked_until"] > time.time():
        log(f"LOGIN_BLOCKED {username} (locked)")
        return False, "Account temporarily locked"
    pw_ok = verify_password(password, rec["pw"])
    otp_ok = verify_totp(rec["totp_secret"], otp)
    if pw_ok and otp_ok:
        rec["fails"] = 0
        save(db)
        log(f"LOGIN_OK {username}")
        return True, "OK"
    rec["fails"] += 1
    if rec["fails"] >= MAX_FAILS:
        rec["locked_until"] = time.time() + LOCK_SECONDS
        rec["fails"] = 0
        log(f"LOCKOUT {username}")
    save(db)
    log(f"LOGIN_FAIL {username}")
    return False, "Invalid credentials"              # never reveal which factor failed


# ---------- RBAC ----------
def require(db: dict, user: str, action: str) -> None:
    if action not in PERMISSIONS.get(db[user]["role"], set()):
        log(f"DENIED {user} -> {action}")
        raise PermissionError(f"{user} is not allowed to {action}")


def get_balance(user: str) -> int:
    db = load()
    require(db, user, "view_own_balance")
    return db[user]["balance"]


def get_history(user: str) -> list:
    db = load()
    require(db, user, "view_own_history")
    return db[user]["history"]


def transfer(sender: str, to: str, amount: int) -> str:
    db = load()
    require(db, sender, "transfer")
    if to not in db or to == sender or db[to]["role"] != "customer":
        return "Invalid recipient"
    if not isinstance(amount, int) or amount <= 0:
        log(f"INVALID_AMOUNT {sender} {amount}")
        return "Amount must be a positive whole number"
    if db[sender]["balance"] < amount:
        return "Insufficient funds"
    db[sender]["balance"] -= amount
    db[to]["balance"] += amount
    db[sender]["history"].append(f"sent {amount} to {to}")
    db[to]["history"].append(f"received {amount} from {sender}")
    save(db)
    log(f"TRANSFER {sender}->{to} {amount}")
    return "Transfer complete"


def admin_list_all(user: str) -> dict:
    db = load()
    require(db, user, "view_all_accounts")
    return {u: r["balance"] for u, r in db.items()}


def view_audit_log(user: str) -> str:
    require(load(), user, "view_audit_log")
    with open(LOG) as f:
        return f.read()


# ---------- CLI ----------
def main() -> None:
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "seed":
        seed()
        return
    if len(sys.argv) > 2 and sys.argv[1] == "otp":   # demo helper only
        print(totp(load()[sys.argv[2]]["totp_secret"]))
        return
    if not os.path.exists(DB):
        seed()
    user = input("Username: ")
    pw = getpass.getpass("Password: ")
    ok, msg = authenticate(user, pw, input("6-digit OTP: "))
    if not ok:
        print(msg)
        return
    role = load()[user]["role"]
    print(f"Logged in as {user} ({role})")
    while True:
        cmd = input("\n[balance | transfer | history | accounts | log | quit] > ").strip()
        try:
            if cmd == "balance":
                print(get_balance(user))
            elif cmd == "transfer":
                print(transfer(user, input("To: "), int(input("Amount: "))))
            elif cmd == "history":
                print("\n".join(get_history(user)) or "(none)")
            elif cmd == "accounts":
                print(admin_list_all(user))
            elif cmd == "log":
                print(view_audit_log(user))
            elif cmd == "quit":
                break
        except PermissionError as e:
            print("Denied:", e)
        except ValueError:
            print("Invalid input")


if __name__ == "__main__":
    main()
