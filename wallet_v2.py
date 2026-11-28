
import getpass
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
from dataclasses import dataclass

import pyotp


# ---------- Configuration ----------

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "users_v2.json")
LOG = os.path.join(BASE, "audit_v2.log")

MAX_FAILS = 5
LOCK_SECONDS = 60

SCRYPT = {
    "n": 2**14,
    "r": 8,
    "p": 1,
    "dklen": 32
}

PERMISSIONS = {
    "customer": {
        "view_own_balance",
        "transfer",
        "view_own_history"
    },
    "admin": {
        "view_all_accounts",
        "view_audit_log"
    }
}

_ACTIVE_SESSIONS = {}


@dataclass(frozen=True)
class Session:
    username: str
    token: str


# ---------- Password Hashing ----------

def hash_password(password: str, salt: bytes | None = None) -> str:

    if salt is None:
        salt = os.urandom(16)

    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        **SCRYPT
    )

    return f"{salt.hex()}${derived.hex()}"


def verify_password(password: str, stored: str) -> bool:

    try:
        salt_hex, key_hex = stored.split("$", 1)

        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(key_hex)

        candidate = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            **SCRYPT
        )

        return hmac.compare_digest(candidate, expected)

    except (ValueError, TypeError):
        return False


def policy_ok(password: str) -> bool:

    return (
        len(password) >= 12
        and any(char.isupper() for char in password)
        and any(char.islower() for char in password)
        and any(char.isdigit() for char in password)
    )


_DUMMY_HASH = hash_password("dummy-password-for-timing")


# ---------- Two-Factor Authentication ----------

def new_secret() -> str:
    return pyotp.random_base32()


def totp(secret: str) -> str:
    """Local testing helper only."""
    return pyotp.TOTP(secret).now()


def verify_totp(secret: str, code: str) -> bool:
    return pyotp.TOTP(secret).verify(code, valid_window=1)


# ---------- Database and Audit Logging ----------

def load() -> dict:

    with open(DB, "r", encoding="utf-8") as file:
        return json.load(file)


def save(db: dict) -> None:

    with open(DB, "w", encoding="utf-8") as file:
        json.dump(db, file, indent=2)


def log(event: str) -> None:

    safe_event = str(event).replace("\r", " ").replace("\n", " ")

    with open(LOG, "a", encoding="utf-8") as file:
        file.write(
            f"{time.strftime('%Y-%m-%d %H:%M:%S')} {safe_event}\n"
        )


# ---------- Demo Account Creation ----------

def seed(quiet: bool = False) -> dict:
    """Reset synthetic accounts and create new TOTP secrets."""

    users = {
        "alice": ("Alice#Secure2026!", "customer", 10000),
        "bob": ("Bob#Secure2026!x", "customer", 5000),
        "admin": ("Admin#Secure2026!", "admin", 0)
    }

    db = {}
    secrets_by_user = {}

    for username, (password, role, balance) in users.items():

        if not policy_ok(password):
            raise ValueError(
                f"Seed password for {username} does not meet policy"
            )

        secret = new_secret()
        secrets_by_user[username] = secret

        db[username] = {
            "pw": hash_password(password),
            "totp_secret": secret,
            "role": role,
            "balance": balance,
            "history": [],
            "fails": 0,
            "locked_until": 0
        }

    save(db)

    _ACTIVE_SESSIONS.clear()

    with open(LOG, "w", encoding="utf-8"):
        pass

    if not quiet:

        print("\nSynthetic accounts created successfully.")

        print(
            "\nFor local demonstration only, "
            "use these secrets to configure an authenticator app:"
        )

        for username, secret in secrets_by_user.items():
            print(f"{username}: {secret}")

    return secrets_by_user


# ---------- Authentication and Sessions ----------

def _safe_username(username: str) -> str:

    return str(username).replace("\r", "").replace("\n", "")[:64]


def authenticate(
    username: str,
    password: str,
    otp: str
) -> tuple[Session | None, str]:

    db = load()
    record = db.get(username)

    safe_user = _safe_username(username)

    if record is None:

        verify_password(password, _DUMMY_HASH)

        log(f"LOGIN_FAIL unknown_user={safe_user}")

        return None, "Invalid credentials"

    if record["locked_until"] > time.time():

        log(f"LOGIN_BLOCKED user={safe_user}")

        return None, "Account temporarily locked"

    password_ok = verify_password(password, record["pw"])
    otp_ok = verify_totp(record["totp_secret"], otp)

    if password_ok and otp_ok:

        record["fails"] = 0
        record["locked_until"] = 0

        save(db)

        token = secrets.token_urlsafe(32)

        session = Session(
            username=username,
            token=token
        )

        _ACTIVE_SESSIONS[token] = username

        log(f"LOGIN_OK user={safe_user}")

        return session, "OK"

    record["fails"] += 1

    log(
        f"LOGIN_FAIL user={safe_user} "
        f"password_ok={password_ok} otp_ok={otp_ok}"
    )

    if record["fails"] >= MAX_FAILS:

        record["locked_until"] = time.time() + LOCK_SECONDS
        record["fails"] = 0

        log(
            f"LOCKOUT user={safe_user} "
            f"duration_seconds={LOCK_SECONDS}"
        )

    save(db)

    return None, "Invalid credentials"


def logout(session: Session) -> None:

    if isinstance(session, Session):

        _ACTIVE_SESSIONS.pop(session.token, None)

        log(f"LOGOUT user={_safe_username(session.username)}")


def require(db: dict, session: Session, action: str) -> str:
    """Validate session and check role permissions."""

    if not isinstance(session, Session):

        log(f"DENIED invalid_session -> {action}")

        raise PermissionError(
            "A valid authenticated session is required"
        )

    registered_user = _ACTIVE_SESSIONS.get(session.token)

    if (
        registered_user != session.username
        or session.username not in db
    ):

        log(f"DENIED invalid_or_expired_session -> {action}")

        raise PermissionError(
            "A valid authenticated session is required"
        )

    role = db[session.username]["role"]

    if action not in PERMISSIONS.get(role, set()):

        log(f"DENIED {session.username} -> {action}")

        raise PermissionError(
            f"{session.username} is not allowed to {action}"
        )

    return session.username


# ---------- Wallet Operations ----------

def get_balance(session: Session) -> int:

    db = load()

    username = require(
        db,
        session,
        "view_own_balance"
    )

    return db[username]["balance"]


def get_history(session: Session) -> list:

    db = load()

    username = require(
        db,
        session,
        "view_own_history"
    )

    return db[username]["history"]


def transfer(
    session: Session,
    recipient: str,
    amount: int
) -> str:

    db = load()

    sender = require(
        db,
        session,
        "transfer"
    )

    # Validate transfer amount
    if (
        isinstance(amount, bool)
        or not isinstance(amount, int)
        or amount <= 0
    ):

        log(
            f"INVALID_AMOUNT user={sender} amount={amount}"
        )

        return "Amount must be a positive whole number"

    # Validate recipient
    if recipient not in db or recipient == sender:
        return "Invalid recipient"

    if db[recipient]["role"] != "customer":
        return "Invalid recipient"

    # Check available balance
    if db[sender]["balance"] < amount:
        return "Insufficient funds"

    # Process transfer
    db[sender]["balance"] -= amount
    db[recipient]["balance"] += amount

    db[sender]["history"].append(
        f"Sent {amount} to {recipient}"
    )

    db[recipient]["history"].append(
        f"Received {amount} from {sender}"
    )

    save(db)

    log(
        f"TRANSFER {sender}->{recipient} amount={amount}"
    )

    return "Transfer complete"


def admin_list_all(session: Session) -> dict:

    db = load()

    require(
        db,
        session,
        "view_all_accounts"
    )

    return {
        username: record["balance"]
        for username, record in db.items()
    }


def view_audit_log(session: Session) -> str:

    db = load()

    require(
        db,
        session,
        "view_audit_log"
    )

    if not os.path.exists(LOG):
        return "(audit log is empty)"

    with open(LOG, "r", encoding="utf-8") as file:
        return file.read()


# ---------- Numbered Menus ----------

def customer_menu(session: Session) -> None:

    while True:

        print("\n========== SECURE FINTECH WALLET ==========")
        print(f"Welcome, {session.username}")
        print("--------------------------------------------")
        print("1. Check Balance")
        print("2. Transfer Money")
        print("3. Transaction History")
        print("4. Logout")
        print("============================================")

        choice = input("Select an option (1-4): ").strip()

        try:

            if choice == "1":

                print("\n========== ACCOUNT BALANCE ==========")

                balance = get_balance(session)

                print(f"Available Balance: PKR {balance:,}")

            elif choice == "2":

                print("\n========== MONEY TRANSFER ==========")

                recipient = input(
                    "Enter recipient username: "
                ).strip()

                try:
                    amount = int(
                        input("Enter transfer amount (PKR): ").strip()
                    )

                except ValueError:
                    print("\nInvalid amount. Enter a whole number.")
                    continue

                result = transfer(session, recipient, amount)

                print(f"\n{result}")

            elif choice == "3":

                print("\n========== TRANSACTION HISTORY ==========")

                history = get_history(session)

                if history:
                    for index, transaction in enumerate(
                        history, start=1
                    ):
                        print(f"{index}. {transaction}")

                else:
                    print("No transactions found.")

            elif choice == "4":

                print("\nLogging out...")
                break

            else:

                print("\nInvalid option. Please select 1-4.")

        except PermissionError as error:

            print("\nAccess Denied:", error)


def admin_menu(session: Session) -> None:

    while True:

        print("\n========== ADMIN CONTROL PANEL ==========")
        print(f"Welcome, Administrator: {session.username}")
        print("-----------------------------------------")
        print("1. View All Accounts")
        print("2. View Audit Log")
        print("3. Logout")
        print("=========================================")

        choice = input("Select an option (1-3): ").strip()

        try:

            if choice == "1":

                print("\n========== ALL ACCOUNT BALANCES ==========")

                accounts = admin_list_all(session)

                for username, balance in accounts.items():

                    print(
                        f"{username}: PKR {balance:,}"
                    )

            elif choice == "2":

                print("\n========== SECURITY AUDIT LOG ==========")

                audit = view_audit_log(session)

                print(audit)

                print("=========================================")

            elif choice == "3":

                print("\nLogging out...")
                break

            else:

                print("\nInvalid option. Please select 1-3.")

        except PermissionError as error:

            print("\nAccess Denied:", error)


# ---------- Main Application ----------

def main() -> None:

    # Reset demo accounts
    if len(sys.argv) > 1 and sys.argv[1] == "seed":

        seed()
        return

    # Local OTP testing helper
    if len(sys.argv) > 2 and sys.argv[1] == "otp":

        username = sys.argv[2]
        record = load().get(username)

        if record is None:
            print("Unknown user")

        else:
            print(totp(record["totp_secret"]))

        return

    # Create database if missing
    if not os.path.exists(DB):

        seed()

    print("\n============================================")
    print("          SECURE FINTECH WALLET")
    print("============================================")

    # Authentication
    username = input("Enter Username: ").strip()

    password = getpass.getpass("Enter Password: ")

    otp = input("Enter 6-digit OTP: ").strip()

    session, message = authenticate(
        username,
        password,
        otp
    )

    if session is None:

        print("\n[ACCESS DENIED]", message)
        return

    # Determine authenticated user's role
    role = load()[session.username]["role"]

    print("\n[LOGIN SUCCESSFUL]")
    print(f"Welcome, {session.username}!")
    print(f"Account Role: {role.upper()}")

    try:

        if role == "customer":

            customer_menu(session)

        elif role == "admin":

            admin_menu(session)

        else:

            print("Unknown account role.")

    finally:

        logout(session)

        print("\nYou have been securely logged out.")


if __name__ == "__main__":
    main()
