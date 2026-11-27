import hashlib
import json
import os

DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "users_v1.json")


def hash_password(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()  # no salt, fast hash


def load() -> dict:
    with open(DB) as f:
        return json.load(f)


def save(db: dict) -> None:
    with open(DB, "w") as f:
        json.dump(db, f, indent=2)


def seed() -> None:
    """Create synthetic users. alice and bob deliberately share a password."""
    users = {
        "alice": ("password123", "customer", 10000),
        "bob": ("password123", "customer", 5000),
        "admin": ("admin123", "admin", 0),
    }
    save({u: {"pw": hash_password(p), "role": r, "balance": b, "history": []}
          for u, (p, r, b) in users.items()})


def login(username: str, password: str) -> bool:
    db = load()
    return username in db and db[username]["pw"] == hash_password(password)


def transfer(sender: str, to: str, amount: int) -> str:
    db = load()
    if to not in db:
        return "Unknown recipient"
    db[sender]["balance"] -= amount          # no validation at all
    db[to]["balance"] += amount
    db[sender]["history"].append(f"sent {amount} to {to}")
    db[to]["history"].append(f"received {amount} from {sender}")
    save(db)
    return "Transfer complete"


def admin_list_all(user: str) -> dict:
    # BUG: never checks that `user` is an admin
    return {u: r["balance"] for u, r in load().items()}


def main() -> None:
    if not os.path.exists(DB):
        seed()
    user = input("Username: ")
    if not login(user, input("Password: ")):
        print("Login failed")
        return
    while True:
        cmd = input("\n[balance | transfer | history | admin | quit] > ").strip()
        db = load()
        if cmd == "balance":
            print(db[user]["balance"])
        elif cmd == "transfer":
            print(transfer(user, input("To: "), int(input("Amount: "))))
        elif cmd == "history":
            print("\n".join(db[user]["history"]) or "(none)")
        elif cmd == "admin":
            print(admin_list_all(user))
        elif cmd == "quit":
            break


if __name__ == "__main__":
    main()
