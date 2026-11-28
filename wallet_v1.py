
import hashlib
import json
import os

# Database file
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "users_v1.json")


# ---------- Password Hashing ----------

def hash_password(pw: str) -> str:
    # Vulnerability: SHA-256 is used without a salt
    return hashlib.sha256(pw.encode()).hexdigest()


# ---------- Database Operations ----------

def load() -> dict:
    with open(DB, "r") as f:
        return json.load(f)


def save(db: dict) -> None:
    with open(DB, "w") as f:
        json.dump(db, f, indent=2)


def seed() -> None:
    """Create synthetic demo users."""

    users = {
        "alice": ("password123", "customer", 10000),
        "bob": ("password123", "customer", 5000),
        "admin": ("admin123", "admin", 0),
    }

    save({
        username: {
            "pw": hash_password(password),
            "role": role,
            "balance": balance,
            "history": []
        }
        for username, (password, role, balance) in users.items()
    })

    print("\nDemo accounts created successfully.")


# ---------- Authentication ----------

def login(username: str, password: str) -> bool:
    db = load()

    return (
        username in db
        and db[username]["pw"] == hash_password(password)
    )


# ---------- Wallet Operations ----------

def transfer(sender: str, to: str, amount: int) -> str:
    db = load()

    if to not in db:
        return "Unknown recipient"

    # Vulnerability: No amount validation or balance verification
    db[sender]["balance"] -= amount
    db[to]["balance"] += amount

    db[sender]["history"].append(
        f"Sent {amount} to {to}"
    )

    db[to]["history"].append(
        f"Received {amount} from {sender}"
    )

    save(db)

    return "Transfer complete"


def admin_list_all(user: str) -> dict:
    # Vulnerability: No administrator permission check
    return {
        username: record["balance"]
        for username, record in load().items()
    }


# ---------- User Interface ----------

def display_menu() -> None:
    print("\n========== FINTECH WALLET ==========")
    print("1. Check Balance")
    print("2. Transfer Money")
    print("3. Transaction History")
    print("4. View All Accounts (Admin)")
    print("5. Logout")
    print("====================================")


def main() -> None:

    # Create database if it does not exist
    if not os.path.exists(DB):
        seed()

    print("\n====================================")
    print("       FINTECH WALLET SYSTEM")
    print("====================================")

    # Login
    user = input("Enter Username: ").strip()
    password = input("Enter Password: ")

    if not login(user, password):
        print("\n[LOGIN FAILED] Invalid username or password.")
        return

    print(f"\n[LOGIN SUCCESSFUL] Welcome, {user}!")

    # Main menu
    while True:

        display_menu()

        choice = input("Select an option (1-5): ").strip()

        db = load()

        if choice == "1":

            # Check balance
            print("\n========== ACCOUNT BALANCE ==========")
            print(f"Username: {user}")
            print(f"Available Balance: PKR {db[user]['balance']:,}")
            print("====================================")

        elif choice == "2":

            # Transfer money
            print("\n========== MONEY TRANSFER ==========")

            recipient = input("Enter recipient username: ").strip()

            try:
                amount = int(input("Enter transfer amount: PKR "))

                result = transfer(user, recipient, amount)
                print(f"\n{result}")

            except ValueError:
                print("\nInvalid amount. Please enter a whole number.")

        elif choice == "3":

            # View transaction history
            print("\n========== TRANSACTION HISTORY ==========")

            history = db[user]["history"]

            if history:
                for index, transaction in enumerate(history, start=1):
                    print(f"{index}. {transaction}")
            else:
                print("No transactions found.")

            print("=========================================")

        elif choice == "4":

            # Vulnerability: Any logged-in user can view all accounts
            print("\n========== ALL ACCOUNT BALANCES ==========")

            accounts = admin_list_all(user)

            for username, balance in accounts.items():
                print(f"{username}: PKR {balance:,}")

            print("==========================================")

        elif choice == "5":

            print("\nThank you for using the FinTech Wallet.")
            print("Logging out...")
            break

        else:
            print("\nInvalid option. Please select a number from 1 to 5.")


if __name__ == "__main__":
    main()
