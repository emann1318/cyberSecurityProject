# Secure Mini FinTech App: Toy Wallet (CY4053, Track B)

A small educational command-line wallet simulator built for the *Cybersecurity for FinTech*. It ships in two versions, an **unhardened** one (v1) and a **hardened** one (v2), plus an attack script that shows v1 falling to common attacks and v2 resisting them.

> **For learning only.** All accounts, balances and passwords are synthetic. Everything runs on your own machine and must never be pointed at a real or third-party system.

## Project structure

| File | Purpose |
|---|---|
| `wallet_v1.py` | Wallet app, **unhardened** (deliberately vulnerable attack target) |
| `wallet_v2.py` | Wallet app, **hardened** |
| `attack_demo.py` | Attacks v1, then repeats the attacks on v2 and prints a comparison |

## Security controls

- **Salted password hashing:** scrypt with a random 16-byte salt per user (v1 uses unsalted SHA-256)
- **Two-factor authentication:** TOTP with `pyotp` (`random_base32()`, `TOTP.verify()`)
- **Role-based access control:** `customer` and `admin` roles with enforced permissions on every action
- **Brute-force defence:** account lockout after 5 failures, generic error messages
- **Input validation:** positive whole-number transfers, balance and recipient checks
- **Audit log:** logins, lockouts, denied actions and transfers (`audit_v2.log`)

## Requirements

- Python 3.10+
- `pip install pyotp`

## How to run

```bash
python attack_demo.py            # full before/after attack demo (resets both DBs each run)
python wallet_v1.py              # unhardened app: alice/password123, admin/admin123
python wallet_v2.py seed         # hardened app: create users and print TOTP secrets
python wallet_v2.py otp alice    # demo helper: print alice's current OTP
python wallet_v2.py              # hardened app: log in with password + 6-digit OTP
```

Hardened (v2) demo accounts:

| User | Password | Role |
|---|---|---|
| `alice` | `Alice#Secure2026!` | customer |
| `bob` | `Bob#Secure2026!x` | customer |
| `admin` | `Admin#Secure2026!` | admin |

You can add a TOTP secret to Google or Microsoft Authenticator, or use the `otp` helper above. Printing the OTP is a classroom testing convenience only; a real system must never do this.

## Attacks demonstrated

| Attack | v1 (unhardened) | v2 (hardened) |
|---|---|---|
| Offline lookup-table attack on leaked hashes | Passwords cracked instantly; shared passwords visible | No match: salted scrypt |
| Cost per guess | Millions of guesses/sec (SHA-256) | Tens of guesses/sec (scrypt) |
| Online brute-force login | Admin password found in 7 attempts | Account locked after 5 failures; OTP also required |
| Broken access control | Customer can call admin functions | Denied by the RBAC check |
| Negative-amount transfer | Accepted, attacker gains money | Rejected |

## Design choices

| Requirement | v1 | v2 | Why |
|---|---|---|---|
| Password hashing | Unsalted SHA-256 | scrypt + per-user salt | SHA-256 is fast and unsalted hashes enable lookup tables and expose shared passwords. scrypt is slow and memory-hard, and the salt makes identical passwords hash differently. |
| 2FA | None | TOTP (`pyotp`) | A time-based one-time code from an authenticator app, checked after the password, with a one-step clock-drift allowance. |
| RBAC | No role check | `PERMISSIONS` map, checked on every action | Least privilege, enforced in code rather than by hiding menu items. |
| Brute-force defence | Unlimited tries | Lockout after 5 failures for 60 s | Slows online guessing without revealing which factor failed. |
| Auditability | None | `audit_v2.log` | Gives the defender evidence of attacks. |

## Limitations

This is a toy project, not production software: JSON file storage (no encryption at rest, no concurrency control), TOTP secrets stored in plaintext, and the lockout mechanism could itself be abused to lock out a victim. Balances are whole rupees only.




## Generative AI disclosure

Generative AI (Claude) was used to help generate initial code for the app, hashing, TOTP, RBAC and the attack script. The team reviewed, ran and understood the code.
