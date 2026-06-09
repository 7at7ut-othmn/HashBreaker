"""
hasher.py — Secure password hashing utility
Supports MD5, SHA1, SHA256, SHA512, PBKDF2-HMAC (SHA256/SHA512)
with optional salting, timing-safe verification, and JSON export.
"""

import hashlib
import hmac
import os
import sys
import json
import base64
import getpass
import argparse
from datetime import datetime, timezone

# ── Algorithm registry ────────────────────────────────────────────────────────

ALGORITHMS = {
    "1": {
        "name": "MD5",
        "fn": lambda p, s: hashlib.md5((s + p).encode()).hexdigest(),
        "secure": False,
        "note": "⚠  Deprecated — avoid for new projects",
    },
    "2": {
        "name": "SHA1",
        "fn": lambda p, s: hashlib.sha1((s + p).encode()).hexdigest(),
        "secure": False,
        "note": "⚠  Deprecated — avoid for new projects",
    },
    "3": {
        "name": "SHA256",
        "fn": lambda p, s: hashlib.sha256((s + p).encode()).hexdigest(),
        "secure": True,
        "note": "✓  Good for general-purpose hashing",
    },
    "4": {
        "name": "SHA512",
        "fn": lambda p, s: hashlib.sha512((s + p).encode()).hexdigest(),
        "secure": True,
        "note": "✓  Strong — recommended for most use cases",
    },
    "5": {
        "name": "PBKDF2-SHA256",
        "fn": None,          # handled separately
        "secure": True,
        "note": "✓✓ Best — key-stretching, 260 000 iterations",
        "pbkdf2": True,
        "hash_name": "sha256",
        "iterations": 260_000,
    },
    "6": {
        "name": "PBKDF2-SHA512",
        "fn": None,
        "secure": True,
        "note": "✓✓ Best — key-stretching, 260 000 iterations",
        "pbkdf2": True,
        "hash_name": "sha512",
        "iterations": 260_000,
    },
}

# ── Core hashing ──────────────────────────────────────────────────────────────

def generate_salt(length: int = 32) -> str:
    """Return a URL-safe base64-encoded random salt."""
    return base64.urlsafe_b64encode(os.urandom(length)).decode()


def hash_password(password: str, choice: str, salt: str = "") -> tuple[str, str, str]:
    """
    Hash *password* with the chosen algorithm.

    Returns (algorithm_name, salt_used, hex_or_b64_digest).
    Raises ValueError for unknown choice.
    """
    if choice not in ALGORITHMS:
        raise ValueError(f"Unknown algorithm choice: {choice!r}")

    algo = ALGORITHMS[choice]

    if algo.get("pbkdf2"):
        raw = hashlib.pbkdf2_hmac(
            algo["hash_name"],
            password.encode(),
            salt.encode(),
            algo["iterations"],
        )
        digest = base64.urlsafe_b64encode(raw).decode()
    else:
        digest = algo["fn"](password, salt)

    return algo["name"], salt, digest


def verify_hash(password: str, stored_hash: str, choice: str, salt: str = "") -> bool:
    """Timing-safe hash comparison."""
    _, _, new_hash = hash_password(password, choice, salt)
    return hmac.compare_digest(new_hash, stored_hash)

# ── CLI helpers ───────────────────────────────────────────────────────────────

def show_menu() -> None:
    print("\n  ┌─────────────────────────────────────────┐")
    print("  │        Password Hashing Utility          │")
    print("  └─────────────────────────────────────────┘\n")
    print("  Choose hashing algorithm:\n")
    for key, algo in ALGORITHMS.items():
        secure_badge = "[SECURE]" if algo["secure"] else "[LEGACY]"
        print(f"  {key}. {algo['name']:<18} {secure_badge}")
        print(f"     {algo['note']}\n")


def prompt_salt_option() -> tuple[bool, str]:
    """Ask the user whether to use a salt and return (use_salt, salt_value)."""
    use_salt = input("\nAdd a random salt? (recommended) (y/n): ").strip().lower()
    if use_salt == "y":
        salt = generate_salt()
        print(f"  Salt (save this!): {salt}")
        return True, salt
    return False, ""


def build_result(algorithm: str, salt: str, digest: str) -> dict:
    return {
        "algorithm": algorithm,
        "salt": salt or None,
        "hash": digest,
        "created_at": datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
    }


def export_json(result: dict) -> None:
    path = f"hash_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.json"
    with open(path, "w") as fh:
        json.dump(result, fh, indent=2)
    print(f"\n  ✓ Result saved to {path}")

# ── Main flow ─────────────────────────────────────────────────────────────────

def interactive_mode() -> None:
    show_menu()

    choice = input("Your choice: ").strip()
    if choice not in ALGORITHMS:
        print("\n  [!] Invalid choice. Exiting.")
        sys.exit(1)

    # Warn for legacy algorithms
    if not ALGORITHMS[choice]["secure"]:
        print(f"\n  ⚠  Warning: {ALGORITHMS[choice]['name']} is not considered secure.")
        confirm = input("  Continue anyway? (y/n): ").strip().lower()
        if confirm != "y":
            sys.exit(0)

    password = getpass.getpass("\nEnter password (hidden): ")
    if not password:
        print("\n  [!] Password cannot be empty.")
        sys.exit(1)

    _, salt_value = prompt_salt_option()

    algorithm, salt, digest = hash_password(password, choice, salt_value)
    result = build_result(algorithm, salt, digest)

    print(f"\n  Algorithm : {algorithm}")
    if salt:
        print(f"  Salt      : {salt}")
    print(f"  Hash      : {digest}")

    # Optional export
    if input("\nExport result to JSON? (y/n): ").strip().lower() == "y":
        export_json(result)

    # Optional verification
    if input("\nVerify a password against this hash? (y/n): ").strip().lower() == "y":
        candidate = getpass.getpass("Re-enter password to verify (hidden): ")
        if verify_hash(candidate, digest, choice, salt):
            print("\n  [+] Password matched. ✓")
        else:
            print("\n  [-] Password does not match. ✗")


def cli_mode(args: argparse.Namespace) -> None:
    """Non-interactive mode driven by CLI flags."""
    if args.choice not in ALGORITHMS:
        print(f"[!] Unknown algorithm: {args.choice}")
        sys.exit(1)

    salt = generate_salt() if args.salt else ""
    password = args.password or getpass.getpass("Password (hidden): ")

    algorithm, salt, digest = hash_password(password, args.choice, salt)
    result = build_result(algorithm, salt, digest)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Algorithm : {algorithm}")
        if salt:
            print(f"Salt      : {salt}")
        print(f"Hash      : {digest}")

    if args.verify:
        match = verify_hash(args.verify, digest, args.choice, salt)
        print(f"\nVerification: {'PASS ✓' if match else 'FAIL ✗'}")
        sys.exit(0 if match else 1)


# ── Entry point ───────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hasher",
        description="Secure password hashing utility",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="\nAlgorithm choices: 1=MD5  2=SHA1  3=SHA256  4=SHA512  5=PBKDF2-SHA256  6=PBKDF2-SHA512",
    )
    parser.add_argument("-a", "--choice", metavar="N", help="Algorithm number (1-6)")
    parser.add_argument("-p", "--password", metavar="PWD", help="Password (omit for hidden prompt)")
    parser.add_argument("-s", "--salt", action="store_true", help="Generate and apply a random salt")
    parser.add_argument("-v", "--verify", metavar="HASH", help="Hash to verify against")
    parser.add_argument("--json", action="store_true", help="Output result as JSON")
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.choice:
        cli_mode(args)
    else:
        interactive_mode()


if __name__ == "__main__":
    main()