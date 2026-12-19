"""Password hashing from the command line: hash, verify, export to JSON."""

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import sys
from datetime import datetime, timezone

# "kdf" algorithms are slow on purpose and are the only ones fit for passwords.
ALGORITHMS = {
    "1": {"name": "MD5", "kind": "digest", "hash": "md5", "label": "LEGACY"},
    "2": {"name": "SHA1", "kind": "digest", "hash": "sha1", "label": "LEGACY"},
    "3": {"name": "SHA256", "kind": "digest", "hash": "sha256", "label": "FAST"},
    "4": {"name": "SHA512", "kind": "digest", "hash": "sha512", "label": "FAST"},
    "5": {"name": "PBKDF2-SHA256", "kind": "kdf", "hash": "sha256",
          "label": "PASSWORDS", "iterations": 600_000},
    "6": {"name": "PBKDF2-SHA512", "kind": "kdf", "hash": "sha512",
          "label": "PASSWORDS", "iterations": 210_000},
    "7": {"name": "scrypt", "kind": "kdf", "label": "PASSWORDS"},
}

# 2**17 with r=8 needs about 128 MB per hash.
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**17, 8, 1
SCRYPT_MAXMEM = 256 * 1024 * 1024

# Files exported before the iteration count was saved all used this value.
OLD_ITERATIONS = 260_000
# Keeps a broken or hostile JSON file from freezing the program.
MAX_ITERATIONS = 10_000_000

EXIT_OK, EXIT_NO_MATCH, EXIT_ERROR = 0, 1, 2


def generate_salt(length=32):
    return base64.urlsafe_b64encode(os.urandom(length)).decode()


def is_kdf(choice):
    return ALGORITHMS[choice]["kind"] == "kdf"


def is_pbkdf2(choice):
    return "iterations" in ALGORITHMS[choice]


def find_choice(name):
    for choice, algo in ALGORITHMS.items():
        if algo["name"] == name:
            return choice
    raise ValueError(f"unknown algorithm: {name!r}")


def compute_hash(password, choice, salt="", iterations=None):
    if choice not in ALGORITHMS:
        raise ValueError(f"unknown algorithm: {choice!r}")
    algo = ALGORITHMS[choice]

    if iterations is not None and not is_pbkdf2(choice):
        raise ValueError(f"{algo['name']} does not take an iteration count")

    if not is_kdf(choice):
        return hashlib.new(algo["hash"], (salt + password).encode()).hexdigest()

    if is_pbkdf2(choice):
        if iterations is None:
            iterations = algo["iterations"]
        if type(iterations) is not int or not 1 <= iterations <= MAX_ITERATIONS:
            raise ValueError(f"iterations must be between 1 and {MAX_ITERATIONS}")
        raw = hashlib.pbkdf2_hmac(algo["hash"], password.encode(), salt.encode(), iterations)
    else:
        raw = hashlib.scrypt(password.encode(), salt=salt.encode(), n=SCRYPT_N,
                             r=SCRYPT_R, p=SCRYPT_P, maxmem=SCRYPT_MAXMEM, dklen=32)
    return base64.urlsafe_b64encode(raw).decode()


def verify_password(password, expected, choice, salt="", iterations=None):
    actual = compute_hash(password, choice, salt, iterations)
    expected = expected.strip()
    if not is_kdf(choice):
        expected = expected.lower()  # hex is often written in uppercase
    return hmac.compare_digest(actual.encode(), expected.encode())


def create_record(password, choice, salt="", iterations=None):
    """Hash a password and return everything needed to verify it later."""
    if is_kdf(choice) and not salt:
        salt = generate_salt()
    if is_pbkdf2(choice) and iterations is None:
        iterations = ALGORITHMS[choice]["iterations"]

    record = {
        "algorithm": ALGORITHMS[choice]["name"],
        "salt": salt or None,
        "hash": compute_hash(password, choice, salt, iterations),
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if iterations is not None:
        record["iterations"] = iterations
    return record


def verify_record(password, record):
    choice = find_choice(record["algorithm"])
    iterations = record.get("iterations", OLD_ITERATIONS) if is_pbkdf2(choice) else None
    return verify_password(password, record["hash"], choice, record["salt"] or "", iterations)


def iter_words(path):
    """Yield each non-empty line of a wordlist, newline stripped."""
    # errors="replace" so a wordlist in another encoding does not abort the run.
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            word = line.rstrip("\r\n")
            if word:
                yield word


def crack_hash(target, choice, wordlist_path, salt="", iterations=None, on_try=None):
    """Try every word against *target*. Return (password, tries) or (None, tries)."""
    target = target.strip()
    tries = 0
    for word in iter_words(wordlist_path):
        tries += 1
        if on_try is not None:
            on_try(tries, word)
        if verify_password(word, target, choice, salt, iterations):
            return word, tries
    return None, tries


def crack_record(record, wordlist_path, on_try=None):
    choice = find_choice(record["algorithm"])
    iterations = record.get("iterations", OLD_ITERATIONS) if is_pbkdf2(choice) else None
    return crack_hash(record["hash"], choice, wordlist_path,
                      record["salt"] or "", iterations, on_try)


def load_record(path):
    with open(path, encoding="utf-8") as fh:
        record = json.load(fh)
    if not isinstance(record, dict):
        raise ValueError(f"{path}: expected a JSON object")
    for key in ("algorithm", "salt", "hash"):
        if key not in record:
            raise ValueError(f"{path}: missing field {key!r}")
    if not isinstance(record["hash"], str) or not isinstance(record["salt"], (str, type(None))):
        raise ValueError(f"{path}: hash and salt must be text")
    return record


def save_record(record, path):
    # "x" refuses to overwrite: losing a salt makes its hash useless.
    with open(path, "x", encoding="utf-8") as fh:
        json.dump(record, fh, indent=2)


def print_record(record):
    print(f"Algorithm  : {record['algorithm']}")
    if "iterations" in record:
        print(f"Iterations : {record['iterations']}")
    if record["salt"]:
        print(f"Salt       : {record['salt']}")
    print(f"Hash       : {record['hash']}")


def ask_yes_no(question):
    return input(f"{question} (y/n): ").strip().lower() == "y"


def read_password(prompt="Password (hidden): "):
    password = getpass.getpass(prompt)
    if not password:
        raise ValueError("password cannot be empty")
    return password


def interactive_mode():
    print("Choose an algorithm:\n")
    for choice, algo in ALGORITHMS.items():
        print(f"  {choice}. {algo['name']:<15} [{algo['label']}]")

    choice = input("\nYour choice: ").strip()
    if choice not in ALGORITHMS:
        raise ValueError(f"unknown algorithm: {choice!r}")

    salt = ""
    if not is_kdf(choice):
        print(f"\n{ALGORITHMS[choice]['name']} is too fast to protect passwords; prefer 5, 6 or 7.")
        if not ask_yes_no("Continue anyway?"):
            return EXIT_OK
        if ask_yes_no("Add a random salt?"):
            salt = generate_salt()

    record = create_record(read_password(), choice, salt)
    print()
    print_record(record)

    if ask_yes_no("\nExport to JSON?"):
        path = f"hash_{datetime.now(timezone.utc):%Y%m%d_%H%M%S}.json"
        save_record(record, path)
        print(f"Saved to {path}")

    if ask_yes_no("\nVerify a password against this hash?"):
        print("Match" if verify_record(read_password(), record) else "No match")
    return EXIT_OK


def report_match(matched, as_json):
    print(json.dumps({"match": matched}) if as_json else ("Match" if matched else "No match"))
    return EXIT_OK if matched else EXIT_NO_MATCH


def report_crack(found, tries, as_json):
    if as_json:
        print(json.dumps({"found": found is not None, "password": found, "tries": tries}))
    elif found is None:
        print(f"Not found ({tries} word{'s' if tries != 1 else ''} tried)")
    else:
        print(f"Found after {tries}: {found}")
    return EXIT_OK if found is not None else EXIT_NO_MATCH


def show_progress(tries, word):
    # Reassures the user during a slow KDF run; only on an interactive terminal.
    if tries % 50 == 0:
        print(f"\r  {tries} tried...", end="", file=sys.stderr, flush=True)


def crack_mode(args, record):
    on_try = show_progress if sys.stderr.isatty() else None
    if record is not None:
        found, tries = crack_record(record, args.crack, on_try)
    else:
        if is_kdf(args.choice) and args.salt_value is None:
            raise ValueError("--salt-value is required to crack this algorithm")
        found, tries = crack_hash(args.verify, args.choice, args.crack,
                                  args.salt_value or "", args.iterations, on_try)
    if on_try is not None:
        print("\r\033[K", end="", file=sys.stderr)  # clear the progress line
    return report_crack(found, tries, args.json)


def cli_mode(args):
    # Read the file first so a bad path fails before the password prompt.
    record = load_record(args.from_file) if args.from_file else None

    if args.crack is not None:
        return crack_mode(args, record)

    password = args.password if args.password is not None else read_password()
    if not password:
        raise ValueError("password cannot be empty")

    if record:
        return report_match(verify_record(password, record), args.json)

    if args.verify is not None:
        if is_kdf(args.choice) and args.salt_value is None:
            raise ValueError("--salt-value is required to verify this algorithm")
        matched = verify_password(password, args.verify, args.choice,
                                  args.salt_value or "", args.iterations)
        return report_match(matched, args.json)

    salt = generate_salt() if args.salt else args.salt_value or ""
    record = create_record(password, args.choice, salt, args.iterations)
    if args.output:
        save_record(record, args.output)
    if args.json:
        print(json.dumps(record, indent=2))
    else:
        print_record(record)
    return EXIT_OK


def build_parser():
    parser = argparse.ArgumentParser(
        prog="hasher",
        description="Hash and verify passwords. Run without arguments for the menu.",
        epilog="algorithms: " + ", ".join(f"{k}={a['name']}" for k, a in ALGORITHMS.items()),
    )
    parser.add_argument("-a", "--choice", choices=ALGORITHMS, help="algorithm number")
    parser.add_argument("-p", "--password", help="password (leave out for a hidden prompt)")
    salt = parser.add_mutually_exclusive_group()
    salt.add_argument("-s", "--salt", action="store_true", help="add a random salt")
    salt.add_argument("--salt-value", metavar="SALT", help="use an existing salt")
    parser.add_argument("-i", "--iterations", type=int, metavar="N", help="PBKDF2 iterations")
    check = parser.add_mutually_exclusive_group()
    check.add_argument("-v", "--verify", metavar="HASH",
                       help="hash to check a password against, or to crack")
    check.add_argument("-f", "--from-file", metavar="FILE",
                       help="exported JSON file to check a password against, or to crack")
    parser.add_argument("--crack", metavar="WORDLIST",
                        help="find the password behind the target hash by trying each line")
    parser.add_argument("-o", "--output", metavar="FILE", help="also save the result as JSON")
    parser.add_argument("--json", action="store_true", help="print JSON")
    return parser


def check_args(parser, args):
    checking = args.verify is not None or args.from_file is not None
    cracking = args.crack is not None

    if args.from_file:
        if args.choice or args.salt_value is not None or args.iterations is not None:
            parser.error("--from-file already provides the algorithm, salt and iterations")
    elif not args.choice:
        parser.error("-a/--choice is required")

    if args.salt and (checking or cracking):
        parser.error("-s/--salt only applies when hashing; use --salt-value for a known salt")

    if cracking:
        if not checking:
            parser.error("--crack needs a target: -v HASH (with -a) or -f FILE")
        if args.password is not None:
            parser.error("--crack tries a wordlist and takes no -p/--password")
    elif args.verify is not None and args.salt:
        parser.error("--verify needs the original salt: use --salt-value")

    if args.output and (checking or cracking):
        parser.error("--output only works when hashing")


def main(argv=None):
    # Redirected output on Windows defaults to a legacy code page.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    argv = sys.argv[1:] if argv is None else argv
    try:
        if not argv:
            return interactive_mode()
        parser = build_parser()
        args = parser.parse_args(argv)
        check_args(parser, args)
        return cli_mode(args)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
