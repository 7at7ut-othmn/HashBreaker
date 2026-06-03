import hashlib

def show_menu():

    print("\nChoose hashing algorithm:")
    print("1. MD5")
    print("2. SHA1")
    print("3. SHA256")

def hash_password(password, choice):

    if choice == "1":

        algorithm = "MD5"

        hashed = hashlib.md5(
            password.encode()
        ).hexdigest()

    elif choice == "2":

        algorithm = "SHA1"

        hashed = hashlib.sha1(
            password.encode()
        ).hexdigest()

    elif choice == "3":

        algorithm = "SHA256"

        hashed = hashlib.sha256(
            password.encode()
        ).hexdigest()

    else:

        return None, None

    return algorithm, hashed

def verify_hash(password, existing_hash, choice):

    algorithm, new_hash = hash_password(
        password,
        choice
    )

    if new_hash == existing_hash:

        return True

    return False


password = input("Enter password to hash: ")

show_menu()

choice = input("\nYour choice: ")

algorithm, hashed = hash_password(
    password,
    choice
)

if hashed is None:

    print("\nInvalid choice.")
    exit()

print(f"\nAlgorithm: {algorithm}")
print(f"Hash: {hashed}")


verify = input(
    "\nDo you want to verify the password? (y/n): "
)

if verify.lower() == "y":

    password_check = input(
        "\nRe-enter password: "
    )

    result = verify_hash(
        password_check,
        hashed,
        choice
    )

    if result:

        print("\n[+] Password matched.")

    else:

        print("\n[-] Password does not match.")