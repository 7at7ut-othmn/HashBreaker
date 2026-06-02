import hashlib

password = input("Enter password to hash: ")

print("\nChoose hashing algorithm:")
print("1. MD5")
print("2. SHA1")
print("3. SHA256")

choice = input("\nYour choice: ")

if choice == "1":

    hashed = hashlib.md5(password.encode()).hexdigest()
    algorithm = "MD5"

elif choice == "2":

    hashed = hashlib.sha1(password.encode()).hexdigest()
    algorithm = "SHA1"

elif choice == "3":

    hashed = hashlib.sha256(password.encode()).hexdigest()
    algorithm = "SHA256"

else:

    print("Invalid choice.")
    exit()

print(f"\nAlgorithm: {algorithm}")
print(f"Hash: {hashed}")