import hashlib
import hmac
import json
import os
import tkinter as tk
import tkinter.messagebox as messagebox

HASH_ITERATIONS = 260000
SALT_SIZE = 16
ENCRYPTION_KEY = hashlib.sha256(b"UserpassEncryptionReadableKey").digest()


def get_db_file(db_name):
    return os.path.join(os.path.dirname(__file__), f"{db_name}.json")


def load_db(db_name):
    db_file = get_db_file(db_name)
    if not os.path.exists(db_file):
        return {"primary_user": None, "accounts": []}

    with open(db_file, "r", encoding="utf-8") as f:
        db = json.load(f)

    if migrate_db(db):
        save_db(db, db_name)
    return db


def save_db(db, db_name):
    db_file = get_db_file(db_name)
    with open(db_file, "w", encoding="utf-8") as f:
        json.dump(db, f, indent=4)


def ensure_db_structure(db):
    changed = False
    if "primary_user" not in db:
        db["primary_user"] = None
        changed = True
    if "accounts" not in db:
        db["accounts"] = []
        changed = True
    return changed


def generate_salt():
    return os.urandom(SALT_SIZE)


def derive_cipher_pad(salt, length):
    result = b""
    counter = 0
    while len(result) < length:
        counter_bytes = counter.to_bytes(4, "big")
        result += hashlib.pbkdf2_hmac("sha256", ENCRYPTION_KEY + salt, counter_bytes, 1, dklen=32)
        counter += 1
    return result[:length]


def xor_bytes(data, pad):
    return bytes(a ^ b for a, b in zip(data, pad))


def encrypt_text(value, salt=None):
    if salt is None:
        salt = generate_salt()
    elif isinstance(salt, str):
        salt = bytes.fromhex(salt)

    plaintext = value.encode("utf-8")
    pad = derive_cipher_pad(salt, len(plaintext))
    ciphertext = xor_bytes(plaintext, pad)
    return ciphertext.hex(), salt.hex()


def decrypt_text(ciphertext_hex, salt_hex):
    ciphertext = bytes.fromhex(ciphertext_hex)
    salt = bytes.fromhex(salt_hex)
    pad = derive_cipher_pad(salt, len(ciphertext))
    return xor_bytes(ciphertext, pad).decode("utf-8")


def encrypt_password(password, salt=None):
    return encrypt_text(password, salt)


def decrypt_password(ciphertext_hex, salt_hex):
    return decrypt_text(ciphertext_hex, salt_hex)


def hash_password(password, salt=None, iterations=HASH_ITERATIONS):
    if salt is None:
        salt = generate_salt()
    elif isinstance(salt, str):
        salt = bytes.fromhex(salt)

    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return {
        "algorithm": "pbkdf2_sha256",
        "iterations": iterations,
        "salt": salt.hex(),
        "password_hash": digest.hex(),
    }


def is_hashed_account(account):
    return all(key in account for key in ("password_hash", "salt", "iterations", "algorithm"))


def migrate_db(db):
    changed = ensure_db_structure(db)
    for account in db["accounts"]:
        if not is_hashed_account(account) and "password" in account:
            hashed = hash_password(account["password"])
            cipher, cipher_salt = encrypt_password(account["password"])
            account.update(hashed)
            account["password_cipher"] = cipher
            account["cipher_salt"] = cipher_salt
            if "description" in account:
                desc_cipher, desc_salt = encrypt_text(account["description"])
                account["description_cipher"] = desc_cipher
                account["description_salt"] = desc_salt
                account.pop("description", None)
            account.pop("password", None)
            changed = True
    return changed


def find_account(db, username):
    return next((acct for acct in db["accounts"] if acct["username"] == username), None)


def verify_password(account, password):
    if account is None:
        return False
    if not is_hashed_account(account):
        return account.get("password") == password

    expected = bytes.fromhex(account["password_hash"])
    salt = bytes.fromhex(account["salt"])
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, account["iterations"])
    return hmac.compare_digest(expected, actual)


def add_account(username, password, db_name, description=""):
    db = load_db(db_name)
    if find_account(db, username):
        return False, f"Account '{username}' already exists."

    account = {"username": username}
    account.update(hash_password(password))
    cipher, cipher_salt = encrypt_password(password)
    account["password_cipher"] = cipher
    account["cipher_salt"] = cipher_salt

    if db["primary_user"] is None:
        db["primary_user"] = username
        description = "Primary Account"

    desc_cipher, desc_salt = encrypt_text(description or "")
    account["description_cipher"] = desc_cipher
    account["description_salt"] = desc_salt

    db["accounts"].append(account)
    save_db(db, db_name)
    return True, f"Account '{username}' saved."


def delete_account_by_password(db, delete_username, delete_password, db_name):
    account = find_account(db, delete_username)
    if account is None:
        return False, "No account found with that username."

    if "password_cipher" in account and "cipher_salt" in account:
        actual = decrypt_password(account["password_cipher"], account["cipher_salt"])
    else:
        actual = account.get("password")

    if actual != delete_password:
        return False, "Password does not match the specified username."

    is_primary_deleted = db["primary_user"] == account["username"]
    db["accounts"].remove(account)

    if is_primary_deleted:
        db_file = get_db_file(db_name)
        if os.path.exists(db_file):
            os.remove(db_file)
        return True, f"Deleted primary account '{account['username']}' and removed database '{db_name}.json'."

    if db["primary_user"] == account["username"]:
        db["primary_user"] = db["accounts"][0]["username"] if db["accounts"] else None
    save_db(db, db_name)
    return True, f"Deleted account '{account['username']}'."


def get_account_summary(db):
    if not db["accounts"]:
        return "No accounts found."

    lines = ["Saved accounts (passwords are decrypted for display):"]
    for acct in db["accounts"]:
        password = "[unable to decrypt]"
        if "password_cipher" in acct and "cipher_salt" in acct:
            password = decrypt_password(acct["password_cipher"], acct["cipher_salt"])

        description = ""
        if "description_cipher" in acct and "description_salt" in acct:
            description = decrypt_text(acct["description_cipher"], acct["description_salt"])

        lines.append(f"{acct['username']} ({description}): {password}")
    return "\n".join(lines)


def build_gui():
    root = tk.Tk()
    root.title("Userpass JSON Database")
    root.resizable(False, False)

    container = tk.Frame(root, padx=12, pady=12)
    container.pack(fill="both", expand=True)

    # Database selector
    db_frame = tk.Frame(container)
    db_frame.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 8))

    tk.Label(db_frame, text="Database:").grid(row=0, column=0, sticky="w")
    db_name_var = tk.StringVar(value="default")
    db_entry = tk.Entry(db_frame, textvariable=db_name_var, width=20)
    db_entry.grid(row=0, column=1, padx=(5, 5))

    current_db = {"name": "default", "data": load_db("default")}

    def load_db_clicked(event=None):
        name = db_name_var.get().strip()
        if not name:
            messagebox.showwarning("Invalid", "Database name cannot be empty.")
            return
        current_db["name"] = name
        current_db["data"] = load_db(name)
        update_status()

    tk.Button(db_frame, text="Load", command=load_db_clicked).grid(row=0, column=2)
    db_entry.bind("<Return>", load_db_clicked)
    db_entry.bind("<KP_Enter>", load_db_clicked)

    status_text = tk.StringVar()
    status_label = tk.Label(container, textvariable=status_text, fg="blue")
    status_label.grid(row=1, column=0, columnspan=2, sticky="w", pady=(0, 8))

    register_frame = tk.LabelFrame(container, text="Register New Account", padx=10, pady=10)
    register_frame.grid(row=2, column=0, sticky="nsew", padx=(0, 8), pady=4)

    tk.Label(register_frame, text="Username:").grid(row=0, column=0, sticky="w")
    username_entry = tk.Entry(register_frame, width=30)
    username_entry.grid(row=0, column=1, pady=4)

    tk.Label(register_frame, text="Password:").grid(row=1, column=0, sticky="w")
    password_entry = tk.Entry(register_frame, width=30, show="*")
    password_entry.grid(row=1, column=1, pady=4)

    tk.Label(register_frame, text="Confirm password:").grid(row=2, column=0, sticky="w")
    confirm_entry = tk.Entry(register_frame, width=30, show="*")
    confirm_entry.grid(row=2, column=1, pady=4)

    tk.Label(register_frame, text="Description:").grid(row=3, column=0, sticky="w")
    description_entry = tk.Entry(register_frame, width=30)
    description_entry.grid(row=3, column=1, pady=4)

    def register_clicked(event=None):
        username = username_entry.get().strip()
        password = password_entry.get().strip()
        confirm_password = confirm_entry.get().strip()
        description = description_entry.get().strip()
        if not username or not password or not confirm_password:
            messagebox.showwarning("Missing fields", "Username, password, and confirm password are required.")
            return
        if password != confirm_password:
            messagebox.showwarning("Mismatch", "Password and confirm password do not match.")
            return

        success, message = add_account(username, password, current_db["name"], description)
        if success:
            messagebox.showinfo("Registered", message)
            username_entry.delete(0, tk.END)
            password_entry.delete(0, tk.END)
            confirm_entry.delete(0, tk.END)
            description_entry.delete(0, tk.END)
            current_db["data"] = load_db(current_db["name"])
            update_status()
        else:
            messagebox.showerror("Error", message)

    register_button = tk.Button(register_frame, text="Register", width=28, command=register_clicked)
    register_button.grid(row=4, column=0, columnspan=2, pady=10)
    register_button.bind("<Return>", register_clicked)
    register_button.bind("<KP_Enter>", register_clicked)

    list_frame = tk.LabelFrame(container, text="Primary Access", padx=10, pady=10)
    list_frame.grid(row=2, column=1, sticky="nsew", pady=4)

    tk.Label(list_frame, text="Primary username:").grid(row=0, column=0, sticky="w")
    primary_user_entry = tk.Entry(list_frame, width=30)
    primary_user_entry.grid(row=0, column=1, pady=4)

    tk.Label(list_frame, text="Primary password:").grid(row=1, column=0, sticky="w")
    primary_password_entry = tk.Entry(list_frame, width=30, show="*")
    primary_password_entry.grid(row=1, column=1, pady=4)

    output_text = tk.Text(list_frame, width=60, height=12, wrap="word", state="disabled")
    output_text.grid(row=3, column=0, columnspan=2, pady=(10, 0))

    tk.Label(list_frame, text="Delete account username:").grid(row=4, column=0, sticky="w", pady=(10, 0))
    delete_username_entry = tk.Entry(list_frame, width=30)
    delete_username_entry.grid(row=4, column=1, pady=(10, 0))

    tk.Label(list_frame, text="Delete account password:").grid(row=5, column=0, sticky="w", pady=(10, 0))
    delete_password_entry = tk.Entry(list_frame, width=30, show="*")
    delete_password_entry.grid(row=5, column=1, pady=(10, 0))

    def update_output(text):
        output_text.config(state="normal")
        output_text.delete("1.0", tk.END)
        output_text.insert(tk.END, text)
        output_text.config(state="disabled")

    def view_clicked(event=None):
        username = primary_user_entry.get().strip()
        password = primary_password_entry.get().strip()
        db = current_db["data"]
        if db["primary_user"] != username:
            messagebox.showerror("Access denied", "Primary authentication failed.")
            return
        account = find_account(db, username)
        if not verify_password(account, password):
            messagebox.showerror("Access denied", "Primary authentication failed.")
            return

        update_output(get_account_summary(db))

    def delete_clicked(event=None):
        username = primary_user_entry.get().strip()
        password = primary_password_entry.get().strip()
        delete_username = delete_username_entry.get().strip()
        delete_password = delete_password_entry.get().strip()
        if not username or not password:
            messagebox.showwarning("Missing fields", "Primary username and password are required.")
            return
        if not delete_username or not delete_password:
            messagebox.showwarning("Missing fields", "Enter the username and password of the account to delete.")
            return

        db = current_db["data"]
        if db["primary_user"] != username:
            messagebox.showerror("Access denied", "Primary authentication failed.")
            return
        account = find_account(db, username)
        if not verify_password(account, password):
            messagebox.showerror("Access denied", "Primary authentication failed.")
            return

        success, message = delete_account_by_password(db, delete_username, delete_password, current_db["name"])
        if success:
            messagebox.showinfo("Deleted", message)
            delete_username_entry.delete(0, tk.END)
            delete_password_entry.delete(0, tk.END)
            current_db["data"] = load_db(current_db["name"])
            update_output(get_account_summary(current_db["data"]))
            update_status()
        else:
            messagebox.showerror("Error", message)

    view_button = tk.Button(list_frame, text="Show Accounts", width=28, command=view_clicked)
    view_button.grid(row=2, column=0, columnspan=2, pady=10)
    delete_button = tk.Button(list_frame, text="Delete by username/password", width=28, command=delete_clicked)
    delete_button.grid(row=6, column=0, columnspan=2, pady=(10, 0))

    primary_user_entry.bind("<Return>", view_clicked)
    primary_password_entry.bind("<Return>", view_clicked)
    view_button.bind("<Return>", view_clicked)
    view_button.bind("<KP_Enter>", view_clicked)
    delete_username_entry.bind("<Return>", delete_clicked)
    delete_password_entry.bind("<Return>", delete_clicked)
    delete_button.bind("<Return>", delete_clicked)
    delete_button.bind("<KP_Enter>", delete_clicked)

    def update_status():
        db = current_db["data"]
        db_name = current_db["name"]
        if db["primary_user"]:
            status_text.set(f"Database '{db_name}': Primary account: {db['primary_user']} (secure hash + readable password display enabled)")
        else:
            status_text.set(f"Database '{db_name}': No primary account yet. Register the first account to create one.")

    update_status()
    return root


def main():
    build_gui().mainloop()


if __name__ == "__main__":
    main()
