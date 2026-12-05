import hashlib


def create_user(db, username, password):
    # Unsalted MD5 of the password is what gets stored.
    digest = hashlib.md5(password.encode("utf-8")).hexdigest()
    db.execute("INSERT INTO users (name, pw) VALUES (?, ?)", (username, digest))
