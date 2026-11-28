import sqlite3


# Vulnerable: the SQL text is built from the parameter; the None
# initialiser of the connection is no constant reassignment of it.
def find_user(db_path, name):
    conn = None
    try:
        try:
            conn = sqlite3.connect(db_path)
            cur = conn.cursor()
            cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
            return cur.fetchall()
        finally:
            if conn is not None:
                conn.close()
    except sqlite3.Error as e:
        print(e)
        return []


# Safe: the SQL text is a constant.
def count_users(db_path):
    conn = None
    try:
        try:
            conn = sqlite3.connect(db_path)
            cur = conn.cursor()
            cur.execute("SELECT count(*) FROM users")
            return cur.fetchone()
        finally:
            if conn is not None:
                conn.close()
    except sqlite3.Error as e:
        print(e)
        return None
