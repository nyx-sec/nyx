import sqlite3

FIND_BY_NAME = "SELECT id, email FROM users WHERE name = ?"


def find_user(conn: sqlite3.Connection, query, name):
    # The caller's query text runs as given; the module never builds SQL.
    conn.execute(query)
    return conn.execute(FIND_BY_NAME, (name,)).fetchall()


def nightly_report(conn: sqlite3.Connection):
    # The only caller passes fixed query text.
    return find_user(conn, "SELECT count(*) FROM users", "admin")


def main():
    nightly_report(None)
