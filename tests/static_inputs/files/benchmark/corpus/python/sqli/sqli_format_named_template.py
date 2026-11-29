import sqlite3

FIND_BY_NAME = "SELECT id, email FROM users WHERE name = '{}'"


def find_user(conn: sqlite3.Connection, name):
    # The template lives in a module constant; the name is spliced into it.
    return conn.execute(FIND_BY_NAME.format(name)).fetchall()
