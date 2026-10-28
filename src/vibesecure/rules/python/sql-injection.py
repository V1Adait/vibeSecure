from flask import request


def bad_sql(cur):
    name = request.args.get("name")
    # ruleid: vibesecure.py.sql-injection
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")


def ok_sql(cur):
    name = request.args.get("name")
    # ok: vibesecure.py.sql-injection
    cur.execute("SELECT * FROM users WHERE name = %s", (name,))
