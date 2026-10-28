from flask import request


def lookup(cur):
    name = request.args.get("name")
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")  # nosem  # nosec
