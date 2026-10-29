import subprocess

from fastapi import APIRouter

from app.db import Db
from app.paths import check_name, clean_path, escape_html

router = APIRouter()


@router.post("/sql-bad")
async def sql_bad(db: Db, text: str):
    await db.execute(f"INSERT INTO notes (text) VALUES ('{text}')")


@router.post("/sql-ok")
async def sql_ok(db: Db, text: str):
    await db.execute("INSERT INTO notes (text) VALUES ($1)", text)


@router.post("/sql-both")
async def sql_both(db: Db, text: str):
    await db.execute(f"INSERT INTO notes (text) VALUES ('{text}') -- $1", text)


@router.post("/shell-bad")
async def shell_bad(folder: str):
    subprocess.run(f"ls {folder}", shell=True)


@router.post("/shell-list")
async def shell_list(folder: str):
    subprocess.run(["ls", folder])


@router.post("/path-bad")
async def path_bad(name: str):
    with open(name, "w") as handle:
        handle.write("x")


@router.post("/path-cleaned")
async def path_cleaned(name: str):
    safe = clean_path(name)
    with open(safe, "w") as handle:
        handle.write("x")


@router.post("/path-wrong")
async def path_wrong(name: str):
    safe = escape_html(name)
    with open(safe, "w") as handle:
        handle.write("x")


@router.post("/path-validated")
async def path_validated(name: str):
    check_name(name)
    with open(name, "w") as handle:
        handle.write("x")
