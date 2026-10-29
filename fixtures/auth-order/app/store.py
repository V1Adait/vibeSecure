from app.db import Db


async def save_note(db: Db, text: str) -> None:
    await db.execute("INSERT INTO notes (text) VALUES ($1)", text)


async def delete_all(db: Db) -> None:
    await db.execute("DELETE FROM notes")
