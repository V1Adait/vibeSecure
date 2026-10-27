from app.db import Db


async def load_history(db: Db, conversation_id: str) -> list[object]:
    return await db.fetch("SELECT role, content FROM messages WHERE conversation_id = $1", conversation_id)


async def save_message(db: Db, conversation_id: str, content: str) -> None:
    await db.execute("INSERT INTO messages (conversation_id, content) VALUES ($1, $2)", conversation_id, content)
