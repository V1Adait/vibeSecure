import asyncpg

Db = asyncpg.Connection | asyncpg.Pool


async def load(db: Db, key: str) -> object:
    return await db.fetchrow("select value from items where key = $1", key)
