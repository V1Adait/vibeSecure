from langchain_core.messages import HumanMessage, SystemMessage

from app.db import Db
from app.history import load_history

SYSTEM_PROMPT = "You are the research assistant. Answer from the documents and use the tools when needed."


async def build_messages(db: Db, conversation_id: str, user_text: str) -> list[object]:
    history = await load_history(db, conversation_id)
    earlier = [HumanMessage(content=str(row)) for row in history]
    return [SystemMessage(content=SYSTEM_PROMPT), *earlier, HumanMessage(content=user_text)]
