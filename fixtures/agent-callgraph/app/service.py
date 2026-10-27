from app import pipeline
from app.agent.runtime import AgentRuntime
from app.context import build_messages
from app.db import Db
from app.history import save_message


def _db() -> Db:
    raise RuntimeError("the fixture never runs")


def begin_turn(message: str) -> str:
    return message.strip()


async def stream_turn(turn: str, agent: AgentRuntime | None) -> str:
    messages = await build_messages(_db(), "c1", turn)
    if agent is None:
        return await pipeline.run(messages, generate=None)
    answer = await pipeline.run(messages, generate=agent.generator(turn))
    await save_message(_db(), "c1", answer)
    return answer
