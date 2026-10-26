from app import pipeline
from app.agent.runtime import AgentRuntime


def begin_turn(message: str) -> str:
    return message.strip()


async def stream_turn(turn: str, agent: AgentRuntime | None) -> str:
    if agent is None:
        return await pipeline.run(turn, generate=None)
    return await pipeline.run(turn, generate=agent.generator(turn))
