from typing import Annotated

from fastapi import APIRouter, Depends

from app import service
from app.agent.runtime import AgentRuntime
from app.deps import IndexerDep


def require_api_key() -> None:
    return None


def get_current_user() -> str:
    return "user"


router = APIRouter(dependencies=[Depends(require_api_key)])
AgentDep = Annotated[AgentRuntime | None, Depends(lambda: None)]


def _required(agent: AgentRuntime | None) -> AgentRuntime:
    if agent is None:
        raise RuntimeError("no agent")
    return agent


@router.post("/chat")
async def chat(message: str, agent: AgentDep, user: str = Depends(get_current_user)) -> str:
    turn = service.begin_turn(message)
    return await service.stream_turn(turn, agent)


@router.post("/actions/{action_id}/confirm")
async def confirm_action(action_id: str, agent: AgentDep) -> str:
    return await _required(agent).desk.confirm(action_id)


@router.get("/search")
async def search(q: str, indexer: IndexerDep) -> list[str]:
    if indexer is None:
        return []
    return await indexer.hybrid_search(q)


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
