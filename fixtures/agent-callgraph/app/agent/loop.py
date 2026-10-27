import logging
from dataclasses import dataclass

from langchain_core.language_models import BaseChatModel
from langchain_core.messages import ToolMessage

from app.agent.tools import Registry, run_tool, save_pending

MAX_STEPS = 5
logger = logging.getLogger(__name__)


@dataclass
class AgentDeps:
    llm: BaseChatModel
    registry: Registry


async def handle_call(deps: AgentDeps, name: str, args: dict[str, str]) -> str:
    spec = deps.registry.get(name)
    if spec is None:
        return "unknown tool"
    logger.info("tool requested: %s", name)
    if spec.gate is not None:
        verdict = await spec.gate(args)
        if verdict:
            save_pending(name, args)
            return verdict
    return await run_tool(spec, args)


async def run_agent(deps: AgentDeps, messages: list[object]) -> str:
    llm = deps.llm.bind_tools(deps.registry.schemas())
    conversation = list(messages)
    answer = ""
    for _ in range(MAX_STEPS):
        async for chunk in llm.astream(conversation):
            answer += str(chunk)
        result = await handle_call(deps, "search", {"q": answer})
        conversation.append(ToolMessage(content=result, tool_call_id="1"))
    return answer
