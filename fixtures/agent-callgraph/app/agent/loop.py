from dataclasses import dataclass

from langchain_core.language_models import BaseChatModel

from app.agent.tools import Registry, run_tool


@dataclass
class AgentDeps:
    llm: BaseChatModel
    registry: Registry


async def handle_call(deps: AgentDeps, name: str, args: dict[str, str]) -> str:
    spec = deps.registry.get(name)
    if spec is None:
        return "unknown tool"
    if spec.gate is not None:
        verdict = await spec.gate(args)
        if verdict:
            return verdict
    return await run_tool(spec, args)


async def run_agent(deps: AgentDeps, text: str) -> str:
    llm = deps.llm.bind_tools(deps.registry.schemas())
    answer = ""
    for _ in range(5):
        async for chunk in llm.astream(text):
            answer += str(chunk)
        answer += await handle_call(deps, "search", {"q": text})
    return answer
