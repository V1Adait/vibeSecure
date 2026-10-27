from app.agent.actions import ActionDesk
from app.agent.loop import AgentDeps, run_agent
from app.agent.tools_impl import build_registry


class AgentRuntime:
    def __init__(self, llm: object) -> None:
        self.registry = build_registry()
        self.desk = ActionDesk(self.registry)
        self.llm = llm

    def generator(self, turn: str):  # no return annotation: the closure is found from the return
        async def generate(messages: list[object]) -> str:
            deps = AgentDeps(llm=self.llm, registry=self.registry)  # type: ignore[arg-type]
            return await run_agent(deps, messages)

        return generate
