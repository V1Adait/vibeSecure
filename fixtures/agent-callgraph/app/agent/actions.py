from app.agent.tools import Registry, run_tool


class ActionDesk:
    def __init__(self, registry: Registry) -> None:
        self._registry = registry

    async def confirm(self, action_id: str) -> str:
        spec = self._registry.get(action_id)
        if spec is None:
            return "gone"
        return await run_tool(spec, {})

    async def cancel(self, action_id: str) -> str:
        return "cancelled " + action_id
