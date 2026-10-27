from collections.abc import Awaitable, Callable
from dataclasses import dataclass

Run = Callable[[dict[str, str]], Awaitable[str]]
Gate = Callable[[dict[str, str]], Awaitable[str | None]]


@dataclass
class ToolSpec:
    name: str
    run: Run
    gate: Gate | None = None


class Registry:
    def __init__(self, specs: list[ToolSpec]) -> None:
        self._specs = {s.name: s for s in specs}

    def get(self, name: str) -> ToolSpec | None:
        return self._specs.get(name)

    def schemas(self) -> list[str]:
        return sorted(self._specs)


PENDING: list[tuple[str, dict[str, str]]] = []


def save_pending(name: str, args: dict[str, str]) -> None:
    PENDING.append((name, args))


async def run_tool(spec: ToolSpec, args: dict[str, str]) -> str:
    return await spec.run(args)
