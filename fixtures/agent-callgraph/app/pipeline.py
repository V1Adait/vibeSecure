from collections.abc import Awaitable, Callable

GenerateFn = Callable[[str], Awaitable[str]]


async def run(turn: str, generate: GenerateFn | None) -> str:
    if generate is None:
        return "no agent"
    return await generate(turn)
