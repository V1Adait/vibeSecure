from collections.abc import Awaitable, Callable

GenerateFn = Callable[[list[object]], Awaitable[str]]


async def run(messages: list[object], generate: GenerateFn | None) -> str:
    if generate is None:
        return "no agent"
    return await generate(messages)
