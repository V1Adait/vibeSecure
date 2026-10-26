from app.agent.tools import Registry, ToolSpec


async def search(args: dict[str, str]) -> str:
    return args.get("q", "")


async def delete_row(args: dict[str, str]) -> str:
    return "deleted " + args.get("row", "")


async def confirm_first(args: dict[str, str]) -> str | None:
    return "needs a yes"


def build_registry() -> Registry:
    return Registry([
        ToolSpec("search", search),
        ToolSpec("delete_row", delete_row, gate=confirm_first),
    ])
