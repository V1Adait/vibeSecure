from collections.abc import Callable

HOOKS: dict[str, Callable[[], str]] = {}


def register(fn: Callable[[], str]) -> Callable[[], str]:
    HOOKS[fn.__name__] = fn
    return fn


@register
def nightly_cleanup() -> str:
    return "cleaned"


def fire(name: str) -> str:
    return HOOKS[name]()
