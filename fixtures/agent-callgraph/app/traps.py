class Cache:
    def get(self, key: str) -> str:
        return key


def use_cache(cache: Cache) -> str:
    return cache.get("k")


def untyped(thing):  # no annotation: nothing may be guessed from the method name
    return thing.get("k")
