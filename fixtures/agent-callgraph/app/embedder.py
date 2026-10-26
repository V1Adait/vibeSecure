from typing import Protocol

from app.store import QdrantStore


class Embedder(Protocol):
    async def embed(self, texts: list[str]) -> list[list[float]]: ...


class HashEmbedder:
    async def embed(self, texts: list[str]) -> list[list[float]]:
        return [[float(len(t))] for t in texts]


async def vector_search(q: str, store: QdrantStore, embedder: Embedder) -> list[str]:
    [vector] = await embedder.embed([q])
    return await store.search_dense(vector)
