from app.embedder import Embedder, vector_search
from app.store import QdrantStore


class Indexer:
    def __init__(self, store: QdrantStore, embedder: Embedder) -> None:
        self.store = store
        self.embedder = embedder

    async def hybrid_search(self, q: str) -> list[str]:
        return await vector_search(q, self.store, self.embedder)
