from typing import Annotated

from fastapi import Depends

from app.indexer import Indexer


def get_indexer() -> Indexer | None:
    return None


IndexerDep = Annotated[Indexer | None, Depends(get_indexer)]
