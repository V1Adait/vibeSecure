from fastapi import APIRouter

from app.auth import authenticate, is_authed
from app.db import Db
from app.store import delete_all, save_note

router = APIRouter()


@router.post("/safe")
async def safe(request, db: Db):
    await authenticate(request)
    await save_note(db, "x")


@router.post("/late")
async def late(request, db: Db):
    await save_note(db, "x")
    await authenticate(request)


@router.post("/lenient")
async def lenient(request, db: Db):
    if not is_authed(request):
        print("anonymous caller")
    await delete_all(db)


@router.post("/ignored")
async def ignored(request, db: Db):
    is_authed(request)
    await delete_all(db)


@router.post("/branch")
async def branch(request, db: Db, strict: bool):
    if strict:
        await authenticate(request)
    await save_note(db, "x")


async def guarded_save(request, db: Db):
    await authenticate(request)
    await save_note(db, "y")


@router.post("/via-helper-safe")
async def via_helper_safe(request, db: Db):
    await guarded_save(request, db)


async def late_save(request, db: Db):
    await save_note(db, "y")
    await authenticate(request)


@router.post("/via-helper-late")
async def via_helper_late(request, db: Db):
    await late_save(request, db)


@router.post("/anonymous")
async def anonymous(db: Db):
    await save_note(db, "z")


@router.get("/health")
async def health():
    return {"ok": True}
