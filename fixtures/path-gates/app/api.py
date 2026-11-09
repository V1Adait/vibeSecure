import subprocess

from fastapi import APIRouter, Depends, Request

from app.auth import log_request, require_admin, verify_token

router = APIRouter()


@router.post("/run-admin")
async def run_admin(folder: str, user: str = Depends(require_admin)):
    subprocess.run(f"ls {folder}", shell=True)


@router.post("/run-token")
async def run_token(request: Request, folder: str):
    verify_token(request)
    subprocess.run(f"ls {folder}", shell=True)


@router.post("/run-logged")
async def run_logged(request: Request, folder: str):
    subprocess.run(f"ls {folder}", shell=True)
    log_request(request)
