from fastapi import HTTPException, Request

ADMINS = {"root"}


def require_admin(request: Request) -> str:
    user = request.headers.get("x-user", "")
    if user not in ADMINS:
        raise HTTPException(status_code=403)
    return user


def verify_token(request: Request) -> None:
    if request.headers.get("x-token") != "expected":
        raise HTTPException(status_code=401)


def log_request(request: Request) -> None:
    if request.headers.get("x-token") != "expected":
        raise HTTPException(status_code=401)
