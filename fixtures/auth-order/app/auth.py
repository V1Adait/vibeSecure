def authenticate(request) -> str:
    token = request.headers.get("Authorization")
    if not token or not token.startswith("Bearer "):
        raise PermissionError("unauthorised")
    return token


def is_authed(request) -> bool:
    return bool(request.headers.get("Authorization"))
