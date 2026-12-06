import os
import shutil
import subprocess
import sys
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from vibesecure.schema.evidence import Frozen

# Variables a scanner legitimately needs. Everything else (API keys, tokens) is dropped.
_PASS_THROUGH = (
    "PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE",
    "LOCALAPPDATA", "APPDATA", "XDG_CACHE_HOME", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY",
    "HTTP_PROXY", "NO_PROXY",
)


# Scanners shell out to `git` (Opengrep to list tracked files, Gitleaks to walk history). A hostile
# repo's .git/config can name commands (core.fsmonitor, diff drivers) that git then runs. Config
# injected through the environment outranks the repo's own config, so it switches fsmonitor off.
_GIT_HARDENING = {
    "GIT_CONFIG_COUNT": "1",
    "GIT_CONFIG_KEY_0": "core.fsmonitor",
    "GIT_CONFIG_VALUE_0": "false",
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_OPTIONAL_LOCKS": "0",
}


# Scanners that run in the background while the map is built must not take the processor from it: the map is what the
# user waits for, the scanners only have to be done by the end. Set per thread (each scanner runs in its own).
_LOW_PRIORITY: ContextVar[bool] = ContextVar("vibesecure_low_priority", default=False)


@contextmanager
def low_priority() -> Iterator[None]:
    """Processes started by `run` inside this block get a lower scheduling priority (and so do the ones they start)."""
    token = _LOW_PRIORITY.set(True)
    try:
        yield
    finally:
        _LOW_PRIORITY.reset(token)


_NICE = 10


def _lowered(cmd: list[str]) -> tuple[list[str], int]:
    """The command and creation flags that start it at a lower priority, where the system has a way."""
    if sys.platform == "win32":
        return cmd, subprocess.BELOW_NORMAL_PRIORITY_CLASS
    if sys.platform == "darwin":  # lowered after it starts instead (_renice): what `nice` sets did not reach the program on macOS
        return cmd, 0
    nice = shutil.which("nice")
    return ([nice, "-n", str(_NICE), *cmd] if nice else cmd), 0


def _renice(pid: int) -> None:
    """Lower a started process on macOS. Niceness there is per process, so threads and processes it starts later share it.
    (On Linux it is per thread, which is why Linux keeps `nice`: a scanner's early threads would otherwise stay normal.)"""
    if sys.platform == "win32":  # never called there; tells the type checker these calls exist
        return
    try:
        target = min(19, os.getpriority(os.PRIO_PROCESS, 0) + _NICE)
        if os.getpriority(os.PRIO_PROCESS, pid) < target:
            os.setpriority(os.PRIO_PROCESS, pid, target)
    except OSError:  # it already exited, or the system refused: it runs at normal priority, as it would elsewhere
        pass


class RunResult(Frozen):
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool
    duration_s: float


def clean_env(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env = {k: os.environ[k] for k in _PASS_THROUGH if k in os.environ}
    env.update(_GIT_HARDENING)
    env.update(extra or {})
    return env


def run(
    cmd: Sequence[str],
    cwd: Path,
    timeout: float,
    env_extra: Mapping[str, str] | None = None,
) -> RunResult:
    started = time.monotonic()
    lower = _LOW_PRIORITY.get()
    argv, flags = _lowered(list(cmd)) if lower else (list(cmd), 0)
    with subprocess.Popen(  # noqa: S603 - argument list, no shell
        argv,
        creationflags=flags,
        cwd=cwd,
        env=clean_env(env_extra),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        if lower and sys.platform == "darwin":
            _renice(proc.pid)
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
            return RunResult(
                returncode=None,
                stdout=_text(out),
                stderr=_text(err),
                timed_out=True,
                duration_s=time.monotonic() - started,
            )
    return RunResult(
        returncode=proc.returncode,
        stdout=_text(out),
        stderr=_text(err),
        timed_out=False,
        duration_s=time.monotonic() - started,
    )


def _text(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    return data.decode("utf-8", errors="replace")
