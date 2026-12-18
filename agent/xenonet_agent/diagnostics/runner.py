"""Runs an OS command SAFELY: argument list (no shell), hard timeout, output
size cap, and no console window popping up on Windows."""
import platform
import subprocess
from dataclasses import dataclass

IS_WINDOWS = platform.system() == "Windows"
MAX_OUTPUT = 20_000  # characters kept from stdout


@dataclass
class CommandResult:
    args: list[str]
    returncode: int | None
    stdout: str
    timed_out: bool
    error: str | None = None


def run_command(args: list[str], timeout: float) -> CommandResult:
    assert isinstance(args, list) and all(isinstance(a, str) for a in args), "args must be a list of strings"
    kwargs = {"creationflags": subprocess.CREATE_NO_WINDOW} if IS_WINDOWS else {}
    try:
        proc = subprocess.run(
            args,
            shell=False,  # never let a shell interpret the arguments
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            **kwargs,
        )
        return CommandResult(args, proc.returncode, proc.stdout[:MAX_OUTPUT], False)
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        return CommandResult(args, None, out[:MAX_OUTPUT], True, f"timed out after {timeout:.0f}s")
    except FileNotFoundError:
        return CommandResult(args, None, "", False, f"command not found: {args[0]}")
