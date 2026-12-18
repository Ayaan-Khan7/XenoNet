"""Strict validation of anything that reaches an operating-system command.

SECURITY: diagnostics run programs like `ping` and `tracert`. If a "target"
such as  "8.8.8.8 & del C:\\*"  or  "-t"  reached the command line, that would be
command or argument injection. We prevent it in two independent ways:
  1. targets must be a literal IP address or a well-formed hostname (this file);
  2. commands are run with an argument LIST and no shell (diagnostics/runner.py),
     so even a strange string can never be interpreted as extra commands.
"""
import ipaddress
import re

# RFC 1123 hostname: labels of letters/digits/hyphens, not starting/ending with '-'.
_LABEL = r"(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
_HOSTNAME = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(\.{_LABEL})*\.?$")


class InvalidTarget(ValueError):
    pass


def validate_target(value: str) -> str:
    """Return the target if it is an IP address or hostname, else raise InvalidTarget."""
    value = (value or "").strip()
    if not value or value.startswith("-"):
        raise InvalidTarget("target must be an IP address or hostname")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    if not _HOSTNAME.match(value) or value.replace(".", "").isdigit():
        raise InvalidTarget("target must be an IP address or hostname")
    return value.lower()


def validate_port(value) -> int:
    port = int(value)
    if not 1 <= port <= 65535:
        raise InvalidTarget("port must be between 1 and 65535")
    return port


def validate_url(value: str) -> str:
    """Only plain http(s) URLs whose host passes validate_target."""
    m = re.match(r"^(https?)://([^/:?#\s]+)(:\d{1,5})?([/?#][^\s]*)?$", (value or "").strip())
    if not m:
        raise InvalidTarget("URL must look like https://example.com/path")
    validate_target(m.group(2))
    if m.group(3):
        validate_port(m.group(3)[1:])
    return value.strip()
