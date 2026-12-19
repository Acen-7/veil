"""L2 + Direct Socket Fence (non-nested only). Opt-in macOS helper."""

import os
import sys

from .workers import SEATBELT, inside_seatbelt


class FenceError(RuntimeError):
    """The direct socket fence could not be established."""


def profile(port):
    if type(port) is not int or not 0 < port <= 65535:
        raise ValueError("invalid loopback port")
    return f"""(version 1)
(allow default)
(deny network-outbound)
(deny network-inbound)
(allow network-outbound (remote ip "localhost:{port}"))
"""


def execute(port, command):
    try:
        policy = profile(port)
    except ValueError:
        raise FenceError("Veil fence requires a loopback port between 1 and 65535.") from None
    if not command:
        raise FenceError("Veil fence requires a command after --.")
    if sys.platform != "darwin" or not os.access(SEATBELT, os.X_OK):
        raise FenceError("Veil fence requires macOS Seatbelt (sandbox-exec).")
    try:
        nested = inside_seatbelt()
    except (AttributeError, OSError):
        raise FenceError("Veil fence could not verify macOS Seatbelt availability.") from None
    if nested:
        raise FenceError("Veil fence cannot run inside an existing Seatbelt sandbox.")
    try:
        os.execv(SEATBELT, [SEATBELT, "-p", policy, *command])
    except OSError:
        raise FenceError("Veil fence could not launch macOS Seatbelt.") from None


def main():
    from .cli import main as cli_main

    return cli_main(["fence", *sys.argv[1:]])


if __name__ == "__main__":
    raise SystemExit(main())
