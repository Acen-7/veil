"""L2 + Direct Socket Fence (non-nested only). Opt-in macOS helper."""

import argparse
import os
import sys


def profile(port):
    if not 0 < port <= 65535:
        raise ValueError("invalid loopback port")
    return f"""(version 1)
(allow default)
(deny network-outbound)
(deny network-inbound)
(allow network-outbound (remote ip "localhost:{port}"))
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if sys.platform != "darwin" or not command:
        parser.error("requires macOS and a command")
    os.execv("/usr/bin/sandbox-exec", ["sandbox-exec", "-p", profile(args.port), *command])


if __name__ == "__main__":
    main()
