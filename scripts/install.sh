#!/bin/bash
set -euo pipefail

usage() {
    printf 'Usage: %s [--with-menubar]\n' "$0"
}

with_menubar=false
case "${1:-}" in
    --with-menubar) with_menubar=true; shift ;;
    -h|--help) usage; exit 0 ;;
esac
if [[ $# -ne 0 ]]; then
    usage >&2
    exit 2
fi

if "$with_menubar" && [[ "$(uname -s)" != Darwin || "$(uname -m)" != arm64 ]]; then
    printf 'The menu bar app requires Apple silicon macOS.\n' >&2
    exit 1
fi
python3 -B -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else "Python 3.8 or later is required.")'

repo="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
bin="$HOME/.local/bin"
mkdir -p "$bin"

check_link() {
    local source="$1" destination="$2"
    if [[ -L "$destination" && "$(readlink "$destination")" == "$source" ]]; then
        return
    fi
    if [[ -e "$destination" || -L "$destination" ]]; then
        printf 'Installation target already exists: %s\n' "$destination" >&2
        exit 1
    fi
}

install_link() {
    local source="$1" destination="$2"
    if [[ ! -L "$destination" ]]; then
        ln -s "$source" "$destination"
    fi
    printf 'Installed %s\n' "$destination"
}

check_link "$repo/local_redact.py" "$bin/veil-redact"
check_link "$repo/safe_redact_mcp.py" "$bin/veil-mcp"
if "$with_menubar"; then
    /bin/bash "$repo/menubar/build.sh" --install-launchagent
fi
install_link "$repo/local_redact.py" "$bin/veil-redact"
install_link "$repo/safe_redact_mcp.py" "$bin/veil-mcp"
