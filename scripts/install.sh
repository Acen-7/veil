#!/bin/bash
set -euo pipefail

usage() {
    printf 'Usage: %s [--with-menubar] [--with-v2]\n' "${0:-install.sh}"
}

with_menubar=false
with_v2=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --with-menubar) with_menubar=true; shift ;;
        --with-v2) with_v2=true; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

if "$with_menubar" && [[ "$(uname -s)" != Darwin || "$(uname -m)" != arm64 ]]; then
    printf 'The menu bar app requires Apple silicon macOS.\n' >&2
    exit 1
fi
python3 -B -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else "Python 3.8 or later is required.")'

script_path="${BASH_SOURCE[0]:-}"
repo=""
if [[ -n "$script_path" && -f "$script_path" ]]; then
    candidate="$(cd -- "$(dirname -- "$script_path")/.." && pwd -P)"
    if [[ -f "$candidate/local_redact.py" && -f "$candidate/safe_redact_mcp.py" ]]; then
        repo="$candidate"
    fi
fi

if [[ -z "$repo" ]]; then
    if ! command -v git >/dev/null 2>&1; then
        printf 'git is required for remote installation.\n' >&2
        exit 1
    fi
    repo_url="${VEIL_REPO_URL:-https://github.com/Acen-7/veil.git}"
    repo_ref="${VEIL_REF:-main}"
    target="${VEIL_SRC_DIR:-$HOME/.local/share/veil}"
    if [[ -L "$target" ]]; then
        printf 'Refusing to install into symlink: %s\n' "$target" >&2
        exit 1
    fi
    if [[ -e "$target" ]]; then
        if [[ ! -d "$target/.git" || ! -f "$target/local_redact.py" || ! -f "$target/safe_redact_mcp.py" ]]; then
            printf 'Target directory already exists and is not a Veil checkout: %s\n' "$target" >&2
            exit 1
        fi
        printf 'Updating Veil in %s...\n' "$target"
        git -C "$target" fetch --depth 1 origin "$repo_ref"
        git -C "$target" merge --ff-only FETCH_HEAD
    else
        mkdir -p -- "$(dirname -- "$target")"
        printf 'Cloning Veil into %s...\n' "$target"
        git clone --depth 1 --branch "$repo_ref" "$repo_url" "$target"
    fi
    repo="$(cd -- "$target" && pwd -P)"
fi

if "$with_v2"; then
    /bin/sh "$repo/scripts/veil-v2" --check-python
    chmod +x "$repo/scripts/veil-v2"
    for helper in "$repo/scripts/veil-hooks-install" "$repo/scripts/veil-chrome-adapter"; do
        [[ -f "$helper" ]] && chmod +x "$helper"
    done
fi
chmod +x "$repo/local_redact.py" "$repo/safe_redact_mcp.py"
bin="$HOME/.local/bin"
mkdir -p -- "$bin"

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
if "$with_v2"; then
    check_link "$repo/scripts/veil-v2" "$bin/veil-v2"
fi
if "$with_menubar"; then
    /bin/bash "$repo/menubar/build.sh" --install-launchagent
fi
install_link "$repo/local_redact.py" "$bin/veil-redact"
install_link "$repo/safe_redact_mcp.py" "$bin/veil-mcp"
if "$with_v2"; then
    install_link "$repo/scripts/veil-v2" "$bin/veil-v2"
fi

printf 'Veil checkout: %s\n' "$repo"
case ":${PATH:-}:" in
    *":$bin:"*) ;;
    *) printf 'Add to PATH: export PATH="%s:$PATH"\n' "$bin" ;;
esac
printf 'Modelfile: %s/Modelfile.has-4.0-0.6b\n' "$repo"
