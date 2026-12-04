#!/bin/bash
set -euo pipefail

source_dir="$(cd -- "$(dirname -- "$0")" && pwd -P)"
install_launchagent=false
case "${1:-}" in
    --install-launchagent) install_launchagent=true; shift ;;
    -h|--help) printf '%s\n' "Usage: $0 [--install-launchagent]"; exit 0 ;;
esac
if [[ $# -ne 0 ]]; then
    printf '%s\n' "Usage: $0 [--install-launchagent]" >&2
    exit 2
fi

install_dir="${INSTALL_DIR:-$HOME/Applications}"
/bin/mkdir -p "$install_dir"
install_dir="$(cd -- "$install_dir" && pwd -P)"
app="$install_dir/Veil.app"
stage="$(/usr/bin/mktemp -d "$install_dir/.veil.XXXXXX")"
trap '/bin/rm -rf -- "$stage"' EXIT
candidate="$stage/Veil.app"

/bin/mkdir -p "$candidate/Contents/MacOS"
/bin/cp "$source_dir/Info.plist" "$candidate/Contents/Info.plist"
/usr/bin/plutil -lint "$candidate/Contents/Info.plist"
/usr/bin/swiftc -swift-version 6 -target arm64-apple-macos13.0 -O -whole-module-optimization \
    -module-cache-path "$stage/cache" \
    "$source_dir/Audit.swift" "$source_dir/Runtime.swift" "$source_dir/Dashboard.swift" \
    "$source_dir/VeilApp.swift" -o "$candidate/Contents/MacOS/Veil"
/usr/bin/codesign --force --deep --sign - "$candidate"
/usr/bin/codesign --verify --deep --strict "$candidate"
test "$(/usr/bin/lipo -archs "$candidate/Contents/MacOS/Veil")" = arm64

if [[ -e "$app" || -L "$app" ]]; then
    /bin/mv "$app" "$stage/previous.app"
    if ! /bin/mv "$candidate" "$app"; then
        /bin/mv "$stage/previous.app" "$app" || trap - EXIT
        exit 1
    fi
else
    /bin/mv "$candidate" "$app"
fi
/usr/bin/file "$app/Contents/MacOS/Veil"
printf 'Installed %s\n' "$app"

if "$install_launchagent"; then
    python3 -B - "$app" <<'PY'
from contextlib import suppress
import os
from pathlib import Path
import plistlib
import sys
import tempfile

directory = Path.home() / "Library" / "LaunchAgents"
directory.mkdir(parents=True, exist_ok=True)
label = "dev.veil.app"
config = {
    "Label": label,
    "ProgramArguments": [str(Path(sys.argv[1]) / "Contents" / "MacOS" / "Veil")],
    "RunAtLoad": True,
    "LimitLoadToSessionType": "Aqua",
}
if os.environ.get("VEIL_HOME"):
    config["EnvironmentVariables"] = {
        "VEIL_HOME": os.path.abspath(os.path.expanduser(os.environ["VEIL_HOME"]))
    }

fd, temporary = tempfile.mkstemp(prefix=".veil-", dir=directory)
destination = directory / (label + ".plist")
try:
    with os.fdopen(fd, "wb") as stream:
        plistlib.dump(config, stream)
    os.chmod(temporary, 0o644)
    os.replace(temporary, destination)
finally:
    with suppress(FileNotFoundError):
        os.unlink(temporary)
print("Created", destination)
PY
fi
