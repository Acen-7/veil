#!/bin/bash
set -euo pipefail

source_dir="$(cd -- "$(dirname -- "$0")" && pwd -P)"
repo_dir="$(cd -- "$source_dir/.." && pwd -P)"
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
/usr/bin/plutil -replace VeilRepoPath -string "$repo_dir" "$candidate/Contents/Info.plist"
/usr/bin/plutil -lint "$candidate/Contents/Info.plist"
/usr/bin/swiftc -swift-version 6 -target arm64-apple-macos13.0 -O -whole-module-optimization \
    -module-cache-path "$stage/cache" \
    "$source_dir/Audit.swift" "$source_dir/Runtime.swift" "$source_dir/QuickActions.swift" \
    "$source_dir/V2Bridge.swift" "$source_dir/Dashboard.swift" "$source_dir/VeilApp.swift" \
    -o "$candidate/Contents/MacOS/Veil"
sign_identity="${VEIL_CODESIGN_IDENTITY:-}"
if [[ -z "$sign_identity" ]]; then
    if /usr/bin/security find-identity -v -p codesigning 2>/dev/null | /usr/bin/grep -Fq '"Veil Local Signing"'; then
        sign_identity="Veil Local Signing"
    else
        sign_identity="-"
    fi
fi
/usr/bin/codesign --force --deep --sign "$sign_identity" "$candidate"
/usr/bin/codesign --verify --deep --strict "$candidate"
printf 'Signed with %s\n' "$sign_identity"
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

# Install Finder Quick Action ("Veil 脱敏并复制") so users can right-click files in Finder.
python3 -B - <<'PY'
import os
from pathlib import Path
import plistlib
import shutil
import tempfile
from uuid import uuid4

services_dir = Path.home() / "Library" / "Services"
services_dir.mkdir(parents=True, exist_ok=True)
workflow_name = "Veil 脱敏并复制.workflow"
target = services_dir / workflow_name

script = (
    '/usr/bin/python3 -B - "$@" <<\'VEIL_PY\'\n'
    'import subprocess, sys, urllib.parse\n'
    'files = [p for p in sys.argv[1:] if p]\n'
    'if not files:\n'
    '    sys.exit(0)\n'
    'query = "&".join("file=" + urllib.parse.quote(p, safe="") for p in files)\n'
    'subprocess.run(["/usr/bin/open", "-g", "veil://redact?" + query], check=False)\n'
    'VEIL_PY\n'
)

info_plist = {
    "NSServices": [
        {
            "NSBackgroundColorName": "background",
            "NSIconName": "NSActionTemplate",
            "NSMenuItem": {"default": "Veil 脱敏并复制"},
            "NSMessage": "runWorkflowAsService",
            "NSRequiredContext": {"NSApplicationIdentifier": "com.apple.finder"},
            "NSSendFileTypes": ["public.item"],
        }
    ]
}

action_uuid = str(uuid4()).upper()
input_uuid = str(uuid4()).upper()
output_uuid = str(uuid4()).upper()

document_wflow = {
    "AMApplicationBuild": "523",
    "AMApplicationVersion": "2.10",
    "AMDocumentVersion": "2",
    "actions": [
        {
            "action": {
                "AMAccepts": {
                    "Container": "List",
                    "Optional": True,
                    "Types": ["com.apple.cocoa.path"],
                },
                "AMActionVersion": "2.0.3",
                "AMApplication": ["Automator"],
                "AMParameterProperties": {
                    "COMMAND_STRING": {},
                    "CheckedForUserDefaultShell": {},
                    "inputMethod": {},
                    "shell": {},
                    "source": {},
                },
                "AMProvides": {
                    "Container": "List",
                    "Types": ["com.apple.cocoa.path"],
                },
                "ActionBundlePath": "/System/Library/Automator/Run Shell Script.action",
                "ActionName": "Run Shell Script",
                "ActionParameters": {
                    "COMMAND_STRING": script,
                    "CheckedForUserDefaultShell": True,
                    "inputMethod": 1,
                    "shell": "/bin/zsh",
                    "source": "",
                },
                "BundleIdentifier": "com.apple.RunShellScript",
                "CFBundleVersion": "2.0.3",
                "CanShowSelectedItemsWhenRun": False,
                "CanShowWhenRun": False,
                "Category": ["AMCategoryUtilities"],
                "Class Name": "RunShellScriptAction",
                "InputUUID": input_uuid,
                "Keywords": ["Shell", "Script", "Command", "Run", "Unix"],
                "OutputUUID": output_uuid,
                "UUID": action_uuid,
                "UnlocalizedApplications": ["Automator"],
                "arguments": {
                    "0": {"default value": 1, "name": "inputMethod", "required": "0", "type": "0", "uuid": "0"},
                    "1": {"default value": "", "name": "source", "required": "0", "type": "0", "uuid": "1"},
                    "2": {"default value": False, "name": "CheckedForUserDefaultShell", "required": "0", "type": "0", "uuid": "2"},
                    "3": {"default value": "", "name": "COMMAND_STRING", "required": "0", "type": "0", "uuid": "3"},
                    "4": {"default value": "/bin/zsh", "name": "shell", "required": "0", "type": "0", "uuid": "4"},
                },
                "isViewVisible": 1,
                "location": "309.000000:305.000000",
                "nibPath": "/System/Library/Automator/Run Shell Script.action/Contents/Resources/Base.lproj/main.nib",
            },
            "isViewVisible": 1,
        }
    ],
    "connectors": {},
    "workflowMetaData": {
        "applicationBundleID": "com.apple.finder",
        "applicationBundleIDsByPath": {"/System/Library/CoreServices/Finder.app": "com.apple.finder"},
        "applicationPath": "/System/Library/CoreServices/Finder.app",
        "applicationPaths": ["/System/Library/CoreServices/Finder.app"],
        "inputTypeIdentifier": "com.apple.Automator.fileSystemObject",
        "outputTypeIdentifier": "com.apple.Automator.nothing",
        "presentationMode": 15,
        "processesInput": False,
        "serviceApplicationBundleID": "com.apple.finder",
        "serviceApplicationPath": "/System/Library/CoreServices/Finder.app",
        "serviceInputTypeIdentifier": "com.apple.Automator.fileSystemObject",
        "serviceOutputTypeIdentifier": "com.apple.Automator.nothing",
        "serviceProcessesInput": False,
        "systemImageName": "NSActionTemplate",
        "useAutomaticInputType": False,
        "workflowTypeIdentifier": "com.apple.Automator.servicesMenu",
    },
}

stage = Path(tempfile.mkdtemp(prefix=".veil-workflow-", dir=services_dir))
try:
    bundle = stage / workflow_name
    contents = bundle / "Contents"
    contents.mkdir(parents=True)
    with (contents / "Info.plist").open("wb") as fh:
        plistlib.dump(info_plist, fh)
    with (contents / "document.wflow").open("wb") as fh:
        plistlib.dump(document_wflow, fh)
    if target.exists() or target.is_symlink():
        backup = stage / "previous.workflow"
        os.replace(target, backup)
    os.replace(bundle, target)
finally:
    shutil.rmtree(stage, ignore_errors=True)
print("Installed", target)
PY
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$app" >/dev/null 2>&1 || true
/System/Library/CoreServices/pbs -update >/dev/null 2>&1 || true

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
