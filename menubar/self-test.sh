#!/bin/bash
set -euo pipefail
source_dir="$(cd -- "$(dirname -- "$0")" && pwd -P)"
scratch="$(/usr/bin/mktemp -d)"
trap '/bin/rm -rf -- "$scratch"' EXIT
/usr/bin/swiftc -swift-version 6 -target arm64-apple-macos13.0 -module-cache-path "$scratch/cache" \
    "$source_dir/Audit.swift" "$source_dir/SelfTest.swift" -o "$scratch/self-test"
VEIL_HOME="$scratch/vault" "$scratch/self-test"
/usr/bin/swiftc -swift-version 6 -target arm64-apple-macos13.0 -module-cache-path "$scratch/cache" \
    "$source_dir/Audit.swift" "$source_dir/Runtime.swift" "$source_dir/QuickActions.swift" \
    "$source_dir/V2Bridge.swift" "$source_dir/Dashboard.swift" "$source_dir/ModeTest.swift" -o "$scratch/mode-test"
VEIL_HOME="$scratch/vault" VEIL_CLI="$source_dir/../local_redact.py" VEIL_V2_REPO="$source_dir/.." VEIL_V2_VAULT_DIR="$scratch/v2-vault" "$scratch/mode-test"
