#!/bin/bash
set -euo pipefail
source_dir="$(cd -- "$(dirname -- "$0")" && pwd -P)"
scratch="$(/usr/bin/mktemp -d)"
trap '/bin/rm -rf -- "$scratch"' EXIT
/usr/bin/swiftc -swift-version 6 -module-cache-path "$scratch/cache" "$source_dir/Audit.swift" "$source_dir/SelfTest.swift" -o "$scratch/self-test"
VEIL_HOME="$scratch/vault" "$scratch/self-test"
