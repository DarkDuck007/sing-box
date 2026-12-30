#!/usr/bin/env bash
# Builds minerva-engine for linux-x64 and win-x64 from this checkout: $OUT/<rid>/minerva-engine[.exe], by default into dist/ here.
# Needs Go as in go.mod, and the tags of this repository for the version. SKIP_TESTS=1 leaves the tests out.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
src="$(cd "$here/../.." && pwd)"
out="${OUT:-$here/dist}"
mkdir -p "$out/linux-x64" "$out/win-x64"
out="$(cd "$out" && pwd)"
cd "$here"

# Only sing-box's own tags: Minerva's releases have tags here too.
version="$(git -C "$src" describe --tags --match 'v*' --always 2>/dev/null || echo unknown)-minerva"
ldflags="-X 'github.com/sagernet/sing-box/constant.Version=${version}' -X runtime.godebugDefault=multipathtcp=0,tlssha1=1 -checklinkname=0 -s -w -buildid="
export CGO_ENABLED=0 GOTOOLCHAIN=local

if [ "${SKIP_TESTS:-0}" != "1" ]; then
  echo "Testing the process search and the jail inbound..."
  (cd "$src" && go test ./common/process/ ./protocol/minervajail/ -count=1)
fi

for target in linux/linux-x64/minerva-engine windows/win-x64/minerva-engine.exe; do
  os="${target%%/*}"; file="$out/${target#*/}"
  echo "Building $file ($version)..."
  GOOS="$os" GOARCH=amd64 go build -trimpath -tags with_gvisor -ldflags "$ldflags" -o "$file" .
done
