#!/usr/bin/env bash
# Build every released silmap binary into OUTDIR and write SHA256SUMS.
#
#   scripts/build-release.sh VERSION OUTDIR
#
# Variants (amd64):
#   silmap_<v>_linux_amd64            pure Go, offline analysis only (-pcap)
#   silmap_<v>_linux_amd64_live       cgo + libpcap, live capture (-live) and
#                                     the opt-in active ARP sweep; needs
#                                     libpcap installed where it runs
#   silmap_<v>_windows_amd64.exe      pure Go, offline analysis only; loads no DLL
#   silmap_<v>_windows_amd64_npcap.exe  -tags npcap: live capture with Npcap
#                                     installed (wpcap.dll loaded at run time)
#
# The live Linux variant needs a C toolchain and the libpcap headers on the
# build machine (Debian/Ubuntu: libpcap-dev). Nothing here captures traffic.
set -euo pipefail

if [ $# -ne 2 ]; then
	echo "usage: $0 VERSION OUTDIR" >&2
	exit 2
fi
version="$1"
out="$2"
case "$version" in
	*[!A-Za-z0-9._+-]*|"") echo "invalid version: $version" >&2; exit 2 ;;
esac

# Start from an empty OUTDIR so SHA256SUMS lists only this build.
if [ -e "$out" ] && [ -n "$(ls -A "$out")" ]; then
	echo "OUTDIR $out is not empty" >&2
	exit 2
fi
mkdir -p "$out"
ldflags="-s -w -X main.version=${version}"

build() { # GOOS CGO_ENABLED TAGS NAME
	echo "building $4"
	GOOS="$1" GOARCH=amd64 CGO_ENABLED="$2" \
		go build -trimpath -tags "$3" -ldflags "$ldflags" -o "$out/$4" ./cmd/silmap
}

build linux   0 ""    "silmap_${version}_linux_amd64"
build linux   1 ""    "silmap_${version}_linux_amd64_live"
build windows 0 ""    "silmap_${version}_windows_amd64.exe"
build windows 0 npcap "silmap_${version}_windows_amd64_npcap.exe"

(cd "$out" && sha256sum silmap_* > SHA256SUMS)
echo "wrote $out/SHA256SUMS"
