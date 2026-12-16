#!/usr/bin/env bash
# Build a set of released silmap binaries into OUTDIR and write SHA256SUMS.
#
#   scripts/build-release.sh VERSION OUTDIR [SET]
#
# SET amd64 (the default), built on a linux/amd64 host:
#   silmap_<v>_linux_amd64            pure Go, offline analysis only (-pcap)
#   silmap_<v>_linux_amd64_live       cgo + libpcap, live capture (-live) and
#                                     the opt-in active ARP sweep; needs
#                                     libpcap installed where it runs
#   silmap_<v>_windows_amd64.exe      pure Go, offline analysis only; loads no DLL
#   silmap_<v>_windows_amd64_npcap.exe  -tags npcap: live capture with Npcap
#                                     installed (wpcap.dll loaded at run time)
#
# SET linux-arm64, built natively on a linux/arm64 host (cgo is not cross
# compiled), for sensors on ARM boards:
#   silmap_<v>_linux_arm64            pure Go, offline analysis only
#   silmap_<v>_linux_arm64_live       cgo + libpcap, as linux_amd64_live
#
# The live variants need a C toolchain and the libpcap headers on the build
# machine (Debian/Ubuntu: libpcap-dev). Nothing here captures traffic.
set -euo pipefail

if [ $# -lt 2 ] || [ $# -gt 3 ]; then
	echo "usage: $0 VERSION OUTDIR [amd64|linux-arm64]" >&2
	exit 2
fi
version="$1"
out="$2"
set="${3:-amd64}"
case "$version" in
	*[!A-Za-z0-9._+-]*|"") echo "invalid version: $version" >&2; exit 2 ;;
esac

# Start from an empty OUTDIR so SHA256SUMS lists only this build.
if [ -e "$out" ] && [ -n "$(ls -A "$out")" ]; then
	echo "OUTDIR $out is not empty" >&2
	exit 2
fi
ldflags="-s -w -X main.version=${version}"

build() { # GOOS GOARCH CGO_ENABLED TAGS NAME
	echo "building $5"
	GOOS="$1" GOARCH="$2" CGO_ENABLED="$3" \
		go build -trimpath -tags "$4" -ldflags "$ldflags" -o "$out/$5" ./cmd/silmap
}

case "$set" in
	amd64)
		if [ "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" != linux/amd64 ]; then
			echo "the amd64 set builds a cgo linux/amd64 variant: run it on a linux/amd64 host" >&2
			exit 2
		fi
		mkdir -p "$out"
		build linux   amd64 0 ""    "silmap_${version}_linux_amd64"
		build linux   amd64 1 ""    "silmap_${version}_linux_amd64_live"
		build windows amd64 0 ""    "silmap_${version}_windows_amd64.exe"
		build windows amd64 0 npcap "silmap_${version}_windows_amd64_npcap.exe"
		;;
	linux-arm64)
		if [ "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" != linux/arm64 ]; then
			echo "the linux-arm64 set builds the cgo variant natively: run it on a linux/arm64 host" >&2
			exit 2
		fi
		mkdir -p "$out"
		build linux arm64 0 "" "silmap_${version}_linux_arm64"
		build linux arm64 1 "" "silmap_${version}_linux_arm64_live"
		;;
	*)
		echo "unknown set: $set (want amd64 or linux-arm64)" >&2
		exit 2
		;;
esac

(cd "$out" && sha256sum silmap_* > SHA256SUMS)
echo "wrote $out/SHA256SUMS"
